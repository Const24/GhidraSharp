<#
.SYNOPSIS
  Packs the three packages and pushes them to nuget.org, in the one order that works.

.DESCRIPTION
  A published NuGet version is immutable — it cannot be overwritten or deleted, only unlisted, and a
  mistake means burning a version number. So this refuses to push until the things that have actually
  gone wrong here are checked: a dirty tree, a server payload that was never built, a jar compiled for
  the wrong Java, and the version drifting between the five places it is stamped.

  The key is read from the console, never taken as a parameter and never written anywhere. Re-running
  after a partial failure is safe: --skip-duplicate turns an already-pushed package into a warning
  rather than an error.

.PARAMETER PreflightOnly
  Run every check and pack, then stop without pushing. Use this first.

.EXAMPLE
  pwsh scripts/publish.ps1 -PreflightOnly
  pwsh scripts/publish.ps1
#>
[CmdletBinding()]
param(
    [switch]$PreflightOnly
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$artifacts = Join-Path $repo 'artifacts\publish'

function Step($text) { Write-Host "`n== $text" -ForegroundColor Cyan }
function Ok($text) { Write-Host "   OK  $text" -ForegroundColor Green }
function Die($text) { Write-Host "   NO  $text" -ForegroundColor Red; exit 1 }

Step 'Where we are'
Push-Location $repo
try {
    $branch = (git rev-parse --abbrev-ref HEAD).Trim()
    $head = (git rev-parse --short HEAD).Trim()
    Write-Host "   $branch @ $head"
    if (git status --porcelain) { Die 'the working tree is dirty; commit or stash before publishing' }
    Ok 'working tree clean'

    # --- the version, in all five places -------------------------------------------------------
    Step 'Version'
    function Stamp($path, $pattern) {
        $m = [regex]::Match((Get-Content (Join-Path $repo $path) -Raw), $pattern)
        if (-not $m.Success) { Die "no version found in $path" }
        return $m.Groups[1].Value.Trim()
    }
    $stamps = [ordered]@{
        'client'         = Stamp 'src/GhidraSharp/GhidraSharp.csproj' '<Version>([^<]+)</Version>'
        'server package' = Stamp 'src/GhidraSharp.Server/GhidraSharp.Server.csproj' '<Version>([^<]+)</Version>'
        'mcp tool'       = Stamp 'src/GhidraSharp.Mcp/GhidraSharp.Mcp.csproj' '<Version>([^<]+)</Version>'
        'java server'    = Stamp 'server/build.gradle' "(?m)^version\s*=\s*'([^']+)'"
        'changelog'      = Stamp 'CHANGELOG.md' '(?m)^##\s+(\d+\.\d+\.\d+)'
    }
    $stamps.GetEnumerator() | ForEach-Object { Write-Host ("   {0,-16} {1}" -f $_.Key, $_.Value) }
    $version = $stamps['client']
    if (($stamps.Values | Select-Object -Unique).Count -ne 1) { Die 'the version differs between those files' }
    if (git tag --list "v$version") { Die "tag v$version already exists — this version was released" }
    Ok "$version, and no tag for it yet"

    # The changelog heading must carry a date. "unreleased" on the day of a release means the one page
    # a consumer reads to find out what broke still says the work is not finished.
    if ((Get-Content (Join-Path $repo 'CHANGELOG.md') -Raw) -match "(?m)^##\s+$([regex]::Escape($version))\s*—\s*unreleased") {
        Die "CHANGELOG.md still says '$version — unreleased'; put the date there"
    }
    Ok 'changelog section is dated'

    # --- the server payload --------------------------------------------------------------------
    Step 'Server payload'
    $dist = Join-Path $repo 'server\build\install\ghidrasharp-server'
    $jar = Join-Path $dist "lib\GhidraSharpServer-$version.jar"
    if (-not (Test-Path $jar)) {
        Die "no $jar — run: server\gradlew.bat -p server installDist   (needs GHIDRA_INSTALL_DIR)"
    }
    Ok "dist present ($((Get-ChildItem "$dist\lib" -Filter *.jar).Count) jars)"

    # Built on a newer JDK the class files carry that JDK's version, and the zip then fails to load on
    # the JDK 21 the README promises. The build succeeds either way, so this is the only place it shows.
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead($jar)
    try {
        $entry = $zip.Entries | Where-Object { $_.FullName -match '\.class$' } | Select-Object -First 1
        $stream = $entry.Open()
        $head = New-Object byte[] 8
        $stream.Read($head, 0, 8) | Out-Null
        $stream.Close()
    }
    finally { $zip.Dispose() }
    $major = $head[6] * 256 + $head[7]
    if ($major -ne 65) { Die "the jar targets class file major $major, not 65 (Java 21) — check options.release in server/build.gradle" }
    Ok 'jar targets Java 21'

    # --- the tests that guard a release --------------------------------------------------------
    Step 'Tests (fast tier)'
    dotnet test (Join-Path $repo 'tests\GhidraSharp.Tests\GhidraSharp.Tests.csproj') -c Release --nologo -v q -- --filter-not-trait 'Category=Integration' | Out-Null
    if ($LASTEXITCODE -ne 0) { Die 'the fast tier is red' }
    Ok 'fast tier green'
    Write-Host '   NB the integration tier and bench/verify.py are NOT run here — they need a Ghidra' -ForegroundColor DarkGray
    Write-Host '      install and minutes. Run both before you get this far; the checklist is in CLAUDE.md.' -ForegroundColor DarkGray

    # --- pack ----------------------------------------------------------------------------------
    Step 'Pack'
    if (Test-Path $artifacts) { Remove-Item -Recurse -Force $artifacts }
    New-Item -ItemType Directory -Force $artifacts | Out-Null
    dotnet pack (Join-Path $repo 'GhidraSharp.slnx') -c Release -o $artifacts --nologo -v q | Out-Null
    if ($LASTEXITCODE -ne 0) { Die 'pack failed' }

    # Order matters on the wire: the server package depends on the client, and the tool does too.
    $order = @(
        "Const24.GhidraSharp.$version.nupkg"
        "Const24.GhidraSharp.Server.$version.nupkg"
        "Const24.GhidraSharp.Mcp.$version.nupkg"
    )
    foreach ($name in $order) {
        $path = Join-Path $artifacts $name
        if (-not (Test-Path $path)) { Die "pack did not produce $name" }
        Write-Host ("   {0,-46} {1} KB" -f $name, [int]((Get-Item $path).Length / 1KB))
    }
    Ok 'three packages, right versions'

    if ($PreflightOnly) {
        Write-Host "`nPreflight only — nothing was pushed. Packages are in $artifacts" -ForegroundColor Yellow
        exit 0
    }

    # --- push ----------------------------------------------------------------------------------
    Step "Push $version to nuget.org"
    Write-Host '   This cannot be undone: a published version can be unlisted but never replaced.'
    $confirm = Read-Host "   Type the version to confirm"
    if ($confirm -ne $version) { Die 'not confirmed' }

    $secure = Read-Host '   nuget.org API key' -AsSecureString
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try {
        $key = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
        foreach ($name in $order) {
            Write-Host "`n   pushing $name"
            dotnet nuget push (Join-Path $artifacts $name) `
                --source https://api.nuget.org/v3/index.json `
                --api-key $key `
                --skip-duplicate
            if ($LASTEXITCODE -ne 0) { Die "push failed on $name — nothing after it was pushed" }
        }
    }
    finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        Remove-Variable key -ErrorAction SilentlyContinue
    }
    Ok 'all three pushed (the .snupkg goes with the client automatically)'

    Write-Host @"

Still to do, by hand:

  git push origin main
  git tag -a v$version -m "GhidraSharp $version"
  git push origin v$version

Then the GitHub Release for v$version, attaching:

  server\build\distributions\ghidrasharp-server-$version.zip

That attachment is not optional — the README and the client's own error message both send
users to Releases to download the server.
"@ -ForegroundColor Yellow
}
finally { Pop-Location }

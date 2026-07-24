using Const24.GhidraSharp.Mcp.Session;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// End-to-end over the MCP session layer against real Ghidra. This is where the three new RPCs
/// (imports/exports/data_type) and the SessionManager are exercised on a real PE — the runtime
/// check the fast contract tests (canned fakes) can't give. Target: Ghidra's own bundled
/// <c>decompile</c> binary, which is present whenever Ghidra is and links real imports (kernel32,
/// libc, …). Gated: skipped unless GHIDRA_INSTALL_DIR + JAVA_HOME + the argfile are all present.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class McpSessionTests
{
    [Fact]
    public async Task SessionManager_opens_a_real_PE_and_the_new_import_export_type_RPCs_work()
    {
        var (ok, reason, argFile, binary) = Gate();
        Assert.SkipUnless(ok, reason);
        var ct = TestContext.Current.CancellationToken;

        var store = new PersistStore(Directory.CreateTempSubdirectory("ghs_mcp_store_").FullName);
        var options = new GhidraServerOptions
        {
            ArgFile = argFile,
            GhidraInstallDir = Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR"),
        };
        // Opens are by path here, so the sha->source resolver is never consulted; any dir suffices.
        await using var sessions = new SessionManager(2, options, store, new DirectoryProgramResolver(Path.GetTempPath()));

        // First open imports+analyzes (blocking); it is cached in the store afterwards.
        var session = await sessions.OpenAsync(binary, writable: false, ct);
        Assert.NotEmpty(session.ProgramId);
        Assert.Equal(64, session.Sha256.Length);

        // Opening the same binary again is idempotent — same session, no re-analysis.
        var again = await sessions.OpenAsync(binary, writable: false, ct);
        Assert.Equal(session.ProgramId, again.ProgramId);

        // IMPORTS — the whole point: a PE has imports, each attributed to a library, each carrying
        // the EXTERNAL-space placeholder address that GetReferencesTo resolves to its call sites.
        var imports = await session.Client.ListImportsAsync(ct: ct);
        Assert.NotEmpty(imports);
        Assert.All(imports, i =>
        {
            Assert.False(string.IsNullOrEmpty(i.Name));
            Assert.False(string.IsNullOrEmpty(i.Library));
            Assert.False(string.IsNullOrEmpty(i.ExternalAddress));
        });

        // EXPORTS — the RPC round-trips a well-formed list (an .exe may export nothing; don't require any).
        var exports = await session.Client.ListExportsAsync(ct);
        Assert.All(exports, e => Assert.False(string.IsNullOrEmpty(e.Address)));

        // TYPE LAYOUT — a PE import table gives Ghidra IMAGE_* structures after analysis. Lenient:
        // assert the RPC either returns a composite layout or fails cleanly, never crashes the session.
        try
        {
            var layout = await session.Client.GetDataTypeAsync("IMAGE_DOS_HEADER", ct);
            Assert.Equal("struct", layout.Kind);
            Assert.NotEmpty(layout.Members);
        }
        catch (GhidraException)
        {
            // The type wasn't applied on this binary/analysis — acceptable; the failure path is typed.
        }
    }

    private static (bool ok, string reason, string argFile, string binary) Gate()
    {
        var root = FindRepoRoot();
        var javaHome = Environment.GetEnvironmentVariable("JAVA_HOME");
        var ghidra = Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR");
        var argFile = root is null ? null : Path.Combine(root, "server", "build", "ghidrasharp-java.args");
        var binary = DecompileBinary(ghidra);
        if (string.IsNullOrEmpty(javaHome) || string.IsNullOrEmpty(ghidra) || argFile is null || !File.Exists(argFile) || binary is null)
        {
            return (false, "set GHIDRA_INSTALL_DIR + JAVA_HOME and run `server/gradlew writeServerArgs`", "", "");
        }
        return (true, "", argFile, binary);
    }

    // Ghidra's bundled decompiler executable — a real native PE/ELF with imports, present per-OS.
    private static string? DecompileBinary(string? ghidra)
    {
        if (string.IsNullOrEmpty(ghidra))
        {
            return null;
        }
        var osDir = OperatingSystem.IsWindows() ? "win_x86_64"
            : OperatingSystem.IsMacOS() ? "mac_x86_64"
            : "linux_x86_64";
        var exe = OperatingSystem.IsWindows() ? "decompile.exe" : "decompile";
        var path = Path.Combine(ghidra, "Ghidra", "Features", "Decompiler", "os", osDir, exe);
        return File.Exists(path) ? path : null;
    }

    private static string? FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "GhidraSharp.slnx")))
        {
            dir = dir.Parent;
        }
        return dir?.FullName;
    }
}

---
paths:
  - "Directory.Build.props"
  - "Directory.Build.targets"
  - "Directory.Packages.props"
  - ".editorconfig"
  - "global.json"
  - "nuget.config"
  - ".gitattributes"
  - ".gitignore"
  - "**/*.csproj"
  - "src/**/*.cs"
  - "tests/**"
---

# The root build files, and what they do not enforce

The build is the gate, with no lint step beside it to drift from it. Nothing in the chain sits above the
repository root, so a clone builds the same on a fork or a runner.

- **`Directory.Build.props`**: `Nullable`, `ImplicitUsings`,
  `AnalysisLevel=latest-recommended`, `EnforceCodeStyleInBuild`, `GenerateDocumentationFile`, and
  `TreatWarningsAsErrors` unconditionally, one bar everywhere. Tune noise through `.editorconfig`
  severities, never by making `TreatWarningsAsErrors` conditional; for work in progress,
  `dotnet build -p:TreatWarningsAsErrors=false`. Its own part refuses a `ContinuousIntegrationBuild` outside
  a git checkout, where nothing maps the source paths to `/_/` (`MappedSourcePathsTests`).
- **`Directory.Build.targets`**: this repository's own, with nothing shared in it. It refuses a pack, in
  every configuration, unless the newest heading of `CHANGELOG.md` is `## X.Y.Z — YYYY-MM-DD` with the
  package's version and a date the calendar has (`DatedChangelogHeadingTests`). That version is
  `PackageVersion`, which is `Version` unless a switch or the environment sets it apart, and a prerelease
  keeps its suffix in the heading. The refusal comes before the build and names the part of the heading
  that is wrong. The heading is read as a line, the file's first that starts `##` after at most three
  spaces, and not as Markdown, so a pack also refuses a line above it that starts `<`, a fence, a quote,
  or a list item holding a heading, or that underlines one. `-p:ReleaseRehearsal=true` turns the check
  off, for a tree still `not published`: a test that packs this tree's changelog passes it, and so does a
  rehearsal before the release dates the heading. A `ReleaseRehearsal` left in the environment does the
  same, so such a pack warns `GHS0001`, and nothing packed with it is pushed. `ChangelogPath` names the
  file read, which is how the test hands the check a changelog of its own. MSBuild's own
  `ImportDirectoryBuildTargets=false` skips this file and the check with it, which is why the release
  skill looks for it. The heading's forms are defined here once, and `VersionAgreementTests` reads the
  same strings through the test assembly's metadata. The file also appends `-p:VersionSuffix` to the
  `Version` a project states, which the SDK does only for a project that states none
  ([D163](../../docs/mcp/decisions.md)), and holds two more refusals of a pack
  ([D165](../../docs/mcp/decisions.md)): of a server dist, in the two projects that set
  `GhidraServerDistDir`, that lacks this version's jar or whose jar names another commit than git gives for
  `server/` and `proto/` (`ServerPackageTests`), and of an assembly that reports another version than the
  package's, which a pack with `--no-build` after a build of another version carries (`ToolPackageTests`).
- **`.editorconfig`** (`root = true`): the style canon at warning severity, so the language server and the
  build push the same way. Carve-outs live here: `CS1591` off for what is not a library (tests, bench, the
  sample, and the MCP server, whose tools are described by `[Description]`), and `CA1707` and `CA1711` off
  for xUnit naming. The glob for the latter is `[{tests,**/tests}/**.cs]`, because `**/tests/` alone does
  not match the root `tests/` folder.
- **`Directory.Packages.props`**: central package versions; a csproj's `PackageReference` carries none.
- **`global.json`**: floors the SDK at 10.0.100, the least that builds the `net10.0` targets, so a
  contributor with only SDK 10 still builds; above it the highest installed SDK builds, a later major
  included (`rollForward: latestMajor`), so a machine with SDK 11 gets its newer analyzers; and never a
  preview (`allowPrerelease: false`), whose rules change before its release. The SDK only builds: the
  targets stay `net10.0` for consumers. A new major's analyzer can fail the build under
  `TreatWarningsAsErrors`, as SDK 11's `CA2026` did; fix the code, which must stay clean on SDK 10 too. It
  also selects the Microsoft.Testing.Platform runner.
- **`nuget.config`**: clears the machine's feeds and names nuget.org. With central package management and
  warnings as errors, a second HTTP feed in someone's user config is otherwise an `NU1507` restore error on
  a clean clone.

The part of `Directory.Build.props` and `.editorconfig` under the `shared-core` header is shared with a
downstream consumer's copy and kept identical by hand; the header names its version, and what follows that
part is this repository's own. Lock files are absent on purpose: they cost contributors and dependabot
friction, and consumers are pinned by the nuspec.

## Conventions the tooling does not enforce

- File-scoped namespaces under `Const24.GhidraSharp`. The public surface is the hand-written records in
  `Model.*.cs`, where a missing XML doc is a build error. A record carries a `Ghidra` prefix only where its
  bare name would collide in a consumer's namespace (`Function`, `Symbol`, `Instruction`).
- **Tests:** xUnit v3 on Microsoft.Testing.Platform. The test project is an `Exe`, with no `Test.Sdk` or
  VSTest runner, and a skip is native, through `Prerequisite.Require`. The integration gate is
  `[Trait("Category","Integration")]`. Java uses JUnit 5.
- **The tests project generates no proto stubs of its own.** It reaches the generated types through
  `InternalsVisibleTo`, and a `<Protobuf>` item there is a duplicate-type build break.
- **`.gitattributes` forces LF** for source and `gradlew`; only `*.bat` stays CRLF, and `.editorconfig`
  says `end_of_line = lf` to match.
- **`src/GhidraSharp.Server/build/` is a tracked MSBuild folder**: it holds the `.targets` that copy the
  server into a consumer's output, so a blanket `build/` rule in `.gitignore` must not hide it. The csproj
  packs the Gradle dist, which `Directory.Build.targets` checks first (`ServerPackageTests`).
- **`PublishJavaServerBesideApp`** in the MCP csproj runs after `Publish` and puts the Java server beside
  the published dll; why it runs there, and what it has to stay out of, is
  [D29](../../docs/mcp/decisions.md).
- **The MCP csproj packs the Gradle dist's jars too**, as `tools/net10.0/any/ghidrasharp-server/lib/` in the
  tool's package and without the launchers, so `./gradlew installDist` comes before `dotnet pack` of it. A
  tool's pack takes every file under `PublishDir`, so under `dotnet pack` the csproj publishes into
  `obj/<Configuration>/tool-package/`, emptied first: nothing a publish or an older build left in the default
  folder rides in. `dotnet msbuild -t:Pack`, whose own publish lays a server with this machine's argfile in
  the default folder, is refused ([D162, D165](../../docs/mcp/decisions.md), `ToolPackageTests`).

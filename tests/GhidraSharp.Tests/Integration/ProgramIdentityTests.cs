using System.Collections;
using Const24.GhidraSharp.Mcp;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>What a program's handle and its replies say about what is being read, over the session layer and a real engine.</summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class ProgramIdentityTests
{
    private const string Sh2 = "SuperH:BE:32:SH-2";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_program_id_kept_over_a_restart_still_means_that_program()
    {
        var run = Scene.Create();
        var first = run.Image(0);
        var second = run.Image(1);
        object? idOfFirst;
        await using (var sessions = run.Sessions())
        {
            idOfFirst = Field(await run.OpenAsync(sessions, first), "program_id");
        }

        // A counter gave the first program of every process the same id, so a kept id read another binary.
        await using var restarted = run.Sessions();
        Assert.NotEqual(idOfFirst, Field(await run.OpenAsync(restarted, second), "program_id"));
        Assert.Equal(idOfFirst, Field(await run.OpenAsync(restarted, first), "program_id"));
    }

    [Fact]
    public async Task Opening_and_listing_say_which_Ghidra_analyzed_the_program_and_which_runs_it_now()
    {
        var run = Scene.Create();
        await using var sessions = run.Sessions();

        var opened = await run.OpenAsync(sessions, run.Image(0));
        var listed = ((System.Collections.IEnumerable)ProgramTools.ListPrograms(sessions)).Cast<object>().Single();

        foreach (var reply in new[] { opened, listed })
        {
            Assert.Equal(Scene.GhidraVersion, Field(Field(reply, "analyzed_under")!, "ghidra"));
            Assert.Equal(Scene.GhidraVersion, Field(Field(reply, "running_under")!, "ghidra"));
        }
    }

    [Fact]
    public async Task A_program_its_container_placed_is_opened_and_listed_with_its_language_and_base()
    {
        var (image, _) = ElfWithImports.Build();
        await using var bench = await ToolBench.OpenAsync(image, writable: false, baseAddress: null, language: null);

        var opened = await bench.OpenToolAsync();
        var listed = ((IEnumerable)ProgramTools.ListPrograms(bench.Sessions)).Cast<object>().Single();

        foreach (var reply in new[] { opened, listed })
        {
            Assert.Equal("x86:LE:64:default", Field(reply, "language"));
            Assert.NotNull(Field(reply, "base_address"));
        }
    }

    [Fact]
    public async Task Decompile_output_names_the_language_and_compiler_spec_it_was_decompiled_under()
    {
        var run = Scene.Create();
        await using var sessions = run.Sessions();
        var id = (string)Field(await run.OpenAsync(sessions, run.Image(0)), "program_id")!;

        var decompiled = await CodeTools.Decompile(sessions, id, "0x0", ct: Ct);

        // The same bytes read as another variant are another program, and the C alone does not show which it was.
        Assert.Equal(Sh2, Field(decompiled, "language"));
        Assert.Equal("default", Field(decompiled, "compiler_spec"));
    }

    [Fact]
    public async Task A_real_setup_with_a_program_open_passes_every_check_server_info_makes()
    {
        var run = Scene.Create();
        await using var sessions = run.Sessions();
        await run.OpenAsync(sessions, run.Image(0));

        var info = ServerInfoTools.ServerInfo(run.Mcp, sessions);

        // The fixtures in ServerDiagnosticsTests are this code's picture of an install, and this is the install.
        var checks = ((IEnumerable)Field(info, "checks")!).Cast<object>().ToList();
        Assert.All(
            checks.Where(c => OperatingSystem.IsWindows() || (string)Field(c, "name")! != "jvm_lifetime"),
            c => Assert.True((string)Field(c, "status")! == "ok", $"{Field(c, "name")}: {Field(c, "detail")}"));
    }

    private static object? Field(object value, string name) => value.GetType().GetProperty(name)?.GetValue(value);

    private sealed class Scene(string dir, GhidraServerOptions options, PersistStore store, MarkupJournal journal)
    {
        public static string GhidraVersion =>
            File.ReadAllLines(Path.Combine(Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR")!, "Ghidra", "application.properties"))
                .Single(l => l.StartsWith("application.version=", StringComparison.Ordinal))["application.version=".Length..];

        public static Scene Create()
        {
            var ghidra = Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR");
            var argFile = RepoLayout.ArgFile;
            Prerequisite.Require(
                !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("JAVA_HOME")) && !string.IsNullOrEmpty(ghidra) && argFile is not null && File.Exists(argFile),
                "set GHIDRA_INSTALL_DIR + JAVA_HOME and run `server/gradlew writeServerArgs`");
            var dir = Directory.CreateTempSubdirectory("ghs_identity_").FullName;
            return new Scene(
                dir,
                new GhidraServerOptions { ArgFile = argFile, GhidraInstallDir = ghidra },
                new PersistStore(Path.Combine(dir, "store")),
                new MarkupJournal(Path.Combine(dir, "journal")));
        }

        public McpOptions Mcp => new()
        {
            StoreDir = Path.Combine(dir, "store"),
            JournalDir = Path.Combine(dir, "journal"),
            ArgFile = options.ArgFile,
            GhidraInstallDir = options.GhidraInstallDir,
        };

        public SessionManager Sessions() => new(2, options, store, new DirectoryProgramResolver(dir), journal);

        // SH-2 "rts; nop" repeated, so the entry point is a function, and a byte apart so that each seed is its own binary.
        public string Image(byte seed)
        {
            var bytes = new byte[64];
            for (var i = 0; i < bytes.Length; i += 4)
            {
                (bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]) = (0x00, 0x0B, 0x00, 0x09);
            }
            bytes[^1] = seed;
            var path = Path.Combine(dir, $"image{seed}.bin");
            File.WriteAllBytes(path, bytes);
            return path;
        }

        public Task<object> OpenAsync(SessionManager sessions, string image) =>
            ProgramTools.OpenProgram(sessions, journal, image, languageId: Sh2, baseAddress: "0", entryPoint: "0", ct: Ct);
    }
}

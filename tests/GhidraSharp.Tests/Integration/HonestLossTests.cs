using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// What a caller is told when the program it is working on is not what it thinks. Every test here says
/// which false picture it would catch, because a reply that sounds fine is the whole failure.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class HonestLossTests
{
    private const string Sh2 = "SuperH:BE:32:SH-2";
    private const string Base = "0x1000";

    private static string WriteImage(string dir, string name, byte fill = 0)
    {
        var bytes = new byte[0x400];
        Array.Fill(bytes, fill);
        for (var i = 0; i < 0x10; i += 2)
        {
            bytes[i] = 0x00;
            bytes[i + 1] = 0x09;   // nop
        }
        bytes[0x11] = 0x0B;        // rts
        bytes[0x13] = 0x09;        // nop, in its delay slot
        var path = Path.Combine(dir, name);
        File.WriteAllBytes(path, bytes);
        return path;
    }

    private static GhidraServerOptions RequireServer()
    {
        var ghidra = Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR");
        var argFile = RepoLayout.ArgFile;
        Prerequisite.Require(
            !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("JAVA_HOME"))
                && !string.IsNullOrEmpty(ghidra) && argFile is not null && File.Exists(argFile),
            "set GHIDRA_INSTALL_DIR + JAVA_HOME and run `server/gradlew writeServerArgs`");
        return new GhidraServerOptions { ArgFile = argFile, GhidraInstallDir = ghidra };
    }

    private static object? Field(object value, string name) =>
        value.GetType().GetProperty(name)?.GetValue(value);

    /// <summary>One program open through the real tools, over temp folders of its own.</summary>
    private sealed class Run : IAsyncDisposable
    {
        public required string Root { get; init; }
        public required string Image { get; init; }
        public required MarkupJournal Journal { get; init; }
        public required SessionManager Sessions { get; init; }
        public required string Id { get; init; }
        public required string Sha { get; init; }

        public static async Task<Run> OpenAsync(string prefix, bool writable, int maxOpen = 2)
        {
            var options = RequireServer();
            var ct = TestContext.Current.CancellationToken;
            var root = Directory.CreateTempSubdirectory(prefix).FullName;
            var image = WriteImage(root, "image.bin");
            var journal = new MarkupJournal(Path.Combine(root, "journal"));
            var sessions = new SessionManager(
                maxOpen, options, new PersistStore(Path.Combine(root, "store")), new DirectoryProgramResolver(Path.GetTempPath()), journal);
            var opened = await ProgramTools.OpenProgram(sessions, journal, image, writable, Sh2, Base, ct: ct);
            return new Run
            {
                Root = root,
                Image = image,
                Journal = journal,
                Sessions = sessions,
                Id = (string)Field(opened, "program_id")!,
                Sha = (string)Field(opened, "sha")!,
            };
        }

        public async ValueTask DisposeAsync()
        {
            await Sessions.DisposeAsync();
            Journal.Dispose();
        }
    }

    [Fact]
    public async Task A_script_on_a_read_only_program_does_not_pin_its_JVM()
    {
        // It cannot be saved, so a dirty flag there can never clear: the JVM stayed for good and the pool
        // answered every later open with "all slots hold unsaved changes", for changes nobody could keep.
        var ct = TestContext.Current.CancellationToken;
        await using var run = await Run.OpenAsync("ghs_loss_readonly_", writable: false, maxOpen: 1);

        await ScriptTools.RunScript(run.Sessions, run.Journal, run.Id, inlineText: "println(\"looked\");", ct: ct);

        var second = WriteImage(run.Root, "second.bin", fill: 0x11);
        var other = await ProgramTools.OpenProgram(run.Sessions, run.Journal, second, languageId: Sh2, baseAddress: Base, ct: ct);
        Assert.NotEqual(run.Id, Field(other, "program_id"));
        Assert.DoesNotContain(run.Sessions.OpenSessions(), s => s.IsDirty);
    }

    [Fact]
    public async Task A_failed_language_fetch_is_not_the_answer_for_the_rest_of_the_process()
    {
        // The failed task itself was the cache, so one missing file at the first call meant list_languages
        // failed until the server restarted, however long ago the cause had gone.
        var options = RequireServer();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_loss_languages_").FullName;
        var argFile = Path.Combine(root, "server.args");
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = new SessionManager(
            1,
            new GhidraServerOptions { ArgFile = argFile, GhidraInstallDir = options.GhidraInstallDir },
            new PersistStore(Path.Combine(root, "store")),
            new DirectoryProgramResolver(Path.GetTempPath()),
            journal);

        await Assert.ThrowsAsync<FileNotFoundException>(() => sessions.LanguagesAsync(ct));

        File.Copy(options.ArgFile!, argFile);
        Assert.Contains(await sessions.LanguagesAsync(ct), l => l.Id == Sh2);
    }

    [Fact]
    public async Task A_caller_leaving_the_first_language_fetch_costs_nobody_else_the_answer()
    {
        // The fetch ran on the first caller's token and every later caller waited on that one task, so a
        // host timing out the first call cancelled every call there would ever be.
        var options = RequireServer();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_loss_languages_left_").FullName;
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = new SessionManager(
            1, options, new PersistStore(Path.Combine(root, "store")), new DirectoryProgramResolver(Path.GetTempPath()), journal);

        using var leaving = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var first = sessions.LanguagesAsync(leaving.Token);
        var second = sessions.LanguagesAsync(ct);
        await leaving.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first);
        Assert.Contains(await second, l => l.Id == Sh2);
    }
}

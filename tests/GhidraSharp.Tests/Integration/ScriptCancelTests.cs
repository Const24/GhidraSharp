namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>What a caller's cancel reaches in a real engine. Only a script that checks its monitor can hear of it.</summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class ScriptCancelTests
{
    private const string Sh2 = "SuperH:BE:32:SH-2";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_script_that_checks_its_monitor_ends_with_its_callers_cancel_and_frees_the_engine()
    {
        await using var run = await Scene.StartAsync();
        var script = run.StartScript();
        await run.WaitUntilScriptRunsAsync();

        await run.Cancel.CancelAsync();
        await Assert.ThrowsAnyAsync<Exception>(() => script);
        var givenUp = run.Server.CallGivenUp;

        // The engine lock came back only if the script ended: it used to run on, with every later call queued behind it.
        using var bound = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        bound.CancelAfter(TimeSpan.FromSeconds(30));
        await run.Server.Client.ListMemoryBlocksAsync(bound.Token);

        Assert.Equal("RunScript", givenUp);
        Assert.Null(run.Server.CallGivenUp);
    }

    [Fact]
    public async Task A_cancelled_script_takes_no_earlier_edit_with_it()
    {
        await using var run = await Scene.StartAsync();
        await run.Server.Client.SetCommentAsync("0", CommentType.Plate, "kept", Ct);
        var script = run.StartScript();
        await run.WaitUntilScriptRunsAsync();

        await run.Cancel.CancelAsync();
        await Assert.ThrowsAnyAsync<Exception>(() => script);
        using var bound = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        bound.CancelAfter(TimeSpan.FromSeconds(30));
        await run.Server.Client.SaveProgramAsync(bound.Token);
        await run.Reopen();

        // An abort of a nested transaction rolls the whole session back at the next save, and that save still reports success.
        Assert.Equal("kept", await run.Server.Client.SetCommentAsync("0", CommentType.Plate, "new", Ct));
    }

    private sealed class Scene(string dir, GhidraServer server, string programName) : IAsyncDisposable
    {
        private string Started => Path.Combine(dir, "started").Replace('\\', '/');

        public GhidraServer Server => server;

        public CancellationTokenSource Cancel { get; } = CancellationTokenSource.CreateLinkedTokenSource(Ct);

        public static async Task<Scene> StartAsync()
        {
            var ghidra = Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR");
            var argFile = RepoLayout.ArgFile;
            Prerequisite.Require(
                !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("JAVA_HOME")) && !string.IsNullOrEmpty(ghidra) && argFile is not null && File.Exists(argFile),
                "set GHIDRA_INSTALL_DIR + JAVA_HOME and run `server/gradlew writeServerArgs`");
            var dir = Directory.CreateTempSubdirectory("ghs_script_cancel_").FullName;
            var image = Path.Combine(dir, "image.bin");
            await File.WriteAllBytesAsync(image, new byte[64], Ct);
            var server = await GhidraServer.StartAsync(new GhidraServerOptions { ArgFile = argFile, GhidraInstallDir = ghidra }, Ct);
            var created = await server.Client.CreateProjectAsync(image, dir, "prog", Sh2, ct: Ct);
            var scene = new Scene(dir, server, created.Name);
            await scene.Reopen();
            return scene;
        }

        public Task<ProgramInfo> Reopen() =>
            server.Client.OpenProgramAsync(programName, projectPath: Path.Combine(dir, "prog.gpr"), writable: true, ct: Ct);

        public Task<ScriptOutput> StartScript()
        {
            var source = Path.Combine(dir, "CheckingScript.java");
            File.WriteAllText(source, $$"""
                import ghidra.app.script.GhidraScript;

                public class CheckingScript extends GhidraScript {
                    @Override
                    public void run() throws Exception {
                        new java.io.File("{{Started}}").createNewFile();
                        while (true) {
                            monitor.checkCancelled();
                            Thread.sleep(100);
                        }
                    }
                }
                """);
            return server.Client.RunScriptAsync(source, null, Cancel.Token);
        }

        public async Task WaitUntilScriptRunsAsync()
        {
            while (!File.Exists(Started))
            {
                await Task.Delay(100, Ct);
            }
        }

        public async ValueTask DisposeAsync()
        {
            Cancel.Dispose();
            await server.DisposeAsync();
        }
    }
}

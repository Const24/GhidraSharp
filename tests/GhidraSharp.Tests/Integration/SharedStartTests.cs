using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// An import or a resume that several calls wait on. A host's tool timeout reaches this server as a cancel, so each
/// test here is one caller's timeout doing something to another caller's call. Holding the store's import lock is
/// what keeps an open waiting for as long as a test needs, with no timing in it.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class SharedStartTests
{
    private const string Sh2 = "SuperH:BE:32:SH-2";
    private static readonly TimeSpan EngineBound = TimeSpan.FromMinutes(3);
    private static readonly TimeSpan ANonEngineWait = TimeSpan.FromSeconds(5);

    private static string WriteImage(string dir, int size = 0x400)
    {
        var bytes = new byte[size];
        for (var i = 1; i < size; i += 2)
        {
            bytes[i] = 0x09;   // nop
        }
        var path = Path.Combine(dir, "image.bin");
        File.WriteAllBytes(path, bytes);
        return path;
    }

    private static (string ArgFile, string Ghidra) RequireServer()
    {
        var ghidra = Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR");
        var argFile = RepoLayout.ArgFile;
        Prerequisite.Require(
            !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("JAVA_HOME"))
                && !string.IsNullOrEmpty(ghidra) && argFile is not null && File.Exists(argFile),
            "set GHIDRA_INSTALL_DIR + JAVA_HOME and run `server/gradlew writeServerArgs`");
        return (argFile!, ghidra!);
    }

    private sealed class Run : IAsyncDisposable
    {
        private readonly MarkupJournal _journal;
        private bool _sessionsDisposed;

        private Run(string root, int imageSize)
        {
            var (argFile, ghidra) = RequireServer();
            Image = WriteImage(root, imageSize);
            Sha = PersistStore.Sha256OfFile(Image);
            Store = new PersistStore(Path.Combine(root, "store"));
            _journal = new MarkupJournal(Path.Combine(root, "journal"));
            Sessions = new SessionManager(
                2,
                new GhidraServerOptions { ArgFile = argFile, GhidraInstallDir = ghidra },
                Store,
                new DirectoryProgramResolver(Path.GetTempPath()),
                _journal);
        }

        public string Image { get; }
        public string Sha { get; }
        public PersistStore Store { get; }
        public SessionManager Sessions { get; }

        public static Run Start(string prefix, int imageSize = 0x400) =>
            new(Directory.CreateTempSubdirectory(prefix).FullName, imageSize);

        // Another server process on the same data folder, as far as the store can tell: sessions of its own.
        public SessionManager AnotherServer()
        {
            var (argFile, ghidra) = RequireServer();
            return new SessionManager(
                2, new GhidraServerOptions { ArgFile = argFile, GhidraInstallDir = ghidra }, Store, new DirectoryProgramResolver(Path.GetTempPath()), _journal);
        }

        public Task<ProgramSession> OpenAsync(CancellationToken ct) =>
            Sessions.OpenAsync(Image, writable: false, new PersistStore.ImportSpec(Sh2, "0x1000", null), ct);

        public Task<IDisposable> HoldImportLockAsync() =>
            Store.AcquireImportLockAsync(Sha, TestContext.Current.CancellationToken);

        public async Task AssertImportLockIsFreeAsync()
        {
            using var patience = new CancellationTokenSource(TimeSpan.FromSeconds(1));
            using var free = await Store.AcquireImportLockAsync(Sha, patience.Token);
        }

        // The project appears as the import begins, long before the JVM has finished with it.
        public async Task WaitUntilTheImportIsUnderWayAsync()
        {
            var ct = TestContext.Current.CancellationToken;
            while (!Store.IsAnalyzed(Sha))
            {
                await Task.Delay(10, ct);
            }
        }

        public async Task DisposeSessionsAsync()
        {
            _sessionsDisposed = true;
            await Sessions.DisposeAsync();
        }

        public async ValueTask DisposeAsync()
        {
            if (!_sessionsDisposed)
            {
                await Sessions.DisposeAsync();
            }
            _journal.Dispose();
        }
    }

    [Fact]
    public async Task A_caller_leaving_does_not_stop_the_import_another_is_waiting_on()
    {
        // The import ran on its first caller's token, so that caller's timeout failed everyone else with a cancel
        // they never asked for, and threw away minutes of analysis.
        var ct = TestContext.Current.CancellationToken;
        await using var run = Run.Start("ghs_start_sibling_");
        var held = await run.HoldImportLockAsync();
        using var firstLeaves = new CancellationTokenSource();

        var first = run.OpenAsync(firstLeaves.Token);
        var second = run.OpenAsync(ct);
        await firstLeaves.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first.WaitAsync(EngineBound, ct));
        held.Dispose();

        var session = await second.WaitAsync(EngineBound, ct);
        Assert.True(session.IsResident);
    }

    [Fact]
    public async Task A_caller_waiting_on_an_import_another_started_can_stop_waiting()
    {
        // A joiner had no token in its wait, so its cancel did nothing, and its call stayed for as long as the import.
        var ct = TestContext.Current.CancellationToken;
        await using var run = Run.Start("ghs_start_joiner_");
        var held = await run.HoldImportLockAsync();
        using var secondLeaves = new CancellationTokenSource();

        var first = run.OpenAsync(ct);
        var second = run.OpenAsync(secondLeaves.Token);
        await secondLeaves.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => second.WaitAsync(ANonEngineWait, ct));

        Assert.False(first.IsCompleted);
        held.Dispose();
        var session = await first.WaitAsync(EngineBound, ct);
        Assert.True(session.IsResident);
    }

    [Fact]
    public async Task A_caller_leaving_does_not_stop_the_resume_another_is_waiting_on()
    {
        // Any call through a suspended program's id can be the first of several, and the first one's cancel took the
        // JVM start from the rest.
        var ct = TestContext.Current.CancellationToken;
        await using var run = Run.Start("ghs_start_resume_");
        var session = await run.OpenAsync(ct);
        session.Server!.Kill();
        using var firstLeaves = new CancellationTokenSource();

        var first = run.Sessions.LeaseAsync(session.ProgramId, firstLeaves.Token);
        var second = run.Sessions.LeaseAsync(session.ProgramId, ct);
        await firstLeaves.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first.WaitAsync(EngineBound, ct));

        using var lease = await second.WaitAsync(EngineBound, ct);
        Assert.True(lease.Session.IsResident);
    }

    [Fact]
    public async Task The_last_caller_leaving_stops_the_import()
    {
        // With nobody left to use it the work would hold a slot and a 1.1 GB JVM, to analyze something a host gave up on.
        var ct = TestContext.Current.CancellationToken;
        await using var run = Run.Start("ghs_start_last_");
        var held = await run.HoldImportLockAsync();
        using var leaves = new CancellationTokenSource();

        var only = run.OpenAsync(leaves.Token);
        await leaves.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => only.WaitAsync(ANonEngineWait, ct));
        held.Dispose();

        // Longer than the lock's retry, so work still after it would hold it by now, and on through a JVM's start.
        await Task.Delay(500, ct);
        await run.AssertImportLockIsFreeAsync();
        Assert.Empty(run.Sessions.OpenSessions());
    }

    [Fact]
    public async Task A_retry_behind_an_import_still_stopping_gets_its_own_and_not_that_ones_cancel()
    {
        // What a host's timeout and an agent's retry look like from here. A JVM busy importing takes up to ten seconds
        // to go, and a call landing in that time must not join the work being stopped and hear its cancel as its own.
        var ct = TestContext.Current.CancellationToken;
        await using var run = Run.Start("ghs_start_retry_", imageSize: 0x40000);
        using var leaves = new CancellationTokenSource();

        var abandoned = run.OpenAsync(leaves.Token);
        await run.WaitUntilTheImportIsUnderWayAsync();
        await leaves.CancelAsync();
        var retry = run.OpenAsync(ct);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => abandoned.WaitAsync(EngineBound, ct));

        var session = await retry.WaitAsync(EngineBound, ct);
        Assert.True(session.IsResident);
    }

    [Fact]
    public async Task A_server_shut_down_during_an_import_leaves_nothing_for_the_next_one_to_wait_on()
    {
        // A caller's cancel returns before the work has stopped, so the shutdown behind it has to wait for that or
        // the process ends with a JVM still holding the project.
        var ct = TestContext.Current.CancellationToken;
        await using var run = Run.Start("ghs_start_shutdown_", imageSize: 0x40000);

        var open = run.OpenAsync(ct);
        await run.WaitUntilTheImportIsUnderWayAsync();
        await run.DisposeSessionsAsync();

        await run.AssertImportLockIsFreeAsync();
        await Assert.ThrowsAnyAsync<Exception>(() => open.WaitAsync(ANonEngineWait, ct));
    }

    [Fact]
    public async Task A_caller_joining_an_import_with_another_base_gets_another_import_and_not_the_first_ones_program()
    {
        // Nothing recorded the first caller's base when the second chose, so the second got a program placed where
        // it had not asked, and every call after that succeeded. Once the first import says where it put the binary,
        // the second caller's base is another program (D123).
        var ct = TestContext.Current.CancellationToken;
        await using var run = Run.Start("ghs_start_placement_");
        var held = await run.HoldImportLockAsync();

        var first = run.OpenAsync(ct);
        var second = run.Sessions.OpenAsync(run.Image, writable: false, new PersistStore.ImportSpec(Sh2, "0x2000", null), ct);
        held.Dispose();

        var mine = await first.WaitAsync(EngineBound, ct);
        var theirs = await second.WaitAsync(EngineBound, ct);
        Assert.True(mine.IsResident);
        Assert.Equal("0x1000", mine.Import?.BaseAddress);
        Assert.StartsWith(mine.ProgramId + "-", theirs.ProgramId, StringComparison.Ordinal);
        Assert.Equal("0x2000", theirs.Import?.BaseAddress);
    }

    [Fact]
    public async Task Two_servers_importing_one_binary_at_two_bases_each_get_the_base_they_stated()
    {
        // Each server chose the first import's key for its own base while the store was empty, and only one of them can
        // make that import: the other, finding it made once it held the lock, has to choose again rather than open it.
        var ct = TestContext.Current.CancellationToken;
        await using var run = Run.Start("ghs_start_two_servers_");
        await using var other = run.AnotherServer();
        var held = await run.HoldImportLockAsync();

        var here = run.OpenAsync(ct);
        var there = other.OpenAsync(run.Image, writable: false, new PersistStore.ImportSpec(Sh2, "0x2000", null), ct);
        held.Dispose();

        var mine = await here.WaitAsync(EngineBound, ct);
        var theirs = await there.WaitAsync(EngineBound, ct);
        Assert.Equal("0x1000", mine.Import?.BaseAddress);
        Assert.Equal("0x2000", theirs.Import?.BaseAddress);
        var ids = new[] { mine.ProgramId, theirs.ProgramId }.Order(StringComparer.Ordinal).ToList();
        Assert.Equal("prog_" + run.Sha[..16], ids[0]);
        Assert.StartsWith(ids[0] + "-", ids[1], StringComparison.Ordinal);
    }
}

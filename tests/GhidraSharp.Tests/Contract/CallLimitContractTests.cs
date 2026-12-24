using Const24.GhidraSharp.Protocol;
using Grpc.Core;

namespace Const24.GhidraSharp.Tests.Contract;

/// <summary>
/// When a limit on unanswered calls kills a server. A kill costs what is unsaved, so being wrong either way is
/// expensive, and these name the two ways: a healthy engine killed, and a stuck one that nothing ever kills.
/// </summary>
public sealed class CallLimitContractTests
{
    private static readonly TimeSpan LongerThanTheKillTakes = TimeSpan.FromSeconds(10);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_queue_of_short_calls_on_a_healthy_engine_is_not_killed()
    {
        // Each call's wait behind the others counted against it, so calls that each took a fraction of the
        // limit killed the JVM, and its unsaved work, once enough of them arrived together.
        await using var run = await Watched.StartAsync(TimeSpan.FromSeconds(2), new OneLockEngine { CallTakes = TimeSpan.FromMilliseconds(300) });

        await Task.WhenAll(Enumerable.Range(0, 12).Select(_ => run.Client.ListMemoryBlocksAsync(Ct)));

        Assert.False(run.Killed.IsCompleted);
    }

    [Fact]
    public async Task A_call_given_up_on_is_named_until_the_engine_answers_again()
    {
        // Canceling looks like the end of a call and is only the end of the wait, so without this the next
        // call just hangs behind it with nothing to say why.
        await using var run = await Watched.StartAsync(TimeSpan.FromHours(1), new OneLockEngine { Stuck = true });
        using var giveUp = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        giveUp.CancelAfter(TimeSpan.FromMilliseconds(300));

        await Assert.ThrowsAnyAsync<Exception>(() => run.Client.ListMemoryBlocksAsync(giveUp.Token));
        Assert.Equal("ListMemoryBlocks", run.Watch.GivenUp);

        run.Engine.Unstick();
        await run.Client.ListMemoryBlocksAsync(Ct);
        Assert.Null(run.Watch.GivenUp);
    }

    [Fact]
    public async Task A_stuck_engine_is_killed_though_every_caller_gives_up_before_the_limit()
    {
        // A cancel ended the count and the retry started from zero, so under a host whose own timeout is
        // shorter than the limit the JVM stayed frozen for good, whatever the limit said.
        await using var run = await Watched.StartAsync(TimeSpan.FromSeconds(1), new OneLockEngine { Stuck = true });

        for (var attempt = 0; attempt < 30 && !run.Killed.IsCompleted; attempt++)
        {
            using var host = CancellationTokenSource.CreateLinkedTokenSource(Ct);
            host.CancelAfter(TimeSpan.FromMilliseconds(300));
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => run.Client.ListMemoryBlocksAsync(host.Token));
        }

        Assert.True(run.Killed.IsCompleted);
    }

    // Nothing was counted while a script ran, because a call behind one is only waiting for it. This script is
    // behind the stuck call, can never finish, and the count stood still for good. Asking which call holds the
    // engine must not become a way to hold off the kill either: a frozen JVM cannot say a script holds it.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_stuck_call_is_killed_though_a_script_waits_behind_it(bool frozen)
    {
        await using var run = await Watched.StartAsync(TimeSpan.FromSeconds(1), new OneLockEngine { Stuck = true, Frozen = frozen });

        var stuck = run.Client.ListMemoryBlocksAsync(Ct);
        await Task.Delay(100, Ct);
        var script = run.Client.RunScriptAsync("behind.java", ct: Ct);

        try
        {
            await run.Killed.WaitAsync(LongerThanTheKillTakes, Ct);
        }
        finally
        {
            run.Engine.Unstick();
            await stuck;
            await script;
        }
    }

    [Fact]
    public async Task A_read_a_script_overtook_is_not_killed_for_how_long_the_script_takes()
    {
        // The read stands first in line and is no script, so the count ran through the script behind which it waits,
        // and a script past the limit took the JVM and everything unsaved, with nothing wrong.
        await using var run = await Watched.StartAsync(
            TimeSpan.FromSeconds(1),
            new OneLockEngine { ReadLosesTheRaceBy = TimeSpan.FromMilliseconds(300), ScriptTakes = TimeSpan.FromSeconds(4) });

        var overtaken = run.Client.ListMemoryBlocksAsync(Ct);
        await Task.Delay(100, Ct);
        var script = run.Client.RunScriptAsync("long.java", ct: Ct);
        await Task.WhenAll(overtaken, script);

        Assert.False(run.Killed.IsCompleted);
    }

    [Fact]
    public async Task A_script_its_caller_left_can_still_be_ended_by_the_limit()
    {
        // The limit is the way out of a script that never ends, so asking about a script nobody waits on would switch it off.
        await using var run = await Watched.StartAsync(TimeSpan.FromSeconds(1), new OneLockEngine { ScriptNeverEnds = true });
        using var leaves = CancellationTokenSource.CreateLinkedTokenSource(Ct);

        var script = run.Client.RunScriptAsync("endless.java", ct: leaves.Token);
        // A cancel before the call reaches the engine leaves no script to end, and a loaded machine can take longer
        // than any fixed wait to deliver it.
        await run.Engine.ScriptStarted.WaitAsync(LongerThanTheKillTakes, Ct);
        await leaves.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => script);
        var read = run.Client.ListMemoryBlocksAsync(Ct);

        try
        {
            await run.Killed.WaitAsync(LongerThanTheKillTakes, Ct);
        }
        finally
        {
            run.Engine.Unstick();
            await read;
        }
    }

    [Fact]
    public async Task A_reply_while_the_watch_asks_calls_off_the_kill()
    {
        // The false it hears was true when the engine said it, and by then the engine has moved on. The engine orders
        // the steps itself, as fixed waits did not on a loaded machine: the read holds the lock before the script is
        // sent, and ends when the watch's question arrives, well before its answer leaves.
        await using var run = await Watched.StartAsync(
            TimeSpan.FromSeconds(1),
            new OneLockEngine { ReadEndsWhenAsked = true, PingTakes = TimeSpan.FromSeconds(2) });

        var read = run.Client.ListMemoryBlocksAsync(Ct);
        await run.Engine.ReadHoldsTheLock.WaitAsync(LongerThanTheKillTakes, Ct);
        var script = run.Client.RunScriptAsync("behind.java", ct: Ct);
        await Task.WhenAll(read, script);
        await run.Engine.PingAnswered.WaitAsync(LongerThanTheKillTakes, Ct);
        // What is left is the watch reading that answer, and a kill it decided on then would have landed by now.
        await Task.Delay(TimeSpan.FromSeconds(1), Ct);

        Assert.False(run.Killed.IsCompleted);
    }

    [Fact]
    public async Task An_engine_nobody_is_asking_is_not_killed()
    {
        // The call a caller gave up on may have ended the moment after, and nothing says so. Counting it with
        // nobody waiting would kill an idle JVM holding hours of unsaved work.
        await using var run = await Watched.StartAsync(TimeSpan.FromSeconds(1), new OneLockEngine { Stuck = true });
        using (var host = CancellationTokenSource.CreateLinkedTokenSource(Ct))
        {
            host.CancelAfter(TimeSpan.FromMilliseconds(100));
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => run.Client.ListMemoryBlocksAsync(host.Token));
        }

        await Task.Delay(TimeSpan.FromSeconds(3), Ct);

        Assert.False(run.Killed.IsCompleted);
    }

    [Fact]
    public async Task A_reply_off_the_engine_lock_says_nothing_about_the_engine()
    {
        // A save pings first, so with any reply restarting the count, retried saves would hold off the kill for
        // good behind a call that had the engine stuck.
        await using var run = await Watched.StartAsync(TimeSpan.FromSeconds(1), new OneLockEngine { Stuck = true });
        var stuck = run.Client.ListMemoryBlocksAsync(Ct);

        for (var ping = 0; ping < 200 && !run.Killed.IsCompleted; ping++)
        {
            await run.Client.PingAsync(Ct);
            await Task.Delay(50, Ct);
        }

        Assert.True(run.Killed.IsCompleted);
        run.Engine.Unstick();
        await stuck;
    }

    // The stream that holds a pass stays open for as long as its holder thinks, and counted as a call that waits it had a
    // healthy JVM killed, with everything unsaved. What the pass's own caller asks counts as any call does.
    [Fact]
    public async Task A_pass_held_open_is_no_call_that_waits_and_a_stuck_call_inside_it_is_killed()
    {
        await using var run = await Watched.StartAsync(TimeSpan.FromSeconds(1), new OneLockEngine { Stuck = true });
        await using var pass = await run.Client.BeginPassAsync(Ct);

        await Task.Delay(TimeSpan.FromSeconds(3), Ct);
        Assert.False(run.Killed.IsCompleted);

        var stuck = pass.Client.ListMemoryBlocksAsync(Ct);
        try
        {
            Assert.Contains("with 'ListMemoryBlocks' waiting", await run.Killed.WaitAsync(LongerThanTheKillTakes, Ct), StringComparison.Ordinal);
        }
        finally
        {
            run.Engine.Unstick();
            await stuck;
        }
    }

    /// <summary>A client watched over the wire, with a kill that only records its reason.</summary>
    private sealed class Watched(OneLockEngine engine, FakeServer server, ServerCallWatch watch, GhidraClient client, Task<string> killed) : IAsyncDisposable
    {
        public OneLockEngine Engine => engine;

        public ServerCallWatch Watch => watch;

        public GhidraClient Client => client;

        public Task<string> Killed => killed;

        public static async Task<Watched> StartAsync(TimeSpan limit, OneLockEngine engine)
        {
            var killed = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            var server = await FakeServer.StartAsync(engine);
            var watch = new ServerCallWatch(reason => killed.TrySetResult(reason), (failure, _) => Task.FromResult<Exception>(failure), limit);
            var client = GhidraClient.ConnectWatched(server.Url, watch);
            // A watched client is a started server's, and a start has pinged before the first call: the engine answers
            // that one at once, so the Pings it counts and delays are the watch's.
            await client.PingAsync(TestContext.Current.CancellationToken);
            return new Watched(engine, server, watch, client, killed.Task);
        }

        public async ValueTask DisposeAsync()
        {
            engine.Unstick();
            watch.Dispose();
            await client.DisposeAsync();
            await server.DisposeAsync();
            engine.Dispose();
        }
    }

    /// <summary>What matters of the JVM's engine here: one lock for every call but Ping, and no ear for a cancel.</summary>
    private sealed class OneLockEngine : CurrentWireFake, IDisposable
    {
        private readonly SemaphoreSlim _lock = new(1, 1);
        private readonly TaskCompletionSource _unstuck = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _scriptStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _readHoldsTheLock = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _asked = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _pingAnswered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private volatile bool _scriptRunning;
        private int _startAsked;

        /// <summary>Done once a script holds the lock.</summary>
        public Task ScriptStarted => _scriptStarted.Task;

        /// <summary>Done once a read holds the lock.</summary>
        public Task ReadHoldsTheLock => _readHoldsTheLock.Task;

        /// <summary>Done once a Ping has been answered.</summary>
        public Task PingAnswered => _pingAnswered.Task;

        public void Dispose() => _lock.Dispose();

        public TimeSpan CallTakes { get; init; }

        public bool Stuck { get; init; }

        /// <summary>A read holds the lock until a Ping arrives.</summary>
        public bool ReadEndsWhenAsked { get; init; }

        public bool Frozen { get; init; }

        public bool ScriptNeverEnds { get; init; }

        public TimeSpan ScriptTakes { get; init; }

        public TimeSpan ReadLosesTheRaceBy { get; init; }

        public TimeSpan PingTakes { get; init; }

        public void Unstick() => _unstuck.TrySetResult();

        public override async Task<PingReply> Ping(PingRequest request, ServerCallContext context)
        {
            if (Interlocked.Exchange(ref _startAsked, 1) == 0)
            {
                return new PingReply { Message = "pong", WireRevision = GhidraClient.WireRevision };
            }
            if (Frozen)
            {
                await _unstuck.Task;
            }
            var scriptRunning = _scriptRunning;
            _asked.TrySetResult();
            await Task.Delay(PingTakes, CancellationToken.None);
            _pingAnswered.TrySetResult();
            return new PingReply { Message = "pong", ScriptRunning = scriptRunning, WireRevision = GhidraClient.WireRevision };
        }

        public override async Task<ListMemoryBlocksReply> ListMemoryBlocks(ListMemoryBlocksRequest request, ServerCallContext context)
        {
            await Task.Delay(ReadLosesTheRaceBy, CancellationToken.None);
            await _lock.WaitAsync(CancellationToken.None);
            try
            {
                _readHoldsTheLock.TrySetResult();
                await (Stuck ? _unstuck.Task : ReadEndsWhenAsked ? _asked.Task : Task.Delay(CallTakes, CancellationToken.None));
                return new ListMemoryBlocksReply { Success = true };
            }
            finally
            {
                _lock.Release();
            }
        }

        public override async Task<RunScriptReply> RunScript(RunScriptRequest request, ServerCallContext context)
        {
            await _lock.WaitAsync(CancellationToken.None);
            _scriptRunning = true;
            _scriptStarted.TrySetResult();
            try
            {
                await (ScriptNeverEnds ? _unstuck.Task : Task.Delay(ScriptTakes, CancellationToken.None));
                return new RunScriptReply { Success = true };
            }
            finally
            {
                _scriptRunning = false;
                _lock.Release();
            }
        }
    }
}

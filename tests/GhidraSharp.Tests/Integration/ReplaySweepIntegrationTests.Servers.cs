using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using Const24.GhidraSharp.Mcp.Session;
using Grpc.Core;

namespace Const24.GhidraSharp.Tests.Integration;

// The servers a take's two halves run on, cold or kept, and what the harness checks of them: (c) at each half's end, (d)
// between rows and at the live-to-rebuild boundary, and (i) a take that hears nothing from its engine for StallLimit.
public sealed partial class ReplaySweepIntegrationTests
{
    private const string ServersVariable = "GHIDRASHARP_REPLAY_SWEEP_SERVERS";
    private const string KeptServers = "kept";
    private const string TwinRole = "twin";
    private const string CanaryRole = "canary";
    private const string RetakeRole = "retake";
    private const string HistoryRole = "history";

    // The servers the whole sweep serves its rows from, by its switch's value: kept where it is unset or empty, the sweep of
    // record by the maintainer's word (D260), and cold where it says so. Any other value fails the run before a JVM starts.
    private static string ServersOf(string? value)
    {
        Assert.True(value is null or "" or ColdServers or KeptServers, $"{ServersVariable} takes {ColdServers} or {KeptServers}, not '{value}'");
        return value == ColdServers ? ColdServers : KeptServers;
    }

    // The canary pair a fresh kept pair takes first, and the one taken again before a planned recycle.
    private static readonly string[] CanaryPair = ["R8 T0 I8", "T0"];
    private const string Canary = "T0";

    private const string OrderSeedVariable = "GHIDRASHARP_REPLAY_SWEEP_ORDER_SEED";

    // A kept JVM's heap ceiling, its pair's recycle by rows, and the peak private bytes of a cold take's JVM, which a pair's
    // memory bound leaves room for: each stated with its measurement in D232.
    private const int KeptHeapMb = 2048;
    private const int RecycleEvery = 150;
    private const int TwinPeakMb = 1024;

    private static readonly TimeSpan StallLimit = TimeSpan.FromSeconds(300);
    private static readonly TimeSpan CloseLimit = TimeSpan.FromSeconds(300);
    private static readonly TimeSpan PingLimit = TimeSpan.FromSeconds(30);

    // Every JVM a run holds now, kept pairs and the JVMs of cold takes, by process: what the memory line sums.
    private static readonly ConcurrentDictionary<int, Func<long>> Held = new();

    private static long HeldBytes() => Held.Values.Sum(bytes => bytes());

    private static long PrivateBytesOf(int processId)
    {
        try
        {
            using var process = Process.GetProcessById(processId);
            return process.HasExited ? 0 : process.PrivateMemorySize64;
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException)
        {
            return 0;
        }
    }

    private static string Mb(long bytes) => (bytes / (1024 * 1024)).ToString(CultureInfo.InvariantCulture);

    /// <summary>A check of the harness found a take's JVM or session not as the row needs it: the row is an error row.</summary>
    private sealed class JvmCheckException(string message, Exception? inner = null) : Exception(message, inner);

    /// <summary>A take heard nothing from its engine for <see cref="StallLimit"/>, and its JVMs were killed (i).</summary>
    private sealed class StalledTakeException(string message, Exception? inner = null) : Exception(message, inner);

    // (c2) A call the transport did not answer: ExplainAsync gives it with the transport's RpcException inside, where an
    // engine's refusal carries none. It is never a refused call or an address keyed to itself.
    private static bool Transport(Exception? e) => e is not null && (e.InnerException is RpcException || Transport(e.InnerException));

    private static bool Refused(Exception e) => e is not GhidraServerDiedException && !Transport(e);

    /// <summary>What a guard's test does to a take, at the points it passes and by the limit it stalls at; nothing, in a sweep.</summary>
    private sealed class Faults
    {
        public static readonly Faults None = new();

        public TimeSpan StallAfter { get; init; } = StallLimit;

        public Func<int, PlacedBench, Task>? BeforeCall { get; init; }

        public Func<int, PlacedBench, Task>? AfterCall { get; init; }

        public Func<PlacedBench, Task>? BeforeRebuild { get; init; }

        /// <summary>Once the boundary's check has passed, before the store entry goes.</summary>
        public Func<PlacedBench, Task>? AfterBoundary { get; init; }

        public Func<PlacedBench, Task>? RebuildEnding { get; init; }
    }

    /// <summary>
    /// Where a take's two halves run, the live one that takes the calls and replays them on the program they were taken
    /// on and the rebuild one that opens the store again, and the checks at each half's end. PlacedBench calls
    /// <see cref="Options"/> for each session manager it makes, the live half's first.
    /// </summary>
    private abstract class Halves
    {
        private readonly GhidraServer?[] _openedOn = new GhidraServer?[2];
        private readonly long[] _ownBytes = new long[2];
        private long _heldPeak;
        private int _made;
        private int _open = -1;

        public abstract string Servers { get; }

        public abstract string Pair { get; }

        public virtual int IndexOnPair => 0;

        protected int?[] Jvms { get; } = new int?[2];

        public GhidraServerOptions Options() => OptionsFor(Math.Min(_made++, 1));

        protected abstract GhidraServerOptions OptionsFor(int half);

        /// <summary>The memory line's words: the sum the run held at this take's half ends, and each half's own JVM.</summary>
        public string Memory => $"held {Mb(_heldPeak)} MB\tlive {Mb(_ownBytes[0])} MB\trebuild {Mb(_ownBytes[1])} MB";

        public void Opened(PlacedBench bench)
        {
            _open = Math.Min(_made - 1, 1);
            var server = SessionOf(bench)?.Server;
            _openedOn[_open] = server;
            OpenedOn(_open, server);
        }

        protected abstract void OpenedOn(int half, GhidraServer? server);

        protected abstract int? JvmProcessOf(int half);

        protected virtual Task<string?> HalfJvmProblemAsync(int half, GhidraServer server) => Task.FromResult<string?>(null);

        /// <summary>
        /// (c) At a half's end, and where it failed, before its sessions go: the session saw no JVM death and no resume,
        /// its server is the one the half opened on, and it lives and answers Ping. Else the row is an error row, and a
        /// failure the half met is inside the error.
        /// </summary>
        public async Task EndAsync(PlacedBench bench, Exception? failed = null)
        {
            if (_open < 0)
            {
                return;
            }
            var half = _open;
            _open = -1;
            var problems = new List<string>();
            var session = SessionOf(bench);
            if (session is null)
            {
                problems.Add("its session is gone");
            }
            else
            {
                if (session.JvmDeaths > 0)
                {
                    problems.Add($"its session saw {session.JvmDeaths} JVM death(s)");
                }
                if (session.ResumeCount > 0)
                {
                    problems.Add($"its session was given a new JVM {session.ResumeCount} time(s)");
                }
                var server = session.Server;
                if (server is null || !ReferenceEquals(server, _openedOn[half]))
                {
                    problems.Add("its server is not the one the half opened on");
                }
                if (server is null || server.HasExited)
                {
                    problems.Add("its server has exited");
                }
                else
                {
                    if (await HalfJvmProblemAsync(half, server) is { } jvm)
                    {
                        problems.Add(jvm);
                    }
                    if (!await AnswersPingAsync(server.Client))
                    {
                        problems.Add("its server does not answer Ping");
                    }
                }
            }
            if (JvmProcessOf(half) is { } process)
            {
                _ownBytes[half] = PrivateBytesOf(process);
            }
            _heldPeak = Math.Max(_heldPeak, HeldBytes());
            Ended(half);
            if (problems.Count > 0)
            {
                throw new JvmCheckException($"The {(half == 0 ? "live" : "rebuild")} half's JVM check: {string.Join("; ", problems)}", failed);
            }
        }

        protected virtual void Ended(int half)
        {
        }

        /// <summary>(d) at the live-to-rebuild boundary, once the live half's sessions are gone and before the store goes.</summary>
        public virtual Task ReleasedAsync() => Task.CompletedTask;

        /// <summary>(i) Kills the JVMs a stalled take is waiting on.</summary>
        public abstract Task KillAsync(PlacedBench bench);

        /// <summary>The harness is about to dispose the bench.</summary>
        public virtual void Release()
        {
        }

        protected static ProgramSession? SessionOf(PlacedBench bench) =>
            bench.ProgramId.Length == 0 ? null : bench.Sessions.OpenSessions().FirstOrDefault(session => session.ProgramId == bench.ProgramId);

        // Asked again until it answers or PingLimit runs out: a channel the transport broke a moment ago is still
        // reconnecting, and a dead JVM answers none of them.
        protected static async Task<bool> AnswersPingAsync(GhidraClient client)
        {
            var clock = Stopwatch.StartNew();
            while (true)
            {
                try
                {
                    using var bound = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                    await client.PingAsync(bound.Token);
                    return true;
                }
                catch (Exception e) when (e is GhidraException or RpcException or OperationCanceledException)
                {
                    if (clock.Elapsed > PingLimit)
                    {
                        return false;
                    }
                    await Task.Delay(500);
                }
            }
        }
    }

    /// <summary>Each half on a JVM of its own, started by its session manager and gone with it, as the sweep always ran.</summary>
    private sealed class ColdHalves(Func<GhidraServerOptions>? options = null) : Halves
    {
        public override string Servers => ColdServers;

        public override string Pair => $"live {Jvms[0]}, rebuild {Jvms[1]}";

        protected override GhidraServerOptions OptionsFor(int half) => (options ?? TestEngine.Real)();

        protected override void OpenedOn(int half, GhidraServer? server)
        {
            Jvms[half] = server?.ProcessId;
            if (server is not null)
            {
                Held[server.ProcessId] = () => PrivateBytesOf(server.ProcessId);
            }
        }

        protected override int? JvmProcessOf(int half) => Jvms[half];

        protected override void Ended(int half)
        {
            if (Jvms[half] is { } process)
            {
                Held.TryRemove(process, out _);
            }
        }

        public override void Release()
        {
            foreach (var process in Jvms.OfType<int>())
            {
                Held.TryRemove(process, out _);
            }
        }

        // Its session manager's end cancels an open under way and kills every server it started; the bench's own end joins it.
        public override Task KillAsync(PlacedBench bench) => bench.EndSessionsAsync();
    }

    /// <summary>A bench's two kept JVMs, one for the live laps and one for the rebuild laps, and how many takes they served.</summary>
    private abstract class Pair : IAsyncDisposable
    {
        public abstract string Name { get; }

        public int Takes { get; set; }

        public int Rows { get; set; }

        public abstract long PrivateBytes { get; }

        /// <summary>(d) between rows: both JVMs live, answer Ping and hold no program. The problem, or <c>null</c>.</summary>
        public abstract Task<string?> ReadyAsync();

        /// <summary>The halves of the next take on the pair, at its next index.</summary>
        public abstract Halves Next();

        public abstract ValueTask DisposeAsync();
    }

    private sealed class KeptPair(KeptJvm live, KeptJvm rebuild) : Pair
    {
        public KeptJvm Live { get; } = live;

        public KeptJvm Rebuild { get; } = rebuild;

        public override string Name => $"live {Live.ProcessId}, rebuild {Rebuild.ProcessId}";

        public override long PrivateBytes => Live.PrivateBytes + Rebuild.PrivateBytes;

        /// <summary>Both JVMs at once, over a real engine's options with the heap a kept JVM takes.</summary>
        public static async Task<KeptPair> StartAsync(int? heapMb, string? launchDirectory = null)
        {
            var engine = TestEngine.Real();
            var options = new GhidraServerOptions
            {
                ArgFile = engine.ArgFile,
                GhidraInstallDir = engine.GhidraInstallDir,
                JvmMaxHeapMb = heapMb ?? engine.JvmMaxHeapMb,
                LaunchDirectory = launchDirectory,
            };
            var started = new[] { KeptJvm.StartAsync(options, Ct), KeptJvm.StartAsync(options, Ct) };
            try
            {
                await Task.WhenAll(started);
            }
            catch
            {
                foreach (var jvm in started.Where(start => start.IsCompletedSuccessfully))
                {
                    await jvm.Result.DisposeAsync();
                }
                throw;
            }
            var pair = new KeptPair(started[0].Result, started[1].Result);
            pair.Live.LaunchDirectory = pair.Rebuild.LaunchDirectory = launchDirectory;
            foreach (var jvm in new[] { pair.Live, pair.Rebuild })
            {
                Held[jvm.ProcessId] = () => jvm.PrivateBytes;
            }
            return pair;
        }

        public override async Task<string?> ReadyAsync()
        {
            var checks = await Task.WhenAll(Live.ReadyAsync(CloseLimit), Rebuild.ReadyAsync(CloseLimit));
            return checks.Select(check => check.Problem).OfType<string>().FirstOrDefault();
        }

        public override Halves Next() => new KeptHalves(this, ++Takes);

        public override async ValueTask DisposeAsync()
        {
            foreach (var jvm in new[] { Live, Rebuild })
            {
                Held.TryRemove(jvm.ProcessId, out _);
                await jvm.DisposeAsync();
            }
        }
    }

    /// <summary>Each half on its pair's JVM, reached through a stand-in of its own.</summary>
    private sealed class KeptHalves(KeptPair pair, int index) : Halves
    {
        private readonly StandIn?[] _leases = new StandIn?[2];

        public override string Servers => KeptServers;

        public override string Pair => pair.Name;

        public override int IndexOnPair => index;

        public KeptPair Of => pair;

        /// <summary>A test's own stand-in for a half, in place of a lease that names the half's JVM once.</summary>
        public Func<int, KeptJvm, StandIn>? Lease { get; init; }

        private KeptJvm JvmOf(int half) => half == 0 ? pair.Live : pair.Rebuild;

        /// <summary>How long the boundary's close took, past a second: a close that overran, waited for.</summary>
        public TimeSpan? BoundaryWait { get; private set; }

        protected override GhidraServerOptions OptionsFor(int half)
        {
            var lease = Lease?.Invoke(half, JvmOf(half)) ?? JvmOf(half).Lease();
            _leases[half] = lease;
            return lease.Options;
        }

        protected override void OpenedOn(int half, GhidraServer? server)
        {
            Jvms[half] = JvmOf(half).ProcessId;
            if (server is not null)
            {
                _leases[half]?.Bind(server);
            }
        }

        protected override int? JvmProcessOf(int half) => JvmOf(half).ProcessId;

        protected override async Task<string?> HalfJvmProblemAsync(int half, GhidraServer server)
        {
            var jvm = JvmOf(half);
            return server.Port != jvm.Port ? $"its server's port {server.Port} is not its JVM's {jvm.Port}"
                : jvm.HasExited ? $"its JVM {jvm.ProcessId} has exited"
                : !await AnswersPingAsync(jvm.Server.Client) ? $"its JVM {jvm.ProcessId} does not answer Ping"
                : null;
        }

        // The half's checks are done and its sessions go next: its stand-in's exit is theirs.
        protected override void Ended(int half) => _leases[half]?.Release();

        public override async Task ReleasedAsync()
        {
            var (problem, waited) = await pair.Live.ReadyAsync(CloseLimit);
            if (waited > TimeSpan.FromSeconds(1))
            {
                BoundaryWait = waited;
            }
            if (problem is not null)
            {
                throw new JvmCheckException($"The live-to-rebuild boundary: {problem}");
            }
        }

        public override Task KillAsync(PlacedBench bench)
        {
            pair.Live.KillFor("a take on it stalled");
            pair.Rebuild.KillFor("a take on it stalled");
            return Task.CompletedTask;
        }

        public override void Release()
        {
            foreach (var lease in _leases)
            {
                lease?.Release();
            }
        }
    }

    /// <summary>(i) Fires once a take has gone its limit, <see cref="StallLimit"/> in a sweep, with no phase answered, and kills its JVMs.</summary>
    private sealed class Watchdog : IDisposable
    {
        private readonly CancellationTokenSource _stop = new();
        private readonly Stopwatch _sinceBeat = Stopwatch.StartNew();

        public Watchdog(TimeSpan limit, Func<Task> kill)
        {
            _ = Task.Run(async () =>
            {
                try
                {
                    while (!_stop.IsCancellationRequested)
                    {
                        await Task.Delay(TimeSpan.FromSeconds(1), _stop.Token);
                        if (_sinceBeat.Elapsed > limit)
                        {
                            Fired = true;
                            await kill();
                            return;
                        }
                    }
                }
                catch (OperationCanceledException)
                {
                }
            });
        }

        public bool Fired { get; private set; }

        // Each phase of a take is engine calls the engine answered: an open, a call, a block of reads and replays.
        public void Beat() => _sinceBeat.Restart();

        public void Dispose()
        {
            _stop.Cancel();
            _stop.Dispose();
        }
    }

    /// <summary>How a run's kept benches are kept: the pairs' heap, when one is recycled, and its order of takes.</summary>
    private sealed record KeptRules(int RecycleEvery, long PairBound, Func<Task<Pair>> StartPair);

    // A kept run's twins, chosen by membership and not by tier, which a list run gives every row as 'list': every named
    // row, every regression row, every letter alone, and 3% of the others drawn by the order seed.
    private static List<string> Twinned(IReadOnlyList<string> rows, int orderSeed)
    {
        var regressions = Listed(File.ReadAllLines(Path.Combine(RepoLayout.Root!, "tests", "GhidraSharp.Tests", "Integration", "ReplaySweepRegressions.txt")))
            .ToHashSet(StringComparer.Ordinal);
        bool Member(string sequence) => Named.Contains(sequence) || regressions.Contains(sequence) || (Calls(sequence) is [var letter] && Alphabet.Any(step => step.Name == letter));
        var others = rows.Where(row => !Member(row)).Distinct(StringComparer.Ordinal).ToList();
        new Random(orderSeed).Shuffle(System.Runtime.InteropServices.CollectionsMarshal.AsSpan(others));
        var drawn = others.Take((int)Math.Ceiling(others.Count * 0.03)).ToHashSet(StringComparer.Ordinal);
        return [.. rows.Distinct(StringComparer.Ordinal).Where(row => Member(row) || drawn.Contains(row))];
    }

    // A twin's or a canary's record against the record it stands beside, by G3's rulings where the row has one and by
    // digest where it has none: the paths that differ, unruled.
    private static List<string> Unruled(string sequence, System.Text.Json.Nodes.JsonObject row, System.Text.Json.Nodes.JsonObject beside, IReadOnlyList<Ruling> rulings)
    {
        if (!rulings.Any(ruling => ruling.Sequence == sequence) && Digest(row) == Digest(beside))
        {
            return [];
        }
        return [.. Differences(Judged(row), Judged(beside), "")
            .Where(difference => !rulings.Any(ruling => ruling.Sequence == sequence && ruling.Field == FieldOf(difference.Path)))
            .Select(difference => difference.Path)];
    }
}

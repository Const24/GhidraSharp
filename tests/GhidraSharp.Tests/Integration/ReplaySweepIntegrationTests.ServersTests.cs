using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace Const24.GhidraSharp.Tests.Integration;

// The guards of the servers a take runs on, each named for the fix of D232 it holds: the stand-in's lease (a), a JVM and
// its stand-in ending together (b), the checks at a half's end (c) and of a call the transport did not answer (c2), the
// checks between rows and at the boundary (d), the recycle (e), the canaries and twins (f), the order (g) and the stall
// (i). A test that starts a JVM runs with GHIDRASHARP_REPLAY_SWEEP, as the sweep does; one that starts none runs always.
public sealed partial class ReplaySweepIntegrationTests
{
    private const string TheGuards = "The kept servers' guards";

    // a-lease
    [Fact]
    public async Task A_stand_in_names_its_JVM_once_and_refuses_a_second_start()
    {
        await using var engine = await FakeServer.StartAsync(new PingOnly());
        var standIn = StandIn.Write(Path.Combine(Directory.CreateTempSubdirectory("ghs_stand_in_").FullName, "lease"), [new Uri(engine.Url).Port], jvm: null);

        await using (var first = await GhidraServer.StartAsync(standIn.Options, Ct))
        {
            Assert.Equal(new Uri(engine.Url).Port, first.Port);
        }
        var second = await Assert.ThrowsAsync<InvalidOperationException>(() => GhidraServer.StartAsync(standIn.Options, Ct));

        Assert.Contains("exited with code 3 before listening", second.Message, StringComparison.Ordinal);
        Assert.Equal(1, standIn.Uses);
    }

    // b-jvm-ends-standin
    [Fact]
    public async Task A_kept_JVM_that_dies_takes_its_stand_in_with_it()
    {
        Prerequisite.OptIn(SweepVariable, TheGuards);
        await using var jvm = await KeptJvm.StartAsync(KeptOptions(), Ct);
        var lease = jvm.Lease();
        await using var started = await GhidraServer.StartAsync(lease.Options, Ct);
        lease.Bind(started);

        jvm.KillFor("the test");

        Assert.True(await Within(TimeSpan.FromSeconds(15), () => started.HasExited), "the stand-in outlived its JVM");
    }

    // b-standin-ends-jvm
    [Fact]
    public async Task A_stand_in_that_exits_outside_a_harness_dispose_takes_its_JVM_with_it()
    {
        Prerequisite.OptIn(SweepVariable, TheGuards);
        await using var jvm = await KeptJvm.StartAsync(KeptOptions(), Ct);
        var lease = jvm.Lease();
        await using var started = await GhidraServer.StartAsync(lease.Options, Ct);
        lease.Bind(started);

        started.Kill();

        Assert.True(await Within(TimeSpan.FromSeconds(15), () => jvm.HasExited), "the JVM outlived its stand-in");
        Assert.Equal("its stand-in exited outside a harness dispose", jvm.KilledFor);
    }

    // c-exit-late: the live JVM dies before the first call and its stand-in 7 s later; the call then heals the session onto
    // a JVM the stand-in's second start names. Without (c) the live half goes on there, and the boundary's check, which finds
    // the pair's live JVM dead, errs the row instead: the message is what tells (c) from (d) here.
    [Fact]
    public async Task A_kept_half_whose_launcher_outlives_its_JVM_and_heals_is_an_error_row()
    {
        Prerequisite.OptIn(SweepVariable, TheGuards);
        await using var pair = await KeptPair.StartAsync(KeptHeapMb);
        await using var spare = await KeptJvm.StartAsync(KeptOptions(), Ct);
        pair.Live.StandInsOutlive = TimeSpan.FromSeconds(7);
        var halves = new KeptHalves(pair, 1) { Lease = (half, jvm) => half == 0 ? jvm.Lease(jvm.Port, spare.Port) : jvm.Lease() };
        var faults = new Faults
        {
            BeforeCall = async (call, _) =>
            {
                if (call == 0)
                {
                    pair.Live.KillFor("the test");
                    await Task.Delay(TimeSpan.FromSeconds(10), Ct);
                }
            },
        };

        var error = await Assert.ThrowsAsync<JvmCheckException>(() => TakeAndReplayAsync("R8 T0", halves: halves, faults: faults));

        Assert.StartsWith("The live half's JVM check:", error.Message, StringComparison.Ordinal);
        Assert.Contains("was given a new JVM 1 time(s)", error.Message, StringComparison.Ordinal);
    }

    // c-exit-late-cold: java halts before the first call, and the launcher around it exits 7 s later.
    [Fact]
    public async Task A_cold_half_whose_launcher_outlives_its_JVM_and_heals_is_an_error_row()
    {
        Prerequisite.OptIn(SweepVariable, TheGuards);
        var halves = new ColdHalves(() => Wrapped(Launcher.ExitsLate));
        var faults = new Faults
        {
            BeforeCall = async (call, bench) =>
            {
                if (call == 0)
                {
                    await HaltSoonAsync(bench);
                    await Task.Delay(TimeSpan.FromSeconds(11), Ct);
                }
            },
        };

        var error = await Assert.ThrowsAsync<JvmCheckException>(() => TakeAndReplayAsync("R8 T0", halves: halves, faults: faults));

        Assert.StartsWith("The live half's JVM check:", error.Message, StringComparison.Ordinal);
        Assert.Contains("was given a new JVM 1 time(s)", error.Message, StringComparison.Ordinal);
    }

    // c-linger: the live JVM dies before the first call, a set_type, and its stand-in lingers. The call the transport does
    // not answer fails the half, and the check names the JVM's death before that failure (c before c2).
    [Fact]
    public async Task A_kept_half_whose_launcher_lingers_after_its_JVM_is_an_error_row_that_names_the_JVM()
    {
        Prerequisite.OptIn(SweepVariable, TheGuards);
        await using var pair = await KeptPair.StartAsync(KeptHeapMb);
        pair.Live.StandInsOutlive = null;
        var faults = new Faults
        {
            BeforeCall = (call, _) =>
            {
                if (call == 0)
                {
                    pair.Live.KillFor("the test");
                }
                return Task.CompletedTask;
            },
        };

        var error = await Assert.ThrowsAsync<JvmCheckException>(() => TakeAndReplayAsync("T0 R8", halves: pair.Next(), faults: faults));

        Assert.Contains($"its JVM {pair.Live.ProcessId} has exited", error.Message, StringComparison.Ordinal);
        Assert.True(Transport(error.InnerException), "the failure inside is not the call the transport did not answer");
    }

    // c-linger-cold
    [Fact]
    public async Task A_cold_half_whose_launcher_lingers_after_its_JVM_is_an_error_row_that_names_the_JVM()
    {
        Prerequisite.OptIn(SweepVariable, TheGuards);
        var faults = new Faults
        {
            BeforeCall = async (call, bench) =>
            {
                if (call == 0)
                {
                    await HaltSoonAsync(bench);
                    await Task.Delay(TimeSpan.FromSeconds(3), Ct);
                }
            },
        };

        var error = await Assert.ThrowsAsync<JvmCheckException>(() => TakeAndReplayAsync("T0 R8", halves: new ColdHalves(() => Wrapped(Launcher.Lingers)), faults: faults));

        Assert.Contains("its server does not answer Ping", error.Message, StringComparison.Ordinal);
        Assert.True(Transport(error.InnerException), "the failure inside is not the call the transport did not answer");
    }

    // c-port: the live half's stand-in names the rebuild JVM's port.
    [Fact]
    public async Task A_kept_half_routed_to_another_JVMs_port_is_an_error_row()
    {
        Prerequisite.OptIn(SweepVariable, TheGuards);
        await using var pair = await KeptPair.StartAsync(KeptHeapMb);
        var halves = new KeptHalves(pair, 1) { Lease = (half, jvm) => half == 0 ? jvm.Lease(pair.Rebuild.Port) : jvm.Lease() };

        var error = await Assert.ThrowsAsync<JvmCheckException>(() => TakeAndReplayAsync("R8 T0", halves: halves));

        Assert.Contains($"its server's port {pair.Rebuild.Port} is not its JVM's {pair.Live.Port}", error.Message, StringComparison.Ordinal);
    }

    // c2-transport: a relay in front of the live JVM resets the second call's connection and refuses for 6 s; the JVM
    // lives and answers throughout.
    [Fact]
    public async Task A_call_the_transport_did_not_answer_on_a_live_kept_JVM_is_an_error_row()
    {
        Prerequisite.OptIn(SweepVariable, TheGuards);
        await using var pair = await KeptPair.StartAsync(KeptHeapMb);
        await using var relay = new TcpRelay(() => pair.Live.Server.Port);
        pair.Live.Port = relay.Port;

        var error = await Assert.ThrowsAsync<GhidraException>(() => TakeAndReplayAsync("R8 T0", halves: pair.Next(), faults: BrokenSecondCall(relay)));

        Assert.True(Transport(error), $"not the call the transport did not answer: {error.Message}");
        Assert.False(pair.Live.HasExited);
    }

    // c2-transport-cold: the relay in front of a cold JVM, whose launcher names the relay's port.
    [Fact]
    public async Task A_call_the_transport_did_not_answer_on_a_live_cold_JVM_is_an_error_row()
    {
        Prerequisite.OptIn(SweepVariable, TheGuards);
        Assert.SkipUnless(OperatingSystem.IsWindows(), "the launcher that names a relay's port is a Windows script");
        var ported = Path.Combine(Directory.CreateTempSubdirectory("ghs_relayed_").FullName, "port");
        await using var relay = new TcpRelay(() => int.Parse(File.ReadAllText(ported), System.Globalization.CultureInfo.InvariantCulture));

        var error = await Assert.ThrowsAsync<GhidraException>(() =>
            TakeAndReplayAsync("R8 T0", halves: new ColdHalves(() => Wrapped(Launcher.Relayed, relay.Port, ported)), faults: BrokenSecondCall(relay)));

        Assert.True(Transport(error), $"not the call the transport did not answer: {error.Message}");
    }

    // d-between-rows
    [Fact]
    public async Task A_kept_JVM_killed_between_rows_is_caught_before_the_next_row_and_its_pair_recycled()
    {
        Prerequisite.OptIn(SweepVariable, TheGuards);
        var tsv = Path.Combine(Directory.CreateTempSubdirectory("ghs_sweep_between_").FullName, "between.tsv");

        await SweepAsync(
            [new("R8", RowRole, "list"), new("T0", RowRole, "list")],
            parallel: 1,
            tsv,
            "between rows",
            async (take, order, halves) =>
            {
                var outcome = await TakeAndReplayAsync(take.Sequence, order, take.Tier, halves);
                if (take is { Sequence: "R8", Role: RowRole } && halves is KeptHalves kept)
                {
                    kept.Of.Live.KillFor("the test, between rows");
                }
                return outcome;
            },
            new KeptRules(RecycleEvery, long.MaxValue, async () => await KeptPair.StartAsync(KeptHeapMb)));

        var log = await File.ReadAllLinesAsync(tsv + ".log", Ct);
        Assert.Contains(log, line => line.StartsWith("recycle\t0\tforced: its JVM ", StringComparison.Ordinal) && line.Contains(" has exited\t", StringComparison.Ordinal));
        var rows = ReadRecords(await File.ReadAllLinesAsync(tsv + RecordsSuffix, Ct)).Where(record => record is { Kind: OwnRecord, Role: RowRole }).ToDictionary(record => record.Sequence);
        var (first, next) = (OutcomeOf(rows["R8"].Fields), OutcomeOf(rows["T0"].Fields));
        Assert.Null(next.Error);
        Assert.NotEqual(first.Pair, next.Pair);
    }

    // d-boundary-overrun: a script holds the live JVM's engine for 20 s as the live half ends, so the close its session's
    // dispose asks for overruns its 10 s and is dropped there.
    [Fact]
    public async Task A_close_that_overruns_at_the_live_to_rebuild_boundary_is_waited_for()
    {
        Prerequisite.OptIn(SweepVariable, TheGuards);
        await using var pair = await KeptPair.StartAsync(KeptHeapMb);
        var sleeps = await ScriptAsync("SleepsTwenty", "Thread.sleep(20_000);");
        var halves = (KeptHalves)pair.Next();
        var faults = new Faults
        {
            BeforeRebuild = async bench =>
            {
                _ = pair.Live.Server.Client.RunScriptAsync(sleeps, ct: Ct);
                await Task.Delay(TimeSpan.FromSeconds(1), Ct);
            },
        };

        var outcome = await TakeAndReplayAsync("R8 T0", halves: halves, faults: faults);

        Assert.Null(outcome.Error);
        Assert.True(halves.BoundaryWait > TimeSpan.FromSeconds(5), $"the boundary waited {halves.BoundaryWait}");
    }

    // d-fresh: the first pair fails (d) once its canary pair is through, and no row is taken on it.
    [Fact]
    public async Task A_fresh_pair_is_checked_after_its_canaries_before_its_first_row()
    {
        var tsv = Path.Combine(Directory.CreateTempSubdirectory("ghs_sweep_fresh_").FullName, "fresh.tsv");
        var started = 0;

        await SweepAsync(
            [new("R8", RowRole, "list"), new("T0", RowRole, "list")],
            parallel: 1,
            tsv,
            "fresh",
            (take, order, _) => Task.FromResult(Synthetic(take.Sequence, [], order)),
            new KeptRules(RecycleEvery, long.MaxValue, () =>
            {
                var number = ++started;
                return Task.FromResult<Pair>(new SyntheticPair(number, _ => 0, takes => number == 1 && takes >= CanaryPair.Length ? "its JVM 1 has exited" : null));
            }));

        var log = await File.ReadAllLinesAsync(tsv + ".log", Ct);
        var recycle = Array.FindIndex(log, line => line.StartsWith("recycle\t0\tforced: its JVM 1 has exited\tsynthetic 1\t0 rows", StringComparison.Ordinal));
        Assert.InRange(recycle, 0, Array.FindIndex(log, line => line.StartsWith("row\t", StringComparison.Ordinal)));
        var rows = ReadRecords(await File.ReadAllLinesAsync(tsv + RecordsSuffix, Ct)).Where(record => record is { Kind: OwnRecord, Role: RowRole }).ToList();
        Assert.Equal(2, rows.Count);
        Assert.All(rows, row => Assert.Equal("synthetic 2", OutcomeOf(row.Fields).Pair));
    }

    // e-recycle
    [Fact]
    public async Task A_pair_is_recycled_at_its_N_at_its_memory_bound_and_after_an_error_row()
    {
        var (log, records) = await SyntheticKeptSweepAsync();

        var recycles = log.Where(line => line.StartsWith("recycle\t", StringComparison.Ordinal)).Select(line => line.Split('\t')[2]).ToList();
        Assert.Equal(["planned: 2 rows", "forced: an error row", "planned: 1 MB past 0 MB"], recycles);
        Assert.Contains(records, record => record is { Kind: OwnRecord, Role: RetakeRole, Sequence: "I4", Servers: ColdServers });
        Assert.Equal(4, log.Count(line => line.StartsWith("pair\t0\tstarted\t", StringComparison.Ordinal)));
    }

    // f-canary
    [Fact]
    public async Task A_fresh_pair_takes_the_canary_pair_and_a_planned_recycle_takes_T0_first()
    {
        var (log, records) = await SyntheticKeptSweepAsync();

        // Each canary judged against its cold reference, taken first: the pair on each fresh pair, T0 before each planned recycle.
        Assert.Equal(["R8 T0 I8", "T0"], records.Where(record => record.Role == CanaryRole && record.Servers == ColdServers).Select(record => record.Sequence));
        var canaries = log.Where(line => line.StartsWith("canary\t", StringComparison.Ordinal) && line.Split('\t').Length > 6).Select(line => line.Split('\t')).ToList();
        Assert.All(canaries, canary => Assert.Equal("equal", canary[5]));
        var events = log.Where(line => line.StartsWith("pair\t", StringComparison.Ordinal) || line.StartsWith("recycle\t", StringComparison.Ordinal)
                || (line.StartsWith("canary\t", StringComparison.Ordinal) && line.Split('\t').Length > 6))
            .Select(line => line.Split('\t') switch
            {
                ["pair", ..] => "pair",
                ["recycle", _, var why, ..] => why.StartsWith("planned", StringComparison.Ordinal) ? "planned" : "forced",
                var canary => $"{canary[1]} {canary[2]}",
            });
        Assert.Equal(
            [
                "pair", "R8 T0 I8 fresh", "T0 fresh", "T0 before recycle", "planned",
                "pair", "R8 T0 I8 fresh", "T0 fresh", "forced",
                "pair", "R8 T0 I8 fresh", "T0 fresh", "T0 before recycle", "planned",
                "pair", "R8 T0 I8 fresh", "T0 fresh",
            ],
            events);
    }

    // g-order
    [Fact]
    public async Task The_order_seed_orders_the_takes_and_leaves_the_scheduled_lines_as_they_were()
    {
        string[] rows = ["R8", "R4", "T0", "I4", "I8", "S8", "TC", "R12"];
        var runs = new List<(string[] Scheduled, string[] Taken)>();
        foreach (var seed in new int?[] { null, 1, 2 })
        {
            var tsv = Path.Combine(Directory.CreateTempSubdirectory("ghs_sweep_order_").FullName, "order.tsv");
            await SweepAsync(rows.Select(row => new Take(row, RowRole, "list")), 1, tsv, "order", (take, order, _) => Task.FromResult(Synthetic(take.Sequence, [], order)), orderSeed: seed);
            var log = await File.ReadAllLinesAsync(tsv + ".log", Ct);
            runs.Add(([.. log.Where(line => line.StartsWith("scheduled\t", StringComparison.Ordinal))], [.. log.Where(line => line.StartsWith("row\t", StringComparison.Ordinal)).Select(line => line.Split('\t')[2])]));
        }

        Assert.All(runs, run => Assert.Equal(runs[0].Scheduled, run.Scheduled));
        Assert.Equal(rows, runs[0].Taken);
        Assert.NotEqual(runs[0].Taken, runs[1].Taken);
        Assert.NotEqual(runs[1].Taken, runs[2].Taken);
    }

    // i-stall: a run_script that sleeps past the stall limit is the take's second call.
    [Fact]
    public async Task A_kept_take_with_no_engine_answer_for_the_stall_limit_is_an_error_row()
    {
        Prerequisite.OptIn(SweepVariable, TheGuards);
        await using var pair = await KeptPair.StartAsync(KeptHeapMb);

        await Assert.ThrowsAsync<StalledTakeException>(async () => await TakeAndReplayAsync("R8 T0", halves: pair.Next(), faults: await StallingAsync()));

        Assert.Equal("a take on it stalled", pair.Live.KilledFor);
    }

    // i-stall-cold
    [Fact]
    public async Task A_cold_take_with_no_engine_answer_for_the_stall_limit_is_an_error_row()
    {
        Prerequisite.OptIn(SweepVariable, TheGuards);

        await Assert.ThrowsAsync<StalledTakeException>(async () => await TakeAndReplayAsync("R8 T0", halves: new ColdHalves(), faults: await StallingAsync()));
    }

    // i-once: a cold stall's kill ends its bench's sessions, and the bench's own end joins that end. A second dispose of the
    // session manager would throw ObjectDisposedException, which would stand in for the stall as the row's error.
    [Fact]
    public async Task A_cold_stall_kill_and_its_bench_end_the_sessions_once()
    {
        var bench = new PlacedBench([0x90], "x86:LE:32:default", "0x1000", () => new GhidraServerOptions());

        await new ColdHalves().KillAsync(bench);

        Assert.Null(await Record.ExceptionAsync(async () => await bench.DisposeAsync()));
    }

    // i-boundary-beat: a script holds the live JVM's engine for 25 s as the live half ends, so the boundary's close is
    // answered about 26 s in, and the rebuild's import starts 40 s after that answer. Watched by 60 s, the take stalls only
    // if that answer does not restart the watch.
    [Fact]
    public async Task A_close_answered_at_the_boundary_restarts_the_stall_watch()
    {
        Prerequisite.OptIn(SweepVariable, TheGuards);
        await using var pair = await KeptPair.StartAsync(KeptHeapMb);
        var sleeps = await ScriptAsync("SleepsTwentyFive", "Thread.sleep(25_000);");
        var faults = new Faults
        {
            StallAfter = TimeSpan.FromSeconds(60),
            BeforeRebuild = async bench =>
            {
                _ = pair.Live.Server.Client.RunScriptAsync(sleeps, ct: Ct);
                await Task.Delay(TimeSpan.FromSeconds(1), Ct);
            },
            AfterBoundary = _ => Task.Delay(TimeSpan.FromSeconds(40), Ct),
        };
        var halves = (KeptHalves)pair.Next();

        var outcome = await TakeAndReplayAsync("R8 T0", halves: halves, faults: faults);

        Assert.Null(outcome.Error);
        Assert.True(halves.BoundaryWait > TimeSpan.FromSeconds(5), $"the boundary waited {halves.BoundaryWait}");
        Assert.Null(pair.Live.KilledFor);
    }

    // twin-own-jvms
    [Fact]
    public async Task A_twin_runs_on_JVMs_of_its_own()
    {
        Prerequisite.OptIn(SweepVariable, TheGuards);
        var tsv = Path.Combine(Directory.CreateTempSubdirectory("ghs_sweep_twin_").FullName, "twin.tsv");

        var swept = await SweepAsync(
            [new("T0", RowRole, "list"), new("T0", TwinRole, "list")],
            parallel: 1,
            tsv,
            "twin",
            kept: new KeptRules(RecycleEvery, long.MaxValue, async () => await KeptPair.StartAsync(KeptHeapMb)));

        var records = ReadRecords(await File.ReadAllLinesAsync(tsv + RecordsSuffix, Ct)).Where(record => record.Kind == OwnRecord).ToList();
        var keptJvms = records.Where(record => record.Servers == KeptServers).SelectMany(record => Jvms(OutcomeOf(record.Fields).Pair)).ToHashSet();
        var twin = Jvms(OutcomeOf(Assert.Single(records, record => record.Role == TwinRole).Fields).Pair);
        Assert.Equal(2, twin.Distinct().Count());
        Assert.DoesNotContain(twin, keptJvms.Contains);
        Assert.Equal(0, swept.TwinMismatches);
    }

    // G8: three benches' kept pairs and their cold twins at once, every start given one empty launch folder.
    [Fact]
    public async Task Kept_pairs_and_their_twins_started_at_once_add_no_path_that_two_servers_write()
    {
        Prerequisite.OptIn(SweepVariable, TheGuards);
        var launch = Directory.CreateTempSubdirectory("ghs_launch_").FullName;
        var engine = ToolBench.RealEngine();
        var pairs = await Task.WhenAll(Enumerable.Range(0, 3).Select(_ => KeptPair.StartAsync(KeptHeapMb, launch)));
        // The jar of the server's own classpath, the file every cold start of it writes there too, named by what it holds
        // (LaunchJar): a stand-in's start writes none.
        var jar = LaunchJar.For(ArgFile.Read(engine.ArgFile!).ClassPath!).FileName;
        try
        {
            var kept = pairs.Select(pair => (Halves: (KeptHalves)pair.Next(), Pair: pair)).ToList();
            var twins = pairs.Select(_ => new ColdHalves(() => new GhidraServerOptions { ArgFile = engine.ArgFile, GhidraInstallDir = engine.GhidraInstallDir, LaunchDirectory = launch })).ToList();
            var taken = await Task.WhenAll(kept.Select(take => (Halves)take.Halves).Concat(twins).Select(halves => TakeAndReplayAsync("R8 T0 I8", halves: halves)));

            // Beside that jar, the launch folder holds a folder of each running JVM's own, its temp folder, and no other: the
            // cold twins' went with their JVMs (B69).
            var jvms = pairs.SelectMany(pair => new[] { pair.Live, pair.Rebuild }).ToList();
            Assert.Equal([jar], Directory.EnumerateFiles(launch).Select(Path.GetFileName));
            Assert.Equal(
                jvms.Select(jvm => jvm.Server.OwnFolder!).Order(StringComparer.OrdinalIgnoreCase),
                Directory.EnumerateDirectories(launch).Order(StringComparer.OrdinalIgnoreCase));
            // Each pair's JVMs, ports and folders its own, each stand-in started once, and no twin on a kept JVM.
            Assert.Equal(6, jvms.Select(jvm => jvm.ProcessId).Distinct().Count());
            Assert.Equal(6, jvms.Select(jvm => jvm.Port).Distinct().Count());
            Assert.Equal(6, jvms.Select(jvm => jvm.Home).Distinct(StringComparer.OrdinalIgnoreCase).Count());
            Assert.All(jvms, jvm => Assert.All(Directory.EnumerateDirectories(jvm.Home, "lease-*"), lease => Assert.Single(Directory.EnumerateFiles(lease, "use-*"))));
            Assert.All(taken.Skip(3), twin => Assert.DoesNotContain(Jvms(twin.Pair), jvms.Select(jvm => jvm.ProcessId).Contains));
            Assert.All(taken, outcome => Assert.Null(outcome.Error));
            Assert.Single(taken.Select(outcome => Digest(Raw(outcome))).Distinct());
        }
        finally
        {
            foreach (var pair in pairs)
            {
                await pair.DisposeAsync();
            }
        }

        // With every JVM gone, the jar alone.
        Assert.Equal([jar], Directory.EnumerateFileSystemEntries(launch, "*", SearchOption.AllDirectories).Select(Path.GetFileName));
    }

    private static int[] Jvms(string pair) =>
        [.. pair.Split(',').Select(half => int.Parse(half.Trim().Split(' ')[1], System.Globalization.CultureInfo.InvariantCulture))];

    private static GhidraServerOptions KeptOptions()
    {
        var engine = ToolBench.RealEngine();
        return new GhidraServerOptions { ArgFile = engine.ArgFile, GhidraInstallDir = engine.GhidraInstallDir, JvmMaxHeapMb = KeptHeapMb };
    }

    private static async Task<bool> Within(TimeSpan limit, Func<bool> done)
    {
        var clock = System.Diagnostics.Stopwatch.StartNew();
        while (!done())
        {
            if (clock.Elapsed > limit)
            {
                return false;
            }
            await Task.Delay(100, Ct);
        }
        return true;
    }

    // A GhidraScript of one statement, in a folder of its own named for its class, as Ghidra's script loader requires.
    private static async Task<string> ScriptAsync(string className, string statement)
    {
        var folder = Directory.CreateDirectory(Path.Combine(Directory.CreateTempSubdirectory("ghs_script_test_").FullName, className)).FullName;
        var path = Path.Combine(folder, className + ".java");
        await File.WriteAllTextAsync(path, $$"""
            import ghidra.app.script.GhidraScript;

            public class {{className}} extends GhidraScript {
                @Override protected void run() throws Exception {
                    {{statement}}
                }
            }
            """, Ct);
        return path;
    }

    // The bench's JVM ends itself half a second after the script returns, so no call is in flight when it goes.
    private static async Task HaltSoonAsync(PlacedBench bench)
    {
        var halts = await ScriptAsync(
            "HaltsSoon",
            "Thread halt = new Thread(() -> { try { Thread.sleep(500); } catch (InterruptedException e) { } Runtime.getRuntime().halt(1); }); halt.setDaemon(true); halt.start();");
        await bench.WithClientAsync(client => client.RunScriptAsync(halts, ct: Ct));
        await Task.Delay(TimeSpan.FromSeconds(1), Ct);
    }

    // The second call taken while a script holds the engine past the stall limit.
    private static async Task<Faults> StallingAsync()
    {
        var sleeps = await ScriptAsync("SleepsPastTheLimit", $"Thread.sleep({(StallLimit + TimeSpan.FromSeconds(30)).TotalMilliseconds:0});");
        return new Faults
        {
            BeforeCall = async (call, bench) =>
            {
                if (call == 1)
                {
                    await bench.WithClientAsync(client => client.RunScriptAsync(sleeps, ct: Ct));
                }
            },
        };
    }

    // The relay resets the second call's connection and refuses new ones for 6 s, past ExplainAsync's 5 s settle; a take that
    // goes on past that call waits until its session's server answers again.
    private static Faults BrokenSecondCall(TcpRelay relay) => new()
    {
        BeforeCall = (call, _) =>
        {
            if (call == 1)
            {
                relay.Break(TimeSpan.FromSeconds(6));
            }
            return Task.CompletedTask;
        },
        AfterCall = async (call, bench) =>
        {
            if (call == 1)
            {
                await bench.WithClientAsync(async client =>
                {
                    while (true)
                    {
                        try
                        {
                            return await client.PingAsync(Ct);
                        }
                        catch (GhidraException)
                        {
                            await Task.Delay(500, Ct);
                        }
                    }
                });
            }
        },
    };

    private enum Launcher
    {
        ExitsLate,
        Lingers,
        Relayed,
    }

    // A real engine's options with a launcher around the real java as JavaExe: one that exits 7 s after java does, one
    // that lingers until it is killed, or one that names a relay's port for java's and writes java's own to a file.
    private static GhidraServerOptions Wrapped(Launcher launcher, int relayPort = 0, string portFile = "")
    {
        var engine = ToolBench.RealEngine();
        var java = Path.Combine(Environment.GetEnvironmentVariable("JAVA_HOME")!, "bin", FakeJava.FileName);
        var folder = Directory.CreateTempSubdirectory("ghs_launcher_").FullName;
        string script;
        if (launcher == Launcher.Relayed)
        {
            var forward = Path.Combine(folder, "forward.ps1");
            File.WriteAllText(forward, $$"""
                $start = [System.Diagnostics.ProcessStartInfo]::new('{{java}}')
                $start.Arguments = $env:GHS_JAVA_ARGS
                $start.UseShellExecute = $false
                $start.RedirectStandardOutput = $true
                $java = [System.Diagnostics.Process]::Start($start)
                while ($null -ne ($line = $java.StandardOutput.ReadLine())) {
                    if ($line -match '^\[GhidraSharpServer\] listening on 127\.0\.0\.1:(\d+)') {
                        [System.IO.File]::WriteAllText('{{portFile}}', $Matches[1])
                        $line = '[GhidraSharpServer] listening on 127.0.0.1:{{relayPort}}'
                    }
                    [Console]::Out.WriteLine($line)
                    [Console]::Out.Flush()
                }
                $java.WaitForExit()
                exit $java.ExitCode
                """);
            script = Path.Combine(folder, "relayed.cmd");
            File.WriteAllText(script, $"@set \"GHS_JAVA_ARGS=%*\"\r\n@pwsh -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{forward}\"\r\n");
        }
        else if (OperatingSystem.IsWindows())
        {
            script = Path.Combine(folder, "launcher.cmd");
            File.WriteAllText(script, $"@\"{java}\" %*\r\n" + (launcher == Launcher.ExitsLate
                ? "@ping -n 8 127.0.0.1 >nul\r\n"
                : ":wait\r\n@ping -n 3600 127.0.0.1 >nul\r\n@goto wait\r\n"));
        }
        else
        {
            script = Path.Combine(folder, "launcher");
            File.WriteAllText(script, $"#!/bin/sh\n'{java}' \"$@\"\n" + (launcher == Launcher.ExitsLate ? "sleep 7\n" : "while :; do sleep 3600; done\n"));
            File.SetUnixFileMode(script, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
        return new GhidraServerOptions { ArgFile = engine.ArgFile, GhidraInstallDir = engine.GhidraInstallDir, JavaExe = script };
    }

    // A kept sweep of synthetic takes on synthetic pairs, one bench: N is 2, the third pair's memory passes the bound once it
    // has served a row, and the row I4 errs. Its log and records.
    private static async Task<(string[] Log, List<Recorded> Records)> SyntheticKeptSweepAsync()
    {
        var tsv = Path.Combine(Directory.CreateTempSubdirectory("ghs_sweep_kept_").FullName, "kept.tsv");
        var started = 0;
        string[] rows = ["R8", "R4", "T0", "I4", "I8", "S8", "TC"];
        await SweepAsync(
            rows.Select(row => new Take(row, RowRole, "list")),
            parallel: 1,
            tsv,
            "synthetic",
            (take, order, _) =>
            {
                var outcome = Synthetic(take.Sequence, [], order);
                if (take is { Sequence: "I4", Role: RowRole })
                {
                    outcome.Error = "InvalidOperationException: the test's error row";
                    outcome.ErrorClass = typeof(InvalidOperationException).FullName;
                }
                return Task.FromResult(outcome);
            },
            new KeptRules(2, 1, () =>
            {
                var number = ++started;
                return Task.FromResult<Pair>(new SyntheticPair(number, rows => number == 3 && rows >= 1 ? 1 << 20 : 0));
            }));
        return (await File.ReadAllLinesAsync(tsv + ".log", Ct), ReadRecords(await File.ReadAllLinesAsync(tsv + RecordsSuffix, Ct)));
    }

    // Its memory by the rows it served, and the problem (d) finds by the takes it served, none unless given.
    private sealed class SyntheticPair(int number, Func<int, long> bytes, Func<int, string?>? problem = null) : Pair
    {
        public override string Name => $"synthetic {number}";

        public override long PrivateBytes => bytes(Rows);

        public override Task<string?> ReadyAsync() => Task.FromResult(problem?.Invoke(Takes));

        public override Halves Next() => new SyntheticHalves(Name, ++Takes);

        public override ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class SyntheticHalves(string pair, int index) : Halves
    {
        public override string Servers => KeptServers;

        public override string Pair => pair;

        public override int IndexOnPair => index;

        protected override GhidraServerOptions OptionsFor(int half) => throw new InvalidOperationException("a synthetic take starts no server");

        protected override void OpenedOn(int half, GhidraServer? server)
        {
        }

        protected override int? JvmProcessOf(int half) => null;

        public override Task KillAsync(PlacedBench bench) => Task.CompletedTask;
    }

    private sealed class PingOnly : CurrentWireFake;

    /// <summary>A TCP relay to a port the target names, which a test breaks: every connection reset and new ones refused for a time.</summary>
    private sealed class TcpRelay : IAsyncDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly Func<int> _target;
        private readonly ConcurrentDictionary<Socket, byte> _open = new();
        private readonly CancellationTokenSource _stop = new();
        private long _brokenUntil;

        public TcpRelay(Func<int> target)
        {
            _target = target;
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _ = AcceptAsync();
        }

        public int Port { get; }

        public void Break(TimeSpan span)
        {
            Interlocked.Exchange(ref _brokenUntil, DateTime.UtcNow.Add(span).Ticks);
            foreach (var socket in _open.Keys)
            {
                Reset(socket);
            }
        }

        private bool Broken => DateTime.UtcNow.Ticks < Interlocked.Read(ref _brokenUntil);

        private async Task AcceptAsync()
        {
            while (!_stop.IsCancellationRequested)
            {
                Socket client;
                try
                {
                    client = await _listener.AcceptSocketAsync(_stop.Token);
                }
                catch (Exception e) when (e is SocketException or OperationCanceledException or ObjectDisposedException)
                {
                    return;
                }
                if (Broken)
                {
                    Reset(client);
                    continue;
                }
                var server = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                try
                {
                    await server.ConnectAsync(IPAddress.Loopback, _target());
                }
                catch (Exception e) when (e is SocketException or IOException or FormatException)
                {
                    Reset(client);
                    server.Dispose();
                    continue;
                }
                _open[client] = 0;
                _open[server] = 0;
                _ = PumpAsync(client, server);
                _ = PumpAsync(server, client);
            }
        }

        private async Task PumpAsync(Socket from, Socket to)
        {
            var buffer = new byte[64 * 1024];
            try
            {
                while (true)
                {
                    var read = await from.ReceiveAsync(buffer, SocketFlags.None);
                    if (read == 0)
                    {
                        break;
                    }
                    await to.SendAsync(buffer.AsMemory(0, read), SocketFlags.None);
                }
            }
            catch (Exception e) when (e is SocketException or ObjectDisposedException)
            {
            }
            Reset(from);
            Reset(to);
        }

        private void Reset(Socket socket)
        {
            _open.TryRemove(socket, out _);
            try
            {
                socket.LingerState = new LingerOption(true, 0);
                socket.Close();
            }
            catch (Exception e) when (e is SocketException or ObjectDisposedException)
            {
            }
        }

        public ValueTask DisposeAsync()
        {
            _stop.Cancel();
            _listener.Stop();
            foreach (var socket in _open.Keys)
            {
                Reset(socket);
            }
            _stop.Dispose();
            return ValueTask.CompletedTask;
        }
    }
}

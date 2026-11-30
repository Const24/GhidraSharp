using System.Collections.Concurrent;
using System.Diagnostics;
using Const24.GhidraSharp.Mcp.Tools;
using static Const24.GhidraSharp.Tests.Integration.StructBench;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// Sequences of define_struct and set_type calls taken live on the struct bench, each journal replayed on a rebuilt store
/// dry, wet and wet again, and judged by five properties: the named rows on every run, and with GHIDRASHARP_REPLAY_SWEEP
/// every sequence over the alphabet up to a length, with a failing sequence's row written to a TSV.
/// </summary>
[Trait("Category", "Integration")]
[Trait("Tier", "Correctness")]
[Collection("Ghidra servers")]
public sealed class ReplaySweepIntegrationTests
{
    // P0 a refused live call changes neither the program nor the journal. P1 dry and wet report no failed and no conflict
    // row. P2 wet leaves each place and type as live left it. P3 dry's buckets are wet's, as a dry run reports what writing
    // would do. P4 a second wet replay applies, fails and conflicts nothing.
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private const string SweepVariable = "GHIDRASHARP_REPLAY_SWEEP";
    private const string Read = "RD";
    private const string Rec = "Rec";
    private static readonly string[] Places = [TableAt, "0x20a4", NextToTable, "0x20ac", PastTable];
    private static readonly string[] Buckets = ["applied", "existing", "failed", "conflict"];

    private static readonly StructFieldEntry[] Rec8 = [new(0, "int", "a"), new(4, "int", "b")];
    private static readonly StructFieldEntry[] Rec12 = [.. Rec8, new(8, "int", "c")];
    private static readonly StructFieldEntry[] Rec4 = [new(0, "int", "a")];

    private sealed class Live(PlacedBench bench)
    {
        public PlacedBench Bench { get; } = bench;

        public bool RecMade { get; set; }

        public string[] Types { get; set; } = [Rec];
    }

    // One call: taken live, it says whether the program took it.
    private sealed record Step(string Name, Func<Live, Task<bool>> TakeAsync);

    // In the order the sweep enumerates them. A refused call stays in the sequence and the next one is taken.
    private static readonly Step[] Alphabet =
    [
        Define("R8", Rec8),
        Define("R12", Rec12),
        Define("R4", Rec4),
        SetType("T0", TableAt, Rec),
        SetType("TC", "0x20ac", Rec),
        SetType("I4", "0x20a4", "int"),
        SetType("I8", NextToTable, "int"),
        SetType("S8", NextToTable, "short"),
        new(Read, async live =>
        {
            foreach (var at in Places)
            {
                await NavigationTools.DataAt(live.Bench.Sessions, live.Bench.ProgramId, at, ct: Ct);
            }
            return true;
        }),
    ];

    // Made where Rec is absent, else with replace, so that every call states a layout the program takes.
    private static Step Define(string name, StructFieldEntry[] fields) => new(name, async live =>
    {
        var defined = Said(await DefineAsync(live.Bench, Rec, fields, replace: live.RecMade)).Defined is true;
        live.RecMade |= defined;
        return defined;
    });

    private static Step SetType(string name, string at, string type) => new(name, async live =>
    {
        try
        {
            await SetTypeAsync(live.Bench, at, type);
            return true;
        }
        catch (GhidraException e) when (e is not GhidraServerDiedException)
        {
            return false;
        }
    });

    // The int line a server before set_type's refusal of a clear that lets data held short grow (D-A2-12) wrote after a
    // read: the read's cached length let the call through, and it laid the int again where it stood.
    private static readonly Step OlderServersInt = new("I8'", async live =>
    {
        await live.Bench.Journal.AppendSetTypeAsync(live.Bench.Sha, NextToTable, "/int", "data", "int", "int");
        return true;
    });

    private static readonly Dictionary<string, Step> Steps = Alphabet
        .Append(OlderServersInt)
        .Concat(Sequences.Select(sequence => new Step(sequence, async live =>
        {
            live.Types = await TakeLiveAsync(live.Bench, sequence);
            return true;
        })))
        .ToDictionary(step => step.Name, StringComparer.Ordinal);

    [Theory]
    [InlineData("held")]
    [InlineData("pointer")]
    [InlineData("comment")]
    [InlineData("grown")]
    [InlineData("shrunk")]
    [InlineData("unjournaled")]
    [InlineData("retyped")]
    [InlineData("named")]
    [InlineData("completed")]
    [InlineData("completed_over_data")]
    [InlineData("R8 I8 T0 R12 S8")] // r6-new-2: refused where its clear would let Rec held short reach the place
    [InlineData("R8 I8 T0 R12 RD S8")] // r6-new-2 after a read, whose cached length once let the call through
    [InlineData("R8 I8 T0 R12 T0")] // r7-new-1: the way out that refusal names, Rec typed again to take its twelve bytes
    [InlineData("R8 I8 T0 R12 S8 T0")] // r7-new-1 after the refused try
    [InlineData("R8 T0 I8 R12 I8'")] // r6-new-1: the place typed on both sides of the replace, as an older server let it be
    [InlineData("T0 R8 T0 I8 R12 S8")] // control: a refused call first and last, and a journal that replays whole
    public async Task A_named_sequence_holds_the_five_replay_properties(string sequence)
    {
        var outcome = await TakeAndReplayAsync(sequence);
        var partner = PartnerOf(outcome) is { } before ? await TakeAndReplayAsync(before) : null;

        var verdict = Judge(outcome, partner);

        Assert.True(verdict.Broken.Count == 0, $"{string.Join(", ", verdict.Broken)}: {string.Join(" / ", Row(outcome, verdict))}");
    }

    [Fact]
    public async Task Every_sequence_up_to_a_length_holds_the_five_replay_properties()
    {
        Prerequisite.OptIn(SweepVariable, "The whole replay sweep");
        var length = Number("GHIDRASHARP_REPLAY_SWEEP_LENGTH", 3);
        var parallel = Math.Clamp(Number("GHIDRASHARP_REPLAY_SWEEP_PARALLEL", 6), 1, 8);
        var sample = Number("GHIDRASHARP_REPLAY_SWEEP_SAMPLE", length < 4 ? 500 : 0);
        var tsv = Environment.GetEnvironmentVariable("GHIDRASHARP_REPLAY_SWEEP_TSV") is { Length: > 0 } named
            ? Path.GetFullPath(named)
            : Path.Combine(Path.GetTempPath(), $"replay-sweep-{DateTime.UtcNow:yyyyMMdd'T'HHmmss'Z'}.tsv");

        var sequences = Enumerate(length).Concat(Sample(sample, length)).ToList();
        var outcomes = await SweepAsync(sequences, parallel, tsv + ".log");
        var failing = outcomes.Values
            .Select(outcome => (Outcome: outcome, Verdict: Judge(outcome, PartnerOf(outcome) is { } before ? outcomes.GetValueOrDefault(before) : null)))
            .Where(judged => judged.Verdict.Broken.Count > 0)
            .OrderBy(judged => judged.Outcome.Order)
            .ToList();
        await File.WriteAllLinesAsync(
            tsv,
            [string.Join('\t', "sequence", "broken", "first_difference", "live", "replayed", "dry", "wet", "second", "detail"),
             .. failing.Select(judged => string.Join('\t', Row(judged.Outcome, judged.Verdict)))],
            Ct);

        var byProperty = failing.SelectMany(judged => judged.Verdict.Broken).GroupBy(p => p).OrderBy(p => p.Key, StringComparer.Ordinal);
        Assert.True(
            failing.Count == 0,
            $"{failing.Count} of {outcomes.Count} sequences break a property ({string.Join(", ", byProperty.Select(p => $"{p.Key} {p.Count()}"))}), each in {tsv}");
    }

    private static int Number(string variable, int otherwise) =>
        int.TryParse(Environment.GetEnvironmentVariable(variable), out var value) && value >= 0 ? value : otherwise;

    // Every sequence up to the length, shortest first and then in the alphabet's order. A read right after a read and a read
    // last are left out: the program and the journal are as before, and the standing read at the end reads every place.
    private static IEnumerable<string> Enumerate(int length)
    {
        List<IReadOnlyList<string>> level = [[]];
        for (var n = 0; ; n++)
        {
            foreach (var sequence in level.Where(Kept))
            {
                yield return string.Join(' ', sequence);
            }
            if (n == length)
            {
                yield break;
            }
            level = [.. level.SelectMany(sequence => Alphabet
                .Where(step => step.Name != Read || sequence.Count == 0 || sequence[^1] != Read)
                .Select(step => (IReadOnlyList<string>)[.. sequence, step.Name]))];
        }
    }

    private static bool Kept(IReadOnlyList<string> sequence) =>
        (sequence.Count == 0 || sequence[^1] != Read) && !sequence.Zip(sequence.Skip(1)).Any(pair => pair is (Read, Read));

    // Longer sequences than the enumeration reaches, drawn the same way on every run.
    private static IEnumerable<string> Sample(int count, int enumerated)
    {
        var random = new Random(20261130);
        var drawn = new HashSet<string>(StringComparer.Ordinal);
        while (drawn.Count < count)
        {
            var sequence = Enumerable.Range(0, random.Next(6, 9)).Select(_ => Alphabet[random.Next(Alphabet.Length)].Name).ToList();
            if (sequence.Count > enumerated && Kept(sequence) && drawn.Add(string.Join(' ', sequence)))
            {
                yield return string.Join(' ', sequence);
            }
        }
    }

    // The sequence without its last call, where that call was refused, reads equal to it live where the refusal changed
    // nothing: the program is never read before a call, which would cache lengths the call then meets.
    private static string? PartnerOf(Outcome outcome)
    {
        if (outcome.Error is not null || outcome.Refused.Count == 0 || outcome.Refused[^1] != outcome.Calls.Length - 1)
        {
            return null;
        }
        var before = outcome.Calls[..^1].ToList();
        while (before.Count > 0 && before[^1] == Read)
        {
            before.RemoveAt(before.Count - 1);
        }
        return string.Join(' ', before);
    }

    private sealed record Outcome(string Sequence, string[] Calls)
    {
        public int Order { get; init; }

        public List<int> Refused { get; } = [];

        public List<string> JournalWrites { get; } = [];

        public string[] Live { get; set; } = [];

        public string[] Replayed { get; set; } = [];

        public Dictionary<string, Dictionary<string, int>> Dry { get; set; } = [];

        public Dictionary<string, Dictionary<string, int>> Wet { get; set; } = [];

        public Dictionary<string, Dictionary<string, int>> Second { get; set; } = [];

        public string? Error { get; set; }

        public string Times { get; set; } = "";
    }

    private sealed record Verdict(List<string> Broken, string FirstDifference, string Detail);

    private static async Task<Outcome> TakeAndReplayAsync(string sequence, int order = 0)
    {
        var outcome = new Outcome(sequence, sequence.Split(' ', StringSplitOptions.RemoveEmptyEntries)) { Order = order };
        var clock = Stopwatch.StartNew();
        var laps = new List<long>();
        await using var bench = Bench();
        await bench.OpenAsync();
        laps.Add(clock.ElapsedMilliseconds);
        var live = new Live(bench);
        for (var call = 0; call < outcome.Calls.Length; call++)
        {
            var lines = await JournalLinesAsync(bench);
            if (!await Steps[outcome.Calls[call]].TakeAsync(live))
            {
                outcome.Refused.Add(call);
                var after = await JournalLinesAsync(bench);
                if (after != lines)
                {
                    outcome.JournalWrites.Add($"{outcome.Calls[call]} at {call + 1} was refused and the journal went from {lines} lines to {after}");
                }
            }
        }
        outcome.Live = await StandingAsync(bench, live.Types);
        laps.Add(clock.ElapsedMilliseconds);

        await bench.RebuildAsync();
        laps.Add(clock.ElapsedMilliseconds);
        outcome.Dry = Counted(await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun: true, ct: Ct));
        outcome.Wet = Counted(await bench.ReplayAsync());
        outcome.Replayed = await StandingAsync(bench, live.Types);
        outcome.Second = Counted(await bench.ReplayAsync());
        laps.Add(clock.ElapsedMilliseconds);
        outcome.Times = $"open {laps[0]} calls {laps[1] - laps[0]} rebuild {laps[2] - laps[1]} replays {laps[3] - laps[2]} ms";
        return outcome;
    }

    private static async Task<int> JournalLinesAsync(PlacedBench bench) => (await bench.Journal.ReadAsync(bench.Sha, Ct)).Count;

    private static Dictionary<string, Dictionary<string, int>> Counted(object report) =>
        Buckets.ToDictionary(bucket => bucket, bucket => Bucket(report, bucket), StringComparer.Ordinal);

    // Each type's members, then the data at each place: what live left and what a replay has to leave.
    private static async Task<string[]> StandingAsync(PlacedBench bench, string[] types)
    {
        var standing = new List<string>();
        foreach (var type in types)
        {
            try
            {
                standing.Add($"{type}: {string.Join(", ", await MembersAsync(bench, type))}");
            }
            catch (GhidraException e) when (e is not GhidraServerDiedException)
            {
                standing.Add($"{type}: absent");
            }
        }
        foreach (var at in Places)
        {
            var data = await bench.WithClientAsync(client => client.GetDataAtAsync(at, Ct));
            standing.Add($"{at}: {data.DataType} of {data.Length}");
        }
        return [.. standing];
    }

    private static Verdict Judge(Outcome outcome, Outcome? partner)
    {
        if (outcome.Error is not null)
        {
            return new(["error"], "", outcome.Error);
        }
        var broken = new List<string>();
        var first = "";
        var detail = new List<string>(outcome.JournalWrites);
        var changedByRefusal = partner is { Error: null } && !partner.Live.SequenceEqual(outcome.Live);
        if (outcome.JournalWrites.Count > 0 || changedByRefusal)
        {
            broken.Add("P0");
            if (changedByRefusal)
            {
                first = Difference(partner!.Live, outcome.Live);
                detail.Add($"the refused last call left {first}, which '{partner.Sequence}' leaves before it");
            }
        }
        if (Unclean(outcome.Dry) || Unclean(outcome.Wet))
        {
            broken.Add("P1");
        }
        if (!outcome.Live.SequenceEqual(outcome.Replayed))
        {
            broken.Add("P2");
            first = first.Length > 0 ? first : Difference(outcome.Live, outcome.Replayed);
        }
        if (Spelled(outcome.Dry) != Spelled(outcome.Wet))
        {
            broken.Add("P3");
        }
        if (outcome.Second["applied"].Count > 0 || outcome.Second["failed"].Count > 0 || outcome.Second["conflict"].Count > 0)
        {
            broken.Add("P4");
        }
        return new(broken, first, string.Join("; ", detail));

        static bool Unclean(Dictionary<string, Dictionary<string, int>> report) => report["failed"].Count > 0 || report["conflict"].Count > 0;
    }

    // The first line two standings disagree on, as its place or type and what each side holds there.
    private static string Difference(string[] expected, string[] actual)
    {
        var at = Enumerable.Range(0, Math.Min(expected.Length, actual.Length)).FirstOrDefault(i => expected[i] != actual[i], -1);
        if (at < 0)
        {
            return $"{expected.Length} lines against {actual.Length}";
        }
        var label = expected[at][..expected[at].IndexOf(':', StringComparison.Ordinal)];
        return $"{label}: {expected[at][(label.Length + 2)..]} -> {actual[at][(label.Length + 2)..]}";
    }

    private static string Spelled(Dictionary<string, Dictionary<string, int>> report) =>
        string.Join(' ', Buckets.Select(bucket =>
            $"{bucket}{{{string.Join(',', report.GetValueOrDefault(bucket, []).OrderBy(kind => kind.Key, StringComparer.Ordinal).Select(kind => $"{kind.Key}:{kind.Value}"))}}}"));

    private static string[] Row(Outcome outcome, Verdict verdict) =>
    [
        string.Join(' ', outcome.Calls.Select((call, i) => outcome.Refused.Contains(i) ? call + "!" : call)),
        string.Join(',', verdict.Broken),
        verdict.FirstDifference,
        string.Join(" | ", outcome.Live),
        string.Join(" | ", outcome.Replayed),
        Spelled(outcome.Dry),
        Spelled(outcome.Wet),
        Spelled(outcome.Second),
        verdict.Detail.ReplaceLineEndings(" ").Replace('\t', ' '),
    ];

    // Each sequence on a bench of its own, at most `parallel` at once, and the sequence before a refused last call taken too
    // where the sweep holds no such sequence. A line per sequence goes to the log as it ends.
    private static async Task<ConcurrentDictionary<string, Outcome>> SweepAsync(List<string> sequences, int parallel, string log)
    {
        var outcomes = new ConcurrentDictionary<string, Outcome>(StringComparer.Ordinal);
        var scheduled = new ConcurrentDictionary<string, int>(sequences.Select((sequence, i) => KeyValuePair.Create(sequence, i)), StringComparer.Ordinal);
        var queue = new ConcurrentQueue<string>(sequences);
        var pending = sequences.Count;
        var done = 0;
        var gate = new object();
        await File.WriteAllTextAsync(log, $"{sequences.Count} sequences, {parallel} benches at once\n", Ct);

        await Task.WhenAll(Enumerable.Range(0, parallel).Select(_ => Task.Run(WorkAsync, Ct)));
        return outcomes;

        async Task WorkAsync()
        {
            while (Volatile.Read(ref pending) > 0)
            {
                if (!queue.TryDequeue(out var sequence))
                {
                    await Task.Delay(250, Ct);
                    continue;
                }
                var clock = Stopwatch.StartNew();
                Outcome outcome;
                try
                {
                    outcome = await TakeAndReplayAsync(sequence, scheduled[sequence]);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    outcome = new Outcome(sequence, sequence.Split(' ', StringSplitOptions.RemoveEmptyEntries))
                    {
                        Order = scheduled[sequence],
                        Error = $"{e.GetType().Name}: {e.Message}",
                    };
                }
                outcomes[sequence] = outcome;
                if (PartnerOf(outcome) is { } before && scheduled.TryAdd(before, scheduled.Count))
                {
                    Interlocked.Increment(ref pending);
                    queue.Enqueue(before);
                }
                var verdict = Judge(outcome, null);
                lock (gate)
                {
                    File.AppendAllText(
                        log,
                        $"{++done}\t{clock.ElapsedMilliseconds}\t{outcome.Times}\t{Row(outcome, verdict)[0]}\t{string.Join(',', verdict.Broken)}\n");
                }
                Interlocked.Decrement(ref pending);
            }
        }
    }
}

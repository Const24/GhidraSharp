using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using Const24.GhidraSharp.Mcp.Tools;
using static Const24.GhidraSharp.Tests.Integration.StructBench;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// Sequences of define_struct and set_type calls taken live on the struct bench, each journal replayed on a rebuilt store
/// dry, wet and wet again, and judged by five properties: the named rows on every run, and with GHIDRASHARP_REPLAY_SWEEP a
/// population in tiers, with a failing sequence's row written to a TSV.
/// </summary>
[Trait("Category", "Integration")]
[Trait("Tier", "Correctness")]
[Collection("Ghidra servers")]
public sealed class ReplaySweepIntegrationTests
{
    // P0 a refused live call changes neither the program nor the journal. P1 dry and wet complete and report no failed,
    // conflict, unmapped or refused row. P2 wet leaves each place and type as live left it. P3 dry's report is wet's, as a
    // dry run reports what writing would do. P4 a second wet replay applies, fails and conflicts nothing, and leaves the
    // program as the first left it.
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private const string SweepVariable = "GHIDRASHARP_REPLAY_SWEEP";
    private const string Read = "RD";
    private const string Rec = "Rec";
    private static readonly string[] Places = [TableAt, "0x20a4", NextToTable, "0x20ac", PastTable, "0x20b4"];
    private static readonly string[] Buckets = ["applied", "existing", "failed", "conflict", "unmapped", "refused"];
    private static readonly string[] Composites = ["Structure", "Union", "Enum", "TypeDef"];

    private static readonly StructFieldEntry[] Rec8 = [new(0, "int", "a"), new(4, "int", "b")];
    private static readonly StructFieldEntry[] Rec12 = [.. Rec8, new(8, "int", "c")];
    private static readonly StructFieldEntry[] Rec4 = [new(0, "int", "a")];
    private static readonly StructFieldEntry[] Two4 = [new(0, "short", "x"), new(2, "short", "y")];
    private static readonly StructFieldEntry[] Two8 = [.. Two4, new(4, "int", "z")];

    private sealed class Live(PlacedBench bench)
    {
        public PlacedBench Bench { get; } = bench;

        // The types a call of the sequence stated by fields, which the next definition of the same name replaces.
        public HashSet<string> Made { get; } = new(StringComparer.Ordinal);
    }

    // One call: taken live, it says whether the program took it; taken on the layout model, whether the model expects it
    // taken. A call refused while a type it names stands made by no earlier call is refused for want of that type.
    private sealed record Step(string Name, Func<Live, Task<bool>> TakeAsync, Func<LayoutModel, bool> Expect)
    {
        public string[] Needs { get; init; } = [];

        public string[] Makes { get; init; } = [];
    }

    // The core letters, in the order the sweep enumerates them. A refused call stays in the sequence and the next one is taken.
    private static readonly Step[] Core =
    [
        Define("R8", Rec, Rec8, 8),
        Define("R12", Rec, Rec12, 12),
        Define("R4", Rec, Rec4, 4),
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
        }, _ => true),
    ];

    // Letters that reach Rec through another type, an array of it, a typedef of it, a struct holding it by value and a
    // pointer to it, and a second struct that grows beside it, with a place past the table for the pointer to stand at.
    private static readonly Step[] Reaching =
    [
        SetType("A0", TableAt, "Rec[2]"),
        new("TD", async live => Said(await DefineAsync(live.Bench, cSource: "typedef struct Rec RecT;")).Defined is true, model => model.Typedef("RecT", Rec))
        {
            Makes = ["RecT", Rec],
        },
        SetType("Y0", TableAt, "RecT"),
        Define("H", "Outer", [new(0, Rec, "r"), new(12, "int", "y")], 16, holds: Rec, byValue: true),
        SetType("O0", TableAt, "Outer"),
        Define("PS", "Ptr", [new(0, "Rec *", "p")], 4, holds: Rec),
        SetType("PB", PastTable, "Ptr"),
        SetType("IB", "0x20b4", "int"),
        Define("Q4", "Two", Two4, 4),
        Define("Q8", "Two", Two8, 8),
        SetType("W", "0x20a4", "Two"),
    ];

    private static readonly Step[] Alphabet = [.. Core, .. Reaching];

    // Made where no call of the sequence made it, else with replace, so that every call states a layout the program takes.
    private static Step Define(string name, string type, StructFieldEntry[] fields, int length, string? holds = null, bool byValue = false) =>
        new(name, async live =>
        {
            var defined = Said(await DefineAsync(live.Bench, type, fields, replace: live.Made.Contains(type))).Defined is true;
            if (defined)
            {
                live.Made.Add(type);
            }
            return defined;
        }, model => model.Define(type, length, holds, byValue))
        {
            Needs = holds is null ? [] : [holds],
            Makes = [type],
        };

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
    }, model => model.SetType(Convert.ToInt32(at, 16), type))
    {
        Needs = type is "int" or "short" ? [] : [type.Replace("[2]", "", StringComparison.Ordinal)],
    };

    // The int line a server before set_type's refusal of a clear that lets data held short grow (D-A2-12) wrote after a
    // read: the read's cached length let the call through, and it laid the int again where it stood.
    private static readonly Step OlderServersInt = new("I8'", async live =>
    {
        await live.Bench.Journal.AppendSetTypeAsync(live.Bench.Sha, NextToTable, "/int", "data", "int", "int");
        return true;
    }, _ => true);

    private static readonly Dictionary<string, Step> Steps = Alphabet
        .Append(OlderServersInt)
        .Concat(Sequences.Select(sequence => new Step(sequence, async live =>
        {
            await TakeLiveAsync(live.Bench, sequence);
            return true;
        }, _ => true)))
        .ToDictionary(step => step.Name, StringComparer.Ordinal);

    // The named rows share outcomes: a row's prefix through a refused call is often a row of its own.
    private static readonly ConcurrentDictionary<string, Outcome> Taken = new(StringComparer.Ordinal);

    // The named rows: each run takes them, and the sweep holds them in its population too.
    private static readonly string[] Named =
    [
        .. Sequences,
        "R8 I8 T0 R12 S8", // r6-new-2: refused where its clear would let Rec held short reach the place
        "R8 I8 T0 R12 RD S8", // r6-new-2 after a read, whose cached length once let the call through
        "R8 I8 T0 R12 T0", // r7-new-1: the way out that refusal names, Rec typed again to take its twelve bytes
        "R8 I8 T0 R12 S8 T0", // r7-new-1 after the refused try
        "R8 T0 I8 R12 I8'", // r6-new-1: the place typed on both sides of the replace, as an older server let it be
        "T0 R8 T0 I8 R12 S8", // control: a refused call first and last, and a journal that replays whole
        "R8 R4 T0 I4 R12", // Rec held short at four and grown: dry and wet agree, and the replay drops it
        "R4 A0 I8 R8 A0", // Rec held short through an array of it, then typed again
        "R8 TD I8 Y0 R12 Y0", // Rec held short through a typedef of it, then typed again
        "R8 H R12", // a replace refused, as it would lay out again a struct that holds Rec and is not stated
        "R4 I4 A0 T0", // Rec's array, then Rec at one place: the array's line stays, its clear took the int Rec's does not
    ];

    public static TheoryData<string> NamedRows => [.. Named];

    [Theory]
    [MemberData(nameof(NamedRows))]
    public async Task A_named_sequence_holds_the_five_replay_properties(string sequence)
    {
        var outcome = await TakenAsync(sequence);
        var partner = PartnerOf(outcome) is { } earlier ? await TakenAsync(earlier) : null;
        var verdict = Judge(outcome, partner);
        var refusals = new List<string>();
        foreach (var (through, before) in RefusalPairs(outcome).Where(pair => pair.Through != sequence))
        {
            var prefix = Judge(await TakenAsync(through), await TakenAsync(before));
            if (prefix.Broken.Contains("P0"))
            {
                refusals.Add($"P0 through '{through}': {prefix.Detail}");
            }
        }

        Assert.True(
            verdict.Broken.Count == 0 && refusals.Count == 0,
            $"{string.Join(", ", verdict.Broken)}: {string.Join(" / ", Row(outcome, verdict))} {string.Join(" / ", refusals)}");
    }

    [Fact]
    public async Task Every_sequence_up_to_a_length_holds_the_five_replay_properties()
    {
        Prerequisite.OptIn(SweepVariable, "The whole replay sweep");
        var parallel = Math.Clamp(Number("GHIDRASHARP_REPLAY_SWEEP_PARALLEL", 6), 1, 8);
        var seed = Number("GHIDRASHARP_REPLAY_SWEEP_SEED", Random.Shared.Next());
        var tsv = Environment.GetEnvironmentVariable("GHIDRASHARP_REPLAY_SWEEP_TSV") is { Length: > 0 } named
            ? Path.GetFullPath(named)
            : Path.Combine(Path.GetTempPath(), $"replay-sweep-{DateTime.UtcNow:yyyyMMdd'T'HHmmss'Z'}.tsv");

        var population = Environment.GetEnvironmentVariable("GHIDRASHARP_REPLAY_SWEEP_LIST") is { Length: > 0 } list
            ? Tiered("list", Listed(await File.ReadAllLinesAsync(list, Ct)))
            : Population(seed);
        var outcomes = await SweepAsync(population, parallel, tsv + ".log", $"seed {seed}");
        var failing = outcomes.Values
            .Select(outcome => (Outcome: outcome, Verdict: Judge(outcome, PartnerOf(outcome) is { } before ? outcomes.GetValueOrDefault(before) : null)))
            .Where(judged => judged.Verdict.Broken.Count > 0)
            .OrderBy(judged => judged.Outcome.Order)
            .ToList();
        await File.WriteAllLinesAsync(
            tsv,
            [string.Join('\t', "sequence", "tier", "broken", "first_difference", "live", "replayed", "dry", "wet", "second", "detail"),
             .. failing.Select(judged => string.Join('\t', Row(judged.Outcome, judged.Verdict)))],
            Ct);
        var misread = outcomes.Values
            .Select(outcome => (Outcome: outcome, Misread: ModelMisreads(outcome)))
            .Where(read => read.Misread is not null)
            .OrderBy(read => read.Outcome.Order)
            .ToList();
        await File.WriteAllLinesAsync(
            tsv + ".model.tsv",
            ["sequence\ttier\tmisread", .. misread.Select(read => $"{Marked(read.Outcome)}\t{read.Outcome.Tier}\t{read.Misread}")],
            Ct);

        var byProperty = failing.SelectMany(judged => judged.Verdict.Broken).GroupBy(p => p).OrderBy(p => p.Key, StringComparer.Ordinal);
        Assert.True(
            failing.Count == 0 && misread.Count == 0,
            $"{failing.Count} of {outcomes.Count} sequences break a property ({string.Join(", ", byProperty.Select(p => $"{p.Key} {p.Count()}"))}), "
            + $"each in {tsv}; the layout model misreads {misread.Count}, each in {tsv}.model.tsv");
    }

    private static int Number(string variable, int otherwise) =>
        int.TryParse(Environment.GetEnvironmentVariable(variable), out var value) && value >= 0 ? value : otherwise;

    // The tiers, each sequence in the first that takes it: the named rows, with the shapes no letter writes, a type a script
    // made and a line an older server wrote; every sequence of the core letters up to a length and of all letters up to
    // one call less; every sequence of the core letters up to a longer length that holds data short, and a sample of those
    // that do through the other letters; every sequence of all letters up to a length that types a place twice around a
    // replace; each sequence an earlier sweep found breaking a property; and a sample of longer sequences drawn afresh on
    // each run from the seed the log names.
    private static List<(string Sequence, string Tier)> Population(int seed)
    {
        var length = Number("GHIDRASHARP_REPLAY_SWEEP_LENGTH", 3);
        var held = Number("GHIDRASHARP_REPLAY_SWEEP_HELD", 5);
        var random = new Random(seed);
        var (reaching, retyped) = Shaped(held, Number("GHIDRASHARP_REPLAY_SWEEP_RETYPED", 4));
        random.Shuffle(System.Runtime.InteropServices.CollectionsMarshal.AsSpan(reaching));
        var regressions = Path.Combine(RepoLayout.Root!, "tests", "GhidraSharp.Tests", "Integration", "ReplaySweepRegressions.txt");

        return
        [
            .. Tiered("named", Named),
            .. Tiered("enumerated", Enumerate(Core, length).Concat(Enumerate(Alphabet, length - 1))),
            .. Tiered("held", Enumerate(Core, held).Where(sequence => Modeled(sequence).Model.HeldShort)),
            .. Tiered("held-reaching", reaching.Take(Number("GHIDRASHARP_REPLAY_SWEEP_HELD_SAMPLE", 300))),
            .. Tiered("retyped", retyped),
            .. Tiered("regression", Listed(File.ReadAllLines(regressions))),
            .. Tiered("random", Sample(random, Number("GHIDRASHARP_REPLAY_SWEEP_SAMPLE", 300), held)),
        ];
    }

    private static IEnumerable<(string Sequence, string Tier)> Tiered(string tier, IEnumerable<string> sequences) =>
        sequences.Select(sequence => (sequence, tier));

    // A list's sequences as the sweep spells them: a call the sweep marked refused is a call, and # starts a comment.
    private static IEnumerable<string> Listed(IEnumerable<string> lines) => lines
        .Where(line => line.Length > 0 && !line.StartsWith('#'))
        .Select(line => string.Join(' ', line.Replace("!", "", StringComparison.Ordinal).Split(' ', StringSplitOptions.RemoveEmptyEntries)));

    // Every sequence over the letters up to the length, shortest first and then in the letters' order. A read right after a
    // read and a read last are left out: the program and the journal are as before, and the standing read at the end reads
    // every place.
    private static IEnumerable<string> Enumerate(Step[] letters, int length)
    {
        List<IReadOnlyList<string>> level = [[]];
        for (var n = 0; ; n++)
        {
            foreach (var sequence in level.Where(Kept))
            {
                yield return string.Join(' ', sequence);
            }
            if (n >= length)
            {
                yield break;
            }
            level = [.. level.SelectMany(sequence => letters
                .Where(step => step.Name != Read || sequence.Count == 0 || sequence[^1] != Read)
                .Select(step => (IReadOnlyList<string>)[.. sequence, step.Name]))];
        }
    }

    private static bool Kept(IReadOnlyList<string> sequence) =>
        (sequence.Count == 0 || sequence[^1] != Read) && !sequence.Zip(sequence.Skip(1)).Any(pair => pair is (Read, Read));

    // Over all letters, every sequence up to the held length that holds data short and takes a letter outside the core, and
    // every one up to the retyped length that types a place twice around a replace, the model carried from each prefix to
    // the calls after it.
    private static (List<string> HeldReaching, List<string> Retyped) Shaped(int held, int retyped)
    {
        var (heldReaching, typedTwice) = (new List<string>(), new List<string>());
        Extend([], new LayoutModel());
        return (heldReaching, typedTwice);

        void Extend(List<string> sequence, LayoutModel model)
        {
            if (Kept(sequence) && model.HeldShort && sequence.Count <= held && sequence.Any(name => Reaching.Any(step => step.Name == name)))
            {
                heldReaching.Add(string.Join(' ', sequence));
            }
            if (Kept(sequence) && model.Retyped && sequence.Count <= retyped)
            {
                typedTwice.Add(string.Join(' ', sequence));
            }
            if (sequence.Count >= Math.Max(held, retyped))
            {
                return;
            }
            foreach (var step in Alphabet.Where(step => step.Name != Read || sequence.Count == 0 || sequence[^1] != Read))
            {
                var next = model.Clone();
                step.Expect(next);
                Extend([.. sequence, step.Name], next);
            }
        }
    }

    // Longer sequences than the held tier reaches, over every letter.
    private static IEnumerable<string> Sample(Random random, int count, int longest)
    {
        var drawn = new HashSet<string>(StringComparer.Ordinal);
        while (drawn.Count < count)
        {
            var sequence = Enumerable.Range(0, random.Next(longest + 1, longest + 4)).Select(_ => Alphabet[random.Next(Alphabet.Length)].Name).ToList();
            if (Kept(sequence) && drawn.Add(string.Join(' ', sequence)))
            {
                yield return string.Join(' ', sequence);
            }
        }
    }

    // The calls the layout model expects refused, and the model after them.
    private static (List<int> Refused, LayoutModel Model) Modeled(string sequence)
    {
        var model = new LayoutModel();
        var refused = new List<int>();
        var calls = sequence.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        for (var call = 0; call < calls.Length; call++)
        {
            if (!Steps[calls[call]].Expect(model))
            {
                refused.Add(call);
            }
        }
        return (refused, model);
    }

    // Where the model reads a sequence otherwise than live took it: the calls refused, or the data at a place. A sequence it
    // misreads is one the held tiers may have left out.
    private static string? ModelMisreads(Outcome outcome)
    {
        if (outcome.Error is not null || !outcome.Calls.All(name => Alphabet.Any(step => step.Name == name)))
        {
            return null;
        }
        var (refused, model) = Modeled(outcome.Sequence);
        if (!refused.SequenceEqual(outcome.Refused))
        {
            return $"refused calls {string.Join(',', refused)} against live {string.Join(',', outcome.Refused)}";
        }
        var places = Places.Select(at => model.Standing(Convert.ToInt32(at, 16))).ToArray();
        var live = outcome.Live[^Places.Length..];
        return places.SequenceEqual(live) ? null : Difference(places, live);
    }

    // Each refused call, with the sequence through it and the one before it, trailing reads left out: the two read equal
    // live where the refusal changed nothing, as the program is never read before a call, which would cache lengths the
    // call then meets. A call refused for want of a type is paired only where it is last: the enumerated tiers hold every
    // such prefix up to their length.
    private static IEnumerable<(string Through, string Before)> RefusalPairs(Outcome outcome)
    {
        if (outcome.Error is not null)
        {
            yield break;
        }
        foreach (var call in outcome.Refused.Where(call => call == outcome.Calls.Length - 1 || !outcome.Wanting.Contains(call)))
        {
            var before = outcome.Calls[..call].ToList();
            while (before.Count > 0 && before[^1] == Read)
            {
                before.RemoveAt(before.Count - 1);
            }
            yield return (string.Join(' ', outcome.Calls[..(call + 1)]), string.Join(' ', before));
        }
    }

    private static string? PartnerOf(Outcome outcome) =>
        outcome.Refused.Count > 0 && outcome.Refused[^1] == outcome.Calls.Length - 1 ? RefusalPairs(outcome).LastOrDefault().Before : null;

    private sealed record Outcome(string Sequence, string[] Calls)
    {
        public int Order { get; init; }

        public string Tier { get; init; } = "named";

        public List<int> Refused { get; } = [];

        public List<int> Wanting { get; } = [];

        public List<string> JournalWrites { get; } = [];

        public string[] Live { get; set; } = [];

        public string[] Replayed { get; set; } = [];

        public string[] AfterSecond { get; set; } = [];

        public Report Dry { get; set; } = Report.None;

        public Report Wet { get; set; } = Report.None;

        public Report Second { get; set; } = Report.None;

        public string? Error { get; set; }

        public string Times { get; set; } = "";
    }

    private sealed record Report(bool Completed, Dictionary<string, Dictionary<string, int>> Buckets)
    {
        public static readonly Report None = new(false, []);

        public static Report Of(object report) => new(
            (bool)ToolReply.Field(report, "completed")!,
            ReplaySweepIntegrationTests.Buckets.ToDictionary(bucket => bucket, bucket => Bucket(report, bucket), StringComparer.Ordinal));

        public bool Clean => Completed && Buckets.Where(bucket => bucket.Key is not ("applied" or "existing")).All(bucket => bucket.Value.Count == 0);

        public override string ToString() =>
            (Completed ? "" : "stopped ") + string.Join(' ', ReplaySweepIntegrationTests.Buckets.Select(bucket =>
                $"{bucket}{{{string.Join(',', Buckets.GetValueOrDefault(bucket, []).OrderBy(kind => kind.Key, StringComparer.Ordinal).Select(kind => $"{kind.Key}:{kind.Value}"))}}}"));
    }

    private sealed record Verdict(List<string> Broken, string FirstDifference, string Detail);

    private static async Task<Outcome> TakenAsync(string sequence)
    {
        if (!Taken.TryGetValue(sequence, out var outcome))
        {
            outcome = await TakeAndReplayAsync(sequence);
            Taken[sequence] = outcome;
        }
        return outcome;
    }

    private static async Task<Outcome> TakeAndReplayAsync(string sequence, int order = 0, string tier = "named")
    {
        var outcome = new Outcome(sequence, sequence.Split(' ', StringSplitOptions.RemoveEmptyEntries)) { Order = order, Tier = tier };
        var clock = Stopwatch.StartNew();
        var laps = new List<long>();
        await using var bench = Bench();
        await bench.OpenAsync();
        laps.Add(clock.ElapsedMilliseconds);
        var live = new Live(bench);
        var made = new HashSet<string>(StringComparer.Ordinal);
        for (var call = 0; call < outcome.Calls.Length; call++)
        {
            var step = Steps[outcome.Calls[call]];
            var lines = await JournalLinesAsync(bench);
            if (await step.TakeAsync(live))
            {
                made.UnionWith(step.Makes);
                continue;
            }
            outcome.Refused.Add(call);
            if (!step.Needs.All(made.Contains))
            {
                outcome.Wanting.Add(call);
            }
            var after = await JournalLinesAsync(bench);
            if (after != lines)
            {
                outcome.JournalWrites.Add($"{outcome.Calls[call]} at {call + 1} was refused and the journal went from {lines} lines to {after}");
            }
        }
        outcome.Live = await StandingAsync(bench);
        laps.Add(clock.ElapsedMilliseconds);

        await bench.RebuildAsync();
        laps.Add(clock.ElapsedMilliseconds);
        outcome.Dry = Report.Of(await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun: true, ct: Ct));
        outcome.Wet = Report.Of(await bench.ReplayAsync());
        outcome.Replayed = await StandingAsync(bench);
        outcome.Second = Report.Of(await bench.ReplayAsync());
        outcome.AfterSecond = await StandingAsync(bench);
        laps.Add(clock.ElapsedMilliseconds);
        outcome.Times = $"open {laps[0]} calls {laps[1] - laps[0]} rebuild {laps[2] - laps[1]} replays {laps[3] - laps[2]} ms";
        return outcome;
    }

    private static async Task<int> JournalLinesAsync(PlacedBench bench) => (await bench.Journal.ReadAsync(bench.Sha, Ct)).Count;

    // Every struct, union, enum and typedef the program holds, by path, with its length and members, and for a struct with
    // none what a definition of it would be; then the data at each place: what live left and what a replay has to leave.
    private static async Task<string[]> StandingAsync(PlacedBench bench)
    {
        var standing = new List<string>();
        var types = await bench.WithClientAsync(client => client.ListDataTypesAsync(ct: Ct));
        foreach (var type in types.Where(type => Composites.Contains(type.Kind)).OrderBy(type => type.Path, StringComparer.Ordinal))
        {
            var line = $"{type.Path}: {type.Kind} of {type.Length}";
            if (type.Kind is "Structure" or "Union")
            {
                var layout = await bench.WithClientAsync(client => client.GetDataTypeAsync(type.Name, Ct));
                line += layout.Members.Count > 0
                    ? $" {{{string.Join(", ", layout.Members.Select(member => $"{member.Offset}+{member.Length} {member.DataType} {member.FieldName}"))}}}"
                    : $" empty, {await CompletionAsync(bench, type.Name)}";
            }
            standing.Add(line);
        }
        foreach (var at in Places)
        {
            var data = await bench.WithClientAsync(client => client.GetDataAtAsync(at, Ct));
            standing.Add($"{at}: {data.DataType} of {data.Length}");
        }
        return [.. standing];
    }

    // A struct a typedef named before any definition stands empty as C's incomplete type, which a definition completes; one
    // stated empty is replaced. A check-only definition tells the two apart and writes nothing.
    private static async Task<string> CompletionAsync(PlacedBench bench, string name)
    {
        var outcome = await bench.WithClientAsync(client =>
            client.DefineStructAsync(name, [new StructField(0, "char", "probe")], replace: true, checkOnly: true, ct: Ct));
        return outcome.Refusal is { } refusal
            ? $"refused {refusal}"
            : $"would be {string.Join(',', outcome.Types.Where(type => type.Name == name).Select(type => type.Outcome))}";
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
        if (!outcome.Dry.Clean || !outcome.Wet.Clean)
        {
            broken.Add("P1");
        }
        if (!outcome.Live.SequenceEqual(outcome.Replayed))
        {
            broken.Add("P2");
            first = first.Length > 0 ? first : Difference(outcome.Live, outcome.Replayed);
        }
        if (outcome.Dry.ToString() != outcome.Wet.ToString())
        {
            broken.Add("P3");
        }
        var second = outcome.Second.Buckets;
        if (second["applied"].Count > 0 || second["failed"].Count > 0 || second["conflict"].Count > 0 || !outcome.Replayed.SequenceEqual(outcome.AfterSecond))
        {
            broken.Add("P4");
            if (!outcome.Replayed.SequenceEqual(outcome.AfterSecond))
            {
                detail.Add($"the second replay left {Difference(outcome.Replayed, outcome.AfterSecond)}");
            }
        }
        return new(broken, first, string.Join("; ", detail));
    }

    // The first place or type two standings disagree on, and what each side holds there; absent where a side has none.
    private static string Difference(string[] expected, string[] actual)
    {
        static Dictionary<string, string> Keyed(string[] standing) => standing.ToDictionary(
            line => line[..line.IndexOf(':', StringComparison.Ordinal)],
            line => line[(line.IndexOf(':', StringComparison.Ordinal) + 2)..],
            StringComparer.Ordinal);
        var (left, right) = (Keyed(expected), Keyed(actual));
        var label = left.Keys.Concat(right.Keys).Distinct(StringComparer.Ordinal)
            .FirstOrDefault(label => left.GetValueOrDefault(label) != right.GetValueOrDefault(label));
        return label is null ? "" : $"{label}: {left.GetValueOrDefault(label, "absent")} -> {right.GetValueOrDefault(label, "absent")}";
    }

    private static string Marked(Outcome outcome) =>
        string.Join(' ', outcome.Calls.Select((call, i) => outcome.Refused.Contains(i) ? call + "!" : call));

    private static string[] Row(Outcome outcome, Verdict verdict) =>
    [
        Marked(outcome),
        outcome.Tier,
        string.Join(',', verdict.Broken),
        verdict.FirstDifference,
        string.Join(" | ", outcome.Live),
        string.Join(" | ", outcome.Replayed),
        outcome.Dry.ToString(),
        outcome.Wet.ToString(),
        outcome.Second.ToString(),
        verdict.Detail.ReplaceLineEndings(" ").Replace('\t', ' '),
    ];

    // Each sequence on a bench of its own, at most `parallel` at once, and for each refused call the sequences through it
    // and before it taken too where the sweep holds no such sequence. A line per sequence goes to the log as it ends.
    private static async Task<ConcurrentDictionary<string, Outcome>> SweepAsync(
        IEnumerable<(string Sequence, string Tier)> population, int parallel, string log, string header)
    {
        var outcomes = new ConcurrentDictionary<string, Outcome>(StringComparer.Ordinal);
        var scheduled = new ConcurrentDictionary<string, (int Order, string Tier)>(StringComparer.Ordinal);
        var queue = new ConcurrentQueue<string>();
        foreach (var (sequence, tier) in population)
        {
            if (scheduled.TryAdd(sequence, (scheduled.Count, tier)))
            {
                queue.Enqueue(sequence);
            }
        }
        var tiers = scheduled.Values.GroupBy(entry => entry.Tier).Select(group => string.Create(CultureInfo.InvariantCulture, $"{group.Key} {group.Count()}"));
        var pending = scheduled.Count;
        var done = 0;
        var gate = new object();
        await File.WriteAllTextAsync(log, $"{scheduled.Count} sequences ({string.Join(", ", tiers)}), {parallel} benches at once, {header}\n", Ct);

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
                var (order, tier) = scheduled[sequence];
                Outcome outcome;
                try
                {
                    outcome = await TakeAndReplayAsync(sequence, order, tier);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    outcome = new Outcome(sequence, sequence.Split(' ', StringSplitOptions.RemoveEmptyEntries))
                    {
                        Order = order,
                        Tier = tier,
                        Error = $"{e.GetType().Name}: {e.Message}",
                    };
                }
                outcomes[sequence] = outcome;
                foreach (var (through, before) in RefusalPairs(outcome))
                {
                    foreach (var paired in new[] { through, before })
                    {
                        lock (gate)
                        {
                            if (scheduled.TryAdd(paired, (scheduled.Count, "partner")))
                            {
                                Interlocked.Increment(ref pending);
                                queue.Enqueue(paired);
                            }
                        }
                    }
                }
                var verdict = Judge(outcome, null);
                lock (gate)
                {
                    File.AppendAllText(log, $"{++done}\t{clock.ElapsedMilliseconds}\t{outcome.Times}\t{Marked(outcome)}\t{tier}\t{string.Join(',', verdict.Broken)}\n");
                }
                Interlocked.Decrement(ref pending);
            }
        }
    }
}

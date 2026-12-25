using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Const24.GhidraSharp.Mcp;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Tools;
using ModelContextProtocol;
using static Const24.GhidraSharp.Tests.Integration.StructBench;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// Sequences of define_struct, set_type, clear_data, bookmark and comment calls taken live on the struct bench, each
/// journal replayed on the live program and on a rebuilt store, and judged by eight properties: a release check, run
/// with GHIDRASHARP_REPLAY_SWEEP before a release candidate, its named rows and a population in tiers, with a failing
/// sequence's row written to a TSV (D216), and every take's record to the file beside it.
/// </summary>
[Trait("Category", "Integration")]
[Trait("Tier", "Release")]
[Collection(SerialCore.Name)]
public sealed partial class ReplaySweepIntegrationTests
{
    // P0 a refused live call changes neither the program nor the journal. P1 dry and wet complete and report no failed,
    // conflict, unmapped, refused or other_form row. P2 wet leaves each place and type as live left it. P3 dry's report is
    // wet's, as a dry run reports what writing would do. P4 a second wet replay applies, conflicts and fails nothing, and
    // changes no place, type, bookmark or comment. P5 dry and wet on the live program, which carries its journal, apply,
    // fail and conflict nothing, and leave every place, type, bookmark and comment as live left them. P6 wet leaves each
    // bookmark and comment live holds, one to one, and nothing else (MarkupKept). P7 a sequence with a call that spells its
    // address otherwise than the alphabet does holds P1 to P6, its lines keyed by the address the program resolves (KeyOf).
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private const string SweepVariable = "GHIDRASHARP_REPLAY_SWEEP";
    private const string Read = "RD";
    private const string Rec = "Rec";
    private static readonly string[] Places = [TableAt, "0x20a4", NextToTable, "0x20ac", PastTable, "0x20b4"];
    private static readonly string[] Buckets = ["applied", "existing", "failed", "conflict", "unmapped", "refused", "other_form"];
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

        // The address as the call gives it.
        public string? At { get; init; }

        // Given otherwise than the alphabet's 0x and lowercase digits: with a space's name, uppercase or leading zeros.
        public bool Spelled => At is { } at && at != $"0x{OffsetOf(at):x}";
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

    // Letters that take a type off: clear_data of the item at or around 0x20a0, which may be Rec, and 0x20a8; set_type of
    // undefined4 at 0x20b4 and of undefined, a clear, at 0x20a8; and an array of two ints laid at 0x20a0 over the places
    // typed before it. Every release had the last three, and rc.2 the clears too.
    private static readonly Step[] Clearing =
    [
        Clear("C0", TableAt),
        Clear("C8", NextToTable),
        SetType("UB", "0x20b4", "undefined4"),
        SetType("X8", NextToTable, "undefined"),
        SetType("N0", TableAt, "int[2]"),
    ];

    // The letters that lay or take data, which the held, held-reaching, retyped and random tiers take.
    private static readonly Step[] Data = [.. Core, .. Reaching, .. Clearing];

    // Bookmarks and comments at 0x20a0, where data letters act, so that a type or a clear meets them, and one of each at
    // 0x20c0, where none does (Aside). A bookmark letter is B, then the category of its Note if it names one, then its words if it
    // has any: Bxa is a Note in x holding a, B one with neither. A comment letter is its slot, E for Eol, P for Pre and L
    // for Plate, then its words, and E alone clears Eol. The words f are those at 0x20c0.
    private const string AsideAt = "0x20c0";

    private static readonly Step[] Bookmarks =
    [
        Bookmark("Bxa", TableAt, "x", "a"),
        Bookmark("Byb", TableAt, "y", "b"),
        Bookmark("Bc", TableAt, null, "c"),
        Bookmark("Bxd", TableAt, "x", "d"), // over Bxa's
        Bookmark("Be", TableAt, null, "e"), // over Bc's, in the empty category
        Bookmark("B", TableAt, null, null),
        Bookmark("Bya", TableAt, "y", "a"), // Bxa's words in another category
    ];

    private static readonly Step[] Comments =
    [
        Comment("Ea", TableAt, "Eol", "a"),
        Comment("Pb", TableAt, "Pre", "b"),
        Comment("Lc", TableAt, "Plate", "c"),
        Comment("Ed", TableAt, "Eol", "d"), // over Ea's
        Comment("E", TableAt, "Eol", ""), // a clear
        Comment("Pa", TableAt, "Pre", "a"), // Ea's words in another slot
    ];

    private static readonly Step[] Aside = [Bookmark("Bxf", AsideAt, "x", "f"), Comment("Ef", AsideAt, "Eol", "f")];

    // Letters of the alphabet again with their address in another spelling the tools take, which the program resolves to the
    // same address: r gives the default space's name, ram:20a0 and ram:20a4, and z 0x, uppercase digits and leading zeros.
    // The held, held-reaching, retyped and data-only random tiers take none of them.
    private const string NamedTable = "ram:20a0";
    private const string PaddedTable = "0x000020A0";

    private static readonly Step[] Spelling =
    [
        Comment("rEa", NamedTable, "Eol", "a"),
        Comment("rPb", NamedTable, "Pre", "b"),
        Bookmark("rBxa", NamedTable, "x", "a"),
        Bookmark("rBc", NamedTable, null, "c"),
        SetType("rI4", "ram:20a4", "int"),
        Comment("zEa", PaddedTable, "Eol", "a"),
        Bookmark("zBxa", PaddedTable, "x", "a"),
    ];

    private static readonly Step[] Annotating = [.. Bookmarks, .. Comments, .. Aside, .. Spelling.Where(step => step.Name != "rI4")];

    private static readonly Step[] Alphabet = [.. Data, .. Bookmarks, .. Comments, .. Aside, .. Spelling];

    private static bool SpelledIn(IEnumerable<string> calls) => calls.Any(call => Steps.TryGetValue(call, out var step) && step.Spelled);

    // Where the sweep reads bookmarks besides the places a journal's bookmark lines name; it reads comments over the program.
    private static readonly string[] AnnotationPlaces = [TableAt, AsideAt];

    private static Step Bookmark(string name, string at, string? category, string? note) => new(name, async live =>
    {
        await AnnotationTools.Bookmark(live.Bench.Sessions, live.Bench.Journal, live.Bench.ProgramId, at, note, category, Ct);
        return true;
    }, model => model.Bookmark((int)OffsetOf(at), category ?? "", note ?? ""))
    {
        At = at,
    };

    private static Step Comment(string name, string at, string slot, string text) => new(name, async live =>
    {
        await AnnotationTools.Comment(live.Bench.Sessions, live.Bench.Journal, live.Bench.ProgramId, at, text, slot, Ct);
        return true;
    }, model => model.Comment((int)OffsetOf(at), slot, text))
    {
        At = at,
    };

    private static bool Annotated(IEnumerable<string> calls) => calls.Any(call => Annotating.Any(step => step.Name == call));

    // For the named rows only: Kx and Ky bookmark 0x20b0 in categories x and y, and Ha and Hb comment 0x20e0 in Eol at
    // "0x20e0" and at "ram:000020e0".
    private const string SpelledAt = "0x20e0";

    private static readonly Step[] Cases =
    [
        Bookmark("Kx", PastTable, "x", "first words"),
        Bookmark("Ky", PastTable, "y", "second words"),
        Comment("Ha", SpelledAt, "Eol", "a words"),
        Comment("Hb", "ram:000020e0", "Eol", "b words"),
    ];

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
        catch (GhidraException e) when (Refused(e))
        {
            return false;
        }
    }, model => model.SetType((int)OffsetOf(at), type))
    {
        Needs = ElementOf(type) is "int" or "short" or "undefined" or "undefined4" ? [] : [ElementOf(type)],
        At = at,
    };

    private static string ElementOf(string type) => type.Replace("[2]", "", StringComparison.Ordinal);

    // A clear of nothing writes nothing and is no refusal.
    private static Step Clear(string name, string at) => new(name, async live =>
    {
        try
        {
            await AnnotationTools.ClearData(live.Bench.Sessions, live.Bench.Journal, live.Bench.ProgramId, at, ct: Ct);
            return true;
        }
        catch (Exception e) when (e is McpException or GhidraException && Refused(e))
        {
            return false;
        }
    }, model => model.Clear((int)OffsetOf(at)))
    {
        At = at,
    };

    private static readonly Dictionary<string, Step> Steps = Alphabet
        .Append(SetType("XB", "0x20b4", "undefined"))
        .Concat(Cases)
        .Concat(Sequences.Select(sequence => new Step(sequence, async live =>
        {
            await TakeLiveAsync(live.Bench, sequence);
            return true;
        }, _ => true)))
        .ToDictionary(step => step.Name, StringComparer.Ordinal);

    /// <summary>The sweep's letters as calls on a bench of another test's: each says whether the program took it.</summary>
    internal static Func<string, Task<bool>> LettersOn(PlacedBench bench)
    {
        var live = new Live(bench);
        return letter => Steps[letter].TakeAsync(live);
    }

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
        "T0 R8 T0 I8 R12 S8", // control: a refused call first and last, and a journal that replays whole
        "R8 R4 T0 I4 R12", // Rec held short at four and grown: dry and wet agree, and the replay drops it
        "R4 A0 I8 R8 A0", // Rec held short through an array of it, then typed again
        "R8 TD I8 Y0 R12 Y0", // Rec held short through a typedef of it, then typed again
        "R8 H R12", // a replace refused, as it would lay out again a struct that holds Rec and is not stated
        "R4 I4 A0 T0", // Rec's array, then Rec at one place: the array's line stays, its clear took the int Rec's does not
        "R8 T0 UB R12 I8", // a place a step typed holds undefined4, which a replay reads as no data
        "R8 T0 XB R12 I8", // the same with undefined, a clear
        "Kx Ky", // two bookmarks of one type at one place, in two categories
        "Ha Hb", // A2's third check, F3: two comments in one slot at one address in two spellings, the later standing
        "N0 rI4", // F3 again: the int's old names the array's place in the other spelling
    ];

    public static TheoryData<string> NamedRows => [.. Named];

    [Theory]
    [MemberData(nameof(NamedRows))]
    public async Task A_named_sequence_holds_the_eight_replay_properties(string sequence)
    {
        Prerequisite.OptIn(SweepVariable, "The replay sweep's named rows");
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
    public async Task Every_sequence_up_to_a_length_holds_the_eight_replay_properties()
    {
        Prerequisite.OptIn(SweepVariable, "The whole replay sweep");
        var parallel = Math.Clamp(Number("GHIDRASHARP_REPLAY_SWEEP_PARALLEL", 6), 1, 8);
        // A resumed run is the stopped one: its TSV, and its seed unless one is stated, which SweepAsync then holds to it.
        var stopped = Environment.GetEnvironmentVariable(ResumeVariable) is { Length: > 0 } resume ? Path.GetFullPath(resume) : null;
        var named = Environment.GetEnvironmentVariable("GHIDRASHARP_REPLAY_SWEEP_TSV") is { Length: > 0 } stated ? Path.GetFullPath(stated) : null;
        Assert.True(
            stopped is null || named is null || string.Equals(stopped, named, StringComparison.OrdinalIgnoreCase),
            $"{ResumeVariable} names the run's TSV, {stopped}, and GHIDRASHARP_REPLAY_SWEEP_TSV another, {named}");
        var seed = Number("GHIDRASHARP_REPLAY_SWEEP_SEED", stopped is null ? Random.Shared.Next() : await StoppedSeedAsync(stopped));
        var tsv = stopped ?? named ?? Path.Combine(SuiteTemp.Machine, $"replay-sweep-{DateTime.UtcNow:yyyyMMdd'T'HHmmss'Z'}.tsv");

        var listed = Environment.GetEnvironmentVariable("GHIDRASHARP_REPLAY_SWEEP_LIST") is { Length: > 0 } list
            ? Listed(await File.ReadAllLinesAsync(list, Ct)).ToList()
            : null;
        var population = (listed is null ? Population(seed) : Tiered("list", listed)).ToList();
        var orderSeed = int.TryParse(Environment.GetEnvironmentVariable(OrderSeedVariable), out var ordered) ? ordered : (int?)null;
        var takes = population.Select(row => new Take(row.Sequence, RowRole, row.Tier)).ToList();
        // A list is named by its sequences, so that a resumed run takes the same one wherever the file lies.
        var header = string.Join('\t', $"seed {seed}", $"commit {Commit()}", $"list {(listed is null ? "none" : Hash(string.Join('\n', listed)))}");
        KeptRules? kept = null;
        if (ServersOf(Environment.GetEnvironmentVariable(ServersVariable)) == KeptServers)
        {
            var tierOf = population.GroupBy(row => row.Sequence, StringComparer.Ordinal).ToDictionary(group => group.Key, group => group.First().Tier, StringComparer.Ordinal);
            takes.AddRange(Twinned([.. population.Select(row => row.Sequence)], orderSeed ?? seed).Select(sequence => new Take(sequence, TwinRole, tierOf[sequence])));
            var heap = Number("GHIDRASHARP_REPLAY_SWEEP_KEPT_HEAP_MB", KeptHeapMb);
            var every = Number("GHIDRASHARP_REPLAY_SWEEP_RECYCLE", RecycleEvery);
            var bound = (Number("GHIDRASHARP_REPLAY_SWEEP_MEMORY_GIB", 24) * (1L << 30) / parallel) - (Number("GHIDRASHARP_REPLAY_SWEEP_TWIN_PEAK_MB", TwinPeakMb) * (1L << 20));
            kept = new(every, bound, async () => await KeptPair.StartAsync(heap));
            header += FormattableString.Invariant($"\ta pair recycled every {every} rows or past {Mb(bound)} MB, kept heap {heap} MB");
        }
        var swept = await SweepAsync(takes, parallel, tsv, header, kept: kept, orderSeed: orderSeed, resume: stopped is not null);
        var (failing, misread) = await WriteVerdictsAsync(tsv, swept.Outcomes);

        var byProperty = failing.SelectMany(judged => judged.Verdict.Broken).GroupBy(p => p).OrderBy(p => p.Key, StringComparer.Ordinal);
        Assert.True(
            failing.Count == 0 && misread == 0 && swept.TwinMismatches == 0 && swept.CanaryMismatches == 0,
            $"{failing.Count} of {swept.Outcomes.Count} sequences break a property ({string.Join(", ", byProperty.Select(p => $"{p.Key} {p.Count()}"))}), "
            + $"each in {tsv}; the layout model misreads {misread}, each in {tsv}.model.tsv; {swept.TwinMismatches} twins and "
            + $"{swept.CanaryMismatches} canaries differ from the cold takes beside them, each in {tsv}.log");
    }

    // The run's TSV of the sequences that break a property, and its model.tsv of those the layout model misreads, from every
    // row the run holds, a resumed run's rows from before its stop among them.
    private static async Task<(List<(Outcome Outcome, Verdict Verdict)> Failing, int Misread)> WriteVerdictsAsync(string tsv, IReadOnlyDictionary<string, Outcome> outcomes)
    {
        var failing = outcomes.Values
            .Select(outcome => (Outcome: outcome, Verdict: Judge(outcome, PartnerOf(outcome) is { } before ? outcomes.GetValueOrDefault(before) : null)))
            .Where(judged => judged.Verdict.Broken.Count > 0)
            .OrderBy(judged => judged.Outcome.Order)
            .ToList();
        await File.WriteAllLinesAsync(
            tsv,
            [string.Join('\t', "sequence", "tier", "broken", "first_difference", "live", "replayed", "live_annotations", "replayed_annotations", "dry", "wet", "second", "on_live", "rows", "detail"),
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
        return (failing, misread.Count);
    }

    // What a resumed run has to be as the stopped one was, each a field of the log's first line: a list run's list, the
    // seed its population or its twins are drawn from, the commit, the servers and the order its takes run in.
    private static readonly string[] RunIdentity = ["commit", "seed", "list", "servers", "order seed"];

    private static string? IdentityOf(string first, string key) =>
        first.Split('\t').FirstOrDefault(field => field.StartsWith(key + " ", StringComparison.Ordinal))?[(key.Length + 1)..];

    private static async Task<int> StoppedSeedAsync(string tsv) =>
        File.Exists(tsv + ".log") && (await File.ReadAllLinesAsync(tsv + ".log", Ct)).FirstOrDefault() is { } first
            && int.TryParse(IdentityOf(first, "seed"), CultureInfo.InvariantCulture, out var seed)
            ? seed
            : Random.Shared.Next();

    private static int Number(string variable, int otherwise) =>
        int.TryParse(Environment.GetEnvironmentVariable(variable), out var value) && value >= 0 ? value : otherwise;

    // The tiers, each sequence in the first that takes it: the named rows, with the shapes no letter writes and a type a
    // script made; every sequence of the core letters up to a length and of the data letters up to one call less, every
    // sequence of up to two calls that takes a bookmark or comment letter, and every sequence of the bookmark letters at
    // 0x20a0, and of the comment letters there, up to three calls, as a letter at 0x20c0 shares no fold key with them;
    // every sequence of the core letters up to a longer length that holds data short, and a sample of those of the data
    // letters that do through letters outside the core; every sequence of the data letters up to a length that types a
    // place twice around a replace; each sequence an earlier sweep found breaking a property; and two samples of longer
    // sequences drawn afresh on each run from the seed the log names, one over the data letters and one over all letters
    // that takes a bookmark or comment letter. A spelling letter is in every sequence of up to two calls with every letter.
    private static List<(string Sequence, string Tier)> Population(int seed)
    {
        var length = Number("GHIDRASHARP_REPLAY_SWEEP_LENGTH", 3);
        var held = Number("GHIDRASHARP_REPLAY_SWEEP_HELD", 5);
        var random = new Random(seed);
        var (reaching, retyped) = Shaped(held, Number("GHIDRASHARP_REPLAY_SWEEP_RETYPED", 4));
        random.Shuffle(System.Runtime.InteropServices.CollectionsMarshal.AsSpan(reaching));
        var regressions = Path.Combine(RepoLayout.Root!, "tests", "GhidraSharp.Tests", "Integration", "ReplaySweepRegressions.txt");
        var annotatedLength = Number("GHIDRASHARP_REPLAY_SWEEP_ANNOTATED", 3);
        var enumerated = Enumerate(Core, length)
            .Concat(Enumerate(Data, length - 1))
            .Concat(Enumerate(Alphabet, annotatedLength - 1).Where(sequence => Annotated(sequence.Split(' ')) || SpelledIn(sequence.Split(' '))))
            .Concat(Enumerate(Bookmarks, annotatedLength))
            .Concat(Enumerate(Comments, annotatedLength))
            .Distinct(StringComparer.Ordinal)
            .ToList();

        return
        [
            .. Tiered("named", Named),
            .. Tiered("enumerated", enumerated),
            .. Tiered("held", Enumerate(Core, held).Where(sequence => Modeled(sequence).Model.HeldShort)),
            .. Tiered("held-reaching", reaching.Take(Number("GHIDRASHARP_REPLAY_SWEEP_HELD_SAMPLE", 300))),
            .. Tiered("retyped", retyped),
            .. Tiered("regression", Listed(File.ReadAllLines(regressions))),
            .. Tiered("random", Sample(random, Data, Number("GHIDRASHARP_REPLAY_SWEEP_SAMPLE", 300), held)),
            .. Tiered("random-annotated", Sample(random, Alphabet, Number("GHIDRASHARP_REPLAY_SWEEP_ANNOTATED_SAMPLE", 150), held, Annotated)),
        ];
    }

    private static string[] Calls(string sequence) => sequence.Split(' ', StringSplitOptions.RemoveEmptyEntries);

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

    // Over the data letters, every sequence up to the held length that holds data short and takes a letter outside the core,
    // and every one up to the retyped length that types a place twice around a replace, the model carried from each prefix
    // to the calls after it.
    private static (List<string> HeldReaching, List<string> Retyped) Shaped(int held, int retyped)
    {
        var (heldReaching, typedTwice) = (new List<string>(), new List<string>());
        Extend([], new LayoutModel());
        return (heldReaching, typedTwice);

        void Extend(List<string> sequence, LayoutModel model)
        {
            if (Kept(sequence) && model.HeldShort && sequence.Count <= held && sequence.Any(name => !Core.Any(step => step.Name == name)))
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
            foreach (var step in Data.Where(step => step.Name != Read || sequence.Count == 0 || sequence[^1] != Read))
            {
                var next = model.Clone();
                step.Expect(next);
                Extend([.. sequence, step.Name], next);
            }
        }
    }

    // Longer sequences than the held tier reaches, over the letters given, each one the filter takes.
    private static IEnumerable<string> Sample(Random random, Step[] letters, int count, int longest, Func<IEnumerable<string>, bool>? taken = null)
    {
        var drawn = new HashSet<string>(StringComparer.Ordinal);
        while (drawn.Count < count)
        {
            var sequence = Enumerable.Range(0, random.Next(longest + 1, longest + 4)).Select(_ => letters[random.Next(letters.Length)].Name).ToList();
            if (Kept(sequence) && (taken is null || taken(sequence)) && drawn.Add(string.Join(' ', sequence)))
            {
                yield return string.Join(' ', sequence);
            }
        }
    }

    // The calls the layout model expects refused, and the model after them.
    private static (List<int> Refused, LayoutModel Model) Modeled(string sequence) => Modeled(Calls(sequence));

    private static (List<int> Refused, LayoutModel Model) Modeled(string[] calls)
    {
        var model = new LayoutModel();
        var refused = new List<int>();
        for (var call = 0; call < calls.Length; call++)
        {
            if (!Steps[calls[call]].Expect(model))
            {
                refused.Add(call);
            }
        }
        return (refused, model);
    }

    // Where the model reads a sequence otherwise than live took it: the calls refused, the data at a place, or a bookmark or
    // comment. A sequence it misreads is one the held tiers may have left out.
    private static string? ModelMisreads(Outcome outcome)
    {
        if (outcome.Error is not null || !outcome.Calls.All(name => Alphabet.Any(step => step.Name == name)))
        {
            return null;
        }
        var (refused, model) = Modeled(outcome.Calls);
        if (!refused.SequenceEqual(outcome.Refused))
        {
            return $"refused calls {string.Join(',', refused)} against live {string.Join(',', outcome.Refused)}";
        }
        var places = Places.Select(at => model.Standing(Convert.ToInt32(at, 16))).ToArray();
        var live = outcome.Live[^Places.Length..];
        return !places.SequenceEqual(live) ? Difference(places, live)
            : !model.Annotations.SequenceEqual(outcome.LiveAnnotations) ? Difference(model.Annotations, outcome.LiveAnnotations)
            : null;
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
        public static Outcome Of(string sequence, int order, string tier) => new(sequence, ReplaySweepIntegrationTests.Calls(sequence)) { Order = order, Tier = tier };

        public int Order { get; init; }

        public string Tier { get; init; } = "named";

        public Report OnLiveDry { get; set; } = Report.None;

        public Report OnLiveWet { get; set; } = Report.None;

        public string[] OnLive { get; set; } = [];

        public List<int> Refused { get; } = [];

        public List<int> Wanting { get; } = [];

        public List<string> JournalWrites { get; } = [];

        public string[] Live { get; set; } = [];

        public string[] Replayed { get; set; } = [];

        public string[] AfterSecond { get; set; } = [];

        public Report Dry { get; set; } = Report.None;

        public Report Wet { get; set; } = Report.None;

        public Report Second { get; set; } = Report.None;

        // Each bookmark and comment, as Annotation spells it: live's, and after the replays on the live program, the wet
        // replay on the rebuilt store and the second.
        public string[] LiveAnnotations { get; set; } = [];

        public string[] OnLiveAnnotations { get; set; } = [];

        public string[] ReplayedAnnotations { get; set; } = [];

        public string[] AfterSecondAnnotations { get; set; } = [];

        // Each address the journal and the replays' rows give, as the program resolves it (P7): the engine's own print of
        // it, in AddressForm's form; an address the engine refuses is its own key.
        public Dictionary<string, string> Resolved { get; } = new(StringComparer.Ordinal);

        public string KeyOf(string? address) =>
            address is null ? "" : Resolved.TryGetValue(address, out var key) ? key : AddressForm.NormalizeIfAddress(address)!;

        // A row as P6 names it: its outcome, kind, the place it names and the words it wants.
        public string RowName(ReplayRow row) => $"{row.Outcome} {row.Kind} {Shown(KeyOf(row.Address))} '{row.Wanted ?? ""}'";

        // A call spells its address otherwise than the alphabet does, which P7 takes.
        public bool Spelled => SpelledIn(Calls);

        // The error as the TSV gives it, its class and its words; the record's digest holds the class alone, as the words
        // name the run's own paths and processes.
        public string? Error { get; set; }

        public string? ErrorClass { get; set; }

        // The journal's lines once the take ends, the replays' and the rebuild's import among them.
        public IReadOnlyList<MarkupEntry> Journal { get; set; } = [];

        // What the take was (Take) and the servers it ran on; a cold take's JVMs are its own, at index 0 on them.
        public string Role { get; set; } = RowRole;

        public string Servers { get; set; } = ColdServers;

        public string Pair { get; set; } = "";

        public int IndexOnPair { get; set; }

        public string Times { get; set; } = "";
    }

    private sealed record Report(bool Completed, Dictionary<string, Dictionary<string, int>> Buckets, IReadOnlyList<ReplayRow> Rows)
    {
        public static readonly Report None = new(false, [], []);

        // How the rebuilt project's import compares with the one before it, as the reply gives it; null on the live program.
        public JsonNode? Baseline { get; init; }

        public static Report Of(object report) => new(
            (bool)ToolReply.Field(report, "completed")!,
            ReplaySweepIntegrationTests.Buckets.ToDictionary(bucket => bucket, bucket => Bucket(report, bucket), StringComparer.Ordinal),
            ((Page<ReplayRow>)ToolReply.Field(report, "rows")!).Items)
        {
            Baseline = ToolReply.Field(report, "baseline") is { } baseline ? JsonSerializer.SerializeToNode(baseline, baseline.GetType(), RecordJson) : null,
        };

        public int Total(string bucket) => Buckets.GetValueOrDefault(bucket, []).Values.Sum();

        public IEnumerable<ReplayRow> FailedRows => Rows.Where(row => row.Outcome == "failed");

        // Complete, with no failed, conflict, unmapped, refused or other_form line.
        public bool Clean =>
            Completed && Total("failed") == 0 && Total("conflict") == 0 && Total("unmapped") == 0 && Total("refused") == 0 && Total("other_form") == 0;

        // What a replay on a program that carries its journal reports: it applied, failed and conflicted nothing.
        public bool Quiet => Completed && Buckets["applied"].Count == 0 && Buckets["failed"].Count == 0 && Buckets["conflict"].Count == 0;

        public override string ToString() =>
            (Completed ? "" : "stopped ") + string.Join(' ', ReplaySweepIntegrationTests.Buckets.Select(bucket =>
                $"{bucket}{{{string.Join(',', Buckets.GetValueOrDefault(bucket, []).OrderBy(kind => kind.Key, StringComparer.Ordinal).Select(kind => $"{kind.Key}:{kind.Value}"))}}}"));

        // The rows that are not clean, as the TSV gives them.
        public string RowsText => string.Join(", ", Rows.Where(row => row.Outcome != "existing").Select(row =>
            $"{row.Outcome} {row.Kind} {row.Address} {row.Reason}" + (row.Slot is { } slot ? $" in {slot}" : "")
            + (row.Current is { } current ? $" holding '{current}'" : "") + (row.Wanted is { } wanted ? $" wanting '{wanted}'" : "")));
    }

    // A place's key as the TSV shows it: 0x before bare digits.
    private static string Shown(string key) => key.Contains(':', StringComparison.Ordinal) || key.Length == 0 ? key : "0x" + key;

    // An address in any spelling the journal, a reply or the program gives: an optional space, 0x or not, hex digits; -1
    // for a name.
    private static long OffsetOf(string address)
    {
        var digits = address[(address.LastIndexOf(':') + 1)..];
        digits = digits.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? digits[2..] : digits;
        return long.TryParse(digits, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var at) ? at : -1;
    }

    // Each bookmark at the places given, each a key as KeyOf gives one, and each comment in the program, spelled as
    // Annotation reads them.
    private static async Task<string[]> AnnotationsAsync(PlacedBench bench, string[] places)
    {
        var standing = new List<string>();
        foreach (var at in places)
        {
            var bookmarks = await bench.WithClientAsync(client => client.GetBookmarksAsync(Shown(at), Ct));
            standing.AddRange(bookmarks.Select(mark => $"{LayoutModel.BookmarkKey(OffsetOf(mark.Address), mark.Type, mark.Category)}: {mark.Comment}"));
        }
        foreach (var commented in await bench.WithClientAsync(client => client.ListAllCommentsAsync(Ct)))
        {
            var comments = commented.Comments;
            foreach (var (slot, text) in new[] { (CommentType.Eol, comments.Eol), (CommentType.Pre, comments.Pre), (CommentType.Post, comments.Post), (CommentType.Plate, comments.Plate), (CommentType.Repeatable, comments.Repeatable) })
            {
                if (text.Length > 0)
                {
                    standing.Add($"{LayoutModel.CommentKey(OffsetOf(commented.Address), slot.ToString())}: {text}");
                }
            }
        }
        return [.. standing.Order(StringComparer.Ordinal)];
    }

    // P6: each bookmark and comment live holds stands after the wet replay on the rebuilt store, one to one, and nothing
    // else does.
    private static List<string> MarkupKept(Outcome outcome)
    {
        var live = outcome.LiveAnnotations.Select(Annotation.Of).ToList();
        var replayed = outcome.ReplayedAnnotations.Select(Annotation.Of).ToList();
        var broken = new List<string>();
        foreach (var mark in live)
        {
            if (!replayed.Remove(mark))
            {
                broken.Add($"{mark} is absent");
            }
        }
        broken.AddRange(replayed.Select(mark => $"{mark} stands, which live does not hold"));
        return broken;
    }

    // A bookmark or comment as the sweep reads one back: a bookmark's place is its type and category, a comment's its slot.
    // Its address is the program's own print, so its key is that print in AddressForm's form.
    private sealed record Annotation(string Kind, string At, string Place, string Text)
    {
        public static Annotation Of(string spelled)
        {
            var colon = spelled.IndexOf(':', StringComparison.Ordinal);
            var words = spelled[..colon].Split(' ');
            return new(words[0], AddressForm.Normalize(words[1])!, words[2], spelled[(colon + 2)..]);
        }

        public string Type => Kind == MarkupEntry.BookmarkKind ? Place[..Place.IndexOf('/', StringComparison.Ordinal)] : "";

        public override string ToString() => $"{Kind} {Shown(At)} {Place}: {Text}";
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

    // A take on the halves given, its own JVMs unless given: the calls live, the journal replayed on the live program and
    // on a rebuilt store, each half checked at its end (c), the boundary between them where the halves have one (d), and
    // every phase watched for an engine that answers nothing (i).
    private static async Task<Outcome> TakeAndReplayAsync(string sequence, int order = 0, string tier = "named", Halves? halves = null, Faults? faults = null)
    {
        halves ??= new ColdHalves();
        faults ??= Faults.None;
        var outcome = Outcome.Of(sequence, order, tier);
        var clock = Stopwatch.StartNew();
        var laps = new List<long>();
        await using var bench = Bench(halves.Options);
        using var watch = new Watchdog(faults.StallAfter, () => halves.KillAsync(bench));
        try
        {
            await bench.OpenAsync();
            halves.Opened(bench);
            watch.Beat();
            laps.Add(clock.ElapsedMilliseconds);
            var live = new Live(bench);
            var made = new HashSet<string>(StringComparer.Ordinal);
            for (var call = 0; call < outcome.Calls.Length; call++)
            {
                if (faults.BeforeCall is { } before)
                {
                    await before(call, bench);
                }
                var step = Steps[outcome.Calls[call]];
                var lines = await JournalLinesAsync(bench);
                if (await step.TakeAsync(live))
                {
                    made.UnionWith(step.Makes);
                }
                else
                {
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
                if (faults.AfterCall is { } afterCall)
                {
                    await afterCall(call, bench);
                }
                watch.Beat();
            }
            var journal = await bench.Journal.ReadAsync(bench.Sha, Ct);
            await ResolveAsync(bench, outcome, journal.Select(entry => entry.Address).Concat(AnnotationPlaces));
            var annotated = AnnotationPlaces.Concat(journal.Where(line => line.Kind == MarkupEntry.BookmarkKind && line.Actor == MarkupEntry.Agent).Select(line => line.Address))
                .Select(outcome.KeyOf)
                .Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();
            outcome.Live = await StandingAsync(bench, Places);
            outcome.LiveAnnotations = await AnnotationsAsync(bench, annotated);
            watch.Beat();
            outcome.OnLiveDry = Report.Of(await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun: true, ct: Ct));
            outcome.OnLiveWet = Report.Of(await bench.ReplayAsync());
            outcome.OnLive = await StandingAsync(bench, Places);
            outcome.OnLiveAnnotations = await AnnotationsAsync(bench, annotated);
            await halves.EndAsync(bench);
            watch.Beat();
            laps.Add(clock.ElapsedMilliseconds);

            if (faults.BeforeRebuild is { } rebuilding)
            {
                await rebuilding(bench);
            }
            await bench.RebuildAsync(async () =>
            {
                // The close the boundary waits for, up to CloseLimit, is an answer: the rebuild's import is watched from here.
                await halves.ReleasedAsync();
                watch.Beat();
                if (faults.AfterBoundary is { } afterBoundary)
                {
                    await afterBoundary(bench);
                }
            });
            halves.Opened(bench);
            watch.Beat();
            laps.Add(clock.ElapsedMilliseconds);
            outcome.Dry = Report.Of(await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun: true, ct: Ct));
            outcome.Wet = Report.Of(await bench.ReplayAsync());
            outcome.Replayed = await StandingAsync(bench, Places);
            outcome.ReplayedAnnotations = await AnnotationsAsync(bench, annotated);
            watch.Beat();
            outcome.Second = Report.Of(await bench.ReplayAsync());
            outcome.AfterSecond = await StandingAsync(bench, Places);
            outcome.AfterSecondAnnotations = await AnnotationsAsync(bench, annotated);
            await ResolveAsync(bench, outcome, new[] { outcome.Dry, outcome.Wet, outcome.Second, outcome.OnLiveDry, outcome.OnLiveWet }
                .SelectMany(report => report.Rows).Select(row => row.Address));
            outcome.Journal = await bench.Journal.ReadAsync(bench.Sha, Ct);
            if (faults.RebuildEnding is { } ending)
            {
                await ending(bench);
            }
            await halves.EndAsync(bench);
            watch.Beat();
        }
        catch (Exception e) when (e is not JvmCheckException && (e is not OperationCanceledException || watch.Fired))
        {
            if (watch.Fired)
            {
                throw new StalledTakeException($"No engine answer for {faults.StallAfter.TotalSeconds:0} s: the take's JVMs were killed", e);
            }
            // (c) first: a JVM's death or a session's new JVM names the error, and the failure the half met is inside it.
            await halves.EndAsync(bench, e);
            throw;
        }
        finally
        {
            halves.Release();
        }
        outcome.Servers = halves.Servers;
        outcome.Pair = halves.Pair;
        outcome.IndexOnPair = halves.IndexOnPair;
        laps.Add(clock.ElapsedMilliseconds);
        outcome.Times = $"open {laps[0]} calls {laps[1] - laps[0]} rebuild {laps[2] - laps[1]} replays {laps[3] - laps[2]} ms";
        return outcome;
    }

    // Each address not yet resolved, as the program resolves it (P7): the engine's print of it in AddressForm's form. Text
    // the engine refuses as an address keys itself.
    private static async Task ResolveAsync(PlacedBench bench, Outcome outcome, IEnumerable<string?> addresses)
    {
        foreach (var address in addresses.OfType<string>().Distinct(StringComparer.Ordinal).Where(address => !outcome.Resolved.ContainsKey(address)))
        {
            try
            {
                var described = await bench.WithClientAsync(client => client.DescribeAddressAsync(address, Ct));
                outcome.Resolved[address] = AddressForm.Normalize(described.Address) ?? address;
            }
            catch (GhidraException error) when (Refused(error))
            {
                outcome.Resolved[address] = address;
            }
        }
    }

    private static async Task<int> JournalLinesAsync(PlacedBench bench) => (await bench.Journal.ReadAsync(bench.Sha, Ct)).Count;

    // Every struct, union, enum and typedef the program holds, by path, with its length and members, and for a struct with
    // none what a definition of it would be; then the data at each place: what live left and what a replay has to leave.
    private static async Task<string[]> StandingAsync(PlacedBench bench, string[] places)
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
        foreach (var at in places)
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
        var kept = MarkupKept(outcome);
        var changedByRefusal = partner is { Error: null }
            && (!partner.Live.SequenceEqual(outcome.Live) || !partner.LiveAnnotations.SequenceEqual(outcome.LiveAnnotations));
        if (outcome.JournalWrites.Count > 0 || changedByRefusal)
        {
            broken.Add("P0");
            if (changedByRefusal)
            {
                first = partner!.Live.SequenceEqual(outcome.Live)
                    ? Difference(partner.LiveAnnotations, outcome.LiveAnnotations)
                    : Difference(partner.Live, outcome.Live);
                detail.Add($"the refused last call left {first}, which '{partner.Sequence}' leaves before it");
            }
        }
        if (!outcome.Dry.Clean || !outcome.Wet.Clean)
        {
            broken.Add("P1");
        }
        if (Difference(outcome.Live, outcome.Replayed) is { Length: > 0 } beyond)
        {
            broken.Add("P2");
            first = first.Length > 0 ? first : beyond;
        }
        if (outcome.Dry.ToString() != outcome.Wet.ToString())
        {
            broken.Add("P3");
        }
        var second = outcome.Second;
        if (second.Total("applied") > 0 || second.Total("conflict") > 0 || second.Total("failed") > 0
            || !outcome.Replayed.SequenceEqual(outcome.AfterSecond) || !outcome.ReplayedAnnotations.SequenceEqual(outcome.AfterSecondAnnotations))
        {
            broken.Add("P4");
            if (!outcome.Replayed.SequenceEqual(outcome.AfterSecond))
            {
                detail.Add($"the second replay left {Difference(outcome.Replayed, outcome.AfterSecond)}");
            }
            if (!outcome.ReplayedAnnotations.SequenceEqual(outcome.AfterSecondAnnotations))
            {
                detail.Add($"the second replay left {Difference(outcome.ReplayedAnnotations, outcome.AfterSecondAnnotations)}");
            }
        }
        if (!outcome.OnLiveDry.Quiet || !outcome.OnLiveWet.Quiet || !outcome.Live.SequenceEqual(outcome.OnLive)
            || !outcome.LiveAnnotations.SequenceEqual(outcome.OnLiveAnnotations))
        {
            broken.Add("P5");
            if (!outcome.Live.SequenceEqual(outcome.OnLive))
            {
                detail.Add($"the replay on the live program left {Difference(outcome.Live, outcome.OnLive)}");
            }
            if (!outcome.LiveAnnotations.SequenceEqual(outcome.OnLiveAnnotations))
            {
                detail.Add($"the replay on the live program left {Difference(outcome.LiveAnnotations, outcome.OnLiveAnnotations)}");
            }
        }
        if (kept.Count > 0)
        {
            broken.Add("P6");
            first = first.Length > 0 ? first : kept[0];
            detail.Add($"the wet replay's bookmarks and comments: {string.Join(", ", kept)}");
        }
        if (outcome.Spelled && broken.Any(property => property is not "P0"))
        {
            // P1-P6 hold on every sequence whose calls spell an address otherwise than the alphabet does.
            broken.Add("P7");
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
        string.Join(" | ", outcome.LiveAnnotations),
        string.Join(" | ", outcome.ReplayedAnnotations),
        outcome.Dry.ToString(),
        outcome.Wet.ToString(),
        outcome.Second.ToString(),
        $"dry {outcome.OnLiveDry} wet {outcome.OnLiveWet}",
        $"dry: {outcome.Dry.RowsText}; wet: {outcome.Wet.RowsText}; second: {outcome.Second.RowsText}; on live: {outcome.OnLiveWet.RowsText}"
            .ReplaceLineEndings(" ").Replace('\t', ' '),
        verdict.Detail.ReplaceLineEndings(" ").Replace('\t', ' '),
    ];

    // One take of a sequence. A row is the population's own take, one a sequence a run: only a row schedules the partners
    // of its refused calls and enters the verdicts, the TSV, model.tsv and the P0 records. Every other role is a take of a
    // row's sequence beside it, which writes its own record and nothing else: a twin or a canary is read by an inline
    // compare alone, a retake or a history replay by a comparison's rulings alone.
    private sealed record Take(string Sequence, string Role, string Tier);

    private const string RowRole = "row";
    private const string ColdServers = "cold";

    // What a sweep took, and how many of a kept run's twins and canaries differed from the cold takes they stand beside.
    private sealed record Swept(ConcurrentDictionary<string, Outcome> Outcomes, int TwinMismatches, int CanaryMismatches);

    // Each take on a bench of its own, at most `parallel` at once, and for each refused call of a row the sequences through
    // it and before it taken too, ahead of the rest, where the sweep holds no such row. The log's first line names the run:
    // the header's seed, commit and list, the servers and the order seed. Then comes each take as it is scheduled, a row's
    // with no role column, then a row line for each row as it ends with its whole verdict, P0 by its partner and the layout
    // model's reading included, or with the partner its P0 awaits, and its record's digest last, and a P0 line with the
    // verdict once that partner ends; another take's line starts with its role, and a memory line follows every take. Every
    // take appends its own record to <tsv>.rows.tsv as it ends, judged with no partner, and a row whose partner has ended a
    // P0 record too, from the two own records. A run that stopped is resumed in place (ResumedAsync), and a fresh run refuses a
    // TSV that holds a run's records. An order seed orders the queue once it is scheduled. Kept, each bench serves its rows
    // from a pair of JVMs it keeps (KeptRules), a twin on JVMs of its own. `take` stands in for a real one in the tests that
    // start no JVM, and `stop` for what stops a run there.
    private static async Task<Swept> SweepAsync(
        IEnumerable<Take> population,
        int parallel,
        string tsv,
        string header,
        Func<Take, int, Halves, Task<Outcome>>? take = null,
        KeptRules? kept = null,
        int? orderSeed = null,
        bool resume = false,
        CancellationTokenSource? stop = null)
    {
        take ??= (taken, order, halves) => TakeAndReplayAsync(taken.Sequence, order, taken.Tier, halves);
        using var cut = CancellationTokenSource.CreateLinkedTokenSource(Ct, stop?.Token ?? CancellationToken.None);
        var (log, records) = (tsv + ".log", tsv + RecordsSuffix);
        var outcomes = new ConcurrentDictionary<string, Outcome>(StringComparer.Ordinal);
        var raws = new Dictionary<string, JsonObject>(StringComparer.Ordinal);
        var twins = new Dictionary<string, JsonObject>(StringComparer.Ordinal);
        var references = new Dictionary<string, JsonObject>(StringComparer.Ordinal);
        var rulings = ReadRulings(File.ReadAllLines(RulingsFile));
        var scheduled = new Dictionary<string, (int Order, string Tier)>(StringComparer.Ordinal);
        var queued = new List<(Take Take, int Order)>();
        var partners = new Queue<string>();
        var awaiting = new Dictionary<string, List<Outcome>>(StringComparer.Ordinal);
        var lines = new List<string>();
        var others = 0;
        var (twinMismatches, canaryMismatches) = (0, 0);
        foreach (var item in population)
        {
            if (item.Role != RowRole)
            {
                queued.Add((item, others++));
                lines.Add($"scheduled\t{item.Sequence}\t{item.Tier}\t{item.Role}");
            }
            else if (scheduled.TryAdd(item.Sequence, (scheduled.Count, item.Tier)))
            {
                queued.Add((item, scheduled.Count - 1));
                lines.Add($"scheduled\t{item.Sequence}\t{item.Tier}");
            }
        }
        // (g) The order the takes run in, once they are scheduled: their tiers and orders are the population's at any seed.
        if (orderSeed is { } shuffle)
        {
            new Random(shuffle).Shuffle(System.Runtime.InteropServices.CollectionsMarshal.AsSpan(queued));
        }
        var tiers = scheduled.Values.GroupBy(entry => entry.Tier).Select(group => string.Create(CultureInfo.InvariantCulture, $"{group.Key} {group.Count()}"));
        var done = 0;
        var gate = new object();
        var servers = kept is null ? ColdServers : KeptServers;
        var first = string.Join('\t', $"{scheduled.Count} sequences ({string.Join(", ", tiers)})", $"{parallel} benches at once", header, $"servers {servers}",
            $"order seed {orderSeed?.ToString(CultureInfo.InvariantCulture) ?? "none"}");
        if (resume)
        {
            await ResumedAsync();
        }
        else
        {
            if (File.Exists(records) && (await File.ReadAllLinesAsync(records, Ct)).Any(line => line.Length > 0 && line != RecordHeader))
            {
                throw new InvalidOperationException($"{records} holds the records of a run: resume it with {ResumeVariable} naming {tsv}, or name another TSV");
            }
            await File.WriteAllLinesAsync(log, [first, .. lines], Ct);
            await File.WriteAllLinesAsync(records, [RecordHeader], Ct);
        }
        var queue = new Queue<(Take Take, int Order)>(queued.Where(Untaken));
        var pending = queue.Count + partners.Count;

        if (kept is not null)
        {
            // Each canary a kept pair takes is judged against the same sequence taken cold, here, once.
            foreach (var canary in CanaryPair.Where(canary => !references.ContainsKey(canary)))
            {
                var reference = new Take(canary, CanaryRole, "reference");
                Write(reference, await RunAsync(reference, -1, new ColdHalves()));
            }
        }
        await Task.WhenAll(Enumerable.Range(0, parallel).Select(bench => Task.Run(() => WorkAsync(bench), cut.Token)));
        return new(outcomes, twinMismatches, canaryMismatches);

        // A row, or a twin, the run holds a record of is not taken again.
        bool Untaken((Take Take, int Order) item) => item.Take.Role switch
        {
            RowRole => !raws.ContainsKey(item.Take.Sequence),
            TwinRole => !twins.ContainsKey(item.Take.Sequence),
            _ => true,
        };

        // A stopped run taken up in place, as the run it was: the same commit, seed, list, servers and order seed, and the
        // population it scheduled, else refused. A torn last line goes from its log and its records; each record it holds
        // seeds what the take wrote, a row's outcome, a twin, a canary's cold reference, and the rows whose P0 awaits a
        // partner; each row its records lack is scheduled, a partner its rows name and its log does not among them; and
        // the log and the records go on in the same files. A row and the partner that ended before the stop get the P0
        // record a stop between the two writes left out, and the twins and canaries already taken count toward the run.
        async Task ResumedAsync()
        {
            if (!File.Exists(log) || !File.Exists(records))
            {
                throw new InvalidOperationException($"{ResumeVariable} names {tsv}, which no run left: its .log or {RecordsSuffix} is missing");
            }
            var stopped = await WholeLinesAsync(log);
            var recorded = await WholeLinesAsync(records);
            var differing = RunIdentity
                .Where(key => stopped.Count == 0 || IdentityOf(stopped[0], key) != IdentityOf(first, key))
                .Select(key => $"{key} {(stopped.Count == 0 ? "absent" : IdentityOf(stopped[0], key) ?? "absent")} there, {IdentityOf(first, key) ?? "absent"} here")
                .ToList();
            if (differing.Count > 0)
            {
                throw new InvalidOperationException($"The run {tsv} stopped as another run than this one: {string.Join("; ", differing)}");
            }
            if (!stopped.Skip(1).Take(lines.Count).SequenceEqual(lines))
            {
                var at = stopped.Skip(1).Zip(lines).TakeWhile(pair => pair.First == pair.Second).Count();
                throw new InvalidOperationException(
                    $"The run {tsv} scheduled another population than this one: its line '{stopped.ElementAtOrDefault(at + 1)}' where this run has '{lines.ElementAtOrDefault(at)}'");
            }
            await DropTornLineAsync(log);
            await DropTornLineAsync(records);
            foreach (var line in stopped.Skip(1 + lines.Count))
            {
                if (line.Split('\t') is ["scheduled", var partner, "partner"])
                {
                    scheduled.TryAdd(partner, (scheduled.Count, "partner"));
                }
            }
            var read = ReadRecords(recorded);
            var own = read.Where(record => record.Kind == OwnRecord).ToList();
            var judged = read.Where(record => record.Kind == P0Record).Select(record => record.Sequence).ToHashSet(StringComparer.Ordinal);
            foreach (var record in own)
            {
                if (record.Role == RowRole)
                {
                    (outcomes[record.Sequence], raws[record.Sequence]) = (OutcomeOf(record.Fields), record.Fields);
                }
                else if (record.Role == TwinRole)
                {
                    twins[record.Sequence] = record.Fields;
                }
                else if (record is { Role: CanaryRole, Servers: ColdServers })
                {
                    references[record.Sequence] = record.Fields;
                }
            }
            var (written, appended) = (new List<string>(), new List<string>());
            foreach (var outcome in outcomes.Values.OrderBy(outcome => outcome.Order))
            {
                foreach (var paired in RefusalPairs(outcome).SelectMany(pair => new[] { pair.Through, pair.Before }))
                {
                    if (scheduled.TryAdd(paired, (scheduled.Count, "partner")))
                    {
                        written.Add($"scheduled\t{paired}\tpartner");
                    }
                }
                if (PartnerOf(outcome) is not { } partner)
                {
                    continue;
                }
                if (!raws.TryGetValue(partner, out var before))
                {
                    (awaiting.TryGetValue(partner, out var waiting) ? waiting : awaiting[partner] = []).Add(outcome);
                }
                else if (!judged.Contains(outcome.Sequence))
                {
                    appended.Add(P0RecordLine(raws[outcome.Sequence], before));
                    written.Add(string.Join('\t', "P0", outcome.Sequence, Marked(outcome), outcome.Tier, string.Join(',', Judge(outcome, outcomes[partner]).Broken), $"with '{partner}'"));
                }
            }
            foreach (var (sequence, _) in scheduled.Where(entry => entry.Value.Tier == "partner" && !raws.ContainsKey(entry.Key)).OrderBy(entry => entry.Value.Order))
            {
                partners.Enqueue(sequence);
            }
            twinMismatches = twins.Count(twin => raws.TryGetValue(twin.Key, out var row) && Unruled(twin.Key, row, twin.Value, rulings).Count > 0);
            canaryMismatches = own.Count(record => record is { Role: CanaryRole, Servers: KeptServers }
                && (!references.TryGetValue(record.Sequence, out var cold) || Unruled(record.Sequence, cold, record.Fields, rulings).Count > 0));
            done = raws.Count;
            await File.AppendAllLinesAsync(records, appended, Ct);
            await File.AppendAllLinesAsync(
                log,
                [
                    string.Join('\t', "resumed", $"{parallel} benches at once", $"{raws.Count} rows recorded", $"{queued.Count(Untaken) + partners.Count} takes left",
                        $"{twinMismatches} twins and {canaryMismatches} canaries recorded differing"),
                    .. written,
                ],
                Ct);
        }

        async Task WorkAsync(int bench)
        {
            Pair? pair = null;
            try
            {
                while (true)
                {
                    (Take Take, int Order)? next;
                    lock (gate)
                    {
                        if (pending == 0)
                        {
                            return;
                        }
                        next = partners.TryDequeue(out var paired) ? (new Take(paired, RowRole, "partner"), scheduled[paired].Order)
                            : queue.TryDequeue(out var queuedTake) ? queuedTake
                            : null;
                    }
                    if (next is null)
                    {
                        await Task.Delay(250, cut.Token);
                        continue;
                    }
                    var (taken, order) = next.Value;
                    if (kept is null || taken.Role == TwinRole)
                    {
                        Write(taken, await RunAsync(taken, order, new ColdHalves()));
                    }
                    else
                    {
                        pair = await ReadiedAsync(bench, pair);
                        var run = await RunOnAsync(pair, taken, order);
                        Write(taken, run);
                        if (run.Outcome.Error is not null)
                        {
                            // (e) A kept take that erred: its pair goes, and the row is taken again cold, both takes recorded.
                            pair = await RecycleAsync(bench, pair, "forced: an error row");
                            var again = taken with { Role = RetakeRole };
                            Write(again, await RunAsync(again, order, new ColdHalves()));
                        }
                    }
                    lock (gate)
                    {
                        pending--;
                    }
                }
            }
            finally
            {
                if (pair is not null)
                {
                    await pair.DisposeAsync();
                }
            }
        }

        async Task<(Outcome Outcome, long Ms, Halves Halves)> RunAsync(Take taken, int order, Halves halves)
        {
            var clock = Stopwatch.StartNew();
            Outcome outcome;
            try
            {
                outcome = await take(taken, order, halves);
            }
            catch (Exception e) when (e is not OperationCanceledException || !cut.IsCancellationRequested)
            {
                outcome = Errored(taken, order, e);
            }
            outcome.Role = taken.Role;
            outcome.Servers = halves.Servers;
            outcome.Pair = halves.Pair;
            outcome.IndexOnPair = halves.IndexOnPair;
            return (outcome, clock.ElapsedMilliseconds, halves);
        }

        Task<(Outcome Outcome, long Ms, Halves Halves)> RunOnAsync(Pair pair, Take taken, int order)
        {
            pair.Rows += taken.Role == RowRole ? 1 : 0;
            return RunAsync(taken, order, pair.Next());
        }

        // The pair the next row takes: a fresh pair's canary pair (f), then (d) before every row, a fresh pair's first among
        // them, and the recycle by N or by memory with T0 taken first (e).
        async Task<Pair> ReadiedAsync(int bench, Pair? pair)
        {
            var failedFresh = 0;
            while (true)
            {
                if (pair is null)
                {
                    pair = await kept.StartPair();
                    Log($"pair\t{bench}\tstarted\t{pair.Name}");
                    foreach (var sequence in CanaryPair)
                    {
                        var canary = new Take(sequence, CanaryRole, "fresh");
                        var run = await RunOnAsync(pair, canary, -1);
                        Write(canary, run);
                        if (run.Outcome.Error is not null)
                        {
                            pair = await RecycleAsync(bench, pair, "forced: a canary erred");
                            FailedFresh(run.Outcome.Error);
                            break;
                        }
                    }
                    if (pair is null)
                    {
                        continue;
                    }
                }
                if (await pair.ReadyAsync() is { } problem)
                {
                    if (pair.Rows == 0)
                    {
                        FailedFresh(problem);
                    }
                    pair = await RecycleAsync(bench, pair, $"forced: {problem}");
                    continue;
                }
                if (pair.Rows > 0 && (pair.Rows >= kept.RecycleEvery || pair.PrivateBytes > kept.PairBound))
                {
                    var why = pair.Rows >= kept.RecycleEvery
                        ? $"planned: {pair.Rows} rows"
                        : $"planned: {Mb(pair.PrivateBytes)} MB past {Mb(kept.PairBound)} MB";
                    var canary = new Take(Canary, CanaryRole, "before recycle");
                    Write(canary, await RunOnAsync(pair, canary, -1));
                    pair = await RecycleAsync(bench, pair, why);
                    continue;
                }
                return pair;
            }

            void FailedFresh(string why)
            {
                if (++failedFresh == 3)
                {
                    throw new InvalidOperationException($"Three fresh pairs in a row failed before their first row: {why}");
                }
            }
        }

        async Task<Pair?> RecycleAsync(int bench, Pair pair, string why)
        {
            Log($"recycle\t{bench}\t{why}\t{pair.Name}\t{pair.Rows} rows\t{pair.Takes} takes");
            await pair.DisposeAsync();
            return null;
        }

        void Log(string line)
        {
            lock (gate)
            {
                File.AppendAllLines(log, [line]);
            }
        }

        void Write(Take taken, (Outcome Outcome, long Ms, Halves Halves) run)
        {
            var (outcome, ms, halves) = run;
            var sequence = taken.Sequence;
            var misread = ModelMisreads(outcome) ?? "";
            var raw = Raw(outcome);
            var digest = Digest(raw);
            lock (gate)
            {
                var written = new List<string>();
                var recorded = new List<string> { OwnRecordLine(outcome, digest, raw) };
                if (taken.Role != RowRole)
                {
                    written.Add(string.Join('\t', taken.Role, sequence, Marked(outcome), digest, ms, outcome.Times));
                    if (taken.Role == TwinRole)
                    {
                        twins[sequence] = raw;
                        if (raws.TryGetValue(sequence, out var row))
                        {
                            written.Add(Twin(sequence, row, raw));
                        }
                    }
                    else if (taken.Role == CanaryRole && outcome.Servers == ColdServers)
                    {
                        references[sequence] = raw;
                    }
                    else if (taken.Role == CanaryRole)
                    {
                        var unruled = references.TryGetValue(sequence, out var cold) ? Unruled(sequence, cold, raw, rulings) : ["no cold take"];
                        canaryMismatches += unruled.Count > 0 ? 1 : 0;
                        written.Add(string.Join('\t', "canary", sequence, taken.Tier, outcome.Pair, outcome.IndexOnPair, unruled.Count == 0 ? "equal" : "differs", string.Join(", ", unruled)));
                    }
                }
                else
                {
                    outcomes[sequence] = outcome;
                    raws[sequence] = raw;
                    foreach (var paired in RefusalPairs(outcome).SelectMany(pair => new[] { pair.Through, pair.Before }))
                    {
                        if (scheduled.TryAdd(paired, (scheduled.Count, "partner")))
                        {
                            pending++;
                            partners.Enqueue(paired);
                            written.Add($"scheduled\t{paired}\tpartner");
                        }
                    }
                    var partner = PartnerOf(outcome);
                    var before = partner is null ? null : outcomes.GetValueOrDefault(partner);
                    if (partner is not null && before is null)
                    {
                        (awaiting.TryGetValue(partner, out var waiting) ? waiting : awaiting[partner] = []).Add(outcome);
                    }
                    else if (partner is not null)
                    {
                        recorded.Add(P0RecordLine(raw, raws[partner]));
                    }
                    var verdict = Judge(outcome, before);
                    var p0 = partner is null ? "" : before is null ? $"P0 awaits '{partner}'" : $"with '{partner}'";
                    written.Add(string.Join('\t', "row", ++done, sequence, Marked(outcome), taken.Tier, string.Join(',', verdict.Broken), misread, p0,
                        ms, outcome.Times, digest));
                    if (awaiting.Remove(sequence, out var earlier))
                    {
                        written.AddRange(earlier.Select(waited => string.Join('\t',
                            "P0", waited.Sequence, Marked(waited), waited.Tier, string.Join(',', Judge(waited, outcome).Broken), $"with '{sequence}'")));
                        recorded.AddRange(earlier.Select(waited => P0RecordLine(raws[waited.Sequence], raw)));
                    }
                    if (twins.TryGetValue(sequence, out var twin))
                    {
                        written.Add(Twin(sequence, raw, twin));
                    }
                }
                written.Add(string.Join('\t', "memory", taken.Role, sequence, outcome.Servers, outcome.Pair, outcome.IndexOnPair, halves.Memory));
                // The record first: a run cut between the two writes has the take's record, which is what finishes it.
                File.AppendAllLines(records, recorded);
                File.AppendAllLines(log, written);
            }
        }

        // A twin against its row, inline: one line for each, and a difference fails the run.
        string Twin(string sequence, JsonObject row, JsonObject twin)
        {
            var unruled = Unruled(sequence, row, twin, rulings);
            twinMismatches += unruled.Count > 0 ? 1 : 0;
            return string.Join('\t', "twin", sequence, unruled.Count == 0 ? "equal" : "differs", string.Join(", ", unruled));
        }
    }

    // The commit the sweep runs at, for its log to name, and whether a tracked file differs from it.
    private static string Commit()
    {
        try
        {
            var head = Git("rev-parse", "HEAD");
            return Git("status", "--porcelain", "--untracked-files=no").Length > 0 ? $"{head} with changes to tracked files" : head;
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return "unknown, as git did not start";
        }

        static string Git(params string[] arguments)
        {
            var start = new ProcessStartInfo("git") { RedirectStandardOutput = true, UseShellExecute = false };
            start.ArgumentList.Add("-C");
            start.ArgumentList.Add(RepoLayout.Root!);
            foreach (var argument in arguments)
            {
                start.ArgumentList.Add(argument);
            }
            using var git = Process.Start(start)!;
            var output = git.StandardOutput.ReadToEnd().Trim();
            git.WaitForExit();
            return output;
        }
    }
}

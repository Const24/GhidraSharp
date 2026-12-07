using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Text.Json.Nodes;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Tools;
using ModelContextProtocol;
using static Const24.GhidraSharp.Tests.Integration.StructBench;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// Sequences of define_struct, set_type, clear_data, bookmark and comment calls taken live on the struct bench, the first
/// calls of some journaled as a release wrote them, each journal replayed on the live program and on a rebuilt store, and
/// judged by seven properties: the named rows on every run, and with GHIDRASHARP_REPLAY_SWEEP a population in tiers, with
/// a failing sequence's row written to a TSV.
/// </summary>
[Trait("Category", "Integration")]
[Trait("Tier", "Correctness")]
[Collection("Ghidra servers")]
public sealed class ReplaySweepIntegrationTests
{
    // P0 a refused live call changes neither the program nor the journal. P1 dry and wet complete and report no failed,
    // conflict, unmapped or refused row, but the failed rows P6's limit allows. P2 wet leaves each place and type as live
    // left it, but where a line in an older form took a place's data without naming it: there the place may hold the type
    // the journal's earlier line laid. P3 dry's report is wet's, as a dry run reports what writing would do. P4 a second
    // wet replay applies and conflicts nothing, fails only what the first failed under P6's limit, and changes no place,
    // type, bookmark or comment. P5 dry and wet on the live program, which carries its journal, apply, fail and conflict
    // nothing, and leave every place, type, bookmark and comment as live left them. P6 wet leaves each bookmark and comment
    // live holds, one to one, and nothing else, but within the limit of a format 1 line, which named no category or slot
    // (MarkupKept says it).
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

    private static readonly Step[] Annotating = [.. Bookmarks, .. Comments, .. Aside];

    private static readonly Step[] Alphabet = [.. Data, .. Annotating];

    // Where the sweep reads bookmarks besides the places a journal's bookmark lines name; it reads comments over the program.
    private static readonly string[] AnnotationPlaces = [TableAt, AsideAt];

    // The letters each release had, whose lines the writer tier writes in its form: set_type of a built-in type, from rc.2
    // on clear_data, and bookmark and comment, whose lines the tier writes in 0.7.0's form alone: a candidate's line is
    // this version's but for source_revision, which no replay reads. A read writes no line.
    private static readonly Dictionary<string, string[]> WrittenBy = new(StringComparer.Ordinal)
    {
        [OlderJournals.V070] = ["I4", "I8", "S8", "IB", "UB", "X8", "N0", Read, .. Annotating.Select(step => step.Name)],
        [OlderJournals.Rc1] = ["I4", "I8", "S8", "IB", "UB", "X8", "N0", Read],
        [OlderJournals.Rc2] = ["I4", "I8", "S8", "IB", "UB", "X8", "N0", "C0", "C8", Read],
    };

    private static Step Bookmark(string name, string at, string? category, string? note) => new(name, async live =>
    {
        await AnnotationTools.Bookmark(live.Bench.Sessions, live.Bench.Journal, live.Bench.ProgramId, at, note, category, Ct);
        return true;
    }, model => model.Bookmark(Convert.ToInt32(at, 16), category ?? "", note ?? ""));

    private static Step Comment(string name, string at, string slot, string text) => new(name, async live =>
    {
        await AnnotationTools.Comment(live.Bench.Sessions, live.Bench.Journal, live.Bench.ProgramId, at, text, slot, Ct);
        return true;
    }, model => model.Comment(Convert.ToInt32(at, 16), slot, text));

    private static bool Annotated(IEnumerable<string> calls) => calls.Any(call => Annotating.Any(step => step.Name == call));

    // For the named rows only, the calls of the cases that found a replay losing a 0.7.0 bookmark or comment, with their
    // words: K bookmarks at 0x20b0, Kx and Ky in categories x and y, Kp in probe and K in none, and F comments at 0x20a4,
    // Fe in Eol and Fp in Pre. Fc appends the correction line using.md gives whoever learned a format 1 comment's slot from a
    // store that still showed it, naming 0x20a4 and Pre: no tool writes one.
    private const string CommentedAt = "0x20a4";

    private static readonly Step[] Cases =
    [
        Bookmark("Kx", PastTable, "x", "first words"),
        Bookmark("Ky", PastTable, "y", "second words"),
        Bookmark("Kp", PastTable, "probe", "look here"),
        Bookmark("K", PastTable, null, "later words"),
        Comment("Fe", CommentedAt, "Eol", "first words"),
        Comment("Fp", CommentedAt, "Pre", "second words"),
        new("Fc", async live =>
        {
            var at = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture);
            await File.AppendAllTextAsync(
                MarkupJournalFiles.Of(live.Bench).Flat,
                $$"""{"v":2,"ts":"{{at}}","kind":"correction","actor":"analyst","of":"comment","address":"{{CommentedAt}}","slot":"Pre"}""" + "\n",
                Ct);
            return true;
        }, _ => true),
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
        catch (GhidraException e) when (e is not GhidraServerDiedException)
        {
            return false;
        }
    }, model => model.SetType(Convert.ToInt32(at, 16), type))
    {
        Needs = ElementOf(type) is "int" or "short" or "undefined" or "undefined4" ? [] : [ElementOf(type)],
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
        catch (Exception e) when (e is McpException or (GhidraException and not GhidraServerDiedException))
        {
            return false;
        }
    }, model => model.Clear(Convert.ToInt32(at, 16)));

    // The int line a server before set_type's refusal of a clear that lets data held short grow (D-A2-12) wrote after a
    // read: the read's cached length let the call through, and it laid the int again where it stood.
    private static readonly Step OlderServersInt = new("I8'", async live =>
    {
        await live.Bench.Journal.AppendSetTypeAsync(live.Bench.Sha, NextToTable, "/int", "data", "int", "int");
        return true;
    }, _ => true);

    // The calls of the field journals, taken on the image they were taken on (OlderJournals).
    private const string OlderTypes = "older_types";
    private const string OlderClears = "older_clears";

    private static readonly Dictionary<string, Step> Steps = Alphabet
        .Append(OlderServersInt)
        .Append(SetType("XB", "0x20b4", "undefined"))
        .Concat(Cases)
        .Append(new Step(OlderTypes, async live =>
        {
            await OlderJournals.OlderTypesAsync(live.Bench);
            return true;
        }, _ => true))
        .Append(new Step(OlderClears, async live =>
        {
            await OlderJournals.OlderClearsAsync(live.Bench);
            return true;
        }, _ => true))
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
        "R8 T0 UB R12 I8", // a place a step typed holds undefined4, which a replay reads as no data
        "R8 T0 XB R12 I8", // the same with undefined, a clear
        $"{OlderJournals.V070}: {OlderTypes} / R8", // a field journal 0.7.0 wrote, whose lines name nothing their clears took, and one define_struct
        $"{OlderJournals.Rc2}: {OlderTypes} {OlderClears}", // a field journal rc.2 wrote, with clear_data lines
        $"{OlderJournals.V070}: I4 S8 / R8 T0", // control: lines of 0.7.0 that replay whole, before a type line
        // A store 0.7.0 marked, whose bookmark and comment lines name no category or slot, and one this version went on with.
        $"{OlderJournals.V070}: Kx Ky", // bm1: two bookmarks in two categories, the later line's old null
        $"{OlderJournals.V070}: Kp K", // bm3: the later one in the empty category
        $"{OlderJournals.V070}: Fe Fp", // cm1: two comments in two slots
        // bm2, and bm4, whose later line rc.2 wrote: a candidate's bookmark line is this version's but for source_revision.
        $"{OlderJournals.V070}: Kp / K",
        $"{OlderJournals.V070}: Bc / Be", // bm5: the empty category, its words replaced by this version
        $"{OlderJournals.V070}: Bxa / Bxd", // bm6: category x, its words replaced by this version
        $"{OlderJournals.V070}: B Bc", // bm7: a bookmark with no note, then words in its category
        $"{OlderJournals.V070}: B Bxa", // bm7: a bookmark with no note, then words in another category
        $"{OlderJournals.V070}: Bxa Bya", // bm8: the same words in two categories
        $"{OlderJournals.V070}: Ea Pa", // cm2: the same words in two slots
        $"{OlderJournals.V070}: Fe Fp / Fc", // cm1c: cm1 with a correction line settling its comment at 0x20a4 in Pre
        "Kx Ky", // bm1h, control: bm1 through this version, whose lines name their categories
        $"{OlderJournals.V070}: Kp", // bm2c, control: bm2's 0.7.0 bookmark alone
    ];

    public static TheoryData<string> NamedRows => [.. Named];

    [Theory]
    [MemberData(nameof(NamedRows))]
    public async Task A_named_sequence_holds_the_seven_replay_properties(string sequence)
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
    public async Task Every_sequence_up_to_a_length_holds_the_seven_replay_properties()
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
        var outcomes = await SweepAsync(population, parallel, tsv + ".log", $"seed {seed}, commit {Commit()}");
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

        var byProperty = failing.SelectMany(judged => judged.Verdict.Broken).GroupBy(p => p).OrderBy(p => p.Key, StringComparer.Ordinal);
        Assert.True(
            failing.Count == 0 && misread.Count == 0,
            $"{failing.Count} of {outcomes.Count} sequences break a property ({string.Join(", ", byProperty.Select(p => $"{p.Key} {p.Count()}"))}), "
            + $"each in {tsv}; the layout model misreads {misread.Count}, each in {tsv}.model.tsv");
    }

    private static int Number(string variable, int otherwise) =>
        int.TryParse(Environment.GetEnvironmentVariable(variable), out var value) && value >= 0 ? value : otherwise;

    // The tiers, each sequence in the first that takes it: the named rows, with the shapes no letter writes, a type a script
    // made, a line an older server wrote and the field journals of releases; every sequence of the core letters up to a
    // length and of the data letters up to one call less, every sequence of up to two calls that takes a bookmark or comment
    // letter, and every sequence of the bookmark letters at 0x20a0, and of the comment letters there, up to three calls, as
    // a letter at 0x20c0 shares no fold key with them; every sequence of the core letters up to a longer length that holds
    // data short, and a sample of those of the data letters that do through letters outside the core; every sequence of the
    // data letters up to a length that types a place twice around a replace; each split of the enumerated sequences after
    // calls a release had, their lines in its form; each sequence an earlier sweep found breaking a property; and two
    // samples of longer sequences drawn afresh on each run from the seed the log names, one over the data letters and one
    // over all letters that takes a bookmark or comment letter.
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
            .Concat(Enumerate(Alphabet, annotatedLength - 1).Where(sequence => Annotated(sequence.Split(' '))))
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
            .. Tiered("writer", Written(enumerated)),
            .. Tiered("regression", Listed(File.ReadAllLines(regressions))),
            .. Tiered("random", Sample(random, Data, Number("GHIDRASHARP_REPLAY_SWEEP_SAMPLE", 300), held)),
            .. Tiered("random-annotated", Sample(random, Alphabet, Number("GHIDRASHARP_REPLAY_SWEEP_ANNOTATED_SAMPLE", 150), held, Annotated)),
        ];
    }

    // Each split of the sequences after a call that writes a line, whose calls up to there a release had: 0.7.0's all,
    // rc.2's where they take a clear, the one call it added, and rc.1's where a define_struct follows. A candidate's line
    // is this version's but for the length, which a replay reads, where no line is a step, only past the places the
    // line's old names, and in these sequences no line a release had takes a typed place its old does not name. A
    // sequence with a bookmark or comment letter is split for 0.7.0 alone, a candidate's line of either being this
    // version's: one of two calls after both, and after the first where that is a bookmark or comment, and one of three
    // after all three. The sweep's time cuts the rest (D-A2-13).
    private static IEnumerable<string> Written(IEnumerable<string> sequences)
    {
        foreach (var sequence in sequences)
        {
            var calls = sequence.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            var annotated = Annotated(calls);
            foreach (var writer in OlderJournals.Writers.Where(writer => !annotated || writer == OlderJournals.V070))
            {
                for (var older = 1; older <= calls.Length && WrittenBy[writer].Contains(calls[older - 1]); older++)
                {
                    var taken = writer switch
                    {
                        _ when annotated => older == calls.Length || (older == 1 && calls.Length == 2 && Annotated(calls[..1])),
                        OlderJournals.Rc1 => calls[older..].Any(call => Steps[call].Makes.Length > 0),
                        OlderJournals.Rc2 => calls[..older].Any(call => call is "C0" or "C8"),
                        _ => true,
                    };
                    if (calls[older - 1] != Read && taken)
                    {
                        yield return Spell(writer, older, calls);
                    }
                }
            }
        }
    }

    // A sequence as the sweep writes it: the calls a release journaled after its name, then a slash and the calls this
    // version journaled, as "0.7.0: I4 N0 / R8 T0".
    private static string Spell(string? writer, int older, IReadOnlyList<string> calls)
    {
        if (writer is null || older == 0)
        {
            return string.Join(' ', calls);
        }
        var words = new List<string> { writer + ":" };
        words.AddRange(calls.Take(older));
        if (older < calls.Count)
        {
            words.Add("/");
            words.AddRange(calls.Skip(older));
        }
        return string.Join(' ', words);
    }

    private static (string? Writer, int Older, string[] Calls) Parsed(string sequence)
    {
        var words = sequence.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (words.Length == 0 || !words[0].EndsWith(':'))
        {
            return (null, 0, words);
        }
        var calls = words[1..].Where(word => word != "/").ToArray();
        var slash = Array.IndexOf(words, "/");
        return (words[0][..^1], slash < 0 ? calls.Length : slash - 1, calls);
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
    private static (List<int> Refused, LayoutModel Model) Modeled(string sequence) => Modeled(Parsed(sequence).Calls);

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
            yield return (
                Spell(outcome.Writer, Math.Min(outcome.Older, call + 1), outcome.Calls[..(call + 1)]),
                Spell(outcome.Writer, Math.Min(outcome.Older, before.Count), before));
        }
    }

    private static string? PartnerOf(Outcome outcome) =>
        outcome.Refused.Count > 0 && outcome.Refused[^1] == outcome.Calls.Length - 1 ? RefusalPairs(outcome).LastOrDefault().Before : null;

    private sealed record Outcome(string Sequence, string[] Calls)
    {
        public static Outcome Of(string sequence, int order, string tier)
        {
            var (writer, older, calls) = Parsed(sequence);
            return new(sequence, calls) { Order = order, Tier = tier, Writer = writer, Older = older };
        }

        public int Order { get; init; }

        public string Tier { get; init; } = "named";

        // The release that journaled the first calls, and how many it took; the rest this version took.
        public string? Writer { get; init; }

        public int Older { get; init; }

        // Taken on the image of the field journals, and read at their places.
        public bool Field => Calls.Any(call => call is OlderTypes or OlderClears);

        public string[] Places => Field ? OlderJournals.FieldPlaces : ReplaySweepIntegrationTests.Places;

        // Each place a line in an older form took without naming it, with the earlier line's data a replay may leave there.
        public Dictionary<string, string> Limit { get; set; } = [];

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

        // The journal's bookmark and comment lines in its order, as the replays read them.
        public List<AnnotationLine> AnnotationLines { get; set; } = [];

        public string? Error { get; set; }

        public string Times { get; set; } = "";
    }

    private sealed record Report(bool Completed, Dictionary<string, Dictionary<string, int>> Buckets, IReadOnlyList<ReplayRow> Rows)
    {
        public static readonly Report None = new(false, [], []);

        public static Report Of(object report) => new(
            (bool)ToolReply.Field(report, "completed")!,
            ReplaySweepIntegrationTests.Buckets.ToDictionary(bucket => bucket, bucket => Bucket(report, bucket), StringComparer.Ordinal),
            ((Page<ReplayRow>)ToolReply.Field(report, "rows")!).Items);

        public int Total(string bucket) => Buckets.GetValueOrDefault(bucket, []).Values.Sum();

        public IEnumerable<ReplayRow> FailedRows => Rows.Where(row => row.Outcome == "failed");

        // Complete, with no failed row but those given, and each failed line under a row.
        public bool CleanBut(IReadOnlyCollection<string> allowed) =>
            Completed && Total("conflict") == 0 && Total("unmapped") == 0 && Total("refused") == 0
            && Total("failed") == FailedRows.Count() && FailedRows.All(row => allowed.Contains(RowName(row)));

        // What a replay on a program that carries its journal reports: it applied, failed and conflicted nothing.
        public bool Quiet => Completed && Buckets["applied"].Count == 0 && Buckets["failed"].Count == 0 && Buckets["conflict"].Count == 0;

        public override string ToString() =>
            (Completed ? "" : "stopped ") + string.Join(' ', ReplaySweepIntegrationTests.Buckets.Select(bucket =>
                $"{bucket}{{{string.Join(',', Buckets.GetValueOrDefault(bucket, []).OrderBy(kind => kind.Key, StringComparer.Ordinal).Select(kind => $"{kind.Key}:{kind.Value}"))}}}"));

        // The rows that are not clean, as the TSV gives them.
        public string RowsText => string.Join(", ", Rows.Where(row => row.Outcome != "existing").Select(row =>
            $"{row.Outcome} {row.Kind} {row.Address} {row.Reason}" + (row.Slot is { } slot ? $" in {slot}" : "") + (row.Assumed is true ? " assumed" : "")
            + (row.Current is { } current ? $" holding '{current}'" : "") + (row.Wanted is { } wanted ? $" wanting '{wanted}'" : "")));
    }

    // A row as the limit of P6 names it: its outcome, kind, address and the words it wants.
    private static string RowName(ReplayRow row) =>
        RowName(row.Outcome, row.Kind, row.Address is { } address ? OffsetOf(address) : -1, row.Wanted ?? "");

    private static string RowName(string outcome, string kind, long at, string words) => $"{outcome} {kind} 0x{at:x} '{words}'";

    // An address in any spelling the journal, a reply or the program gives: an optional space, 0x or not, hex digits; -1
    // for a name.
    private static long OffsetOf(string address)
    {
        var digits = address[(address.LastIndexOf(':') + 1)..];
        digits = digits.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? digits[2..] : digits;
        return long.TryParse(digits, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var at) ? at : -1;
    }

    // A bookmark or comment line of the journal: its address, a bookmark's type, the place it names as Annotation spells
    // one, which a format 1 line does not, its words, and what it says it replaced. A correction settles the slot of a
    // format 1 comment as if its line named it.
    private sealed record AnnotationLine(int Line, string Kind, long At, string Type, string? Place, string Words, string? Old, bool FormatOne)
    {
        // Where a replay writes a format 1 line that finds no place holding its words: a bookmark of its type in the empty
        // category, a comment in Eol.
        public string Fallback => Kind == MarkupEntry.BookmarkKind ? $"{Type}/" : nameof(CommentType.Eol);
    }

    private static string? SlotOf(string? slot) =>
        Enum.GetNames<CommentType>().FirstOrDefault(name => string.Equals(name, slot, StringComparison.OrdinalIgnoreCase));

    // The journal's bookmark and comment lines the agent wrote, in its order. A correction of a comment settles the latest
    // format 1 comment before it at its address in the slot it names, as the fold reads one.
    private static List<AnnotationLine> AnnotationLinesOf(IReadOnlyList<MarkupEntry> entries)
    {
        var lines = new List<AnnotationLine>();
        for (var i = 0; i < entries.Count; i++)
        {
            var entry = entries[i];
            if (entry.Kind == MarkupEntry.CorrectionKind && entry.Detail("of") == MarkupEntry.CommentKind
                && entry.Address is { } corrected && SlotOf(entry.Detail("slot")) is { } slot)
            {
                var settled = lines.FindLastIndex(line => line.Kind == MarkupEntry.CommentKind && line.At == OffsetOf(corrected) && line.FormatOne);
                if (settled >= 0)
                {
                    lines[settled] = lines[settled] with { Place = slot, FormatOne = false };
                }
            }
            else if (entry.Actor == MarkupEntry.Agent && entry.Address is { } address && entry.Kind is MarkupEntry.BookmarkKind or MarkupEntry.CommentKind)
            {
                var bookmark = entry.Kind == MarkupEntry.BookmarkKind;
                var type = bookmark ? entry.Detail("type") ?? nameof(BookmarkType.Note) : "";
                var place = bookmark ? (entry.Detail("category") is { } category ? $"{type}/{category}" : null) : SlotOf(entry.Detail("slot"));
                lines.Add(new(i, entry.Kind, OffsetOf(address), type, place, entry.New ?? "", entry.Old, entry.Version == 1));
            }
        }
        return lines;
    }

    // Each bookmark at the addresses given and each comment in the program, spelled as Annotation reads them.
    private static async Task<string[]> AnnotationsAsync(PlacedBench bench, long[] addresses)
    {
        var standing = new List<string>();
        foreach (var at in addresses)
        {
            var bookmarks = await bench.WithClientAsync(client => client.GetBookmarksAsync(string.Create(CultureInfo.InvariantCulture, $"0x{at:x}"), Ct));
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

    // P6, and the failed rows its limit allows, which P1 and P4 take. Each bookmark and comment live holds stands after the
    // wet replay on the rebuilt store, one to one, and nothing else does, but within the limit of a format 1 line: (a) its
    // words, where live holds them, may stand at the address in another category of the same type or another slot; (b) a
    // failed row in both replays may name it with its words where another line holds the one place the store would put
    // it, its fallback; (c) a bookmark with no note that a later bookmark line at its address and type follows with a
    // null old may be absent where both replays name it by a row, failed or existing and marked assumed, and then the
    // replays on live must name it by an existing row marked assumed, which P5 takes. A row names a line by its kind,
    // address and the words it wants (RowName).
    private static (List<string> Broken, List<string> OnLive, HashSet<string> Allowed) MarkupKept(Outcome outcome)
    {
        var lines = outcome.AnnotationLines;
        var live = outcome.LiveAnnotations.Select(Annotation.Of).ToList();
        var replayed = outcome.ReplayedAnnotations.Select(Annotation.Of).ToList();
        var (broken, onLive) = (new List<string>(), new List<string>());

        // Another line holds the place a replay gives a format 1 line: its words stand there, or it clears that slot.
        bool HeldElsewhere(AnnotationLine line)
        {
            var there = replayed.Where(mark => mark.Kind == line.Kind && mark.At == line.At && mark.Place == line.Fallback).ToList();
            var others = lines.Where(other => other != line && other.Kind == line.Kind && other.At == line.At).ToList();
            return there.Any(mark => others.Any(other => other.Words == mark.Text))
                || (line.Kind == MarkupEntry.CommentKind && there.Count == 0 && others.Any(other => other.Words.Length == 0 && other.Place == line.Fallback));
        }
        bool ReplacedUnseen(AnnotationLine line) => line.FormatOne && line.Kind == MarkupEntry.BookmarkKind && line.Words.Length == 0
            && lines.Any(later => later.Line > line.Line && later.Kind == line.Kind && later.At == line.At && later.Type == line.Type && later.Old is null);
        bool InBoth(Func<ReplayRow, bool> names, params Report[] reports) => reports.All(report => report.Rows.Any(names));

        // (b) and (c), each name counted once for each line it may stand for.
        var allowed = new HashSet<string>(StringComparer.Ordinal);
        var excusing = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var line in lines.Where(line => line.FormatOne))
        {
            var failed = RowName("failed", line.Kind, line.At, line.Words);
            if ((HeldElsewhere(line) || ReplacedUnseen(line)) && InBoth(row => RowName(row) == failed, outcome.Dry, outcome.Wet))
            {
                allowed.Add(failed);
                excusing[failed] = excusing.GetValueOrDefault(failed) + 1;
            }
        }

        // One to one: what stands where live holds it, then words of a format 1 line in another category or slot.
        foreach (var mark in live.ToList())
        {
            if (replayed.Remove(mark))
            {
                live.Remove(mark);
            }
        }
        foreach (var mark in live.ToList())
        {
            var moved = replayed.FirstOrDefault(other => other.Kind == mark.Kind && other.At == mark.At && other.Text == mark.Text && other.Type == mark.Type
                && lines.Any(line => line.FormatOne && line.Kind == mark.Kind && line.At == mark.At && line.Words == mark.Text));
            if (moved is not null)
            {
                replayed.Remove(moved);
                live.Remove(mark);
            }
        }

        foreach (var mark in live)
        {
            bool Names(ReplayRow row) => row.Kind == mark.Kind && row.Address is { } at && OffsetOf(at) == mark.At && string.IsNullOrEmpty(row.Wanted);
            bool Assumed(ReplayRow row) => Names(row) && row.Outcome == "existing" && row.Assumed is true;
            var failed = RowName("failed", mark.Kind, mark.At, mark.Text);
            if (mark.Text.Length == 0 && lines.Any(line => ReplacedUnseen(line) && line.At == mark.At && line.Type == mark.Type))
            {
                if (!InBoth(row => Assumed(row) || (Names(row) && row.Outcome == "failed"), outcome.Dry, outcome.Wet))
                {
                    broken.Add($"{mark} is absent, and the replays name it by no row");
                }
                else if (!InBoth(Assumed, outcome.OnLiveDry, outcome.OnLiveWet))
                {
                    onLive.Add($"{mark} is absent from the rebuilt store, and the replays on live name it by no existing row marked assumed");
                }
            }
            else if (excusing.GetValueOrDefault(failed) > 0)
            {
                excusing[failed]--;
            }
            else
            {
                broken.Add($"{mark} is absent");
            }
        }
        broken.AddRange(replayed.Select(mark => $"{mark} stands, which live does not hold"));
        broken.AddRange(new[] { outcome.Dry, outcome.Wet }.SelectMany(report => report.FailedRows)
            .Where(row => row.Kind is MarkupEntry.BookmarkKind or MarkupEntry.CommentKind && !allowed.Contains(RowName(row)))
            .Select(RowName).Distinct(StringComparer.Ordinal).Select(name => $"a row {name} the limit does not allow"));
        return (broken, onLive, allowed);
    }

    // A bookmark or comment as the sweep reads one back: a bookmark's place is its type and category, a comment's its slot.
    private sealed record Annotation(string Kind, long At, string Place, string Text)
    {
        public static Annotation Of(string spelled)
        {
            var colon = spelled.IndexOf(':', StringComparison.Ordinal);
            var words = spelled[..colon].Split(' ');
            return new(words[0], OffsetOf(words[1]), words[2], spelled[(colon + 2)..]);
        }

        public string Type => Kind == MarkupEntry.BookmarkKind ? Place[..Place.IndexOf('/', StringComparison.Ordinal)] : "";

        public override string ToString() => $"{Kind} 0x{At:x} {Place}: {Text}";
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
        var outcome = Outcome.Of(sequence, order, tier);
        var clock = Stopwatch.StartNew();
        var laps = new List<long>();
        await using var bench = outcome.Field ? OlderJournals.FieldBench() : Bench();
        await bench.OpenAsync();
        laps.Add(clock.ElapsedMilliseconds);
        var files = MarkupJournalFiles.Of(bench);
        var opened = File.Exists(files.Flat) ? File.ReadAllLines(files.Flat).Length : 0;
        List<JsonObject> rewritten = [];
        var live = new Live(bench);
        var made = new HashSet<string>(StringComparer.Ordinal);
        for (var call = 0; call < outcome.Calls.Length; call++)
        {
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
            if (outcome.Writer is { } writer && call == outcome.Older - 1)
            {
                // The release's calls end here: their lines are in its form before this version takes the next call.
                rewritten = OlderJournals.Rewrite(files, opened, writer);
            }
        }
        outcome.Limit = await LimitAsync(bench, outcome, rewritten);
        outcome.AnnotationLines = AnnotationLinesOf(await bench.Journal.ReadAsync(bench.Sha, Ct));
        var annotated = AnnotationPlaces.Select(OffsetOf).Concat(outcome.AnnotationLines.Where(line => line.Kind == MarkupEntry.BookmarkKind).Select(line => line.At))
            .Distinct().Order().ToArray();
        outcome.Live = await StandingAsync(bench, outcome.Places);
        outcome.LiveAnnotations = await AnnotationsAsync(bench, annotated);
        outcome.OnLiveDry = Report.Of(await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun: true, ct: Ct));
        outcome.OnLiveWet = Report.Of(await bench.ReplayAsync());
        outcome.OnLive = await StandingAsync(bench, outcome.Places);
        outcome.OnLiveAnnotations = await AnnotationsAsync(bench, annotated);
        laps.Add(clock.ElapsedMilliseconds);

        await bench.RebuildAsync();
        laps.Add(clock.ElapsedMilliseconds);
        outcome.Dry = Report.Of(await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun: true, ct: Ct));
        outcome.Wet = Report.Of(await bench.ReplayAsync());
        outcome.Replayed = await StandingAsync(bench, outcome.Places);
        outcome.ReplayedAnnotations = await AnnotationsAsync(bench, annotated);
        outcome.Second = Report.Of(await bench.ReplayAsync());
        outcome.AfterSecond = await StandingAsync(bench, outcome.Places);
        outcome.AfterSecondAnnotations = await AnnotationsAsync(bench, annotated);
        laps.Add(clock.ElapsedMilliseconds);
        outcome.Times = $"open {laps[0]} calls {laps[1] - laps[0]} rebuild {laps[2] - laps[1]} replays {laps[3] - laps[2]} ms";
        return outcome;
    }

    private static async Task<int> JournalLinesAsync(PlacedBench bench) => (await bench.Journal.ReadAsync(bench.Sha, Ct)).Count;

    // The set_type lines in the journal's order, the release's first as this version wrote them, and the limit they give.
    private static async Task<Dictionary<string, string>> LimitAsync(PlacedBench bench, Outcome outcome, List<JsonObject> rewritten)
    {
        var older = rewritten.Where(line => (string?)line["kind"] == "set_type").Select(line => OlderJournals.TypeLineOf(line, outcome.Writer)).ToList();
        var later = (await bench.Journal.ReadAsync(bench.Sha, Ct))
            .Where(line => line.Kind == "set_type" && line.Actor == "agent")
            .Skip(older.Count)
            .Select(line => new OlderJournals.TypeLine(line.Address!, line.New!, line.Old, line.DetailCount("length"), null));
        return OlderJournals.Limit([.. older, .. later], outcome.Places);
    }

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
        var (kept, keptOnLive, allowed) = MarkupKept(outcome);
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
        if (!outcome.Dry.CleanBut(allowed) || !outcome.Wet.CleanBut(allowed))
        {
            broken.Add("P1");
        }
        if (Beyond(outcome.Live, outcome.Replayed, outcome.Limit) is { Length: > 0 } beyond)
        {
            broken.Add("P2");
            first = first.Length > 0 ? first : beyond;
        }
        if (outcome.Limit.Count > 0)
        {
            detail.Add($"older lines took without naming {string.Join(", ", outcome.Limit.Values.Order(StringComparer.Ordinal))}");
        }
        if (outcome.Dry.ToString() != outcome.Wet.ToString())
        {
            broken.Add("P3");
        }
        var second = outcome.Second;
        var failedFirst = outcome.Wet.FailedRows.Select(RowName).ToHashSet(StringComparer.Ordinal);
        if (second.Total("applied") > 0 || second.Total("conflict") > 0 || second.Total("failed") != second.FailedRows.Count()
            || second.FailedRows.Any(row => !allowed.Contains(RowName(row)) || !failedFirst.Contains(RowName(row)))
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
            || !outcome.LiveAnnotations.SequenceEqual(outcome.OnLiveAnnotations) || keptOnLive.Count > 0)
        {
            broken.Add("P5");
            detail.AddRange(keptOnLive);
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
        return new(broken, first, string.Join("; ", detail));
    }

    // The first place or type a replay left otherwise than live, but for a place in the limit holding the earlier line's
    // data: empty where there is none.
    private static string Beyond(string[] live, string[] replayed, Dictionary<string, string> limit) =>
        Difference(live, [.. replayed.Select((line, i) =>
            i < live.Length && line != live[i] && limit.GetValueOrDefault(line[..line.IndexOf(':', StringComparison.Ordinal)]) == line ? live[i] : line)]);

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
        Spell(outcome.Writer, outcome.Older, [.. outcome.Calls.Select((call, i) => outcome.Refused.Contains(i) ? call + "!" : call)]);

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

    // Each sequence on a bench of its own, at most `parallel` at once, and for each refused call the sequences through it
    // and before it taken too, ahead of the rest, where the sweep holds no such sequence. The log names the seed and the
    // commit, then each sequence as it is scheduled, then a row line for each as it ends with its whole verdict, P0 by its
    // partner and the layout model's reading included, or with the partner its P0 awaits, and a P0 line with the verdict
    // once that partner ends. What a stopped sweep left is the sequences scheduled with no row line and those whose P0 still
    // awaits: GHIDRASHARP_REPLAY_SWEEP_LIST takes them.
    private static async Task<ConcurrentDictionary<string, Outcome>> SweepAsync(
        IEnumerable<(string Sequence, string Tier)> population, int parallel, string log, string header)
    {
        var outcomes = new ConcurrentDictionary<string, Outcome>(StringComparer.Ordinal);
        var scheduled = new Dictionary<string, (int Order, string Tier)>(StringComparer.Ordinal);
        var queue = new Queue<string>();
        var partners = new Queue<string>();
        var awaiting = new Dictionary<string, List<Outcome>>(StringComparer.Ordinal);
        var lines = new List<string>();
        foreach (var (sequence, tier) in population)
        {
            if (scheduled.TryAdd(sequence, (scheduled.Count, tier)))
            {
                queue.Enqueue(sequence);
                lines.Add($"scheduled\t{sequence}\t{tier}");
            }
        }
        var tiers = scheduled.Values.GroupBy(entry => entry.Tier).Select(group => string.Create(CultureInfo.InvariantCulture, $"{group.Key} {group.Count()}"));
        var pending = scheduled.Count;
        var done = 0;
        var gate = new object();
        await File.WriteAllLinesAsync(log, [$"{scheduled.Count} sequences ({string.Join(", ", tiers)}), {parallel} benches at once, {header}", .. lines], Ct);

        await Task.WhenAll(Enumerable.Range(0, parallel).Select(_ => Task.Run(WorkAsync, Ct)));
        return outcomes;

        async Task WorkAsync()
        {
            while (true)
            {
                string? sequence;
                (int Order, string Tier) entry = (0, "");
                lock (gate)
                {
                    if (pending == 0)
                    {
                        return;
                    }
                    sequence = partners.Count > 0 ? partners.Dequeue() : queue.Count > 0 ? queue.Dequeue() : null;
                    if (sequence is not null)
                    {
                        entry = scheduled[sequence];
                    }
                }
                if (sequence is null)
                {
                    await Task.Delay(250, Ct);
                    continue;
                }
                var clock = Stopwatch.StartNew();
                Outcome outcome;
                try
                {
                    outcome = await TakeAndReplayAsync(sequence, entry.Order, entry.Tier);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    outcome = Outcome.Of(sequence, entry.Order, entry.Tier);
                    outcome.Error = $"{e.GetType().Name}: {e.Message}";
                }
                var misread = ModelMisreads(outcome) ?? "";
                lock (gate)
                {
                    outcomes[sequence] = outcome;
                    var written = new List<string>();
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
                    var verdict = Judge(outcome, before);
                    var p0 = partner is null ? "" : before is null ? $"P0 awaits '{partner}'" : $"with '{partner}'";
                    written.Add(string.Join('\t', "row", ++done, sequence, Marked(outcome), entry.Tier, string.Join(',', verdict.Broken), misread, p0,
                        clock.ElapsedMilliseconds, outcome.Times));
                    if (awaiting.Remove(sequence, out var earlier))
                    {
                        written.AddRange(earlier.Select(waited => string.Join('\t',
                            "P0", waited.Sequence, Marked(waited), waited.Tier, string.Join(',', Judge(waited, outcome).Broken), $"with '{sequence}'")));
                    }
                    File.AppendAllLines(log, written);
                    pending--;
                }
            }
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

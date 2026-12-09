using System.Globalization;
using System.Text.Json.Nodes;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Tools;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// Journals that spell one address two ways, and corrections appended by hand to a 0.7.0 journal's comments, each line
/// as its release wrote it, replayed on the program that carries them and on one rebuilt from nothing.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class ReplaySpellingIntegrationTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private const string At = "0x20e0";
    private const string Head = "head";
    private static readonly string[] BucketNames = ["applied", "existing", "conflict", "failed", "unmapped", "refused"];
    private static readonly string[] TypedPlaces = ["0x20a0", "0x20a4"];

    private sealed record Call(string At, string Place, string Words);

    private sealed record Correction(string At, string Slot, string? Text = null);

    // Calls taken live and written as the writer wrote them, corrections appended after them, calls this version takes
    // after those, and what a rebuilt program holds at 0x20e0 in Eol, Pre and Plate, with the failed rows' reasons and words.
    private sealed record Case(
        string Writer, Call[] Calls, Correction[] Corrections, Call[] After, (string Eol, string Pre, string Plate) Rebuilt,
        (string Reason, string Words)[] Failed, (string Slot, string Words)? FoundOnLive = null);

    private static readonly Call Ge = new(At, "Eol", "eol first");
    private static readonly Call Gp = new(At, "Pre", "pre second");
    private static readonly Call Gl = new(At, "Plate", "");
    private static readonly Call Gw = new(At, "Plate", "plate words");
    private static readonly Call Sx = new(At, "Eol", "x words");
    private static readonly Call Sy = new("ram:000020e0", "Pre", "y words");

    private static readonly Dictionary<string, Case> Cases = new(StringComparer.Ordinal)
    {
        // A correction with no text settles the latest comment with words, never the clear after it.
        ["cm3"] = new(OlderJournals.V070, [Ge, Gp, Gl], [new(At, "Pre")], [], ("eol first", "pre second", ""), []),
        // It settles the latest with words, here into another slot than live's: the program that holds them in Plate
        // outranks it, and a rebuilt one holds them where it says, the comment it took the place of named by a row.
        ["cm4"] = new(OlderJournals.V070, [Ge, Gp, Gw], [new(At, "Pre")], [], ("eol first", "plate words", ""),
            [("slot_ambiguous", "pre second")], ("Plate", "plate words")),
        ["cm5"] = new(OlderJournals.V070, [Ge, Gp, Gl], [new(At, "Pre", "pre second")], [], ("eol first", "pre second", ""), []),
        ["cm6"] = new(OlderJournals.V070, [Ge, Gp, Gw], [new(At, "Pre", "pre second"), new(At, "Plate", "plate words")], [],
            ("eol first", "pre second", "plate words"), []),
        ["cm7"] = new(OlderJournals.V070, [Ge, Gp], [new("ram:20e0", "Pre")], [], ("eol first", "pre second", ""), []),
        ["cm8"] = new(OlderJournals.V070, [Ge with { At = "ram:20e0" }, Gp with { At = "ram:20e0" }], [new(At, "Pre")], [],
            ("eol first", "pre second", ""), []),
        ["cm9"] = new(OlderJournals.V070, [Ge, Gp], [new(At, "Pre")], [new(At, "Pre", "new words")], ("eol first", "new words", ""), []),
        // A wrong correction is repaired by appending the right ones.
        ["cm10"] = new(OlderJournals.V070, [Ge, Gp, Gw], [new(At, "Pre"), new(At, "Pre", "pre second"), new(At, "Plate", "plate words")], [],
            ("eol first", "pre second", "plate words"), []),
        ["sp1"] = new(OlderJournals.V070, [Sx, Sy], [], [], ("x words", "", ""), [("slot_ambiguous", "y words")]),
        ["sp3"] = new(OlderJournals.Rc2, [new(At, "Eol", "a words"), new("ram:000020e0", "Eol", "b words")], [], [], ("b words", "", ""), []),
        ["sp3h"] = new(Head, [new(At, "Eol", "a words"), new("ram:000020e0", "Eol", "b words")], [], [], ("b words", "", ""), []),
        ["sp5"] = new(OlderJournals.V070, [Sx, Sy], [new(At, "Pre")], [], ("x words", "y words", ""), []),
        ["cm3c"] = new(OlderJournals.V070, [Ge, Gp], [new(At, "Pre")], [], ("eol first", "pre second", ""), []),
        ["cm4c"] = new(OlderJournals.V070, [Ge, Gp, Gw], [new(At, "Plate"), new(At, "Pre")], [], ("eol first", "pre second", "plate words"), []),
        ["sp1c"] = new(OlderJournals.V070, [Sx, Sy with { At = At }], [], [], ("x words", "", ""), [("slot_ambiguous", "y words")]),
    };

    public static TheoryData<string> CommentCases => [.. Cases.Keys];

    // On the program that carries the journal nothing is written and nothing fails or conflicts. Rebuilt, dry and wet
    // agree, the comments stand where the corrections and P6's limit say, a second replay writes nothing, and every row
    // that names a format 1 comment's words carries the correction line that settles them; appended with the slot live
    // held them in, where no correction stands already, that line puts them there.
    [Theory]
    [MemberData(nameof(CommentCases))]
    public async Task One_address_in_two_spellings_and_corrections_of_its_comments_replay_as_live_left_them(string name)
    {
        var @case = Cases[name];
        await using var bench = StructBench.Bench();
        await bench.OpenAsync();
        var files = MarkupJournalFiles.Of(bench);
        var from = File.ReadAllLines(files.Flat).Length;
        foreach (var call in @case.Calls)
        {
            await AnnotationTools.Comment(bench.Sessions, bench.Journal, bench.ProgramId, call.At, call.Words, call.Place, Ct);
        }
        if (@case.Writer != Head)
        {
            OlderJournals.Rewrite(files, from, @case.Writer, @case.Calls.Select((call, i) => (from + i, call.At)).ToDictionary());
        }
        foreach (var correction in @case.Corrections)
        {
            await AppendCorrectionAsync(files, correction.At, correction.Slot, correction.Text);
        }
        foreach (var call in @case.After)
        {
            await AnnotationTools.Comment(bench.Sessions, bench.Journal, bench.ProgramId, call.At, call.Words, call.Place, Ct);
        }
        var live = await CommentsAsync(bench);

        foreach (var dryRun in new[] { true, false })
        {
            var onLive = await ReplayAsync(bench, dryRun);
            Assert.Equal((0, 0, 0), (Total(onLive, "applied"), Total(onLive, "conflict"), Total(onLive, "failed")));
            if (@case.FoundOnLive is { } found)
            {
                Assert.Contains(("existing", "slot_recovered", found.Slot, found.Words), Rows(onLive).Select(row => (row.Outcome, row.Reason!, row.Slot!, row.Wanted!)));
            }
        }
        Assert.Equal(live, await CommentsAsync(bench));

        await bench.RebuildAsync();
        var dry = await ReplayAsync(bench, dryRun: true);
        var wet = await ReplayAsync(bench, dryRun: false);
        var rebuilt = await CommentsAsync(bench);
        var second = await ReplayAsync(bench, dryRun: false);

        foreach (var bucket in BucketNames)
        {
            Assert.Equal(Buckets(dry, bucket), Buckets(wet, bucket));
        }
        Assert.Equal((@case.Rebuilt.Eol, @case.Rebuilt.Pre, "", @case.Rebuilt.Plate, ""), rebuilt);
        Assert.Equal(@case.Failed.Order(), Rows(wet).Where(row => row.Outcome == "failed").Select(row => (row.Reason!, row.Wanted!)).Order());
        Assert.Equal((0, 0), (Total(second, "applied"), Total(second, "conflict")));
        Assert.Equal(Total(wet, "failed"), Total(second, "failed"));
        Assert.Equal(rebuilt, await CommentsAsync(bench));
        foreach (var row in Rows(dry).Where(row => row.Reason is "slot_assumed" or "slot_ambiguous"))
        {
            var line = JsonNode.Parse(row.Correction!)!;
            Assert.Equal((row.Address, "<slot>", row.Wanted), ((string?)line["address"], (string?)line["slot"], (string?)line["text"]));
            Assert.False(string.IsNullOrEmpty(row.Wanted));
        }

        if (@case.Corrections.Length == 0 && Rows(wet).Where(row => row.Reason == "slot_ambiguous").ToList() is [var ambiguous])
        {
            var slot = SlotHolding(live, ambiguous.Wanted!);
            await File.AppendAllTextAsync(files.Flat, ambiguous.Correction!.Replace("<slot>", slot, StringComparison.Ordinal) + "\n", Ct);
            var settled = await ReplayAsync(bench, dryRun: false);
            Assert.Equal((0, 0), (Total(settled, "conflict"), Total(settled, "failed")));
            Assert.Equal(live, await CommentsAsync(bench));
        }
    }

    // A correction whose text no comment standing at its address holds settles nothing and changes nothing, and each
    // replay names it by a row that gives the words a text can name there.
    [Fact]
    public async Task A_correction_naming_words_no_comment_holds_is_a_row_in_each_replay_and_changes_nothing()
    {
        await using var bench = StructBench.Bench();
        await bench.OpenAsync();
        var files = MarkupJournalFiles.Of(bench);
        var from = File.ReadAllLines(files.Flat).Length;
        await AnnotationTools.Comment(bench.Sessions, bench.Journal, bench.ProgramId, Ge.At, Ge.Words, Ge.Place, Ct);
        OlderJournals.Rewrite(files, from, OlderJournals.V070, new Dictionary<int, string> { [from] = Ge.At });
        await AppendCorrectionAsync(files, At, "Pre", "words no line wrote");

        static void AssertNamed(object report)
        {
            var row = Assert.Single(Rows(report), row => row.Kind == "correction");
            Assert.Equal(("existing", "nothing_to_settle", "Pre", "words no line wrote"), (row.Outcome, row.Reason, row.Slot, row.Wanted));
            Assert.Equal(["eol first"], row.Standing!);
            Assert.Equal((0, 0), (Total(report, "conflict"), Total(report, "failed")));
        }
        foreach (var dryRun in new[] { true, false })
        {
            var onLive = await ReplayAsync(bench, dryRun);
            AssertNamed(onLive);
            Assert.Equal(0, Total(onLive, "applied"));
        }
        await bench.RebuildAsync();
        foreach (var dryRun in new[] { true, false, false })
        {
            AssertNamed(await ReplayAsync(bench, dryRun));
        }
        Assert.Equal(("eol first", "", "", "", ""), await CommentsAsync(bench));
    }

    // 0.7.0 kept each call's spelling: two bookmarks of one type at one address written two ways are one place, so on a
    // rebuilt program the first takes the empty category and a failed row names the second, which live held elsewhere.
    [Fact]
    public async Task Format_1_bookmarks_at_one_address_in_two_spellings_meet_as_one_place()
    {
        await using var bench = StructBench.Bench();
        await bench.OpenAsync();
        var files = MarkupJournalFiles.Of(bench);
        var from = File.ReadAllLines(files.Flat).Length;
        (string At, string Category, string Note)[] calls = [("0x20d0", "x", "x note"), ("ram:000020d0", "y", "y note")];
        foreach (var (at, category, note) in calls)
        {
            await AnnotationTools.Bookmark(bench.Sessions, bench.Journal, bench.ProgramId, at, note, category, Ct);
        }
        OlderJournals.Rewrite(files, from, OlderJournals.V070, calls.Select((call, i) => (from + i, call.At)).ToDictionary());
        var live = await BookmarksAsync(bench);

        foreach (var dryRun in new[] { true, false })
        {
            var onLive = await ReplayAsync(bench, dryRun);
            Assert.Equal((0, 0, 0), (Total(onLive, "applied"), Total(onLive, "conflict"), Total(onLive, "failed")));
        }
        Assert.Equal(live, await BookmarksAsync(bench));

        await bench.RebuildAsync();
        var dry = await ReplayAsync(bench, dryRun: true);
        var wet = await ReplayAsync(bench, dryRun: false);
        var second = await ReplayAsync(bench, dryRun: false);
        foreach (var bucket in BucketNames)
        {
            Assert.Equal(Buckets(dry, bucket), Buckets(wet, bucket));
        }
        Assert.Equal([("", "x note")], await BookmarksAsync(bench));
        Assert.Equal([("category_ambiguous", "y note")], Rows(wet).Where(row => row.Outcome == "failed").Select(row => (row.Reason!, row.Wanted!)));
        Assert.Equal((0, 0), (Total(second, "applied"), Total(second, "conflict")));
    }

    // A type laid at ram:20a4 inside one laid at 0x20a0 takes it: its line names the place it took in the other spelling,
    // and every place stands as live left it on the program that carries the journal and on a rebuilt one.
    [Fact]
    public async Task A_type_written_in_another_spelling_takes_the_type_it_reached()
    {
        await using var bench = StructBench.Bench();
        await bench.OpenAsync();
        await StructBench.SetTypeAsync(bench, "0x20a0", "int[2]");
        await StructBench.SetTypeAsync(bench, "ram:20a4", "int");
        Assert.Equal(["20a0", "20a4"], (await bench.EditLinesAsync()).Select(line => line.Address));
        var live = await TypesAsync(bench);

        foreach (var dryRun in new[] { true, false })
        {
            var onLive = await ReplayAsync(bench, dryRun);
            Assert.Equal((0, 0, 0), (Total(onLive, "applied"), Total(onLive, "conflict"), Total(onLive, "failed")));
        }
        await bench.RebuildAsync();
        var dry = await ReplayAsync(bench, dryRun: true);
        var wet = await ReplayAsync(bench, dryRun: false);
        var second = await ReplayAsync(bench, dryRun: false);
        foreach (var bucket in BucketNames)
        {
            Assert.Equal(Buckets(dry, bucket), Buckets(wet, bucket));
        }
        Assert.Equal((0, 0), (Total(wet, "conflict"), Total(wet, "failed")));
        Assert.Equal((0, 0, 0), (Total(second, "applied"), Total(second, "conflict"), Total(second, "failed")));
        Assert.Equal(live, await TypesAsync(bench));
    }

    private static Task AppendCorrectionAsync(MarkupJournalFiles files, string at, string slot, string? text)
    {
        var line = new JsonObject
        {
            ["v"] = 2,
            ["ts"] = DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture),
            ["kind"] = "correction",
            ["actor"] = "you",
            ["of"] = "comment",
            ["address"] = at,
            ["slot"] = slot,
        };
        if (text is not null)
        {
            line["text"] = text;
        }
        return File.AppendAllTextAsync(files.Flat, line.ToJsonString() + "\n", Ct);
    }

    private static string SlotHolding((string Eol, string Pre, string Post, string Plate, string Repeatable) comments, string words) =>
        comments.Eol == words ? "Eol" : comments.Pre == words ? "Pre" : comments.Post == words ? "Post" : comments.Plate == words ? "Plate" : "Repeatable";

    private static Task<(string Eol, string Pre, string Post, string Plate, string Repeatable)> CommentsAsync(PlacedBench bench) =>
        bench.WithClientAsync(async client =>
        {
            var comments = await client.GetCommentsAsync(At, Ct);
            return (comments.Eol, comments.Pre, comments.Post, comments.Plate, comments.Repeatable);
        });

    private static Task<List<(string Category, string Note)>> BookmarksAsync(PlacedBench bench) =>
        bench.WithClientAsync(async client => (await client.GetBookmarksAsync("0x20d0", Ct)).Select(mark => (mark.Category, mark.Comment)).Order().ToList());

    private static Task<string> TypesAsync(PlacedBench bench) =>
        bench.WithClientAsync(async client =>
        {
            var standing = new List<string>();
            foreach (var at in TypedPlaces)
            {
                var data = await client.GetDataAtAsync(at, Ct);
                standing.Add($"{at}: {data.DataType} of {data.Length}");
            }
            return string.Join(", ", standing);
        });

    private static Task<object> ReplayAsync(PlacedBench bench, bool dryRun) =>
        AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun, ct: Ct);

    private static int Total(object report, string bucket) => Buckets(report, bucket).Sum(pair => pair.Value);

    private static List<KeyValuePair<string, int>> Buckets(object report, string bucket) =>
        [.. ((IReadOnlyDictionary<string, int>)ToolReply.Field(report, bucket)!).OrderBy(pair => pair.Key, StringComparer.Ordinal)];

    private static IReadOnlyList<ReplayRow> Rows(object report) =>
        ((Page<ReplayRow>)ToolReply.Field(report, "rows")!).Items;
}

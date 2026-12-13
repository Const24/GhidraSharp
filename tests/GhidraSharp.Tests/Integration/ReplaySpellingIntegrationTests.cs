using Const24.GhidraSharp.Mcp.Tools;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// Journals that spell one address two ways, each line as its writer wrote it, replayed on the program that carries them
/// and on one rebuilt from nothing.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class ReplaySpellingIntegrationTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private const string At = "0x20e0";
    private const string Head = "head";
    private static readonly string[] BucketNames = ["applied", "existing", "conflict", "failed", "unmapped", "refused", "other_form"];
    private static readonly string[] TypedPlaces = ["0x20a0", "0x20a4"];

    private sealed record Call(string At, string Place, string Words);

    // Calls taken live and written as the writer wrote them, and what a rebuilt program holds at 0x20e0 in Eol, Pre and Plate.
    private sealed record Case(string Writer, Call[] Calls, (string Eol, string Pre, string Plate) Rebuilt);

    // A2's third check, F3: two comments in one slot at one address in two spellings, rc.2's lines keeping the caller's
    // spelling and this version's the program's own print; the later stands.
    private static readonly Dictionary<string, Case> Cases = new(StringComparer.Ordinal)
    {
        ["sp3"] = new(OlderJournals.Rc2, [new(At, "Eol", "a words"), new("ram:000020e0", "Eol", "b words")], ("b words", "", "")),
        ["sp3h"] = new(Head, [new(At, "Eol", "a words"), new("ram:000020e0", "Eol", "b words")], ("b words", "", "")),
    };

    public static TheoryData<string> CommentCases => [.. Cases.Keys];

    // On the program that carries the journal nothing is written and nothing fails or conflicts. Rebuilt, dry and wet
    // agree, the comments stand as live left them, and a second replay writes nothing.
    [Theory]
    [MemberData(nameof(CommentCases))]
    public async Task One_address_in_two_spellings_is_one_place_for_its_comments(string name)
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
        var live = await CommentsAsync(bench);

        foreach (var dryRun in new[] { true, false })
        {
            var onLive = await ReplayAsync(bench, dryRun);
            Assert.Equal((0, 0, 0), (Total(onLive, "applied"), Total(onLive, "conflict"), Total(onLive, "failed")));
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
        Assert.Equal(live, rebuilt);
        Assert.Equal((0, 0, 0), (Total(wet, "failed"), Total(wet, "conflict"), Total(wet, "other_form")));
        Assert.Equal((0, 0), (Total(second, "applied"), Total(second, "conflict")));
        Assert.Equal(rebuilt, await CommentsAsync(bench));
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

    private static Task<(string Eol, string Pre, string Post, string Plate, string Repeatable)> CommentsAsync(PlacedBench bench) =>
        bench.WithClientAsync(async client =>
        {
            var comments = await client.GetCommentsAsync(At, Ct);
            return (comments.Eol, comments.Pre, comments.Post, comments.Plate, comments.Repeatable);
        });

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
}

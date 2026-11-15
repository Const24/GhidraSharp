using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Tests.Correctness;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// <c>transfer_markup</c> and <c>ListComments</c> on a real engine: two builds of one SH-2 program written here
/// instruction by instruction, the second with its functions in another order at other addresses and one of them changed.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class TransferIntegrationTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // Five functions the entry calls: one like no other, two alike, one of three instructions, and one whose constant the
    // second build changes.
    private static readonly ushort[] SumThree = [0xE001, 0xE102, 0x301C, 0xE203, 0x302C, 0x000B, 0x0009];
    private static readonly ushort[] Twin = [0xE004, 0xE105, 0x301C, 0xE206, 0x302C, 0x000B, 0x0009];
    private static readonly ushort[] Tiny = [0xE007, 0x000B, 0x0009];
    private static readonly ushort[] Formula = [0xE008, 0xE109, 0x301C, 0xE20A, 0x302C, 0x000B, 0x0009];
    private static readonly ushort[] FormulaRebuilt = [0xE008, 0xE109, 0x301C, 0xE20B, 0x302C, 0x000B, 0x0009];

    private const string OldSumThree = "00002040";
    private const string OldTwinOne = "00002060";
    private const string OldTwinTwo = "00002080";
    private const string OldTiny = "000020a0";
    private const string OldFormula = "000020c0";

    private const string NewFormula = "00002048";
    private const string NewTiny = "00002068";
    private const string NewTwinOne = "00002088";
    private const string NewSumThree = "000020a8";
    private const string NewTwinTwo = "000020c8";

    private static byte[] Build(params (int At, ushort[] Words)[] functions)
    {
        var image = new byte[0x100];
        void Words(int at, IEnumerable<ushort> words)
        {
            foreach (var word in words)
            {
                image[at++] = (byte)(word >> 8);
                image[at++] = (byte)word;
            }
        }

        // The entry calls each: bsr reaches its target from four bytes past itself, in words; then a nop for its delay slot.
        var entry = new List<ushort>();
        foreach (var (at, _) in functions)
        {
            entry.Add((ushort)(0xB000 | (((at - ((entry.Count * 2) + 4)) / 2) & 0xFFF)));
            entry.Add(0x0009);
        }
        entry.AddRange([0x000B, 0x0009]);
        Words(0, entry);
        foreach (var (at, words) in functions)
        {
            Words(at, words);
        }
        return image;
    }

    private static byte[] OldBuild() => Build((0x40, SumThree), (0x60, Twin), (0x80, Twin), (0xA0, Tiny), (0xC0, Formula));

    private static byte[] NewBuild() => Build((0x48, FormulaRebuilt), (0x68, Tiny), (0x88, Twin), (0xA8, SumThree), (0xC8, Twin));

    private sealed class Bench : IAsyncDisposable
    {
        private readonly string _work = Directory.CreateTempSubdirectory("ghs_transfer_").FullName;

        public Bench()
        {
            Journal = new MarkupJournal(Path.Combine(_work, "journal"));
            Sessions = new SessionManager(
                2, ToolBench.RealEngine(), new PersistStore(Path.Combine(_work, "store")), new DirectoryProgramResolver(Path.GetTempPath()), Journal);
        }

        public MarkupJournal Journal { get; }

        public SessionManager Sessions { get; }

        public async Task<string> OpenAsync(string name, byte[] image, bool writable, string language = Sh2Image.Language)
        {
            var path = Path.Combine(_work, name);
            await File.WriteAllBytesAsync(path, image, Ct);
            var opened = await ProgramTools.OpenProgram(Sessions, Journal, path, writable, language, Sh2Image.Base, Sh2Image.Base, ct: Ct);
            return (string)ToolReply.Field(opened, "program_id")!;
        }

        public async Task<T> WithClientAsync<T>(string programId, Func<GhidraClient, Task<T>> read)
        {
            using var lease = await Sessions.LeaseAsync(programId, Ct);
            return await read(lease.Session.Client);
        }

        public Task<string> NameAsync(string programId, string address) =>
            WithClientAsync(programId, async client => (await client.GetSymbolsAtAsync(address, Ct)).Single(s => s.IsPrimary).Name);

        public Task<GhidraComments> CommentsAsync(string programId, string address) =>
            WithClientAsync(programId, client => client.GetCommentsAsync(address, Ct));

        // The markup an analyst left on the old build: a name on each function, and comments in two of them.
        public async Task MarkUpAsync(string old)
        {
            await AnnotationTools.Rename(Sessions, Journal, old, "0x" + OldSumThree, "sum_three", Ct);
            await AnnotationTools.Comment(Sessions, Journal, old, OldSumThree, "adds three constants", "Plate", Ct);
            await AnnotationTools.Comment(Sessions, Journal, old, "00002044", "the second goes in", "Eol", Ct);
            await AnnotationTools.Rename(Sessions, Journal, old, "0x" + OldTwinOne, "twin_one", Ct);
            await AnnotationTools.Rename(Sessions, Journal, old, "0x" + OldTiny, "tiny", Ct);
            await AnnotationTools.Rename(Sessions, Journal, old, "0x" + OldFormula, "formula", Ct);
            await AnnotationTools.Comment(Sessions, Journal, old, "000020c6", "ten", "Pre", Ct);
        }

        public async ValueTask DisposeAsync()
        {
            await Sessions.DisposeAsync();
            Journal.Dispose();
        }
    }

    private static int Count(object report, string bucket, string kind) =>
        ((IReadOnlyDictionary<string, int>)ToolReply.Field(report, bucket)!).GetValueOrDefault(kind);

    private static IReadOnlyList<TransferRow> Rows(object report) => ((Page<TransferRow>)ToolReply.Field(report, "rows")!).Items;

    [Fact]
    public async Task Markup_goes_to_the_one_function_with_the_same_code_and_the_rest_is_named_and_left()
    {
        await using var bench = new Bench();
        var old = await bench.OpenAsync("old.bin", OldBuild(), writable: true);
        var rebuilt = await bench.OpenAsync("new.bin", NewBuild(), writable: true);
        await bench.MarkUpAsync(old);

        var dry = await AnnotationTools.TransferMarkup(bench.Sessions, bench.Journal, old, rebuilt, ct: Ct);

        Assert.Equal(1, Count(dry, MarkupTransfer.Applied, "rename"));
        Assert.Equal(2, Count(dry, MarkupTransfer.Applied, "comment"));
        Assert.Equal("FUN_" + NewSumThree, await bench.NameAsync(rebuilt, NewSumThree));

        var report = await AnnotationTools.TransferMarkup(bench.Sessions, bench.Journal, old, rebuilt, dryRun: false, ct: Ct);

        // The one function like no other took its name and both comments, the second on its third instruction.
        Assert.Equal("sum_three", await bench.NameAsync(rebuilt, NewSumThree));
        Assert.Equal("adds three constants", (await bench.CommentsAsync(rebuilt, NewSumThree)).Plate);
        Assert.Equal("the second goes in", (await bench.CommentsAsync(rebuilt, "000020ac")).Eol);
        Assert.Equal(1, Count(report, MarkupTransfer.Applied, "rename"));
        Assert.Equal(2, Count(report, MarkupTransfer.Applied, "comment"));
        Assert.True((bool)ToolReply.Field(report, "completed")!);

        // Nothing else was written, and each function left behind says why and what it could be.
        foreach (var untouched in new[] { NewFormula, NewTiny, NewTwinOne, NewTwinTwo })
        {
            Assert.Equal("FUN_" + untouched, await bench.NameAsync(rebuilt, untouched));
        }
        Assert.Equal("", (await bench.CommentsAsync(rebuilt, "0000204e")).Pre);
        var left = Rows(report).Where(r => r.Outcome == MarkupTransfer.NotCarried).ToDictionary(r => r.Function!);
        Assert.Equal(["formula", "tiny", "twin_one"], left.Keys.Order(StringComparer.Ordinal));
        Assert.Equal(TransferReason.Ambiguous, left["twin_one"].Reason);
        Assert.Equal([OldTwinOne, OldTwinTwo], left["twin_one"].SourceCandidates);
        Assert.Equal([NewTwinOne, NewTwinTwo], left["twin_one"].TargetCandidates);
        Assert.Equal((TransferReason.TooShort, NewTiny), (left["tiny"].Reason, Assert.Single(left["tiny"].TargetCandidates!)));
        Assert.Equal((TransferReason.Unmatched, 2), (left["formula"].Reason, left["formula"].LeftBehind));
        Assert.Equal(3, Count(report, MarkupTransfer.NotCarried, "rename"));
        Assert.Equal(1, Count(report, MarkupTransfer.NotCarried, "comment"));

        // The target's journal holds each write as an edit of its own kind, which names where it came from, and a replay
        // finds them in the program.
        var history = (Page<MarkupEntry>)await AnnotationTools.MarkupHistory(bench.Sessions, bench.Journal, rebuilt, ct: Ct);
        var carried = history.Items.Where(e => e.Detail("from_program") is not null).ToList();
        Assert.Equal(["rename", "comment", "comment"], carried.Select(e => e.Kind));
        Assert.Equal(["2040", "2040", "2044"], carried.Select(e => e.Detail("from_address")));
        var replay = await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, rebuilt, ct: Ct);
        Assert.Equal(1, Count(replay, "existing", "rename"));
        Assert.Equal(2, Count(replay, "existing", "comment"));

        var again = await AnnotationTools.TransferMarkup(bench.Sessions, bench.Journal, old, rebuilt, dryRun: false, ct: Ct);

        Assert.Equal(0, Count(again, MarkupTransfer.Applied, "rename"));
        Assert.Equal(0, Count(again, MarkupTransfer.Applied, "comment"));
        Assert.Equal(2, Count(again, MarkupTransfer.Existing, "comment"));
        Assert.DoesNotContain(Rows(again), r => r.Outcome != MarkupTransfer.NotCarried);
    }

    [Fact]
    public async Task Writing_needs_the_target_writable_and_two_programs()
    {
        await using var bench = new Bench();
        var old = await bench.OpenAsync("old.bin", OldBuild(), writable: true);
        var rebuilt = await bench.OpenAsync("new.bin", NewBuild(), writable: false);
        await bench.MarkUpAsync(old);

        var refused = await Assert.ThrowsAsync<McpException>(
            () => AnnotationTools.TransferMarkup(bench.Sessions, bench.Journal, old, rebuilt, dryRun: false, ct: Ct));
        Assert.Contains("writable:true", refused.Message, StringComparison.Ordinal);
        var same = await Assert.ThrowsAsync<McpException>(() => AnnotationTools.TransferMarkup(bench.Sessions, bench.Journal, old, old, ct: Ct));
        Assert.Contains("one program", same.Message, StringComparison.Ordinal);

        // A dry run only reads, so a read-only target takes it.
        var dry = await AnnotationTools.TransferMarkup(bench.Sessions, bench.Journal, old, rebuilt, ct: Ct);
        Assert.Equal(1, Count(dry, MarkupTransfer.Applied, "rename"));
    }

    // On a real engine the name written a second time is taken, and rename by that name then refuses to choose.
    [Fact]
    public async Task A_name_another_function_of_the_target_holds_stays_the_only_one_of_its_name()
    {
        await using var bench = new Bench();
        var old = await bench.OpenAsync("old.bin", OldBuild(), writable: true);
        var rebuilt = await bench.OpenAsync("new.bin", NewBuild(), writable: true);
        await bench.MarkUpAsync(old);
        await AnnotationTools.Rename(bench.Sessions, bench.Journal, rebuilt, "0x" + NewFormula, "sum_three", Ct);

        var report = await AnnotationTools.TransferMarkup(
            bench.Sessions, bench.Journal, old, rebuilt, dryRun: false, onConflict: "keep_source", ct: Ct);

        Assert.Equal("FUN_" + NewSumThree, await bench.NameAsync(rebuilt, NewSumThree));
        Assert.Equal("sum_three", await bench.NameAsync(rebuilt, NewFormula));
        var row = Assert.Single(Rows(report), r => r.Kind == "rename");
        Assert.Equal((MarkupTransfer.NotCarried, TransferReason.NameTaken, NewSumThree), (row.Outcome, row.Reason, row.Target));
        Assert.Equal([NewFormula], row.NameHeldBy);
        Assert.Equal(0, Count(report, MarkupTransfer.Applied, "rename"));
        Assert.Equal(2, Count(report, MarkupTransfer.Applied, "comment"));
        // The name still says which function: the call that the doubled name made fail goes through.
        await AnnotationTools.Rename(bench.Sessions, bench.Journal, rebuilt, "sum_three", "sum_of_three", Ct);
        Assert.Equal("sum_of_three", await bench.NameAsync(rebuilt, NewFormula));
    }

    // Ghidra's processor name is not the instruction family: the words SH-2 and SH-4 share print alike under either
    // name, as those SH-1 and SH-2 share do, so a pair is compared whatever its two languages are called.
    [Theory]
    [InlineData("SuperH:BE:32:SH-1", false)]
    [InlineData("SuperH4:BE:32:default", true)]
    public async Task One_instruction_family_is_matched_under_two_variants_and_under_two_processor_names(string language, bool twoNames)
    {
        await using var bench = new Bench();
        var old = await bench.OpenAsync("old.bin", OldBuild(), writable: true, language: language);
        var rebuilt = await bench.OpenAsync("new.bin", NewBuild(), writable: false);
        await bench.MarkUpAsync(old);

        var dry = await AnnotationTools.TransferMarkup(bench.Sessions, bench.Journal, old, rebuilt, ct: Ct);

        Assert.Equal(1, Count(dry, MarkupTransfer.Applied, "rename"));
        Assert.Equal(2, Count(dry, MarkupTransfer.Applied, "comment"));
        Assert.Equal(NewSumThree, Assert.Single(Rows(dry), r => r.Kind == "rename").Target);
        Assert.Equal(language, ToolReply.Field(ToolReply.Field(dry, "source")!, "language"));
        Assert.Equal(Sh2Image.Language, ToolReply.Field(ToolReply.Field(dry, "target")!, "language"));
        // Only the pair Ghidra names two processors is told that its names differ.
        Assert.Equal(twoNames, ((string)ToolReply.Field(dry, "note")!).Contains("two processors", StringComparison.Ordinal));
    }

    // The same bytes read as another processor's: the pass is run, matches nothing, and its note says what was compared.
    [Fact]
    public async Task Another_processor_matches_nothing_and_the_note_names_the_two_languages()
    {
        await using var bench = new Bench();
        var old = await bench.OpenAsync("old.bin", OldBuild(), writable: true);
        var foreign = await bench.OpenAsync("foreign.bin", NewBuild(), writable: true, language: "x86:LE:32:default");
        await bench.MarkUpAsync(old);

        var report = await AnnotationTools.TransferMarkup(bench.Sessions, bench.Journal, old, foreign, dryRun: false, ct: Ct);

        Assert.Equal(0, ToolReply.Field(ToolReply.Field(report, "source_functions")!, "matched"));
        Assert.All(Rows(report), r => Assert.Equal(MarkupTransfer.NotCarried, r.Outcome));
        Assert.Equal(0, Count(report, MarkupTransfer.Applied, "rename") + Count(report, MarkupTransfer.Applied, "comment"));
        var note = (string)ToolReply.Field(report, "note")!;
        Assert.Contains(Sh2Image.Language, note, StringComparison.Ordinal);
        Assert.Contains("x86:LE:32:default", note, StringComparison.Ordinal);
        Assert.Contains("two processors", note, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ListComments_gives_each_commented_address_in_order_a_page_at_a_time_and_within_a_range()
    {
        await using var bench = new Bench();
        var old = await bench.OpenAsync("old.bin", OldBuild(), writable: true);
        await bench.MarkUpAsync(old);

        var all = await bench.WithClientAsync(old, client => client.ListAllCommentsAsync(Ct));
        var first = await bench.WithClientAsync(old, client => client.ListCommentsAsync(limit: 2, ct: Ct));
        var rest = await bench.WithClientAsync(old, client => client.ListCommentsAsync(first.NextStart, ct: Ct));
        var within = await bench.WithClientAsync(old, client => client.ListCommentsAsync("0x2041", "0x20c5", ct: Ct));
        var backwards = await Assert.ThrowsAsync<GhidraException>(
            () => bench.WithClientAsync(old, client => client.ListCommentsAsync("0x2100", "0x2000", ct: Ct)));

        Assert.Equal([OldSumThree, "00002044", "000020c6"], all.Select(c => c.Address));
        Assert.Equal(("adds three constants", ""), (all[0].Comments.Plate, all[0].Comments.Eol));
        Assert.Equal("the second goes in", all[1].Comments.Eol);
        Assert.Equal("ten", all[2].Comments.Pre);
        Assert.Equal([OldSumThree, "00002044"], first.Addresses.Select(c => c.Address));
        Assert.Equal("000020c6", first.NextStart);
        Assert.Equal(["000020c6"], rest.Addresses.Select(c => c.Address));
        Assert.Null(rest.NextStart);
        Assert.Equal(["00002044"], within.Addresses.Select(c => c.Address));
        Assert.Contains("is past end", backwards.Message, StringComparison.Ordinal);
    }
}

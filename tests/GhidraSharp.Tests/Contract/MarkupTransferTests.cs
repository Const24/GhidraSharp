using System.Globalization;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Protocol;
using Grpc.Core;

namespace Const24.GhidraSharp.Tests.Contract;

/// <summary>
/// <c>transfer_markup</c> between two builds written here function by function: what counts as a match, what is
/// written on one, and that everything else is named and left alone.
/// </summary>
public sealed class MarkupTransferTests : IDisposable
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private readonly string _folder = Directory.CreateTempSubdirectory("ghidrasharp-transfer-").FullName;

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    private static readonly string[] Checksum = ["PUSH EBP", "MOV EAX,0x10", "ADD EAX,0x20", "XOR EAX,0x30", "CALL ADDR", "RET"];
    private static readonly string[] Parser = ["PUSH EBP", "MOV EAX,0x11", "ADD EAX,0x21", "XOR EAX,0x31", "POP EBP", "RET"];
    private static readonly string[] ParserRebuilt = ["PUSH EBP", "MOV EAX,0x11", "ADD EAX,0x99", "XOR EAX,0x31", "POP EBP", "RET"];
    private static readonly string[] Getter = ["MOV EAX,[ADDR]", "RET"];
    private static readonly string[] Wrapper = ["PUSH EBP", "MOV EAX,0x1", "CALL ADDR", "ADD EAX,0x2", "POP EBP", "RET"];
    private static readonly string[] Stub = ["CALL ADDR", "RET"];
    private static readonly string[] Jump = ["JMP ADDR"];
    private static readonly string[] TwoCalls = ["PUSH EBP", "CALL ADDR", "MOV EAX,0x7", "CALL ADDR", "POP EBP", "RET"];
    private static readonly string[] Leaf = ["MOV EAX,0x5", "ADD EAX,0x6", "SHL EAX,0x1", "XOR EAX,0x2", "RET"];

    // A caller of one function with a text of its own per tag: under the floor where shortText, and over it otherwise.
    private static string[] OneCall(int tag, bool shortText) =>
        shortText ? ["CALL ADDR", $"MOV EAX,0x{tag:x}", "RET"] : ["PUSH EBP", $"MOV EAX,0x{tag:x}", "CALL ADDR", "ADD EAX,0x2", "POP EBP", "RET"];

    // A caller of several functions, one after another.
    private static string[] Calls(int count) =>
        ["PUSH EBP", .. Enumerable.Range(0, count).SelectMany(n => new[] { "CALL ADDR", $"MOV EAX,0x7{n}" }), "POP EBP", "RET"];

    private sealed class Pass(BuildFake source, BuildFake target, FakeServer sourceServer, FakeServer targetServer) : IAsyncDisposable
    {
        public BuildFake Source => source;

        public BuildFake Target => target;

        public async Task<(MarkupTransfer Transfer, object Report)> RunAsync(
            bool dryRun = false, bool keepSource = false, int minInstructions = 5, Func<TransferWrite, Task<string?>>? record = null,
            bool translateNumbers = false, Func<CancellationToken, Task<IReadOnlyList<MarkupEntry>>>? targetJournal = null,
            bool includeMatched = false)
        {
            var transfer = new MarkupTransfer(sourceServer.Client, targetServer.Client, dryRun, keepSource, minInstructions, translateNumbers, record, Ct)
            {
                TargetJournal = targetJournal,
                IncludeMatched = includeMatched,
            };
            await transfer.RunAsync(Ct);
            return (transfer, transfer.Report("source", "target", keepSource ? "keep_source" : "keep_target", 0, 100));
        }

        public async ValueTask DisposeAsync()
        {
            await sourceServer.DisposeAsync();
            await targetServer.DisposeAsync();
        }
    }

    private static async Task<Pass> BetweenAsync(BuildFake source, BuildFake target) =>
        new(source, target, await FakeServer.StartAsync(source), await FakeServer.StartAsync(target));

    private static int Count(object report, string bucket, string kind) =>
        ((IReadOnlyDictionary<string, int>)ToolReply.Field(report, bucket)!).GetValueOrDefault(kind);

    private static IReadOnlyList<TransferRow> Rows(object report) => ((Page<TransferRow>)ToolReply.Field(report, "rows")!).Items;

    private static int Functions(object report, string match) =>
        (int)ToolReply.Field(ToolReply.Field(report, "source_functions")!, match)!;

    private static string Note(object report) => (string)ToolReply.Field(report, "note")!;

    private static readonly string[] MatchCounts =
        ["matched", "matched_by_callees", "matched_by_call_sites", "ambiguous", "unmatched", "shape_differs", "too_short", "no_code_hash"];

    // What the match counts under source_functions add up to: its total, once the pass has read every function.
    private static int Counted(object report) => MatchCounts.Sum(match => Functions(report, match));

    private const string EveryFunctionCounted = "Every source function is counted once under source_functions";

    [Fact]
    public async Task A_name_and_a_comment_go_to_the_one_function_with_the_same_code_at_its_new_address()
    {
        var source = new BuildFake().With("checksum_block", "00001000", Checksum).With("FUN_00002000", "00002000", Parser);
        source.Comment("00001004", eol: "adds the second word").Comment("00001000", plate: "sums a block");
        var target = new BuildFake().With("FUN_00007000", "00007000", Parser).With("FUN_00005000", "00005000", Checksum);
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync();

        Assert.Equal([("00005000", "checksum_block")], target.Renames);
        Assert.Equal([("00005000", "Plate", "sums a block"), ("00005004", "Eol", "adds the second word")], target.CommentsSet);
        Assert.Equal(1, Count(report, MarkupTransfer.Applied, "rename"));
        Assert.Equal(2, Count(report, MarkupTransfer.Applied, "comment"));
        Assert.Equal(2, Functions(report, "matched"));
        Assert.True((bool)ToolReply.Field(report, "completed")!);
        var rename = Assert.Single(Rows(report), r => r.Kind == "rename");
        Assert.Equal(("00001000", "00005000", "checksum_block"), (rename.Source, rename.Target, rename.Value));
        Assert.Empty(source.Renames);
        Assert.Empty(source.CommentsSet);
    }

    [Fact]
    public async Task A_dry_run_counts_what_it_would_write_and_writes_nothing()
    {
        var source = new BuildFake().With("checksum_block", "00001000", Checksum).Comment("00001004", eol: "adds the second word");
        var target = new BuildFake().With("FUN_00005000", "00005000", Checksum);
        await using var pass = await BetweenAsync(source, target);

        var (transfer, report) = await pass.RunAsync(dryRun: true);

        Assert.Empty(target.Renames);
        Assert.Empty(target.CommentsSet);
        Assert.False(transfer.Wrote);
        Assert.Equal(1, Count(report, MarkupTransfer.Applied, "rename"));
        Assert.Equal(1, Count(report, MarkupTransfer.Applied, "comment"));
    }

    // Two functions with one code hash say nothing of which is which, on whichever side they are: the measured pair
    // of builds had 222 such functions in 1,621, and carrying a name to the first of them would be a guess.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_code_hash_two_functions_share_carries_nothing_and_names_the_candidates(bool sharedInSource)
    {
        var source = new BuildFake().With("read_first", "00001000", Checksum);
        var target = new BuildFake().With("FUN_00005000", "00005000", Checksum);
        (sharedInSource ? source : target).With("FUN_00009000", "00009000", Checksum);
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync();

        Assert.Empty(target.Renames);
        var row = Assert.Single(Rows(report));
        Assert.Equal(("function", MarkupTransfer.NotCarried, TransferReason.Ambiguous, "00001000"), (row.Kind, row.Outcome, row.Reason, row.Source));
        string[]? sharing = sharedInSource ? ["00001000", "00009000"] : null;
        string[] holding = sharedInSource ? ["00005000"] : ["00005000", "00009000"];
        Assert.Equal(sharing, row.SourceCandidates);
        Assert.Equal(holding, row.TargetCandidates);
        Assert.Equal(1, Count(report, MarkupTransfer.NotCarried, "rename"));
        Assert.Equal(0, Count(report, MarkupTransfer.Applied, "rename"));
    }

    // Which of two identical wrappers is which is not in their text, and it is in what they call once that is matched:
    // each goes to the one function of its text that calls the match of its callee.
    [Fact]
    public async Task Functions_of_one_text_are_paired_by_the_matches_of_what_they_call()
    {
        var source = new BuildFake().With("checksum_block", "00001000", Checksum).With("parse_header", "00002000", Parser)
            .With("wrap_sum", "00003000", Wrapper, calls: ["00001000"]).With("wrap_parse", "00003100", Wrapper, calls: ["00002000"]);
        source.Comment("00003004", eol: "the call");
        var target = new BuildFake().With("FUN_00005000", "00005000", Parser).With("FUN_00006000", "00006000", Checksum)
            .With("FUN_00007000", "00007000", Wrapper, calls: ["00005000"]).With("FUN_00007100", "00007100", Wrapper, calls: ["00006000"]);
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync();

        Assert.Equal(
            [("00006000", "checksum_block"), ("00005000", "parse_header"), ("00007100", "wrap_sum"), ("00007000", "wrap_parse")],
            target.Renames);
        Assert.Equal([("00007104", "Eol", "the call")], target.CommentsSet);
        // A pair made through callees is counted apart from one made by text, and the counts still add up to the total.
        Assert.Equal((2, 2, 0), (Functions(report, "matched"), Functions(report, "matched_by_callees"), Functions(report, "ambiguous")));
        Assert.Equal(Functions(report, "total"), Counted(report));
        var byText = Assert.Single(Rows(report), r => r.Value == "checksum_block");
        Assert.Equal((null, null), (byText.MatchedBy, byText.MatchedThrough));
        Assert.All(Rows(report).Where(r => r.Function == "wrap_sum"), r =>
        {
            Assert.Equal("callees", r.MatchedBy);
            Assert.Equal(["00001000"], r.MatchedThrough);
        });
        Assert.Equal(2, Rows(report).Count(r => r.Function == "wrap_sum"));
    }

    // What they call tells two functions of one text apart only where it differs and is itself matched: two that call the
    // same function, one whose callee changed, two whose callees are themselves two of one text, and one that calls only
    // itself beside one that calls nothing, which no match made elsewhere speaks for, stay as they were.
    [Theory]
    [InlineData("same")]
    [InlineData("self")]
    [InlineData("changed")]
    [InlineData("twins")]
    public async Task Functions_of_one_text_whose_callees_do_not_tell_them_apart_stay_ambiguous(string callees)
    {
        var source = new BuildFake().With("checksum_block", "00001000", Checksum)
            .With("parse_header", "00002000", callees == "twins" ? Checksum : Parser)
            .With("wrap_sum", "00003000", Wrapper, calls: [callees == "self" ? "00003000" : "00001000"])
            .With("wrap_parse", "00003100", Wrapper, calls: callees switch { "same" => ["00001000"], "self" => [], _ => ["00002000"] });
        var target = new BuildFake()
            .With("FUN_00005000", "00005000", callees switch { "changed" => ParserRebuilt, "twins" => Checksum, _ => Parser })
            .With("FUN_00006000", "00006000", Checksum)
            .With("FUN_00007000", "00007000", Wrapper, calls: callees switch { "same" => ["00006000"], "self" => [], _ => ["00005000"] })
            .With("FUN_00007100", "00007100", Wrapper, calls: [callees == "self" ? "00007100" : "00006000"]);
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync();

        // Only where one callee is matched and the other is not does one of the two wrappers have a pair.
        (string, string)[] carried = callees switch
        {
            "changed" => [("00006000", "checksum_block"), ("00007100", "wrap_sum")],
            "same" or "self" => [("00006000", "checksum_block"), ("00005000", "parse_header")],
            _ => [],
        };
        Assert.Equal(carried, target.Renames);
        var left = Rows(report).Where(r => r.Kind == "function" && r.Function!.StartsWith("wrap_", StringComparison.Ordinal)).ToList();
        Assert.Equal(callees == "changed" ? ["wrap_parse"] : ["wrap_sum", "wrap_parse"], left.Select(r => r.Function));
        // The candidates are the functions of the text still unpaired: the wrapper the pass paired is not one for the other.
        Assert.All(left, r =>
        {
            Assert.Equal(TransferReason.Ambiguous, r.Reason);
            Assert.Equal(callees == "changed" ? null : ["00003000", "00003100"], r.SourceCandidates);
            Assert.Equal(callees == "changed" ? ["00007000"] : ["00007000", "00007100"], r.TargetCandidates);
        });
        Assert.Equal(Functions(report, "total"), Counted(report));
    }

    // The two sides need not hold as many functions of the text: the one whose calls no other has on either side is paired,
    // and one that two of the target's could be, or that could be either of two of the source's, is not.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Among_unequal_numbers_of_one_text_only_the_function_whose_calls_no_other_has_is_paired(bool surplusInSource)
    {
        var more = new BuildFake().With("FUN_00001000", "00001000", Parser).With("FUN_00002000", "00002000", Checksum)
            .With("wrap_parse", "00003000", Wrapper, calls: ["00001000"]).With("wrap_sum", "00003100", Wrapper, calls: ["00002000"])
            .With("wrap_parse_too", "00003200", Wrapper, calls: ["00001000"]);
        var fewer = new BuildFake().With("FUN_00005000", "00005000", Checksum).With("FUN_00006000", "00006000", Parser)
            .With("sum_caller", "00007000", Wrapper, calls: ["00005000"]).With("parse_caller", "00007100", Wrapper, calls: ["00006000"]);
        var (source, target) = surplusInSource ? (more, fewer) : (fewer, more);
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync(dryRun: true);

        // One function of the text calls the checksum on each side, and the target's other name for it is the conflict.
        var paired = Assert.Single(Rows(report), r => r.MatchedBy is not null);
        Assert.Equal(
            surplusInSource ? ("wrap_sum", "00007000", "sum_caller") : ("sum_caller", "00003100", "wrap_sum"),
            (paired.Function, paired.Target, paired.TargetHolds));
        var left = Rows(report).Where(r => r.Kind == "function").ToList();
        Assert.Equal(surplusInSource ? ["wrap_parse", "wrap_parse_too"] : ["parse_caller"], left.Select(r => r.Function));
        Assert.All(left, r =>
        {
            Assert.Equal(TransferReason.Ambiguous, r.Reason);
            Assert.Equal(surplusInSource ? ["00003000", "00003200"] : null, r.SourceCandidates);
            Assert.Equal(surplusInSource ? ["00007100"] : ["00003000", "00003200"], r.TargetCandidates);
        });
        Assert.Equal((1, surplusInSource ? 2 : 1), (Functions(report, "matched_by_callees"), Functions(report, "ambiguous")));
    }

    // A function of a shared text whose every candidate in the target went to another function has none left there: it is
    // unmatched, as a function whose text the target does not hold, and its row offers no candidates to settle by hand.
    [Fact]
    public async Task A_function_whose_text_has_no_function_left_in_the_target_is_unmatched()
    {
        var source = new BuildFake().With("FUN_00001000", "00001000", Parser).With("FUN_00002000", "00002000", Checksum)
            .With("wrap_parse", "00003000", Wrapper, calls: ["00001000"]).With("wrap_sum", "00003100", Wrapper, calls: ["00002000"]);
        var target = new BuildFake().With("FUN_00005000", "00005000", Checksum).With("FUN_00006000", "00006000", Parser)
            .With("FUN_00007000", "00007000", Wrapper, calls: ["00005000"]);
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync();

        Assert.Equal([("00007000", "wrap_sum")], target.Renames);
        var left = Assert.Single(Rows(report), r => r.Kind == "function");
        Assert.Equal(("wrap_parse", TransferReason.Unmatched, null, null), (left.Function, left.Reason, left.SourceCandidates, left.TargetCandidates));
        Assert.Equal((1, 1, 0), (Functions(report, "matched_by_callees"), Functions(report, "unmatched"), Functions(report, "ambiguous")));
        Assert.Equal(Functions(report, "total"), Counted(report));
    }

    // A pair made is a matched callee for what calls it, so the pairing is gone through until a round makes none: the
    // outer stubs come first in the source and have nothing to go by until the wrappers they call are paired. They are two
    // instructions long, under the floor, which holds a match made by text alone and not one made by callees.
    [Fact]
    public async Task A_stub_of_a_stub_is_paired_in_a_later_round_and_the_floor_does_not_hold_it()
    {
        var source = new BuildFake()
            .With("outer_sum", "00004000", Stub, calls: ["00003000"]).With("outer_parse", "00004100", Stub, calls: ["00003100"])
            .With("wrap_sum", "00003000", Wrapper, calls: ["00001000"]).With("wrap_parse", "00003100", Wrapper, calls: ["00002000"])
            .With("checksum_block", "00001000", Checksum).With("parse_header", "00002000", Parser);
        var target = new BuildFake().With("FUN_00005000", "00005000", Parser).With("FUN_00006000", "00006000", Checksum)
            .With("FUN_00007000", "00007000", Wrapper, calls: ["00005000"]).With("FUN_00007100", "00007100", Wrapper, calls: ["00006000"])
            .With("FUN_00008000", "00008000", Stub, calls: ["00007000"]).With("FUN_00008100", "00008100", Stub, calls: ["00007100"]);
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync();

        Assert.Contains(("00008100", "outer_sum"), target.Renames);
        Assert.Contains(("00008000", "outer_parse"), target.Renames);
        Assert.Equal((2, 4), (Functions(report, "matched"), Functions(report, "matched_by_callees")));
        Assert.Equal(["00003000"], Assert.Single(Rows(report), r => r.Value == "outer_sum").MatchedThrough);
    }

    // One function on each side with a text too short to say enough is the same case: the match of what it calls is the
    // second evidence the floor asks for, and without it the pair stays too_short.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_function_too_short_by_its_text_is_matched_where_its_callee_is(bool calleeMatched)
    {
        var source = new BuildFake().With("checksum_block", "00001000", Checksum).With("sum_once", "00004000", Stub, calls: ["00001000"]);
        var target = new BuildFake().With("FUN_00006000", "00006000", calleeMatched ? Checksum : Parser)
            .With("FUN_00008000", "00008000", Stub, calls: ["00006000"]);
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync();

        if (calleeMatched)
        {
            Assert.Equal([("00006000", "checksum_block"), ("00008000", "sum_once")], target.Renames);
            Assert.Equal((1, 1, 0), (Functions(report, "matched"), Functions(report, "matched_by_callees"), Functions(report, "too_short")));
        }
        else
        {
            Assert.Empty(target.Renames);
            Assert.Equal(TransferReason.TooShort, Assert.Single(Rows(report), r => r.Function == "sum_once").Reason);
            Assert.Equal(1, Functions(report, "too_short"));
        }
    }

    // A jump is not a call, so a thunk's one piece of evidence is what it forwards to; and an imported function has the
    // address its loader gave it, so it is the same callee by its name.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Thunks_are_paired_by_what_they_forward_to_and_callers_of_imports_by_the_imports_names(bool thunks)
    {
        var source = new BuildFake().With("checksum_block", "00001000", Checksum).With("parse_header", "00002000", Parser);
        var target = new BuildFake().With("FUN_00005000", "00005000", Parser).With("FUN_00006000", "00006000", Checksum);
        if (thunks)
        {
            _ = source.With("to_sum", "00003000", Jump, thunkOf: "00001000").With("to_parse", "00003100", Jump, thunkOf: "00002000");
            _ = target.With("FUN_00007000", "00007000", Jump, thunkOf: "00005000").With("FUN_00007100", "00007100", Jump, thunkOf: "00006000");
        }
        else
        {
            _ = source.With("to_sum", "00003000", Stub, calls: ["memcpy@EXTERNAL:00000010"]).With("to_parse", "00003100", Stub, calls: ["strlen@EXTERNAL:00000014"]);
            _ = target.With("FUN_00007000", "00007000", Stub, calls: ["strlen@EXTERNAL:00000020"]).With("FUN_00007100", "00007100", Stub, calls: ["memcpy@EXTERNAL:00000024"]);
        }
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync();

        Assert.Contains(("00007100", "to_sum"), target.Renames);
        Assert.Contains(("00007000", "to_parse"), target.Renames);
        Assert.Equal(2, Functions(report, "matched_by_callees"));
    }

    // Two identical functions that call nothing have no callee to go by, and a matched caller has: the function its nth
    // instruction calls is the one its match calls from its nth. The target holds the twins in the other order, so their
    // addresses' order would have crossed them.
    [Fact]
    public async Task Functions_of_one_text_that_call_nothing_are_paired_by_the_call_sites_of_a_matched_caller()
    {
        var source = new BuildFake().With("run_both", "00001000", TwoCalls, calls: ["00002000", "00002100"])
            .With("first_leaf", "00002000", Leaf).With("second_leaf", "00002100", Leaf);
        source.Comment("00002102", eol: "doubled");
        var target = new BuildFake().With("FUN_00006000", "00006000", Leaf).With("FUN_00006100", "00006100", Leaf)
            .With("FUN_00005000", "00005000", TwoCalls, calls: ["00006100", "00006000"]);
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync();

        Assert.Equal([("00005000", "run_both"), ("00006100", "first_leaf"), ("00006000", "second_leaf")], target.Renames);
        Assert.Equal([("00006002", "Eol", "doubled")], target.CommentsSet);
        Assert.Equal((1, 2, 0), (Functions(report, "matched"), Functions(report, "matched_by_call_sites"), Functions(report, "ambiguous")));
        Assert.Equal(Functions(report, "total"), Counted(report));
        Assert.All(Rows(report).Where(r => r.Function == "first_leaf"), r =>
        {
            Assert.Equal("call_sites", r.MatchedBy);
            Assert.Equal(["00001002"], r.MatchedThrough);
        });
        Assert.Equal(["00001006"], Assert.Single(Rows(report), r => r.Value == "second_leaf").MatchedThrough);
    }

    // A call site is a witness only where no other matched caller places either function elsewhere, and only from a caller
    // whose other calls agree with the matches made on stronger evidence. One whose first call reaches the parser where the
    // source's reaches the checksum has a match that is wrong, or a call that changed, and says nothing of the leaf it calls
    // next. So does one whose call leaves the checksum's match for a function that is nobody's match, and one whose call to
    // a leaf lands on the checksum's match.
    [Theory]
    [InlineData("callers_disagree")]
    [InlineData("a_call_goes_from_one_match_to_another")]
    [InlineData("a_call_leaves_its_callees_match")]
    [InlineData("a_call_lands_on_another_functions_match")]
    public async Task Functions_of_one_text_no_trusted_call_site_tells_apart_stay_ambiguous(string shape)
    {
        var source = new BuildFake().With("first_leaf", "00002000", Leaf).With("second_leaf", "00002100", Leaf)
            .With("checksum_block", "00003000", Checksum).With("parse_header", "00003100", Parser);
        var target = new BuildFake().With("FUN_00006000", "00006000", Leaf).With("FUN_00006100", "00006100", Leaf)
            .With("FUN_00007000", "00007000", Checksum).With("FUN_00007100", "00007100", Parser).With("FUN_00009000", "00009000", ParserRebuilt);
        switch (shape)
        {
            case "callers_disagree":
                _ = source.With("run_one", "00001000", Wrapper, calls: ["00002000"]).With("run_both", "00001100", TwoCalls, calls: ["00002000", "00002100"]);
                _ = target.With("FUN_00005000", "00005000", Wrapper, calls: ["00006000"]).With("FUN_00005100", "00005100", TwoCalls, calls: ["00006100", "00006000"]);
                break;
            case "a_call_goes_from_one_match_to_another":
                _ = source.With("run_both", "00001100", TwoCalls, calls: ["00003000", "00002000"]);
                _ = target.With("FUN_00005100", "00005100", TwoCalls, calls: ["00007100", "00006000"]);
                break;
            case "a_call_leaves_its_callees_match":
                _ = source.With("run_both", "00001100", TwoCalls, calls: ["00003000", "00002000"]);
                _ = target.With("FUN_00005100", "00005100", TwoCalls, calls: ["00009000", "00006000"]);
                break;
            default:
                _ = source.With("run_both", "00001100", TwoCalls, calls: ["00002000", "00002100"]);
                _ = target.With("FUN_00005100", "00005100", TwoCalls, calls: ["00007000", "00006100"]);
                break;
        }
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync(dryRun: true);

        var leaves = Rows(report).Where(r => r.Function is "first_leaf" or "second_leaf").ToList();
        Assert.Equal(2, leaves.Count);
        Assert.All(leaves, r => Assert.Equal(("function", TransferReason.Ambiguous), (r.Kind, r.Reason)));
        Assert.Equal(0, Functions(report, "matched_by_call_sites"));
        Assert.Equal(Functions(report, "total"), Counted(report));
    }

    // A pair by call sites that a caller matched later disputes is undone with what was made through it, however early it
    // was made: run_one's call places the first leaf at 6000 in the first round, the two stubs are paired in that round
    // through run_both's calls, and the first stub's own call then places the first leaf at 6100.
    [Fact]
    public async Task A_pair_by_call_sites_that_a_caller_matched_later_disputes_is_undone()
    {
        var source = new BuildFake().With("run_one", "00001000", Wrapper, calls: ["00002000"])
            .With("run_both", "00001100", TwoCalls, calls: ["00004000", "00004100"])
            .With("first_leaf", "00002000", Leaf).With("second_leaf", "00002100", Leaf)
            .With("first_stub", "00004000", Stub, calls: ["00002000"]).With("second_stub", "00004100", Stub, calls: ["00002100"]);
        var target = new BuildFake().With("FUN_00005000", "00005000", Wrapper, calls: ["00006000"])
            .With("FUN_00005100", "00005100", TwoCalls, calls: ["00008000", "00008100"])
            .With("FUN_00006000", "00006000", Leaf).With("FUN_00006100", "00006100", Leaf)
            .With("FUN_00008000", "00008000", Stub, calls: ["00006100"]).With("FUN_00008100", "00008100", Stub, calls: ["00006000"]);
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync();

        Assert.Equal(
            [("00005000", "run_one"), ("00005100", "run_both"), ("00008000", "first_stub"), ("00008100", "second_stub")],
            target.Renames);
        var leaves = Rows(report).Where(r => r.Kind == "function").ToList();
        Assert.Equal(["first_leaf", "second_leaf"], leaves.Select(r => r.Function));
        Assert.All(leaves, r => Assert.Equal(TransferReason.Ambiguous, r.Reason));
        Assert.Equal((2, 2, 2), (Functions(report, "matched"), Functions(report, "matched_by_call_sites"), Functions(report, "ambiguous")));
    }

    // What the callers say decides, and not the round they are matched in. run_all places the first leaf at 6000, three
    // callers of the first leaf place it at 6100, and the one caller of the second leaf places that at 6100 too. Long, the
    // four are matched by text, and all of it is weighed at once. Short, they are matched a round later through run_all's
    // calls, after the first leaf was paired on run_all's word alone: that pair is undone, and the first leaf, out of the
    // pairing from then on, is still what three matched callers call where their matches call 6100.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task The_same_calls_pair_the_same_whichever_round_their_callers_are_matched_in(bool callersMatchedLater)
    {
        var source = new BuildFake().With("first_leaf", "00002000", Leaf).With("second_leaf", "00002100", Leaf)
            .With("run_all", "00001000", Calls(5), calls: ["00002000", "00003000", "00003010", "00003020", "00003800"])
            .With("uses_second", "00003800", OneCall(0x60, callersMatchedLater), calls: ["00002100"]);
        var target = new BuildFake().With("FUN_00006000", "00006000", Leaf).With("FUN_00006100", "00006100", Leaf)
            .With("FUN_00005000", "00005000", Calls(5), calls: ["00006000", "00007000", "00007010", "00007020", "00007800"])
            .With("FUN_00007800", "00007800", OneCall(0x60, callersMatchedLater), calls: ["00006100"]);
        for (var n = 0; n < 3; n++)
        {
            _ = source.With("uses_first_" + n, $"000030{n}0", OneCall(0x40 + n, callersMatchedLater), calls: ["00002000"]);
            _ = target.With($"FUN_000070{n}0", $"000070{n}0", OneCall(0x40 + n, callersMatchedLater), calls: ["00006100"]);
        }
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync();

        Assert.DoesNotContain(target.Renames, r => r.Name is "first_leaf" or "second_leaf");
        Assert.Equal(5, target.Renames.Count);
        var leaves = Rows(report).Where(r => r.Kind == "function").ToList();
        Assert.Equal(["first_leaf", "second_leaf"], leaves.Select(r => r.Function));
        Assert.All(leaves, r => Assert.Equal(TransferReason.Ambiguous, r.Reason));
        Assert.Equal(
            callersMatchedLater ? (1, 4, 2) : (5, 0, 2),
            (Functions(report, "matched"), Functions(report, "matched_by_call_sites"), Functions(report, "ambiguous")));
    }

    // A pair by call sites stands on the callers that made it. run_all's calls pair the two leaves, the stubs are then
    // paired by those leaves as their callees, and run_all's third call disagrees with that: the one caller that made the
    // leaves' pairs is no witness, so they are undone, and the stubs' with them. Its word made a pair that did not hold and
    // makes none again, but it still counts against one: run_second alone places the second stub at 8100, where run_all's
    // call places the first.
    [Fact]
    public async Task A_pair_whose_only_caller_then_disagrees_with_a_stronger_match_is_undone_and_its_word_still_counts_against_a_pair()
    {
        var source = new BuildFake().With("run_all", "00001000", Calls(3), calls: ["00002000", "00002100", "00004000"])
            .With("run_second", "00001100", Checksum, calls: ["00004100"])
            .With("first_leaf", "00002000", Leaf).With("second_leaf", "00002100", Leaf)
            .With("first_stub", "00004000", Wrapper, calls: ["00002000"]).With("second_stub", "00004100", Wrapper, calls: ["00002100"]);
        var target = new BuildFake().With("FUN_00005000", "00005000", Calls(3), calls: ["00006000", "00006100", "00008100"])
            .With("FUN_00005100", "00005100", Checksum, calls: ["00008100"])
            .With("FUN_00006000", "00006000", Leaf).With("FUN_00006100", "00006100", Leaf)
            .With("FUN_00008000", "00008000", Wrapper, calls: ["00006000"]).With("FUN_00008100", "00008100", Wrapper, calls: ["00006100"]);
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync();

        Assert.Equal([("00005000", "run_all"), ("00005100", "run_second")], target.Renames);
        Assert.Equal(
            (2, 0, 0, 4),
            (Functions(report, "matched"), Functions(report, "matched_by_callees"), Functions(report, "matched_by_call_sites"), Functions(report, "ambiguous")));
    }

    // A pair that did not hold may still be right, so what its two functions call still counts against a pair. run_all's
    // calls pair the first leaf, the short function that calls a stub and other_first, and uses_first; the first stub is
    // then paired by the leaf it calls. uses_first places that leaf elsewhere, so the leaf's pair is undone, and the stub's
    // with it. The short function's match calls another stub than the stub's pair named, so its pair is undone as well, on
    // a match that no longer stands. Its match calls 6900 where it calls other_first, and run_other's match calls 6800:
    // other_first is not written on run_other's word alone.
    [Fact]
    public async Task What_the_two_functions_of_a_pair_that_did_not_hold_call_still_counts_against_a_pair()
    {
        string[] otherLeaf = ["MOV EAX,0x9", "ADD EAX,0x6", "SHL EAX,0x2", "XOR EAX,0x2", "RET"];
        string[] twoShortCalls = ["CALL ADDR", "CALL ADDR", "MOV EAX,0x51", "RET"];
        var source = new BuildFake().With("run_all", "00001000", Calls(3), calls: ["00002000", "00003000", "00003100"])
            .With("run_other", "00001100", Checksum, calls: ["00002800"])
            .With("first_leaf", "00002000", Leaf).With("second_leaf", "00002100", Leaf)
            .With("other_first", "00002800", otherLeaf).With("other_second", "00002900", otherLeaf)
            .With("uses_stub_and_other", "00003000", twoShortCalls, calls: ["00004000", "00002800"])
            .With("uses_first", "00003100", OneCall(0x52, shortText: true), calls: ["00002000"])
            .With("first_stub", "00004000", Wrapper, calls: ["00002000"]).With("second_stub", "00004100", Wrapper, calls: ["00004800"])
            .With("changed", "00004800", ParserRebuilt);
        var target = new BuildFake().With("FUN_00005000", "00005000", Calls(3), calls: ["00006000", "00007000", "00007100"])
            .With("FUN_00005100", "00005100", Checksum, calls: ["00006800"])
            .With("FUN_00006000", "00006000", Leaf).With("FUN_00006100", "00006100", Leaf)
            .With("FUN_00006800", "00006800", otherLeaf).With("FUN_00006900", "00006900", otherLeaf)
            .With("FUN_00007000", "00007000", twoShortCalls, calls: ["00008100", "00006900"])
            .With("FUN_00007100", "00007100", OneCall(0x52, shortText: true), calls: ["00006100"])
            .With("FUN_00008000", "00008000", Wrapper, calls: ["00006000"]).With("FUN_00008100", "00008100", Wrapper, calls: ["00008800"])
            .With("FUN_00008800", "00008800", Parser);
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync();

        Assert.Equal([("00005000", "run_all"), ("00005100", "run_other"), ("00007100", "uses_first")], target.Renames);
        Assert.Equal((2, 0, 1), (Functions(report, "matched"), Functions(report, "matched_by_callees"), Functions(report, "matched_by_call_sites")));
    }

    // What two functions call is the stronger evidence, and a call site does not pair against it. Both wrappers call the
    // checksum, or forward to it, so their callees do not tell them apart; run_one calls the first where its match calls
    // 7100, and 7100 calls the parser's match, not the checksum's. The two stay for their reader, with both candidates.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_call_site_does_not_pair_two_functions_whose_matched_callees_differ(bool thunks)
    {
        var source = new BuildFake().With("checksum_block", "00001000", Checksum).With("parse_header", "00002000", Parser)
            .With("run_one", "00001800", OneCall(0x66, shortText: false), calls: ["00003000"]);
        var target = new BuildFake().With("FUN_00005000", "00005000", Parser).With("FUN_00006000", "00006000", Checksum)
            .With("FUN_00005800", "00005800", OneCall(0x66, shortText: false), calls: ["00007100"]);
        if (thunks)
        {
            _ = source.With("wrap_a", "00003000", Jump, thunkOf: "00001000").With("wrap_b", "00003100", Jump, thunkOf: "00001000");
            _ = target.With("FUN_00007000", "00007000", Jump, thunkOf: "00006000").With("FUN_00007100", "00007100", Jump, thunkOf: "00005000");
        }
        else
        {
            _ = source.With("wrap_a", "00003000", Wrapper, calls: ["00001000"]).With("wrap_b", "00003100", Wrapper, calls: ["00001000"]);
            _ = target.With("FUN_00007000", "00007000", Wrapper, calls: ["00006000"]).With("FUN_00007100", "00007100", Wrapper, calls: ["00005000"]);
        }
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync();

        Assert.DoesNotContain(target.Renames, r => r.Name is "wrap_a" or "wrap_b");
        var wrappers = Rows(report).Where(r => r.Kind == "function").ToList();
        Assert.Equal(["wrap_a", "wrap_b"], wrappers.Select(r => r.Function));
        Assert.All(wrappers, r =>
        {
            Assert.Equal(TransferReason.Ambiguous, r.Reason);
            Assert.Equal(["00007000", "00007100"], r.TargetCandidates);
        });
        Assert.Equal(0, Functions(report, "matched_by_call_sites"));
    }

    // The callees are weighed again whenever one of them is matched. run_one's call pairs the first wrapper with 7100 while
    // the stubs the wrappers call have no match. The stubs are then paired by the leaves they call, and 7100 calls the
    // second stub's match: the pair is undone, and the wrappers go by their callees, against run_one's word.
    [Fact]
    public async Task A_pair_by_call_sites_gives_way_once_what_the_two_call_is_matched_and_differs()
    {
        var source = new BuildFake().With("run_leaves", "00001000", TwoCalls, calls: ["00002000", "00002100"])
            .With("run_one", "00001100", OneCall(0x66, shortText: false), calls: ["00003000"])
            .With("first_leaf", "00002000", Leaf).With("second_leaf", "00002100", Leaf)
            .With("first_wrapper", "00003000", Wrapper, calls: ["00004000"]).With("second_wrapper", "00003100", Wrapper, calls: ["00004100"])
            .With("first_stub", "00004000", Stub, calls: ["00002000"]).With("second_stub", "00004100", Stub, calls: ["00002100"]);
        var target = new BuildFake().With("FUN_00005000", "00005000", TwoCalls, calls: ["00006000", "00006100"])
            .With("FUN_00005100", "00005100", OneCall(0x66, shortText: false), calls: ["00007100"])
            .With("FUN_00006000", "00006000", Leaf).With("FUN_00006100", "00006100", Leaf)
            .With("FUN_00007000", "00007000", Wrapper, calls: ["00008000"]).With("FUN_00007100", "00007100", Wrapper, calls: ["00008100"])
            .With("FUN_00008000", "00008000", Stub, calls: ["00006000"]).With("FUN_00008100", "00008100", Stub, calls: ["00006100"]);
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync();

        Assert.Equal(
            [
                ("00005000", "run_leaves"), ("00005100", "run_one"), ("00006000", "first_leaf"), ("00006100", "second_leaf"),
                ("00007000", "first_wrapper"), ("00007100", "second_wrapper"), ("00008000", "first_stub"), ("00008100", "second_stub"),
            ],
            target.Renames);
        Assert.Equal((2, 4, 2), (Functions(report, "matched"), Functions(report, "matched_by_callees"), Functions(report, "matched_by_call_sites")));
    }

    // A caller's word is on whatever its match calls from the same instruction, a function of another text too: the call
    // changed, or the function did. Such a call pairs nothing, since a pair is two functions of one text, and it counts
    // against a pair as any other word does: beside it, the caller that places the first leaf at 6000 does not decide.
    // The last shape has it the other way around, a call to 6000 from where the source calls a function whose text changed.
    [Theory]
    [InlineData("the_only_word")]
    [InlineData("beside_a_caller_that_names_a_twin")]
    [InlineData("from_where_the_source_calls_a_changed_function")]
    public async Task A_call_to_a_function_of_another_text_pairs_nothing_and_counts_against_a_pair(string shape)
    {
        var source = new BuildFake().With("first_leaf", "00002000", Leaf).With("second_leaf", "00002100", Leaf)
            .With("get_mode", "00002800", Getter).With("changed", "00002900", ParserRebuilt);
        var target = new BuildFake().With("FUN_00006000", "00006000", Leaf).With("FUN_00006100", "00006100", Leaf)
            .With("FUN_00006800", "00006800", Getter).With("FUN_00006900", "00006900", Parser);
        if (shape == "from_where_the_source_calls_a_changed_function")
        {
            _ = source.With("run_other", "00001000", Checksum, calls: ["00002900"]);
            _ = target.With("FUN_00005000", "00005000", Checksum, calls: ["00006000"]);
        }
        else
        {
            _ = source.With("run_both", "00001000", TwoCalls, calls: ["00002000", "00002800"]);
            _ = target.With("FUN_00005000", "00005000", TwoCalls, calls: ["00006800", "00006000"]);
        }
        if (shape != "the_only_word")
        {
            _ = source.With("run_one", "00001100", Wrapper, calls: ["00002000"]);
            _ = target.With("FUN_00005100", "00005100", Wrapper, calls: ["00006000"]);
        }
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync();

        Assert.DoesNotContain(target.Renames, r => r.Name is "first_leaf" or "second_leaf" or "get_mode");
        Assert.Equal((0, 2), (Functions(report, "matched_by_call_sites"), Functions(report, "ambiguous")));
        Assert.Equal(Functions(report, "total"), Counted(report));
    }

    // Two functions of one text that call a different number of functions are no pair by a call site, as they are none by
    // text (D147): the first wrapper calls nothing the engine knows of, and the function its caller's match calls calls one.
    [Fact]
    public async Task A_call_site_does_not_pair_two_functions_that_call_a_different_number_of_functions()
    {
        var source = new BuildFake().With("run_one", "00001000", Checksum, calls: ["00003000"])
            .With("first_wrapper", "00003000", Wrapper).With("second_wrapper", "00003100", Wrapper);
        var target = new BuildFake().With("FUN_00005000", "00005000", Checksum, calls: ["00007000"])
            .With("FUN_00007000", "00007000", Wrapper, calls: ["00009000"]).With("FUN_00007100", "00007100", Wrapper)
            .With("FUN_00009000", "00009000", ParserRebuilt);
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync();

        Assert.Equal([("00005000", "run_one")], target.Renames);
        Assert.Equal((0, 2), (Functions(report, "matched_by_call_sites"), Functions(report, "ambiguous")));
    }

    // The floor holds a match made by text alone: the one function of a short text on each side that a matched caller calls
    // from the same instruction has that call as its second evidence.
    [Fact]
    public async Task A_function_too_short_by_its_text_is_matched_where_a_matched_caller_calls_it_from_the_same_instruction()
    {
        var source = new BuildFake().With("run_one", "00001000", Wrapper, calls: ["00002000"]).With("get_mode", "00002000", Getter);
        var target = new BuildFake().With("FUN_00005000", "00005000", Wrapper, calls: ["00006000"]).With("FUN_00006000", "00006000", Getter);
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync();

        Assert.Equal([("00005000", "run_one"), ("00006000", "get_mode")], target.Renames);
        Assert.Equal((1, 1, 0), (Functions(report, "matched"), Functions(report, "matched_by_call_sites"), Functions(report, "too_short")));
    }

    [Fact]
    public async Task A_function_whose_code_changed_is_unmatched_and_its_markup_stays_behind()
    {
        var source = new BuildFake().With("parse_header", "00001000", Parser).Comment("00001002", pre: "the length").Comment("00001002", eol: "in words");
        var target = new BuildFake().With("FUN_00005000", "00005000", ParserRebuilt);
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync();

        Assert.Empty(target.Renames);
        Assert.Empty(target.CommentsSet);
        var row = Assert.Single(Rows(report));
        Assert.Equal((TransferReason.Unmatched, 3), (row.Reason, row.LeftBehind));
        Assert.Null(row.TargetCandidates);
        Assert.Equal(2, Count(report, MarkupTransfer.NotCarried, "comment"));
    }

    // A function of two instructions is mostly its masked operand: one on each side can be the only getter of its
    // shape and read different things.
    [Fact]
    public async Task A_match_shorter_than_the_floor_is_named_and_not_written_until_the_caller_lowers_it()
    {
        var source = new BuildFake().With("get_mode", "00001000", Getter);
        var target = new BuildFake().With("FUN_00005000", "00005000", Getter);
        await using var pass = await BetweenAsync(source, target);

        var (_, held) = await pass.RunAsync();

        Assert.Empty(target.Renames);
        var row = Assert.Single(Rows(held));
        Assert.Equal((TransferReason.TooShort, "00005000"), (row.Reason, Assert.Single(row.TargetCandidates!)));

        var (_, lowered) = await pass.RunAsync(minInstructions: 2);

        Assert.Equal([("00005000", "get_mode")], target.Renames);
        Assert.Equal(1, Functions(lowered, "matched"));
    }

    [Fact]
    public async Task One_function_on_each_side_that_call_a_different_number_of_functions_is_not_a_match()
    {
        var source = new BuildFake().With("dispatch", "00001000", Checksum, calls: ["FUN_00003000"]);
        var target = new BuildFake().With("FUN_00005000", "00005000", Checksum, calls: ["FUN_00003000", "FUN_00004000"]);
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync();

        Assert.Empty(target.Renames);
        Assert.Equal(TransferReason.ShapeDiffers, Assert.Single(Rows(report)).Reason);
        Assert.Equal(1, Functions(report, "shape_differs"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Another_real_name_or_comment_in_the_target_is_a_conflict_that_on_conflict_decides(bool keepSource)
    {
        var source = new BuildFake().With("checksum_block", "00001000", Checksum).Comment("00001002", eol: "from the source");
        var target = new BuildFake().With("crc_of_block", "00005000", Checksum).Comment("00005002", eol: "from the target");
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync(keepSource: keepSource);

        Assert.Equal(keepSource ? [("00005000", "checksum_block")] : [], target.Renames);
        Assert.Equal(keepSource ? [("00005002", "Eol", "from the source")] : [], target.CommentsSet);
        Assert.Equal(1, Count(report, MarkupTransfer.Conflict, "rename"));
        Assert.Equal(1, Count(report, MarkupTransfer.Conflict, "comment"));
        Assert.Equal(0, Count(report, MarkupTransfer.Applied, "rename"));
        Assert.Equal(["crc_of_block", "from the target"], Rows(report).Select(r => r.TargetHolds));
        Assert.Contains(keepSource ? "the source's went over it" : "the target's stayed", Note(report), StringComparison.Ordinal);
    }

    // The note of a dry run is read before the pass that writes, so it says nothing was replaced yet.
    [Fact]
    public async Task A_dry_run_that_would_keep_the_source_says_no_write_went_over_the_target()
    {
        var source = new BuildFake().With("checksum_block", "00001000", Checksum);
        var target = new BuildFake().With("crc_of_block", "00005000", Checksum);
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync(dryRun: true, keepSource: true);

        Assert.Empty(target.Renames);
        Assert.Equal(1, Count(report, MarkupTransfer.Conflict, "rename"));
        Assert.DoesNotContain("went over", Note(report), StringComparison.Ordinal);
        Assert.Contains("with dryRun false the source's goes over it", Note(report), StringComparison.Ordinal);
    }

    [Fact]
    public async Task What_the_target_already_holds_is_existing_and_is_not_written_again()
    {
        var source = new BuildFake().With("checksum_block", "00001000", Checksum).Comment("00001002", eol: "the same");
        var target = new BuildFake().With("checksum_block", "00005000", Checksum).Comment("00005002", eol: "the same");
        await using var pass = await BetweenAsync(source, target);

        var (transfer, report) = await pass.RunAsync();

        Assert.False(transfer.Wrote);
        Assert.Empty(Rows(report));
        Assert.Equal(1, Count(report, MarkupTransfer.Existing, "rename"));
        Assert.Equal(1, Count(report, MarkupTransfer.Existing, "comment"));
    }

    private static List<string> MatchedRows(object report) =>
        [.. Rows(report).Where(r => r.Outcome == MarkupTransfer.Matched).Select(r => $"{r.Kind} {r.Function} {r.Source}>{r.Target}")];

    private static readonly string[] CountFields =
        ["source_functions", "target_functions", "comments_outside_functions", "applied", "existing", "conflict", "failed", "unmapped", "not_carried"];

    // Every count of a report, which the rows asked for must leave as they are.
    private static string Counts(object report) =>
        string.Join(' ', CountFields.Select(field => System.Text.Json.JsonSerializer.Serialize(ToolReply.Field(report, field))));

    // A matched function was a number unless it carried markup the target lacked, so a pass that knew where each function
    // went could not be asked (D270). The parser's name the target has already: without its row, it would read as unmatched.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Each_matched_function_with_no_row_of_its_own_has_a_matched_row_only_when_asked(bool dryRun)
    {
        var source = new BuildFake().With("checksum_block", "00001000", Checksum).With("FUN_00002000", "00002000", Leaf)
            .With("parse_header", "00003000", Parser).With("FUN_00004000", "00004000", Wrapper);
        var target = new BuildFake().With("FUN_00005000", "00005000", Checksum).With("FUN_00006000", "00006000", Leaf)
            .With("parse_header", "00007000", Parser);
        await using var pass = await BetweenAsync(source, target);

        var (_, plain) = await pass.RunAsync(dryRun);
        var (_, listed) = await pass.RunAsync(dryRun, includeMatched: true);

        Assert.Empty(MatchedRows(plain));
        Assert.Equal(["function FUN_00002000 00002000>00006000", "function parse_header 00003000>00007000"], MatchedRows(listed));
        Assert.Equal(Rows(plain), Rows(listed).Where(r => r.Outcome != MarkupTransfer.Matched));
        Assert.Equal(("checksum_block", MarkupTransfer.Applied), (Assert.Single(Rows(plain)).Function, Rows(plain)[0].Outcome));
        Assert.Equal(Counts(plain), Counts(listed));
        Assert.Equal((3, 1), (Functions(listed, "matched"), Functions(listed, "unmatched")));
        Assert.DoesNotContain("outcome matched", Note(plain), StringComparison.Ordinal);
        Assert.Contains(
            "one that is not matched and has no real name and no comment has no row. A row of kind function with outcome matched " +
            "is a matched function no other row is of, with nothing to carry or with all of it in the target already: these rows " +
            "come after all the others, in the source's order, and count under source_functions and under no outcome. Each page " +
            "of rows is a whole pass over both programs. ",
            Note(listed),
            StringComparison.Ordinal);
    }

    // The rows to act on stay on the first page, and a match its text alone did not make says what did.
    [Fact]
    public async Task Matched_rows_come_after_the_rows_of_the_markup_and_name_their_second_evidence()
    {
        var source = new BuildFake()
            .With("FUN_00001000", "00001000", Checksum).With("FUN_00002000", "00002000", Parser)
            .With("FUN_00003000", "00003000", Wrapper, calls: ["00001000"]).With("wrap_parse", "00003100", Wrapper, calls: ["00002000"])
            .With("left_over", "00004000", TwoCalls);
        var target = new BuildFake().With("FUN_00005000", "00005000", Parser).With("FUN_00006000", "00006000", Checksum)
            .With("FUN_00007000", "00007000", Wrapper, calls: ["00005000"]).With("FUN_00007100", "00007100", Wrapper, calls: ["00006000"]);
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync(dryRun: true, includeMatched: true);

        Assert.Equal(
            ["rename applied wrap_parse", "function not_carried left_over", "function matched FUN_00001000",
             "function matched FUN_00002000", "function matched FUN_00003000"],
            Rows(report).Select(r => $"{r.Kind} {r.Outcome} {r.Function}"));
        Assert.Equal((null, null), (Rows(report)[2].MatchedBy, Rows(report)[2].MatchedThrough));
        var twin = Rows(report)[4];
        Assert.Equal(("00003000", "00007100", "callees"), (twin.Source, twin.Target, twin.MatchedBy));
        Assert.Equal(["00001000"], twin.MatchedThrough);
    }

    // A thousand rows were cut by their count alone, past what a host shows whole (D131, D270).
    [Fact]
    public async Task A_page_of_transfer_rows_ends_where_its_size_does_and_the_next_page_starts_there()
    {
        const int Pairs = 1000;
        static string Entry(int start, int n) => (start + (0x20 * n)).ToString("x8", CultureInfo.InvariantCulture);
        static string[] Text(int n) => ["PUSH EBP", $"MOV EAX,0x{n:x}", "ADD EAX,0x20", "POP EBP", "RET"];
        var (source, target) = (new BuildFake(), new BuildFake());
        for (var n = 0; n < Pairs; n++)
        {
            source.With($"FUN_{Entry(0x10000, n)}", Entry(0x10000, n), Text(n));
            target.With($"FUN_{Entry(0x20000, n)}", Entry(0x20000, n), Text(n));
        }
        await using var pass = await BetweenAsync(source, target);
        var (transfer, _) = await pass.RunAsync(dryRun: true, includeMatched: true);
        static int Chars(object report) =>
            System.Text.Json.JsonSerializer.Serialize(report, ModelContextProtocol.McpJsonUtilities.DefaultOptions).Length;

        var seen = new List<string>();
        var pages = 0;
        for (int? offset = 0; offset is { } at; pages++)
        {
            var report = transfer.Report("source", "target", "keep_target", at, 1000);
            var page = (Page<TransferRow>)ToolReply.Field(report, "rows")!;
            Assert.InRange(Chars(report), 1, Truncate.HostCeilingChars);
            Assert.Equal((at, Pairs, page.NextOffset is not null), (page.Offset, page.Total, page.HasMore));
            seen.AddRange(page.Items.Select(row => row.Source));
            Assert.Equal(page.NextOffset ?? Pairs, seen.Count);
            offset = page.NextOffset;
        }

        Assert.InRange(pages, 2, 10);
        Assert.Equal(Enumerable.Range(0, Pairs).Select(n => Entry(0x10000, n)), seen);
        // The control: a page its count ends is whole, and goes on after it.
        var few = (Page<TransferRow>)ToolReply.Field(transfer.Report("source", "target", "keep_target", 0, 20), "rows")!;
        Assert.Equal((20, true, 20), (few.Items.Count, few.HasMore, few.NextOffset));
    }

    // Only the address an instruction starts at has an nth instruction to go to.
    [Fact]
    public async Task A_comment_inside_an_instruction_is_unmapped_and_one_outside_every_function_is_counted()
    {
        var source = new BuildFake().With("FUN_00001000", "00001000", Checksum).Comment("00001003", eol: "mid instruction");
        source.Comment("00008000", eol: "on data").Comment("00008000", pre: "and before it");
        var target = new BuildFake().With("FUN_00005000", "00005000", Checksum);
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync();

        Assert.Empty(target.CommentsSet);
        var row = Assert.Single(Rows(report));
        Assert.Equal((MarkupTransfer.Unmapped, TransferReason.NotAnInstruction, "00001003"), (row.Outcome, row.Reason, row.Source));
        // One per comment, as every other count is, and not one per commented address.
        Assert.Equal(2, ToolReply.Field(report, "comments_outside_functions"));
    }

    // Written, the name would be held by two functions of the target, and a name two functions hold no longer says which.
    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public async Task A_name_another_target_function_holds_is_not_written_whoever_wins_a_conflict(bool dryRun, bool keepSource)
    {
        var source = new BuildFake().With("checksum_block", "00001000", Checksum).Comment("00001002", eol: "from the source");
        var target = new BuildFake().With("FUN_00005000", "00005000", Checksum).With("checksum_block", "00006000", ParserRebuilt);
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync(dryRun: dryRun, keepSource: keepSource);

        Assert.Empty(target.Renames);
        var row = Assert.Single(Rows(report), r => r.Kind == "rename");
        Assert.Equal(
            (MarkupTransfer.NotCarried, TransferReason.NameTaken, "00001000", "00005000", "checksum_block"),
            (row.Outcome, row.Reason, row.Source, row.Target, row.Value));
        Assert.Equal(["00006000"], row.NameHeldBy);
        Assert.Equal(1, Count(report, MarkupTransfer.NotCarried, "rename"));
        Assert.Equal(0, Count(report, MarkupTransfer.Applied, "rename"));
        Assert.Equal(0, Count(report, MarkupTransfer.Conflict, "rename"));
        // The match stands, so the function's comment goes as it would.
        Assert.Equal(1, Count(report, MarkupTransfer.Applied, "comment"));
        Assert.Equal(1, Functions(report, "matched"));
    }

    // The control: the same name on the matched function itself is the name already carried, however many others hold it.
    [Fact]
    public async Task A_name_the_matched_function_already_has_is_existing_though_another_function_has_it_too()
    {
        var source = new BuildFake().With("checksum_block", "00001000", Checksum);
        var target = new BuildFake().With("checksum_block", "00005000", Checksum).With("checksum_block", "00006000", ParserRebuilt);
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync();

        Assert.Empty(Rows(report));
        Assert.Equal(1, Count(report, MarkupTransfer.Existing, "rename"));
    }

    // Under keep_source the pass takes a name off the function that held it, so the name is free by the end of the
    // pass: read once and never brought up to date, the target's names left it uncarried, at a holder that had lost it.
    [Theory]
    [InlineData(true, false)]
    [InlineData(false, false)]
    [InlineData(true, true)]
    [InlineData(false, true)]
    public async Task A_name_the_pass_takes_off_its_holder_is_carried_whichever_function_comes_first(bool holderFirst, bool dryRun)
    {
        // The target's 5000 holds "y" and matches the source's "x"; the source's "y" matches the target's 6000.
        var source = new BuildFake();
        _ = holderFirst
            ? source.With("x", "00001000", Checksum).With("y", "00002000", Parser)
            : source.With("y", "00002000", Parser).With("x", "00001000", Checksum);
        var target = new BuildFake().With("y", "00005000", Checksum).With("FUN_00006000", "00006000", Parser);
        await using var pass = await BetweenAsync(source, target);

        var (transfer, report) = await pass.RunAsync(dryRun: dryRun, keepSource: true);

        Assert.True(transfer.Completed);
        Assert.Equal(dryRun ? [] : [("00005000", "x"), ("00006000", "y")], target.Renames.Order());
        Assert.Equal(
            [(MarkupTransfer.Conflict, "00005000", "x"), (MarkupTransfer.Applied, "00006000", "y")],
            Rows(report).Select(r => (r.Outcome, r.Target!, r.Value!)).OrderBy(r => r.Item2));
        // A row stays where its function is in the source's order, though the name was written after the others.
        Assert.Equal(holderFirst ? ["x", "y"] : ["y", "x"], Rows(report).Select(r => r.Value));
        Assert.Equal(0, Count(report, MarkupTransfer.NotCarried, "rename"));
        Assert.Equal(1, Count(report, MarkupTransfer.Conflict, "rename"));
        Assert.Equal(1, Count(report, MarkupTransfer.Applied, "rename"));
    }

    // Each write frees one name for the next, so one look back at what was left is not enough.
    [Fact]
    public async Task A_name_freed_by_a_write_that_another_write_freed_is_carried_too()
    {
        var source = new BuildFake().With("c", "00003000", ParserRebuilt).With("b", "00002000", Parser).With("a", "00001000", Checksum);
        var target = new BuildFake().With("b", "00005000", Checksum).With("c", "00006000", Parser).With("FUN_00007000", "00007000", ParserRebuilt);
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync(keepSource: true);

        Assert.Equal([("00005000", "a"), ("00006000", "b"), ("00007000", "c")], target.Renames);
        Assert.Equal(0, Count(report, MarkupTransfer.NotCarried, "rename"));
        Assert.Equal(["c", "b", "a"], Rows(report).Select(r => r.Value));
        Assert.DoesNotContain("pass_stopped", Note(report), StringComparison.Ordinal);
        Assert.Contains(EveryFunctionCounted, Note(report), StringComparison.Ordinal);
    }

    // The control for the two above: under keep_target the holder keeps its name, so the name stays taken, and two
    // functions that hold each other's names free neither under either setting.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_name_its_holder_keeps_through_the_pass_stays_uncarried(bool swapped)
    {
        var source = new BuildFake().With("x", "00001000", Checksum).With("y", "00002000", Parser);
        var target = new BuildFake().With("y", "00005000", Checksum).With(swapped ? "x" : "FUN_00006000", "00006000", Parser);
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync(keepSource: swapped);

        Assert.Empty(target.Renames);
        var taken = Rows(report).Where(r => r.Reason == TransferReason.NameTaken).Select(r => (r.Value!, r.Target!, r.NameHeldBy!.Single()));
        Assert.Equal(swapped ? [("x", "00005000", "00006000"), ("y", "00006000", "00005000")] : [("y", "00006000", "00005000")], taken);
        Assert.Equal(swapped ? 2 : 1, Count(report, MarkupTransfer.NotCarried, "rename"));
    }

    // Two functions of the source under one name are two matches, and the second finds the name where the first put it.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_name_two_source_functions_share_goes_to_the_first_match_and_is_taken_for_the_second(bool dryRun)
    {
        var source = new BuildFake().With("dup", "00001000", Checksum).With("dup", "00002000", Parser);
        var target = new BuildFake().With("FUN_00005000", "00005000", Checksum).With("FUN_00006000", "00006000", Parser);
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync(dryRun: dryRun);

        Assert.Equal(dryRun ? [] : [("00005000", "dup")], target.Renames);
        Assert.Equal(
            [(MarkupTransfer.Applied, null, "00005000"), (MarkupTransfer.NotCarried, TransferReason.NameTaken, "00006000")],
            Rows(report).Select(r => (r.Outcome, r.Reason, r.Target!)));
        Assert.Equal(["00005000"], Rows(report)[1].NameHeldBy);
        Assert.Equal(1, Count(report, MarkupTransfer.Applied, "rename"));
        Assert.Equal(1, Count(report, MarkupTransfer.NotCarried, "rename"));
    }

    // A server whose page names its own start as the next would be asked for that page without end.
    [Fact]
    public async Task A_page_of_comments_whose_next_start_is_its_own_is_refused_and_not_asked_for_again()
    {
        var looping = new SamePageAgain();
        await using var server = await FakeServer.StartAsync(looping);

        var refused = await Assert.ThrowsAsync<GhidraException>(() => server.Client.ListAllCommentsAsync(Ct));

        Assert.Contains("the page that starts at 00001000 says the next one starts there too", refused.Message, StringComparison.Ordinal);
        Assert.Equal(2, looping.Asked);
    }

    // After the page that repeats, this one ends, so a reader with no guard returns instead of hanging the test.
    private sealed class SamePageAgain : CurrentWireFake
    {
        public int Asked { get; private set; }

        public override Task<ListCommentsReply> ListComments(ListCommentsRequest request, ServerCallContext context)
        {
            Asked++;
            var reply = new ListCommentsReply { Success = true, NextStart = Asked < 4 ? "00001000" : "" };
            reply.Comments.Add(new AddressComments { Address = "00001000", Eol = "again" });
            return Task.FromResult(reply);
        }
    }

    [Fact]
    public async Task A_write_the_engine_refuses_is_a_failed_row_and_the_pass_goes_on()
    {
        var source = new BuildFake().With("checksum_block", "00001000", Checksum).With("parse_header", "00002000", Parser);
        var target = new BuildFake().With("FUN_00005000", "00005000", Checksum).With("FUN_00006000", "00006000", Parser);
        target.RefuseRenameAt = "00005000";
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync();

        Assert.Equal([("00006000", "parse_header")], target.Renames);
        Assert.Equal(1, Count(report, MarkupTransfer.Failed, "rename"));
        Assert.Equal(1, Count(report, MarkupTransfer.Applied, "rename"));
        Assert.Contains("name refused", Assert.Single(Rows(report), r => r.Outcome == MarkupTransfer.Failed).Error, StringComparison.Ordinal);
    }

    // Each write is a rename or comment line like a hand edit's, so a replay folds it, and it names where the value was.
    [Fact]
    public async Task Each_write_is_journaled_in_the_target_with_what_it_replaced_and_where_it_came_from()
    {
        var source = new BuildFake().With("checksum_block", "00001000", Checksum).Comment("00001004", eol: "adds the second word");
        var target = new BuildFake().With("FUN_00005000", "00005000", Checksum);
        await using var pass = await BetweenAsync(source, target);
        using var journal = new MarkupJournal(_folder);

        await pass.RunAsync(record: async write =>
        {
            await journal.AppendTransferredAsync("target-key", write, "source-key");
            return null;
        });

        var lines = await journal.ReadAsync("target-key", Ct);
        Assert.Equal(["rename", "comment"], lines.Select(l => l.Kind));
        Assert.All(lines, l => Assert.Equal((MarkupEntry.Agent, "source-key"), (l.Actor, l.Detail("from_program"))));
        Assert.Equal(("5000", "FUN_00005000", "checksum_block", "1000"), (lines[0].Address, lines[0].Old, lines[0].New, lines[0].Detail("from_address")));
        Assert.Equal(("5004", "Eol", "adds the second word", "1004"), (lines[1].Address, lines[1].Detail("slot"), lines[1].New, lines[1].Detail("from_address")));
    }

    [Fact]
    public async Task A_journal_that_refuses_a_line_stops_the_pass_at_the_write_it_could_not_record()
    {
        var source = new BuildFake().With("checksum_block", "00001000", Checksum).With("parse_header", "00002000", Parser);
        var target = new BuildFake().With("FUN_00005000", "00005000", Checksum).With("FUN_00006000", "00006000", Parser);
        await using var pass = await BetweenAsync(source, target);

        var (transfer, report) = await pass.RunAsync(record: _ => Task.FromResult<string?>("the journal is full"));

        Assert.Equal([("00005000", "checksum_block")], target.Renames);
        Assert.False((bool)ToolReply.Field(report, "completed")!);
        Assert.Equal("the journal is full", transfer.Unrecorded);
    }

    // The writes a stopped pass did not reach could have freed a name still waiting, and one it made may have: what the
    // target holds at the stop settles nothing, and read as name_taken it named no holder at all.
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    public async Task A_name_still_waiting_when_the_journal_stops_the_pass_says_the_pass_stopped(int refusedLine)
    {
        // c waits on 6000, b on 5000; a goes over 5000's b and frees b, whose write over 6000's c frees c.
        var source = new BuildFake().With("c", "00003000", ParserRebuilt).With("b", "00002000", Parser).With("a", "00001000", Checksum);
        var target = new BuildFake().With("b", "00005000", Checksum).With("c", "00006000", Parser).With("FUN_00007000", "00007000", ParserRebuilt);
        await using var pass = await BetweenAsync(source, target);
        var lines = 0;

        var (transfer, report) = await pass.RunAsync(
            keepSource: true, record: _ => Task.FromResult<string?>(++lines == refusedLine ? "the journal is full" : null));

        Assert.False(transfer.Completed);
        Assert.Equal(refusedLine == 1 ? [("00005000", "a")] : [("00005000", "a"), ("00006000", "b")], target.Renames);
        // c is still held at the first stop and free at the second, and it is one reason either way.
        var waiting = Rows(report).Where(r => r.Outcome == MarkupTransfer.NotCarried).ToList();
        Assert.Equal(refusedLine == 1 ? ["c", "b"] : ["c"], waiting.Select(r => r.Value));
        Assert.All(waiting, r =>
        {
            Assert.Equal(TransferReason.PassStopped, r.Reason);
            Assert.Null(r.NameHeldBy);
        });
        Assert.Equal(waiting.Count, Count(report, MarkupTransfer.NotCarried, "rename"));
        Assert.Contains("reason pass_stopped", Note(report), StringComparison.Ordinal);
        // a is the last function, and line 2 is a name written at the end of the pass: both stops come once every
        // function was read, so every function is counted and has its row, and the note says how to tell.
        Assert.Equal(3, Counted(report));
        Assert.Equal(["c", "b", "a"], Rows(report).Select(r => r.Value));
        Assert.DoesNotContain(EveryFunctionCounted, Note(report), StringComparison.Ordinal);
        Assert.Contains("add up to less than its total", Note(report), StringComparison.Ordinal);
    }

    // A name no write the pass left undone could take off its holder is as taken at the stop as at the end, and the row
    // names the holder: under keep_target a real name never leaves the function that holds it, and under keep_source only
    // a write over that function can, which here is that of the one function after the stop, and only where that function
    // has a real name of its own the holder lacks: one named x already, or with no real name, writes nothing over it.
    [Theory]
    [InlineData(null, false)]
    [InlineData(null, true)]
    [InlineData("z", false)]
    [InlineData("z", true)]
    [InlineData("x", true)]
    [InlineData("FUN_00003000", true)]
    public async Task A_name_no_write_left_undone_could_free_is_taken_at_the_stop_with_its_holder(string? holderMatchedLaterBy, bool keepSource)
    {
        // x waits on 6000, and the journal stops the pass at y's write over 7000.
        var source = new BuildFake().With("x", "00001000", Checksum).With("y", "00002000", Parser);
        if (holderMatchedLaterBy is { } later)
        {
            _ = source.With(later, "00003000", ParserRebuilt);
        }
        var target = new BuildFake().With("FUN_00005000", "00005000", Checksum).With("x", "00006000", ParserRebuilt).With("FUN_00007000", "00007000", Parser);
        await using var pass = await BetweenAsync(source, target);

        var (transfer, report) = await pass.RunAsync(keepSource: keepSource, record: _ => Task.FromResult<string?>("the journal is full"));

        Assert.False(transfer.Completed);
        Assert.Equal([("00007000", "y")], target.Renames);
        var x = Assert.Single(Rows(report), r => r.Value == "x" && r.Source == "00001000");
        if (holderMatchedLaterBy == "z" && keepSource)
        {
            Assert.Equal((TransferReason.PassStopped, null), (x.Reason, x.NameHeldBy));
        }
        else
        {
            Assert.Equal(TransferReason.NameTaken, x.Reason);
            Assert.Equal(["00006000"], x.NameHeldBy);
        }
        Assert.Equal(1, Count(report, MarkupTransfer.NotCarried, "rename"));
        // The later function comes after the stop, so it is not counted and has no row.
        Assert.Equal((2, holderMatchedLaterBy is null ? 2 : 3), (Counted(report), Functions(report, "total")));
        Assert.Equal(["x", "y"], Rows(report).Select(r => r.Value));
    }

    // One holder no write left undone renames keeps the name however many others could lose it, and a name a waiting
    // name's write would free stays held where that waiting name is itself taken for good: the stop settles both rows as
    // the end of the pass would (D156). The journal stops each pass at y's write over 7000.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_name_some_holder_keeps_whatever_was_left_undone_is_taken_at_the_stop(bool chained)
    {
        // Two holders: x waits on 6000, which z after the stop would rename, and on 8000, which nothing renames.
        // Chained: x waits on 6000, which only w's write would rename, and w waits on 8000, which nothing renames.
        var source = new BuildFake().With("x", "00001000", Checksum);
        _ = chained ? source.With("w", "00003000", ParserRebuilt).With("y", "00002000", Parser) : source.With("y", "00002000", Parser).With("z", "00003000", ParserRebuilt);
        var target = new BuildFake().With("FUN_00005000", "00005000", Checksum).With("x", "00006000", ParserRebuilt)
            .With(chained ? "w" : "x", "00008000", Getter).With("FUN_00007000", "00007000", Parser);
        await using var pass = await BetweenAsync(source, target);

        var (transfer, report) = await pass.RunAsync(keepSource: true, record: _ => Task.FromResult<string?>("the journal is full"));

        Assert.False(transfer.Completed);
        Assert.Equal([("00007000", "y")], target.Renames);
        var waiting = Rows(report)
            .Where(r => r.Outcome == MarkupTransfer.NotCarried)
            .Select(r => $"{r.Value} {r.Reason} {string.Join(",", r.NameHeldBy ?? [])}");
        Assert.Equal(chained ? ["x name_taken 00006000", "w name_taken 00008000"] : ["x name_taken 00006000,00008000"], waiting);
    }

    // A build whose comments cite its own addresses: two functions the target holds elsewhere, one it does not hold, and
    // memory from 1000 to ffff, so 9000 is data and 40 is no address at all.
    private static (BuildFake Source, BuildFake Target) Citing(string eol = "", string plate = "")
    {
        var source = new BuildFake().With("checksum_block", "00001000", Checksum).With("FUN_00002000", "00002000", Parser)
            .With("FUN_00003000", "00003000", ParserRebuilt).With("FUN_0000a000", "0000a000", Leaf);
        if (eol.Length > 0)
        {
            _ = source.Comment("00001004", eol: eol);
        }
        if (plate.Length > 0)
        {
            _ = source.Comment("00001000", plate: plate);
        }
        var target = new BuildFake().With("FUN_00007000", "00007000", Parser).With("checksum_block", "00005000", Checksum)
            .With("FUN_0000b000", "0000b000", Leaf);
        return (source, target);
    }

    private static (int Comments, int Translated, int Flagged) CitedCounts(object report)
    {
        var cited = ToolReply.Field(report, "cited_addresses")!;
        return ((int)ToolReply.Field(cited, "comments")!, (int)ToolReply.Field(cited, "translated")!, (int)ToolReply.Field(cited, "flagged")!);
    }

    private static IEnumerable<string> Cited(TransferRow row) =>
        row.CitedAddresses!.Select(c => $"{c.Cited} {c.Source}>{c.Target ?? "-"} {c.Written ?? c.Reason ?? "-"}");

    // What the rows of a report show of cited addresses, which is all its top-level count counts.
    private static (int Comments, int Translated, int Flagged) CitedInRows(object report)
    {
        var citing = Rows(report).Where(r => r.CitedAddresses is not null).ToList();
        var cited = citing.SelectMany(r => r.CitedAddresses!).ToList();
        return (citing.Count, cited.Count(c => c.Written is not null), cited.Count(c => c.Written is null));
    }

    // A default label is an address by its form: carried as it stands, FUN_00002000 would name whatever the target has at
    // 2000. The function it names is matched, so the label is written as the target's, and the row keeps both texts.
    [Fact]
    public async Task A_default_label_a_comment_cites_is_written_as_the_target_labels_the_same_place()
    {
        var (source, target) = Citing(eol: "sibling of FUN_00002000; loops at LAB_00002004", plate: "after thunk_FUN_0000A000");
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync();

        Assert.Equal(
            [("00005000", "Plate", "after thunk_FUN_0000B000"), ("00005004", "Eol", "sibling of FUN_00007000; loops at LAB_00007004")],
            target.CommentsSet);
        var row = Assert.Single(Rows(report), r => r.Slot == "Eol");
        Assert.Equal(
            (MarkupTransfer.Applied, "sibling of FUN_00007000; loops at LAB_00007004", "sibling of FUN_00002000; loops at LAB_00002004"),
            (row.Outcome, row.Value, row.SourceValue));
        Assert.Equal(["FUN_00002000 00002000>00007000 FUN_00007000", "LAB_00002004 00002004>00007004 LAB_00007004"], Cited(row));
        Assert.Equal((2, 3, 0), CitedCounts(report));
    }

    // A number may be a constant. One that is no address of the source says nothing about a place; the control for the
    // tests below, whose numbers lie in the source's memory.
    [Fact]
    public async Task A_number_that_is_no_address_of_the_source_is_neither_flagged_nor_changed()
    {
        var (source, target) = Citing(eol: "mask 0x40, seed 00010000, not0x2000 or 0x2000h");
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync(translateNumbers: true);

        Assert.Equal([("00005004", "Eol", "mask 0x40, seed 00010000, not0x2000 or 0x2000h")], target.CommentsSet);
        var row = Assert.Single(Rows(report));
        Assert.Equal((null, null), (row.SourceValue, row.CitedAddresses));
        Assert.Equal((0, 0, 0), CitedCounts(report));
    }

    // Hex letters alone spell words, and a comment says "dead" and "feed" far more often than it cites an address: with
    // no 0x and no decimal digit the letters are a word, though the source has memory there. The 0x form is the control.
    [Fact]
    public async Task Hex_letters_with_no_digit_and_no_0x_are_a_word_and_not_a_cited_address()
    {
        var (source, target) = Citing(eol: "dead code, see feedface; value 0xfeedface");
        source.Memory[0] = ("00001000", "ffffffff");
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync(translateNumbers: true);

        var row = Assert.Single(Rows(report));
        Assert.Equal(["0xfeedface feedface>- outside_functions"], Cited(row));
        Assert.Equal((1, 0, 1), CitedCounts(report));
    }

    // A number that is an address of the source is flagged with the place the pass holds for it, and stands as the
    // source has it unless the caller asks: the entry of a matched function, the nth instruction of one, and the places
    // the pass has no image for, each with why.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_number_that_is_an_address_of_the_source_is_flagged_and_rewritten_only_when_the_caller_asks(bool translateNumbers)
    {
        const string Text = "from 0x2000, back to 00002004, leaf 0xA000; table 0x9000; see 0x3002; byte 0x2001";
        var (source, target) = Citing(eol: Text);
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync(translateNumbers: translateNumbers);

        var written = translateNumbers ? "from 0x7000, back to 00007004, leaf 0xB000; table 0x9000; see 0x3002; byte 0x2001" : Text;
        Assert.Equal([("00005004", "Eol", written)], target.CommentsSet);
        var row = Assert.Single(Rows(report));
        Assert.Equal((written, translateNumbers ? Text : null), (row.Value, row.SourceValue));
        Assert.Equal(
            [
                "0x2000 00002000>00007000 " + (translateNumbers ? "0x7000" : "number"),
                "00002004 00002004>00007004 " + (translateNumbers ? "00007004" : "number"),
                "0xA000 0000a000>0000b000 " + (translateNumbers ? "0xB000" : "number"),
                "0x9000 00009000>- outside_functions",
                "0x3002 00003002>- in_unmatched_function",
                "0x2001 00002001>- not_an_instruction",
            ],
            Cited(row));
        Assert.Equal(translateNumbers ? (1, 3, 3) : (1, 0, 6), CitedCounts(report));
        Assert.Equal(translateNumbers, ToolReply.Field(report, "translate_numbers"));
    }

    // Where a program has more than one address space, the same number is a place in each, and an address is printed with
    // its space: a citation that names its space is placed in that one, a data address is not taken for the code at the
    // same number, and a number that names none, where functions of two spaces hold it, is placed in neither.
    [Fact]
    public async Task In_a_program_of_several_address_spaces_a_citation_is_placed_in_the_space_it_names()
    {
        var source = new BuildFake().With("checksum_block", "code:00001000", Checksum).With("FUN_code_00002000", "code:00002000", Parser)
            .With("FUN_boot_00002000", "boot:00002000", Leaf)
            .Comment("code:00001004", eol: "calls FUN_code_00002000, FUN_boot_00002000; flag mem:00002000; to code:00002004 or 0x2004; 0x1000");
        var target = new BuildFake().With("FUN_code_00007000", "code:00007000", Parser).With("checksum_block", "code:00005000", Checksum)
            .With("FUN_boot_0000b000", "boot:0000b000", Leaf);
        source.Memory.Clear();
        source.Memory.AddRange([("code:00001000", "code:0000ffff"), ("boot:00001000", "boot:0000ffff"), ("mem:00000000", "mem:0000ffff")]);
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync(translateNumbers: true);

        var row = Assert.Single(Rows(report));
        Assert.Equal("calls FUN_code_00007000, FUN_boot_0000b000; flag mem:00002000; to code:00007004 or 0x2004; 0x5000", row.Value);
        Assert.Equal(
            [
                "FUN_code_00002000 code:00002000>code:00007000 FUN_code_00007000",
                "FUN_boot_00002000 boot:00002000>boot:0000b000 FUN_boot_0000b000",
                "mem:00002000 mem:00002000>- outside_functions",
                "code:00002004 code:00002004>code:00007004 code:00007004",
                "0x2004 code:00002004>- in_several_spaces",
                "0x1000 code:00001000>code:00005000 0x5000",
            ],
            Cited(row));
    }

    // A default label of a place the pass has no image for cannot be written as the target's, and written as the source's
    // it names another place there: the comment is not carried, under either on_conflict, and its row says which label.
    [Theory]
    [InlineData("LAB_00003002", "00003002", "in_unmatched_function")]
    [InlineData("DAT_00009000", "00009000", "outside_functions")]
    public async Task A_comment_that_cites_a_default_label_with_no_place_in_the_target_is_not_carried(string label, string at, string why)
    {
        var (source, target) = Citing(eol: $"reads {label} after FUN_00002000");
        target.Comment("00005004", eol: "the target's own");
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync(keepSource: true, translateNumbers: true);

        Assert.Empty(target.CommentsSet);
        var row = Assert.Single(Rows(report));
        Assert.Equal(
            (MarkupTransfer.NotCarried, TransferReason.CitesUnplacedLabel, $"reads {label} after FUN_00002000", "the target's own"),
            (row.Outcome, row.Reason, row.Value, row.TargetHolds));
        Assert.Equal([$"{label} {at}>- {why}", "FUN_00002000 00002000>00007000 comment_not_carried"], Cited(row));
        Assert.Equal((1, 0), (Count(report, MarkupTransfer.NotCarried, "comment"), Count(report, MarkupTransfer.Conflict, "comment")));
        Assert.Equal((1, 0, 2), CitedCounts(report));
    }

    // The target holds the text the pass wrote, not the source's: compared with the source's, every comment a pass
    // rewrote would be a conflict in the next. A pass that leaves numbers alone finds the fuller text existing too.
    // Such a pass writes nothing and has no row, so it counts no cited address either.
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, true)]
    [InlineData(true, false)]
    public async Task A_second_pass_finds_the_comment_it_rewrote_existing(bool firstTranslatesNumbers, bool secondTranslatesNumbers)
    {
        var (source, target) = Citing(eol: "sibling of FUN_00002000, called from 0x2004");
        await using var pass = await BetweenAsync(source, target);
        await pass.RunAsync(translateNumbers: firstTranslatesNumbers);
        var written = Assert.Single(target.CommentsSet);

        var (transfer, report) = await pass.RunAsync(translateNumbers: secondTranslatesNumbers);

        Assert.Equal(firstTranslatesNumbers ? "sibling of FUN_00007000, called from 0x7004" : "sibling of FUN_00007000, called from 0x2004", written.Text);
        Assert.Equal([written], target.CommentsSet);
        Assert.False(transfer.Wrote);
        Assert.DoesNotContain(Rows(report), r => r.Kind == "comment");
        Assert.Equal((1, 0), (Count(report, MarkupTransfer.Existing, "comment"), Count(report, MarkupTransfer.Conflict, "comment")));
        // The count at the top is of what the rows list, and a comment found existing has no row.
        Assert.Equal((0, 0, 0), CitedCounts(report));
    }

    // The same comment with fewer of its addresses placed is what an earlier pass wrote where the target's journal says a
    // transfer wrote it and nothing by hand did since: then it is no second opinion, and the text goes over it though the
    // target wins conflicts, with the row and the journal line saying what it replaced. A replay's line in between changes
    // nothing. The same text written by hand, written by hand after the transfer, or by nobody the journal knows, is a
    // reader's, who may have put the source's text back over a rewrite: a conflict, as another text is. A comment line of
    // the journal's first format names no slot, so one after the transfer may be that reader's too.
    [Theory]
    [InlineData("sibling of FUN_00002000, called from 0x2004", false, "transfer", false)]
    [InlineData("sibling of FUN_00002000, called from 0x2004", true, "transfer", false)]
    [InlineData("sibling of FUN_00007000, called from 0x2004", true, "transfer", false)]
    [InlineData("sibling of FUN_00007000, called from 0x2004", true, "transfer_then_replay", false)]
    [InlineData("sibling of FUN_00002000, called from 0x2004", false, "hand", true)]
    [InlineData("sibling of FUN_00002000, called from 0x2004", false, "transfer_then_hand", true)]
    [InlineData("sibling of FUN_00002000, called from 0x2004", false, "transfer_then_a_line_with_no_slot", true)]
    [InlineData("sibling of FUN_00002000, called from 0x2004", false, "nobody", true)]
    [InlineData("sibling of FUN_00007000, called from 0x9999", true, "transfer", true)]
    public async Task The_same_comment_with_fewer_addresses_placed_is_written_over_where_a_transfer_wrote_it_and_is_a_conflict_otherwise(
        string targetHolds, bool translateNumbers, string wroteIt, bool conflict)
    {
        var (source, target) = Citing(eol: "sibling of FUN_00002000, called from 0x2004");
        target.Comment("00005004", eol: targetHolds);
        await using var pass = await BetweenAsync(source, target);
        using var journal = new MarkupJournal(_folder);
        if (wroteIt.StartsWith("transfer", StringComparison.Ordinal))
        {
            await journal.AppendTransferredAsync("target-key", new TransferWrite("comment", "00005004", "Eol", null, targetHolds, "00001004"), "source-key");
        }
        if (wroteIt == "transfer_then_replay")
        {
            var comment = new FoldedEdit("comment", "5004", "Eol", null, null, targetHolds, null, [], null, null);
            await journal.AppendDisplacedAsync("target-key", [new DisplacedValue(comment, null, "", targetHolds)]);
        }
        if (wroteIt.EndsWith("hand", StringComparison.Ordinal))
        {
            await journal.AppendCommentAsync("target-key", "0x5004", "Eol", null, targetHolds);
        }
        if (wroteIt == "transfer_then_a_line_with_no_slot")
        {
            await File.AppendAllLinesAsync(
                journal.PathFor("target-key"),
                [$$"""{"ts":"t","sha256":"target-key","actor":"agent","tool":"comment","action":"comment","address":"5004","old":null,"new":"{{targetHolds}}"}"""],
                Ct);
        }
        var lines = new List<TransferWrite>();

        var (_, report) = await pass.RunAsync(
            translateNumbers: translateNumbers,
            record: write =>
            {
                lines.Add(write);
                return Task.FromResult<string?>(null);
            },
            targetJournal: ct => journal.ReadAsync("target-key", ct));

        var written = translateNumbers ? "sibling of FUN_00007000, called from 0x7004" : "sibling of FUN_00007000, called from 0x2004";
        var row = Assert.Single(Rows(report));
        Assert.Equal((conflict ? MarkupTransfer.Conflict : MarkupTransfer.Applied, written, targetHolds), (row.Outcome, row.Value, row.TargetHolds));
        Assert.Equal(conflict ? [] : [("00005004", "Eol", written)], target.CommentsSet);
        Assert.Equal(conflict ? [] : [(targetHolds, written)], lines.Select(l => (l.Replaced!, l.Value)));
        // The row of a conflict the target keeps shows the text keep_source would write, and is counted as the others are.
        Assert.Equal(CitedInRows(report), CitedCounts(report));
        Assert.Equal(1, CitedCounts(report).Comments);
    }

    // The program prints an address with eight digits, and so does every default label of it: DAT_2 and SUB_A are names
    // somebody gave a signal and a routine, though in an image loaded at 0 the numbers 2 and 0xA are instructions of a
    // matched function, and SUB_add and DAT_face spell words. None is read. The label of full width beside them is the
    // control.
    [Fact]
    public async Task A_default_prefix_with_fewer_digits_than_an_address_is_printed_with_is_a_name_and_not_a_label()
    {
        var source = new BuildFake().With("reset_handler", "00000000", Checksum)
            .Comment("00000004", eol: "drives DAT_2 low, see SUB_A; calls SUB_add, stores to DAT_face; entry FUN_00000000");
        source.Memory[0] = ("00000000", "0000ffff");
        var target = new BuildFake().With("FUN_00000100", "00000100", Checksum);
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync(translateNumbers: true);

        Assert.Equal([("00000104", "Eol", "drives DAT_2 low, see SUB_A; calls SUB_add, stores to DAT_face; entry FUN_00000100")], target.CommentsSet);
        var row = Assert.Single(Rows(report), r => r.Kind == "comment");
        Assert.Equal(["FUN_00000000 00000000>00000100 FUN_00000100"], Cited(row));
        Assert.Equal((1, 1, 0), CitedCounts(report));
    }

    // Each space prints its addresses with its own number of digits, and a default label has the digits of the space it
    // names. DAT_2000 names no space, so it would be a label of the bare one, which prints eight: it is a name somebody
    // gave, though 2000 is the entry of a matched function there. It spells an address of the port space, which prints
    // four, and is flagged as that; the label of full width beside it is the control.
    [Fact]
    public async Task A_default_prefix_with_the_digits_of_another_space_is_no_label_of_the_space_it_names()
    {
        var (source, target) = Citing(eol: "strobes DAT_2000, then FUN_00002000");
        source.Memory.Add(("io:0000", "io:ffff"));
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync(translateNumbers: true);

        Assert.Equal([("00005004", "Eol", "strobes DAT_2000, then FUN_00007000")], target.CommentsSet);
        Assert.Equal(["DAT_2000 io:2000>- outside_functions", "FUN_00002000 00002000>00007000 FUN_00007000"], Cited(Assert.Single(Rows(report))));
    }

    // The engine has seven prefixes for a default label, and UNK_, EXT_ and OFF_ name an address by their form as the
    // other four do.
    [Fact]
    public async Task Every_default_prefix_of_the_engine_is_a_label()
    {
        var (source, target) = Citing(eol: "via UNK_00002000, EXT_00002004 and OFF_0000a000");
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync();

        Assert.Equal([("00005004", "Eol", "via UNK_00007000, EXT_00007004 and OFF_0000b000")], target.CommentsSet);
        Assert.Equal((1, 3, 0), CitedCounts(report));
    }

    // An address of full width inside a longer name is an address of the source too: the decompiler's _DAT_ and uRam, a
    // typed data label, a switch's label, a label in another case. A name is never rewritten, since the pass does not
    // know its form, and it never holds the comment back; it is flagged, with the place the pass holds for it, so that no
    // address of the source goes into the target unsaid.
    [Fact]
    public async Task An_address_inside_a_longer_name_is_flagged_and_never_rewritten()
    {
        const string Text = "reads _DAT_00002000, PTR_FUN_00002000_00009000, switchD_00002004::caseD_1, code_r0x00002004, uRam0000a000, fun_00002000, FUN_00002000_";
        var (source, target) = Citing(eol: Text);
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync(translateNumbers: true);

        Assert.Equal([("00005004", "Eol", Text)], target.CommentsSet);
        var row = Assert.Single(Rows(report));
        Assert.Equal((MarkupTransfer.Applied, Text, null), (row.Outcome, row.Value, row.SourceValue));
        Assert.Equal(
            [
                "_DAT_00002000 00002000>00007000 in_a_name",
                "PTR_FUN_00002000_00009000 00002000>00007000 in_a_name",
                "PTR_FUN_00002000_00009000 00009000>- outside_functions",
                "switchD_00002004 00002004>00007004 in_a_name",
                "code_r0x00002004 00002004>00007004 in_a_name",
                "uRam0000a000 0000a000>0000b000 in_a_name",
                "fun_00002000 00002000>00007000 in_a_name",
                "FUN_00002000_ 00002000>00007000 in_a_name",
            ],
            Cited(row));
        Assert.Equal((1, 0, 8), CitedCounts(report));
    }

    // The engine writes an overlay's label with its space, FUN_bank1__00002000, and a label with no space for the space it
    // prints bare. So DAT_00002000 names the bare space, where 2000 is data, though the overlay has a matched function at
    // that number: taken for the overlay's, it would be rewritten to a place its comment never named.
    [Fact]
    public async Task A_label_with_no_space_names_the_space_the_program_prints_bare_and_an_overlays_label_names_the_overlay()
    {
        var source = new BuildFake().With("checksum_block", "00001000", Checksum).With("FUN_bank1__00002000", "bank1::00002000", Parser)
            .Comment("00001004", eol: "table at DAT_00002000").Comment("00001006", eol: "overlay FUN_bank1__00002000, also bank1::00002004");
        source.Memory.Add(("bank1::00001000", "bank1::0000ffff"));
        var target = new BuildFake().With("checksum_block", "00005000", Checksum).With("FUN_bank1__00007000", "bank1::00007000", Parser);
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync(translateNumbers: true);

        Assert.Equal([("00005006", "Eol", "overlay FUN_bank1__00007000, also bank1::00007004")], target.CommentsSet);
        var bare = Assert.Single(Rows(report), r => r.Source == "00001004");
        Assert.Equal((MarkupTransfer.NotCarried, TransferReason.CitesUnplacedLabel), (bare.Outcome, bare.Reason));
        Assert.Equal(["DAT_00002000 00002000>- outside_functions"], Cited(bare));
        Assert.Equal(
            ["FUN_bank1__00002000 bank1::00002000>bank1::00007000 FUN_bank1__00007000", "bank1::00002004 bank1::00002004>bank1::00007004 bank1::00007004"],
            Cited(Assert.Single(Rows(report), r => r.Source == "00001006")));
    }

    // A number is written in more ways than 0x: with a C suffix, with an h after it, with a $ before it. Each is read as
    // the 0x form is. $a0 is a register's name on some processors, so fewer than four digits after a $ are not read.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_number_with_a_c_suffix_an_h_or_a_dollar_is_read_as_one_with_0x_is(bool translateNumbers)
    {
        const string Text = "at 0x2004u, 0x2004UL, 2004h and $2004; register $a0";
        var (source, target) = Citing(eol: Text);
        source.Memory[0] = ("00000000", "0000ffff");
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync(translateNumbers: translateNumbers);

        Assert.Equal([("00005004", "Eol", translateNumbers ? "at 0x7004u, 0x7004UL, 7004h and $7004; register $a0" : Text)], target.CommentsSet);
        string[] expected = translateNumbers
            ? ["0x2004u 00002004>00007004 0x7004u", "0x2004UL 00002004>00007004 0x7004UL", "2004h 00002004>00007004 7004h", "$2004 00002004>00007004 $7004"]
            : ["0x2004u 00002004>00007004 number", "0x2004UL 00002004>00007004 number", "2004h 00002004>00007004 number", "$2004 00002004>00007004 number"];
        Assert.Equal(expected, Cited(Assert.Single(Rows(report))));
    }

    // Somebody who reads a cites_unplaced_label row writes the comment by hand with the label placed. The next pass finds
    // the same text but for the addresses, an address where the label it could not place stood, and counts it existing:
    // the source's text as it stands is the same case. Another text in the slot leaves the row, with what the target holds.
    [Theory]
    [InlineData("reads DAT_0000d000 after FUN_00007000", true)]
    [InlineData("reads DAT_00009000 after FUN_00002000", true)]
    [InlineData("reads rx_buffer after FUN_00007000", false)]
    public async Task A_comment_whose_unplaced_label_somebody_placed_by_hand_is_existing(string targetHolds, bool placed)
    {
        var (source, target) = Citing(eol: "reads DAT_00009000 after FUN_00002000");
        target.Comment("00005004", eol: targetHolds);
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync(keepSource: true);

        Assert.Empty(target.CommentsSet);
        Assert.Equal(placed ? (1, 0) : (0, 1), (Count(report, MarkupTransfer.Existing, "comment"), Count(report, MarkupTransfer.NotCarried, "comment")));
        if (placed)
        {
            Assert.Empty(Rows(report));
        }
        else
        {
            Assert.Equal((TransferReason.CitesUnplacedLabel, targetHolds), (Assert.Single(Rows(report)).Reason, Assert.Single(Rows(report)).TargetHolds));
        }
    }

    // A replay writes what the line holds, so the line holds the text that is in the target, and names where the source's was.
    [Fact]
    public async Task The_journal_line_of_a_rewritten_comment_holds_the_text_written_and_the_source_address()
    {
        var (source, target) = Citing(eol: "sibling of FUN_00002000");
        await using var pass = await BetweenAsync(source, target);
        using var journal = new MarkupJournal(_folder);

        await pass.RunAsync(record: async write =>
        {
            await journal.AppendTransferredAsync("target-key", write, "source-key");
            return null;
        });

        var line = Assert.Single(await journal.ReadAsync("target-key", Ct));
        Assert.Equal(("5004", "Eol", "sibling of FUN_00007000", "1004"), (line.Address, line.Detail("slot"), line.New, line.Detail("from_address")));
    }

    // A count nobody can add up hides what a pass skipped: every name and comment of the source's functions is in one bucket.
    [Fact]
    public async Task Every_name_and_comment_in_a_source_function_is_counted_once()
    {
        var source = new BuildFake()
            .With("checksum_block", "00001000", Checksum)
            .With("parse_header", "00002000", Parser)
            .With("get_mode", "00003000", Getter)
            .With("FUN_00004000", "00004000", ParserRebuilt);
        source.Comment("00001002", eol: "one").Comment("00001003", pre: "two").Comment("00002000", plate: "three").Comment("00004002", post: "four");
        var target = new BuildFake()
            .With("checksum_block", "00005000", Checksum)
            .With("FUN_00006000", "00006000", ParserRebuilt)
            .With("FUN_00007000", "00007000", Getter);
        await using var pass = await BetweenAsync(source, target);

        var (_, report) = await pass.RunAsync();

        string[] buckets = [MarkupTransfer.Applied, MarkupTransfer.Existing, MarkupTransfer.Conflict, MarkupTransfer.Failed, MarkupTransfer.Unmapped, MarkupTransfer.NotCarried];
        Assert.Equal(3, buckets.Sum(b => Count(report, b, "rename")));
        Assert.Equal(4, buckets.Sum(b => Count(report, b, "comment")));
        Assert.Equal(4, Counted(report));
        Assert.Equal(4, ToolReply.Field(ToolReply.Field(report, "source_functions")!, "carrying_markup"));
    }
}

/// <summary>
/// One build of a program: its functions, their instruction text two bytes apart, and its comments; it keeps what is
/// written to it, and a comment set is among its comments from then on.
/// </summary>
internal sealed class BuildFake : CurrentWireFake
{
    private sealed record Function(string Name, string Entry, string[] Text, string[] Calls, string? ThunkOf);

    private readonly List<Function> _functions = [];
    private readonly SortedDictionary<string, AddressComments> _comments = new(StringComparer.Ordinal);

    public List<(string Address, string Name)> Renames { get; } = [];

    public List<(string Address, string Type, string Text)> CommentsSet { get; } = [];

    public string? RefuseRenameAt { get; set; }

    /// <summary>The build's memory blocks, each from its first address to its last: what lies outside is no address of the build.</summary>
    public List<(string Start, string End)> Memory { get; } = [("00001000", "0000ffff")];

    /// <summary>
    /// A function. Each of <paramref name="calls"/> ends in its callee's entry, eight digits or after an @, and the nth <c>CALL</c> of
    /// <paramref name="text"/> is the call site of the nth of them.
    /// </summary>
    public BuildFake With(string name, string entry, string[] text, string[]? calls = null, string? thunkOf = null)
    {
        _functions.Add(new Function(name, entry, text, calls ?? [], thunkOf));
        return this;
    }

    // A callee is its entry, or name@entry for one the build does not hold, such as an imported function.
    private static string EntryOf(string callee) =>
        callee.Contains('@', StringComparison.Ordinal) ? callee[(callee.IndexOf('@', StringComparison.Ordinal) + 1)..] : callee[^8..];

    // A callee the build holds goes by its name there, as the engine's list gives it.
    private string NameOf(string callee) =>
        callee.Contains('@', StringComparison.Ordinal) ? callee[..callee.IndexOf('@', StringComparison.Ordinal)]
        : _functions.FirstOrDefault(f => f.Entry == callee[^8..])?.Name ?? callee;

    private AddressComments Comment(string address)
    {
        if (!_comments.TryGetValue(address, out var held))
        {
            _comments[address] = held = new AddressComments { Address = address };
        }
        return held;
    }

    public BuildFake Comment(string address, string eol = "", string pre = "", string post = "", string plate = "")
    {
        var held = Comment(address);
        held.Eol += eol;
        held.Pre += pre;
        held.Post += post;
        held.Plate += plate;
        return this;
    }

    // An entry may name its address space, as a program with more than one prints it: code:00001000.
    private static string At(string entry, int bytes)
    {
        var digits = entry.LastIndexOf(':') + 1;
        return entry[..digits] + (int.Parse(entry[digits..], NumberStyles.HexNumber, CultureInfo.InvariantCulture) + bytes).ToString("x8", CultureInfo.InvariantCulture);
    }

    public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context)
    {
        var reply = new ListFunctionsReply { Success = true };
        foreach (var f in _functions)
        {
            var info = new FunctionInfo { Name = f.Name, EntryAddress = f.Entry, Size = (ulong)(f.Text.Length * 2) };
            info.Body.Add(new Protocol.AddressRange { Start = f.Entry, End = At(f.Entry, (f.Text.Length * 2) - 1) });
            info.Calls.Add(f.Calls.Select(NameOf));
            info.CallEntries.Add(f.Calls.Select(EntryOf));
            if (f.ThunkOf is { } forwardsTo)
            {
                info.IsThunk = true;
                info.ThunkTargetName = NameOf(forwardsTo);
                info.ThunkTargetEntry = EntryOf(forwardsTo);
            }
            reply.Functions.Add(info);
        }
        return Task.FromResult(reply);
    }

    public override Task<InstructionsReply> GetInstructions(InstructionsRequest request, ServerCallContext context)
    {
        var f = _functions.Single(f => f.Entry == request.Address);
        var reply = new InstructionsReply { Success = true };
        reply.Instructions.Add(f.Text.Select((text, n) =>
            new Protocol.Instruction { Address = At(f.Entry, n * 2), Representation = text, MaskedRepresentation = text, Length = 2 }));
        return Task.FromResult(reply);
    }

    public override Task<ReferencesReply> GetFunctionReferences(ReferencesRequest request, ServerCallContext context)
    {
        var f = _functions.Single(f => f.Entry == request.Address);
        var reply = new ReferencesReply { Success = true };
        var sites = f.Text.Select((text, n) => (text, n)).Where(i => i.text.StartsWith("CALL", StringComparison.Ordinal)).Select(i => i.n);
        reply.References.Add(sites.Zip(f.Calls, (n, callee) => new Reference
        {
            FromAddress = At(f.Entry, n * 2),
            ToAddress = EntryOf(callee),
            ReferenceType = "UNCONDITIONAL_CALL",
            IsCall = true,
            IsPrimary = true,
        }));
        return Task.FromResult(reply);
    }

    public override Task<ListCommentsReply> ListComments(ListCommentsRequest request, ServerCallContext context)
    {
        var reply = new ListCommentsReply { Success = true };
        reply.Comments.Add(_comments.Values);
        return Task.FromResult(reply);
    }

    public override Task<ListMemoryBlocksReply> ListMemoryBlocks(ListMemoryBlocksRequest request, ServerCallContext context)
    {
        var reply = new ListMemoryBlocksReply { Success = true };
        reply.Blocks.Add(Memory.Select(block => new MemoryBlockInfo { Name = "rom", Start = block.Start, End = block.End, Initialized = true, Loaded = true }));
        return Task.FromResult(reply);
    }

    public override Task<RenameSymbolReply> RenameSymbol(RenameSymbolRequest request, ServerCallContext context)
    {
        if (request.Address == RefuseRenameAt)
        {
            return Task.FromResult(new RenameSymbolReply { Success = false, Error = "name refused" });
        }
        Renames.Add((request.Address, request.NewName));
        return Task.FromResult(new RenameSymbolReply
        {
            Success = true,
            Address = request.Address,
            NewName = request.NewName,
            Replaced = _functions.Single(f => f.Entry == request.Address).Name,
        });
    }

    public override Task<MarkupAckReply> SetComment(SetCommentRequest request, ServerCallContext context)
    {
        CommentsSet.Add((request.Address, request.Type, request.Comment));
        var held = Comment(request.Address);
        string replaced;
        switch (request.Type)
        {
            case "Eol": (replaced, held.Eol) = (held.Eol, request.Comment); break;
            case "Pre": (replaced, held.Pre) = (held.Pre, request.Comment); break;
            case "Post": (replaced, held.Post) = (held.Post, request.Comment); break;
            case "Plate": (replaced, held.Plate) = (held.Plate, request.Comment); break;
            default: (replaced, held.Repeatable) = (held.Repeatable, request.Comment); break;
        }
        return Task.FromResult(new MarkupAckReply { Success = true, Replaced = replaced });
    }
}

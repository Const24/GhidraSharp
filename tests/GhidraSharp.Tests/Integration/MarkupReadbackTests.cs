using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Tests.Correctness;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// <c>list_comments</c> and <c>list_bookmarks</c> against real Ghidra: what the edit tools and the engine put in a
/// program is read back from it, on the hand-written SH-2 image.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class MarkupReadbackTests
{
    private static readonly string[] Slots = ["eol", "pre", "post", "plate", "repeatable"];

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Comments_read_back_by_slot_over_the_program_a_range_page_by_page_and_at_one_address()
    {
        await using var bench = await ToolBench.OpenAsync(Sh2Image.Build(), writable: true, Sh2Image.Base, Sh2Image.Language);
        await CommentAsync(bench, "0x2002", "calls the first leaf");
        await CommentAsync(bench, "2020", "LEAF ONE", "Plate");
        await CommentAsync(bench, "2020", "returns 1", "Pre");
        // Past every function, on bytes nothing defines.
        await CommentAsync(bench, "2058", "a marker");

        var whole = await NavigationTools.ListComments(bench.Sessions, bench.ProgramId, ct: Ct);

        Assert.Equal(
            [
                "00002002 FUN_00002000@00002000 eol=calls the first leaf",
                "00002020 FUN_00002020@00002020 pre=returns 1 plate=LEAF ONE",
                "00002058 @ eol=a marker",
            ],
            Rows(whole));
        Assert.Null(ToolReply.Field(whole, "next_start"));
        Assert.Null(ToolReply.Field(whole, "absence"));

        var first = await NavigationTools.ListComments(bench.Sessions, bench.ProgramId, start: "2002", end: "2058", limit: 2, ct: Ct);
        var rest = await NavigationTools.ListComments(
            bench.Sessions, bench.ProgramId, start: (string)ToolReply.Field(first, "next_start")!, end: "2058", limit: 2, ct: Ct);

        Assert.Equal(Rows(whole), [.. Rows(first), .. Rows(rest)]);
        Assert.Equal((2, 1), (Rows(first).Count, Rows(rest).Count));
        Assert.Null(ToolReply.Field(rest, "next_start"));

        var one = await NavigationTools.ListComments(bench.Sessions, bench.ProgramId, address: "0x2020", ct: Ct);
        // The second byte of the instruction the comment is on holds none.
        var beside = await NavigationTools.ListComments(bench.Sessions, bench.ProgramId, address: "2021", ct: Ct);

        Assert.Equal(["00002020 FUN_00002020@00002020 pre=returns 1 plate=LEAF ONE"], Rows(one));
        Assert.Empty(Rows(beside));
        Assert.Contains("no comment is stored at 2021", (string)ToolReply.Field(ToolReply.Field(beside, "absence")!, "scope")!, StringComparison.Ordinal);
    }

    [Fact]
    public async Task One_address_together_with_a_range_is_refused()
    {
        await using var bench = await ToolBench.OpenAsync(Sh2Image.Build(), writable: false, Sh2Image.Base, Sh2Image.Language);

        var refused = await Assert.ThrowsAsync<McpException>(
            () => NavigationTools.ListComments(bench.Sessions, bench.ProgramId, address: "2020", end: "2030", ct: Ct));

        Assert.Contains("give address alone", refused.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Bookmarks_read_back_the_note_a_tool_wrote_and_the_error_decoding_left()
    {
        // The island's rts replaced by a word no instruction encodes: decoding from the island stops on it.
        var image = Sh2Image.Build();
        (image[0x42], image[0x43]) = (0xFF, 0xFF);
        await using var bench = await ToolBench.OpenAsync(image, writable: true, Sh2Image.Base, Sh2Image.Language);
        await AnnotationTools.Bookmark(bench.Sessions, bench.Journal, bench.ProgramId, "0x2020", "look here", "review", Ct);
        var defined = await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, Sh2Image.Island, null, Ct);
        var stoppedAt = (string)ToolReply.Field(Assert.Single((IEnumerable<object>)ToolReply.Field(defined, "decoding_stopped")!), "at")!;

        var note = await NavigationTools.ListBookmarks(bench.Sessions, bench.ProgramId, "2020", Ct);
        var error = await NavigationTools.ListBookmarks(bench.Sessions, bench.ProgramId, stoppedAt, Ct);
        var none = await NavigationTools.ListBookmarks(bench.Sessions, bench.ProgramId, "2030", Ct);

        var written = Assert.Single(ToolReply.Items(note));
        Assert.Equal(
            ("00002020", "Note", "review", "look here"),
            (ToolReply.Field(written, "address"), ToolReply.Field(written, "type"), ToolReply.Field(written, "category"), ToolReply.Field(written, "text")));
        var left = Assert.Single(ToolReply.Items(error));
        Assert.Equal(("00002042", "Error"), (ToolReply.Field(left, "address"), ToolReply.Field(left, "type")));
        Assert.NotNull(ToolReply.Field(left, "text"));
        Assert.Empty(ToolReply.Items(none));
        var absence = ToolReply.Field(none, "absence")!;
        Assert.Equal(("00002030", true), (ToolReply.Field(absence, "address"), ToolReply.Field(absence, "address_in_memory")));
    }

    // Flow that runs off the end of memory stops at an address no bookmark can be at.
    [Fact]
    public async Task Where_decoding_stopped_outside_memory_the_error_is_on_the_instruction_that_flowed_there()
    {
        await using var bench = await ToolBench.OpenAsync(Sh2Image.Build(), writable: true, Sh2Image.Base, Sh2Image.Language);
        var defined = await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, "20fe", null, Ct);
        Assert.Equal("00002100", ToolReply.Field(Assert.Single((IEnumerable<object>)ToolReply.Field(defined, "decoding_stopped")!), "at"));

        var at = await NavigationTools.ListBookmarks(bench.Sessions, bench.ProgramId, "2100", Ct);
        var before = await NavigationTools.ListBookmarks(bench.Sessions, bench.ProgramId, "20fe", Ct);

        Assert.Empty(ToolReply.Items(at));
        Assert.Equal(false, ToolReply.Field(ToolReply.Field(at, "absence")!, "address_in_memory"));
        Assert.Equal("Error", ToolReply.Field(Assert.Single(ToolReply.Items(before)), "type"));
    }

    private static Task<string> CommentAsync(ToolBench bench, string address, string text, string slot = "Eol") =>
        AnnotationTools.Comment(bench.Sessions, bench.Journal, bench.ProgramId, address, text, slot, Ct);

    private static List<string> Rows(object reply) =>
        [.. ToolReply.Items(reply).Select(r =>
            $"{ToolReply.Field(r, "address")} {ToolReply.Field(r, "function")}@{ToolReply.Field(r, "function_entry")}" +
            string.Concat(Slots
                .Where(slot => ToolReply.Field(r, slot) is not null)
                .Select(slot => $" {slot}={ToolReply.Field(r, slot)}")))];
}

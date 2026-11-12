using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Protocol;
using Grpc.Core;
using ProtoSvc = Const24.GhidraSharp.Protocol.GhidraSharpService;

namespace Const24.GhidraSharp.Tests.Contract;

/// <summary>
/// <c>find_strings</c> and <c>find_bytes</c> over the real client and a fake server: what an empty search says it
/// looked at, and what a row says about the function it sits in.
/// </summary>
public sealed class SearchToolsTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // "Not found" read as "not in the program" where the text sat in a resource Ghidra never made a string of. The
    // count and the blocks say how much the search could see, and the scope says where the rest is reached.
    [Fact]
    public async Task An_empty_string_search_says_how_many_strings_it_read_and_which_blocks_hold_none()
    {
        await using var server = await FakeServer.StartAsync(new SearchFake
        {
            Strings = new FindStringsReply
            {
                Success = true,
                SearchedStrings = 3,
                BlocksWithoutStrings = { new BlockExtent { Name = ".rsrc", Start = "00405000", Size = 512 } },
            },
        });

        var reply = await NavigationTools.FindStringsOf(server.Client, "absent", 0, 0, Ct);

        var absence = ToolReply.Field(reply, "absence")!;
        Assert.Equal(3L, ToolReply.Field(absence, "searched_strings"));
        var block = Assert.Single((IEnumerable<object>)ToolReply.Field(absence, "blocks_without_strings")!);
        Assert.Equal(".rsrc", ToolReply.Field(block, "name"));
        Assert.Equal("00405000", ToolReply.Field(block, "start"));
        Assert.Contains("find_bytes with text", (string)ToolReply.Field(absence, "scope")!, StringComparison.Ordinal);
    }

    // With no defined string at all the search read nothing, which is no evidence about the text either way.
    [Theory]
    [InlineData(0, true)]
    [InlineData(1, false)]
    public async Task A_search_with_no_defined_string_to_read_says_so(long searched, bool saysNoneDefined)
    {
        await using var server = await FakeServer.StartAsync(new SearchFake
        {
            Strings = new FindStringsReply { Success = true, SearchedStrings = (ulong)searched },
        });

        var reply = await NavigationTools.FindStringsOf(server.Client, "absent", 0, 0, Ct);

        var scope = (string)ToolReply.Field(ToolReply.Field(reply, "absence")!, "scope")!;
        Assert.Equal(saysNoneDefined, scope.Contains("defined no string", StringComparison.Ordinal));
    }

    // With function and function_entry dropped as null, a match in data read like one whose function was left out.
    [Fact]
    public async Task A_byte_match_says_whether_a_function_holds_it()
    {
        await using var server = await FakeServer.StartAsync(new SearchFake
        {
            Bytes = new FindBytesReply
            {
                Success = true,
                Matches =
                {
                    new ByteMatch { Address = "00401004", Block = ".text", FunctionName = "parse", FunctionEntry = "00401000" },
                    new ByteMatch { Address = "00405000", Block = ".data" },
                },
            },
        });

        var reply = await NavigationTools.FindBytesOf(server.Client, [0x41], [0xFF], null, null, 0, Ct);

        var matches = ((IEnumerable<object>)ToolReply.Field(reply, "matches")!).ToList();
        Assert.Equal<(bool, string?)>(
            [(true, "parse"), (false, null)],
            matches.Select(m => ((bool)ToolReply.Field(m, "in_function")!, (string?)ToolReply.Field(m, "function"))));
    }

    /// <summary>Answers each search with the reply a test sets.</summary>
    private sealed class SearchFake : ProtoSvc.GhidraSharpServiceBase
    {
        public FindStringsReply Strings { get; init; } = new() { Success = true };

        public FindBytesReply Bytes { get; init; } = new() { Success = true };

        public override Task<FindStringsReply> FindStrings(FindStringsRequest request, ServerCallContext context) =>
            Task.FromResult(Strings);

        public override Task<FindBytesReply> FindBytes(FindBytesRequest request, ServerCallContext context) =>
            Task.FromResult(Bytes);
    }
}

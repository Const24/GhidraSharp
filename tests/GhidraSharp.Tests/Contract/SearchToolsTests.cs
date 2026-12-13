using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Protocol;
using Google.Protobuf;
using Grpc.Core;

namespace Const24.GhidraSharp.Tests.Contract;

/// <summary>
/// <c>find_strings</c>, <c>find_bytes</c> and <c>xrefs</c> over the real client and a fake server: what an empty
/// search says it looked at, and what a row says about the function it sits in.
/// </summary>
public sealed class SearchToolsTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // "Not found" read as "not in the program" where the text sat in bytes Ghidra never made a string of. The count
    // and the blocks say how much the search could see, and the scope says where the rest is reached.
    [Fact]
    public async Task An_empty_string_search_says_how_many_strings_it_read_and_which_blocks_hold_none()
    {
        await using var server = await FakeServer.StartAsync(new SearchFake
        {
            Strings = new FindStringsReply
            {
                Success = true,
                SearchedStrings = 3,
                BlocksWithoutStrings = { new BlockExtent { Name = "blob", Start = "00405000", Size = 512 } },
            },
        });

        var reply = await NavigationTools.FindStringsOf(server.Client, "absent", 0, 0, Ct);

        var absence = ToolReply.Field(reply, "absence")!;
        Assert.Equal(3L, ToolReply.Field(absence, "searched_strings"));
        var block = Assert.Single((IEnumerable<object>)ToolReply.Field(absence, "blocks_without_strings")!);
        Assert.Equal("blob", ToolReply.Field(block, "name"));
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
        // Text a format keeps in tables of its own is where a caller looks next, and either scope has to say how to reach it.
        Assert.Contains("find_bytes with text and encoding utf-16le", scope, StringComparison.Ordinal);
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
                    new ByteMatch
                    {
                        Address = "00401004", Block = ".text", FunctionName = "parse", FunctionEntry = "00401000",
                        Bytes = ByteString.CopyFrom("A"u8),
                    },
                    new ByteMatch { Address = "00405000", Block = ".data", Bytes = ByteString.CopyFrom("A"u8) },
                },
            },
        });

        var reply = await NavigationTools.FindBytesOf(server.Client, [0x41], [0xFF], null, null, 0, 1, false, Ct);
        var open = await NavigationTools.FindBytesOf(server.Client, [0x41], [0xDF], null, null, 0, 1, false, Ct);

        var matches = ((IEnumerable<object>)ToolReply.Field(reply, "matches")!).ToList();
        // A pattern with nothing left open is what every match holds, and a page of a thousand repeated it a thousand times.
        Assert.All(matches, m => Assert.Null(ToolReply.Field(m, "bytes_hex")));
        Assert.All((IEnumerable<object>)ToolReply.Field(open, "matches")!, m => Assert.Equal("41", ToolReply.Field(m, "bytes_hex")));
        Assert.Equal<(bool, string?)>(
            [(true, "parse"), (false, null)],
            matches.Select(m => ((bool)ToolReply.Field(m, "in_function")!, (string?)ToolReply.Field(m, "function"))));
    }

    // The reply spells a value match's references as find_strings spells a string's, and a list cut at the server's
    // cap says how many there are.
    [Fact]
    public async Task A_value_match_lists_what_refers_to_it_and_a_match_in_an_instruction_does_not()
    {
        await using var server = await FakeServer.StartAsync(new HappyFake());

        var reply = await NavigationTools.FindValuesOf(server.Client, 0x2000, 0x2fff, 4, 0, "00001000", ".data", 0, false, Ct);

        var matches = ((IEnumerable<object>)ToolReply.Field(reply, "matches")!).ToList();
        Assert.Equal(["00002004", "00003000"], (IEnumerable<string>)ToolReply.Field(matches[0], "xref_from")!);
        var function = Assert.Single((IEnumerable<object>)ToolReply.Field(matches[0], "xref_functions")!);
        Assert.Equal(("loader", "00002000"), ((string)ToolReply.Field(function, "name")!, (string)ToolReply.Field(function, "entry")!));
        Assert.Equal(1, ToolReply.Field(matches[0], "xrefs_outside_functions"));
        Assert.Equal(40, ToolReply.Field(matches[0], "xrefs_total"));
        Assert.Null(ToolReply.Field(matches[0], "run_count"));
        Assert.Null(ToolReply.Field(matches[1], "xref_from"));
        Assert.Null(ToolReply.Field(matches[1], "xref_functions"));
    }

    // Each form is the low bytes of the value where the bytes above them are what a load would put there: zeros, or
    // ones over a set top bit. 12345678 is no widening of anything shorter.
    [Theory]
    [InlineData(0xffff8000UL, 4, "0x8000/2")]
    [InlineData(0xffffff80UL, 4, "0xff80/2 0x80/1")]
    [InlineData(0x00001234UL, 4, "0x1234/2")]
    [InlineData(0x00000080UL, 4, "0x0080/2 0x80/1")]
    [InlineData(0x12345678UL, 4, "")]
    [InlineData(0xff7fUL, 2, "")]
    [InlineData(0xffffffffffff8000UL, 8, "0xffff8000/4 0x8000/2")]
    [InlineData(0x80UL, 1, "")]
    public void The_shorter_forms_of_a_value_are_the_words_a_load_widens_to_it(ulong value, int size, string expected) =>
        Assert.Equal(
            expected,
            string.Join(' ', NavigationTools.ShorterForms(value, size).Select(f => $"{ToolReply.Field(f, "min")}/{ToolReply.Field(f, "size")}")));

    // A server older than the bytes of a match sends none and keeps matches at any address, so its reply would read as
    // aligned matches that hold nothing.
    [Fact]
    public async Task A_match_without_its_bytes_is_refused_as_from_an_older_server()
    {
        await using var server = await FakeServer.StartAsync(new SearchFake
        {
            Bytes = new FindBytesReply { Success = true, Matches = { new ByteMatch { Address = "00401002", Block = ".text" } } },
        });

        var refused = await Assert.ThrowsAsync<GhidraServerTooOldException>(() => server.Client.FindBytesAsync([0x41, 0x42], alignment: 4, ct: Ct));

        Assert.Contains("00401002 came with 0 bytes for a pattern of 2", refused.Message, StringComparison.Ordinal);
    }

    // A reference names the function it sits in, which is what a reader resolved by a call per row before; one from
    // data names none, and the description says what that means.
    [Fact]
    public async Task An_xrefs_row_names_the_function_its_from_sits_in()
    {
        await using var server = await FakeServer.StartAsync(new SearchFake
        {
            References = { ReferenceFrom(InParse), ReferenceFrom(InData) },
        });

        var reply = await NavigationTools.XrefsOf(server.Client, "00402000", "to", 0, 0, Ct);

        var rows = (IEnumerable<object>)ToolReply.Field(reply, "Items")!;
        Assert.Equal<(string?, string?)>(
            [("parse", "00401000"), (null, null)],
            rows.Select(r => ((string?)ToolReply.Field(r, "from_function"), (string?)ToolReply.Field(r, "from_function_entry"))));
    }

    // Every function the program has is a large list, and an empty reply has no row to name one in.
    [Theory]
    [InlineData(0, 0)]
    [InlineData(2, 5)]
    public async Task An_xrefs_reply_with_no_row_does_not_list_the_functions(int references, int offset)
    {
        var fake = new SearchFake();
        for (var i = 0; i < references; i++)
        {
            fake.References.Add(ReferenceFrom(InParse));
        }
        await using var server = await FakeServer.StartAsync(fake);

        await NavigationTools.XrefsOf(server.Client, "00402000", "to", offset, 0, Ct);

        Assert.Equal(0, fake.FunctionLists);
    }

    // Two reads in one function are one function to read, and a pointer in data has none to name.
    [Fact]
    public async Task A_found_string_names_each_function_that_references_it_once()
    {
        await using var server = await FakeServer.StartAsync(new SearchFake
        {
            Strings = new FindStringsReply
            {
                Success = true,
                Strings = { new FoundStringInfo { Address = "00402000", Text = "name", XrefFrom = { InParse, "00401008", InData } } },
            },
        });

        var reply = await NavigationTools.FindStringsOf(server.Client, "name", 0, 0, Ct);

        var found = Assert.Single((IEnumerable<object>)ToolReply.Field(reply, "strings")!);
        var function = Assert.Single((IEnumerable<object>)ToolReply.Field(found, "xref_functions")!);
        Assert.Equal(("parse", "00401000"), ((string?)ToolReply.Field(function, "name"), (string?)ToolReply.Field(function, "entry")));
        Assert.Equal(1, ToolReply.Field(found, "xrefs_outside_functions"));
    }

    private const string InParse = "00401004";
    private const string InData = "00405000";

    private static Protocol.Reference ReferenceFrom(string from) =>
        new() { FromAddress = from, ToAddress = "00402000", ReferenceType = "DATA", IsData = true };

    /// <summary>Answers each search with the reply a test sets, over a program whose one function is parse.</summary>
    private sealed class SearchFake : CurrentWireFake
    {
        public FindStringsReply Strings { get; init; } = new() { Success = true };

        public FindBytesReply Bytes { get; init; } = new() { Success = true };

        public List<Protocol.Reference> References { get; } = [];

        public int FunctionLists { get; private set; }

        public override Task<FindStringsReply> FindStrings(FindStringsRequest request, ServerCallContext context) =>
            Task.FromResult(Strings);

        public override Task<FindBytesReply> FindBytes(FindBytesRequest request, ServerCallContext context) =>
            Task.FromResult(Bytes);

        public override Task<ReferencesReply> GetReferencesTo(ReferencesRequest request, ServerCallContext context) =>
            Task.FromResult(new ReferencesReply { Success = true, References = { References } });

        public override Task<DescribeAddressReply> DescribeAddress(DescribeAddressRequest request, ServerCallContext context) =>
            Task.FromResult(new DescribeAddressReply { Success = true, Address = request.Address });

        public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context)
        {
            FunctionLists++;
            return Task.FromResult(new ListFunctionsReply
            {
                Success = true,
                Functions =
                {
                    new FunctionInfo
                    {
                        Name = "parse",
                        EntryAddress = "00401000",
                        Size = 16,
                        Body = { new Protocol.AddressRange { Start = "00401000", End = "0040100f" } },
                    },
                },
            });
        }
    }
}

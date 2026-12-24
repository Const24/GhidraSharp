using Const24.GhidraSharp.Mcp.Payload;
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

    // A page of a thousand matches, at the largest limit, answered past what a host shows whole, and the host kept the
    // reply in a file (D131). It ends where its size does, at a whole row, with and without runs: next_start is the
    // first match left off, and searched stays what the server walked (D242).
    [Theory]
    [InlineData("find_bytes", false)]
    [InlineData("find_bytes", true)]
    [InlineData("find_values", false)]
    [InlineData("find_values", true)]
    public async Task A_page_of_a_thousand_matches_ends_where_its_size_does(string tool, bool runs)
    {
        var fake = new SearchFake { Bytes = ByteMatches(1000, blocks: 1), Values = ValueMatches(1000, blocks: 1) };
        await using var server = await FakeServer.StartAsync(fake);

        var reply = await SearchAsync(server.Client, tool, runs);

        var matches = ((IEnumerable<object>)ToolReply.Field(reply, "matches")!).ToList();
        Assert.InRange(Chars(reply), 1, Truncate.HostCeilingChars);
        Assert.InRange(matches.Count, 1, 999);
        // Overlapping starts are each a row, and so is a run: the next page starts at the first row this one left off.
        Assert.Equal(MatchAddress(matches.Count), ToolReply.Field(reply, "next_start"));
        Assert.Equal(MatchAddress(matches.Count - 1), ToolReply.Field(matches[^1], "address"));
        Assert.Equal(4000UL, ToolReply.Field(ToolReply.Field(reply, "searched")!, "bytes"));
    }

    // A program of thousands of blocks lists them in searched, about 60 characters each, past what a host shows whole
    // beside a page. The rows keep the room they have beside one block, and the lists take what the rows leave, the
    // skipped lists first and the walked list last, each its first blocks with its total beside it; bytes stays as
    // walked (D252).
    [Theory]
    [InlineData("find_bytes", false)]
    [InlineData("find_bytes", true)]
    [InlineData("find_values", false)]
    [InlineData("find_values", true)]
    public async Task A_page_beside_thousands_of_blocks_keeps_its_rows_and_lists_the_skipped_blocks_first(string tool, bool runs)
    {
        var fake = new SearchFake
        {
            Bytes = ByteMatches(1000, blocks: 2000, notLoaded: 2000),
            Values = ValueMatches(1000, blocks: 2000, notLoaded: 2000),
        };
        await using var server = await FakeServer.StartAsync(fake);
        await using var oneBlock = await FakeServer.StartAsync(new SearchFake { Bytes = ByteMatches(1000, blocks: 1), Values = ValueMatches(1000, blocks: 1) });

        var reply = await SearchAsync(server.Client, tool, runs);
        var beside = await SearchAsync(oneBlock.Client, tool, runs);

        Assert.InRange(Chars(reply), 1, Truncate.HostCeilingChars);
        var matches = Listed(reply, "matches");
        Assert.Equal(Listed(beside, "matches").Count, matches.Count);
        Assert.Equal(MatchAddress(matches.Count), ToolReply.Field(reply, "next_start"));
        var searched = ToolReply.Field(reply, "searched")!;
        Assert.Equal(4000UL, ToolReply.Field(searched, "bytes"));
        var notLoaded = Listed(searched, "skipped_not_loaded");
        Assert.InRange(notLoaded.Count, 1, 1999);
        Assert.Equal(Starts(Blocks(notLoaded.Count, NotLoaded)), notLoaded.Select(b => (string)ToolReply.Field(b, "start")!));
        Assert.Equal(2000, ToolReply.Field(searched, "skipped_not_loaded_total"));
        Assert.Empty(Listed(searched, "blocks"));
        Assert.Equal(2000, ToolReply.Field(searched, "blocks_total"));
    }

    // The control: a page that fits keeps every match, every block and the server's next_start, and says no total.
    [Theory]
    [InlineData("find_bytes")]
    [InlineData("find_values")]
    public async Task A_page_that_fits_keeps_every_match_every_block_and_the_servers_next_start(string tool)
    {
        var fake = new SearchFake { Bytes = ByteMatches(20, blocks: 20, notLoaded: 20), Values = ValueMatches(20, blocks: 20, notLoaded: 20) };
        await using var server = await FakeServer.StartAsync(fake);

        var reply = await SearchAsync(server.Client, tool, runs: false);

        Assert.Equal(20, Listed(reply, "matches").Count);
        Assert.Equal(ServersNextStart, ToolReply.Field(reply, "next_start"));
        var searched = ToolReply.Field(reply, "searched")!;
        Assert.Equal((20, 20), (Listed(searched, "blocks").Count, Listed(searched, "skipped_not_loaded").Count));
        Assert.DoesNotContain("_total", Json(reply), StringComparison.Ordinal);
    }

    // An empty string search lists the loaded blocks that hold no string, as many as a program has, and they take what
    // the rest of the reply leaves, the first ones with the total beside them; the control of 20 keeps all (D252).
    [Theory]
    [InlineData(2000)]
    [InlineData(20)]
    public async Task An_empty_string_search_beside_thousands_of_blocks_lists_the_first_under_the_ceiling(int blocks)
    {
        await using var server = await FakeServer.StartAsync(new SearchFake
        {
            Strings = new FindStringsReply { Success = true, SearchedStrings = 3, BlocksWithoutStrings = { Blocks(blocks) } },
        });

        var reply = await NavigationTools.FindStringsOf(server.Client, "absent", 0, 0, Ct);

        Assert.InRange(Chars(reply), 1, Truncate.HostCeilingChars);
        var absence = ToolReply.Field(reply, "absence")!;
        Assert.Equal(3L, ToolReply.Field(absence, "searched_strings"));
        var listed = Listed(absence, "blocks_without_strings");
        Assert.Equal(Starts(Blocks(listed.Count)), listed.Select(b => (string)ToolReply.Field(b, "start")!));
        if (blocks == 20)
        {
            Assert.Equal(20, listed.Count);
            Assert.DoesNotContain("_total", Json(reply), StringComparison.Ordinal);
        }
        else
        {
            Assert.InRange(listed.Count, 1, blocks - 1);
            Assert.Equal(blocks, ToolReply.Field(absence, "blocks_without_strings_total"));
        }
    }

    private const string ServersNextStart = "00500000";

    private static Task<object> SearchAsync(GhidraClient client, string tool, bool runs) => tool == "find_bytes"
        ? NavigationTools.FindBytesOf(client, [0x41], [0xDF], null, null, 1000, 1, runs, Ct)
        : NavigationTools.FindValuesOf(client, 0x2000, 0x2fff, 4, 1, null, null, 1000, runs, Ct);

    private static string MatchAddress(int i) => (0x00401000 + i).ToString("x8", System.Globalization.CultureInfo.InvariantCulture);

    // A function name of the length a C++ or a long C name has, which a row carries as long as it is.
    private const string LongName = "ConfigurationLoader_ReadSectionHeaderAndValidateChecksum";

    // A block that is not loaded lies in a space of its own, as an ELF's sections outside the image do.
    private const string NotLoaded = "OTHER:";

    private static List<BlockExtent> Blocks(int count, string space = "") =>
        [.. Enumerable.Range(0, count).Select(i => new BlockExtent { Name = $"segment_{i:d4}_overlay", Start = $"{space}{0x10000000 + (i * 0x1000):x8}", Size = 4096 })];

    private static IEnumerable<string> Starts(IEnumerable<BlockExtent> blocks) => blocks.Select(b => b.Start);

    private static List<object> Listed(object reply, string list) => [.. (IEnumerable<object>)ToolReply.Field(reply, list)!];

    private static FindBytesReply ByteMatches(int count, int blocks, int notLoaded = 0)
    {
        var reply = new FindBytesReply
        {
            Success = true,
            NextStart = ServersNextStart,
            SearchedBytes = 4000,
            SearchedBlocks = { Blocks(blocks) },
            SkippedNotLoaded = { Blocks(notLoaded, NotLoaded) },
        };
        reply.Matches.AddRange(Enumerable.Range(0, count).Select(i => new ByteMatch
        {
            Address = MatchAddress(i),
            Block = ".text",
            FunctionName = LongName,
            FunctionEntry = "00401000",
            Bytes = ByteString.CopyFrom("a"u8),
            RunCount = 1,
            RunLast = MatchAddress(i),
        }));
        return reply;
    }

    private static FindValuesReply ValueMatches(int count, int blocks, int notLoaded = 0)
    {
        var reply = new FindValuesReply
        {
            Success = true,
            NextStart = ServersNextStart,
            SearchedBytes = 4000,
            SearchedBlocks = { Blocks(blocks) },
            SkippedNotLoaded = { Blocks(notLoaded, NotLoaded) },
        };
        reply.Matches.AddRange(Enumerable.Range(0, count).Select(i => new ValueMatch
        {
            Address = MatchAddress(i),
            Value = 0x2000,
            Block = ".data",
            FunctionName = LongName,
            FunctionEntry = "00401000",
            CodeUnit = "data",
            CodeUnitStart = MatchAddress(i),
            RunCount = 1,
            RunLast = MatchAddress(i),
        }));
        return reply;
    }

    private static string Json(object reply) => System.Text.Json.JsonSerializer.Serialize(reply, ModelContextProtocol.McpJsonUtilities.DefaultOptions);

    private static int Chars(object reply) => Json(reply).Length;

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

    // Named only on an empty reply, the forms were missing exactly where one match reads as every place the value is (D268).
    [Fact]
    public async Task One_value_names_its_shorter_forms_at_one_place_with_matches_and_without()
    {
        await using var matching = await FakeServer.StartAsync(new SearchFake
        {
            Values = new FindValuesReply
            {
                Success = true,
                Matches = { new ValueMatch { Address = "00402000", Value = 0xffff8000, Block = ".rdata", CodeUnit = "undefined" } },
            },
        });
        await using var empty = await FakeServer.StartAsync(new SearchFake());

        var found = await NavigationTools.FindValuesOf(matching.Client, 0xffff8000, 0xffff8000, 4, 0, null, null, 0, false, Ct);
        var none = await NavigationTools.FindValuesOf(empty.Client, 0xffff8000, 0xffff8000, 4, 0, null, null, 0, false, Ct);

        Assert.Single((IEnumerable<object>)ToolReply.Field(found, "matches")!);
        Assert.Equal("0x8000/2", FormsOf(found));
        Assert.Null(ToolReply.Field(found, "absence"));
        Assert.Equal("0x8000/2", FormsOf(none));
        // One place: absence says how a value is stored, and names no form.
        Assert.Equal(["scope", "stored_form"], ToolReply.Field(none, "absence")!.GetType().GetProperties().Select(field => field.Name));
    }

    // 0x2000 to 0x2fff shares its upper bytes, and so do ffff8000 to ffff8fff: no range is one word to search for.
    [Theory]
    [InlineData(0x2000UL, 0x2fffUL)]
    [InlineData(0xffff8000UL, 0xffff8fffUL)]
    [InlineData(0x12345678UL, 0x12345678UL)]
    public async Task A_range_and_a_value_with_no_shorter_form_name_none(ulong min, ulong max)
    {
        await using var server = await FakeServer.StartAsync(new SearchFake());

        var reply = await NavigationTools.FindValuesOf(server.Client, min, max, 4, 0, null, null, 0, false, Ct);

        Assert.Null(ToolReply.Field(reply, "shorter_forms"));
    }

    private static string FormsOf(object reply) =>
        string.Join(' ', ((IEnumerable<object>)ToolReply.Field(reply, "shorter_forms")!).Select(f => $"{ToolReply.Field(f, "min")}/{ToolReply.Field(f, "size")}"));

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

        public FindValuesReply Values { get; init; } = new() { Success = true };

        public List<Protocol.Reference> References { get; } = [];

        public int FunctionLists { get; private set; }

        public override Task<FindStringsReply> FindStrings(FindStringsRequest request, ServerCallContext context) =>
            Task.FromResult(Strings);

        public override Task<FindBytesReply> FindBytes(FindBytesRequest request, ServerCallContext context) =>
            Task.FromResult(Bytes);

        public override Task<FindValuesReply> FindValues(FindValuesRequest request, ServerCallContext context) =>
            Task.FromResult(Values);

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

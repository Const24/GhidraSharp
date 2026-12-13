using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Protocol;
using Google.Protobuf;
using Grpc.Core;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Tests.Contract;

/// <summary><c>list_functions</c> and <c>read_string</c>: what each says when it comes back short.</summary>
public sealed class NavigationToolsTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // The wrong conclusion to prevent: an import called from everywhere, looked for here, reads as absent.
    // On a page with rows the same notice would only teach a reader to skip the field.
    [Theory]
    [InlineData("CreateFileW", 0, true)]
    [InlineData("fn", 1, false)]
    public async Task A_function_list_points_at_imports_only_when_it_is_empty(string filter, int total, bool pointsAtImports)
    {
        await using var server = await FakeServer.StartAsync<HappyFake>();

        var page = await NavigationTools.ListFunctionsOf(server.Client, filter, 0, 100, Ct);

        Assert.Equal(total, ToolReply.Field(page, nameof(Page<>.Total)));
        var notice = (string?)ToolReply.Field(page, nameof(Page<>.Notice));
        Assert.Equal(pointsAtImports, notice is not null);
        Assert.True(notice is null || notice.Contains("imports", StringComparison.Ordinal), notice);
    }

    // A range keeps every function holding code in it: the one whose entry lies below the range and whose body
    // runs into it as well, the one split across it, and not the one in another space at the same numbers.
    [Theory]
    [InlineData("0x1800", "0x2fff", "below,inside")]
    [InlineData("0x3000", null, "split")]
    [InlineData(null, "0x1000", "below")]
    [InlineData("data:0x1000", "data:0x1fff", "other_space")]
    [InlineData("0x9000", "0x9fff", "")]
    public async Task A_range_lists_the_functions_whose_body_holds_an_address_in_it(string? start, string? end, string expected)
    {
        await using var server = await FakeServer.StartAsync<RangedFunctionsFake>();

        var page = await NavigationTools.ListFunctionsOf(server.Client, null, start, end, 0, 100, Ct);

        var names = ((System.Collections.IEnumerable)ToolReply.Field(page, nameof(Page<>.Items))!)
            .Cast<object>().Select(row => (string)ToolReply.Field(row, "name")!);
        Assert.Equal(expected, string.Join(',', names));
        Assert.Equal(expected.Length == 0, ToolReply.Field(page, nameof(Page<>.Notice)) is string notice && notice.Contains("holds an address", StringComparison.Ordinal));
    }

    // A bound reads as the server reads it in any other tool, so either spelling of an address finds what the body
    // printed in the other one holds: a Harvard program names the space of every address, the default's too, and a
    // program with one memory space names none of its own.
    [Theory]
    [InlineData(false, "ram:0x1800", "ram:00002fff", "below,inside")]
    [InlineData(false, "0x1800", "ram:2fff", "below,inside")]
    [InlineData(true, "0x1800", "0x2fff", "below,inside")]
    [InlineData(true, null, "0x1000", "below")]
    [InlineData(true, "CODE:1800", "CODE:2fff", "below,inside")]
    [InlineData(true, "DATA:0x1000", null, "other_space")]
    public async Task A_bound_finds_the_same_functions_in_either_spelling(bool harvard, string? start, string? end, string expected)
    {
        await using var server = harvard
            ? await FakeServer.StartAsync<HarvardFunctionsFake>()
            : await FakeServer.StartAsync<RangedFunctionsFake>();

        var page = await NavigationTools.ListFunctionsOf(server.Client, null, start, end, 0, 100, Ct);

        var names = ((System.Collections.IEnumerable)ToolReply.Field(page, nameof(Page<>.Items))!)
            .Cast<object>().Select(row => (string)ToolReply.Field(row, "name")!);
        Assert.Equal(expected, string.Join(',', names));
    }

    [Theory]
    [InlineData(false, "0x2000", "0x1000")]
    [InlineData(false, "0x1000", "data:0x2000")]
    [InlineData(false, "nowhere", null)]
    [InlineData(true, "0x1000", "DATA:2000")]
    [InlineData(true, "code:1000", null)]
    public async Task A_range_that_names_no_run_of_addresses_is_refused(bool harvard, string? start, string? end)
    {
        await using var server = harvard
            ? await FakeServer.StartAsync<HarvardFunctionsFake>()
            : await FakeServer.StartAsync<RangedFunctionsFake>();

        await Assert.ThrowsAsync<McpException>(() => NavigationTools.ListFunctionsOf(server.Client, null, start, end, 0, 100, Ct));
    }

    // Hex is the one unbroken form, for copying bytes exactly, so a read small enough to afford it keeps it.
    [Fact]
    public async Task A_read_up_to_4096_bytes_comes_with_hex()
    {
        await using var server = await FakeServer.StartAsync<TextMemoryFake>();

        var reply = await NavigationTools.ReadBytesOf(server.Client, TextMemoryFake.LongRun, 4096, Ct);

        Assert.Equal(8192, ((string)ToolReply.Field(reply, "hex")!).Length);
        Assert.Null(ToolReply.Field(reply, "hex_omitted"));
        Assert.Null(ToolReply.Field(reply, "stopped_by"));
        Assert.Equal(4096, ToolReply.Field(reply, "requested_length"));
    }

    // Above that the dump still has every byte, and the reply says hex is gone rather than leaving a caller
    // to find no field, and says how to get it.
    [Fact]
    public async Task A_larger_read_leaves_hex_out_and_says_so()
    {
        await using var server = await FakeServer.StartAsync<TextMemoryFake>();

        var reply = await NavigationTools.ReadBytesOf(server.Client, TextMemoryFake.LongRun, 4097, Ct);

        Assert.Equal(4097, ToolReply.Field(reply, "length"));
        Assert.Equal(NavigationTools.HexDump([.. Enumerable.Repeat((byte)'a', 4097)]), ToolReply.Field(reply, "dump"));
        Assert.Null(ToolReply.Field(reply, "hex"));
        Assert.Equal(true, ToolReply.Field(reply, "hex_omitted"));
        Assert.NotNull(ToolReply.Field(reply, "notice"));
    }

    // What came back decides it: a large ask that memory cut to a few bytes still gets them as hex.
    [Fact]
    public async Task A_large_read_that_came_back_small_keeps_hex()
    {
        await using var server = await FakeServer.StartAsync<TextMemoryFake>();

        var reply = await NavigationTools.ReadBytesOf(server.Client, TextMemoryFake.AtBlockEnd, 5000, Ct);

        Assert.Equal("45444745", ToolReply.Field(reply, "hex"));
        Assert.Null(ToolReply.Field(reply, "hex_omitted"));
    }

    // A read of 16,384 bytes came to 82,278 characters, and Claude Code shows a result past 50,000 only as the first
    // 2 KB of a file it saves (D131).
    [Fact]
    public async Task A_read_at_the_ceiling_fits_in_what_the_host_shows_whole()
    {
        await using var server = await FakeServer.StartAsync<TextMemoryFake>();

        var reply = await NavigationTools.ReadBytesOf(server.Client, TextMemoryFake.LongRun, int.MaxValue, Ct);

        Assert.Equal("length_ceiling", ToolReply.Field(reply, "stopped_by"));
        Assert.InRange(System.Text.Json.JsonSerializer.Serialize(reply, McpJsonUtilities.DefaultOptions).Length, 1, Truncate.HostCeilingChars);
    }

    // Clamped and short looked alike: length alone, smaller than what was asked. Clamped and then short is
    // short, since reading on from next_address finds no more.
    [Theory]
    [InlineData(TextMemoryFake.LongRun, 20000, NavigationTools.MaxReadBytes, "length_ceiling")]
    [InlineData(TextMemoryFake.AtBlockEnd, 64, 4, "end_of_memory")]
    [InlineData(TextMemoryFake.AtBlockEnd, 20000, 4, "end_of_memory")]
    public async Task A_short_read_says_what_was_asked_and_what_stopped_it(string address, int asked, int length, string stoppedBy)
    {
        await using var server = await FakeServer.StartAsync<TextMemoryFake>();

        var reply = await NavigationTools.ReadBytesOf(server.Client, address, asked, Ct);

        Assert.Equal(length, ToolReply.Field(reply, "length"));
        Assert.Equal(asked, ToolReply.Field(reply, "requested_length"));
        Assert.Equal(stoppedBy, ToolReply.Field(reply, "stopped_by"));
        Assert.NotNull(ToolReply.Field(reply, "notice"));
    }

    // A text that ends before its bytes is not a terminator: three bytes of UTF-16 hold one character and half
    // of another. Memory that ends first is not a scan limit either.
    [Theory]
    [InlineData(TextMemoryFake.Terminated, "ascii", 64, "KEY", true, null)]
    [InlineData(TextMemoryFake.AtBlockEnd, "ascii", 64, "EDGE", false, "end_of_memory")]
    [InlineData(TextMemoryFake.OddUtf16, "utf16le", 3, "A", false, "scan_limit")]
    public async Task A_string_read_says_whether_a_terminator_ended_it_and_if_not_what_did(
        string address, string encoding, int maxBytes, string text, bool terminated, string? stoppedBy)
    {
        await using var server = await FakeServer.StartAsync<TextMemoryFake>();

        var reply = await NavigationTools.ReadStringOf(server.Client, address, encoding, maxBytes, Ct);

        Assert.Equal(text, ToolReply.Field(reply, "text"));
        Assert.Equal(terminated, ToolReply.Field(reply, "terminated"));
        Assert.Equal(stoppedBy, ToolReply.Field(reply, "stopped_by"));
        Assert.Equal(stoppedBy is null, ToolReply.Field(reply, "notice") is null);
    }

    // Named as the tools take it, so a name read off this reply can go to find_bytes (D118).
    [Theory]
    [InlineData("ascii", "ascii")]
    [InlineData("utf16", "utf-16le")]
    [InlineData("UTF16BE", "utf-16be")]
    public async Task A_string_read_names_its_encoding_as_the_tools_take_it(string asked, string named)
    {
        await using var server = await FakeServer.StartAsync<TextMemoryFake>();

        var reply = await NavigationTools.ReadStringOf(server.Client, TextMemoryFake.Terminated, asked, 64, Ct);

        Assert.Equal(named, ToolReply.Field(reply, "encoding"));
    }

    [Fact]
    public async Task A_scan_that_ran_out_says_how_to_read_on()
    {
        await using var server = await FakeServer.StartAsync<TextMemoryFake>();

        var reply = await NavigationTools.ReadStringOf(server.Client, TextMemoryFake.LongRun, "ascii", 4, Ct);

        Assert.Equal(4, ToolReply.Field(reply, "byte_length"));
        Assert.Equal(false, ToolReply.Field(reply, "terminated"));
        Assert.Equal("scan_limit", ToolReply.Field(reply, "stopped_by"));
        Assert.Contains("maxBytes", (string)ToolReply.Field(reply, "notice")!, StringComparison.Ordinal);
    }

    // Asking for more cannot help at the ceiling, so the reply must not say to.
    [Fact]
    public async Task A_scan_at_the_ceiling_says_to_continue_from_where_it_stopped()
    {
        await using var server = await FakeServer.StartAsync<TextMemoryFake>();

        var reply = await NavigationTools.ReadStringOf(server.Client, TextMemoryFake.LongRun, "ascii", int.MaxValue, Ct);

        Assert.Equal(16384, ToolReply.Field(reply, "byte_length"));
        Assert.Equal("scan_limit", ToolReply.Field(reply, "stopped_by"));
        Assert.DoesNotContain("maxBytes", (string)ToolReply.Field(reply, "notice")!, StringComparison.Ordinal);
        Assert.Equal("00006000", ToolReply.Field(reply, "next_address"));
    }

    // The ceiling falls inside a character here: 16,384 is not a multiple of 3. Text cut there decoded to a
    // replacement character at the end of one reply and two at the start of the next, and neither said so.
    [Fact]
    public async Task Reading_on_from_the_ceiling_loses_no_part_of_a_character()
    {
        await using var server = await FakeServer.StartAsync<WideTextFake>();

        var first = await NavigationTools.ReadStringOf(server.Client, WideTextFake.AtHex(0), "utf8", int.MaxValue, Ct);

        Assert.Equal(16383, ToolReply.Field(first, "byte_length"));
        Assert.Equal("scan_limit", ToolReply.Field(first, "stopped_by"));

        var joined = new System.Text.StringBuilder((string)ToolReply.Field(first, "text")!);
        var address = (string?)ToolReply.Field(first, "next_address");
        while (address is not null)
        {
            var next = await NavigationTools.ReadStringOf(server.Client, address, "utf8", int.MaxValue, Ct);
            joined.Append((string)ToolReply.Field(next, "text")!);
            address = (string?)ToolReply.Field(next, "next_address");
        }

        Assert.Equal(WideTextFake.Text, joined.ToString());
    }

    [Fact]
    public async Task A_smaller_scan_that_stops_inside_a_character_also_gives_only_whole_ones()
    {
        await using var server = await FakeServer.StartAsync<WideTextFake>();

        var reply = await NavigationTools.ReadStringOf(server.Client, WideTextFake.AtHex(0), "utf8", 4, Ct);

        Assert.Equal(WideTextFake.Text[..1], ToolReply.Field(reply, "text"));
        Assert.Equal(3, ToolReply.Field(reply, "byte_length"));
        Assert.Equal(false, ToolReply.Field(reply, "terminated"));
    }

    // The rule goes by lead byte, so one length passing says nothing about the others: cut anywhere inside
    // a character of each length, and just past it.
    [Theory]
    [InlineData(TextMemoryFake.TwoByteCharacter, 1, "A", 1)]
    [InlineData(TextMemoryFake.TwoByteCharacter, 2, "A\u00E9", 3)]
    [InlineData(TextMemoryFake.ThreeByteCharacter, 1, "A", 1)]
    [InlineData(TextMemoryFake.ThreeByteCharacter, 2, "A", 1)]
    [InlineData(TextMemoryFake.ThreeByteCharacter, 3, "A\u3042", 4)]
    [InlineData(TextMemoryFake.FourByteCharacter, 1, "A", 1)]
    [InlineData(TextMemoryFake.FourByteCharacter, 2, "A", 1)]
    [InlineData(TextMemoryFake.FourByteCharacter, 3, "A", 1)]
    [InlineData(TextMemoryFake.FourByteCharacter, 4, "A\U0001F600", 5)]
    public async Task A_scan_keeps_a_utf8_character_only_when_all_of_it_is_there(string address, int bytesOfIt, string text, int byteLength)
    {
        await using var server = await FakeServer.StartAsync<TextMemoryFake>();

        var reply = await NavigationTools.ReadStringOf(server.Client, address, "utf8", 1 + bytesOfIt, Ct);

        Assert.Equal(text, ToolReply.Field(reply, "text"));
        Assert.Equal(byteLength, ToolReply.Field(reply, "byte_length"));
    }

    // In UTF-16 the same cut falls between the two halves of a surrogate pair. Past both, the pair stays:
    // the second half is not the first.
    [Theory]
    [InlineData("utf16le", TextMemoryFake.SurrogatesLittleEndian, 4, "A", 2)]
    [InlineData("utf16le", TextMemoryFake.SurrogatesLittleEndian, 6, "A\U0001F600", 6)]
    [InlineData("utf16be", TextMemoryFake.SurrogatesBigEndian, 4, "A", 2)]
    [InlineData("utf16be", TextMemoryFake.SurrogatesBigEndian, 6, "A\U0001F600", 6)]
    public async Task A_scan_keeps_a_surrogate_pair_only_when_both_halves_are_there(string encoding, string address, int scan, string text, int byteLength)
    {
        await using var server = await FakeServer.StartAsync<TextMemoryFake>();

        var reply = await NavigationTools.ReadStringOf(server.Client, address, encoding, scan, Ct);

        Assert.Equal(text, ToolReply.Field(reply, "text"));
        Assert.Equal(byteLength, ToolReply.Field(reply, "byte_length"));
    }

    // Bytes that do not form text are decoded as they are: there is no character to keep whole.
    [Fact]
    public async Task A_scan_over_bytes_that_are_not_utf8_keeps_all_of_them()
    {
        await using var server = await FakeServer.StartAsync<TextMemoryFake>();

        var reply = await NavigationTools.ReadStringOf(server.Client, TextMemoryFake.NotText, "utf8", 4, Ct);

        Assert.Equal(4, ToolReply.Field(reply, "byte_length"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("sideways")]
    public async Task An_xrefs_direction_it_does_not_know_is_refused_before_any_session_is_touched(string? direction) =>
        await Assert.ThrowsAsync<McpException>(
            () => NavigationTools.Xrefs(null!, "prog_1", "0x1000", direction!, ct: Ct));

    // Answered, it would be the references of the one function holding address, which a range does not name.
    [Fact]
    public async Task An_xrefs_range_refuses_function_before_any_session_is_touched()
    {
        var refused = await Assert.ThrowsAsync<McpException>(
            () => NavigationTools.Xrefs(null!, "prog_1", direction: "function", start: "0x1000", end: "0x1fff", ct: Ct));

        Assert.Contains("'to' or 'from'", refused.Message, StringComparison.Ordinal);
    }

    // Answered as the one address's rows, it would read as the grouping that was asked for.
    [Fact]
    public async Task An_xrefs_grouping_without_a_range_is_refused_before_any_session_is_touched()
    {
        var refused = await Assert.ThrowsAsync<McpException>(
            () => NavigationTools.Xrefs(null!, "prog_1", "0x1000", byFunction: true, ct: Ct));

        Assert.Contains("give start and end", refused.Message, StringComparison.Ordinal);
    }

    // A range is start and end, as on list_comments and clear_data (D228). address with end, the range before, would be
    // read as one place or as a range from it, and either answers a question not asked; half a range bounds nothing.
    [Theory]
    [InlineData("0x1000", null, "0x1fff", "give address alone, or start and end")]
    [InlineData("0x1000", "0x1000", "0x1fff", "give address alone, or start and end")]
    [InlineData(null, "0x1000", null, "give end too")]
    [InlineData(null, null, "0x1fff", "give start too")]
    [InlineData(null, null, null, "give address, the one place to look up, or start and end")]
    public async Task An_xrefs_call_names_one_place_or_a_whole_range_before_any_session_is_touched(
        string? address, string? start, string? end, string refusal)
    {
        var refused = await Assert.ThrowsAsync<McpException>(
            () => NavigationTools.Xrefs(null!, "prog_1", address, start: start, end: end, ct: Ct));

        Assert.Contains(refusal, refused.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("0x2050", 0x2050UL)]
    [InlineData("2050", 0x2050UL)]
    [InlineData(" 0XFFFFFFFFFFFFFFFF ", ulong.MaxValue)]
    public void A_value_to_find_reads_as_hex_with_or_without_0x(string text, ulong value) =>
        Assert.Equal(value, NavigationTools.HexValue(text, "min"));

    // Refused rather than read some other way: a sign, a letter past f or a seventeenth digit names no value of 8 bytes.
    [Theory]
    [InlineData("")]
    [InlineData("0x")]
    [InlineData("12g")]
    [InlineData("-1")]
    [InlineData("0x10000000000000000")]
    public void A_value_that_is_not_hex_of_at_most_16_digits_is_refused(string text)
    {
        var refused = Assert.Throws<McpException>(() => NavigationTools.HexValue(text, "max"));

        Assert.Contains("max", refused.Message, StringComparison.Ordinal);
    }
}

/// <summary>27,000 bytes of three-byte characters and a terminator, readable from any offset, as memory is.</summary>
internal sealed class WideTextFake : CurrentWireFake
{
    private const long Start = 0x10000;

    public static readonly string Text = new('\u3042', 9000);

    private static readonly byte[] Memory = [.. System.Text.Encoding.UTF8.GetBytes(Text), 0];

    public static string AtHex(long offset) =>
        (Start + offset).ToString("x8", System.Globalization.CultureInfo.InvariantCulture);

    public override Task<ReadBytesReply> ReadBytes(ReadBytesRequest request, ServerCallContext context)
    {
        var offset = (int)(Convert.ToInt64(request.Address, 16) - Start);
        var count = Math.Min(request.Length, Memory.Length - offset);
        return Task.FromResult(offset >= Memory.Length
            ? new ReadBytesReply { Success = false, Error = "bad address: " + request.Address }
            : new ReadBytesReply
            {
                Success = true,
                Address = request.Address,
                NextAddress = AtHex(offset + count),
                Data = ByteString.CopyFrom(Memory, offset, count),
            });
    }
}

/// <summary>Places in memory, each returning what the real server would for a read there.</summary>
internal sealed class TextMemoryFake : CurrentWireFake
{
    public const string Terminated = "00001000";
    public const string LongRun = "00002000";
    public const string AtBlockEnd = "00003000";
    public const string OddUtf16 = "00004000";
    public const string SurrogatesLittleEndian = "00005000";
    public const string SurrogatesBigEndian = "00006000";
    public const string NotText = "00007000";
    public const string TwoByteCharacter = "00008000";
    public const string ThreeByteCharacter = "00009000";
    public const string FourByteCharacter = "0000a000";

    public override Task<ReadBytesReply> ReadBytes(ReadBytesRequest request, ServerCallContext context)
    {
        byte[] bytes = request.Address switch
        {
            Terminated => [(byte)'K', (byte)'E', (byte)'Y', 0, (byte)'X'],
            LongRun => [.. Enumerable.Repeat((byte)'a', request.Length)],
            AtBlockEnd => [(byte)'E', (byte)'D', (byte)'G', (byte)'E'],
            OddUtf16 => [(byte)'A', 0, (byte)'B'],
            // 'A', then U+1F600 as a surrogate pair.
            SurrogatesLittleEndian => [(byte)'A', 0, 0x3D, 0xD8, 0x00, 0xDE],
            SurrogatesBigEndian => [0, (byte)'A', 0xD8, 0x3D, 0xDE, 0x00],
            NotText => [0xFF, 0xFF, 0xFF, 0xFF],
            TwoByteCharacter => [(byte)'A', 0xC3, 0xA9],
            ThreeByteCharacter => [(byte)'A', 0xE3, 0x81, 0x82],
            FourByteCharacter => [(byte)'A', 0xF0, 0x9F, 0x98, 0x80],
            // Past a block's end the real server fails the read, and the client stops stitching there.
            _ => [],
        };
        var count = Math.Min(bytes.Length, request.Length);
        return Task.FromResult(bytes.Length == 0
            ? new ReadBytesReply { Success = false, Error = "bad address: " + request.Address }
            : new ReadBytesReply
            {
                Success = true,
                Address = request.Address,
                NextAddress = (Convert.ToInt64(request.Address, 16) + count).ToString("x8", System.Globalization.CultureInfo.InvariantCulture),
                Data = ByteString.CopyFrom(bytes, 0, count),
            });
    }
}

// Functions printed, and addresses read, as Ghidra prints and reads them: it names the space of every address on a
// program with several memory spaces, and on a program with one only an overlay's. It reads either spelling, bare hex in
// the default space, and a space's name only as the program spells it.
internal abstract class PrintedAddressesFake(
    string defaultSpace,
    IReadOnlyDictionary<string, bool> printsName,
    string digits,
    params (string Name, (string Space, ulong Start, ulong End)[] Runs)[] functions) : CurrentWireFake
{
    public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context)
    {
        var reply = new ListFunctionsReply { Success = true };
        foreach (var (name, runs) in functions)
        {
            var info = new FunctionInfo { Name = name, EntryAddress = Printed(runs[0].Space, runs[0].Start), Size = 1 };
            info.Body.AddRange(runs.Select(r =>
                new Protocol.AddressRange { Start = Printed(r.Space, r.Start), End = Printed(r.Space, r.End) }));
            reply.Functions.Add(info);
        }
        return Task.FromResult(reply);
    }

    public override Task<DescribeAddressReply> DescribeAddress(DescribeAddressRequest request, ServerCallContext context)
    {
        var colon = request.Address.LastIndexOf(':');
        var space = colon < 0 ? defaultSpace : request.Address[..colon];
        var hex = request.Address[(colon + 1)..];
        hex = hex.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? hex[2..] : hex;
        return Task.FromResult(printsName.ContainsKey(space)
            && ulong.TryParse(
                hex, System.Globalization.NumberStyles.AllowHexSpecifier, System.Globalization.CultureInfo.InvariantCulture, out var offset)
                ? new DescribeAddressReply { Success = true, Address = Printed(space, offset) }
                : new DescribeAddressReply { Error = "bad address: " + request.Address });
    }

    private string Printed(string space, ulong offset)
    {
        var number = offset.ToString(digits, System.Globalization.CultureInfo.InvariantCulture);
        return printsName[space] ? $"{space}:{number}" : number;
    }
}

// One memory space, printed bare, and an overlay printed with its name. Four functions around 0x1000-0x5fff: one below
// the ranges the tests ask for, one inside, one split across two runs, and one at the same numbers in the overlay.
internal sealed class RangedFunctionsFake() : PrintedAddressesFake(
    "ram",
    new Dictionary<string, bool>(StringComparer.Ordinal) { ["ram"] = false, ["data"] = true },
    "x8",
    ("below", [("ram", 0x1000, 0x1fff)]),
    ("inside", [("ram", 0x2000, 0x20ff)]),
    ("split", [("ram", 0x5000, 0x50ff), ("ram", 0x3000, 0x30ff)]),
    ("other_space", [("data", 0x1000, 0x1fff)]));

// Two memory spaces, as on a Harvard target, so every address prints with its space's name, the default's too.
internal sealed class HarvardFunctionsFake() : PrintedAddressesFake(
    "CODE",
    new Dictionary<string, bool>(StringComparer.Ordinal) { ["CODE"] = true, ["DATA"] = true },
    "x4",
    ("below", [("CODE", 0x1000, 0x1fff)]),
    ("inside", [("CODE", 0x2000, 0x20ff)]),
    ("other_space", [("DATA", 0x1000, 0x1fff)]));

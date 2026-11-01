using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Protocol;
using Google.Protobuf;
using Grpc.Core;
using ProtoSvc = Const24.GhidraSharp.Protocol.GhidraSharpService;

namespace Const24.GhidraSharp.Tests.Contract;

/// <summary><c>list_functions</c> and <c>read_string</c>: what each says when it comes back short.</summary>
public sealed class NavigationToolsTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // The wrong conclusion to prevent: an import called from everywhere, looked for here, reads as absent.
    [Fact]
    public async Task An_empty_function_list_points_at_imports()
    {
        await using var server = await FakeServer.StartAsync<HappyFake>();

        var page = await NavigationTools.ListFunctionsOf(server.Client, "CreateFileW", 0, 100, Ct);

        Assert.Equal(0, ToolReply.Field(page, nameof(Page<>.Total)));
        Assert.Contains("imports", (string)ToolReply.Field(page, nameof(Page<>.Notice))!, StringComparison.Ordinal);
    }

    // On every non-empty page it would only teach a reader to skip the field.
    [Fact]
    public async Task A_function_list_with_rows_carries_no_caveat()
    {
        await using var server = await FakeServer.StartAsync<HappyFake>();

        var page = await NavigationTools.ListFunctionsOf(server.Client, "fn", 0, 100, Ct);

        Assert.Equal(1, ToolReply.Field(page, nameof(Page<>.Total)));
        Assert.Null(ToolReply.Field(page, nameof(Page<>.Notice)));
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

    // Clamped and short looked alike: length alone, smaller than what was asked.
    [Theory]
    [InlineData(TextMemoryFake.LongRun, 20000, 16384, "length_ceiling")]
    [InlineData(TextMemoryFake.AtBlockEnd, 64, 4, "end_of_memory")]
    public async Task A_short_read_says_what_was_asked_and_what_stopped_it(string address, int asked, int length, string stoppedBy)
    {
        await using var server = await FakeServer.StartAsync<TextMemoryFake>();

        var reply = await NavigationTools.ReadBytesOf(server.Client, address, asked, Ct);

        Assert.Equal(length, ToolReply.Field(reply, "length"));
        Assert.Equal(asked, ToolReply.Field(reply, "requested_length"));
        Assert.Equal(stoppedBy, ToolReply.Field(reply, "stopped_by"));
        Assert.NotNull(ToolReply.Field(reply, "notice"));
    }

    [Fact]
    public async Task A_terminated_string_did_not_stop_early()
    {
        await using var server = await FakeServer.StartAsync<TextMemoryFake>();

        var reply = await NavigationTools.ReadStringOf(server.Client, TextMemoryFake.Terminated, "ascii", 64, Ct);

        Assert.Equal("KEY", ToolReply.Field(reply, "text"));
        Assert.Equal(true, ToolReply.Field(reply, "terminated"));
        Assert.Null(ToolReply.Field(reply, "stopped_by"));
        Assert.Null(ToolReply.Field(reply, "notice"));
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
        var notice = (string)ToolReply.Field(reply, "notice")!;
        Assert.DoesNotContain("maxBytes", notice, StringComparison.Ordinal);
        // The whole phrase: the number alone also appears in "within 16384 bytes", whatever the offset says.
        Assert.Contains("read on from 16384 bytes past this address", notice, StringComparison.Ordinal);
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
        Assert.Contains("read on from 16383 bytes past this address", (string)ToolReply.Field(first, "notice")!, StringComparison.Ordinal);

        var joined = new System.Text.StringBuilder((string)ToolReply.Field(first, "text")!);
        var offset = 16383;
        while (true)
        {
            var next = await NavigationTools.ReadStringOf(server.Client, WideTextFake.AtHex(offset), "utf8", int.MaxValue, Ct);
            joined.Append((string)ToolReply.Field(next, "text")!);
            offset += (int)ToolReply.Field(next, "byte_length")!;
            if ((bool)ToolReply.Field(next, "terminated")!)
            {
                break;
            }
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

    [Fact]
    public async Task Memory_that_ends_before_a_terminator_is_not_called_a_scan_limit()
    {
        await using var server = await FakeServer.StartAsync<TextMemoryFake>();

        var reply = await NavigationTools.ReadStringOf(server.Client, TextMemoryFake.AtBlockEnd, "ascii", 64, Ct);

        Assert.Equal("EDGE", ToolReply.Field(reply, "text"));
        Assert.Equal(false, ToolReply.Field(reply, "terminated"));
        Assert.Equal("end_of_memory", ToolReply.Field(reply, "stopped_by"));
    }

    // Three bytes of UTF-16 hold one character and half of another: no terminator in them. The half used
    // to make the text end before the bytes did, which read as terminated.
    [Fact]
    public async Task A_dropped_half_character_is_not_a_terminator()
    {
        await using var server = await FakeServer.StartAsync<TextMemoryFake>();

        var reply = await NavigationTools.ReadStringOf(server.Client, TextMemoryFake.OddUtf16, "utf16le", 3, Ct);

        Assert.Equal("A", ToolReply.Field(reply, "text"));
        Assert.Equal(false, ToolReply.Field(reply, "terminated"));
    }
}

/// <summary>27,000 bytes of three-byte characters and a terminator, readable from any offset, as memory is.</summary>
internal sealed class WideTextFake : ProtoSvc.GhidraSharpServiceBase
{
    private const long Start = 0x10000;

    public static readonly string Text = new('\u3042', 9000);

    private static readonly byte[] Memory = [.. System.Text.Encoding.UTF8.GetBytes(Text), 0];

    public static string AtHex(long offset) =>
        (Start + offset).ToString("x8", System.Globalization.CultureInfo.InvariantCulture);

    public override Task<ReadBytesReply> ReadBytes(ReadBytesRequest request, ServerCallContext context)
    {
        var offset = (int)(Convert.ToInt64(request.Address, 16) - Start);
        return Task.FromResult(offset >= Memory.Length
            ? new ReadBytesReply { Success = false, Error = "bad address: " + request.Address }
            : new ReadBytesReply
            {
                Success = true,
                Address = request.Address,
                Data = ByteString.CopyFrom(Memory, offset, Math.Min(request.Length, Memory.Length - offset)),
            });
    }
}

/// <summary>Places in memory, each returning what the real server would for a read there.</summary>
internal sealed class TextMemoryFake : ProtoSvc.GhidraSharpServiceBase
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
        return Task.FromResult(bytes.Length == 0
            ? new ReadBytesReply { Success = false, Error = "bad address: " + request.Address }
            : new ReadBytesReply
            {
                Success = true,
                Address = request.Address,
                Data = ByteString.CopyFrom(bytes, 0, Math.Min(bytes.Length, request.Length)),
            });
    }
}

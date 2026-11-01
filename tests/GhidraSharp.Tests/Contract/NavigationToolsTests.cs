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
        Assert.Contains("16384", notice, StringComparison.Ordinal);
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

/// <summary>Four places in memory, each returning what the real server would for a read there.</summary>
internal sealed class TextMemoryFake : ProtoSvc.GhidraSharpServiceBase
{
    public const string Terminated = "00001000";
    public const string LongRun = "00002000";
    public const string AtBlockEnd = "00003000";
    public const string OddUtf16 = "00004000";

    public override Task<ReadBytesReply> ReadBytes(ReadBytesRequest request, ServerCallContext context)
    {
        byte[] bytes = request.Address switch
        {
            Terminated => [(byte)'K', (byte)'E', (byte)'Y', 0, (byte)'X'],
            LongRun => [.. Enumerable.Repeat((byte)'a', request.Length)],
            AtBlockEnd => [(byte)'E', (byte)'D', (byte)'G', (byte)'E'],
            OddUtf16 => [(byte)'A', 0, (byte)'B'],
            // Past a block's end the real server fails the read, and the client stops stitching there.
            _ => [],
        };
        return Task.FromResult(bytes.Length == 0
            ? new ReadBytesReply { Success = false, Error = "bad address: " + request.Address }
            : new ReadBytesReply { Success = true, Address = request.Address, Data = ByteString.CopyFrom(bytes) });
    }
}

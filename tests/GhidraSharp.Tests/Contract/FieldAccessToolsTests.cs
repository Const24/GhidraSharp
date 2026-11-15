using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Protocol;
using Grpc.Core;
using ProtoSvc = Const24.GhidraSharp.Protocol.GhidraSharpService;

namespace Const24.GhidraSharp.Tests.Contract;

/// <summary><c>field_access</c> against a fake server: what the tool asks for, and how it shows what comes back.</summary>
public sealed class FieldAccessToolsTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static readonly ProgramStamp Stamp = new("x86:LE:32:default", "windows");

    // Offset 0 is the first field of a structure, so only leaving the offset out may ask for every offset.
    [Fact]
    public async Task An_offset_of_zero_is_asked_for_and_an_offset_left_out_is_not()
    {
        await using var server = await FakeServer.StartAsync<FieldAccessFake>();

        await GraphTools.FieldAccessOf(server.Client, Stamp, "0x0", "ECX", null, 4, 0, 0, Ct);
        var zero = FieldAccessFake.Last!;
        await GraphTools.FieldAccessOf(server.Client, Stamp, null, null, null, 1, 0, 0, Ct);
        var none = FieldAccessFake.Last!;

        Assert.True(zero.HasFieldOffset);
        Assert.Equal(0, zero.FieldOffset);
        Assert.Equal("ECX", zero.Base);
        Assert.Equal(4, zero.FieldSize);
        Assert.False(none.HasFieldOffset);
        Assert.Equal(GraphTools.FunctionsByDefault, none.Limit);
        Assert.Equal(GraphTools.AccessesAPage, none.MaxRows);
    }

    // A field below its base has a negative offset, an address row reads or writes no bytes, and a page the server cut
    // short goes on after the functions it read, not after the limit.
    [Fact]
    public async Task A_row_shows_a_signed_offset_and_a_page_cut_short_goes_on_after_what_it_read()
    {
        await using var server = await FakeServer.StartAsync<FieldAccessFake>();

        var reply = await GraphTools.FieldAccessOf(server.Client, Stamp, "-8", null, ["0x1000"], 1, 3, 100, Ct);

        var rows = ToolReply.Items(reply);
        Assert.Equal(["0x1c", "-0x8"], rows.Select(r => ToolReply.Field(r, "offset")));
        Assert.Equal([4, null], rows.Select(r => ToolReply.Field(r, "size")));
        Assert.Equal(["read", "address"], rows.Select(r => ToolReply.Field(r, "kind")));
        Assert.Equal([null, true], rows.Select(r => ToolReply.Field(r, "indexed")));
        Assert.Equal([null, true], rows.Select(r => ToolReply.Field(r, "base_may_have_changed")));
        Assert.Equal(["00001008"], (IEnumerable<string>)ToolReply.Field(rows[0], "merged_with")!);
        Assert.Null(ToolReply.Field(rows[1], "merged_with"));
        Assert.Equal([null, true], rows.Select(r => ToolReply.Field(r, "wider_than_instruction")));
        Assert.Null(ToolReply.Field(rows[1], "base"));
        Assert.Equal(-8, FieldAccessFake.Last!.FieldOffset);
        Assert.Equal(["00001000"], FieldAccessFake.Last.Addresses);
        Assert.Equal(5, ToolReply.Field(reply, "next_offset"));
        Assert.Contains("stopped after 2 functions", (string)ToolReply.Field(reply, "notice")!, StringComparison.Ordinal);
        var failure = Assert.Single((IEnumerable<object>)ToolReply.Field(reply, "failures")!);
        Assert.Equal("the function did not decompile: timeout", ToolReply.Field(failure, "error"));
    }
}

internal sealed class FieldAccessFake : ProtoSvc.GhidraSharpServiceBase
{
    public static FieldAccessRequest? Last { get; private set; }

    public override Task<FunctionDetailReply> GetFunction(FunctionRequest request, ServerCallContext context) =>
        Task.FromResult(new FunctionDetailReply
        {
            Success = true,
            Function = new Protocol.FunctionDetail { Name = "reader", EntryAddress = "00001000" },
        });

    public override Task<FieldAccessReply> FieldAccess(FieldAccessRequest request, ServerCallContext context)
    {
        Last = request;
        return Task.FromResult(new FieldAccessReply
        {
            Success = true,
            Total = 9,
            FunctionsRead = 2,
            StoppedBy = "rows",
            Accesses =
            {
                new FieldAccessRow
                {
                    Address = "00001004", FunctionEntry = "00001000", FunctionName = "reader", Kind = "read", Base = "ECX",
                    Variable = "param_1", Offset = 0x1c, Size = 4, MergedWith = { "00001008" },
                },
                new FieldAccessRow
                {
                    Address = "00001010", FunctionEntry = "00001000", FunctionName = "reader", Kind = "address",
                    Variable = "piVar1", Offset = -8, Indexed = true, BaseMayHaveChanged = true, WiderThanInstruction = true,
                },
            },
            Failures = { new Protocol.FieldAccessFailure { FunctionEntry = "00002000", FunctionName = "broken", Error = "the function did not decompile: timeout" } },
        });
    }
}

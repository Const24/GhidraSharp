using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Protocol;
using Grpc.Core;
using ProtoSvc = Const24.GhidraSharp.Protocol.GhidraSharpService;

namespace Const24.GhidraSharp.Tests.Contract;

/// <summary><c>call_arguments</c> and the <c>inputs</c> of a decompile: what a call passes, and what a function reads at entry.</summary>
public sealed class CallArgumentsToolsTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static readonly ProgramStamp Stamp = new("x86:LE:32:default", "windows");

    // A zero passed is as much a constant as any other number, and a test of the text for being empty would drop it.
    [Fact]
    public async Task A_constant_of_zero_is_a_constant_and_a_value_that_is_none_is_null()
    {
        await using var server = await FakeServer.StartAsync<CallSitesFake>();

        var read = await server.Client.GetCallArgumentsAsync("00001040", ct: Ct);
        var reply = await GraphTools.CallArgumentsOf(server.Client, Stamp, "0x1040", 0, 0, Ct);

        var arguments = read.Sites[0].Arguments;
        Assert.Equal([0x404000UL, 0UL, null], arguments.Select(a => a.Constant));
        var shown = ((System.Collections.IEnumerable)ToolReply.Field(ToolReply.Items(reply)[0], "arguments")!).Cast<object>().ToList();
        Assert.Equal(["0x404000", "0x0", null], shown.Select(a => ToolReply.Field(a, "constant")));
        Assert.Equal("iVar1", ToolReply.Field(shown[2], "variable"));
        Assert.Equal("s_hello_00404000", ToolReply.Field(shown[0], "target_name"));
    }

    // The server stops starting decompiles when a page has taken long enough, so a page can be shorter than asked with
    // more to come, and the next page has to start after the last site returned, not after the limit.
    [Fact]
    public async Task A_page_the_server_cut_short_goes_on_from_its_last_site()
    {
        await using var server = await FakeServer.StartAsync<CallSitesFake>();

        var reply = await GraphTools.CallArgumentsOf(server.Client, Stamp, "0x1040", 0, 25, Ct);

        Assert.Equal(CallSitesFake.Total, ToolReply.Field(reply, "total"));
        Assert.Equal(true, ToolReply.Field(reply, "has_more"));
        Assert.Equal(2, ToolReply.Field(reply, "next_offset"));
        Assert.Contains("stopped this page after 2 call sites", (string)ToolReply.Field(reply, "notice")!, StringComparison.Ordinal);
    }

    // Without a recorded parameter the decompiler guesses each call's arguments, and passed a function of two one of
    // them on a real image, so the reply has to say so where the program records none.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_function_with_no_recorded_parameters_says_its_arguments_are_guessed(bool recorded)
    {
        await using var server = recorded ? await FakeServer.StartAsync<ReferredOnlyFake>() : await FakeServer.StartAsync<CallSitesFake>();

        var reply = await GraphTools.CallArgumentsOf(server.Client, Stamp, "0x1040", 0, 0, Ct);

        Assert.Equal(recorded ? null : GraphTools.NoRecordedParameters, ToolReply.Field(reply, "signature_note"));
    }

    // An import is called through its slot, so its own address has no call on record and the reply would read as unused.
    [Fact]
    public async Task A_function_only_referred_to_says_where_its_calls_are()
    {
        await using var server = await FakeServer.StartAsync<ReferredOnlyFake>();

        var reply = await GraphTools.CallArgumentsOf(server.Client, Stamp, "0x1040", 0, 0, Ct);

        Assert.Empty(ToolReply.Items(reply));
        Assert.Equal(1, ToolReply.Field(reply, "other_references"));
        Assert.Contains("xrefs with direction 'to'", (string)ToolReply.Field(reply, "notice")!, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Decompile_names_what_the_function_reads_at_entry()
    {
        await using var server = await FakeServer.StartAsync<CallSitesFake>();

        var reply = await CodeTools.DecompileOf(server.Client, Stamp, "0x1040", 0, Ct);

        Assert.Equal(CallSitesFake.Inputs, (IEnumerable<string>)ToolReply.Field(reply, "inputs")!);
    }

    [Fact]
    public async Task Function_full_names_what_the_function_reads_at_entry()
    {
        await using var server = await FakeServer.StartAsync<CallSitesFake>();

        var reply = await CodeTools.FunctionOf(server.Client, Stamp, "0x1040", full: true, offset: 0, decompile: true, Ct);

        Assert.Equal(CallSitesFake.Inputs, (IEnumerable<string>)ToolReply.Field(reply, "inputs")!);
    }

    [Fact]
    public async Task Decompile_from_an_address_names_what_the_code_reads_at_entry()
    {
        await using var server = await FakeServer.StartAsync<CallSitesFake>();

        var reply = await CodeTools.DecompileFromAddressOf(server.Client, Stamp, "00001040", 0, Ct);

        Assert.Equal(CallSitesFake.Inputs, (IEnumerable<string>)ToolReply.Field(reply, "inputs")!);
    }
}

// Two call sites of five: the server's time for the page ran out after the second.
internal sealed class CallSitesFake : ProtoSvc.GhidraSharpServiceBase
{
    public const int Total = 5;
    public static readonly string[] Inputs = ["ECX:4", "Stack[0x4]:4"];

    public override Task<FunctionDetailReply> GetFunction(FunctionRequest request, ServerCallContext context) =>
        Task.FromResult(new FunctionDetailReply
        {
            Success = true,
            Function = new Protocol.FunctionDetail { Name = "log", EntryAddress = "00001040", Size = 8 },
        });

    public override Task<FlowGapsReply> GetFlowGaps(FlowGapsRequest request, ServerCallContext context) =>
        Task.FromResult(new FlowGapsReply { Success = true });

    public override Task<DecompileReply> DecompileFunction(DecompileRequest request, ServerCallContext context) =>
        Task.FromResult(new DecompileReply
        {
            Success = true,
            CCode = "int log(void) { }\n",
            Signature = "int log(void)",
            EntryAddress = "00001040",
            Inputs = { Inputs },
        });

    public override Task<CallArgumentsReply> CallArguments(CallArgumentsRequest request, ServerCallContext context) =>
        Task.FromResult(new CallArgumentsReply
        {
            Success = true,
            FunctionEntry = "00001040",
            Total = Total,
            Sites =
            {
                new Protocol.CallSite
                {
                    Address = "00001008",
                    CallerEntry = "00001000",
                    CallerName = "caller",
                    Arguments =
                    {
                        new Protocol.CallArgument { Index = 0, DataType = "char *", Constant = "404000", TargetName = "s_hello_00404000" },
                        new Protocol.CallArgument { Index = 1, DataType = "int", Constant = "0" },
                        new Protocol.CallArgument { Index = 2, DataType = "int", Variable = "iVar1" },
                    },
                },
                new Protocol.CallSite { Address = "00002004", Error = "no function holds this call" },
            },
        });
}

internal sealed class ReferredOnlyFake : ProtoSvc.GhidraSharpServiceBase
{
    public override Task<FunctionDetailReply> GetFunction(FunctionRequest request, ServerCallContext context) =>
        Task.FromResult(new FunctionDetailReply
        {
            Success = true,
            Function = new Protocol.FunctionDetail
            {
                Name = "imported",
                EntryAddress = "00001040",
                Parameters = { new Protocol.Variable { Name = "text", DataType = "char *", Storage = "Stack[0x4]:4" } },
            },
        });

    public override Task<CallArgumentsReply> CallArguments(CallArgumentsRequest request, ServerCallContext context) =>
        Task.FromResult(new CallArgumentsReply { Success = true, FunctionEntry = "00001040", OtherReferences = 1 });
}

using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Protocol;
using Grpc.Core;
using ModelContextProtocol;
using ProtoSvc = Const24.GhidraSharp.Protocol.GhidraSharpService;

namespace Const24.GhidraSharp.Tests.Contract;

/// <summary><c>function</c> over the real client and a fake server: what a caller sees of each outcome.</summary>
public sealed class CodeToolsTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Full_detail_reports_a_failed_decompile_and_does_not_show_it_as_empty_text()
    {
        await using var server = await FakeServer.StartAsync<FailedDecompileFake>();

        var reply = await CodeTools.FunctionOf(server.Client, "0x1000", full: true, offset: 0, Ct);

        Assert.Equal(FailedDecompileFake.Reason, ToolReply.Field(reply, "decompile_error"));
        Assert.Null(ToolReply.Field(reply, "decompilation"));
        // One failed facet does not cost the caller the others.
        Assert.Equal("int fn(int p)", ToolReply.Field(reply, "signature"));
        Assert.Equal(["caller_a"], (IEnumerable<string>)ToolReply.Field(reply, "callers")!);
    }

    [Fact]
    public async Task Full_detail_returns_the_code_and_no_error_when_the_decompile_works()
    {
        await using var server = await FakeServer.StartAsync<HappyFake>();

        var reply = await CodeTools.FunctionOf(server.Client, "0x1000", full: true, offset: 0, Ct);

        Assert.Null(ToolReply.Field(reply, "decompile_error"));
        var code = Assert.IsType<TextBlock>(ToolReply.Field(reply, "decompilation"));
        Assert.Contains("void fn", code.Text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Full_detail_decompiles_the_function_it_resolved_and_not_the_first_of_that_name()
    {
        await using var server = await FakeServer.StartAsync<SharedNameFake>();

        var reply = await CodeTools.FunctionOf(server.Client, "0x2000", full: true, offset: 0, Ct);

        Assert.Equal(SharedNameFake.SecondEntry, ToolReply.Field(reply, "entry"));
        var code = Assert.IsType<TextBlock>(ToolReply.Field(reply, "decompilation"));
        Assert.Equal(SharedNameFake.SecondCode, code.Text);
    }

    [Theory]
    [InlineData("fulll")]
    [InlineData("brief")]
    [InlineData("")]
    [InlineData(null)]
    public async Task An_unknown_detail_is_refused_before_any_session_is_touched(string? detail)
    {
        // A null manager: reaching it would be a NullReferenceException, not this refusal. A typo must not
        // pay for bringing a suspended program back.
        var refused = await Assert.ThrowsAsync<McpException>(
            () => CodeTools.Function(null!, "prog_1", "main", detail!, ct: Ct));

        Assert.Contains("summary", refused.Message, StringComparison.Ordinal);
        Assert.Contains("full", refused.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("full", true)]
    [InlineData("FULL", true)]
    [InlineData("summary", false)]
    [InlineData("Summary", false)]
    public void Both_details_are_read_in_any_case(string detail, bool full) =>
        Assert.Equal(full, CodeTools.ParseDetail(detail));

    [Fact]
    public async Task Summary_carries_only_the_prototype()
    {
        // No decompile fake here: this one answers UNIMPLEMENTED, so a summary that decompiled would throw.
        await using var server = await FakeServer.StartAsync<SharedNameFake.NoDecompile>();

        var reply = await CodeTools.FunctionOf(server.Client, "0x2000", full: false, offset: 0, Ct);

        Assert.Equal("dup", ToolReply.Field(reply, "name"));
        Assert.Null(reply.GetType().GetProperty("decompilation"));
    }

    [Fact]
    public async Task An_empty_callers_list_says_what_it_did_not_look_at()
    {
        await using var server = await FakeServer.StartAsync<SharedNameFake>();

        var reply = await CodeTools.FunctionOf(server.Client, "0x2000", full: true, offset: 0, Ct);

        Assert.Empty((IEnumerable<string>)ToolReply.Field(reply, "callers")!);
        Assert.Contains("xrefs", (string)ToolReply.Field(reply, "callers_scope")!, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_listed_caller_needs_no_caveat()
    {
        await using var server = await FakeServer.StartAsync<HappyFake>();

        var reply = await CodeTools.FunctionOf(server.Client, "0x1000", full: true, offset: 0, Ct);

        Assert.Equal(["caller_a"], (IEnumerable<string>)ToolReply.Field(reply, "callers")!);
        Assert.Null(ToolReply.Field(reply, "callers_scope"));
    }
}

/// <summary>A function whose decompile comes back as a failure, the way the engine reports one: returned, not thrown.</summary>
internal sealed class FailedDecompileFake : ProtoSvc.GhidraSharpServiceBase
{
    public const string Reason = "decompiler gave up on this one";

    public override Task<FunctionDetailReply> GetFunction(FunctionRequest request, ServerCallContext context) =>
        Task.FromResult(new FunctionDetailReply
        {
            Success = true,
            Function = new Protocol.FunctionDetail
            {
                Name = "fn",
                EntryAddress = "00001000",
                Signature = "int fn(int p)",
                ReturnType = "int",
                Callers = { "caller_a" },
            },
        });

    public override Task<DecompileReply> DecompileFunction(DecompileRequest request, ServerCallContext context) =>
        Task.FromResult(new DecompileReply { Success = false, Error = Reason, EntryAddress = "00001000" });
}

/// <summary>
/// Two functions named "dup", as two in different namespaces can be. Asked by name, the engine answers
/// with the first in address order; the one under test is the second, with no callers.
/// </summary>
internal sealed class SharedNameFake : ProtoSvc.GhidraSharpServiceBase
{
    public const string SecondEntry = "00002000";
    public const string SecondCode = "int second(void) { return 2; }\n";

    public override Task<FunctionDetailReply> GetFunction(FunctionRequest request, ServerCallContext context) =>
        Task.FromResult(Second());

    public override Task<DecompileReply> DecompileFunction(DecompileRequest request, ServerCallContext context) =>
        Task.FromResult(request.Address == SecondEntry
            ? new DecompileReply { Success = true, CCode = SecondCode, EntryAddress = SecondEntry }
            : new DecompileReply { Success = true, CCode = "int first(void) { return 1; }\n", EntryAddress = "00001000" });

    private static FunctionDetailReply Second() => new()
    {
        Success = true,
        Function = new Protocol.FunctionDetail { Name = "dup", EntryAddress = SecondEntry, Signature = "int dup(void)" },
    };

    internal sealed class NoDecompile : ProtoSvc.GhidraSharpServiceBase
    {
        public override Task<FunctionDetailReply> GetFunction(FunctionRequest request, ServerCallContext context) =>
            Task.FromResult(Second());
    }
}

using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Protocol;
using Grpc.Core;
using ProtoSvc = Const24.GhidraSharp.Protocol.GhidraSharpService;

namespace Const24.GhidraSharp.Tests.Contract;

/// <summary><c>run_script</c>'s failure over the real client and a fake server: what the caller of a read-only program is told.</summary>
public sealed class ScriptFailureTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_script_that_threw_after_it_started_on_a_read_only_program_is_told_its_changes_will_not_be_saved()
    {
        // What it did before it threw stays in the program, and a bare failure let the caller take that for kept.
        await using var server = await FakeServer.StartAsync<ThrewAfterAChangeFake>();
        var threw = await Assert.ThrowsAsync<GhidraScriptFailedException>(() => server.Client.RunScriptAsync("threw.java", ct: Ct));
        var neverStarted = await Assert.ThrowsAsync<GhidraScriptFailedException>(
            () => server.Client.RunScriptAsync(ThrewAfterAChangeFake.NeverStarted, ct: Ct));

        var told = ScriptTools.ReadOnlyFailure(threw, writable: false);

        Assert.Contains(ThrewAfterAChangeFake.Error, told?.Message ?? "", StringComparison.Ordinal);
        Assert.Contains("will not be saved", told?.Message ?? "", StringComparison.Ordinal);
        Assert.Null(ScriptTools.ReadOnlyFailure(threw, writable: true));
        Assert.Null(ScriptTools.ReadOnlyFailure(neverStarted, writable: false));
    }
}

/// <summary>A script that made a label and then threw, as the engine reports it: a failure carrying what it did.</summary>
internal sealed class ThrewAfterAChangeFake : ProtoSvc.GhidraSharpServiceBase
{
    public const string Error = "RuntimeException: after the change";
    public const string NeverStarted = "does_not_compile.java";

    public override Task<RunScriptReply> RunScript(RunScriptRequest request, ServerCallContext context) =>
        Task.FromResult(request.ScriptPath == NeverStarted
            ? new RunScriptReply { Success = false, Error = "the script does not compile" }
            : new RunScriptReply
            {
                Success = false,
                Error = Error,
                Effects = new Protocol.ScriptEffects { Counts = { ["label"] = 1 }, Complete = true },
            });
}

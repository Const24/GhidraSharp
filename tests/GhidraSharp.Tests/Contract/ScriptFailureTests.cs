using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Protocol;
using Grpc.Core;
using ProtoSvc = Const24.GhidraSharp.Protocol.GhidraSharpService;

namespace Const24.GhidraSharp.Tests.Contract;

/// <summary><c>run_script</c>'s failure over the real client and a fake server: what its caller is told.</summary>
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

        var told = ScriptTools.Failure(threw, writable: false, "", Folder).Message;

        Assert.Contains(ThrewAfterAChangeFake.Error, told, StringComparison.Ordinal);
        Assert.Contains("will not be saved", told, StringComparison.Ordinal);
        Assert.DoesNotContain("will not be saved", ScriptTools.Failure(threw, writable: true, "", Folder).Message, StringComparison.Ordinal);
        Assert.DoesNotContain("will not be saved", ScriptTools.Failure(neverStarted, writable: false, "", Folder).Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_script_that_threw_is_told_where_it_threw_and_what_it_printed_first()
    {
        // The failure was the throw's one line, though what it printed is often the one clue to how far it got.
        await using var server = await FakeServer.StartAsync<ThrewAfterAChangeFake>();
        var threw = await Assert.ThrowsAsync<GhidraScriptFailedException>(() => server.Client.RunScriptAsync("threw.java", ct: Ct));

        var told = ScriptTools.Failure(threw, writable: true, "", Folder).Message;

        Assert.Equal(ThrewAfterAChangeFake.Printed, threw.Stdout);
        Assert.Equal(ThrewAfterAChangeFake.Stack, threw.ScriptStack);
        Assert.Contains("Threw.helper(Threw.java:7)", told, StringComparison.Ordinal);
        Assert.Contains("It printed before it failed:\n" + ThrewAfterAChangeFake.Printed, told, StringComparison.Ordinal);
        Assert.Contains("On standard error:\nwarned first", told, StringComparison.Ordinal);
    }

    private static string Folder => Path.Combine(Path.GetTempPath(), "ghs_script_failure_tests");
}

/// <summary>A script that made a label and then threw, as the engine reports it: a failure carrying what it did.</summary>
internal sealed class ThrewAfterAChangeFake : ProtoSvc.GhidraSharpServiceBase
{
    public const string Error = "RuntimeException: after the change";
    public const string NeverStarted = "does_not_compile.java";
    public const string Printed = "got as far as the second table";
    public const string Stack = "\tat Threw.helper(Threw.java:7)\n\tat Threw.run(Threw.java:3)";

    public override Task<RunScriptReply> RunScript(RunScriptRequest request, ServerCallContext context) =>
        Task.FromResult(request.ScriptPath == NeverStarted
            ? new RunScriptReply { Success = false, Error = "the script does not compile" }
            : new RunScriptReply
            {
                Success = false,
                Error = Error,
                Stdout = Printed,
                Stderr = "warned first",
                Stack = Stack,
                Effects = new Protocol.ScriptEffects { Counts = { ["label"] = 1 }, Complete = true },
            });
}

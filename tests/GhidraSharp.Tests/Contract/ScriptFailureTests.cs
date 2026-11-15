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

    // Frames that alternate do not fold into a count, and a deep recursion's stack alone went past what the host shows.
    [Fact]
    public void A_failure_with_a_long_stack_and_long_output_stays_under_the_hosts_ceiling()
    {
        var stack = string.Concat(Enumerable.Range(0, 2000).Select(i => $"    at Deep.{(i % 2 == 0 ? "ping" : "pong")}(Deep.java:{7 + (i % 2)})\n"));
        var printed = string.Concat(Enumerable.Range(0, 5000).Select(i => $"row {i} of what it printed\n"));
        var failed = new GhidraScriptFailedException("RunScript failed: java.lang.StackOverflowError", effects: null, printed, "", stack);

        var told = ScriptTools.Failure(failed, writable: true, "", Folder).Message;

        Assert.InRange(told.Length, 1, Const24.GhidraSharp.Mcp.Payload.Truncate.SoftCapChars);
        Assert.Contains("Deep.ping(Deep.java:7)", told, StringComparison.Ordinal);
        Assert.Contains($"of the stack's {stack.Length} characters", told, StringComparison.Ordinal);
        Assert.Contains("row 0 of what it printed", told, StringComparison.Ordinal);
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

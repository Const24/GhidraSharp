using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>
/// What <c>define_function</c> answers and counts once the engine has answered. No input reaches <c>not_a_function</c> on
/// real Ghidra (D113), so the answer is built here from the outcome the engine would give.
/// </summary>
public sealed class NotAFunctionTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static ProgramSession Session() => new()
    {
        ProgramId = "prog_test",
        Sha256 = "00",
        SourcePath = "",
        GprPath = "",
        ProgramName = "",
        Functions = 0,
        Writable = true,
    };

    [Fact]
    public async Task The_code_decoded_before_not_a_function_counts_as_unsaved_and_the_reply_says_nothing_replays_it()
    {
        // The code stayed in the program while the session said it held no unsaved change, so a close went through
        // without force and a suspension could drop it, and only the tool's description said no line holds it.
        using var journal = new MarkupJournal(Directory.CreateTempSubdirectory("ghs_not_a_function_").FullName);
        var session = Session();

        var reply = await AnnotationTools.AnswerDefineFunctionAsync(
            session, journal, new DefineFunctionOutcome { Refusal = "not_a_function", Reason = "Unable to create function at 1000", Body = [] }, AnnotationTools.LineDetails.None, given: null, Ct);

        Assert.Equal(false, ToolReply.Field(reply, "defined"));
        Assert.True(session.IsDirty);
        var notice = (string?)ToolReply.Field(reply, "notice");
        Assert.NotNull(notice);
        Assert.Contains("stays in the program", notice, StringComparison.Ordinal);
        Assert.Contains("replay_markup will not put it back", notice, StringComparison.Ordinal);
        Assert.Empty(await journal.ReadAsync(session.Sha256, Ct));
    }

    // A stub is made with a function of what it jumps to, and the journal takes a line for each: the notice says which it
    // did not take.
    [Fact]
    public async Task A_journal_that_refuses_the_lines_of_a_stub_has_the_function_made_with_it_named_in_the_notice()
    {
        using var journal = new MarkupJournal(Directory.CreateTempSubdirectory("ghs_refused_lines_").FullName) { RefuseLine = _ => new IOException("the disk is full") };

        var reply = await AnnotationTools.AnswerDefineFunctionAsync(
            Session(),
            journal,
            new DefineFunctionOutcome
            {
                Entry = "00002030",
                Name = "thunk_FUN_00002040",
                Body = [new AddressRange { Start = "00002030", End = "00002033" }],
                AlsoMade = [new MadeFunction { Entry = "00002040", Name = "FUN_00002040" }],
            },
            AnnotationTools.LineDetails.None with { StubTargets = new Dictionary<string, string> { ["00002030"] = "00002040" } },
            given: null,
            Ct);

        Assert.Equal(true, ToolReply.Field(reply, "defined"));
        Assert.Equal(
            "The journal did not take its line (the disk is full). The edit is in the program, but markup_history will not list it and " +
            "replay_markup will not put it back. The journal did not take the line of the function at 00002040 (the disk is full). The edit " +
            "is in the program, but markup_history will not list it and replay_markup will not put it back.",
            ToolReply.Field(reply, "notice"));
    }

    [Fact]
    public async Task A_refusal_given_before_decoding_leaves_nothing_to_count_or_say()
    {
        using var journal = new MarkupJournal(Directory.CreateTempSubdirectory("ghs_refused_define_").FullName);
        var session = Session();

        var reply = await AnnotationTools.AnswerDefineFunctionAsync(
            session, journal, new DefineFunctionOutcome { Refusal = "conflict", Reason = "runs over code", Body = [] }, AnnotationTools.LineDetails.None, given: null, Ct);

        Assert.False(session.IsDirty);
        Assert.Null(ToolReply.Field(reply, "notice"));
        Assert.Empty(await journal.ReadAsync(session.Sha256, Ct));
    }
}

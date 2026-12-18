using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Tools;
using ModelContextProtocol;
using static Const24.GhidraSharp.Tests.Integration.JournalBench;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// A caller that leaves, and a forced close, while a write or a save waits behind a script: what each
/// call ends with, and what the journal says of it.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class JournalCancellationTests
{
    // The script ran, and what it changed has had no save: a forced close discards it for every caller, and says so.
    private const string ScriptRunDiscarded = "closed, discarding 1 script run with no save after them, for every caller of this program";

    [Fact]
    public async Task A_caller_leaving_a_script_is_recorded_as_that_because_the_script_goes_on()
    {
        // The JVM has no way to stop it, so calling this "canceled" says a thing that is not so: the
        // script below writes to the program after the line claiming it had ended.
        var options = ToolBench.RealEngine();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_left_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Sessions(root, "store", options, journal);

        var opened = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, languageId: Sh2, baseAddress: Base, ct: ct);
        var id = (string)Field(opened, "program_id")!;
        var sha = (string)Field(opened, "sha")!;

        var running = Path.Combine(root, "running").Replace('\\', '/');
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var script = ScriptTools.RunScript(
            sessions,
            journal,
            id,
            inlineText: $"new java.io.File(\"{running}\").createNewFile(); Thread.sleep(2000); setPlateComment(toAddr(0x1000L), \"after the caller left\");",
            ct: cancel.Token);
        while (!File.Exists(running))
        {
            await Task.Delay(10, ct);
        }
        cancel.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => script);

        var lines = await journal.ReadAsync(sha, ct);
        Assert.Equal("run_script", lines[^2].Kind);
        Assert.Equal("caller_left", lines[^1].Detail("outcome"));

        using var lease = await sessions.LeaseAsync(id, ct);
        Assert.Equal("after the caller left", (await lease.Session.Client.GetCommentsAsync("1000", ct)).Plate);
    }

    [Fact]
    public async Task An_edit_already_sent_when_its_caller_left_still_gets_its_line()
    {
        // Sent, an edit waits on the engine lock and lands whether or not anyone still waits, so its line and
        // the session's dirty flag cannot depend on the caller staying.
        var options = ToolBench.RealEngine();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_cancel_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Sessions(root, "store", options, journal);

        var opened = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, languageId: Sh2, baseAddress: Base, ct: ct);
        var id = (string)Field(opened, "program_id")!;
        var sha = (string)Field(opened, "sha")!;
        var session = sessions.OpenSessions().Single();

        async Task ArriveAndLeaveAsync(string kind, Func<CancellationToken, Task> write)
        {
            // Held from outside the tools, as a long read holds it: nothing here queues in this server.
            var holding = await HoldTheEngineAsync(session, root, ct);
            using var cancel = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var sent = write(cancel.Token);
            await Task.Delay(300, ct);
            await cancel.CancelAsync();

            await holding;
            await sent;
            Assert.Equal(kind, (await journal.ReadAsync(sha, ct))[^1].Kind);
        }

        await ArriveAndLeaveAsync("comment", c => AnnotationTools.Comment(sessions, journal, id, "1000", "sent comment", "Plate", c));
        Assert.True(session.IsDirty);
        await ArriveAndLeaveAsync("bookmark", c => AnnotationTools.Bookmark(sessions, journal, id, "1002", "sent bookmark", "sent", c));
        await ArriveAndLeaveAsync("set_type", c => AnnotationTools.SetType(sessions, journal, id, "1100", "int", c));
        await ArriveAndLeaveAsync("rename", c => AnnotationTools.Rename(sessions, journal, id, "0x1000", "sent_name", c));
        await ArriveAndLeaveAsync("save", c => AnnotationTools.SaveProgram(sessions, journal, id, c));
        Assert.False(session.IsDirty);

        using var lease = await sessions.LeaseAsync(id, ct);
        Assert.Equal("sent comment", (await lease.Session.Client.GetCommentsAsync("1000", ct)).Plate);
    }

    [Fact]
    public async Task A_write_canceled_while_it_waits_behind_a_script_gives_up_its_place()
    {
        // Nothing stops a script, so a write sent to the engine behind one that never ends could never
        // come back: its caller's cancel did nothing, and neither could anything else.
        var options = ToolBench.RealEngine();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_giveup_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Sessions(root, "store", options, journal);

        var opened = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, languageId: Sh2, baseAddress: Base, ct: ct);
        var id = (string)Field(opened, "program_id")!;
        var sha = (string)Field(opened, "sha")!;

        var holding = Path.Combine(root, "holding").Replace('\\', '/');
        var script = ScriptTools.RunScript(
            sessions, journal, id, inlineText: $"new java.io.File(\"{holding}\").createNewFile(); Thread.sleep(3000);", ct: ct);
        await WaitForFileAsync(holding, ct);

        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var queued = new Task[]
        {
            AnnotationTools.Comment(sessions, journal, id, "1000", "queued comment", "Plate", cancel.Token),
            AnnotationTools.Bookmark(sessions, journal, id, "1002", "queued bookmark", "queued", cancel.Token),
            AnnotationTools.SetType(sessions, journal, id, "1100", "int", cancel.Token),
            AnnotationTools.Rename(sessions, journal, id, "0x1000", "queued_name", cancel.Token),
            AnnotationTools.SaveProgram(sessions, journal, id, cancel.Token),
            ScriptTools.RunScript(sessions, journal, id, inlineText: "println(\"queued script\");", ct: cancel.Token),
        };
        await Task.Delay(500, ct);
        await cancel.CancelAsync();

        // Back at once, with the script still running.
        foreach (var write in queued)
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => write);
        }
        Assert.False(script.IsCompleted, "the writes came back only because the script had ended");
        await script;

        // None of it happened, and none of it is on record as if it had.
        Assert.Equal(["import", "writable_open", "run_script", "script_result"], (await journal.ReadAsync(sha, ct)).Select(l => l.Kind));
        using var lease = await sessions.LeaseAsync(id, ct);
        Assert.True(string.IsNullOrEmpty((await lease.Session.Client.GetCommentsAsync("1000", ct)).Plate));
        Assert.Empty(await lease.Session.Client.ListSymbolsAsync(exactName: "queued_name", ct: ct));
    }

    [Fact]
    public async Task A_forced_close_ends_a_write_whose_caller_still_waits_behind_a_script()
    {
        var options = ToolBench.RealEngine();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_forced_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Sessions(root, "store", options, journal);

        var opened = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, languageId: Sh2, baseAddress: Base, ct: ct);
        var id = (string)Field(opened, "program_id")!;
        var sha = (string)Field(opened, "sha")!;

        var holding = Path.Combine(root, "holding").Replace('\\', '/');
        using var leave = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var script = ScriptTools.RunScript(
            sessions, journal, id, inlineText: $"new java.io.File(\"{holding}\").createNewFile(); while (true) Thread.sleep(100);", ct: leave.Token);
        await WaitForFileAsync(holding, ct);

        var comment = AnnotationTools.Comment(sessions, journal, id, "1000", "queued comment", "Plate", ct);
        await Task.Delay(300, ct);

        // A caller still waiting on the script itself is another matter: that call has reached the engine.
        var refused = await Assert.ThrowsAsync<McpException>(() => ProgramTools.CloseProgram(sessions, id, force: true, ct: ct));
        Assert.Contains("busy", refused.Message, StringComparison.Ordinal);

        await leave.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => script);
        Assert.Equal(ScriptRunDiscarded, await ProgramTools.CloseProgram(sessions, id, force: true, ct: ct));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => comment);
        Assert.DoesNotContain(await journal.ReadAsync(sha, ct), l => l.Kind == "comment");
    }

    [Fact]
    public async Task A_forced_close_does_not_cut_off_a_save_whose_caller_still_waits()
    {
        // The engine would do the save anyway, so a close let through here leaves a project holding what its
        // journal says it does not. The hold makes "a save already in the engine's queue" last long enough to ask.
        var options = ToolBench.RealEngine();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_forced_save_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Sessions(root, "store", options, journal);

        var opened = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, languageId: Sh2, baseAddress: Base, ct: ct);
        var id = (string)Field(opened, "program_id")!;
        var sha = (string)Field(opened, "sha")!;
        await AnnotationTools.Comment(sessions, journal, id, "1000", "kept", "Plate", ct);

        var lease = await sessions.LeaseAsync(id, ct);
        var holding = await HoldTheEngineAsync(lease.Session, root, ct, holdMilliseconds: 3000);
        var save = AnnotationTools.SaveProgram(sessions, journal, id, ct);
        await WaitForLineAsync(journal, sha, MarkupEntry.SaveAttemptKind, ct);
        lease.Dispose();

        var refused = await Assert.ThrowsAsync<McpException>(() => ProgramTools.CloseProgram(sessions, id, force: true, ct: ct));
        Assert.Contains("busy", refused.Message, StringComparison.Ordinal);

        Assert.Equal("saved", await save);
        await holding;
        Assert.Equal(MarkupEntry.SaveKind, (await journal.ReadAsync(sha, ct))[^1].Kind);
    }

    [Fact]
    public async Task A_forced_close_ends_a_save_its_caller_left_behind_a_call_that_never_ends()
    {
        // The way out D42 kept: with no caller to tell, a save queued on a stuck engine holds nothing up.
        var options = ToolBench.RealEngine();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_forced_left_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Sessions(root, "store", options, journal);

        var opened = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, languageId: Sh2, baseAddress: Base, ct: ct);
        var id = (string)Field(opened, "program_id")!;
        var sha = (string)Field(opened, "sha")!;
        await AnnotationTools.Comment(sessions, journal, id, "1000", "kept", "Plate", ct);

        var lease = await sessions.LeaseAsync(id, ct);
        using var hold = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var holding = await HoldTheEngineAsync(lease.Session, root, hold.Token, holdMilliseconds: 600_000);
        using var leave = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var save = AnnotationTools.SaveProgram(sessions, journal, id, leave.Token);
        await WaitForLineAsync(journal, sha, MarkupEntry.SaveAttemptKind, ct);
        lease.Dispose();

        await leave.CancelAsync();
        await ProgramTools.CloseProgram(sessions, id, force: true, ct: ct);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => save);
        await hold.CancelAsync();
        await Assert.ThrowsAnyAsync<Exception>(() => holding);
        Assert.Equal(MarkupEntry.SaveAttemptKind, (await journal.ReadAsync(sha, ct))[^1].Kind);
    }

    [Fact]
    public async Task A_forced_close_ends_a_rename_still_waiting_behind_a_script()
    {
        // A bare target goes through reads first, and those queue on the engine like the write itself.
        var options = ToolBench.RealEngine();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_forced_rename_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Sessions(root, "store", options, journal);

        var opened = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, languageId: Sh2, baseAddress: Base, ct: ct);
        var id = (string)Field(opened, "program_id")!;

        var holding = Path.Combine(root, "holding").Replace('\\', '/');
        using var leave = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var script = ScriptTools.RunScript(
            sessions, journal, id, inlineText: $"new java.io.File(\"{holding}\").createNewFile(); while (true) Thread.sleep(100);", ct: leave.Token);
        await WaitForFileAsync(holding, ct);
        await leave.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => script);

        var rename = AnnotationTools.Rename(sessions, journal, id, "1000", "queued", ct);
        await Task.Delay(300, ct);

        Assert.Equal(ScriptRunDiscarded, await ProgramTools.CloseProgram(sessions, id, force: true, ct: ct));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => rename);
    }

    [Fact]
    public async Task A_write_behind_a_script_its_caller_left_waits_for_the_script_to_really_end()
    {
        // The caller has gone and the script has not, so the write still goes behind it. Sent now it would
        // sit where no cancel reaches, which is how the wedge came about.
        var options = ToolBench.RealEngine();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_behind_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Sessions(root, "store", options, journal);

        var opened = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, languageId: Sh2, baseAddress: Base, ct: ct);
        var id = (string)Field(opened, "program_id")!;
        var sha = (string)Field(opened, "sha")!;

        var holding = Path.Combine(root, "holding").Replace('\\', '/');
        using var leave = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var script = ScriptTools.RunScript(
            sessions, journal, id, inlineText: $"new java.io.File(\"{holding}\").createNewFile(); Thread.sleep(2000);", ct: leave.Token);
        await WaitForFileAsync(holding, ct);
        await leave.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => script);

        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var given = AnnotationTools.Comment(sessions, journal, id, "1000", "canceled behind it", "Plate", cancel.Token);
        var comment = AnnotationTools.Comment(sessions, journal, id, "1002", "after the script", "Plate", ct);
        await Task.Delay(300, ct);
        await cancel.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => given);
        Assert.False(comment.IsCompleted, "the write did not wait for the script");
        await comment;

        Assert.Equal(
            ["import", "writable_open", "run_script", "script_result", "comment"],
            (await journal.ReadAsync(sha, ct)).Select(l => l.Kind));
        Assert.Equal("after the script", (await journal.ReadAsync(sha, ct))[^1].New);
    }
}

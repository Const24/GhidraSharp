using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using static Const24.GhidraSharp.Tests.Integration.JournalBench;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// What a save and an open say about earlier edits, when the JVM that held them died, never saved, or
/// could not save.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class JournalSaveLinesTests
{
    [Fact]
    public async Task An_open_says_what_became_of_earlier_edits()
    {
        var options = ToolBench.RealEngine();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_prior_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        string sha;

        await using (var sessions = Sessions(root, "store", options, journal))
        {
            var opened = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, languageId: Sh2, baseAddress: Base, ct: ct);
            var id = (string)Field(opened, "program_id")!;
            sha = (string)Field(opened, "sha")!;

            await AnnotationTools.Comment(sessions, journal, id, "1000", "saved reading", "Plate", ct);
            await AnnotationTools.SaveProgram(sessions, journal, id, ct);
            await AnnotationTools.Comment(sessions, journal, id, "1002", "never saved", "Plate", ct);
            await ProgramTools.CloseProgram(sessions, id, force: true, ct: ct);

            // The same store: a reopen of the saved project, with one edit gone and the journal saying so.
            var reopened = await ProgramTools.OpenProgram(sessions, journal, sha, ct: ct);
            Assert.Null(Field(reopened, "import"));
            var prior = Field(reopened, "prior_markup");
            Assert.NotNull(prior);
            Assert.Equal(2, Field(prior, "edits"));
            Assert.Equal(1, Field(prior, "unsaved"));
            Assert.Null(Field(prior, "freshly_imported"));
            Assert.Contains("Edits with no save after them", (string)Field(prior, "note")!, StringComparison.Ordinal);

            using var lease = await sessions.LeaseAsync((string)Field(reopened, "program_id")!, ct);
            var held = lease.Session.Client;
            Assert.Equal("saved reading", (await held.GetCommentsAsync("1000", ct)).Plate);
            Assert.True(string.IsNullOrEmpty((await held.GetCommentsAsync("1002", ct)).Plate));
        }

        // The store wiped: the same binary imports again, into a project that holds nothing of this.
        await using (var sessions = Sessions(root, "another-store", options, journal))
        {
            var opened = await ProgramTools.OpenProgram(sessions, journal, image, languageId: Sh2, baseAddress: Base, ct: ct);
            Assert.NotNull(Field(opened, "import"));

            var prior = Field(opened, "prior_markup");
            Assert.NotNull(prior);
            Assert.Equal(2, Field(prior, "edits"));
            Assert.Equal(true, Field(prior, "freshly_imported"));
            Assert.Equal(2, Field(prior, "before_last_import"));
            Assert.Null(Field(prior, "unsaved"));
            Assert.Contains("none of that markup is in it", (string)Field(prior, "note")!, StringComparison.Ordinal);

            using var lease = await sessions.LeaseAsync((string)Field(opened, "program_id")!, ct);
            Assert.True(string.IsNullOrEmpty((await lease.Session.Client.GetCommentsAsync("1000", ct)).Plate));
        }

        Assert.Equal(2, (await journal.ReadAsync(sha, ct)).Count(l => l.Kind == "import"));
    }

    [Fact]
    public async Task A_save_does_not_vouch_for_edits_that_died_before_it()
    {
        // Each of these ends a JVM holding unsaved edits, and each is followed by a save with nothing
        // to do, which must not call them saved: they are in no project, and no script can find them.
        var options = ToolBench.RealEngine();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_lost_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        string id;

        await using (var sessions = Sessions(root, "store", options, journal))
        {
            var opened = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, languageId: Sh2, baseAddress: Base, ct: ct);
            id = (string)Field(opened, "program_id")!;

            // A forced close, which the caller asked for and may forget.
            await AnnotationTools.Comment(sessions, journal, id, "1000", "forced away", "Plate", ct);
            await ProgramTools.CloseProgram(sessions, id, force: true, ct: ct);

            var reopened = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, ct: ct);
            id = (string)Field(reopened, "program_id")!;
            AssertLost(reopened, 1);
            await AnnotationTools.SaveProgram(sessions, journal, id, ct);
            AssertLost(await ProgramTools.OpenProgram(sessions, journal, image, writable: true, ct: ct), 1);
            await AssertNoPlateAsync(sessions, id, "1000");

            // A JVM that dies under the same handle: the session that made the edits is still open.
            await AnnotationTools.Comment(sessions, journal, id, "1002", "died with the first JVM", "Plate", ct);
            await KillJvmAsync(sessions, id);
            AssertLost(await ProgramTools.OpenProgram(sessions, journal, image, writable: true, ct: ct), 2);
            Assert.False(sessions.OpenSessions().Single(s => s.ProgramId == id).IsDirty);

            // The same, with a save the first call to reach the new JVM.
            await AnnotationTools.Rename(sessions, journal, id, "0x1000", "died_with_the_second_JVM", ct);
            await KillJvmAsync(sessions, id);
            await Assert.ThrowsAsync<ModelContextProtocol.McpException>(() => AnnotationTools.SaveProgram(sessions, journal, id, ct));
            await AnnotationTools.SaveProgram(sessions, journal, id, ct);
            AssertLost(await ProgramTools.OpenProgram(sessions, journal, image, writable: true, ct: ct), 3);
            await AssertNoPlateAsync(sessions, id, "1002");

            // A server that goes away, which disposing it stands in for: no save, no close of its own.
            await AnnotationTools.Comment(sessions, journal, id, "1004", "died with the server", "Plate", ct);
        }

        await using (var sessions = Sessions(root, "store", options, journal))
        {
            id = (string)Field(await ProgramTools.OpenProgram(sessions, journal, image, writable: true, ct: ct), "program_id")!;
            await AnnotationTools.Comment(sessions, journal, id, "1006", "saved by the new server", "Plate", ct);
            await AnnotationTools.SaveProgram(sessions, journal, id, ct);

            var last = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, ct: ct);
            Assert.Equal(5, Field(Field(last, "prior_markup")!, "edits"));
            AssertLost(last, 4);
            await AssertNoPlateAsync(sessions, id, "1004");

            using var lease = await sessions.LeaseAsync(id, ct);
            Assert.Equal("saved by the new server", (await lease.Session.Client.GetCommentsAsync("1006", ct)).Plate);
        }

        static void AssertLost(object reply, int lost)
        {
            var prior = Field(reply, "prior_markup");
            Assert.NotNull(prior);
            Assert.Equal(lost, Field(prior, "lost"));
            Assert.Null(Field(prior, "unsaved"));
            Assert.Contains("not in this project", (string)Field(prior, "note")!, StringComparison.Ordinal);
        }

        async Task AssertNoPlateAsync(SessionManager sessions, string programId, string address)
        {
            using var lease = await sessions.LeaseAsync(programId, ct);
            Assert.True(string.IsNullOrEmpty((await lease.Session.Client.GetCommentsAsync(address, ct)).Plate));
        }

        async Task KillJvmAsync(SessionManager sessions, string programId)
        {
            var server = sessions.OpenSessions().Single(s => s.ProgramId == programId).Server!;
            server.Kill();
            while (!server.HasExited)
            {
                await Task.Delay(10, ct);
            }
        }
    }

    [Fact]
    public async Task A_save_sent_to_a_JVM_already_dead_says_nothing_of_the_next_one()
    {
        // A save queued behind what killed the JVM goes out after the death was noticed, and reaches nothing.
        var options = ToolBench.RealEngine();
        var ct = TestContext.Current.CancellationToken;
        var session = new ProgramSession
        {
            ProgramId = "prog_test",
            Sha256 = "",
            SourcePath = "",
            GprPath = "",
            ProgramName = "",
            Functions = 0,
            Writable = true,
        };

        await using var first = await GhidraServer.StartAsync(options, ct);
        await DieAsync(first);
        await using var second = await GhidraServer.StartAsync(options, ct);
        await DieAsync(second);

        session.Server = first;
        session.NoticeDeath();
        session.NoteSaveSent();
        session.Server = second;
        session.NoteEdit();
        session.NoticeDeath();

        Assert.False(session.LastDeath!.SaveOnItsWay);

        async Task DieAsync(GhidraServer server)
        {
            server.Kill();
            while (!server.HasExited)
            {
                await Task.Delay(10, ct);
            }
        }
    }

    [Fact]
    public async Task A_function_defined_and_not_saved_goes_with_its_JVM_and_says_so()
    {
        var options = ToolBench.RealEngine();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_define_lost_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Sessions(root, "store", options, journal);

        var opened = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, languageId: Sh2, baseAddress: Base, ct: ct);
        var id = (string)Field(opened, "program_id")!;
        Assert.Equal(true, Field(await AnnotationTools.DefineFunction(sessions, journal, id, "0x1004", ct: ct), "defined"));

        var server = sessions.OpenSessions().Single(s => s.ProgramId == id).Server!;
        server.Kill();
        while (!server.HasExited)
        {
            await Task.Delay(10, ct);
        }

        var again = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, ct: ct);
        Assert.Equal(1, Field(Field(again, "jvm_death")!, "edits_lost"));
        Assert.Equal(1, Field(Field(again, "prior_markup")!, "lost"));
    }

    [Fact]
    public async Task A_read_only_JVM_writes_no_line_because_it_cannot_save()
    {
        var options = ToolBench.RealEngine();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_readonly_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Sessions(root, "store", options, journal);

        var opened = await ProgramTools.OpenProgram(sessions, journal, image, languageId: Sh2, baseAddress: Base, ct: ct);
        var sha = (string)Field(opened, "sha")!;
        Assert.Equal(["import"], (await journal.ReadAsync(sha, ct)).Select(l => l.Kind));

        // Flipping it to writable is a new JVM, under the same handle.
        var flipped = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, ct: ct);
        Assert.Equal(Field(opened, "program_id"), Field(flipped, "program_id"));
        Assert.Equal(["import", "writable_open"], (await journal.ReadAsync(sha, ct)).Select(l => l.Kind));
    }

    [Fact]
    public async Task A_save_whose_line_the_journal_refuses_answers_saved_and_says_how_the_journal_will_count_it()
    {
        // The save had landed and its reply was an I/O error, so a caller took its edits for unsaved.
        var options = ToolBench.RealEngine();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_refused_save_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Sessions(root, "store", options, journal);
        var opened = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, languageId: Sh2, baseAddress: Base, ct: ct);
        var id = (string)Field(opened, "program_id")!;
        var sha = (string)Field(opened, "sha")!;
        await AnnotationTools.Comment(sessions, journal, id, "1000", "saved", "Plate", ct);
        var session = sessions.OpenSessions().Single(s => s.ProgramId == id);

        // Held so that the journal can be shut between the save's first line and its last.
        var holding = await HoldTheEngineAsync(session, root, ct, holdMilliseconds: 3000);
        var save = AnnotationTools.SaveProgram(sessions, journal, id, ct);
        await WaitForLineAsync(journal, sha, "save_attempt", ct);
        var file = new FileInfo(journal.PathFor(sha)) { IsReadOnly = true };
        string saved;
        try
        {
            await holding;
            saved = await save;
        }
        finally
        {
            file.IsReadOnly = false;
        }

        Assert.StartsWith("saved. The journal did not take its line", saved, StringComparison.Ordinal);
        Assert.Contains("save_unknown", saved, StringComparison.Ordinal);
        Assert.False(session.IsDirty);
        var lines = await journal.ReadAsync(sha, ct);
        Assert.Equal("save_attempt", lines[^1].Kind);
        Assert.Equal(1, MarkupSummary.Of(lines).SaveUnknown);
    }

    [Fact]
    public async Task A_save_whose_first_line_the_journal_refuses_is_not_sent_and_says_so()
    {
        // The bare I/O error read as a save that failed on its way, which may have half landed, and named no way out.
        var options = ToolBench.RealEngine();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_refused_attempt_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Sessions(root, "store", options, journal);
        var opened = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, languageId: Sh2, baseAddress: Base, ct: ct);
        var id = (string)Field(opened, "program_id")!;
        var sha = (string)Field(opened, "sha")!;
        await AnnotationTools.Comment(sessions, journal, id, "1000", "unsaved", "Plate", ct);
        var session = sessions.OpenSessions().Single(s => s.ProgramId == id);

        var file = new FileInfo(journal.PathFor(sha)) { IsReadOnly = true };
        Exception refused;
        try
        {
            refused = await Assert.ThrowsAnyAsync<Exception>(() => AnnotationTools.SaveProgram(sessions, journal, id, ct));
        }
        finally
        {
            file.IsReadOnly = false;
        }

        Assert.StartsWith("Nothing was saved", refused.Message, StringComparison.Ordinal);
        Assert.True(session.IsDirty);
        Assert.DoesNotContain(await journal.ReadAsync(sha, ct), l => l.Kind is "save_attempt" or "save");
    }
}

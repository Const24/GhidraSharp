using System.Security.Cryptography;
using System.Text;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// The journal as the tools really write it against real Ghidra. The unit tests pin the format; these
/// pin that each line says what actually happened, which only the engine can answer.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class JournalIntegrationTests
{
    private const string Sh2 = "SuperH:BE:32:SH-2";
    private const string Base = "0x1000";

    // At 0x1000: code that flows to a return. Past it the zeros stay undefined, because nothing reaches
    // them, which is what a type applied there has to find.
    private const int CodeEnd = 0x14;

    private static string WriteRawImage(string dir)
    {
        var bytes = new byte[0x400];
        for (var i = 0; i < 0x10; i += 2)
        {
            bytes[i + 1] = 0x09;   // nop
        }
        bytes[0x11] = 0x0B;        // rts
        bytes[0x13] = 0x09;        // nop, in its delay slot
        Assert.Equal(0, bytes[CodeEnd]);
        var path = Path.Combine(dir, "image.bin");
        File.WriteAllBytes(path, bytes);
        return path;
    }

    private static (string ArgFile, GhidraServerOptions Options) RequireServer()
    {
        var javaHome = Environment.GetEnvironmentVariable("JAVA_HOME");
        var ghidra = Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR");
        var argFile = RepoLayout.ArgFile;
        Prerequisite.Require(
            !string.IsNullOrEmpty(javaHome) && !string.IsNullOrEmpty(ghidra) && argFile is not null && File.Exists(argFile),
            "set GHIDRA_INSTALL_DIR + JAVA_HOME and run `server/gradlew writeServerArgs`");
        return (argFile!, new GhidraServerOptions { ArgFile = argFile, GhidraInstallDir = ghidra });
    }

    private static SessionManager Sessions(string root, string storeName, GhidraServerOptions options, MarkupJournal journal) =>
        new(2, options, new PersistStore(Path.Combine(root, storeName)), new DirectoryProgramResolver(Path.GetTempPath()), journal);

    private static object? Field(object value, string name) =>
        value.GetType().GetProperty(name)?.GetValue(value);

    [Fact]
    public async Task Each_edit_records_what_a_later_reader_needs_to_place_it()
    {
        var (_, options) = RequireServer();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_edits_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Sessions(root, "store", options, journal);

        var opened = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, languageId: Sh2, baseAddress: Base, ct: ct);
        var id = (string)Field(opened, "program_id")!;
        var sha = (string)Field(opened, "sha")!;

        // The first open of a binary reports the import, and has no earlier markup to report.
        Assert.NotNull(Field(opened, "import"));
        Assert.Null(Field(opened, "prior_markup"));

        var firstLines = await journal.ReadAsync(sha, ct);
        Assert.Equal(["import", "writable_open"], firstLines.Select(l => l.Kind));
        var import = firstLines[0];
        Assert.Equal(2, import.Version);
        Assert.Equal("agent", import.Actor);
        Assert.Equal(sha, import.Detail("sha256"));
        Assert.Equal("image.bin", import.Detail("program"));
        Assert.Equal(Sh2, import.Detail("processor"));
        Assert.Equal("default", import.Detail("compiler"));
        Assert.Equal("1000", import.Detail("base"));
        Assert.Null(import.Detail("entry"));
        Assert.False(string.IsNullOrEmpty(import.Detail("engineVersion")));
        Assert.True(import.Details!["functions"].GetInt32() >= 1);

        // Opening it again is not another import, and starts no JVM: nothing new, and no claim in the reply.
        var again = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, ct: ct);
        Assert.Null(Field(again, "import"));
        Assert.Equal(2, (await journal.ReadAsync(sha, ct)).Count);

        // A comment names its slot, and reaches the journal in one spelling whichever reached the tool.
        await AnnotationTools.Comment(sessions, journal, id, "0x00001000", "first reading", "plate", ct);
        await AnnotationTools.Comment(sessions, journal, id, "1000", "second reading", "Plate", ct);
        await AnnotationTools.Comment(sessions, journal, id, "1000", "another slot", "Eol", ct);

        // A bookmark's type and category are the key the engine finds it by.
        await AnnotationTools.Bookmark(sessions, journal, id, "0x1002", "a note", "crypto", ct);
        await AnnotationTools.Bookmark(sessions, journal, id, "1002", "the note replaced", "crypto", ct);
        await AnnotationTools.Bookmark(sessions, journal, id, "1002", "no category", null, ct);

        // A type displaces different things, and the reply only ever named a displaced data type.
        await AnnotationTools.SetType(sessions, journal, id, "0x1004", "int", ct);
        await AnnotationTools.SetType(sessions, journal, id, "1004", "float", ct);
        await AnnotationTools.SetType(sessions, journal, id, "0x1100", "int", ct);

        await AnnotationTools.Rename(sessions, journal, id, "0x00001000", "named_entry", ct);

        var lines = (await journal.ReadAsync(sha, ct)).Skip(2).ToList();
        Assert.All(lines, l => Assert.Equal(2, l.Version));
        Assert.All(lines, l => Assert.Equal("agent", l.Actor));
        Assert.All(lines, l => Assert.False(string.IsNullOrEmpty(l.Timestamp)));

        var comments = lines.Where(l => l.Kind == "comment").ToList();
        Assert.Equal(["1000", "1000", "1000"], comments.Select(c => c.Address));
        Assert.Equal(["Plate", "Plate", "Eol"], comments.Select(c => c.Detail("slot")));
        Assert.Null(comments[0].Old);
        Assert.Equal("first reading", comments[1].Old);
        Assert.Null(comments[2].Old);

        var bookmarks = lines.Where(l => l.Kind == "bookmark").ToList();
        Assert.Equal(["1002", "1002", "1002"], bookmarks.Select(b => b.Address));
        Assert.All(bookmarks, b => Assert.Equal("Note", b.Detail("type")));
        Assert.Equal(["crypto", "crypto", ""], bookmarks.Select(b => b.Detail("category")));
        Assert.Null(bookmarks[0].Old);
        Assert.Equal("a note", bookmarks[1].Old);

        var types = lines.Where(l => l.Kind == "set_type").ToList();
        Assert.Equal(["1004", "1004", "1100"], types.Select(t => t.Address));
        Assert.Equal(["int", "float", "int"], types.Select(t => t.New));
        Assert.Equal(["/int", "/float", "/int"], types.Select(t => t.Detail("resolved")));
        Assert.Equal(["instruction", "data", "none"], types.Select(t => t.Detail("displaced")));
        Assert.Null(types[0].Old);
        Assert.Equal("int", types[1].Old);
        Assert.Null(types[2].Old);    // undefined bytes held no type, whatever the listing calls them

        var rename = Assert.Single(lines, l => l.Kind == "rename");
        Assert.Equal("1000", rename.Address);
        Assert.Equal("named_entry", rename.New);
        Assert.False(string.IsNullOrEmpty(rename.Old));

        await AnnotationTools.SaveProgram(sessions, journal, id, ct);
        var save = (await journal.ReadAsync(sha, ct))[^1];
        Assert.Equal("save", save.Kind);
        Assert.Equal(import.Detail("engineVersion"), save.Detail("engineVersion"));

        Assert.Equal((byte)'{', File.ReadAllBytes(journal.PathFor(sha))[0]);
        Assert.Equal(root, Path.GetDirectoryName(Path.GetDirectoryName(journal.PathFor(sha))));
    }

    [Fact]
    public async Task A_type_over_more_than_it_starts_on_reports_the_instruction_it_ran_over()
    {
        // The clear takes everything the type's length covers. Started at the return, disassembly leaves
        // the nops before it undefined, so an int at the last of them starts on nothing and ends on code.
        var (_, options) = RequireServer();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_span_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Sessions(root, "store", options, journal);

        var session = await sessions.OpenAsync(
            image, writable: true, new PersistStore.ImportSpec(Sh2, Base, "0x1010"), ct);

        var applied = await session.Client.ApplyDataTypeAsync("0x100e", "int", ct);

        Assert.Equal("instruction", applied.Displaced);
        Assert.Equal("/int", applied.ResolvedPath);
        Assert.Null(applied.Replaced);
    }

    [Fact]
    public async Task A_type_that_cannot_be_placed_is_refused_before_anything_is_cleared()
    {
        // createData refuses these only after the clear has run, and a failed edit keeps what it did. That
        // read as an error on a clean session, with code gone from the listing and no line anywhere.
        var (_, options) = RequireServer();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_refused_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Sessions(root, "store", options, journal);

        var opened = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, languageId: Sh2, baseAddress: Base, ct: ct);
        var id = (string)Field(opened, "program_id")!;
        var sha = (string)Field(opened, "sha")!;

        var tooLong = await Assert.ThrowsAsync<GhidraException>(
            () => AnnotationTools.SetType(sessions, journal, id, "1000", "char[4096]", ct));
        Assert.Contains("past", tooLong.Message, StringComparison.Ordinal);
        var noLength = await Assert.ThrowsAsync<GhidraException>(
            () => AnnotationTools.SetType(sessions, journal, id, "1006", "void", ct));
        Assert.Contains("no length", noLength.Message, StringComparison.Ordinal);

        using var lease = await sessions.LeaseAsync(id, ct);
        Assert.NotNull(await lease.Session.Client.GetInstructionDetailAsync("1000", ct));
        Assert.NotNull(await lease.Session.Client.GetInstructionDetailAsync("1006", ct));
        Assert.False(lease.Session.IsDirty);
        Assert.DoesNotContain(await journal.ReadAsync(sha, ct), l => l.Kind == "set_type");
    }

    [Fact]
    public async Task A_type_whose_length_the_bytes_decide_clears_all_of_it()
    {
        // At 1001 the image holds 09 00, a two-byte string that runs into the instruction at 1002. Sized
        // from the type alone the clear took one byte, took the instruction at 1000 with it, and the
        // create then failed on the one at 1002.
        var (_, options) = RequireServer();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_dynamic_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Sessions(root, "store", options, journal);

        var session = await sessions.OpenAsync(image, writable: true, new PersistStore.ImportSpec(Sh2, Base, null), ct);

        var applied = await session.Client.ApplyDataTypeAsync("1001", "string", ct);

        Assert.Equal(2, applied.Data.Length);
        Assert.Equal("instruction", applied.Displaced);
    }

    [Fact]
    public async Task A_type_names_what_its_clear_took_wherever_that_started()
    {
        // The clear widens to a unit straddling the start and runs the type's whole length, and the name
        // of what it took is gone after this. A bare name would say it sat at the address asked about.
        var (_, options) = RequireServer();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_replaced_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Sessions(root, "store", options, journal);

        var opened = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, languageId: Sh2, baseAddress: Base, ct: ct);
        var id = (string)Field(opened, "program_id")!;
        var sha = (string)Field(opened, "sha")!;

        var reply = "";
        async Task<MarkupEntry> Apply(string address, string type)
        {
            reply = await AnnotationTools.SetType(sessions, journal, id, address, type, ct);
            return (await journal.ReadAsync(sha, ct))[^1];
        }

        // Started before the address.
        await Apply("1100", "int");
        var inside = await Apply("1102", "byte");
        Assert.Equal("int at 1100", inside.Old);
        Assert.Equal("data", inside.Detail("displaced"));
        Assert.Equal("type applied (was int at 1100)", reply);

        // Overrun by the type's length.
        await Apply("1200", "int");
        var overrun = await Apply("11fe", "longlong");
        Assert.Equal("int at 1200", overrun.Old);

        // At the address itself it needs no address, and several are all named.
        await Apply("1300", "int");
        await Apply("1304", "int");
        await Apply("1308", "short");
        var several = await Apply("1300", "char[12]");
        Assert.Equal("int, int at 1304, short at 1308", several.Old);

        // A long table laid over is counted past the names.
        for (var address = 0x1380; address < 0x138a; address++)
        {
            await Apply(address.ToString("x", System.Globalization.CultureInfo.InvariantCulture), "byte");
        }
        var table = await Apply("1380", "byte[10]");
        Assert.Equal(
            "byte, byte at 1381, byte at 1382, byte at 1383, byte at 1384, byte at 1385, byte at 1386, byte at 1387 and 2 more",
            table.Old);

        // Over bytes that held nothing, it is still nothing.
        var nothing = await Apply("13c0", "int");
        Assert.Null(nothing.Old);
        Assert.Equal("none", nothing.Detail("displaced"));
        Assert.Equal("type applied", reply);
    }

    [Fact]
    public async Task An_open_says_what_became_of_earlier_edits()
    {
        var (_, options) = RequireServer();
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
        // to do: that used to clear them, so the journal called edits saved that no script can find.
        var (_, options) = RequireServer();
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
    public async Task A_caller_leaving_a_script_is_recorded_as_that_because_the_script_goes_on()
    {
        // The JVM has no way to stop it, so calling this "cancelled" says a thing that is not so: the
        // script below writes to the program after the line claiming it had ended.
        var (_, options) = RequireServer();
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
        // Sent, an edit waits on the engine lock and lands whether or not anyone still waits. A caller
        // leaving during that wait used to skip the line, and the session's dirty flag with it.
        var (_, options) = RequireServer();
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
    public async Task A_write_cancelled_while_it_waits_behind_a_script_gives_up_its_place()
    {
        // Nothing stops a script, so a write sent to the engine behind one that never ends could never
        // come back: its caller's cancel did nothing, and neither could anything else.
        var (_, options) = RequireServer();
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
        var (_, options) = RequireServer();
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
        Assert.Equal("closed", await ProgramTools.CloseProgram(sessions, id, force: true, ct: ct));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => comment);
        Assert.DoesNotContain(await journal.ReadAsync(sha, ct), l => l.Kind == "comment");
    }

    [Fact]
    public async Task A_forced_close_does_not_cut_off_a_save_whose_caller_still_waits()
    {
        // The engine would do the save anyway, so a close let through here leaves a project holding what its
        // journal says it does not. The hold makes "a save already in the engine's queue" last long enough to ask.
        var (_, options) = RequireServer();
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
        var (_, options) = RequireServer();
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
        var (_, options) = RequireServer();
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

        Assert.Equal("closed", await ProgramTools.CloseProgram(sessions, id, force: true, ct: ct));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => rename);
    }

    [Fact]
    public async Task A_save_sent_to_a_JVM_already_dead_says_nothing_of_the_next_one()
    {
        // A save queued behind what killed the JVM goes out after the death was noticed, and reaches nothing.
        var (_, options) = RequireServer();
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
        var (_, options) = RequireServer();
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
    public async Task A_refused_raw_import_leaves_nothing_the_next_open_reports()
    {
        var (_, options) = RequireServer();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_raw_fail_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Sessions(root, "store", options, journal);

        // Zeros decode to nothing on this processor, so a stated entry there refuses the import after the project exists.
        await Assert.ThrowsAnyAsync<Exception>(
            () => ProgramTools.OpenProgram(sessions, journal, image, languageId: Sh2, baseAddress: Base, entryPoint: "0x1100", ct: ct));

        var opened = await ProgramTools.OpenProgram(sessions, journal, image, languageId: Sh2, baseAddress: Base, ct: ct);

        Assert.Null(Field(Field(opened, "prior_markup") ?? new { }, "quarantined"));
        Assert.Single(await journal.ReadAsync((string)Field(opened, "sha")!, ct), l => l.Kind == "import");
    }

    [Fact]
    public async Task An_import_cancelled_with_its_database_on_disk_is_not_reported_as_a_damaged_project()
    {
        // Cancelling a long import given the wrong base and opening again at the right one is the ordinary way out,
        // and nothing can be saved in a project no caller ever reached. Told otherwise, the caller goes looking for it.
        var (_, options) = RequireServer();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_raw_cancel_").FullName;
        // Big enough that its analysis outlasts the moment the database appears, which is what the cancel waits for.
        var bytes = new byte[0x100000];
        new Random(0x5348).NextBytes(bytes);
        var image = Path.Combine(root, "large.bin");
        await File.WriteAllBytesAsync(image, bytes, ct);
        var sha = PersistStore.Sha256OfFile(image);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Sessions(root, "store", options, journal);

        using (var leave = CancellationTokenSource.CreateLinkedTokenSource(ct))
        {
            var wrongBase = ProgramTools.OpenProgram(sessions, journal, image, languageId: Sh2, baseAddress: "0x2000", ct: leave.Token);
            var entry = sessions.Store.DirectoryFor(sha);
            while (!Directory.Exists(entry) || !Directory.EnumerateFiles(entry, "*.gbf", SearchOption.AllDirectories).Any())
            {
                await Task.Delay(5, ct);
            }
            await leave.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => wrongBase);
        }

        var opened = await ProgramTools.OpenProgram(sessions, journal, image, languageId: Sh2, baseAddress: Base, ct: ct);

        Assert.Null(Field(Field(opened, "prior_markup") ?? new { }, "quarantined"));
        Assert.DoesNotContain(await journal.ReadAsync(sha, ct), l => l.Kind == "quarantine");
    }

    private static async Task WaitForLineAsync(MarkupJournal journal, string sha, string kind, CancellationToken ct)
    {
        while (!(await journal.ReadAsync(sha, ct)).Any(l => l.Kind == kind))
        {
            await Task.Delay(10, ct);
        }
    }

    [Fact]
    public async Task A_write_behind_a_script_its_caller_left_waits_for_the_script_to_really_end()
    {
        // The caller has gone and the script has not, so the write still goes behind it. Sent now it would
        // sit where no cancel reaches, which is how the wedge came about.
        var (_, options) = RequireServer();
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
        var given = AnnotationTools.Comment(sessions, journal, id, "1000", "cancelled behind it", "Plate", cancel.Token);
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

    [Fact]
    public async Task A_line_is_down_before_the_next_write_reaches_the_engine()
    {
        // The journal is held shut so that the first write has its reply and no line. Reply order used to
        // be line order, and the engine's order could differ, with nothing to say which way round it was.
        var (_, options) = RequireServer();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_order_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Sessions(root, "store", options, journal);

        var opened = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, languageId: Sh2, baseAddress: Base, ct: ct);
        var id = (string)Field(opened, "program_id")!;
        var sha = (string)Field(opened, "sha")!;
        using var lease = await sessions.LeaseAsync(id, ct);
        var session = lease.Session;

        Task<string> first, second;
        using (HoldJournalShut(journal, sha))
        {
            first = AnnotationTools.Comment(sessions, journal, id, "1000", "first", "Plate", ct);
            while ((await session.Client.GetCommentsAsync("1000", ct)).Plate != "first")
            {
                await Task.Delay(5, ct);
            }

            second = AnnotationTools.Comment(sessions, journal, id, "1002", "second", "Plate", ct);
            await Task.Delay(250, ct);
            Assert.True(
                string.IsNullOrEmpty((await session.Client.GetCommentsAsync("1002", ct)).Plate),
                "the second write reached the engine with the first one's line not yet down");
        }
        await first;
        await second;

        Assert.Equal(["first", "second"], (await journal.ReadAsync(sha, ct)).Where(l => l.Kind == "comment").Select(l => l.New));
    }

    [Fact]
    public async Task A_save_line_cannot_vouch_for_an_edit_that_reached_the_engine_after_the_save()
    {
        // The defect: a save reaches the engine, an edit lands just after it, and their lines land the
        // other way round. The log then calls that edit saved, and the save's false can be set last on
        // the flag, over changes the engine holds, with nothing left to stop an eviction.
        var (_, options) = RequireServer();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_saveorder_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Sessions(root, "store", options, journal);

        var opened = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, languageId: Sh2, baseAddress: Base, ct: ct);
        var id = (string)Field(opened, "program_id")!;
        var sha = (string)Field(opened, "sha")!;
        using var lease = await sessions.LeaseAsync(id, ct);
        var session = lease.Session;

        await AnnotationTools.Comment(sessions, journal, id, "1000", "saved", "Plate", ct);
        Assert.True(session.IsDirty);

        // Held so that the journal can be shut between the save's first line and its last.
        var holding = await HoldTheEngineAsync(session, root, ct, holdMilliseconds: 3000);
        var save = AnnotationTools.SaveProgram(sessions, journal, id, ct);
        while (!(await journal.ReadAsync(sha, ct)).Any(l => l.Kind == "save_attempt"))
        {
            await Task.Delay(5, ct);
        }

        Task<string> late;
        using (HoldJournalShut(journal, sha))
        {
            while (session.IsDirty)
            {
                await Task.Delay(5, ct);
            }

            late = AnnotationTools.Comment(sessions, journal, id, "1002", "not saved", "Plate", ct);
            await Task.Delay(250, ct);
            Assert.True(
                string.IsNullOrEmpty((await session.Client.GetCommentsAsync("1002", ct)).Plate),
                "an edit reached the engine with the save's line not yet down");
        }
        await holding;
        await save;
        await late;

        var lines = await journal.ReadAsync(sha, ct);
        Assert.Equal(["comment", "save_attempt", "save", "comment"], lines.Skip(2).Select(l => l.Kind));
        Assert.Equal(1, MarkupSummary.Of(lines).Unsaved);
        Assert.True(session.IsDirty);
    }

    // Shares nothing, as no reader does, so an append waits until this is disposed.
    private static FileStream HoldJournalShut(MarkupJournal journal, string sha) =>
        new(journal.PathFor(sha), FileMode.Open, FileAccess.ReadWrite, FileShare.None);

    private static async Task WaitForFileAsync(string path, CancellationToken ct)
    {
        while (!File.Exists(path))
        {
            await Task.Delay(10, ct);
        }
    }

    // Runs a script straight through the client, past the tools and so past any queue of theirs, and
    // comes back once it has the engine. The returned task ends when it lets go.
    private static async Task<Task> HoldTheEngineAsync(ProgramSession session, string root, CancellationToken ct, int holdMilliseconds = 1000)
    {
        var name = $"Hold{Guid.NewGuid():N}";
        var folder = Directory.CreateDirectory(Path.Combine(root, name)).FullName;
        var held = Path.Combine(folder, "held").Replace('\\', '/');
        var script = Path.Combine(folder, name + ".java");
        await File.WriteAllTextAsync(
            script,
            "import ghidra.app.script.GhidraScript;\n" +
            $"public class {name} extends GhidraScript {{\n" +
            $"    @Override public void run() throws Exception {{ new java.io.File(\"{held}\").createNewFile(); Thread.sleep({holdMilliseconds}); }}\n" +
            "}\n",
            ct);
        var holding = session.Client.RunScriptAsync(script, ct: ct);
        await WaitForFileAsync(held, ct);
        return holding;
    }

    [Fact]
    public async Task A_read_only_JVM_writes_no_line_because_it_cannot_save()
    {
        var (_, options) = RequireServer();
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
    public async Task A_project_that_counts_as_imported_already_has_its_import_line()
    {
        // The marker is what makes a project count, and a caller can leave any time after it appears.
        // Later opens are cached and write nothing, so a line owed by this one would never come, and the
        // journal would go on describing old edits as if they could be in this project.
        var (_, options) = RequireServer();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_import_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        string sha;

        await using (var sessions = Sessions(root, "store", options, journal))
        {
            var opened = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, languageId: Sh2, baseAddress: Base, ct: ct);
            var id = (string)Field(opened, "program_id")!;
            sha = (string)Field(opened, "sha")!;
            await AnnotationTools.Comment(sessions, journal, id, "1000", "from the wiped store", "Plate", ct);
            await AnnotationTools.SaveProgram(sessions, journal, id, ct);
            await ProgramTools.CloseProgram(sessions, id, ct: ct);
        }

        await using (var sessions = Sessions(root, "wiped", options, journal))
        {
            // With the journal shut the line cannot be written, so a marker now came before its line, which
            // is the window a kill would leave. Polling for the line once the marker is there sees neither.
            var marker = Path.Combine(new PersistStore(Path.Combine(root, "wiped")).DirectoryFor(sha), ".program");
            using (HoldJournalShut(journal, sha))
            {
                await Assert.ThrowsAsync<IOException>(
                    () => ProgramTools.OpenProgram(sessions, journal, image, writable: true, languageId: Sh2, baseAddress: Base, ct: ct));
                Assert.False(File.Exists(marker), "the project counts as imported with no import line");
            }

            using var cancel = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var opening = ProgramTools.OpenProgram(sessions, journal, image, writable: true, languageId: Sh2, baseAddress: Base, ct: cancel.Token);
            await WaitForFileAsync(marker, ct);

            Assert.Equal(2, (await journal.ReadAsync(sha, ct)).Count(l => l.Kind == "import"));

            cancel.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => opening);

            var prior = Field(await ProgramTools.OpenProgram(sessions, journal, image, ct: ct), "prior_markup");
            Assert.NotNull(prior);
            Assert.Equal(true, Field(prior, "freshly_imported"));
            Assert.Equal(1, Field(prior, "before_last_import"));
        }
    }

    [Fact]
    public async Task A_script_run_keeps_its_source_beside_the_journal_and_then_its_outcome()
    {
        var (_, options) = RequireServer();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_script_").FullName;
        var image = WriteRawImage(root);
        var journalDir = Path.Combine(root, "journal");
        using var journal = new MarkupJournal(journalDir);
        await using var sessions = Sessions(root, "store", options, journal);

        var opened = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, languageId: Sh2, baseAddress: Base, ct: ct);
        var id = (string)Field(opened, "program_id")!;
        var sha = (string)Field(opened, "sha")!;

        const string Snippet = "println(\"args: \" + getScriptArgs().length);";
        var hash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(Snippet)));

        var reply = await ScriptTools.RunScript(sessions, journal, id, inlineText: Snippet, args: ["one", "two"], ct: ct);
        Assert.Contains("args: 2", (string)Field(reply, "stdout")!, StringComparison.Ordinal);

        var lines = await journal.ReadAsync(sha, ct);
        var run = lines[^2];
        Assert.Equal("run_script", run.Kind);
        Assert.Equal($"scripts/{hash}.java", run.Detail("source"));
        Assert.Equal(["one", "two"], run.Details!["args"].EnumerateArray().Select(a => a.GetString()));
        Assert.Null(run.New);
        Assert.Equal(Snippet, await File.ReadAllTextAsync(Path.Combine(journalDir, "scripts", hash + ".java"), ct));

        var outcome = lines[^1];
        Assert.Equal("script_result", outcome.Kind);
        Assert.Equal(run.Detail("source"), outcome.Detail("source"));
        Assert.Equal("ok", outcome.Detail("outcome"));
        Assert.True(outcome.Details!["stdoutBytes"].GetInt32() > 0);

        // A failed run is exactly what the log is for: both lines, and why.
        const string Throwing = "throw new RuntimeException(\"deliberate failure\");";
        await Assert.ThrowsAsync<GhidraScriptFailedException>(
            () => ScriptTools.RunScript(sessions, journal, id, inlineText: Throwing, ct: ct));
        lines = await journal.ReadAsync(sha, ct);
        Assert.Equal("run_script", lines[^2].Kind);
        Assert.Equal("error", lines[^1].Detail("outcome"));
        Assert.Contains("deliberate failure", lines[^1].Detail("error"), StringComparison.Ordinal);

        // From a file, the bytes are kept too: this was the one way a source got lost outright.
        var scriptFile = Path.Combine(root, "FromAFile.java");
        const string FileSource =
            "import ghidra.app.script.GhidraScript;\n" +
            "public class FromAFile extends GhidraScript {\n" +
            "    @Override public void run() { println(\"from a file\"); }\n" +
            "}\n";
        await File.WriteAllTextAsync(scriptFile, FileSource, ct);
        await ScriptTools.RunScript(sessions, journal, id, scriptPath: scriptFile, ct: ct);
        lines = await journal.ReadAsync(sha, ct);
        Assert.Equal(scriptFile, lines[^2].Detail("scriptPath"));
        Assert.EndsWith(".java", lines[^2].Detail("source"), StringComparison.Ordinal);
        Assert.Equal(FileSource, await journal.ReadScriptSourceAsync(lines[^2].Detail("source")!, ct));
        File.Delete(scriptFile);

        // A path that holds nothing is still an attempt worth recording, and the engine says why it failed.
        var missing = Path.Combine(root, "Missing.java");
        await Assert.ThrowsAsync<GhidraScriptFailedException>(
            () => ScriptTools.RunScript(sessions, journal, id, scriptPath: missing, ct: ct));
        lines = await journal.ReadAsync(sha, ct);
        Assert.Null(lines[^2].Detail("source"));
        Assert.Equal(missing, lines[^2].Detail("scriptPath"));
        Assert.Equal("error", lines[^1].Detail("outcome"));

        // The source stays reachable through the tool for a client with no way to the file.
        var plain = (Page<MarkupEntry>)await AnnotationTools.MarkupHistory(sessions, journal, id, ct: ct);
        Assert.All(plain.Items, row => Assert.Null(row.ScriptSource));

        var withSource = (Page<MarkupEntry>)await AnnotationTools.MarkupHistory(sessions, journal, id, includeScriptSource: true, ct: ct);
        Assert.Equal(Snippet, withSource.Items.First(r => r.Kind == "run_script").ScriptSource);
        Assert.All(withSource.Items.Where(r => r.Kind != "run_script"), row => Assert.Null(row.ScriptSource));
    }
}

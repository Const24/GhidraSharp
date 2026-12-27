using System.Text.Json;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Protocol;
using Const24.GhidraSharp.Tests.Integration;
using Grpc.Core;
using ModelContextProtocol;
using ProtoSvc = Const24.GhidraSharp.Protocol.GhidraSharpService;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>
/// A tool run whole, from <see cref="SessionManager"/> through a started <see cref="GhidraServer"/>, with the engine a fake
/// that answers what no input reaches on Ghidra. The java it starts only says where the fake listens (D142).
/// </summary>
public sealed class StandInEngineTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // What D119 could only build from the outcome: the code Ghidra decoded before refusing stays, so the program it is
    // in has an unsaved change a close has to be forced past, and the journal holds no line for it.
    [Fact]
    public async Task Define_function_refused_as_not_a_function_leaves_an_unsaved_change_and_no_journal_line()
    {
        await using var bench = await Bench.StartAsync(new StandInEngine());
        var opened = await ProgramTools.OpenProgram(bench.Sessions, bench.Journal, bench.Image, writable: true, ct: Ct);
        var programId = (string)ToolReply.Field(opened, "program_id")!;

        var reply = await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, programId, "0x1000", ct: Ct);

        Assert.Equal("not_a_function", ToolReply.Field(reply, "refusal"));
        Assert.Contains("replay_markup will not put it back", (string?)ToolReply.Field(reply, "notice"), StringComparison.Ordinal);
        var listed = Assert.Single((IEnumerable<object>)ProgramTools.ListPrograms(bench.Sessions));
        Assert.Equal(true, ToolReply.Field(listed, "unsaved_changes"));
        await Assert.ThrowsAsync<McpException>(() => ProgramTools.CloseProgram(bench.Sessions, programId, ct: Ct));
        var sha = (string)ToolReply.Field(listed, "sha")!;
        Assert.DoesNotContain(await bench.Journal.ReadAsync(sha, Ct), line => line.IsEdit);
    }

    // Every caller of a program shares its unsaved work (D139), so the refusal says how much there is and how to work apart
    // from it, never how to discard it (D46), and a forced close says what went for all of them.
    [Fact]
    public async Task A_refused_close_counts_the_unsaved_work_and_a_forced_one_says_what_it_discarded()
    {
        await using var bench = await Bench.StartAsync(new StandInEngine());
        var opened = await ProgramTools.OpenProgram(bench.Sessions, bench.Journal, bench.Image, writable: true, ct: Ct);
        var programId = (string)ToolReply.Field(opened, "program_id")!;
        await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, programId, "0x1000", ct: Ct);
        await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, programId, "0x1002", ct: Ct);
        await ScriptTools.RunScript(bench.Sessions, bench.Journal, programId, inlineText: "println(\"ran\");", ct: Ct);

        var refused = await Assert.ThrowsAsync<McpException>(() => ProgramTools.CloseProgram(bench.Sessions, programId, ct: Ct));

        Assert.Contains("holds 2 edits and 1 script run with no save after them", refused.Message, StringComparison.Ordinal);
        Assert.Contains("open_program with separateCopy", refused.Message, StringComparison.Ordinal);
        Assert.Contains("with asImported", refused.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("force", refused.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(
            "closed, discarding 2 edits and 1 script run with no save after them, for every caller of this program",
            await ProgramTools.CloseProgram(bench.Sessions, programId, force: true, Ct));
        Assert.Empty((IEnumerable<object>)ProgramTools.ListPrograms(bench.Sessions));
    }

    // One edit is "it", in the refusal and in the forced close's words alike.
    [Fact]
    public async Task A_close_of_one_unsaved_edit_speaks_of_it_in_the_singular()
    {
        await using var bench = await Bench.StartAsync(new StandInEngine());
        var opened = await ProgramTools.OpenProgram(bench.Sessions, bench.Journal, bench.Image, writable: true, ct: Ct);
        var programId = (string)ToolReply.Field(opened, "program_id")!;
        await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, programId, "0x1000", ct: Ct);

        var refused = await Assert.ThrowsAsync<McpException>(() => ProgramTools.CloseProgram(bench.Sessions, programId, ct: Ct));

        Assert.Contains(
            "holds 1 edit with no save after it, which every caller of this program shares; save_program keeps it. To work apart from it,",
            refused.Message,
            StringComparison.Ordinal);
        Assert.Equal(
            "closed, discarding 1 edit with no save after it, for every caller of this program",
            await ProgramTools.CloseProgram(bench.Sessions, programId, force: true, Ct));
    }

    // Each of these calls stood in no try but the pin of a name, and a refusal of one ended the pass: the tool answered with
    // the error, and nothing after the line was replayed (D275). Ghidra gives no input that brings them there.
    [Theory]
    [InlineData("DefineFunction", "engine_refused")]
    [InlineData("SetComment", "engine_refused")]
    [InlineData("SetBookmark", "engine_refused")]
    [InlineData("RenameSymbol", "rejected_name")] // where the name stands already and the write makes it the caller's
    [InlineData("GetComments", "engine_refused")] // for the reads
    public async Task A_call_the_engine_refuses_in_a_replay_is_a_failed_row_and_the_pass_goes_on(string refused, string reason)
    {
        await using var bench = await Bench.StartAsync(new RefusingEngine(refused));
        var (programId, sha) = await bench.OpenAsync();
        var (kind, slot, append) = refused switch
        {
            "DefineFunction" => ("define_function", null, bench.Journal.AppendDefineFunctionAsync(sha, RefusingEngine.RefusedAt, null, RefusingEngine.Stands)),
            "SetBookmark" => ("bookmark", null, bench.Journal.AppendBookmarkAsync(sha, RefusingEngine.RefusedAt, "Note", "cat", null, RefusingEngine.Stands)),
            "RenameSymbol" => ("rename", null, bench.Journal.AppendRenameAsync(sha, RefusingEngine.RefusedAt, null, RefusingEngine.Stands)),
            _ => ("comment", "Pre", bench.Journal.AppendCommentAsync(sha, RefusingEngine.RefusedAt, "Pre", null, RefusingEngine.Stands)),
        };
        await append;
        // Bookmarks are the last a pass writes, so this one is behind each refused line.
        await bench.Journal.AppendBookmarkAsync(sha, "0x1002", "Note", "cat", null, "behind it");

        var dry = await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, programId, dryRun: true, ct: Ct);
        var wet = await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, programId, dryRun: false, ct: Ct);

        var expected = $"applied bookmark 1; failed {kind} 1; row failed {kind} at 1000: {reason}";
        Assert.Equal(expected, ToolReply.Replayed(wet));
        Assert.Equal(true, ToolReply.Field(wet, "completed"));
        var row = (ReplayRow)Assert.Single(ToolReply.Rows(ToolReply.Field(wet, "rows")!));
        Assert.Equal((slot, RefusingEngine.Stands), (row.Slot, row.Wanted));
        Assert.Contains(RefusingEngine.Words, row.Detail, StringComparison.Ordinal);
        // A dry run sends no write, and is refused a read as the wet pass is.
        if (refused == "GetComments")
        {
            Assert.Equal(expected, ToolReply.Replayed(dry));
        }
    }

    // The server can answer a failure once it has committed the decoding, so what the refused call left is unsaved work,
    // which a close asks about (D275).
    [Fact]
    public async Task After_a_refused_define_function_in_a_replay_the_program_has_unsaved_changes()
    {
        await using var bench = await Bench.StartAsync(new RefusingEngine("DefineFunction"));
        var (programId, sha) = await bench.OpenAsync();
        await bench.Journal.AppendDefineFunctionAsync(sha, RefusingEngine.RefusedAt, null, "made");

        var wet = await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, programId, dryRun: false, ct: Ct);

        Assert.Equal("failed define_function 1; row failed define_function at 1000: engine_refused", ToolReply.Replayed(wet));
        Assert.Equal(true, ToolReply.Field(Assert.Single((IEnumerable<object>)ProgramTools.ListPrograms(bench.Sessions)), "unsaved_changes"));
        await Assert.ThrowsAsync<McpException>(() => ProgramTools.CloseProgram(bench.Sessions, programId, ct: Ct));
    }

    // Ghidra makes a stub under a name of its own and takes the caller's by a rename after it. StubFunctionsTests has it refuse
    // one on a real program; here the engine refuses any, in words of its own.
    [Fact]
    public async Task A_name_the_engine_refuses_after_the_function_was_made_is_a_notice()
    {
        await using var bench = await Bench.StartAsync(new NamesItsOwnStubs { RenameRefusal = "that name is refused here" });
        var opened = await ProgramTools.OpenProgram(bench.Sessions, bench.Journal, bench.Image, writable: true, ct: Ct);
        var programId = (string)ToolReply.Field(opened, "program_id")!;

        var reply = await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, programId, "0x1000", "wanted", Ct);

        Assert.Equal((true, "thunk_FUN_00001002"), (ToolReply.Field(reply, "defined"), ToolReply.Field(reply, "name")));
        Assert.Equal(
            "The function was made, but the name wanted was refused (RenameSymbol failed: that name is refused here): it is called thunk_FUN_00001002.",
            ToolReply.Field(reply, "notice"));
        var line = Assert.Single(await bench.Journal.ReadAsync((string)ToolReply.Field(opened, "sha")!, Ct), line => line.IsEdit);
        Assert.Equal(("define_function", "1000", "thunk_FUN_00001002"), (line.Kind, line.Address, line.New));
    }

    // The function stands by the time the engine is asked what it jumps to, so its line follows whatever the engine answers (D283).
    [Fact]
    public async Task A_stub_whose_target_the_engine_does_not_say_has_its_line_without_it()
    {
        await using var bench = await Bench.StartAsync(new NamesItsOwnStubs());
        var opened = await ProgramTools.OpenProgram(bench.Sessions, bench.Journal, bench.Image, writable: true, ct: Ct);

        var reply = await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, (string)ToolReply.Field(opened, "program_id")!, "0x1000", ct: Ct);

        Assert.Equal(
            (true, "00001000", "thunk_FUN_00001002", null),
            (ToolReply.Field(reply, "defined"), ToolReply.Field(reply, "entry"), ToolReply.Field(reply, "name"), ToolReply.Field(reply, "notice")));
        var line = Assert.Single(await bench.Journal.ReadAsync((string)ToolReply.Field(opened, "sha")!, Ct), line => line.IsEdit);
        Assert.Equal(("define_function", "1000", "thunk_FUN_00001002", null), (line.Kind, line.Address, line.New, line.Detail("stub_of")));
    }

    // The reply has the body of the function asked for alone; of the other the engine is asked, and a refusal costs that line the field.
    [Fact]
    public async Task A_function_whose_body_the_engine_does_not_say_has_its_line_without_it()
    {
        await using var bench = await Bench.StartAsync(new NamesItsOwnStubs { BringsTheTarget = true });
        var opened = await ProgramTools.OpenProgram(bench.Sessions, bench.Journal, bench.Image, writable: true, ct: Ct);

        var reply = await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, (string)ToolReply.Field(opened, "program_id")!, "0x1000", ct: Ct);

        Assert.Equal((true, null), (ToolReply.Field(reply, "defined"), ToolReply.Field(reply, "notice")));
        var lines = (await bench.Journal.ReadAsync((string)ToolReply.Field(opened, "sha")!, Ct)).Where(line => line.IsEdit);
        Assert.Equal(
            ["1000 with : [{\"start\":\"1000\",\"end\":\"1001\"}]", "1002 with 1000: "],
            lines.Select(line => $"{line.Address} with {line.Detail("made_with_stub")}: {(line.Details!.TryGetValue("body", out var body) ? body.GetRawText() : "")}"));
    }

    // The name stands then, as the reply gives it, and what is missing is the line that says who gave it.
    [Fact]
    public async Task A_journal_that_refuses_the_line_of_a_stubs_name_has_the_notice_say_which_line_it_is()
    {
        await using var bench = await Bench.StartAsync(new NamesItsOwnStubs());
        var opened = await ProgramTools.OpenProgram(bench.Sessions, bench.Journal, bench.Image, writable: true, ct: Ct);
        bench.Journal.RefuseLine = line => line.Kind == "rename" ? new IOException("the disk is full") : null;

        var reply = await AnnotationTools.DefineFunction(
            bench.Sessions, bench.Journal, (string)ToolReply.Field(opened, "program_id")!, "0x1000", "wanted", Ct);

        Assert.Equal("wanted", ToolReply.Field(reply, "name"));
        Assert.Equal(
            "The journal did not take its rename line (the disk is full). The edit is in the program, but markup_history " +
            "will not list it and replay_markup will not put it back.",
            ToolReply.Field(reply, "notice"));
    }

    // A table in a seed file names a row for each stub's target, and a thousand of them made a reply a host cuts (D279).
    [Fact]
    public async Task An_import_that_made_a_function_with_each_of_a_thousand_stubs_answers_in_a_reply_a_host_shows_whole()
    {
        await using var bench = await Bench.StartAsync(new SeedsAThousandStubs());

        var opened = await ProgramTools.OpenProgram(bench.Sessions, bench.Journal, bench.Image, writable: true, ct: Ct);

        var import = ToolReply.Field(opened, "import")!;
        Assert.Equal(2000, ToolReply.Field(import, "seeded"));
        var seeds = ToolReply.Field(import, "seeds")!;
        var made = ((IEnumerable<object>)ToolReply.Field(seeds, "also_made")!).ToList();
        Assert.InRange(JsonSerializer.Serialize(opened, McpJsonUtilities.DefaultOptions).Length, 1, Truncate.HostCeilingChars);
        Assert.InRange(made.Count, 1, 999);
        Assert.Equal(
            Enumerable.Range(0, made.Count).Select(slot => (SeedsAThousandStubs.Slot(slot), SeedsAThousandStubs.Target(slot))),
            made.Select(row => ((string)ToolReply.Field(row, "address")!, (string)ToolReply.Field(row, "entry")!)));
        Assert.Equal(1000, ToolReply.Field(seeds, "also_made_total"));
    }

    // A pass the server failed outright, no refusal of a call, left the lines before it written and a replay line that said so.
    // Rolled back, it leaves neither, and what it had written is no unsaved work (D281).
    [Fact]
    public async Task A_pass_whose_step_throws_is_rolled_back_and_the_journal_says_nothing_of_it()
    {
        var engine = new FailingEngine();
        await using var bench = await Bench.StartAsync(engine);
        var (programId, sha) = await bench.OpenAsync();
        await bench.Journal.AppendCommentAsync(sha, "0x1002", "Pre", null, "lands before");
        await bench.Journal.AppendBookmarkAsync(sha, "0x1000", "Note", "cat", null, "never lands");
        var lines = (await bench.Journal.ReadAsync(sha, Ct)).Count;

        await Assert.ThrowsAsync<RpcException>(
            () => AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, programId, dryRun: false, ct: Ct));

        Assert.Equal([FakePasses.RolledBack], engine.Passes.Ended);
        Assert.Contains("SetComment", engine.Passes.Calls);
        Assert.Equal(lines, (await bench.Journal.ReadAsync(sha, Ct)).Count);
        Assert.Equal(false, ToolReply.Field(Assert.Single((IEnumerable<object>)ProgramTools.ListPrograms(bench.Sessions)), "unsaved_changes"));
    }

    // Both write the comment to the engine, and only how the pass ends tells the dry run from the wet one (D281).
    [Fact]
    public async Task A_dry_pass_ends_with_a_roll_back_and_a_wet_one_with_keep()
    {
        var engine = new RefusingEngine("");
        await using var bench = await Bench.StartAsync(engine);
        var (programId, sha) = await bench.OpenAsync();
        await bench.Journal.AppendCommentAsync(sha, "0x1002", "Pre", null, "words");

        var dry = await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, programId, dryRun: true, ct: Ct);
        Assert.Equal([FakePasses.RolledBack], engine.Passes.Ended);
        Assert.Equal(false, ToolReply.Field(Assert.Single((IEnumerable<object>)ProgramTools.ListPrograms(bench.Sessions)), "unsaved_changes"));
        var wet = await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, programId, dryRun: false, ct: Ct);
        Assert.Equal([FakePasses.RolledBack, FakePasses.Kept], engine.Passes.Ended);
        Assert.Equal(true, ToolReply.Field(Assert.Single((IEnumerable<object>)ProgramTools.ListPrograms(bench.Sessions)), "unsaved_changes"));

        Assert.Equal(("applied comment 1", "applied comment 1"), (ToolReply.Replayed(dry), ToolReply.Replayed(wet)));
        Assert.Equal(2, engine.Passes.Calls.Count(call => call == "SetComment"));
    }

    // An engine that cannot end a pass leaves its writes in the program, a dry run's too, and the session said that nothing was
    // unsaved: a close with no force threw them away without a word, and a save kept them (D281).
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_pass_the_engine_could_not_end_counts_as_unsaved_changes(bool dryRun)
    {
        await using var bench = await Bench.StartAsync(new UnendingEngine());
        var (programId, sha) = await bench.OpenAsync();
        await bench.Journal.AppendCommentAsync(sha, "0x1002", "Pre", null, "words");

        var said = await Assert.ThrowsAnyAsync<Exception>(
            () => AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, programId, dryRun, ct: Ct));

        Assert.Contains("EndPass failed: the engine could not", said.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(await bench.Journal.ReadAsync(sha, Ct), line => line.Kind == MarkupEntry.ReplayKind);
        Assert.Equal(true, ToolReply.Field(Assert.Single((IEnumerable<object>)ProgramTools.ListPrograms(bench.Sessions)), "unsaved_changes"));
        await Assert.ThrowsAsync<McpException>(() => ProgramTools.CloseProgram(bench.Sessions, programId, ct: Ct));
        await ProgramTools.CloseProgram(bench.Sessions, programId, force: true, Ct);
    }

    // One call through the session's client waits on the real engine for the pass that waits for it, and this engine refuses it:
    // a line of each kind, each with the reads its own path makes.
    [Fact]
    public async Task Every_call_a_replay_makes_between_the_begin_and_the_end_of_its_pass_is_the_passs()
    {
        var engine = new RefusingEngine("");
        await using var bench = await Bench.StartAsync(engine);
        var (programId, sha) = await bench.OpenAsync();
        await bench.Journal.AppendDefineFunctionAsync(sha, "0x1000", null, "made");
        await bench.Journal.AppendDefineStructAsync(sha, new TypeDefinition("Rec", [new StructField(0, "int", "a")], 0, null), ["/Rec"], null);
        await bench.Journal.AppendSetTypeAsync(sha, "0x1010", "/Rec", "none", null, "Rec", 4);
        await bench.Journal.AppendRenameAsync(sha, "0x1020", null, "named");
        await bench.Journal.AppendCommentAsync(sha, "0x1000", "Pre", null, "words");
        await bench.Journal.AppendBookmarkAsync(sha, "0x1000", "Note", "cat", null, "a note");

        var wet = await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, programId, dryRun: false, ct: Ct);

        Assert.Equal(
            "applied bookmark 1, comment 1, define_function 1, define_struct 1, rename 1, set_type 1; row applied rename at 1020: no_symbol",
            ToolReply.Replayed(wet));
        Assert.Equal([FakePasses.Kept], engine.Passes.Ended);
    }

    // The catch around a line's calls lets the server's death through: taken for a refusal, the last line of the pass was a
    // failed row, the reply and the journal said completed, and the next open that every edit was back in the project (D275).
    // So does the pass's end: a replay line above it would say the same of a pass that went with its server (D282).
    [Theory]
    [InlineData("SetBookmark")]
    [InlineData("EndPass")]
    public async Task A_server_that_dies_under_the_last_line_or_the_end_of_a_replay_leaves_no_line_that_says_it_completed(string under)
    {
        var engine = new DyingEngine(under);
        await using var bench = await Bench.StartAsync(engine);
        var (programId, sha) = await bench.OpenAsync();
        await bench.Journal.AppendCommentAsync(sha, "0x1002", "Pre", null, "lands before");
        await bench.Journal.AppendBookmarkAsync(sha, "0x1000", "Note", "cat", null, "never lands");
        using (var lease = await bench.Sessions.LeaseAsync(programId, Ct))
        {
            engine.Dies = lease.Session.Server!.Kill;
        }

        await Assert.ThrowsAsync<GhidraServerDiedException>(
            () => AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, programId, dryRun: false, ct: Ct));

        Assert.DoesNotContain(await bench.Journal.ReadAsync(sha, Ct), line => line.Kind == MarkupEntry.ReplayKind);
        // None of it was in the program for good, so the death took no edit with it.
        var listed = Assert.Single((IEnumerable<object>)ProgramTools.ListPrograms(bench.Sessions));
        Assert.Equal(false, ToolReply.Field(listed, "unsaved_changes"));
    }

    // A dry run writes, so it holds the write turn and gives way to a forced close as an edit does; as a read it held the
    // close off for as long as it ran, and its pass held every other call off meanwhile (D281).
    [Fact]
    public async Task A_forced_close_while_a_dry_replay_runs_ends_its_pass()
    {
        var engine = new HoldingEngine();
        await using var bench = await Bench.StartAsync(engine);
        var (programId, sha) = await bench.OpenAsync();
        await bench.Journal.AppendCommentAsync(sha, "0x1002", "Pre", null, "words");
        var replay = AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, programId, dryRun: true, ct: Ct);
        await engine.Holds.WaitAsync(TimeSpan.FromSeconds(30), Ct);

        Assert.Equal("closed", await ProgramTools.CloseProgram(bench.Sessions, programId, force: true, Ct));

        await Assert.ThrowsAnyAsync<Exception>(() => replay.WaitAsync(TimeSpan.FromSeconds(30), Ct));
        await engine.Passes.Over.WaitAsync(TimeSpan.FromSeconds(30), Ct);
        Assert.Single(engine.Passes.Ended);
        Assert.Empty((IEnumerable<object>)ProgramTools.ListPrograms(bench.Sessions));
    }

    // With no masked text every function of one length would hash alike. A transfer lets the library's refusal through, and
    // the server's call filter gives it to the agent in the library's words, so the text is read from the server's process.
    [Fact]
    public async Task A_transfer_on_a_server_too_old_to_mask_tells_the_agent_which_server_to_use()
    {
        TestEngine.McpServer();
        await using var engine = await FakeServer.StartAsync(new UnmaskingEngine());
        var root = Directory.CreateTempSubdirectory("ghs_unmasked_").FullName;
        var argFile = Path.Combine(root, "server.args");
        await File.WriteAllTextAsync(argFile, "-cp\nnothing\nsome.Main\n", Ct);
        var install = Path.Combine(root, "install");
        Directory.CreateDirectory(Path.Combine(install, "Ghidra"));
        await using var server = await RawMcpServer.StartAsync(root, argFile, install, "--java", FakeJava.Announcing(new Uri(engine.Url).Port));
        var source = await OpenAsync("source.bin", 0x09);
        var target = await OpenAsync("target.bin", 0x0B);

        var reply = await server.CallAsync("transfer_markup", new() { ["sourceProgramId"] = source, ["targetProgramId"] = target }).WaitAsync(Bound, Ct);

        Assert.True(McpReply.IsError(reply));
        Assert.Equal(
            "An error occurred invoking 'transfer_markup': the server gave instructions with no masked text: it is older than this client; " +
            "use the server of this client's version, which the Const24.GhidraSharp.Server package of that version carries",
            McpReply.Text(reply));

        async Task<string> OpenAsync(string name, byte content)
        {
            var image = Path.Combine(root, name);
            await File.WriteAllBytesAsync(image, [0x00, content], Ct);
            var opened = await server.CallAsync("open_program", new() { ["program"] = image }).WaitAsync(Bound, Ct);
            Assert.False(McpReply.IsError(opened), McpReply.Text(opened));
            return JsonElement.Parse(McpReply.Text(opened)).GetProperty("program_id").GetString()!;
        }
    }

    private static readonly TimeSpan Bound = TimeSpan.FromMinutes(1);

    private sealed class Bench : IAsyncDisposable
    {
        private readonly FakeServer _engine;

        private Bench(FakeServer engine, SessionManager sessions, MarkupJournal journal, string image)
        {
            _engine = engine;
            Sessions = sessions;
            Journal = journal;
            Image = image;
        }

        public SessionManager Sessions { get; }

        public MarkupJournal Journal { get; }

        public string Image { get; }

        public static async Task<Bench> StartAsync(ProtoSvc.GhidraSharpServiceBase fake)
        {
            var engine = await FakeServer.StartAsync(fake);
            var root = Directory.CreateTempSubdirectory("ghs_stand_in_").FullName;
            var argFile = Path.Combine(root, "server.args");
            await File.WriteAllTextAsync(argFile, "-cp\nnothing\nsome.Main\n");
            var image = Path.Combine(root, "image.bin");
            await File.WriteAllBytesAsync(image, [0x00, 0x09, 0x00, 0x0B]);
            var options = new GhidraServerOptions { JavaExe = FakeJava.Announcing(new Uri(engine.Url).Port), ArgFile = argFile };
            var journal = new MarkupJournal(Path.Combine(root, "journal"));
            var sessions = Integration.ToolBench.NewSessions(options, new PersistStore(Path.Combine(root, "store")), journal, maxOpen: 1, resolver: new DirectoryProgramResolver(root));
            return new Bench(engine, sessions, journal, image);
        }

        public async Task<(string ProgramId, string Sha)> OpenAsync()
        {
            var opened = await ProgramTools.OpenProgram(Sessions, Journal, Image, writable: true, ct: Ct);
            var listed = Assert.Single((IEnumerable<object>)ProgramTools.ListPrograms(Sessions));
            return ((string)ToolReply.Field(opened, "program_id")!, (string)ToolReply.Field(listed, "sha")!);
        }

        public async ValueTask DisposeAsync()
        {
            await Sessions.DisposeAsync();
            Journal.Dispose();
            await _engine.DisposeAsync();
        }
    }

    /// <summary>
    /// The same engine, but every function is made, a stub under the name Ghidra computes, and a rename is refused where it is told to.
    /// Told to bring the stub's target too, it refuses to list the functions from then on.
    /// </summary>
    private sealed class NamesItsOwnStubs : StandInEngine
    {
        private bool _made;

        public string RenameRefusal { get; init; } = "";

        public bool BringsTheTarget { get; init; }

        public override Task<DefineFunctionReply> DefineFunction(DefineFunctionRequest request, ServerCallContext context)
        {
            _made = true;
            var reply = new DefineFunctionReply
            {
                Success = true,
                Entry = "00001000",
                Name = "thunk_FUN_00001002",
                Body = { new Protocol.AddressRange { Start = "00001000", End = "00001001" } },
                InstructionCount = 1,
            };
            if (BringsTheTarget)
            {
                reply.AlsoMade.Add(new Protocol.MadeFunction { Entry = "00001002", Name = "FUN_00001002" });
            }
            return Task.FromResult(reply);
        }

        public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context) =>
            _made ? Task.FromResult(new ListFunctionsReply { Success = false, Error = "that read is refused here" }) : base.ListFunctions(request, context);

        public override Task<FunctionDetailReply> GetFunction(FunctionRequest request, ServerCallContext context) =>
            Task.FromResult(new FunctionDetailReply { Success = false, Error = "that read is refused here" });

        public override Task<RenameSymbolReply> RenameSymbol(RenameSymbolRequest request, ServerCallContext context) =>
            Task.FromResult(new RenameSymbolReply
            {
                Success = RenameRefusal.Length == 0,
                Error = RenameRefusal,
                Address = request.Address,
                NewName = request.NewName,
                Replaced = "thunk_FUN_00001002",
            });
    }

    /// <summary>The same engine, whose import read a table of a thousand pointers in its seeds, each to a stub that jumps to code of its own.</summary>
    private sealed class SeedsAThousandStubs : StandInEngine
    {
        public static string Slot(int slot) => $"{0x3000 + (4 * slot):x8}";

        public static string Target(int slot) => $"{0x8000 + (4 * slot):x8}";

        public override async Task<OpenProgramReply> CreateProject(CreateProjectRequest request, ServerCallContext context)
        {
            var reply = await base.CreateProject(request, context);
            reply.ImportReport = new Protocol.ImportReport();
            reply.ImportReport.Seeds.AddRange(Enumerable.Range(0, 1000).Select(slot => new Protocol.SeedOutcome
            {
                Kind = "pointer",
                Address = Slot(slot),
                Outcome = "created",
                Name = $"thunk_FUN_{Target(slot)}",
                Target = $"{0x6000 + (4 * slot):x8}",
                AlsoMade = { new Protocol.MadeFunction { Entry = Target(slot), Name = $"FUN_{Target(slot)}" } },
            }));
            return reply;
        }
    }

    /// <summary>An engine with one program, which refuses every function after decoding the code for it.</summary>
    private class StandInEngine : CurrentWireFake
    {
        public override Task<PingReply> Ping(PingRequest request, ServerCallContext context) =>
            Task.FromResult(new PingReply { Message = "pong", GhidraVersion = "stand-in", ServerVersion = "stand-in", WireRevision = GhidraClient.WireRevision });

        // The project files a real import leaves, which the store reads a project as imported by.
        public override Task<OpenProgramReply> CreateProject(CreateProjectRequest request, ServerCallContext context)
        {
            Directory.CreateDirectory(request.ProjectLocation);
            File.WriteAllText(Path.Combine(request.ProjectLocation, request.ProjectName + ".gpr"), "");
            return Task.FromResult(Program());
        }

        public override Task<OpenProgramReply> OpenProgram(OpenProgramRequest request, ServerCallContext context) =>
            Task.FromResult(Program());

        public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context) =>
            Task.FromResult(new ListFunctionsReply { Success = true });

        public override Task<ListImportsReply> ListImports(ListImportsRequest request, ServerCallContext context) =>
            Task.FromResult(new ListImportsReply { Success = true });

        // An import counts the places its flow runs into bytes the language does not decode (D126).
        public override Task<FlowGapsReply> GetFlowGaps(FlowGapsRequest request, ServerCallContext context) =>
            Task.FromResult(new FlowGapsReply { Success = true });

        // An import that decoded nothing samples the bytes the file brought, and this program has no memory (D170).
        public override Task<ListMemoryBlocksReply> ListMemoryBlocks(ListMemoryBlocksRequest request, ServerCallContext context) =>
            Task.FromResult(new ListMemoryBlocksReply { Success = true });

        public override Task<DefineFunctionReply> DefineFunction(DefineFunctionRequest request, ServerCallContext context) =>
            Task.FromResult(new DefineFunctionReply { Success = true, Refusal = "not_a_function", Reason = "Unable to create function" });

        public override Task<AckReply> CloseProgram(CloseProgramRequest request, ServerCallContext context) =>
            Task.FromResult(new AckReply { Success = true });

        public override Task<RunScriptReply> RunScript(RunScriptRequest request, ServerCallContext context) =>
            Task.FromResult(new RunScriptReply { Success = true, Stdout = "ran\n", Effects = new Protocol.ScriptEffects { Complete = true } });

        private static OpenProgramReply Program() => new()
        {
            Success = true,
            ProgramName = "image.bin",
            LanguageId = "SuperH:BE:32:SH-2",
            CompilerSpec = "default",
            ImageBase = 0,
            Analyzed = true,
        };
    }

    /// <summary>An engine whose program has one function, and which gives its instruction with no masked text, as a server from before the masking does.</summary>
    private sealed class UnmaskingEngine : StandInEngine
    {
        public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context) =>
            Task.FromResult(new ListFunctionsReply { Success = true, Functions = { new FunctionInfo { Name = "made", EntryAddress = "00001000" } } });

        public override Task<InstructionsReply> GetInstructions(InstructionsRequest request, ServerCallContext context) =>
            Task.FromResult(new InstructionsReply { Success = true, Instructions = { new Protocol.Instruction { Address = "00001000", Representation = "RTS" } } });
    }

    /// <summary>
    /// An engine whose program has memory everywhere and nothing marked, which refuses the call named, at one address, and takes
    /// every other. A name stands there where the refused call is the one that would make it the caller's.
    /// </summary>
    private class RefusingEngine(string refused) : StandInEngine
    {
        public const string RefusedAt = "0x1000";
        public const string Stands = "stands_there";
        public const string Words = "refused by the stand-in";

        // An empty error is a call the engine takes.
        private string ErrorOf(string call, string address) => call == refused && address.EndsWith("1000", StringComparison.Ordinal) ? Words : "";

        public override Task<DescribeAddressReply> DescribeAddress(DescribeAddressRequest request, ServerCallContext context) =>
            Task.FromResult(new DescribeAddressReply { Success = true, Address = request.Address, MemoryBlock = "ram" });

        public override Task<ListSymbolsReply> GetSymbolsAt(SymbolsAtRequest request, ServerCallContext context)
        {
            var reply = new ListSymbolsReply { Success = true };
            if (refused == nameof(RenameSymbol))
            {
                reply.Symbols.Add(new Protocol.GhidraSymbol { Name = Stands, Address = request.Address, SymbolType = "Label", Source = "ANALYSIS", IsPrimary = true });
            }
            return Task.FromResult(reply);
        }

        public override Task<RenameSymbolReply> RenameSymbol(RenameSymbolRequest request, ServerCallContext context) =>
            Task.FromResult(ErrorOf(nameof(RenameSymbol), request.Address) is { Length: > 0 } error
                ? new RenameSymbolReply { Error = error }
                : new RenameSymbolReply { Success = true, Address = request.Address, NewName = request.NewName });

        // One it does not refuse is made, at the address asked for.
        public override Task<DefineFunctionReply> DefineFunction(DefineFunctionRequest request, ServerCallContext context) =>
            Task.FromResult(ErrorOf(nameof(DefineFunction), request.Address) is { Length: > 0 } error
                ? new DefineFunctionReply { Error = error }
                : new DefineFunctionReply { Success = true, Entry = request.Address, Name = request.Name });

        public override Task<MarkupAckReply> CreateLabel(CreateLabelRequest request, ServerCallContext context) =>
            Task.FromResult(Taken(nameof(CreateLabel), request.Address));

        public override Task<DataReply> GetDataAt(DataAtRequest request, ServerCallContext context) =>
            Task.FromResult(new DataReply { Success = true, Data = new Protocol.DataItem { Address = request.Address, DataType = "undefined", Length = 1 } });

        // No type stands until one is stated, so a check says created and so does the statement.
        public override Task<DefineStructReply> DefineStruct(DefineStructRequest request, ServerCallContext context) =>
            Task.FromResult(new DefineStructReply
            {
                Success = true,
                Changed = !request.CheckOnly,
                DefinedTypes = { new Protocol.DefinedType { Name = request.Name, Path = "/" + request.Name, Kind = "Structure", Size = 4, Outcome = "created" } },
            });

        public override Task<PreviewDataTypeReply> PreviewDataType(PreviewDataTypeRequest request, ServerCallContext context) =>
            Task.FromResult(new PreviewDataTypeReply { Success = true, Displaced = "none" });

        public override Task<ApplyDataTypeReply> ApplyDataType(ApplyDataTypeRequest request, ServerCallContext context) =>
            Task.FromResult(new ApplyDataTypeReply
            {
                Success = true,
                Data = new Protocol.DataItem { Address = request.Address, DataType = request.DataType, Length = 4, Defined = true },
                Resolved = "/" + request.DataType,
                Displaced = "none",
            });

        public override Task<CommentsReply> GetComments(CommentsRequest request, ServerCallContext context) =>
            Task.FromResult(ErrorOf(nameof(GetComments), request.Address) is { Length: > 0 } error
                ? new CommentsReply { Error = error }
                : new CommentsReply { Success = true, Address = request.Address });

        public override Task<MarkupAckReply> SetComment(SetCommentRequest request, ServerCallContext context) =>
            Task.FromResult(Taken(nameof(SetComment), request.Address));

        public override Task<BookmarksReply> GetBookmarks(BookmarksRequest request, ServerCallContext context) =>
            Task.FromResult(new BookmarksReply { Success = true });

        public override Task<MarkupAckReply> SetBookmark(SetBookmarkRequest request, ServerCallContext context) =>
            Task.FromResult(Taken(nameof(SetBookmark), request.Address));

        private MarkupAckReply Taken(string call, string address)
        {
            var error = ErrorOf(call, address);
            return new MarkupAckReply { Success = error.Length == 0, Error = error };
        }
    }

    /// <summary>An engine that fails under the write of a bookmark, no refusal and no death: the call ends in a status of its own.</summary>
    private sealed class FailingEngine() : RefusingEngine("")
    {
        public override Task<MarkupAckReply> SetBookmark(SetBookmarkRequest request, ServerCallContext context) =>
            throw new RpcException(new Status(StatusCode.DataLoss, "the call failed under the server"));
    }

    /// <summary>An engine that refuses nothing, and whose process ends under the call named, with no answer.</summary>
    private sealed class DyingEngine(string under) : RefusingEngine("")
    {
        public Action? Dies { get; set; }

        public override Task<MarkupAckReply> SetBookmark(SetBookmarkRequest request, ServerCallContext context) =>
            under == nameof(SetBookmark) ? throw Death() : base.SetBookmark(request, context);

        public override Task<EndPassReply> EndPass(EndPassRequest request, ServerCallContext context) =>
            under == nameof(EndPass) ? throw Death() : base.EndPass(request, context);

        private RpcException Death()
        {
            Dies!();
            return new RpcException(new Status(StatusCode.Unavailable, "the process has ended"));
        }
    }

    /// <summary>An engine that takes every write and cannot end a pass, kept or not; one asked to end again finds it over, as the real server does.</summary>
    private sealed class UnendingEngine() : RefusingEngine("")
    {
        private int _ends;

        public override Task<EndPassReply> EndPass(EndPassRequest request, ServerCallContext context)
        {
            if (++_ends > 1)
            {
                throw new RpcException(new Status(StatusCode.FailedPrecondition, "the pass this call belongs to has ended, so it did not run"));
            }
            Passes.End(request.Pass, FakePasses.RolledBack);
            return Task.FromResult(new EndPassReply { Error = "the engine could not" });
        }
    }

    /// <summary>An engine whose write of a comment never ends, as one under a long decode.</summary>
    private sealed class HoldingEngine() : RefusingEngine("")
    {
        private readonly TaskCompletionSource _holds = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>Done once the write has begun.</summary>
        public Task Holds => _holds.Task;

        public override async Task<MarkupAckReply> SetComment(SetCommentRequest request, ServerCallContext context)
        {
            _holds.TrySetResult();
            await Task.Delay(Timeout.Infinite, context.CancellationToken);
            return new MarkupAckReply { Success = true };
        }
    }
}

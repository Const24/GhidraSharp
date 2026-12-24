using System.Text.Json;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Protocol;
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

    /// <summary>The same engine, but every function is made, a stub under the name Ghidra computes, and a rename is refused where it is told to.</summary>
    private sealed class NamesItsOwnStubs : StandInEngine
    {
        public string RenameRefusal { get; init; } = "";

        public override Task<DefineFunctionReply> DefineFunction(DefineFunctionRequest request, ServerCallContext context) =>
            Task.FromResult(new DefineFunctionReply
            {
                Success = true,
                Entry = "00001000",
                Name = "thunk_FUN_00001002",
                Body = { new Protocol.AddressRange { Start = "00001000", End = "00001001" } },
                InstructionCount = 1,
            });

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

    /// <summary>
    /// An engine whose program has memory everywhere and nothing marked, which refuses the call named, at one address, and takes
    /// every other. A name stands there where the refused call is the one that would make it the caller's.
    /// </summary>
    private sealed class RefusingEngine(string refused) : StandInEngine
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

        public override Task<DefineFunctionReply> DefineFunction(DefineFunctionRequest request, ServerCallContext context) =>
            Task.FromResult(new DefineFunctionReply { Error = ErrorOf(nameof(DefineFunction), request.Address) });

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
}

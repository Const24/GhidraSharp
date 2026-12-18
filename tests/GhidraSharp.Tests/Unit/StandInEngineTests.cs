using Const24.GhidraSharp.Mcp.Markup;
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

        public async ValueTask DisposeAsync()
        {
            await Sessions.DisposeAsync();
            Journal.Dispose();
            await _engine.DisposeAsync();
        }
    }

    /// <summary>An engine with one program, which refuses every function after decoding the code for it.</summary>
    private sealed class StandInEngine : CurrentWireFake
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
}

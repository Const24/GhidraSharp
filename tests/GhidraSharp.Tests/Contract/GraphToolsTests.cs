using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Protocol;
using Grpc.Core;
using ModelContextProtocol;
using ProtoSvc = Const24.GhidraSharp.Protocol.GhidraSharpService;

namespace Const24.GhidraSharp.Tests.Contract;

/// <summary>
/// <c>survey_program</c> and <c>function_fingerprint</c> over the real client and a fake server: a value
/// nobody observed must not read as zero or empty, because both are real answers (D31).
/// </summary>
public sealed class GraphToolsTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static object? Memory(object survey, string field) =>
        ToolReply.Field(ToolReply.Field(survey, "memory")!, field);

    [Fact]
    public async Task A_program_with_no_block_of_that_name_has_no_text_bytes_rather_than_zero_of_them()
    {
        await using var server = await FakeServer.StartAsync<RawImageSurveyFake>();

        var survey = await GraphTools.SurveyOf(server.Client, Ct);

        Assert.Null(Memory(survey, "text_bytes"));
        Assert.Null(Memory(survey, "data_bytes"));
        Assert.Equal(3, Memory(survey, "block_count"));
        // A region mapped with nothing in it counts toward neither, even when flagged execute.
        Assert.Equal(RawImageSurveyFake.ImageSize, Memory(survey, "initialized_bytes"));
        Assert.Equal(RawImageSurveyFake.ImageSize, Memory(survey, "executable_bytes"));
    }

    [Fact]
    public async Task A_program_with_named_sections_gets_their_sizes_too()
    {
        await using var server = await FakeServer.StartAsync<SectionedSurveyFake>();

        var survey = await GraphTools.SurveyOf(server.Client, Ct);

        Assert.Equal(4096UL, Memory(survey, "text_bytes"));
        Assert.Equal(512UL, Memory(survey, "data_bytes"));
        Assert.Equal(4608UL, Memory(survey, "initialized_bytes"));
        Assert.Equal(4096UL, Memory(survey, "executable_bytes"));
    }

    [Fact]
    public async Task A_survey_counts_imported_functions_apart_and_leaves_imported_data_out()
    {
        await using var server = await FakeServer.StartAsync<SectionedSurveyFake>();

        var survey = await GraphTools.SurveyOf(server.Client, Ct);

        Assert.Equal(2, ToolReply.Field(survey, "function_count"));
        Assert.Equal(2, ToolReply.Field(survey, "external_function_count"));
    }

    private static IEnumerable<object> Items(object reply) => (IEnumerable<object>)ToolReply.Field(reply, "items")!;

    private static async Task<object> Walk(
        FakeServer server, string address, string walk, int? depth = null, string? target = null, int offset = 0, int limit = 100) =>
        await GraphTools.CallGraphOf(server.Client, address, walk, depth, target, offset, limit, Ct);

    [Fact]
    public async Task Every_edge_of_a_function_wider_than_a_page_is_reached_by_following_next_offset()
    {
        await using var server = await FakeServer.StartAsync<WideCallerFake>();

        var seen = new List<string>();
        int? next = 0;
        while (next is { } offset)
        {
            var page = await Walk(server, WideCallerFake.Root, "down", offset: offset, limit: 700);
            Assert.Equal(WideCallerFake.Callees, ToolReply.Field(page, "total"));
            seen.AddRange(Items(page).Select(row => (string)ToolReply.Field(row, "to_entry")!));
            next = (int?)ToolReply.Field(page, "next_offset");
        }

        // Past the 500 nodes the tool used to stop at, with no way to the rest.
        Assert.Equal(WideCallerFake.Callees, seen.Distinct().Count());
    }

    [Theory]
    [InlineData(CallGraphFake.Leaf, "down", null, "exhausted")]
    [InlineData(CallGraphFake.Main, "up", null, "exhausted")]
    [InlineData(CallGraphFake.Main, "down", 0, "depth")]
    [InlineData(CallGraphFake.Import, "down", null, "imported")]
    [InlineData(CallGraphFake.NotDisassembled, "down", null, "not_disassembled")]
    public async Task An_empty_walk_says_why(string address, string walk, int? depth, string stoppedBy)
    {
        await using var server = await FakeServer.StartAsync<CallGraphFake>();

        var reply = await Walk(server, address, walk, depth);

        Assert.Empty(Items(reply));
        Assert.Equal(stoppedBy, ToolReply.Field(reply, "stopped_by"));
        Assert.False(string.IsNullOrWhiteSpace((string?)ToolReply.Field(reply, "notice")));
    }

    // On a reply with rows the same caveat is noise (D31).
    [Fact]
    public async Task A_walk_with_rows_has_no_caveat()
    {
        await using var server = await FakeServer.StartAsync<CallGraphFake>();

        var reply = await Walk(server, CallGraphFake.Main, "down");

        Assert.NotEmpty(Items(reply));
        Assert.Null(ToolReply.Field(reply, "notice"));
    }

    [Fact]
    public async Task A_row_says_how_many_edges_the_depth_left_past_its_far_end()
    {
        await using var server = await FakeServer.StartAsync<CallGraphFake>();

        var reply = await Walk(server, CallGraphFake.Main, "down");

        var rows = Items(reply).ToDictionary(row => (string)ToolReply.Field(row, "to_entry")!);
        Assert.Equal(1, ToolReply.Field(rows[CallGraphFake.First], "edges_past_depth"));
        Assert.Null(ToolReply.Field(rows[CallGraphFake.Leaf], "edges_past_depth"));
        Assert.Equal("depth", ToolReply.Field(reply, "stopped_by"));
        Assert.Equal(1, ToolReply.Field(reply, "depth"));
    }

    [Fact]
    public async Task A_depth_past_the_ceiling_is_cut_and_the_reply_says_so()
    {
        await using var server = await FakeServer.StartAsync<CallGraphFake>();

        Assert.Equal(50, ToolReply.Field(await Walk(server, CallGraphFake.Main, "down", depth: 9999), "depth"));
    }

    // Asked at the placeholder's address, which a reference can name, the import's callers are still its callers.
    [Fact]
    public async Task A_loaders_placeholder_walks_as_the_import_it_stands_for()
    {
        await using var server = await FakeServer.StartAsync<CallGraphFake>();

        var reply = await Walk(server, CallGraphFake.Placeholder, "up");

        var row = Assert.Single(Items(reply));
        Assert.Equal(CallGraphFake.Stub, ToolReply.Field(row, "from_entry"));
        Assert.Equal(CallGraphFake.Import, ToolReply.Field(row, "to_entry"));
        Assert.Equal(true, ToolReply.Field(row, "thunk"));
    }

    [Fact]
    public async Task A_path_reached_gives_the_route_and_an_omitted_depth_does_not_stop_it_at_one_hop()
    {
        await using var server = await FakeServer.StartAsync<CallGraphFake>();

        var reply = await Walk(server, CallGraphFake.Main, "path", target: "third");

        Assert.Equal("reached", ToolReply.Field(reply, "goal_status"));
        Assert.Equal("target", ToolReply.Field(reply, "stopped_by"));
        Assert.Equal(
            [CallGraphFake.Main, CallGraphFake.First, CallGraphFake.Second, CallGraphFake.Third],
            ((System.Collections.IEnumerable)ToolReply.Field(reply, "path")!).Cast<object>().Select(step => (string)ToolReply.Field(step, "entry")!));
        Assert.Null(ToolReply.Field(reply, "notice"));
    }

    [Fact]
    public async Task A_search_the_depth_stopped_is_unknown_and_one_that_ran_out_of_edges_is_not_reached()
    {
        await using var server = await FakeServer.StartAsync<CallGraphFake>();

        var stopped = await Walk(server, CallGraphFake.Main, "path", depth: 1, target: "third");
        Assert.Equal("unknown", ToolReply.Field(stopped, "goal_status"));
        Assert.Equal("depth", ToolReply.Field(stopped, "stopped_by"));
        Assert.Equal(1, ToolReply.Field(ToolReply.Field(stopped, "explored")!, "depth_reached"));
        Assert.True((int)ToolReply.Field(stopped, "unexpanded_at_depth")! > 0);

        var exhausted = await Walk(server, CallGraphFake.Leaf, "path", target: "third");
        Assert.Equal("not_reached", ToolReply.Field(exhausted, "goal_status"));
        Assert.Equal("exhausted", ToolReply.Field(exhausted, "stopped_by"));
        Assert.Empty((System.Collections.IEnumerable)ToolReply.Field(exhausted, "path")!);
        Assert.False(string.IsNullOrWhiteSpace((string?)ToolReply.Field(exhausted, "notice")));
    }

    [Theory]
    [InlineData(CallGraphFake.Import, "imported")]
    [InlineData(CallGraphFake.NotDisassembled, "not_disassembled")]
    public async Task A_search_from_a_start_with_no_code_to_follow_is_unknown(string start, string stoppedBy)
    {
        await using var server = await FakeServer.StartAsync<CallGraphFake>();

        var reply = await Walk(server, start, "path", target: "third");

        Assert.Equal("unknown", ToolReply.Field(reply, "goal_status"));
        Assert.Equal(stoppedBy, ToolReply.Field(reply, "stopped_by"));
    }

    [Fact]
    public async Task A_target_name_several_functions_have_is_refused_with_their_entries()
    {
        await using var server = await FakeServer.StartAsync<CallGraphFake>();

        var refused = await Assert.ThrowsAsync<AmbiguousFunctionNameException>(() => Walk(server, CallGraphFake.Main, "path", target: "dup"));

        Assert.Equal([CallGraphFake.FirstDup, CallGraphFake.SecondDup], refused.Entries);
    }

    [Fact]
    public async Task A_target_that_is_nothing_is_refused_and_does_not_read_as_not_reached()
    {
        await using var server = await FakeServer.StartAsync<CallGraphFake>();

        await Assert.ThrowsAsync<McpException>(() => Walk(server, CallGraphFake.Main, "path", target: "no_such_thing"));
    }

    // No function has the name imports hands out when it has a namespace, so this is the only way to it by name.
    [Theory]
    [InlineData("Foo::import")]
    [InlineData(CallGraphFake.Import)]
    public async Task A_target_can_be_an_import_as_imports_lists_it(string target)
    {
        await using var server = await FakeServer.StartAsync<CallGraphFake>();

        var reply = await Walk(server, CallGraphFake.Main, "path", target: target);

        Assert.Equal("reached", ToolReply.Field(reply, "goal_status"));
        Assert.Equal(CallGraphFake.Import, ToolReply.Field(ToolReply.Field(reply, "target")!, "entry"));
    }

    [Theory]
    [InlineData("sideways", null)]
    [InlineData("path", null)]
    [InlineData("path", " ")]
    [InlineData("up", "third")]
    [InlineData("down", "third")]
    public async Task A_call_that_asks_nothing_coherent_is_refused_before_any_session_is_touched(string direction, string? target) =>
        // A null manager: reaching it would be a NullReferenceException, not this refusal.
        await Assert.ThrowsAsync<McpException>(
            () => GraphTools.CallGraph(null!, "prog_1", "0x1000", direction, target: target, ct: Ct));

    [Fact]
    public async Task A_fingerprint_reports_the_callees_and_what_was_masked()
    {
        await using var server = await FakeServer.StartAsync<ListedFunctionFake>();

        var print = await GraphTools.FingerprintOf(server.Client, "0x1000", Ct);

        Assert.Equal(4, ToolReply.Field(print, "instruction_count"));
        Assert.Equal(2, ToolReply.Field(print, "callee_count"));
        Assert.Equal(["helper"], (IEnumerable<string>)ToolReply.Field(print, "named_callees")!);
        // What the engine masked, and the bracketed plain number it leaves to this side.
        Assert.Equal(3, ToolReply.Field(print, "masked_operands"));
        Assert.StartsWith("v2:", (string)ToolReply.Field(print, "code_hash")!, StringComparison.Ordinal);
    }

    // With no masked text every function of one length would hash alike, and equal reads as the same code.
    [Fact]
    public async Task A_fingerprint_from_a_server_older_than_the_client_is_refused()
    {
        await using var server = await FakeServer.StartAsync<UnmaskedInstructionsFake>();

        await Assert.ThrowsAsync<McpException>(() => GraphTools.FingerprintOf(server.Client, "0x1000", Ct));
    }

    // The lookup by address finds an imported function, which has no code here, and the instruction read
    // then dies on an empty body. Callees of 0 beside it would read as a leaf.
    [Fact]
    public async Task A_fingerprint_of_an_imported_function_is_refused_with_the_reason()
    {
        await using var server = await FakeServer.StartAsync<ImportedFunctionFake>();

        var refused = await Assert.ThrowsAsync<McpException>(
            () => GraphTools.FingerprintOf(server.Client, "EXTERNAL:00000001", Ct));

        Assert.Contains("imported_fn", refused.Message, StringComparison.Ordinal);
        Assert.Contains("no code", refused.Message, StringComparison.Ordinal);
    }

    // A hash of no text is a normal-looking value, and callee_count 0 beside it reads as a leaf.
    [Fact]
    public async Task A_fingerprint_of_a_function_with_no_instructions_is_refused_with_the_reason()
    {
        await using var server = await FakeServer.StartAsync<UndisassembledFunctionFake>();

        var refused = await Assert.ThrowsAsync<McpException>(() => GraphTools.FingerprintOf(server.Client, "0x1000", Ct));

        Assert.Contains("not_yet_code", refused.Message, StringComparison.Ordinal);
        Assert.Contains("no instructions", refused.Message, StringComparison.Ordinal);
    }
}

/// <summary>
/// main calls first, leaf, two functions named dup, and a stub; first calls second calls third. The stub is
/// a thunk of an import, and a loader's placeholder stands for that import. One function has no instructions.
/// </summary>
internal sealed class CallGraphFake : ProtoSvc.GhidraSharpServiceBase
{
    public const string Main = "00001000";
    public const string First = "00002000";
    public const string Second = "00003000";
    public const string Third = "00004000";
    public const string Leaf = "00005000";
    public const string FirstDup = "00006000";
    public const string SecondDup = "00007000";
    public const string Stub = "00008000";
    public const string NotDisassembled = "00009000";
    public const string Placeholder = "00a00000";
    public const string Import = "EXTERNAL:00000001";

    private static readonly FunctionInfo[] Functions =
    [
        Fn("main", Main, ("first", First), ("leaf", Leaf), ("dup", FirstDup), ("dup", SecondDup), ("import", Stub)),
        Fn("first", First, ("second", Second)),
        Fn("second", Second, ("third", Third)),
        Fn("third", Third),
        Fn("leaf", Leaf),
        Fn("dup", FirstDup),
        Fn("dup", SecondDup),
        new FunctionInfo { Name = "import", EntryAddress = Stub, IsThunk = true, ThunkTargetName = "import", ThunkTargetEntry = Import },
        Fn("not_disassembled", NotDisassembled),
    ];

    private static FunctionInfo Fn(string name, string entry, params (string Name, string Entry)[] calls) => new()
    {
        Name = name,
        EntryAddress = entry,
        Calls = { calls.Select(c => c.Name) },
        CallEntries = { calls.Select(c => c.Entry) },
    };

    public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListFunctionsReply { Success = true, Functions = { Functions } });

    public override Task<FunctionDetailReply> GetFunction(FunctionRequest request, ServerCallContext context)
    {
        if (request.Name == "dup")
        {
            return Task.FromResult(new FunctionDetailReply { Success = false, Error = "two of them", AmbiguousEntries = { FirstDup, SecondDup } });
        }
        var address = request.Address.StartsWith("0x", StringComparison.Ordinal) ? request.Address[2..] : request.Address;
        if (address == Placeholder)
        {
            return Task.FromResult(Found(new Protocol.FunctionDetail { Name = "import", EntryAddress = Placeholder, ThunkTargetEntry = Import }));
        }
        if (address == Import)
        {
            return Task.FromResult(Found(new Protocol.FunctionDetail { Name = "import", EntryAddress = Import }));
        }
        var listed = Functions.FirstOrDefault(f => f.EntryAddress == address || (request.Name.Length > 0 && f.Name == request.Name));
        return Task.FromResult(listed is null
            ? new FunctionDetailReply { Success = false, Error = "no function found" }
            : Found(new Protocol.FunctionDetail { Name = listed.Name, EntryAddress = listed.EntryAddress, ThunkTargetEntry = listed.ThunkTargetEntry }));
    }

    private static FunctionDetailReply Found(Protocol.FunctionDetail detail) => new() { Success = true, Function = detail };

    public override Task<InstructionsReply> GetInstructions(InstructionsRequest request, ServerCallContext context)
    {
        var reply = new InstructionsReply { Success = true };
        if (request.Address != NotDisassembled)
        {
            reply.Instructions.Add(new Protocol.Instruction { Representation = "RET" });
        }
        return Task.FromResult(reply);
    }

    public override Task<ListImportsReply> ListImports(ListImportsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListImportsReply
        {
            Success = true,
            Imports = { new ImportInfo { Name = "Foo::import", Library = "a.so", ExternalAddress = Import, IsFunction = true } },
        });
}

internal sealed class WideCallerFake : ProtoSvc.GhidraSharpServiceBase
{
    public const string Root = "00001000";
    public const int Callees = 1200;

    public override Task<FunctionDetailReply> GetFunction(FunctionRequest request, ServerCallContext context) =>
        Task.FromResult(new FunctionDetailReply
        {
            Success = true,
            Function = new Protocol.FunctionDetail { Name = "wide", EntryAddress = Root },
        });

    public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context)
    {
        var entries = Enumerable.Range(0, Callees).Select(i => (0x10000 + i).ToString("x8", System.Globalization.CultureInfo.InvariantCulture)).ToList();
        return Task.FromResult(new ListFunctionsReply
        {
            Success = true,
            Functions =
            {
                new FunctionInfo { Name = "wide", EntryAddress = Root, Calls = { entries.Select(e => "FUN_" + e) }, CallEntries = { entries } },
            },
        });
    }
}

internal abstract class SurveyFake : ProtoSvc.GhidraSharpServiceBase
{
    protected abstract MemoryBlockInfo[] Blocks { get; }

    public override Task<ListMemoryBlocksReply> ListMemoryBlocks(ListMemoryBlocksRequest request, ServerCallContext context) =>
        Task.FromResult(new ListMemoryBlocksReply { Success = true, Blocks = { Blocks } });

    public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListFunctionsReply
        {
            Success = true,
            Functions =
            {
                new FunctionInfo { Name = "small", EntryAddress = "00001000", Size = 8 },
                new FunctionInfo { Name = "big", EntryAddress = "00002000", Size = 800 },
            },
        });

    public override Task<ListSymbolsReply> ListSymbols(ListSymbolsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListSymbolsReply { Success = true });

    public override Task<ListImportsReply> ListImports(ListImportsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListImportsReply
        {
            Success = true,
            Imports =
            {
                new ImportInfo { Name = "OpenThing", Library = "a.dll", ExternalAddress = "EXTERNAL:00000001", IsFunction = true },
                new ImportInfo { Name = "CloseThing", Library = "a.dll", ExternalAddress = "EXTERNAL:00000002", IsFunction = true },
                new ImportInfo { Name = "some_data", Library = "a.dll", ExternalAddress = "EXTERNAL:00000003", IsFunction = false },
            },
        });
}

/// <summary>Named as a raw loader names things: one image, and mapped regions with nothing in them.</summary>
internal sealed class RawImageSurveyFake : SurveyFake
{
    public const ulong ImageSize = 524288;

    protected override MemoryBlockInfo[] Blocks =>
    [
        new() { Name = "ram", Size = ImageSize, Initialized = true, Execute = true },
        new() { Name = "io", Size = 4096, Initialized = false, Execute = false },
        new() { Name = "codebyte", Size = 65536, Initialized = false, Execute = true },
    ];
}

internal sealed class SectionedSurveyFake : SurveyFake
{
    protected override MemoryBlockInfo[] Blocks =>
    [
        new() { Name = ".text", Size = 4096, Initialized = true, Execute = true },
        new() { Name = ".data", Size = 512, Initialized = true, Execute = false },
        new() { Name = ".bss", Size = 128, Initialized = false, Execute = false },
    ];
}

internal sealed class ListedFunctionFake : ProtoSvc.GhidraSharpServiceBase
{
    public override Task<FunctionDetailReply> GetFunction(FunctionRequest request, ServerCallContext context) =>
        Task.FromResult(new FunctionDetailReply
        {
            Success = true,
            Function = new Protocol.FunctionDetail { Name = "fn", EntryAddress = "00001000", Size = 16 },
        });

    public override Task<InstructionsReply> GetInstructions(InstructionsRequest request, ServerCallContext context) =>
        Task.FromResult(new InstructionsReply
        {
            Success = true,
            Instructions =
            {
                new Protocol.Instruction { Representation = "PUSH EBP", MaskedRepresentation = "PUSH EBP" },
                new Protocol.Instruction { Representation = "CALL 0x00402000", MaskedRepresentation = "CALL ADDR" },
                new Protocol.Instruction { Representation = "MOV EAX,dword ptr [0x00404000]", MaskedRepresentation = "MOV EAX,dword ptr [ADDR]" },
                new Protocol.Instruction { Representation = "LEA EAX,[0x404000]", MaskedRepresentation = "LEA EAX,[0x404000]" },
            },
        });

    public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListFunctionsReply
        {
            Success = true,
            Functions = { new FunctionInfo { Name = "fn", EntryAddress = "00001000", Calls = { "FUN_00003000", "helper" }, CallEntries = { "00003000", "00004000" } } },
        });
}

internal sealed class UnmaskedInstructionsFake : ProtoSvc.GhidraSharpServiceBase
{
    public override Task<FunctionDetailReply> GetFunction(FunctionRequest request, ServerCallContext context) =>
        Task.FromResult(new FunctionDetailReply
        {
            Success = true,
            Function = new Protocol.FunctionDetail { Name = "fn", EntryAddress = "00001000", Size = 1 },
        });

    public override Task<InstructionsReply> GetInstructions(InstructionsRequest request, ServerCallContext context) =>
        Task.FromResult(new InstructionsReply { Success = true, Instructions = { new Protocol.Instruction { Representation = "RET" } } });

    public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListFunctionsReply { Success = true, Functions = { new FunctionInfo { Name = "fn", EntryAddress = "00001000" } } });
}

internal sealed class UndisassembledFunctionFake : ProtoSvc.GhidraSharpServiceBase
{
    public override Task<FunctionDetailReply> GetFunction(FunctionRequest request, ServerCallContext context) =>
        Task.FromResult(new FunctionDetailReply
        {
            Success = true,
            Function = new Protocol.FunctionDetail { Name = "not_yet_code", EntryAddress = "00001000", Size = 1 },
        });

    public override Task<InstructionsReply> GetInstructions(InstructionsRequest request, ServerCallContext context) =>
        Task.FromResult(new InstructionsReply { Success = true });

    public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListFunctionsReply
        {
            Success = true,
            Functions = { new FunctionInfo { Name = "not_yet_code", EntryAddress = "00001000", Size = 1 } },
        });
}

internal sealed class ImportedFunctionFake : ProtoSvc.GhidraSharpServiceBase
{
    public override Task<FunctionDetailReply> GetFunction(FunctionRequest request, ServerCallContext context) =>
        Task.FromResult(new FunctionDetailReply
        {
            Success = true,
            Function = new Protocol.FunctionDetail { Name = "imported_fn", EntryAddress = "EXTERNAL:00000001" },
        });

    public override Task<InstructionsReply> GetInstructions(InstructionsRequest request, ServerCallContext context) =>
        Task.FromResult(new InstructionsReply { Success = false, Error = "NullPointerException: end is null" });

    public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListFunctionsReply
        {
            Success = true,
            Functions = { new FunctionInfo { Name = "another", EntryAddress = "00001000" } },
        });
}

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

    [Fact]
    public async Task A_fingerprint_reports_the_callees_and_what_was_masked()
    {
        await using var server = await FakeServer.StartAsync<ListedFunctionFake>();

        var print = await GraphTools.FingerprintOf(server.Client, "0x1000", Ct);

        Assert.Equal(4, ToolReply.Field(print, "instruction_count"));
        Assert.Equal(2, ToolReply.Field(print, "callee_count"));
        Assert.Equal(["helper"], (IEnumerable<string>)ToolReply.Field(print, "named_callees")!);
        // The one bracketed address. The direct call's target prints bare and stays in the hashed text.
        Assert.Equal(1, ToolReply.Field(print, "masked_operands"));
        Assert.StartsWith("v2:", (string)ToolReply.Field(print, "code_hash")!, StringComparison.Ordinal);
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
                new Protocol.Instruction { Representation = "PUSH EBP" },
                new Protocol.Instruction { Representation = "CALL 0x00402000" },
                new Protocol.Instruction { Representation = "MOV EAX,dword ptr [0x00404000]" },
                new Protocol.Instruction { Representation = "RET" },
            },
        });

    public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListFunctionsReply
        {
            Success = true,
            Functions = { new FunctionInfo { Name = "fn", EntryAddress = "00001000", Calls = { "FUN_00003000", "helper" }, CallEntries = { "00003000", "00004000" } } },
        });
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

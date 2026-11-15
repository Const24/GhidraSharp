using Const24.GhidraSharp.Mcp.Tools;
using static Const24.GhidraSharp.Tests.Integration.X86Image;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>What the decompiler says a call passes and a function reads at entry, on an x86 image written here.</summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class CallArgumentsIntegrationTests
{
    private const string Log = "00401040";
    private const string PassesAString = "00401007";
    private const string PassesAResult = "00401012";
    private const string PassesALocal = "00401023";
    private const string ReadsEcx = "00401050";
    private const string SavesEbx = "00401060";
    private const string Caller = "00401000";

    // A caller passing log a string and a number, then zero and log's own result, then one and a pointer to a local;
    // log adds its two stack arguments. Two leaves no call reaches store what ECX points at in a global, one adding a
    // global to it and the other saving EBX around it: a store the decompiler keeps, so the read of ECX stays.
    private static byte[] Image()
    {
        var image = new byte[0x4000];
        void Put(int at, params byte[] bytes) => bytes.CopyTo(image, at);
        Put(0x00, 0x6A, 0x2A, 0x68, 0x00, 0x40, 0x40, 0x00); // PUSH 0x2a; PUSH 0x404000
        Put(0x07, 0xE8, 0x34, 0, 0, 0);                  // CALL log
        Put(0x0C, 0x83, 0xC4, 0x08);                     // ADD ESP,8
        Put(0x0F, 0x50, 0x6A, 0x00);                     // PUSH EAX; PUSH 0
        Put(0x12, 0xE8, 0x29, 0, 0, 0);                  // CALL log
        Put(0x17, 0x83, 0xC4, 0x08);                     // ADD ESP,8
        Put(0x1A, 0x83, 0xEC, 0x04);                     // SUB ESP,4
        Put(0x1D, 0x8D, 0x04, 0x24, 0x50, 0x6A, 0x01);   // LEA EAX,[ESP]; PUSH EAX; PUSH 1
        Put(0x23, 0xE8, 0x18, 0, 0, 0);                  // CALL log
        Put(0x28, 0x83, 0xC4, 0x0C);                     // ADD ESP,0xc
        Put(0x2B, 0xC3);                                 // RET
        Put(0x40, 0x8B, 0x44, 0x24, 0x04);               // MOV EAX,[ESP+4]
        Put(0x44, 0x03, 0x44, 0x24, 0x08);               // ADD EAX,[ESP+8]
        Put(0x48, 0xC3);                                 // RET
        Put(0x50, 0x8B, 0x01);                           // MOV EAX,[ECX]
        Put(0x52, 0x03, 0x05, 0x00, 0x42, 0x40, 0x00);   // ADD EAX,[0x404200]
        Put(0x58, 0xA3, 0x00, 0x41, 0x40, 0x00, 0xC3);   // MOV [0x404100],EAX; RET
        Put(0x60, 0x53, 0x8B, 0x19);                     // PUSH EBX; MOV EBX,[ECX]
        Put(0x63, 0x89, 0x1D, 0x00, 0x41, 0x40, 0x00);   // MOV [0x404100],EBX
        Put(0x69, 0x5B, 0xC3);                           // POP EBX; RET
        Put(0x3000, "hello\0"u8.ToArray());
        return image;
    }

    // log's signature is recorded, as an analyst sets it: with none, the decompiler guesses a call's arguments from
    // what the caller pushes, and on this image passed log one, one and two of them (D137).
    private const string DefineTheRest = """
        import ghidra.app.script.GhidraScript;
        import ghidra.program.model.data.CharDataType;
        import ghidra.program.model.data.IntegerDataType;
        import ghidra.program.model.data.PointerDataType;
        import ghidra.program.model.listing.Function;
        import ghidra.program.model.listing.ParameterImpl;
        import ghidra.program.model.symbol.SourceType;

        public class DefineTheRest extends GhidraScript {
            @Override protected void run() throws Exception {
                if (getDataAt(toAddr(0x404000L)) == null) {
                    createAsciiString(toAddr(0x404000L));
                }
                var log = getFunctionAt(toAddr(0x401040L));
                log.setCallingConvention("__cdecl");
                log.setReturnType(IntegerDataType.dataType, SourceType.USER_DEFINED);
                log.replaceParameters(Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.USER_DEFINED,
                    new ParameterImpl("text", new PointerDataType(CharDataType.dataType), currentProgram),
                    new ParameterImpl("value", IntegerDataType.dataType, currentProgram));
                disassemble(toAddr(0x401050L));
                createFunction(toAddr(0x401050L), "reads_ecx");
                disassemble(toAddr(0x401060L));
                createFunction(toAddr(0x401060L), "saves_ebx");
            }
        }
        """;

    private static async Task<ToolBench> OpenAsync()
    {
        var bench = await ToolBench.OpenAsync(Image(), writable: true);
        await bench.RunScriptAsync("DefineTheRest", DefineTheRest);
        return bench;
    }

    [Fact]
    public async Task Each_call_passes_its_constants_and_a_result_or_a_local_is_none()
    {
        await using var bench = await OpenAsync();

        var read = await bench.ClientCallAsync(c => c.GetCallArgumentsAsync(Log, ct: Ct));

        Assert.Equal(Log, read.FunctionEntry);
        Assert.Equal(3, read.Total);
        Assert.Equal([PassesAString, PassesAResult, PassesALocal], read.Sites.Select(s => s.Address));
        Assert.All(read.Sites, s => Assert.Null(s.Error));
        Assert.Equal([0x404000UL, 0x2AUL], read.Sites[0].Arguments.Select(a => a.Constant));
        Assert.Equal("\"hello\"", read.Sites[0].Arguments[0].TargetValue);
        // Zero is a constant; log's result is not.
        Assert.Equal([0UL, null], read.Sites[1].Arguments.Select(a => a.Constant));
        // The pointer to a local folds through the stack pointer, so it is no number.
        Assert.Equal([1UL, null], read.Sites[2].Arguments.Select(a => a.Constant));
    }

    [Fact]
    public async Task A_page_starts_at_its_offset_and_the_tool_says_where_the_next_starts()
    {
        await using var bench = await OpenAsync();

        var reply = await GraphTools.CallArguments(bench.Sessions, bench.ProgramId, "0x401040", offset: 1, limit: 1, ct: Ct);

        var site = Assert.Single(ToolReply.Items(reply));
        Assert.Equal(PassesAResult, ToolReply.Field(site, "address"));
        Assert.Equal(2, ToolReply.Field(reply, "next_offset"));
    }

    // What a function reads at entry is its inputs: a register read, the stack arguments, and not a global it reads, a
    // register it only saves and restores, which the decompiler sees as untouched, or the stack pointer a pointer to a
    // local is made from.
    [Theory]
    [InlineData(ReadsEcx, new[] { "ECX:4" })]
    [InlineData(SavesEbx, new[] { "ECX:4" })]
    [InlineData(Log, new[] { "Stack[0x4]:4", "Stack[0x8]:4" })]
    [InlineData(Caller, new string[0])]
    public async Task A_decompile_names_what_the_function_reads_before_it_writes(string entry, string[] inputs)
    {
        await using var bench = await OpenAsync();

        var decompiled = await bench.ClientCallAsync(c => c.DecompileAtAsync(entry, ct: Ct));

        Assert.True(decompiled.IsSuccess, decompiled.Error);
        Assert.Equal(inputs, decompiled.Inputs);
    }
}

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
    private const string Method = "00401070";
    private const string CallsTheMethod = "0040108c";
    private const string Unrecorded = "004010a0";
    private const string CallsTheUnrecorded = "004010b7";
    private const string CallsThroughAPointer = "004010de";
    private const string CallsThroughMemory = "004010f9";
    private const string CallsNoFunction = "00401112";
    private const string NamesCdecl = "00401130";
    private const string CallsFromNoFunction = "00401202";

    // A caller passing log a string and a number, then zero and log's own result, then one and a pointer to a local;
    // log adds its two stack arguments. Two leaves no call reaches store what ECX points at in a global, one adding a
    // global to it and the other saving EBX around it: a store the decompiler keeps, so the read of ECX stays. Three
    // callers each set EDX, which no convention here passes, before their call: to method, a __thiscall the program records
    // with this in ECX and a number on the stack; to unrecorded, whose signature the program does not record; and through
    // a pointer the caller was given, which no analysis resolves. Two more call through what the pointer they were given
    // points at, and to an address the image does not reach, where no function starts; the last calls a function that
    // names __cdecl and records no parameter. Code no function holds calls the caller directly.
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
        Put(0x70, 0x8B, 0x01, 0x03, 0x44, 0x24, 0x04);   // method: MOV EAX,[ECX]; ADD EAX,[ESP+4]
        Put(0x76, 0xC2, 0x04, 0x00);                     // RET 4
        Put(0x80, 0xB9, 0x00, 0x41, 0x40, 0x00);         // MOV ECX,0x404100
        Put(0x85, 0x6A, 0x07);                           // PUSH 7
        Put(0x87, 0xBA, 0x05, 0, 0, 0);                  // MOV EDX,5
        Put(0x8C, 0xE8, 0xDF, 0xFF, 0xFF, 0xFF);         // CALL method
        Put(0x91, 0xC3);                                 // RET
        Put(0xA0, 0x8B, 0x44, 0x24, 0x04, 0xC3);         // unrecorded: MOV EAX,[ESP+4]; RET
        Put(0xB0, 0x6A, 0x2A, 0xBA, 0x05, 0, 0, 0);      // PUSH 0x2a; MOV EDX,5
        Put(0xB7, 0xE8, 0xE4, 0xFF, 0xFF, 0xFF);         // CALL unrecorded
        Put(0xBC, 0x83, 0xC4, 0x04, 0xC3);               // ADD ESP,4; RET
        Put(0xD0, 0x8B, 0x44, 0x24, 0x04);               // MOV EAX,[ESP+4]
        Put(0xD4, 0x68, 0x00, 0x40, 0x40, 0x00);         // PUSH 0x404000
        Put(0xD9, 0xBA, 0x05, 0, 0, 0);                  // MOV EDX,5
        Put(0xDE, 0xFF, 0xD0);                           // CALL EAX
        Put(0xE0, 0x83, 0xC4, 0x04, 0xC3);               // ADD ESP,4; RET
        Put(0xF0, 0x8B, 0x44, 0x24, 0x04);               // MOV EAX,[ESP+4]
        Put(0xF4, 0x68, 0x00, 0x40, 0x40, 0x00);         // PUSH 0x404000
        Put(0xF9, 0xFF, 0x50, 0x04);                     // CALL dword ptr [EAX+4]
        Put(0xFC, 0x83, 0xC4, 0x04, 0xC3);               // ADD ESP,4; RET
        Put(0x110, 0x6A, 0x03, 0xE8, 0xE9, 0xEE, 0x0F, 0x00); // PUSH 3; CALL 0x500000
        Put(0x117, 0x83, 0xC4, 0x04, 0xC3);              // ADD ESP,4; RET
        Put(0x130, 0x8B, 0x44, 0x24, 0x04, 0xC3);        // names_cdecl: MOV EAX,[ESP+4]; RET
        Put(0x140, 0x6A, 0x2B, 0xE8, 0xE9, 0xFF, 0xFF, 0xFF); // PUSH 0x2b; CALL names_cdecl
        Put(0x147, 0x83, 0xC4, 0x04, 0xC3);              // ADD ESP,4; RET
        Put(0x200, 0x6A, 0x05, 0xE8, 0xF9, 0xFD, 0xFF, 0xFF, 0xC3); // PUSH 5; CALL caller; RET, in no function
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
                long[] entries = { 0x401070L, 0x401080L, 0x4010a0L, 0x4010b0L, 0x4010d0L, 0x4010f0L, 0x401110L, 0x401130L, 0x401140L };
                String[] names = { "method", "calls_method", "unrecorded", "calls_unrecorded", "calls_through_a_pointer",
                    "calls_through_memory", "calls_no_function", "names_cdecl", "calls_names_cdecl" };
                for (int i = 0; i < entries.length; i++) {
                    disassemble(toAddr(entries[i]));
                    createFunction(toAddr(entries[i]), names[i]);
                }
                disassemble(toAddr(0x401200L));
                getFunctionAt(toAddr(0x401130L)).setCallingConvention("__cdecl");
                var method = getFunctionAt(toAddr(0x401070L));
                method.setCallingConvention("__thiscall");
                method.setReturnType(IntegerDataType.dataType, SourceType.USER_DEFINED);
                // __thiscall adds this, in ECX, before the parameters stated.
                method.replaceParameters(Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.USER_DEFINED,
                    new ParameterImpl("value", IntegerDataType.dataType, currentProgram));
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

    // Each argument says where the call passes it. log records its two parameters on the stack, so those are the places, and
    // the pointer to a local says where in the caller's frame it points: the stack pointer at the caller's entry, less 4.
    [Fact]
    public async Task Each_argument_of_a_recorded_function_is_where_the_program_records_its_parameter()
    {
        await using var bench = await OpenAsync();

        var read = await bench.ClientCallAsync(c => c.GetCallArgumentsAsync(Log, ct: Ct));

        Assert.All(read.Sites, s => Assert.Equal(
            [("Stack[0x4]:4", ArgumentStorageSource.Recorded), ("Stack[0x8]:4", ArgumentStorageSource.Recorded)],
            s.Arguments.Select(a => (a.Storage, a.StorageSource))));
        Assert.All(read.Sites, s => Assert.Null(s.Convention));
        Assert.Equal([null, -0x4L], read.Sites[2].Arguments.Select(a => a.FrameOffset));
        Assert.All(read.Sites.Take(2), s => Assert.All(s.Arguments, a => Assert.Null(a.FrameOffset)));
    }

    // method is a __thiscall: this in ECX, a parameter the convention adds, as function full writes it, then a number on the
    // stack. The caller sets EDX too, which the convention does not pass, so no argument is there.
    [Fact]
    public async Task A_recorded_thiscall_passes_this_in_a_register_and_the_rest_on_the_stack()
    {
        await using var bench = await OpenAsync();

        var read = await bench.ClientCallAsync(c => c.GetCallArgumentsAsync(Method, ct: Ct));

        var site = Assert.Single(read.Sites);
        Assert.Equal(CallsTheMethod, site.Address);
        Assert.Equal(
            [(0x404100UL, "ECX:4 (auto)", ArgumentStorageSource.Recorded), (7UL, "Stack[0x4]:4", ArgumentStorageSource.Recorded)],
            site.Arguments.Select(a => (a.Constant!.Value, a.Storage!, a.StorageSource!.Value)));
    }

    // With no signature recorded the decompiler guessed what the call passes, and the place is the convention's rule for
    // an argument there, said as such; EDX, which the convention does not pass, is no argument.
    [Fact]
    public async Task An_argument_to_a_function_with_no_recorded_signature_is_placed_by_its_convention()
    {
        await using var bench = await OpenAsync();

        var read = await bench.ClientCallAsync(c => c.GetCallArgumentsAsync(Unrecorded, ct: Ct));

        var site = Assert.Single(read.Sites);
        Assert.Equal(CallsTheUnrecorded, site.Address);
        Assert.Equal("__stdcall", site.Convention);
        var argument = Assert.Single(site.Arguments);
        Assert.Equal((0x2AUL, "Stack[0x4]:4", ArgumentStorageSource.Convention), (argument.Constant!.Value, argument.Storage!, argument.StorageSource!.Value));
    }

    // A function that names its convention and records no parameter: the place is that convention's, not the default's.
    [Fact]
    public async Task An_argument_to_a_function_that_names_its_convention_is_placed_by_that_convention()
    {
        await using var bench = await OpenAsync();

        var read = await bench.ClientCallAsync(c => c.GetCallArgumentsAsync(NamesCdecl, ct: Ct));

        var site = Assert.Single(read.Sites);
        Assert.Equal("__cdecl", site.Convention);
        var argument = Assert.Single(site.Arguments);
        Assert.Equal((0x2BUL, "Stack[0x4]:4", ArgumentStorageSource.Convention), (argument.Constant!.Value, argument.Storage!, argument.StorageSource!.Value));
    }

    // CALL EAX, through a pointer the caller was given: no analysis resolves it, so it is no recorded call of any function,
    // and it is asked by the address flow_gaps gives it at.
    [Fact]
    public async Task A_call_through_a_pointer_is_read_by_its_address()
    {
        await using var bench = await OpenAsync();
        var gaps = await GraphTools.FlowGapSites(bench.Sessions, bench.ProgramId, ["unresolved_call_site"], ct: Ct);
        var unresolved = ((System.Collections.IEnumerable)ToolReply.Field(gaps, "sites")!).Cast<object>().Select(r => ToolReply.Field(r, "address")).ToList();
        Assert.Contains(CallsThroughAPointer, unresolved);
        Assert.Contains(CallsThroughMemory, unresolved);

        var read = await bench.ClientCallAsync(c => c.GetCallSiteArgumentsAsync(CallsThroughAPointer, ct: Ct));

        Assert.Equal(("", 1), (read.FunctionEntry, read.Total));
        var site = Assert.Single(read.Sites);
        Assert.Equal((CallsThroughAPointer, "004010d0", "__stdcall"), (site.Address, site.CallerEntry, site.Convention));
        var argument = Assert.Single(site.Arguments);
        Assert.Equal((0x404000UL, "Stack[0x4]:4", ArgumentStorageSource.Convention), (argument.Constant!.Value, argument.Storage!, argument.StorageSource!.Value));

        var reply = await GraphTools.CallArguments(bench.Sessions, bench.ProgramId, callSite: "0x4010de", ct: Ct);
        Assert.Equal(GraphTools.NoFunctionCalled, ToolReply.Field(reply, "signature_note"));
        var shown = ((System.Collections.IEnumerable)ToolReply.Field(Assert.Single(ToolReply.Items(reply)), "arguments")!).Cast<object>().Single();
        Assert.Equal(("Stack[0x4]:4", "convention"), ((string)ToolReply.Field(shown, "storage")!, (string)ToolReply.Field(shown, "storage_source")!));

        var throughMemory = await bench.ClientCallAsync(c => c.GetCallSiteArgumentsAsync(CallsThroughMemory, ct: Ct));
        Assert.Equal("", throughMemory.FunctionEntry);
        var memorySite = Assert.Single(throughMemory.Sites);
        Assert.Equal("__stdcall", memorySite.Convention);
        var passed = Assert.Single(memorySite.Arguments);
        Assert.Equal((0x404000UL, "Stack[0x4]:4", ArgumentStorageSource.Convention), (passed.Constant!.Value, passed.Storage!, passed.StorageSource!.Value));
    }

    // CALL 0x500000, where the image has no memory and no function starts: the decompiler has no signature for it, so the
    // place is the default convention's.
    [Fact]
    public async Task A_call_to_an_address_where_no_function_starts_is_placed_by_the_default_convention()
    {
        await using var bench = await OpenAsync();

        var reply = await GraphTools.CallArguments(bench.Sessions, bench.ProgramId, callSite: "0x" + CallsNoFunction, ct: Ct);

        Assert.Equal((null, null), (ToolReply.Field(reply, "entry"), ToolReply.Field(reply, "function")));
        Assert.Equal(GraphTools.NoFunctionCalled, ToolReply.Field(reply, "signature_note"));
        var site = Assert.Single(ToolReply.Items(reply));
        Assert.Equal("__stdcall", ToolReply.Field(site, "convention"));
        var shown = ((System.Collections.IEnumerable)ToolReply.Field(site, "arguments")!).Cast<object>().Single();
        Assert.Equal(("0x3", "Stack[0x4]:4", "convention"),
            ((string)ToolReply.Field(shown, "constant")!, (string)ToolReply.Field(shown, "storage")!, (string)ToolReply.Field(shown, "storage_source")!));
    }

    // A direct call asked by its address reads as the same call asked through its function, and names the function.
    [Fact]
    public async Task A_direct_call_asked_by_its_address_names_the_function_it_calls()
    {
        await using var bench = await OpenAsync();

        var reply = await GraphTools.CallArguments(bench.Sessions, bench.ProgramId, callSite: "0x" + PassesALocal, ct: Ct);

        Assert.Equal(("FUN_00401040", Log), (ToolReply.Field(reply, "function"), ToolReply.Field(reply, "entry")));
        var shown = ((System.Collections.IEnumerable)ToolReply.Field(Assert.Single(ToolReply.Items(reply)), "arguments")!).Cast<object>().ToList();
        Assert.Equal([null, "-0x4"], shown.Select(a => ToolReply.Field(a, "frame_offset")));
    }

    // A direct call in code no function holds has no decompiled code to read: the site says so, and the reply names no
    // function and says nothing was guessed, as nothing was.
    [Fact]
    public async Task A_call_no_function_holds_says_why_it_has_no_arguments_and_notes_no_guess()
    {
        await using var bench = await OpenAsync();

        var reply = await GraphTools.CallArguments(bench.Sessions, bench.ProgramId, callSite: "0x" + CallsFromNoFunction, ct: Ct);

        Assert.Equal((null, null, null),
            (ToolReply.Field(reply, "entry"), ToolReply.Field(reply, "function"), ToolReply.Field(reply, "signature_note")));
        var site = Assert.Single(ToolReply.Items(reply));
        Assert.Equal((CallsFromNoFunction, null), (ToolReply.Field(site, "address"), ToolReply.Field(site, "caller_entry")));
        Assert.Contains("no function holds this call", (string)ToolReply.Field(site, "error")!, StringComparison.Ordinal);
    }

    // The instruction after a call is refused as itself, not read as the call before it, and the refusal names it.
    [Theory]
    [InlineData("00401000", "is no call")]            // PUSH 0x2a
    [InlineData("00401002", "is no call")]            // PUSH 0x404000, after PUSH 0x2a
    [InlineData("00401008", "no instruction starts")] // inside the CALL at 00401007
    [InlineData("0040100c", "is no call")]            // ADD ESP,8, after CALL log
    [InlineData("004010e0", "is no call")]            // ADD ESP,4, after CALL EAX
    public async Task A_call_site_that_is_no_call_instruction_is_refused(string at, string why)
    {
        await using var bench = await OpenAsync();

        var refused = await Assert.ThrowsAsync<GhidraException>(
            () => bench.ClientCallAsync(c => c.GetCallSiteArgumentsAsync(at, ct: Ct)));

        Assert.Contains(why, refused.Message, StringComparison.Ordinal);
        Assert.Contains($"at {at},", refused.Message, StringComparison.Ordinal);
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

using Const24.GhidraSharp.Mcp.Tools;
using static Const24.GhidraSharp.Tests.Integration.X86Image;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>Which instructions read and write a base plus an offset, on an x86 image written here.</summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class FieldAccessIntegrationTests
{
    private const string Fields = "00401000";
    private const string Loop = "00401020";
    private const string PassesAField = "00401040";
    private const string Deref = "00401060";
    private const string KeepsThisInAGlobal = "00401080";
    private const string UsesAResult = "004010a0";

    // Seven functions that reach memory seven ways. fields reads ECX+0x1c, writes ECX+0x20, reads what ECX+4 points at
    // and writes a global; loop reads through ECX as it moves; passes_a_field hands ECX+0x1c to deref, which reads its
    // stack argument; keeps_this_in_a_global stores ECX in a global, calls, then reads through the global;
    // uses_a_result reads what a call returns; reads_a_global reads a fixed address.
    private static byte[] Image()
    {
        var image = new byte[0x4000];
        void Put(int at, params byte[] bytes) => bytes.CopyTo(image, at);
        Put(0x00, 0x8B, 0x41, 0x1C);                     // MOV EAX,[ECX+0x1c]
        Put(0x03, 0x83, 0xC0, 0x01);                     // ADD EAX,1
        Put(0x06, 0x89, 0x41, 0x20);                     // MOV [ECX+0x20],EAX
        Put(0x09, 0x8B, 0x51, 0x04);                     // MOV EDX,[ECX+4]
        Put(0x0C, 0x8B, 0x42, 0x10);                     // MOV EAX,[EDX+0x10]
        Put(0x0F, 0xA3, 0x00, 0x41, 0x40, 0x00);         // MOV [0x404100],EAX
        Put(0x14, 0xC3);                                 // RET

        Put(0x20, 0x33, 0xC0);                           // XOR EAX,EAX
        Put(0x22, 0xBA, 0x04, 0x00, 0x00, 0x00);         // MOV EDX,4
        Put(0x27, 0x03, 0x01);                           // ADD EAX,[ECX]
        Put(0x29, 0x83, 0xC1, 0x04);                     // ADD ECX,4
        Put(0x2C, 0x4A, 0x75, 0xF8);                     // DEC EDX; JNZ 0x401027
        Put(0x2F, 0xC3);                                 // RET

        Put(0x40, 0x8D, 0x41, 0x1C);                     // LEA EAX,[ECX+0x1c]
        Put(0x43, 0x50, 0xE8, 0x17, 0, 0, 0);            // PUSH EAX; CALL deref
        Put(0x49, 0x83, 0xC4, 0x04);                     // ADD ESP,4
        Put(0x4C, 0xC3);                                 // RET

        Put(0x60, 0x8B, 0x44, 0x24, 0x04);               // MOV EAX,[ESP+4]
        Put(0x64, 0x8B, 0x00);                           // MOV EAX,[EAX]
        Put(0x66, 0xC3);                                 // RET

        Put(0x80, 0x89, 0x0D, 0x00, 0x43, 0x40, 0x00);   // MOV [0x404300],ECX
        Put(0x86, 0xE8, 0x35, 0, 0, 0);                  // CALL reads_a_global
        Put(0x8B, 0x8B, 0x15, 0x00, 0x43, 0x40, 0x00);   // MOV EDX,[0x404300]
        Put(0x91, 0x8B, 0x42, 0x1C);                     // MOV EAX,[EDX+0x1c]
        Put(0x94, 0xC3);                                 // RET

        Put(0xA0, 0xE8, 0x1B, 0, 0, 0);                  // CALL reads_a_global
        Put(0xA5, 0x8B, 0x40, 0x08);                     // MOV EAX,[EAX+8]
        Put(0xA8, 0xC3);                                 // RET

        Put(0xC0, 0xA1, 0x00, 0x42, 0x40, 0x00);         // MOV EAX,[0x404200]
        Put(0xC5, 0xC3);                                 // RET
        return image;
    }

    // deref's signature is recorded, as an analyst sets it: with none the decompiler guesses what a call passes (D137).
    private const string DefineThem = """
        import ghidra.app.script.GhidraScript;
        import ghidra.program.model.data.IntegerDataType;
        import ghidra.program.model.data.PointerDataType;
        import ghidra.program.model.listing.Function;
        import ghidra.program.model.listing.ParameterImpl;
        import ghidra.program.model.symbol.SourceType;

        public class DefineThem extends GhidraScript {
            @Override protected void run() throws Exception {
                long[] entries = { 0x401000L, 0x401020L, 0x401040L, 0x401060L, 0x401080L, 0x4010a0L, 0x4010c0L };
                String[] names = { "fields", "loop", "passes_a_field", "deref", "keeps_this_in_a_global", "uses_a_result", "reads_a_global" };
                for (int i = 0; i < entries.length; i++) {
                    disassemble(toAddr(entries[i]));
                    Function f = getFunctionAt(toAddr(entries[i]));
                    if (f == null) {
                        f = createFunction(toAddr(entries[i]), names[i]);
                    } else {
                        f.setName(names[i], SourceType.USER_DEFINED);
                    }
                    f.setReturnType(IntegerDataType.dataType, SourceType.USER_DEFINED);
                }
                var deref = getFunctionAt(toAddr(0x401060L));
                deref.setCallingConvention("__cdecl");
                deref.replaceParameters(Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.USER_DEFINED,
                    new ParameterImpl("place", new PointerDataType(IntegerDataType.dataType), currentProgram));
            }
        }
        """;

    private static async Task<ToolBench> OpenAsync()
    {
        var bench = await ToolBench.OpenAsync(Image(), writable: true);
        await bench.RunScriptAsync("DefineThem", DefineThem);
        return bench;
    }


    private static string Row(FieldAccess a) =>
        $"{a.Address} {a.Kind} {a.Base ?? "-"} {(a.Offset < 0 ? "-" : "")}0x{Math.Abs(a.Offset):x} {a.Size}"
        + (a.IsIndexed ? " indexed" : "") + (a.BaseMayHaveChanged ? " may_have_changed" : "")
        + (a.MergedWith.Count > 0 ? " with " + string.Join(",", a.MergedWith) : "") + (a.IsWiderThanInstruction ? " wider" : "");

    // The load at 0040100c is [EDX+0x10] with EDX read from ECX+4: its base is what ECX+4 holds, not ECX, which is what
    // a search for the instruction's bytes cannot say. The store at 00401006 writes a value plus one, which is no address
    // of anything, and the write to 0x404100 is a fixed address, which the references have.
    [Fact]
    public async Task Each_access_names_what_its_address_is_made_from_and_how_far_from_it()
    {
        await using var bench = await OpenAsync();

        var read = await bench.ClientCallAsync(c => c.GetFieldAccessesAsync([Fields], ct: Ct));

        Assert.Equal(
            [
                "00401000 Read ECX 0x1c 4",
                "00401006 Write ECX 0x20 4",
                "00401009 Read ECX 0x4 4",
                "0040100c Read *(ECX+0x4) 0x10 4",
            ],
            read.Accesses.Select(Row));
        Assert.All(read.Accesses, a => Assert.Equal("fields", a.FunctionName));
        Assert.Equal("in_ECX", read.Accesses[0].Variable);
    }

    // Over every function, by a register under another of its names: the read in fields, the address handed to deref, and
    // the read through a copy of ECX a call between may have changed, which says so. The loop's read is not among them.
    [Fact]
    public async Task A_base_and_an_offset_keep_the_accesses_that_match_over_every_function()
    {
        await using var bench = await OpenAsync();

        var read = await bench.ClientCallAsync(c => c.GetFieldAccessesAsync(onBase: "cx", fieldOffset: 0x1c, ct: Ct));

        Assert.Equal(7, read.Total);
        Assert.Equal(7, read.FunctionsRead);
        Assert.Null(read.StoppedBy);
        Assert.Empty(read.Failures);
        Assert.Equal(
            [
                "00401000 Read ECX 0x1c 4",
                "00401044 Address ECX 0x1c 0",
                "00401091 Read ECX 0x1c 4 may_have_changed",
            ],
            read.Accesses.Select(Row));
        Assert.Equal([Fields, PassesAField, KeepsThisInAGlobal], read.Accesses.Select(a => a.FunctionEntry));
    }

    // ADD EAX,[ECX] with ECX stepping by four each turn reads ECX+0 on the first turn only. One pass over the instructions
    // calls that ECX+0; the decompiler has a join there, so the row has no base and names the variable.
    [Fact]
    public async Task A_pointer_that_moves_in_a_loop_has_no_base()
    {
        await using var bench = await OpenAsync();

        var all = await bench.ClientCallAsync(c => c.GetFieldAccessesAsync([Loop], ct: Ct));
        var onEcx = await bench.ClientCallAsync(c => c.GetFieldAccessesAsync([Loop], onBase: "ECX", ct: Ct));

        var row = Assert.Single(all.Accesses);
        Assert.Equal("00401027 Read - 0x0 4", Row(row));
        Assert.Equal("in_ECX", row.Variable);
        Assert.Empty(onEcx.Accesses);
    }

    // A field is kept when an access touches any of its bytes: the four-byte read at 0x1c covers 0x1e, and an eight-byte
    // field at 0x1c takes in the write at 0x20.
    [Theory]
    [InlineData(0x1e, 1, new[] { "00401000" })]
    [InlineData(0x1c, 8, new[] { "00401000", "00401006" })]
    [InlineData(0x18, 4, new string[0])]
    public async Task An_offset_keeps_each_access_that_touches_the_field(long fieldOffset, int fieldSize, string[] instructions)
    {
        await using var bench = await OpenAsync();

        var read = await bench.ClientCallAsync(c => c.GetFieldAccessesAsync([Fields], "ECX", fieldOffset, fieldSize, ct: Ct));

        Assert.Equal(instructions, read.Accesses.Select(a => a.Address));
    }

    // A stack argument is a base under the name decompile's inputs give it and under the decompiler's name for it, and
    // what a call returns is one under the calling instruction.
    [Fact]
    public async Task A_stack_argument_and_a_call_result_are_bases()
    {
        await using var bench = await OpenAsync();

        var byName = await bench.ClientCallAsync(c => c.GetFieldAccessesAsync([Deref, UsesAResult], onBase: "place", ct: Ct));
        var byCall = await bench.ClientCallAsync(c => c.GetFieldAccessesAsync(onBase: "call(004010a0)", ct: Ct));

        Assert.Equal(2, byName.Total);
        Assert.Equal(["00401064 Read Stack[0x4] 0x0 4"], byName.Accesses.Select(Row));
        Assert.Equal(["004010a5 Read call(004010a0) 0x8 4"], byCall.Accesses.Select(Row));
    }

    // A page is whole functions: it ends at its limit, or after the function that takes it to the rows asked for, and
    // either way the next page starts after the last function read.
    [Fact]
    public async Task A_page_ends_at_its_limit_or_its_rows_and_says_where_the_next_starts()
    {
        await using var bench = await OpenAsync();

        var byRows = await bench.ClientCallAsync(c => c.GetFieldAccessesAsync(maxRows: 1, ct: Ct));
        var second = await GraphTools.FieldAccess(bench.Sessions, bench.ProgramId, offset: 1, limit: 2, ct: Ct);

        Assert.Equal(1, byRows.FunctionsRead);
        Assert.Equal("rows", byRows.StoppedBy);
        Assert.Equal(4, byRows.Accesses.Count);
        Assert.Equal(7, ToolReply.Field(second, "total"));
        Assert.Equal(2, ToolReply.Field(second, "functions_read"));
        Assert.Equal(3, ToolReply.Field(second, "next_offset"));
        Assert.Equal([Loop, PassesAField], ToolReply.Items(second).Select(i => ToolReply.Field(i, "function_entry")).Distinct());
    }

    // Memory at a fixed address has no row here, so a base that is one is sent to where its reads and writes are, and a
    // match that finds nothing says how many functions it read.
    [Fact]
    public async Task A_fixed_address_is_refused_as_a_base_and_an_empty_match_says_what_it_read()
    {
        await using var bench = await OpenAsync();

        var refused = await Assert.ThrowsAsync<ModelContextProtocol.McpException>(
            () => GraphTools.FieldAccess(bench.Sessions, bench.ProgramId, @base: "0x404100", ct: Ct));
        var fromTheServer = await Assert.ThrowsAsync<GhidraException>(
            () => bench.ClientCallAsync(c => c.GetFieldAccessesAsync(onBase: "0x404100", ct: Ct)));
        var nothing = await GraphTools.FieldAccess(bench.Sessions, bench.ProgramId, fieldOffset: "0x7c", @base: "ECX", ct: Ct);

        Assert.Contains("xrefs", refused.Message, StringComparison.Ordinal);
        Assert.Contains("fixed address", fromTheServer.Message, StringComparison.Ordinal);
        Assert.Empty(ToolReply.Items(nothing));
        Assert.Contains("in the 7 functions read", (string)ToolReply.Field(nothing, "notice")!, StringComparison.Ordinal);
    }

    // Three functions that index: a table at a fixed address by a scaled register, read in the image and written outside
    // it, where a device's registers are; a byte table at a fixed address by a register widened from a byte; and, the
    // control, an array at EDX+8 by a scaled register.
    private static byte[] TableImage()
    {
        var image = new byte[0x4000];
        void Put(int at, params byte[] bytes) => bytes.CopyTo(image, at);
        Put(0x00, 0x8B, 0x04, 0x8D, 0x00, 0x40, 0x40, 0x00);   // MOV EAX,[ECX*4+0x404000]
        Put(0x07, 0x89, 0x04, 0x95, 0x00, 0x60, 0x00, 0x40);   // MOV [EDX*4+0x40006000],EAX
        Put(0x0E, 0xC3);                                       // RET

        Put(0x20, 0x0F, 0xB6, 0xC1);                           // MOVZX EAX,CL
        Put(0x23, 0x8A, 0x80, 0x00, 0x41, 0x40, 0x00);         // MOV AL,[EAX+0x404100]
        Put(0x29, 0xC3);                                       // RET

        Put(0x40, 0x8B, 0x44, 0x8A, 0x08);                     // MOV EAX,[EDX+ECX*4+8]
        Put(0x44, 0xC3);                                       // RET
        return image;
    }

    private const string DefineTables = """
        import ghidra.app.script.GhidraScript;
        import ghidra.program.model.data.IntegerDataType;
        import ghidra.program.model.listing.Function;
        import ghidra.program.model.symbol.SourceType;

        public class DefineTables extends GhidraScript {
            @Override protected void run() throws Exception {
                long[] entries = { 0x401000L, 0x401020L, 0x401040L };
                String[] names = { "indexes_a_table", "indexes_a_byte_table", "indexes_an_array" };
                for (int i = 0; i < entries.length; i++) {
                    disassemble(toAddr(entries[i]));
                    Function f = getFunctionAt(toAddr(entries[i]));
                    if (f == null) {
                        f = createFunction(toAddr(entries[i]), names[i]);
                    } else {
                        f.setName(names[i], SourceType.USER_DEFINED);
                    }
                    f.setReturnType(IntegerDataType.dataType, SourceType.USER_DEFINED);
                }
            }
        }
        """;

    // [EDX*4+0x40006000] is a table at a fixed address and EDX its index: 0x40006000 is where the memory is, not how far
    // a field is from anything, so it is no row, as memory at a fixed address is none; the same of a byte table under an
    // index widened from CL. The table inside the image is in the references. An index into an array a register points
    // at is a row on that register, and says it is indexed.
    [Fact]
    public async Task A_table_at_a_fixed_address_is_no_row_under_its_index_and_an_array_at_a_base_is_an_indexed_one()
    {
        await using var bench = await ToolBench.OpenAsync(TableImage(), writable: true);
        await bench.RunScriptAsync("DefineTables", DefineTables);

        var read = await bench.ClientCallAsync(c => c.GetFieldAccessesAsync(ct: Ct));
        var named = await bench.ClientCallAsync(c => c.GetReferencesToAsync("00404000", Ct));

        Assert.Equal(3, read.FunctionsRead);
        Assert.Empty(read.Failures);
        Assert.Equal(["00401040 Read EDX 0x8 4 indexed"], read.Accesses.Select(Row));
        Assert.Equal(["00401000"], named.Select(r => r.FromAddress));
    }

    // Functions whose decompiled accesses are not their instructions', or whose base passes a call on the way.
    // 00401000 keeps ECX in a global and reads through the global at the head of a loop that calls; 00401020 reads after
    // the call; 004010a0 does both; 004010e0 reads a pointer through the global after a call and then through the pointer.
    // 00401040 writes a local array under an index. 00401100 returns the eight bytes at ECX+0x18 as two dword reads;
    // 00401060 the same with the second read through a copy of ECX. 00401120 and 00401140 read one byte of what an
    // int pointer points at. 00401160 stores what 00401180 returns, eight bytes, as two dword writes. 004011a0 returns
    // two dword reads with ECX moved between them; 004011c0 two whose first is also stored; 00401200 two whose first goes
    // through a copy of ECX, with another read of the same field before. 004011e0 reads three loads deep through the
    // global after a call. 00401220 is a loop that enters at its condition, with a call in an if in its body. 00401260
    // returns two dword reads after it stores a dword read through EDX. 004012c0 returns two dword reads, the first
    // through a copy of ECX, after a dead read of the same field; 004012e0 the same without the dead read. 00401300 is
    // 00401200 with the copy of ECX made through the stack, and 00401320 masks two byte reads of an int pointer with 0x1ff.
    private static byte[] ShapesImage()
    {
        var image = new byte[0x4000];
        void Put(int at, params byte[] bytes) => bytes.CopyTo(image, at);
        Put(0x00, 0x89, 0x0D, 0x00, 0x43, 0x40, 0x00);   // MOV [0x404300],ECX
        Put(0x06, 0xBE, 0x03, 0x00, 0x00, 0x00);         // MOV ESI,3
        Put(0x0B, 0x8B, 0x15, 0x00, 0x43, 0x40, 0x00);   // L: MOV EDX,[0x404300]
        Put(0x11, 0x03, 0x7A, 0x1C);                     // ADD EDI,[EDX+0x1c]
        Put(0x14, 0xE8, 0x67, 0x00, 0x00, 0x00);         // CALL 0x401080
        Put(0x19, 0x4E, 0x75, 0xEF);                     // DEC ESI; JNZ L
        Put(0x1C, 0x89, 0xF8);                           // MOV EAX,EDI
        Put(0x1E, 0xC3);                                 // RET

        Put(0x20, 0x89, 0x0D, 0x00, 0x43, 0x40, 0x00);   // MOV [0x404300],ECX
        Put(0x26, 0xBE, 0x03, 0x00, 0x00, 0x00);         // MOV ESI,3
        Put(0x2B, 0xE8, 0x50, 0x00, 0x00, 0x00);         // L: CALL 0x401080
        Put(0x30, 0x8B, 0x15, 0x00, 0x43, 0x40, 0x00);   // MOV EDX,[0x404300]
        Put(0x36, 0x8B, 0x42, 0x1C);                     // MOV EAX,[EDX+0x1c]
        Put(0x39, 0x4E, 0x75, 0xEF);                     // DEC ESI; JNZ L
        Put(0x3C, 0xC3);                                 // RET

        Put(0x40, 0x83, 0xEC, 0x20);                     // SUB ESP,0x20
        Put(0x43, 0x89, 0x0C, 0x94);                     // MOV [ESP+EDX*4],ECX
        Put(0x46, 0x8B, 0x44, 0x24, 0x04);               // MOV EAX,[ESP+4]
        Put(0x4A, 0x83, 0xC4, 0x20);                     // ADD ESP,0x20
        Put(0x4D, 0xC3);                                 // RET

        Put(0x60, 0x8B, 0xD1);                           // MOV EDX,ECX
        Put(0x62, 0x8B, 0x41, 0x18);                     // MOV EAX,[ECX+0x18]
        Put(0x65, 0x8B, 0x52, 0x1C);                     // MOV EDX,[EDX+0x1c]
        Put(0x68, 0xC3);                                 // RET

        Put(0x80, 0xA1, 0x00, 0x42, 0x40, 0x00);         // MOV EAX,[0x404200]
        Put(0x85, 0xC3);                                 // RET

        Put(0xA0, 0x89, 0x0D, 0x00, 0x43, 0x40, 0x00);   // MOV [0x404300],ECX
        Put(0xA6, 0xBE, 0x03, 0x00, 0x00, 0x00);         // MOV ESI,3
        Put(0xAB, 0x8B, 0x15, 0x00, 0x43, 0x40, 0x00);   // L: MOV EDX,[0x404300]
        Put(0xB1, 0x03, 0x7A, 0x1C);                     // ADD EDI,[EDX+0x1c]
        Put(0xB4, 0xE8, 0xC7, 0xFF, 0xFF, 0xFF);         // CALL 0x401080
        Put(0xB9, 0x8B, 0x15, 0x00, 0x43, 0x40, 0x00);   // MOV EDX,[0x404300]
        Put(0xBF, 0x03, 0x7A, 0x20);                     // ADD EDI,[EDX+0x20]
        Put(0xC2, 0x4E, 0x75, 0xE6);                     // DEC ESI; JNZ L
        Put(0xC5, 0x89, 0xF8);                           // MOV EAX,EDI
        Put(0xC7, 0xC3);                                 // RET

        Put(0xE0, 0x89, 0x0D, 0x00, 0x43, 0x40, 0x00);   // MOV [0x404300],ECX
        Put(0xE6, 0xE8, 0x95, 0xFF, 0xFF, 0xFF);         // CALL 0x401080
        Put(0xEB, 0x8B, 0x15, 0x00, 0x43, 0x40, 0x00);   // MOV EDX,[0x404300]
        Put(0xF1, 0x8B, 0x52, 0x04);                     // MOV EDX,[EDX+4]
        Put(0xF4, 0x8B, 0x42, 0x10);                     // MOV EAX,[EDX+0x10]
        Put(0xF7, 0xC3);                                 // RET

        Put(0x100, 0x8B, 0x41, 0x18);                    // MOV EAX,[ECX+0x18]
        Put(0x103, 0x8B, 0x51, 0x1C);                    // MOV EDX,[ECX+0x1c]
        Put(0x106, 0xC3);                                // RET

        Put(0x120, 0x8A, 0x41, 0x48);                    // MOV AL,[ECX+0x48]
        Put(0x123, 0xC3);                                // RET

        Put(0x140, 0xF6, 0x41, 0x48, 0x01);              // TEST byte ptr [ECX+0x48],1
        Put(0x144, 0x0F, 0x95, 0xC0);                    // SETNZ AL
        Put(0x147, 0xC3);                                // RET

        Put(0x160, 0x56, 0x8B, 0xF1);                    // PUSH ESI; MOV ESI,ECX
        Put(0x163, 0xE8, 0x18, 0x00, 0x00, 0x00);        // CALL 0x401180
        Put(0x168, 0x89, 0x06);                          // MOV [ESI],EAX
        Put(0x16A, 0x89, 0x56, 0x04);                    // MOV [ESI+4],EDX
        Put(0x16D, 0x5E, 0xC3);                          // POP ESI; RET

        Put(0x180, 0xA1, 0x00, 0x42, 0x40, 0x00);        // MOV EAX,[0x404200]
        Put(0x185, 0x8B, 0x15, 0x04, 0x42, 0x40, 0x00);  // MOV EDX,[0x404204]
        Put(0x18B, 0xC3);                                // RET

        Put(0x1A0, 0x8B, 0x41, 0x18);                    // MOV EAX,[ECX+0x18]
        Put(0x1A3, 0x83, 0xC1, 0x08);                    // ADD ECX,8
        Put(0x1A6, 0x8B, 0x51, 0x14);                    // MOV EDX,[ECX+0x14]
        Put(0x1A9, 0xC3);                                // RET

        Put(0x1C0, 0x8B, 0x41, 0x18);                    // MOV EAX,[ECX+0x18]
        Put(0x1C3, 0x8B, 0x51, 0x1C);                    // MOV EDX,[ECX+0x1c]
        Put(0x1C6, 0x89, 0x41, 0x40);                    // MOV [ECX+0x40],EAX
        Put(0x1C9, 0xC3);                                // RET

        Put(0x1E0, 0x89, 0x0D, 0x00, 0x43, 0x40, 0x00);  // MOV [0x404300],ECX
        Put(0x1E6, 0xE8, 0x95, 0xFE, 0xFF, 0xFF);        // CALL 0x401080
        Put(0x1EB, 0x8B, 0x15, 0x00, 0x43, 0x40, 0x00);  // MOV EDX,[0x404300]
        Put(0x1F1, 0x8B, 0x52, 0x04);                    // MOV EDX,[EDX+4]
        Put(0x1F4, 0x8B, 0x52, 0x08);                    // MOV EDX,[EDX+8]
        Put(0x1F7, 0x8B, 0x42, 0x10);                    // MOV EAX,[EDX+0x10]
        Put(0x1FA, 0xC3);                                // RET

        Put(0x200, 0x8B, 0xD1);                          // MOV EDX,ECX
        Put(0x202, 0x8B, 0x59, 0x18);                    // MOV EBX,[ECX+0x18]
        Put(0x205, 0x89, 0x59, 0x40);                    // MOV [ECX+0x40],EBX
        Put(0x208, 0x8B, 0x42, 0x18);                    // MOV EAX,[EDX+0x18]
        Put(0x20B, 0x8B, 0x51, 0x1C);                    // MOV EDX,[ECX+0x1c]
        Put(0x20E, 0xC3);                                // RET

        Put(0x220, 0x89, 0x0D, 0x00, 0x43, 0x40, 0x00);  // MOV [0x404300],ECX
        Put(0x226, 0xEB, 0x19);                          // JMP C
        Put(0x228, 0x85, 0xDB);                          // B: TEST EBX,EBX
        Put(0x22A, 0x74, 0x05);                          // JZ 0x401231
        Put(0x22C, 0xE8, 0x4F, 0xFE, 0xFF, 0xFF);        // CALL 0x401080
        Put(0x231, 0x8B, 0x15, 0x00, 0x43, 0x40, 0x00);  // MOV EDX,[0x404300]
        Put(0x237, 0x03, 0x7A, 0x20);                    // ADD EDI,[EDX+0x20]
        Put(0x23A, 0x4E, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90); // DEC ESI; NOP
        Put(0x241, 0x8B, 0x15, 0x00, 0x43, 0x40, 0x00);  // C: MOV EDX,[0x404300]
        Put(0x247, 0x03, 0x7A, 0x1C);                    // ADD EDI,[EDX+0x1c]
        Put(0x24A, 0x85, 0xF6);                          // TEST ESI,ESI
        Put(0x24C, 0x75, 0xDA);                          // JNZ B
        Put(0x24E, 0x89, 0xF8);                          // MOV EAX,EDI
        Put(0x250, 0xC3);                                // RET

        Put(0x260, 0x8B, 0x5A, 0x04);                    // MOV EBX,[EDX+4]
        Put(0x263, 0x89, 0x59, 0x40);                    // MOV [ECX+0x40],EBX
        Put(0x266, 0x8B, 0x41, 0x18);                    // MOV EAX,[ECX+0x18]
        Put(0x269, 0x8B, 0x51, 0x1C);                    // MOV EDX,[ECX+0x1c]
        Put(0x26C, 0xC3);                                // RET

        Put(0x2C0, 0x8B, 0xD1);                          // MOV EDX,ECX
        Put(0x2C2, 0x8B, 0x59, 0x18);                    // MOV EBX,[ECX+0x18]
        Put(0x2C5, 0x8B, 0x42, 0x18);                    // MOV EAX,[EDX+0x18]
        Put(0x2C8, 0x8B, 0x51, 0x1C);                    // MOV EDX,[ECX+0x1c]
        Put(0x2CB, 0xC3);                                // RET

        Put(0x2E0, 0x8B, 0xD1);                          // MOV EDX,ECX
        Put(0x2E2, 0x8B, 0x42, 0x18);                    // MOV EAX,[EDX+0x18]
        Put(0x2E5, 0x8B, 0x51, 0x1C);                    // MOV EDX,[ECX+0x1c]
        Put(0x2E8, 0xC3);                                // RET

        Put(0x300, 0x51, 0x5A, 0x8B, 0x59, 0x18);        // PUSH ECX; POP EDX; MOV EBX,[ECX+0x18]
        Put(0x305, 0x89, 0x59, 0x40);                    // MOV [ECX+0x40],EBX
        Put(0x308, 0x8B, 0x42, 0x18);                    // MOV EAX,[EDX+0x18]
        Put(0x30B, 0x8B, 0x51, 0x1C);                    // MOV EDX,[ECX+0x1c]
        Put(0x30E, 0xC3);                                // RET

        Put(0x320, 0x8A, 0x41, 0x48);                    // MOV AL,[ECX+0x48]
        Put(0x323, 0x8A, 0x61, 0x49);                    // MOV AH,[ECX+0x49]
        Put(0x326, 0x66, 0x25, 0xFF, 0x01);              // AND AX,0x1ff
        Put(0x32A, 0xC3);                                // RET
        return image;
    }

    // Those that return eight bytes are typed so, the one that stores eight takes a pointer to them, and the three that read
    // bytes take an int pointer, as an analyst who knows the field at 0x48 of the structure is an int would type them; the
    // one that masks two bytes returns an unsigned short, so the mask is on the decompiler's two-byte read itself.
    private const string DefineShapes = """
        import ghidra.app.script.GhidraScript;
        import ghidra.program.model.data.CharDataType;
        import ghidra.program.model.data.IntegerDataType;
        import ghidra.program.model.data.LongLongDataType;
        import ghidra.program.model.data.PointerDataType;
        import ghidra.program.model.data.UnsignedShortDataType;
        import ghidra.program.model.data.VoidDataType;
        import ghidra.program.model.listing.Function;
        import ghidra.program.model.listing.ParameterImpl;
        import ghidra.program.model.symbol.SourceType;

        public class DefineShapes extends GhidraScript {
            @Override protected void run() throws Exception {
                long[] entries = { 0x401000L, 0x401020L, 0x401040L, 0x401060L, 0x401080L, 0x4010a0L, 0x4010e0L, 0x401100L, 0x401120L, 0x401140L,
                    0x401160L, 0x401180L, 0x4011a0L, 0x4011c0L, 0x4011e0L, 0x401200L, 0x401220L, 0x401260L, 0x4012c0L,
                    0x4012e0L, 0x401300L, 0x401320L };
                for (int i = 0; i < entries.length; i++) {
                    disassemble(toAddr(entries[i]));
                    Function f = getFunctionAt(toAddr(entries[i]));
                    if (f == null) {
                        f = createFunction(toAddr(entries[i]), "f" + i);
                    } else {
                        f.setName("f" + i, SourceType.USER_DEFINED);
                    }
                    f.setReturnType(IntegerDataType.dataType, SourceType.USER_DEFINED);
                }
                for (long entry : new long[] { 0x401060L, 0x401100L, 0x401180L, 0x4011a0L, 0x4011c0L, 0x401200L, 0x401260L, 0x4012c0L,
                    0x4012e0L, 0x401300L }) {
                    getFunctionAt(toAddr(entry)).setReturnType(LongLongDataType.dataType, SourceType.USER_DEFINED);
                }
                Function stores = getFunctionAt(toAddr(0x401160L));
                stores.setCallingConvention("__fastcall");
                stores.setReturnType(VoidDataType.dataType, SourceType.USER_DEFINED);
                stores.replaceParameters(Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.USER_DEFINED,
                    new ParameterImpl("p", new PointerDataType(LongLongDataType.dataType), currentProgram));
                for (long entry : new long[] { 0x401120L, 0x401140L, 0x401320L }) {
                    Function f = getFunctionAt(toAddr(entry));
                    f.setCallingConvention("__fastcall");
                    f.setReturnType(entry == 0x401320L ? UnsignedShortDataType.dataType : CharDataType.dataType, SourceType.USER_DEFINED);
                    f.replaceParameters(Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.USER_DEFINED,
                        new ParameterImpl("ints", new PointerDataType(IntegerDataType.dataType), currentProgram));
                }
            }
        }
        """;

    private static async Task<ToolBench> OpenShapesAsync()
    {
        var bench = await ToolBench.OpenAsync(ShapesImage(), writable: true);
        await bench.RunScriptAsync("DefineShapes", DefineShapes);
        return bench;
    }

    // The decompiler reads ECX+0x18 and ECX+0x1c as one eight-byte value, at the second instruction. Each instruction is a
    // row with its own four bytes and names the other, so a search for the field at 0x18 finds the instruction that reads
    // it and not the one that reads its neighbor; the tool's rows carry the same.
    [Fact]
    public async Task Two_instructions_the_decompiler_reads_as_one_value_are_a_row_each_with_their_own_bytes()
    {
        await using var bench = await OpenShapesAsync();

        var all = await bench.ClientCallAsync(c => c.GetFieldAccessesAsync(["00401100"], ct: Ct));
        var low = await bench.ClientCallAsync(c => c.GetFieldAccessesAsync(["00401100"], onBase: "ECX", fieldOffset: 0x18, fieldSize: 4, ct: Ct));
        var high = await bench.ClientCallAsync(c => c.GetFieldAccessesAsync(["00401100"], onBase: "ECX", fieldOffset: 0x1c, fieldSize: 4, ct: Ct));
        var tool = await GraphTools.FieldAccess(bench.Sessions, bench.ProgramId, functions: ["00401100"], ct: Ct);

        Assert.Equal(
            ["00401100 Read ECX 0x18 4 with 00401103", "00401103 Read ECX 0x1c 4 with 00401100"],
            all.Accesses.Select(Row));
        Assert.Equal(["00401100"], low.Accesses.Select(a => a.Address));
        Assert.Equal(["00401103"], high.Accesses.Select(a => a.Address));
        Assert.Equal(
            [["00401103"], ["00401100"]],
            ToolReply.Items(tool).Select(i => (IEnumerable<string>)ToolReply.Field(i, "merged_with")!));
    }

    // The two dword writes of what a call returned are one eight-byte store to the decompiler, and a row each here.
    [Fact]
    public async Task Two_instructions_the_decompiler_writes_as_one_value_are_a_row_each_with_their_own_bytes()
    {
        await using var bench = await OpenShapesAsync();

        var all = await bench.ClientCallAsync(c => c.GetFieldAccessesAsync(["00401160"], ct: Ct));
        var high = await bench.ClientCallAsync(c => c.GetFieldAccessesAsync(["00401160"], onBase: "ECX", fieldOffset: 4, fieldSize: 4, ct: Ct));

        Assert.Equal(
            ["00401168 Write ECX 0x0 4 with 0040116a", "0040116a Write ECX 0x4 4 with 00401168"],
            all.Accesses.Select(Row));
        Assert.Equal(["0040116a"], high.Accesses.Select(a => a.Address));
    }

    // The decompiler reads ECX+0x18 for the store and again, with ECX+0x1c, as eight bytes to return: the instruction is one
    // row, and names the other half.
    [Fact]
    public async Task An_instruction_read_for_itself_and_as_half_of_a_join_is_one_row_that_names_the_other_half()
    {
        await using var bench = await OpenShapesAsync();

        var all = await bench.ClientCallAsync(c => c.GetFieldAccessesAsync(["004011c0"], ct: Ct));

        Assert.Equal(
            ["004011c0 Read ECX 0x18 4 with 004011c3", "004011c3 Read ECX 0x1c 4 with 004011c0", "004011c6 Write ECX 0x40 4"],
            all.Accesses.Select(Row));
    }

    // A dword read through EDX stands before the two halves on ECX. It could be the other half only were the read of
    // ECX+0x18 kept for something else, as the decompiler keeps the read beside a local or an argument of the frame:
    // nothing else reads ECX+0x18 here, so each half is a row.
    [Fact]
    public async Task A_join_beside_a_read_on_another_register_is_a_row_each_where_nothing_else_keeps_its_near_half()
    {
        await using var bench = await OpenShapesAsync();

        var all = await bench.ClientCallAsync(c => c.GetFieldAccessesAsync(["00401260"], ct: Ct));

        Assert.Equal(
            [
                "00401260 Read EDX 0x4 4",
                "00401263 Write ECX 0x40 4",
                "00401266 Read ECX 0x18 4 with 00401269",
                "00401269 Read ECX 0x1c 4 with 00401266",
            ],
            all.Accesses.Select(Row));
    }

    // Which bytes of a join are whose is not told, so the row keeps the decompiler's offset and size and says so: in
    // 00401060 the second half goes through a copy of ECX; in 004011a0 ECX moves between the halves, and read as found
    // they would swap offsets; in 00401200 the other half is the read through the copy, and the read before it of the same
    // four bytes on ECX, which the decompiler keeps for the store, would have been taken for it. In 00401300 the copy goes
    // through the stack, which the look back does not follow, so the read through EDX is on another register: a rival of
    // the kept read's size, and the second claim alone leaves the join untold.
    [Fact]
    public async Task A_joined_access_whose_instructions_cannot_be_told_apart_is_one_row_marked_wider()
    {
        await using var bench = await OpenShapesAsync();

        var all = await bench.ClientCallAsync(c => c.GetFieldAccessesAsync(["00401060", "004011a0", "00401200", "00401300"], ct: Ct));

        Assert.Equal(
            [
                "00401065 Read ECX 0x18 8 wider",
                "004011a6 Read ECX 0x18 8 wider",
                "00401202 Read ECX 0x18 4",
                "00401205 Write ECX 0x40 4",
                "0040120b Read ECX 0x18 8 wider",
                "00401302 Read ECX 0x18 4",
                "00401305 Write ECX 0x40 4",
                "0040130b Read ECX 0x18 8 wider",
            ],
            all.Accesses.Select(Row));
    }

    // A register copied from the half's holds its value, so a read through the copy reaches the same bytes: in 004012e0
    // the read through EDX, a copy of ECX, is the half the decompiler joined.
    [Fact]
    public async Task A_read_through_a_copy_of_the_register_is_on_the_register()
    {
        await using var bench = await OpenShapesAsync();

        var all = await bench.ClientCallAsync(c => c.GetFieldAccessesAsync(["004012e0"], ct: Ct));

        Assert.Equal(["004012e2 Read ECX 0x18 4 with 004012e5", "004012e5 Read ECX 0x1c 4 with 004012e2"], all.Accesses.Select(Row));
    }

    // In 004012c0 the read on ECX+0x18 is dead and the decompiler joined the one through EDX, a copy of ECX: two
    // instructions reach the half, and which one the decompiler took is not told.
    [Fact]
    public async Task A_dead_read_beside_a_read_through_a_copy_leaves_the_join_untold()
    {
        await using var bench = await OpenShapesAsync();

        var all = await bench.ClientCallAsync(c => c.GetFieldAccessesAsync(["004012c0"], ct: Ct));

        Assert.Equal(["004012c8 Read ECX 0x18 8 wider"], all.Accesses.Select(Row));
    }

    [Fact]
    public async Task A_read_the_decompiler_widened_to_its_type_has_the_size_the_instruction_reads()
    {
        await using var bench = await OpenShapesAsync();

        var all = await bench.ClientCallAsync(c => c.GetFieldAccessesAsync(["00401120", "00401140"], ct: Ct));
        var beside = await bench.ClientCallAsync(
            c => c.GetFieldAccessesAsync(["00401120", "00401140"], onBase: "ECX", fieldOffset: 0x4a, fieldSize: 2, ct: Ct));

        Assert.Equal(["00401120 Read ECX 0x48 1", "00401140 Read ECX 0x48 1"], all.Accesses.Select(Row));
        Assert.Empty(beside.Accesses);
    }

    // The decompiler reads 00401320's two bytes as one and masks it with 0x1ff, which reaches past the one byte the later
    // instruction read: no cut of that byte, so the two reads are a join, a row each. Taken for a cut, they were one row of
    // the byte at 0x48 standing at the instruction that reads 0x49.
    [Fact]
    public async Task A_mask_that_reaches_past_the_bytes_the_instruction_read_is_no_cut_of_them()
    {
        await using var bench = await OpenShapesAsync();

        var all = await bench.ClientCallAsync(c => c.GetFieldAccessesAsync(["00401320"], ct: Ct));

        Assert.Equal(["00401320 Read ECX 0x48 1 with 00401323", "00401323 Read ECX 0x49 1 with 00401320"], all.Accesses.Select(Row));
    }

    // ECX is kept in a global and read back in a loop that calls. Whether the read stands before the call or after it, or
    // the loop enters at its condition and the call sits in an if, the base is ECX and the call on the way round is said;
    // and a pointer read through such a base is as unsure as the base, at every load deep.
    [Fact]
    public async Task A_base_that_passes_a_call_on_the_way_round_a_loop_or_inside_another_base_says_so()
    {
        await using var bench = await OpenShapesAsync();

        var read = await bench.ClientCallAsync(
            c => c.GetFieldAccessesAsync(["00401000", "00401020", "004010a0", "004010e0", "004011e0", "00401220"], ct: Ct));

        Assert.Equal(
            [
                "00401011 Read ECX 0x1c 4 may_have_changed",
                "00401036 Read ECX 0x1c 4 may_have_changed",
                "004010b1 Read ECX 0x1c 4 may_have_changed",
                "004010bf Read ECX 0x20 4 may_have_changed",
                "004010f1 Read ECX 0x4 4 may_have_changed",
                "004010f4 Read *(ECX+0x4) 0x10 4 may_have_changed",
                "004011f1 Read ECX 0x4 4 may_have_changed",
                "004011f4 Read *(ECX+0x4) 0x8 4 may_have_changed",
                "004011f7 Read *(*(ECX+0x4)+0x8) 0x10 4 may_have_changed",
                "00401237 Read ECX 0x20 4 may_have_changed",
                "00401247 Read ECX 0x1c 4 may_have_changed",
            ],
            read.Accesses.Select(Row));
    }

    // What the tool's description says of a local: one the decompiler holds as a location is no row, and an array of them
    // under an index is a row on the stack pointer.
    [Fact]
    public async Task A_local_array_under_an_index_is_a_row_on_the_stack_pointer()
    {
        await using var bench = await OpenShapesAsync();

        var read = await bench.ClientCallAsync(c => c.GetFieldAccessesAsync(["00401040"], ct: Ct));

        Assert.Equal(["00401043 Write ESP -0x20 4 indexed"], read.Accesses.Select(Row));
    }

    // MOV EAX,ECX; LEA RDX,[0x140008000]; MOV byte ptr [RDX+RAX],1: a table at a fixed address under a 32-bit index.
    // Widened to eight bytes the index could as well be a pointer kept in half a register, so the row stays, with no base
    // and the table's address as its offset, and the address, which the program has no memory at, has no reference.
    [Fact]
    public async Task On_a_64_bit_target_a_table_under_a_32_bit_index_is_a_row_with_no_base_and_its_address_as_offset()
    {
        var image = new byte[0x100];
        new byte[] { 0x89, 0xC8, 0x48, 0x8D, 0x15, 0xF7, 0x6F, 0x00, 0x00, 0xC6, 0x04, 0x02, 0x01, 0xC3 }.CopyTo(image, 0);
        await using var bench = await ToolBench.OpenAsync(image, writable: true, baseAddress: "0x140001000", language: "x86:LE:64:default");
        await bench.RunScriptAsync("DefineTable64", """
            import ghidra.app.script.GhidraScript;

            public class DefineTable64 extends GhidraScript {
                @Override protected void run() throws Exception {
                    disassemble(toAddr(0x140001000L));
                    if (getFunctionAt(toAddr(0x140001000L)) == null) {
                        createFunction(toAddr(0x140001000L), "writes_a_table");
                    }
                }
            }
            """);

        var read = await bench.ClientCallAsync(c => c.GetFieldAccessesAsync(ct: Ct));
        var named = await bench.ClientCallAsync(c => c.GetReferencesToAsync("140008000", Ct));

        Assert.Equal(["140001009 Write - 0x140008000 1"], read.Accesses.Select(Row));
        Assert.Empty(named);
    }

    // A local that starts null, which a call sets through its address, then is read through: 00401000 reads it once,
    // 00401060 in a loop that calls each time round, and 004010a0 starts it as ECX instead; 004010c0 starts it as the byte
    // in CL, a number, and 004010e0 as the constant 0x500000. Neither the null, the number nor the constant is a fixed
    // address or a table's index, as the call may have set the pointer, so each read is a row with no base, flagged, the
    // offset the address the start would make, and no reference names the address the null would make.
    [Fact]
    public async Task A_pointer_that_starts_null_and_a_call_sets_is_a_row_with_no_base()
    {
        var image = new byte[0x4000];
        void Put(int at, params byte[] bytes) => bytes.CopyTo(image, at);
        Put(0x00, 0x83, 0xEC, 0x08);                     // SUB ESP,8
        Put(0x03, 0xC7, 0x04, 0x24, 0, 0, 0, 0);         // MOV dword ptr [ESP],0
        Put(0x0A, 0x8D, 0x04, 0x24);                     // LEA EAX,[ESP]
        Put(0x0D, 0x50, 0xE8, 0x2D, 0, 0, 0);            // PUSH EAX; CALL sets
        Put(0x13, 0x83, 0xC4, 0x04);                     // ADD ESP,4
        Put(0x16, 0x8B, 0x04, 0x24);                     // MOV EAX,[ESP]
        Put(0x19, 0x8B, 0x40, 0x10);                     // MOV EAX,[EAX+0x10]
        Put(0x1C, 0x83, 0xC4, 0x08, 0xC3);               // ADD ESP,8; RET

        Put(0x40, 0x8B, 0x44, 0x24, 0x04);               // sets: MOV EAX,[ESP+4]
        Put(0x44, 0xC7, 0x00, 0x00, 0x45, 0x40, 0x00);   // MOV dword ptr [EAX],0x404500
        Put(0x4A, 0xC3);                                 // RET

        Put(0x60, 0x83, 0xEC, 0x08);                     // SUB ESP,8
        Put(0x63, 0xC7, 0x04, 0x24, 0, 0, 0, 0);         // MOV dword ptr [ESP],0
        Put(0x6A, 0xBE, 0x03, 0, 0, 0);                  // MOV ESI,3
        Put(0x6F, 0x8D, 0x04, 0x24);                     // L: LEA EAX,[ESP]
        Put(0x72, 0x50, 0xE8, 0xC8, 0xFF, 0xFF, 0xFF);   // PUSH EAX; CALL sets
        Put(0x78, 0x83, 0xC4, 0x04);                     // ADD ESP,4
        Put(0x7B, 0x8B, 0x04, 0x24);                     // MOV EAX,[ESP]
        Put(0x7E, 0x03, 0x78, 0x10);                     // ADD EDI,[EAX+0x10]
        Put(0x81, 0x4E, 0x75, 0xEB);                     // DEC ESI; JNZ L
        Put(0x84, 0x89, 0xF8, 0x83, 0xC4, 0x08, 0xC3);   // MOV EAX,EDI; ADD ESP,8; RET

        Put(0xA0, 0x83, 0xEC, 0x08);                     // SUB ESP,8
        Put(0xA3, 0x89, 0x0C, 0x24);                     // MOV [ESP],ECX
        Put(0xA6, 0x8D, 0x04, 0x24);                     // LEA EAX,[ESP]
        Put(0xA9, 0x50, 0xE8, 0x91, 0xFF, 0xFF, 0xFF);   // PUSH EAX; CALL sets
        Put(0xAF, 0x83, 0xC4, 0x04);                     // ADD ESP,4
        Put(0xB2, 0x8B, 0x04, 0x24);                     // MOV EAX,[ESP]
        Put(0xB5, 0x8B, 0x40, 0x10);                     // MOV EAX,[EAX+0x10]
        Put(0xB8, 0x83, 0xC4, 0x08, 0xC3);               // ADD ESP,8; RET

        Put(0xC0, 0x83, 0xEC, 0x08);                     // SUB ESP,8
        Put(0xC3, 0x0F, 0xB6, 0xC1);                     // MOVZX EAX,CL
        Put(0xC6, 0x89, 0x04, 0x24);                     // MOV [ESP],EAX
        Put(0xC9, 0x8D, 0x04, 0x24);                     // LEA EAX,[ESP]
        Put(0xCC, 0x50, 0xE8, 0x6E, 0xFF, 0xFF, 0xFF);   // PUSH EAX; CALL sets
        Put(0xD2, 0x83, 0xC4, 0x04);                     // ADD ESP,4
        Put(0xD5, 0x8B, 0x04, 0x24);                     // MOV EAX,[ESP]
        Put(0xD8, 0x8B, 0x40, 0xF8);                     // MOV EAX,[EAX-8]
        Put(0xDB, 0x83, 0xC4, 0x08, 0xC3);               // ADD ESP,8; RET

        Put(0xE0, 0x83, 0xEC, 0x08);                     // SUB ESP,8
        Put(0xE3, 0xC7, 0x04, 0x24, 0x00, 0x00, 0x50, 0x00); // MOV dword ptr [ESP],0x500000
        Put(0xEA, 0x8D, 0x04, 0x24);                     // LEA EAX,[ESP]
        Put(0xED, 0x50, 0xE8, 0x4D, 0xFF, 0xFF, 0xFF);   // PUSH EAX; CALL sets
        Put(0xF3, 0x83, 0xC4, 0x04);                     // ADD ESP,4
        Put(0xF6, 0x8B, 0x04, 0x24);                     // MOV EAX,[ESP]
        Put(0xF9, 0x8B, 0x40, 0x10);                     // MOV EAX,[EAX+0x10]
        Put(0xFC, 0x83, 0xC4, 0x08, 0xC3);               // ADD ESP,8; RET

        Put(0x100, 0x83, 0xEC, 0x08);                    // SUB ESP,8
        Put(0x103, 0xC7, 0x04, 0x24, 0, 0, 0, 0);        // MOV dword ptr [ESP],0
        Put(0x10A, 0x8D, 0x04, 0x24);                    // LEA EAX,[ESP]
        Put(0x10D, 0x50, 0xE8, 0x2D, 0xFF, 0xFF, 0xFF);  // PUSH EAX; CALL sets
        Put(0x113, 0x83, 0xC4, 0x04);                    // ADD ESP,4
        Put(0x116, 0x8B, 0x04, 0x24);                    // MOV EAX,[ESP]
        for (var at = 0x119; at < 0x125; at += 2)
        {
            Put(at, 0x8B, 0x00);                         // MOV EAX,[EAX], six times
        }
        Put(0x125, 0x8B, 0x40, 0x10);                    // MOV EAX,[EAX+0x10]
        Put(0x128, 0x83, 0xC4, 0x08, 0xC3);              // ADD ESP,8; RET

        Put(0x130, 0x83, 0xEC, 0x08);                    // SUB ESP,8
        Put(0x133, 0xC7, 0x04, 0x24, 0x00, 0x80, 0xFF, 0xFF); // MOV dword ptr [ESP],0xffff8000
        Put(0x13A, 0x8D, 0x04, 0x24);                    // LEA EAX,[ESP]
        Put(0x13D, 0x50, 0xE8, 0xFD, 0xFE, 0xFF, 0xFF);  // PUSH EAX; CALL sets
        Put(0x143, 0x83, 0xC4, 0x04);                    // ADD ESP,4
        Put(0x146, 0x8B, 0x04, 0x24);                    // MOV EAX,[ESP]
        Put(0x149, 0x8B, 0x40, 0x10);                    // MOV EAX,[EAX+0x10]
        Put(0x14C, 0x83, 0xC4, 0x08, 0xC3);              // ADD ESP,8; RET

        Put(0x160, 0x83, 0xEC, 0x08);                    // SUB ESP,8
        Put(0x163, 0x89, 0x0C, 0x24);                    // MOV [ESP],ECX
        Put(0x166, 0xBE, 0x03, 0, 0, 0);                 // MOV ESI,3
        Put(0x16B, 0x8B, 0x04, 0x24);                    // L: MOV EAX,[ESP]
        Put(0x16E, 0x03, 0x78, 0x10);                    // ADD EDI,[EAX+0x10]
        Put(0x171, 0x83, 0xC0, 0x04);                    // ADD EAX,4
        Put(0x174, 0x89, 0x04, 0x24);                    // MOV [ESP],EAX
        Put(0x177, 0x8D, 0x04, 0x24);                    // LEA EAX,[ESP]
        Put(0x17A, 0x50, 0xE8, 0xC0, 0xFE, 0xFF, 0xFF);  // PUSH EAX; CALL sets
        Put(0x180, 0x83, 0xC4, 0x04);                    // ADD ESP,4
        Put(0x183, 0x4E, 0x75, 0xE5);                    // DEC ESI; JNZ L
        Put(0x186, 0x89, 0xF8, 0x83, 0xC4, 0x08, 0xC3);  // MOV EAX,EDI; ADD ESP,8; RET
        await using var bench = await ToolBench.OpenAsync(image, writable: true);
        await bench.RunScriptAsync("DefineSets", """
            import ghidra.app.script.GhidraScript;
            import ghidra.program.model.data.IntegerDataType;
            import ghidra.program.model.data.PointerDataType;
            import ghidra.program.model.data.VoidDataType;
            import ghidra.program.model.listing.Function;
            import ghidra.program.model.listing.ParameterImpl;
            import ghidra.program.model.symbol.SourceType;

            public class DefineSets extends GhidraScript {
                @Override protected void run() throws Exception {
                    for (long entry : new long[] { 0x401000L, 0x401040L, 0x401060L, 0x4010a0L, 0x4010c0L, 0x4010e0L, 0x401100L,
                        0x401130L, 0x401160L }) {
                        disassemble(toAddr(entry));
                        Function f = getFunctionAt(toAddr(entry));
                        if (f == null) {
                            f = createFunction(toAddr(entry), "f" + Long.toHexString(entry));
                        }
                        f.setReturnType(IntegerDataType.dataType, SourceType.USER_DEFINED);
                    }
                    Function sets = getFunctionAt(toAddr(0x401040L));
                    sets.setCallingConvention("__cdecl");
                    sets.setReturnType(VoidDataType.dataType, SourceType.USER_DEFINED);
                    sets.replaceParameters(Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.USER_DEFINED,
                        new ParameterImpl("out", new PointerDataType(new PointerDataType(IntegerDataType.dataType)), currentProgram));
                }
            }
            """);

        var read = await bench.ClientCallAsync(
            c => c.GetFieldAccessesAsync(
                ["00401000", "00401060", "004010a0", "004010c0", "004010e0", "00401100", "00401130", "00401160"], ct: Ct));
        var named = await bench.ClientCallAsync(c => c.GetReferencesToAsync("00000010", Ct));
        var high = await bench.ClientCallAsync(c => c.GetFieldAccessesAsync(["00401130"], fieldOffset: 0xffff8010, fieldSize: 4, ct: Ct));

        // 00401100 reads one to seven levels past the pointer the call sets: what memory holds at the null is no fixed
        // address either, however many loads past it, beyond the three a base is printed to. 00401130 starts at
        // 0xffff8000, an address with its top bit set, which a search gives as it is.
        // 00401160 starts at ECX and steps by four before each call: the ways into the loop disagree, and one passed the
        // call.
        Assert.Equal(
            [
                "00401019 Read - 0x10 4 may_have_changed",
                "0040107e Read - 0x10 4 may_have_changed",
                "004010b5 Read - 0x10 4",
                "004010d8 Read - -0x8 4 may_have_changed",
                "004010f9 Read - 0x500010 4 may_have_changed",
                "00401119 Read - 0x0 4 may_have_changed",
                "0040111b Read - 0x0 4 may_have_changed",
                "0040111d Read - 0x0 4 may_have_changed",
                "0040111f Read - 0x0 4 may_have_changed",
                "00401121 Read - 0x0 4 may_have_changed",
                "00401123 Read - 0x0 4 may_have_changed",
                "00401125 Read - 0x10 4 may_have_changed",
                "00401149 Read - 0xffff8010 4 may_have_changed",
                "0040116e Read - 0x10 4 may_have_changed",
            ],
            read.Accesses.Select(Row));
        Assert.Empty(named);
        Assert.Equal(["00401149 Read - 0xffff8010 4 may_have_changed"], high.Accesses.Select(Row));
    }

    // On SuperH the instruction after a branch runs before the branch lands, and the decompiler gives what it reads the
    // branch's address. Each row is at the instruction that reads: the one in the delay slot, after rts, and the one
    // before the branch, as in 00001040 where nothing sits in the slot. 00001050 stores a field's address in its slot,
    // and both the write and the address are the slot's.
    [Fact]
    public async Task A_read_in_a_delay_slot_is_a_row_at_the_instruction_in_the_slot()
    {
        var image = new byte[0x100];
        void Put(int at, params byte[] bytes) => bytes.CopyTo(image, at);
        Put(0x00, 0x00, 0x0B, 0x84, 0x43);                         // rts; mov.b @(3,r4),r0
        Put(0x10, 0x00, 0x0B, 0x85, 0x41);                         // rts; mov.w @(2,r4),r0
        Put(0x20, 0x00, 0x0B, 0x50, 0x41);                         // rts; mov.l @(4,r4),r0
        Put(0x30, 0x50, 0x40, 0x00, 0x0B, 0x51, 0x41);             // mov.l @(0,r4),r0; rts; mov.l @(4,r4),r1
        Put(0x40, 0x50, 0x40, 0x51, 0x41, 0x00, 0x0B, 0x00, 0x09); // mov.l @(0,r4),r0; mov.l @(4,r4),r1; rts; nop
        Put(0x50, 0x60, 0x43, 0x70, 0x08, 0x00, 0x0B, 0x25, 0x02); // mov r4,r0; add #8,r0; rts; mov.l r0,@r5
        await using var bench = await ToolBench.OpenAsync(image, writable: true, baseAddress: "0x1000", language: "SuperH:BE:32:SH-2");
        await bench.RunScriptAsync("DefineSlots", """
            import ghidra.app.script.GhidraScript;
            import ghidra.program.model.data.IntegerDataType;
            import ghidra.program.model.data.LongLongDataType;
            import ghidra.program.model.data.PointerDataType;
            import ghidra.program.model.data.VoidDataType;
            import ghidra.program.model.listing.Function;
            import ghidra.program.model.listing.ParameterImpl;
            import ghidra.program.model.symbol.SourceType;

            public class DefineSlots extends GhidraScript {
                @Override protected void run() throws Exception {
                    for (long entry : new long[] { 0x1000L, 0x1010L, 0x1020L, 0x1030L, 0x1040L, 0x1050L }) {
                        disassemble(toAddr(entry));
                        Function f = getFunctionAt(toAddr(entry));
                        if (f == null) {
                            f = createFunction(toAddr(entry), "f" + Long.toHexString(entry));
                        }
                        boolean wide = entry == 0x1030L || entry == 0x1040L;
                        f.setReturnType(wide ? LongLongDataType.dataType : IntegerDataType.dataType, SourceType.USER_DEFINED);
                        if (entry == 0x1050L) {
                            f.setReturnType(VoidDataType.dataType, SourceType.USER_DEFINED);
                            f.replaceParameters(Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.USER_DEFINED,
                                new ParameterImpl("ints", new PointerDataType(IntegerDataType.dataType), currentProgram),
                                new ParameterImpl("out", new PointerDataType(new PointerDataType(IntegerDataType.dataType)), currentProgram));
                        } else if (!wide) {
                            f.replaceParameters(Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.USER_DEFINED,
                                new ParameterImpl("ints", new PointerDataType(IntegerDataType.dataType), currentProgram));
                        }
                    }
                }
            }
            """);

        var read = await bench.ClientCallAsync(c => c.GetFieldAccessesAsync(ct: Ct));

        Assert.Equal(
            [
                "00001002 Read r4 0x3 1",
                "00001012 Read r4 0x2 2",
                "00001022 Read r4 0x4 4",
                "00001030 Read r4 0x0 4",
                "00001034 Read r4 0x4 4",
                "00001040 Read r4 0x0 4",
                "00001042 Read r4 0x4 4",
                "00001056 Write r5 0x0 4",
                "00001056 Address r4 0x8 0",
            ],
            read.Accesses.Select(Row));
    }

    // On MIPS the decompiler joins two word reads into the eight bytes returned, at the jr whose slot holds the later one.
    // In 00010000 both go through a0, and each is a row; in 00010010 the later goes through a1, a0 plus 4, which is no
    // copy, so the join is untold and its one marked row is at the instruction in the slot.
    [Fact]
    public async Task A_join_whose_later_half_is_in_a_delay_slot_is_held_at_the_instruction_in_the_slot()
    {
        byte[] image =
        [
            0x18, 0x00, 0x82, 0x8C,     // lw v0,0x18(a0)
            0x08, 0x00, 0xE0, 0x03,     // jr ra
            0x1C, 0x00, 0x83, 0x8C,     // lw v1,0x1c(a0)
            0x00, 0x00, 0x00, 0x00,
            0x04, 0x00, 0x85, 0x24,     // addiu a1,a0,4
            0x18, 0x00, 0x82, 0x8C,     // lw v0,0x18(a0)
            0x08, 0x00, 0xE0, 0x03,     // jr ra
            0x18, 0x00, 0xA3, 0x8C,     // lw v1,0x18(a1)
        ];
        await using var bench = await ToolBench.OpenAsync(image, writable: true, baseAddress: "0x10000", language: "MIPS:LE:32:default");
        await bench.RunScriptAsync("DefineJoins", """
            import ghidra.app.script.GhidraScript;
            import ghidra.program.model.data.LongLongDataType;
            import ghidra.program.model.listing.Function;
            import ghidra.program.model.symbol.SourceType;

            public class DefineJoins extends GhidraScript {
                @Override protected void run() throws Exception {
                    for (long entry : new long[] { 0x10000L, 0x10010L }) {
                        disassemble(toAddr(entry));
                        Function f = getFunctionAt(toAddr(entry));
                        if (f == null) {
                            f = createFunction(toAddr(entry), "f" + Long.toHexString(entry));
                        }
                        f.setReturnType(LongLongDataType.dataType, SourceType.USER_DEFINED);
                    }
                }
            }
            """);

        var read = await bench.ClientCallAsync(c => c.GetFieldAccessesAsync(ct: Ct));

        Assert.Equal(
            [
                "00010000 Read a0 0x18 4 with 00010008",
                "00010008 Read a0 0x1c 4 with 00010000",
                "0001001c Read a0 0x18 8 wider",
            ],
            read.Accesses.Select(Row));
    }
}

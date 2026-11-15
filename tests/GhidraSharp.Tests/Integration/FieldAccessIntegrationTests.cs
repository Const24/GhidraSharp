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
        + (a.IsIndexed ? " indexed" : "") + (a.BaseMayHaveChanged ? " may_have_changed" : "");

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
}

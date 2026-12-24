namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// A raw x86 image written here: its function set and their exact instructions are known, it imports and
/// analyzes in seconds, and a script can give it the shapes a tool has to tell apart, such as two
/// functions sharing a name and an imported function.
/// </summary>
internal static class X86Image
{
    internal static CancellationToken Ct => TestContext.Current.CancellationToken;

    internal const string Language = "x86:LE:32:default";
    internal const string Base = "0x401000";

    internal const string Entry = "00401000";
    internal const string LoadsFirstGlobal = "00401020";
    internal const string LoadsSecondGlobal = "00401030";
    internal const string ReturnsOne = "00401040";
    internal const string ReturnsTwo = "00401050";

    // An entry that calls four leaves, so analysis finds exactly five functions. Each leaf is a load and a
    // RET: the first two differ only in which global they read, the last two only in a constant.
    internal static byte[] FiveFunctions()
    {
        var image = new byte[0x1000];
        void Put(int at, params byte[] bytes) => bytes.CopyTo(image, at);
        Put(0x00, 0xE8, 0x1B, 0, 0, 0);                  // CALL +0x20
        Put(0x05, 0xE8, 0x26, 0, 0, 0);                  // CALL +0x30
        Put(0x0A, 0xE8, 0x31, 0, 0, 0);                  // CALL +0x40
        Put(0x0F, 0xE8, 0x3C, 0, 0, 0);                  // CALL +0x50
        Put(0x14, 0xC3);                                 // RET
        Put(0x20, 0xA1, 0x00, 0x40, 0x40, 0x00, 0xC3);   // MOV EAX,[0x00404000]; RET
        Put(0x30, 0xA1, 0x44, 0x44, 0x40, 0x00, 0xC3);   // MOV EAX,[0x00404444]; RET
        Put(0x40, 0xB8, 1, 0, 0, 0, 0xC3);               // MOV EAX,1; RET
        Put(0x50, 0xB8, 2, 0, 0, 0, 0xC3);               // MOV EAX,2; RET
        return image;
    }

    internal const string HeldData = "00401900";
    internal const string HeldNothing = "00401a00";

    // Its last leaf makes two computed calls. A script then resolves both, makes a function at each target, as analysis does
    // with one it read out of a table, and defines a dword at one of them.
    internal static byte[] FiveFunctionsAndTwoComputedCalls()
    {
        var image = FiveFunctions();
        new byte[] { 0xFF, 0xD0, 0xFF, 0xD1, 0xC3 }.CopyTo(image, 0x50);   // CALL EAX; CALL ECX; RET
        return image;
    }

    internal const string CallIntoData = """
        import ghidra.app.script.GhidraScript;
        import ghidra.program.model.address.AddressSet;
        import ghidra.program.model.symbol.RefType;
        import ghidra.program.model.symbol.SourceType;

        public class CallIntoData extends GhidraScript {
            @Override protected void run() throws Exception {
                long[][] calls = { { 0x401050L, 0x401900L }, { 0x401052L, 0x401a00L } };
                for (long[] call : calls) {
                    var target = toAddr(call[1]);
                    currentProgram.getReferenceManager().addMemoryReference(
                        toAddr(call[0]), target, RefType.COMPUTED_CALL, SourceType.ANALYSIS, 0);
                    currentProgram.getFunctionManager().createFunction(
                        "at_" + target, target, new AddressSet(target), SourceType.USER_DEFINED);
                }
                // After its function: Ghidra makes none on data that is defined already.
                createDWord(toAddr(0x401900L));
            }
        }
        """;

    // In one namespace Ghidra refuses a duplicate, so the second moves into its own, which is also how a
    // real program gets one: C++ methods and thunks.
    internal const string ShareAName = """
        import ghidra.app.script.GhidraScript;
        import ghidra.program.model.symbol.SourceType;

        public class ShareAName extends GhidraScript {
            @Override protected void run() throws Exception {
                var functions = currentProgram.getFunctionManager();
                var first = functions.getFunctionAt(toAddr(0x401040L));
                var second = functions.getFunctionAt(toAddr(0x401050L));
                second.setParentNamespace(currentProgram.getSymbolTable().createNameSpace(null, "second", SourceType.USER_DEFINED));
                first.setName("same_name", SourceType.USER_DEFINED);
                second.setName("same_name", SourceType.USER_DEFINED);
            }
        }
        """;

    internal const string AddImport = """
        import ghidra.app.script.GhidraScript;
        import ghidra.program.model.symbol.SourceType;

        public class AddImport extends GhidraScript {
            @Override protected void run() throws Exception {
                currentProgram.getExternalManager().addExtFunction("LIB.dll", "imported_fn", null, SourceType.USER_DEFINED);
            }
        }
        """;

    // What an ELF loader leaves for an import, beside the shape it must not be taken for: a function someone
    // defined at an address the image does not cover, which is theirs and stays.
    internal const string AddPlaceholderAndUnbackedFunction = """
        import ghidra.app.script.GhidraScript;
        import ghidra.program.model.address.AddressSet;
        import ghidra.program.model.symbol.SourceType;

        public class AddPlaceholderAndUnbackedFunction extends GhidraScript {
            @Override protected void run() throws Exception {
                var imported = currentProgram.getExternalManager().addExtFunction("LIB.dll", "imported_fn", null, SourceType.USER_DEFINED);
                currentProgram.getMemory().createUninitializedBlock("EXTERNAL", toAddr(0x500000L), 16, false);
                var functions = currentProgram.getFunctionManager();
                var placeholder = toAddr(0x500000L);
                functions.createThunkFunction("imported_fn", currentProgram.getGlobalNamespace(), placeholder,
                    new AddressSet(placeholder), imported.getFunction(), SourceType.USER_DEFINED);
                var unbacked = toAddr(0x500008L);
                functions.createFunction("in_unmapped_memory", unbacked, new AddressSet(unbacked), SourceType.USER_DEFINED);
            }
        }
        """;

    internal const string Placeholder = "00500000";
    internal const string Unbacked = "00500008";

    internal const string LooseCode = "00401800";
    internal const int LooseCodeInstructions = 101;

    // Instructions no function holds, the shape of code analysis did not reach, up to the end of the listing.
    internal static async Task<ToolBench> OpenWithLooseCodeAsync()
    {
        var image = FiveFunctions();
        for (var at = 0x800; at < 0x864; at += 2)
        {
            image[at] = 0x40;       // INC EAX
            image[at + 1] = 0x48;   // DEC EAX
        }
        image[0x864] = 0xC3;        // RET
        var bench = await ToolBench.OpenAsync(image, writable: true);
        await bench.RunScriptAsync("DisassembleLooseCode", """
            import ghidra.app.script.GhidraScript;

            public class DisassembleLooseCode extends GhidraScript {
                @Override protected void run() throws Exception {
                    disassemble(toAddr(0x401800L));
                }
            }
            """);
        return bench;
    }
}

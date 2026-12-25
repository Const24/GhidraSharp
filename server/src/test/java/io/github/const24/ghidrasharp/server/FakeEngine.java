package io.github.const24.ghidrasharp.server;

import io.github.const24.ghidrasharp.server.engine.GhidraEngine;

import java.util.List;
import java.util.Map;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

/** A {@link GhidraEngine} returning known, canned data — lets the service mapping be tested with no Ghidra. */
class FakeEngine implements GhidraEngine {
    boolean scriptRunning;


    /** What {@link #open} throws, for what the service does with an error no handler catches. */
    Error openFails;

    /** The hash the last open picked its program by, so a service test can pin that it reached the engine. */
    String openProgramSha256;

    /** The range the last analysis was asked for, as start..end, so a service test can pin what reached the engine. */
    String lastAnalyzeRange;

    /** The alignment the last byte search was given. */
    int findBytesAlignment;
    boolean findBytesRuns;

    @Override
    public String name() {
        return "fake";
    }

    @Override
    public String ghidraVersion() {
        return "test-version";
    }

    @Override
    public boolean scriptRunning() {
        return scriptRunning;
    }

    @Override
    public OpenResult open(String projectPath, String programPath, String programSha256, String languageId, boolean analyze, boolean writable) {
        if (openFails != null) {
            throw openFails;
        }
        openProgramSha256 = programSha256;
        return new OpenResult(true, "prog.bin", "Toy:LE:32:default", 0x1000L, 7, "", analyze, analyze ? 2 : 7, "toycc", "12.1-toy", null, false, 40L, null,
                "/older/prog.bin", List.of(new DisplacedBlock("STM0", "70000000", "f0000000")),
                List.of(new DisplacedEntryPoint("Reset", "00010000", "00000000")));
    }

    /** What an import was asked for, so a service test can pin that it reached the engine. */
    ImportPlan createProjectPlan;

    @Override
    public OpenResult createProject(String binaryPath, String projectLocation, String projectName, ImportPlan plan) {
        createProjectPlan = plan;
        boolean analyze = plan.analyze();
        return new OpenResult(true, "created.bin", "Toy:LE:32:default", 0x2000L, 3, "", analyze, analyze ? 0 : 3, "toycc", "12.1-toy", null, false, 40L,
                new ImportReport(List.of("a warning"), List.of(new AnalyzerOutcome("Toy Analyzer", false, "set")),
                        List.of(SeedOutcome.failed("function", "2000", "unaligned", "not on a word"),
                                SeedOutcome.failed("function", "2100", "undecodable", "no instruction").ofPointer("00000004", "00002100", true))),
                "/created.bin", List.of(), List.of());
    }

    @Override
    public FlowGapsResult flowGaps(List<String> addresses, List<String> languageIds) {
        return new FlowGapsResult(true, "", new Tally(1, List.of("00003000")), new Tally(addresses.size(), List.of("00003010")), 3,
                new Tally(4, List.of("00001000", "00001010")), 5,
                java.util.stream.Stream.concat(
                        java.util.stream.Stream.of(new VariantDecodes("SuperH:BE:32:SH-2A", 3)),
                        languageIds.stream().map(id -> new VariantDecodes(id, 0))).toList(),
                List.of(new ContextDecodes("TMode", 1, 6)), new Tally(7, List.of("00001021")), new Tally(8, List.of("00002001")), 2,
                new Tally(9, List.of("00002012")), 10, 11, new Tally(12, List.of("00002020", "00002040")));
    }

    @Override
    public UndefinedCodeResult findUndefinedCode(String start, String end, int minInstructions, int limit, boolean countAll) {
        return new UndefinedCodeResult(true, "",
                List.of(new UndefinedCodeRun(start, minInstructions, limit, "return:" + end)), "00002320", 3, !countAll,
                "counted:" + countAll);
    }

    @Override
    public CensusResult instructionCensus(String start, String end, String languageId, String walk, int valueBits, int limit) {
        return new CensusResult(true, "", languageId, walk, 2, 100, 200, 3, 4, 5, 6, 7,
                List.of(new CensusMnemonic(start, valueBits, List.of())), 8, 9,
                List.of(new CensusMnemonic(end, limit, List.of("00002100", "00002180"))), 10, 11, 12,
                List.of(new CensusValueRange(0xFFFF0000L, 0xFFFFFFFFL, 13,
                        List.of(new CensusLoad("00002000", "0000200c", 0xFFFF8000L, 4)))), "00003000");
    }

    @Override
    public FlowGapSitesResult flowGapSites(List<String> kinds, String start, String end, int limit) {
        return new FlowGapSitesResult(true, "",
                List.of(new FlowGapSite(String.join("+", kinds), start, "00002000", "FUN_00002000", end, "00002080", "FUN_00002080")),
                "next:" + limit);
    }

    @Override
    public DecompileResult decompile(String address, String name, int timeoutSeconds) {
        if ("shared".equals(name)) {
            return DecompileResult.ambiguous("two functions", List.of("00001000", "00002000"));
        }
        return new DecompileResult(true, "void fn(void) { return; }", "void fn(void)", "00001000", "", List.of(), List.of("ECX:4", "Stack[0x4]:4"));
    }

    /** The page a call-arguments request asked for, so a service test can pin that it reached the engine. */
    int callArgumentsOffset;
    int callArgumentsLimit;
    String callArgumentsCallSite;

    @Override
    public CallArgumentsResult callArguments(String address, String callSite, int offset, int limit, int timeoutSeconds) {
        callArgumentsOffset = offset;
        callArgumentsLimit = limit;
        callArgumentsCallSite = callSite;
        return new CallArgumentsResult(true, "", "00001040", 7, List.of(
                new CallSiteArguments("00001008", "00001000", "caller", "", List.of(
                        new CallArgumentValue(0, "char *", "404000", "", "s_hello_00404000", "\"hello\"", "ECX:4", "recorded", null),
                        new CallArgumentValue(1, "int *", null, "", "", "", "Stack[0x4]:4", "convention", 0L),
                        new CallArgumentValue(2, "int", null, "iVar1", "", "", "", "", -8L)), "__stdcall"),
                new CallSiteArguments("00002004", "", "", "no function holds this call", List.of(), "")), 2);
    }

    /** What the last field access was asked, so a service test can pin what reached the engine. */
    FieldAccessFilter fieldAccessFilter;
    List<String> fieldAccessAddresses;
    int fieldAccessMaxRows;

    @Override
    public FieldAccessResult fieldAccess(
            List<String> addresses, int offset, int limit, int timeoutSeconds, FieldAccessFilter filter, int maxRows) {
        fieldAccessFilter = filter;
        fieldAccessAddresses = List.copyOf(addresses);
        fieldAccessMaxRows = maxRows;
        return new FieldAccessResult(true, "", 9, 2, "rows", List.of(
                new FieldAccessRow("00001004", "00001000", "reader", "read", "ECX", "param_1", 0x1c, 4, false, false, List.of("00001008"), false),
                new FieldAccessRow("00001010", "00001000", "reader", "write", "*(ECX+0x4)", "", -8, 2, true, true, List.of(), true)),
                List.of(new FieldAccessFailure("00002000", "broken", "the function did not decompile: timeout")));
    }

    @Override
    public DecompileResult decompileAsEntry(String address, int timeoutSeconds) {
        return new DecompileResult(true, "int f(void) { return 1; }", "int f(void)", address, "").withoutFunction();
    }

    List<ContextValue> decodeContext = List.of();

    @Override
    public DecodeResult decodeInstructions(String address, int count, String languageId, List<ContextValue> context) {
        decodeContext = context;
        return new DecodeResult(true, "", languageId.isBlank() ? "SuperH:BE:32:SH-2" : languageId,
                List.of(new DecodedInstruction(address, "mov", "mov #0x1,r0", new byte[] {(byte) 0xE0, 0x01}, "FALL_THROUGH", "undefined")),
                "00001002", count == 1 ? "count" : "undecodable");
    }

    int flowBodyMaxInstructions = -1;

    @Override
    public FlowBodyResult flowBodyAt(String address, int maxInstructions) {
        flowBodyMaxInstructions = maxInstructions;
        if ("00001000".equals(address)) {
            return FlowBodyResult.heldBy("00001000");
        }
        return new FlowBodyResult(true, "", "", "00002000",
                List.of(new BodyRange("00002000", "00002005"), new BodyRange("00002010", "00002011")), 8,
                List.of(new InstructionInfo("00002000", "bsr", "bsr 0x00003000", new byte[] {(byte) 0xB7, (byte) 0xFE}, 2, "bsr ADDR", List.of(), List.of(),
                        List.of(new ListingOperand("0x00003000", true, false, true, "", "ADDR")))),
                1, List.of("helper"), List.of("00003000"), true,
                List.of(new DecodingStop("00002012", "Unable to resolve constructor")));
    }

    @Override
    public void decompileMany(List<String> addresses, boolean all, int timeoutSeconds,
                              BooleanSupplier canceled, Consumer<DecompileResult> sink) {
        sink.accept(new DecompileResult(true, "a", "void a(void)", "00001000", ""));
        sink.accept(new DecompileResult(true, "b", "void b(void)", "00002000", ""));
    }

    @Override
    public ListResult listFunctions(boolean includeCalls) {
        return new ListResult(true,
                List.of(new FunctionSummary("fn1", "00001000", 20L, 2, true, List.of("callee_a", "callee_b"),
                        List.of("00002000", "EXTERNAL:00000001"), "callee_a", "00002000",
                        List.of(new BodyRange("00000f00", "00000f03"), new BodyRange("00001000", "0000100f")))), "");
    }

    @Override
    public ReferencesResult referencesTo(String address) {
        return references();
    }

    @Override
    public ReferencesResult referencesFrom(String address) {
        return references();
    }

    @Override
    public ReferencesResult functionReferences(String address) {
        return references();
    }

    private static ReferencesResult references() {
        return new ReferencesResult(true,
                List.of(new ReferenceSummary("00001100", "00001000", "UNCONDITIONAL_CALL", true, false, false, 0, true, false)), "");
    }

    // Each range call echoes what it was asked, so a test sees every request field reach the engine.
    @Override
    public ReferencePage listReferences(String start, String end, String direction, int skip, int limit) {
        return new ReferencePage(true, "",
                List.of(new ReferenceSummary(start, end, direction, true, false, false, 0, true, true)),
                Integer.toString(limit), skip + 1);
    }

    @Override
    public DataItemsPage listDataItems(String start, String end, String dataType, int limit) {
        return new DataItemsPage(true, "",
                List.of(new DataItemInfo(start, dataType, limit, end, true, "00001000", false)), "00003010");
    }

    @Override
    public FindValuesResult findValues(
            long minValue, long maxValue, int valueSize, int alignment, String start, String end, int limit, boolean runs) {
        return new FindValuesResult(
                true,
                "",
                List.of(new ValueMatch(
                        start, maxValue, end, "w" + valueSize, "a" + alignment, "undefined", Long.toHexString(minValue),
                        runs ? 3L : 0L, runs ? "00001008" : "",
                        List.of(new ValueReferrer("00002004", "READ", "loader", "00002000")), 5)),
                Integer.toString(limit),
                List.of(new BlockExtent(".text", "00001000", 4096L)),
                16L,
                List.of(new BlockExtent(".bss", "00004000", 32L)),
                List.of(new BlockExtent(".comment", "OTHER:00000000", 8L)),
                List.of(new BlockExtent("view", "view:00000000", 4096L)));
    }

    @Override
    public SymbolsResult listSymbols(boolean includeDynamic, String name) {
        return symbols();
    }

    @Override
    public SymbolsResult symbolsAt(String address) {
        return symbols();
    }

    private static SymbolsResult symbols() {
        return new SymbolsResult(true,
                List.of(new SymbolSummary("main", "00001000", "Function", "USER_DEFINED", true, true)), "");
    }

    @Override
    public AnalyzeResult analyze(Map<String, Boolean> analyzerOptions, String start, String end) {
        lastAnalyzeRange = start + ".." + end;
        List<AnalyzerOutcome> analyzers = analyzerOptions.entrySet().stream()
                .map(option -> new AnalyzerOutcome(option.getKey(), option.getValue(), "set"))
                .toList();
        return new AnalyzeResult(true, "", analyzers, 3, 5, 40, 52, 1234);
    }

    @Override
    public DefineFunctionResult defineFunction(String address, String name) {
        return new DefineFunctionResult(
                true, "", "", "", "00002040", name, List.of(new BodyRange("00002040", "00002045")), 3, "00002000",
                List.of(new DecodingStop("00002046", "Unable to resolve constructor at 00002046 (flow from 00002044)")),
                address.endsWith("1"),
                List.of(new MadeFunction("00002080", "thunk_FUN_00002090", true), new MadeFunction("00002090", "FUN_00002090", false)));
    }

    int pointedCount = -1;

    @Override
    public PointedFunctionsResult definePointedFunctions(String address, int count) {
        pointedCount = count;
        return new PointedFunctionsResult(true, "", List.of(
                new SeedOutcome("pointer", "00001000", "created", "", "", "FUN_00002040", "00002000", "", "00002040", true,
                        List.of(new MadeFunction("00002090", "FUN_00002090", true))),
                SeedOutcome.failed("pointer", "00001004", "null_pointer", "the pointer at 00001004 is 0, an unused slot")
                        .ofPointer("00001004", "", false)), true);
    }

    String structAsked;

    @Override
    public DefineStructResult defineStruct(
            String name, List<StructFieldSpec> fields, int size, String cSource, List<String> keepStanding, boolean replace,
            boolean checkOnly) {
        structAsked = name + "|" + fields + "|" + size + "|" + cSource + "|" + keepStanding + "|" + replace + "|" + checkOnly;
        return replace
                ? new DefineStructResult(true, "", "", "", List.of(
                        new DefinedType("Rec", "/Rec", "Structure", 6, "replaced", "Structure of 4 bytes: 0 int a"),
                        new DefinedType("RecT", "/RecT", "TypeDef", 6, "created", "")), true)
                : new DefineStructResult(true, "", "differs", "a type of that name stands with another layout", List.of(
                        new DefinedType("Rec", "/Rec", "Structure", 6, "differs", "Structure of 4 bytes: 0 int a")), false);
    }

    @Override
    public FindBytesResult findBytes(
            byte[] pattern, byte[] mask, String start, String end, int limit, int alignment, boolean runs) {
        findBytesAlignment = alignment;
        findBytesRuns = runs;
        return new FindBytesResult(
                true,
                "",
                List.of(new ByteMatch("00001004", ".text", "main", "00001000", new byte[] {1, (byte) 0xAB}).inRun(29L, "00001020")),
                "00001010",
                List.of(new BlockExtent(".text", "00001000", 4096L)),
                16L,
                List.of(new BlockExtent(".bss", "00004000", 32L)),
                List.of(new BlockExtent(".comment", "OTHER:00000000", 8L)),
                List.of(new BlockExtent("view", "view:00000000", 4096L)));
    }

    @Override
    public RenameResult renameSymbol(String address, String oldName, String newName) {
        return new RenameResult(true, "", "00001000", newName, "FUN_00001000");
    }

    @Override
    public AddressResult describeAddress(String address, int length) {
        return new AddressResult(true, "00001008", ".text", "fn1", "00001000", "instruction", "00001006",
                length > 0 ? "the last of " + length : "", "");
    }

    @Override
    public BytesResult readBytes(String address, int length) {
        return new BytesResult(true, new byte[] {(byte) 0xDE, (byte) 0xAD}, "00001000", "00001002", "");
    }

    @Override
    public InstructionsResult instructionsAt(String address, int maxInstructions) {
        // A read with a count goes in address order, and this one starts two bytes short of its first instruction.
        return new InstructionsResult(true,
                List.of(new InstructionInfo("00001000", "mov", "mov r1,r2", new byte[] {0x12, 0x34}, 2, "mov r1,ADDR",
                        List.of(new ListingStackVariable(-8, "local_8", "Stack[-0x8]:4"), new ListingStackVariable(-0x14, "", "")), List.of("0x10"),
                        List.of(new ListingOperand("r1", false, false, false, "", "r1"), new ListingOperand("0x1028", true, true, true, ",", "ADDR")))),
                maxInstructions > 0 ? 2 : -1, "");
    }

    @Override
    public FunctionDetailResult getFunction(String address, String name, boolean includeCallers) {
        if ("shared".equals(name)) {
            return FunctionDetailResult.ambiguous("two functions", List.of("00001000", "00002000"));
        }
        return new FunctionDetailResult(true,
                new FunctionDetailInfo("fn1", "00001000", "int fn1(int p)", "int", "__stdcall", false, false, false, 20L,
                        List.of(new VariableInfo("p", "int", "r4:4")),
                        List.of(new VariableInfo("x", "int", "Stack[-0x8]:4")),
                        List.of("caller_a"),
                        "00002000"),
                "");
    }

    @Override
    public DataResult dataAt(String address, String dataType) {
        // A reading echoes the type it was asked for, so a test sees the request carried it.
        return dataType.isEmpty()
                ? data()
                : new DataResult(true, new DataItemInfo("00003000", dataType, 4, "3FC00000h", false, "", false), "");
    }

    @Override
    public ApplyDataTypeResult applyDataType(String address, String dataType) {
        return "missing".equals(dataType)
                ? ApplyDataTypeResult.failure("unknown data type: missing", true)
                : new ApplyDataTypeResult(true, data().data(), "", "undefined4", "/MyStructs/Header", "instruction");
    }

    @Override
    public DataTypePreview previewDataType(String address, String dataType) {
        return "missing".equals(dataType)
                ? DataTypePreview.failure("unknown data type: missing", true)
                : "held".equals(dataType)
                ? DataTypePreview.heldShort("Rec at 00002ff8 holds 8 of its 12 bytes", new TakenData("00002ff8", "Rec", 8, List.of("/Rec")))
                : new DataTypePreview(true, "", "undefined4", "instruction", "00003002",
                        List.of(new TakenData("00003000", "undefined4", 4, List.of()), new TakenData("00003004", "Hold[2]", 24, List.of("/Hold", "/Rec"))));
    }

    private static DataResult data() {
        return new DataResult(true, new DataItemInfo("00003000", "float", 4, "1.5", false, "", true), "");
    }

    @Override
    public DataTypesResult listDataTypes(String nameContains) {
        return new DataTypesResult(true, List.of(new DataTypeSummary("int", "int", "/int", "BuiltIn", 4)), "");
    }

    @Override
    public ScriptResult runScript(String scriptPath, List<String> args, BooleanSupplier canceled) {
        if (scriptPath.startsWith("throws")) {
            return new ScriptResult(false, "printed before the throw", "warned before the throw", "IllegalStateException: thrown",
                    "\tat Throws.helper(Throws.java:7)\n\tat Throws.run(Throws.java:3)",
                    new ScriptEffects(java.util.Map.of(), List.of(), true, 0));
        }
        return new ScriptResult(true, "hello from script", "", "", "",
                new ScriptEffects(java.util.Map.of("SYMBOL_RENAMED", 1),
                        List.of(new ScriptEffectRow("rename", "1000", "old", "new", "")), false, 2));
    }

    @Override
    public SaveResult saveProgram() {
        return new SaveResult(true, "");
    }

    int closeProgramCalls;

    @Override
    public void closeProgram() {
        closeProgramCalls++;
    }

    /** What the passes came to, in order: a begin, and an end with whether it kept. */
    final List<String> passes = java.util.Collections.synchronizedList(new java.util.ArrayList<>());

    /** Why the next begin fails, or null. */
    String beginFails;

    @Override
    public AckResult beginPass() {
        if (beginFails != null) {
            return AckResult.failure(beginFails);
        }
        passes.add("begin");
        return AckResult.ok();
    }

    @Override
    public AckResult endPass(boolean keep) {
        passes.add(keep ? "keep" : "roll back");
        return AckResult.ok();
    }

    @Override
    public CommentsResult getComments(String address) {
        return new CommentsResult(true, new CommentsInfo(address, "end of line", "before", "", "banner", ""), "");
    }

    // The request comes back in the row and the page, so the test sees each field carried.
    @Override
    public CommentsPage listComments(String start, String end, int limit) {
        return new CommentsPage(true, "", List.of(new CommentsInfo(start, "end of line", "", "after", "", end)), "" + limit);
    }

    @Override
    public MarkupAckResult setComment(String address, String type, String comment) {
        // Echo the type as the error so the test can assert the wire casing, and report a prior value
        // so a dropped `replaced` mapping cannot pass as an empty one.
        return new MarkupAckResult(true, type, "the comment that was here");
    }

    @Override
    public BookmarksResult getBookmarks(String address) {
        return new BookmarksResult(true, List.of(new BookmarkInfo("00001000", "Note", "cat", "interesting")), "");
    }

    @Override
    public MarkupAckResult createLabel(String address, String name) {
        return MarkupAckResult.ok("");
    }

    @Override
    public MarkupAckResult setBookmark(String address, String type, String category, String comment) {
        return MarkupAckResult.ok("the note that was here");
    }

    @Override
    public InstructionDetailResult instructionDetail(String address) {
        return new InstructionDetailResult(true,
                new InstructionDetailInfo("00001000", "mov", "mov r1,#0x10", new byte[] {(byte) 0xAB, (byte) 0xCD}, 2,
                        List.of(new OperandInfo(0, "r1", "register", "r1", false, 0L),
                                new OperandInfo(1, "0x10", "scalar", "", true, 16L)),
                        List.of(new PcodeOpInfo("COPY", "(register, 0x4, 4)", List.of("(const, 0x10, 4)")))),
                "");
    }

    @Override
    public LanguagesResult listLanguages(String nameContains, boolean compareVariants) {
        List<VariantGap> gaps = compareVariants
                ? List.of(new VariantGap("SuperH:BE:32:SH-2B", 6436, List.of("fabs", "fadd")))
                : List.of();
        return new LanguagesResult(true,
                List.of(new LanguageInfo("SuperH:BE:32:SH-2A", "SuperH", "big", 32, "SH-2A", "SuperH SH-2A", gaps)), "");
    }

    @Override
    public MemoryBlocksResult listMemoryBlocks() {
        return new MemoryBlocksResult(true,
                List.of(new MemoryBlockInfo(".text", "00001000", "00001fff", 4096L, true, true, false, true, true, true, false, true)), "");
    }

    @Override
    public FindStringsResult findStrings(String substring, int limit) {
        return new FindStringsResult(true,
                List.of(new FoundStringInfo("00002000", "config.ini", false, List.of("00001500"), "US-ASCII", 11)), "", true,
                7L, List.of(new BlockExtent(".rsrc", "00005000", 512L)));
    }

    @Override
    public ImportsResult listImports(String libraryFilter) {
        return new ImportsResult(true,
                List.of(new ImportInfo("CryptDecrypt", "KERNEL32.dll", "EXTERNAL:00000001", "00002090", true, "", 0, "00402004")), "");
    }

    @Override
    public ExportsResult listExports() {
        return new ExportsResult(true, List.of(new ExportInfo("00001000", "start")), "");
    }

    @Override
    public DataTypeLayoutResult getDataType(String name) {
        if ("Color".equals(name)) {
            return new DataTypeLayoutResult(true, "enum", "Color", 4, false,
                    List.of(),
                    List.of(new EnumConstant("RED", 0, ""), new EnumConstant("GREEN", 1, "the green one")), "");
        }
        return new DataTypeLayoutResult(true, "struct", "Header", 8, false,
                List.of(new TypeMember(0, 0, 4, "magic", "DWORD", "", false),
                        new TypeMember(1, 4, 4, "size", "int", "byte count", false)),
                List.of(), "");
    }

    /** The path the last project listing was given. */
    String listedProject;

    @Override
    public ProjectProgramsResult listProjectPrograms(String projectPath) {
        listedProject = projectPath;
        return new ProjectProgramsResult(true, List.of(
                new ProjectProgram("tool.exe", "/tool.exe", "x86:LE:32:default", "ab".repeat(32)),
                new ProjectProgram("tool.exe", "/older/tool.exe", "x86:LE:32:default", "")), "");
    }
}

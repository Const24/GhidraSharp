package io.github.const24.ghidrasharp.server.engine;

/**
 * The engine with no Ghidra behind it, for the C# &harr; Java transport alone. {@code Ping} works,
 * {@code CloseProgram} is acknowledged, having nothing to close, and the rest report "not implemented".
 */
public final class StubEngine implements GhidraEngine {

    @Override
    public String name() {
        return "stub";
    }

    @Override
    public String ghidraVersion() {
        return "stub (no Ghidra loaded)";
    }

    @Override
    public boolean scriptRunning() {
        return false;
    }

    @Override
    public OpenResult open(String projectPath, String programPath, String programSha256, String languageId, boolean analyze, boolean writable) {
        return OpenResult.failure("OpenProgram not implemented yet (StubEngine)");
    }

    @Override
    public DecompileResult decompile(String address, String name, int timeoutSeconds) {
        return DecompileResult.failure("DecompileFunction not implemented yet (StubEngine)");
    }

    @Override
    public DecompileResult decompileAsEntry(String address, int timeoutSeconds) {
        return DecompileResult.failure("DecompileFunction not implemented yet (StubEngine)");
    }

    @Override
    public DecodeResult decodeInstructions(String address, int count, String languageId, java.util.List<ContextValue> context) {
        return DecodeResult.failure("DecodeInstructions not implemented yet (StubEngine)");
    }

    @Override
    public PointedFunctionsResult definePointedFunctions(String address, int count) {
        return PointedFunctionsResult.failure("DefinePointedFunctions not implemented yet (StubEngine)");
    }

    @Override
    public DefineStructResult defineStruct(
            String name, java.util.List<StructFieldSpec> fields, int size, String cSource, java.util.List<String> keepStanding,
            boolean replace, boolean checkOnly) {
        return DefineStructResult.failure("DefineStruct not implemented yet (StubEngine)");
    }

    @Override
    public FlowBodyResult flowBodyAt(String address, int maxInstructions) {
        return FlowBodyResult.failure("GetFlowBody not implemented yet (StubEngine)");
    }

    @Override
    public ListResult listFunctions(boolean includeCalls) {
        return ListResult.failure("ListFunctions not implemented yet (StubEngine)");
    }

    @Override
    public AddressResult describeAddress(String address, int length) {
        return AddressResult.failure("DescribeAddress not implemented yet (StubEngine)");
    }

    @Override
    public void decompileMany(java.util.List<String> addresses, boolean all, int timeoutSeconds,
                              java.util.function.BooleanSupplier canceled,
                              java.util.function.Consumer<DecompileResult> sink) {
        sink.accept(DecompileResult.failure("DecompileFunctions not implemented yet (StubEngine)"));
    }

    @Override
    public ReferencesResult referencesTo(String address) {
        return ReferencesResult.failure("GetReferencesTo not implemented yet (StubEngine)");
    }

    @Override
    public ReferencesResult referencesFrom(String address) {
        return ReferencesResult.failure("GetReferencesFrom not implemented yet (StubEngine)");
    }

    @Override
    public ReferencesResult functionReferences(String address) {
        return ReferencesResult.failure("GetFunctionReferences not implemented yet (StubEngine)");
    }

    @Override
    public ReferencePage listReferences(String start, String end, String direction, int skip, int limit) {
        return ReferencePage.failure("ListReferences not implemented yet (StubEngine)");
    }

    @Override
    public DataItemsPage listDataItems(String start, String end, String dataType, int limit) {
        return DataItemsPage.failure("ListDataItems not implemented yet (StubEngine)");
    }

    @Override
    public FindValuesResult findValues(
            long minValue, long maxValue, int valueSize, int alignment, String start, String end, int limit, boolean runs) {
        return FindValuesResult.failure("FindValues not implemented yet (StubEngine)");
    }

    @Override
    public SymbolsResult listSymbols(boolean includeDynamic, String name) {
        return SymbolsResult.failure("ListSymbols not implemented yet (StubEngine)");
    }

    @Override
    public SymbolsResult symbolsAt(String address) {
        return SymbolsResult.failure("GetSymbolsAt not implemented yet (StubEngine)");
    }

    @Override
    public DefineFunctionResult defineFunction(String address, String name) {
        return DefineFunctionResult.failure("DefineFunction not implemented yet (StubEngine)");
    }

    @Override
    public AnalyzeResult analyze(java.util.Map<String, Boolean> analyzerOptions, String start, String end) {
        return AnalyzeResult.failure("Analyze not implemented yet (StubEngine)");
    }

    @Override
    public FindBytesResult findBytes(
            byte[] pattern, byte[] mask, String start, String end, int limit, int alignment, boolean runs) {
        return FindBytesResult.failure("FindBytes not implemented yet (StubEngine)");
    }

    @Override
    public RenameResult renameSymbol(String address, String oldName, String newName) {
        return RenameResult.failure("RenameSymbol not implemented yet (StubEngine)");
    }

    @Override
    public BytesResult readBytes(String address, int length) {
        return BytesResult.failure("ReadBytes not implemented yet (StubEngine)");
    }

    @Override
    public InstructionsResult instructionsAt(String address, int maxInstructions) {
        return InstructionsResult.failure("GetInstructions not implemented yet (StubEngine)");
    }

    @Override
    public FunctionDetailResult getFunction(String address, String name, boolean includeCallers) {
        return FunctionDetailResult.failure("GetFunction not implemented yet (StubEngine)");
    }

    @Override
    public DataResult dataAt(String address, String dataType) {
        return DataResult.failure("GetDataAt not implemented yet (StubEngine)");
    }

    @Override
    public DataTypesResult listDataTypes(String nameContains) {
        return DataTypesResult.failure("ListDataTypes not implemented yet (StubEngine)");
    }

    @Override
    public ApplyDataTypeResult applyDataType(String address, String dataType) {
        return ApplyDataTypeResult.failure("ApplyDataType not implemented yet (StubEngine)");
    }

    @Override
    public DataTypePreview previewDataType(String address, String dataType) {
        return DataTypePreview.failure("PreviewDataType not implemented yet (StubEngine)");
    }

    @Override
    public ScriptResult runScript(String scriptPath, java.util.List<String> args, java.util.function.BooleanSupplier canceled) {
        return ScriptResult.failure("RunScript not implemented yet (StubEngine)");
    }

    @Override
    public OpenResult createProject(String binaryPath, String projectLocation, String projectName, ImportPlan plan) {
        return OpenResult.failure("CreateProject not implemented yet (StubEngine)");
    }

    @Override
    public FlowGapsResult flowGaps(java.util.List<String> addresses, java.util.List<String> languageIds) {
        return FlowGapsResult.failure("GetFlowGaps not implemented yet (StubEngine)");
    }

    @Override
    public FlowGapSitesResult flowGapSites(java.util.List<String> kinds, String start, String end, int limit) {
        return FlowGapSitesResult.failure("ListFlowGapSites not implemented yet (StubEngine)");
    }

    @Override
    public UndefinedCodeResult findUndefinedCode(String start, String end, int minInstructions, int limit, boolean countAll) {
        return UndefinedCodeResult.failure("FindUndefinedCode not implemented yet (StubEngine)");
    }

    @Override
    public CensusResult instructionCensus(String start, String end, String languageId, String walk, int valueBits, int limit) {
        return CensusResult.failure("GetInstructionCensus not implemented yet (StubEngine)");
    }

    @Override
    public CallArgumentsResult callArguments(String address, String callSite, int offset, int limit, int timeoutSeconds) {
        return CallArgumentsResult.failure("CallArguments not implemented yet (StubEngine)");
    }

    @Override
    public FieldAccessResult fieldAccess(
            java.util.List<String> addresses, int offset, int limit, int timeoutSeconds, FieldAccessFilter filter, int maxRows) {
        return FieldAccessResult.failure("FieldAccess not implemented yet (StubEngine)");
    }

    @Override
    public SaveResult saveProgram() {
        return SaveResult.failure("SaveProgram not implemented yet (StubEngine)");
    }

    @Override
    public void closeProgram() {
        // nothing is ever open
    }

    @Override
    public CommentsResult getComments(String address) {
        return CommentsResult.failure("GetComments not implemented yet (StubEngine)");
    }

    @Override
    public CommentsPage listComments(String start, String end, int limit) {
        return CommentsPage.failure("ListComments not implemented yet (StubEngine)");
    }

    @Override
    public MarkupAckResult setComment(String address, String type, String comment) {
        return MarkupAckResult.failure("SetComment not implemented yet (StubEngine)");
    }

    @Override
    public BookmarksResult getBookmarks(String address) {
        return BookmarksResult.failure("GetBookmarks not implemented yet (StubEngine)");
    }

    @Override
    public MarkupAckResult createLabel(String address, String name) {
        return MarkupAckResult.failure("CreateLabel not implemented by the stub engine");
    }

    @Override
    public AckResult beginPass() {
        return AckResult.failure("BeginPass not implemented yet (StubEngine)");
    }

    @Override
    public AckResult endPass(boolean keep) {
        return AckResult.failure("EndPass not implemented yet (StubEngine)");
    }

    @Override
    public MarkupAckResult setBookmark(String address, String type, String category, String comment) {
        return MarkupAckResult.failure("SetBookmark not implemented yet (StubEngine)");
    }

    @Override
    public InstructionDetailResult instructionDetail(String address) {
        return InstructionDetailResult.failure("GetInstructionDetail not implemented yet (StubEngine)");
    }

    @Override
    public LanguagesResult listLanguages(String nameContains, boolean compareVariants) {
        return LanguagesResult.failure("ListLanguages not implemented yet (StubEngine)");
    }

    @Override
    public MemoryBlocksResult listMemoryBlocks() {
        return MemoryBlocksResult.failure("ListMemoryBlocks not implemented yet (StubEngine)");
    }

    @Override
    public FindStringsResult findStrings(String substring, int limit) {
        return FindStringsResult.failure("FindStrings not implemented yet (StubEngine)");
    }

    @Override
    public ImportsResult listImports(String libraryFilter) {
        return ImportsResult.failure("ListImports not implemented yet (StubEngine)");
    }

    @Override
    public ExportsResult listExports() {
        return ExportsResult.failure("ListExports not implemented yet (StubEngine)");
    }

    @Override
    public DataTypeLayoutResult getDataType(String name) {
        return DataTypeLayoutResult.failure("GetDataType not implemented yet (StubEngine)");
    }

    @Override
    public ProjectProgramsResult listProjectPrograms(String projectPath) {
        return ProjectProgramsResult.failure("ListProjectPrograms not implemented yet (StubEngine)");
    }
}

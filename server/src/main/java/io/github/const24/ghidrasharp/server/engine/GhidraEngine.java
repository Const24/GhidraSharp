package io.github.const24.ghidrasharp.server.engine;

import java.util.List;
import java.util.Map;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

/**
 * The thin Ghidra surface the gRPC service delegates to.
 *
 * <p>Keeping the service free of Ghidra types lets the transport be proven with a
 * {@link StubEngine} and the Ghidra-as-library implementation be dropped in later
 * without touching the wire layer.
 */
public interface GhidraEngine {

    /** Short engine name for logging (e.g. {@code "stub"}, {@code "ghidra-library"}). */
    String name();

    /** Version string reported to clients via {@code Ping} (e.g. the Ghidra release). */
    String ghidraVersion();

    /** Whether a script holds the engine at this moment, answered as {@code Ping} is: without waiting for the engine. */
    boolean scriptRunning();

    /**
     * Open (importing + analyzing if requested) a program and make it current. In a project, a blank
     * {@code programPath} with a {@code programSha256} opens the program that records that hash, found once the
     * project's lock is taken.
     */
    OpenResult open(String projectPath, String programPath, String programSha256, String languageId, boolean analyze, boolean writable);

    /** Decompile a function identified by entry address (hex) or name. */
    DecompileResult decompile(String address, String name, int timeoutSeconds);

    /**
     * Decompile from an address no function holds as if a function started there, writing nothing; an address a
     * function holds decompiles that function (D127).
     */
    DecompileResult decompileAsEntry(String address, int timeoutSeconds);

    /**
     * Batch decompile, pushing each result to {@code sink} as it is produced (so
     * the caller can stream them). When {@code all} is true the whole program is
     * swept; otherwise {@code addresses} (hex entry points) are decompiled. The
     * sweep stops early once {@code canceled} returns true (e.g. the client
     * disconnected), so a canceled batch doesn't keep decompiling.
     *
     * <p>{@code sink} may block for as long as its consumer takes: the engine calls it holding no lock,
     * so other calls are answered between two functions, and a sweep ends early, with a failure that
     * names no function, once the program it began on is closed.
     */
    void decompileMany(List<String> addresses, boolean all, int timeoutSeconds,
                       BooleanSupplier canceled, Consumer<DecompileResult> sink);

    /** List the functions in the current program (optionally with each one's callees). */
    ListResult listFunctions(boolean includeCalls);

    /** References (xrefs) whose target is {@code address} ("who points here"). */
    ReferencesResult referencesTo(String address);

    /** References (xrefs) originating from {@code address} ("what this points to"). */
    ReferencesResult referencesFrom(String address);

    /** Every reference originating in the body of the function at {@code address}, ordered by from-address. */
    ReferencesResult functionReferences(String address);

    /**
     * References whose target ({@code "to"}) or source ({@code "from"}) lies in {@code [start, end]}, by address, less
     * the first {@code skip} of {@code start}'s own. A page holds at most {@code limit}, and can end inside an address.
     */
    ReferencePage listReferences(String start, String end, String direction, int skip, int limit);

    /**
     * The data items over {@code [start, end]}: each one the program defines that starts there, or with {@code dataType}
     * the bytes from {@code start} read as consecutive items of that type, writing nothing.
     */
    DataItemsPage listDataItems(String start, String end, String dataType, int limit);

    /**
     * Search what {@link #findBytes} walks for unsigned values of {@code valueSize} bytes, in the program's byte order,
     * between {@code minValue} and {@code maxValue} as unsigned numbers, at offsets that are multiples of {@code alignment}.
     */
    FindValuesResult findValues(
            long minValue, long maxValue, int valueSize, int alignment, String start, String end, int limit, boolean runs);

    /** List symbols, optionally only those named {@code name}; {@code includeDynamic} adds auto-generated ones. */
    SymbolsResult listSymbols(boolean includeDynamic, String name);

    /** Symbols defined at {@code address}. */
    SymbolsResult symbolsAt(String address);

    /** Decode at {@code address} and make a function there, with no re-analysis; in memory, on any open program. */
    DefineFunctionResult defineFunction(String address, String name);

    /**
     * Run auto-analysis again over the program, or over {@code start..end} when both are given, with
     * {@code analyzerOptions} in effect for this run and put back after it.
     */
    AnalyzeResult analyze(Map<String, Boolean> analyzerOptions, String start, String end);

    /**
     * Search initialized, loaded memory for {@code pattern} under {@code mask}; {@code end} bounds where a match starts, and
     * a match starts only at a byte offset that is a multiple of {@code alignment} (0 or 1: anywhere).
     */
    FindBytesResult findBytes(byte[] pattern, byte[] mask, String start, String end, int limit, int alignment, boolean runs);

    /** Rename the symbol at {@code address} (or named {@code oldName}) to {@code newName}; in memory, on any open program. */
    RenameResult renameSymbol(String address, String oldName, String newName);

    /** Put a user-defined label on an address that may have no symbol. */
    MarkupAckResult createLabel(String address, String name);

    /** Read {@code length} raw bytes of program memory starting at {@code address}. */
    BytesResult readBytes(String address, int length);

    /** Read disassembled instructions from {@code address} ({@code maxInstructions} <= 0 = whole containing function). */
    InstructionsResult instructionsAt(String address, int maxInstructions);

    /**
     * Decode up to {@code count} instructions in address order from {@code address}, writing nothing. An empty
     * {@code languageId} is the program's language with its context; another reads the bytes at the same offsets.
     */
    DecodeResult decodeInstructions(String address, int count, String languageId, List<ContextValue> context);

    /**
     * Reads {@code count} code pointers at {@code address} and makes a function where each leads, by the rule an
     * import's pointer table is read by.
     */
    PointedFunctionsResult definePointedFunctions(String address, int count);

    /** One row for each pointer, in the order they stand, and whether the program changed. */
    record PointedFunctionsResult(boolean success, String error, List<SeedOutcome> pointers, boolean changed) {

        public static PointedFunctionsResult failure(String error) {
            return new PointedFunctionsResult(false, error, List.of(), false);
        }
    }

    /**
     * Makes the struct {@code name} of {@code fields}, or the types {@code cSource} declares. {@code replace} gives a
     * type that stands with another layout the stated one; {@code checkOnly} answers and writes nothing;
     * {@code keepStanding} names types of the source that keep the layout they stand with.
     */
    DefineStructResult defineStruct(
            String name, List<StructFieldSpec> fields, int size, String cSource, List<String> keepStanding, boolean replace,
            boolean checkOnly);

    /** A field stated at a byte offset; an empty name is Ghidra's default. */
    record StructFieldSpec(long offset, String type, String name) {}

    /**
     * One type a definition names: {@code outcome} is created, unchanged, replaced or differs, and {@code stood} the
     * layout another one had under the name, empty where none did.
     */
    record DefinedType(String name, String path, String kind, int size, String outcome, String stood) {}

    /** {@code refusal} is empty when every type stands as stated; a refusal wrote nothing. */
    record DefineStructResult(
            boolean success, String error, String refusal, String reason, List<DefinedType> types, boolean changed) {

        public DefineStructResult(boolean success, String error, String refusal, String reason, List<DefinedType> types) {
            this(success, error, refusal, reason, types, false);
        }

        public static DefineStructResult failure(String error) {
            return new DefineStructResult(false, error, "", "", List.of(), false);
        }

        public DefineStructResult changedIs(boolean now) {
            return new DefineStructResult(success, error, refusal, reason, types, now);
        }
    }

    /**
     * The body a function made at {@code address} would have, where none holds it: the instructions flow reaches,
     * the listing's where they stand and decoded from the bytes where they do not, writing nothing.
     */
    FlowBodyResult flowBodyAt(String address, int maxInstructions);

    /** Full detail for one function (by entry address or name): typed signature, params, locals, callers. */
    FunctionDetailResult getFunction(String address, String name, boolean includeCallers);

    /**
     * What an address is, where having no block or no function is an answer and not a failure; with a {@code length} above 0
     * also where the last of that many bytes from it lies.
     */
    AddressResult describeAddress(String address, int length);

    /**
     * The defined data item at {@code address} (or an undefined marker if none), or with {@code dataType} set, the
     * bytes there read as that type, writing nothing.
     */
    DataResult dataAt(String address, String dataType);

    /** Data types known to the program, optionally filtered by name. */
    DataTypesResult listDataTypes(String nameContains);

    /** Apply {@code dataType} at {@code address}; in memory, on any open program. */
    ApplyDataTypeResult applyDataType(String address, String dataType);

    /** What {@link #applyDataType} would take at this address, with nothing written. */
    DataTypePreview previewDataType(String address, String dataType);

    /** Escape hatch: run a GhidraScript against the current program, capturing stdout/stderr. */
    ScriptResult runScript(String scriptPath, List<String> args, BooleanSupplier canceled);

    /**
     * Import a binary into a new persistent project on disk, analyze, save, and make it current.
     */
    OpenResult createProject(String binaryPath, String projectLocation, String projectName, ImportPlan plan);

    /**
     * Count what the call and flow records cannot show.
     *
     * @param addresses any address in each function to count over; empty counts the whole program.
     * @param languageIds languages to decode the undecodable places under, beside the processor's own variants.
     */
    FlowGapsResult flowGaps(List<String> addresses, List<String> languageIds);

    /**
     * The gaps {@link #flowGaps} counts, at the instructions of a range, a page at a time in address order.
     *
     * @param kinds which kinds to list; empty lists every kind.
     * @param start the first address walked; empty for the lowest.
     * @param end the last address walked; empty for the highest.
     * @param limit how many rows at most; 0 for 100.
     */
    FlowGapSitesResult flowGapSites(List<String> kinds, String start, String end, int limit);

    /**
     * Runs of undefined bytes in initialized executable memory that read as instructions from their start to one that
     * ends a flow, a page at a time in address order.
     *
     * @param start the first address swept; empty for the lowest.
     * @param end the last address swept; empty for the highest.
     * @param minInstructions the fewest instructions a run holds; 0 for 3.
     * @param limit how many rows at most; 0 for 100.
     * @param countAll whether the sweep goes on past a full page to count the runs beyond it.
     */
    UndefinedCodeResult findUndefinedCode(String start, String end, int minInstructions, int limit, boolean countAll);

    /**
     * Count the instructions of a range by mnemonic, the ones another language reads and the program's does not, and
     * the values loaded from addresses the instructions fix.
     *
     * @param start the first address counted; empty for the lowest.
     * @param end the last address counted; empty for the highest.
     * @param languageId the language to read under; empty for the program's own.
     * @param walk {@code listing}, {@code bytes}, or empty for the one the language takes.
     * @param valueBits the low bits a range of loaded values spans; 0 for 16.
     * @param limit how many rows at most in each list; 0 for 100.
     */
    CensusResult instructionCensus(String start, String end, String languageId, String walk, int valueBits, int limit);

    /**
     * What the decompiler passes at each recorded call to the function holding {@code address}, from {@code offset}
     * in address order, decompiling each caller once a page; or, with {@code callSite} and an empty {@code address}, at
     * the one call instruction there.
     */
    CallArgumentsResult callArguments(String address, String callSite, int offset, int limit, int timeoutSeconds);

    /**
     * The memory each function reads and writes that {@code filter} keeps, as the decompiler has it, from {@code offset}
     * in entry order, decompiling each function of the page.
     *
     * @param addresses any address in each function to read; empty reads every function the program defines.
     * @param maxRows the page ends after the function that takes it to this many accesses; 0 for the default.
     */
    FieldAccessResult fieldAccess(
            List<String> addresses, int offset, int limit, int timeoutSeconds, FieldAccessFilter filter, int maxRows);

    /** Persist the current program to disk; fails unless it is a project's program opened writable. */
    SaveResult saveProgram();

    /** Close the current program/project, releasing its on-disk lock. No-op if nothing is open. */
    void closeProgram();

    /**
     * From here every write to the program is in one pass, until {@link #endPass} keeps them or takes them back. The caller
     * holds the turn: one pass at a time, and no save, open, close, script or analysis inside it (B78).
     */
    AckResult beginPass();

    /** Ends the pass: {@code keep} leaves its writes, and else the program is as {@link #beginPass} found it. */
    AckResult endPass(boolean keep);

    /** All comment types at an address. */
    CommentsResult getComments(String address);

    /**
     * Each address in memory that holds a comment, from {@code start} to {@code end}, in address order; an empty bound
     * is the lowest or the highest address there is. A page holds at most {@code limit} addresses.
     */
    CommentsPage listComments(String start, String end, int limit);

    /** Set (or clear) a comment of {@code type} at an address; in memory, on any open program. */
    MarkupAckResult setComment(String address, String type, String comment);

    /** Bookmarks at an address. */
    BookmarksResult getBookmarks(String address);

    /** Add a bookmark at an address; in memory, on any open program. */
    MarkupAckResult setBookmark(String address, String type, String category, String comment);

    /** One instruction in full: structured operands and raw PCode. */
    InstructionDetailResult instructionDetail(String address);

    /**
     * Processor languages Ghidra supports (optionally filtered by name) — its language picker.
     *
     * @param compareVariants also say, for each language listed, what each other variant of its processor decodes that it does not.
     */
    LanguagesResult listLanguages(String nameContains, boolean compareVariants);

    /** The program's memory blocks / sections (name, range, size, permissions). */
    MemoryBlocksResult listMemoryBlocks();

    /** Defined strings whose text contains {@code substring} (case-insensitive; empty = all), with xrefs; capped at {@code limit} (&lt;= 0 = default). */
    FindStringsResult findStrings(String substring, int limit);

    /** Imported functions/symbols grouped by library; {@code libraryFilter} (case-insensitive substring, empty = all) narrows to one module. */
    ImportsResult listImports(String libraryFilter);

    /** Exported / entry-point symbols (address + name). */
    ExportsResult listExports();

    /** Full member layout of a named data type (struct/union fields or enum constants). */
    DataTypeLayoutResult getDataType(String name);

    /**
     * The programs a project on disk holds, read under the project's lock without opening it; one another process holds
     * is refused, naming who Ghidra's lock file says holds it.
     */
    ProjectProgramsResult listProjectPrograms(String projectPath);

    /** Result of opening a program. */
    record OpenResult(
            boolean success,
            String programName,
            String languageId,
            long imageBase,
            int functionCount,
            String error,
            boolean analyzed,
            int functionsBeforeAnalysis,
            String compilerSpec,
            String createdWith,
            PlacedEntry entry,
            boolean rawImage,
            long instructionCount,
            ImportReport importReport,
            String pathInProject,
            List<DisplacedBlock> displacedBlocks,
            List<DisplacedEntryPoint> displacedEntryPoints) {

        public static OpenResult failure(String error) {
            return new OpenResult(false, "", "", 0L, 0, error, false, 0, "", "", null, false, 0L, null, "", List.of(), List.of());
        }

        /** An open that ran no analysis — reopening an already-analyzed project. */
        public static OpenResult opened(String programName, String languageId, long imageBase, int functionCount) {
            return new OpenResult(
                    true, programName, languageId, imageBase, functionCount, "", false, functionCount, "", "", null, false, 0L, null, "",
                    List.of(), List.of());
        }
    }

    /** A block of the processor's definition that starts at address where the definition starts it at definedAddress. */
    record DisplacedBlock(String name, String address, String definedAddress) {
    }

    /** An entry point of the processor's definition, labeled label there, that sits at address and not at definedAddress. */
    record DisplacedEntryPoint(String label, String address, String definedAddress) {
    }

    /**
     * How an import is to go. Nothing here can be changed by reopening.
     *
     * @param baseAddress where the image runs (hex, "0x" optional); blank keeps the loader's placement.
     * @param entryPoint  where to start disassembling (hex); blank uses the base for a raw import.
     */
    record ImportPlan(
            String languageId,
            boolean analyze,
            String baseAddress,
            String entryPoint,
            List<MemoryRange> memoryPlan,
            Map<String, Boolean> analyzerOptions,
            List<String> codeSeeds,
            List<FunctionSeed> functionSeeds,
            List<PointerTable> pointerTables,
            List<ContextValue> context) {
    }

    /**
     * A value for one field of the context register, over start to end, end included, or everywhere the program has
     * memory when both are blank. The value is unsigned.
     */
    record ContextValue(String register, long value, String start, String end) {
    }

    /** Consecutive code pointers of the program's pointer size and byte order, from address on. */
    record PointerTable(String address, int count) {
    }

    /**
     * One range of a memory plan. A null fileOffset leaves the bytes to what the address already holds, or to none.
     * isVolatile marks bytes that change without the program writing them.
     */
    record MemoryRange(String name, String start, long size, Long fileOffset, String permissions, boolean isVolatile) {
    }

    /** A function to make; a blank name leaves it to Ghidra. */
    record FunctionSeed(String address, String name) {
    }

    /** What an import's plan came to, as far as the program can say. */
    record ImportReport(List<String> warnings, List<AnalyzerOutcome> analyzers, List<SeedOutcome> seeds) {
    }

    /** One analyzer the plan named. */
    record AnalyzerOutcome(String name, boolean enabled, String status) {
    }

    /** What a run of analysis after the import came to, counted before and after it. */
    record AnalyzeResult(
            boolean success,
            String error,
            List<AnalyzerOutcome> analyzers,
            int functionsBefore,
            int functionsAfter,
            long instructionsBefore,
            long instructionsAfter,
            long elapsedMs) {

        public static AnalyzeResult failure(String error) {
            return new AnalyzeResult(false, error, List.of(), 0, 0, 0, 0, 0);
        }
    }

    /** One seed's result: a failed seed is a row, and leaves the import standing. */
    record SeedOutcome(
            String kind, String address, String outcome, String reason, String detail, String name, String carvedFrom, String replacedName,
            String target, boolean instructionSetBit, List<MadeFunction> alsoMade) {

        public SeedOutcome(
                String kind, String address, String outcome, String reason, String detail, String name, String carvedFrom, String replacedName) {
            this(kind, address, outcome, reason, detail, name, carvedFrom, replacedName, "", false, List.of());
        }

        public static SeedOutcome failed(String kind, String address, String reason, String detail) {
            return new SeedOutcome(kind, address, "failed", reason, detail, "", "", "");
        }

        /** The same outcome, told of the pointer at slot that leads to target, and whether that code stands under the low bit's instruction set. */
        public SeedOutcome ofPointer(String slot, String to, boolean underTheBit) {
            return new SeedOutcome("pointer", slot, outcome, reason, detail, name, carvedFrom, replacedName, to, underTheBit, alsoMade);
        }
    }

    /** What an import's entry came to, read back once the import was done with it. */
    record PlacedEntry(String address, boolean stated, boolean decoded, boolean functionCreated) {
    }

    /** Result of decompiling a function. */
    record DecompileResult(
            boolean success,
            String cCode,
            String signature,
            String entryAddress,
            String error,
            List<String> ambiguousEntries,
            boolean noFunction,
            List<String> inputs) {

        public DecompileResult(boolean success, String cCode, String signature, String entryAddress, String error) {
            this(success, cCode, signature, entryAddress, error, List.of(), false, List.of());
        }

        public DecompileResult(boolean success, String cCode, String signature, String entryAddress, String error,
                               List<String> ambiguousEntries) {
            this(success, cCode, signature, entryAddress, error, ambiguousEntries, false, List.of());
        }

        /** A decompiled function and what it reads before it writes. */
        public DecompileResult(boolean success, String cCode, String signature, String entryAddress, String error,
                               List<String> ambiguousEntries, List<String> inputs) {
            this(success, cCode, signature, entryAddress, error, ambiguousEntries, false, inputs);
        }

        /** The same result, decompiled from an address no function holds. */
        public DecompileResult withoutFunction() {
            return new DecompileResult(success, cCode, signature, entryAddress, error, ambiguousEntries, true, inputs);
        }

        /** Asked for by a name several functions have, so none was decompiled. */
        public static DecompileResult ambiguous(String error, List<String> entries) {
            return new DecompileResult(false, "", "", "", error, entries, List.of());
        }

        public static DecompileResult failure(String error) {
            return new DecompileResult(false, "", "", "", error);
        }

        /**
         * A failure that still says which function it was. In a streamed sweep the caller otherwise
         * learns only that N results failed, not which addresses to retry.
         */
        public static DecompileResult failureAt(String entryAddress, String error) {
            return new DecompileResult(false, "", "", entryAddress == null ? "" : entryAddress, error);
        }
    }

    /** One function's summary, sized for client-side querying. */
    record FunctionSummary(
            String name,
            String entryAddress,
            long size,
            int parameterCount,
            boolean thunk,
            List<String> calls,
            List<String> callEntries,
            String thunkTargetName,
            String thunkTargetEntry,
            List<BodyRange> body) {
    }

    /** One run of addresses in a function's body, with both ends inside it. */
    record BodyRange(String start, String end) {
    }

    /** Result of listing functions. */
    record ListResult(boolean success, List<FunctionSummary> functions, String error) {

        public static ListResult failure(String error) {
            return new ListResult(false, List.of(), error);
        }
    }

    /** One cross-reference (xref). */
    record ReferenceSummary(
            String fromAddress,
            String toAddress,
            String referenceType,
            boolean call,
            boolean jump,
            boolean data,
            int operandIndex,
            boolean primary,
            boolean tailCall) {
    }

    /** Result of a references query. */
    record ReferencesResult(boolean success, List<ReferenceSummary> references, String error) {

        public static ReferencesResult failure(String error) {
            return new ReferencesResult(false, List.of(), error);
        }
    }

    /**
     * One page of the references over a range; {@code nextStart} is empty when none is left, and {@code nextSkip} is how
     * many of its references came before the next page, the {@code skip} that goes on from it.
     */
    record ReferencePage(boolean success, String error, List<ReferenceSummary> references, String nextStart, int nextSkip) {

        public static ReferencePage failure(String error) {
            return new ReferencePage(false, error, List.of(), "", 0);
        }
    }

    /** One symbol (a name bound to an address). */
    record SymbolSummary(
            String name,
            String address,
            String symbolType,
            String source,
            boolean primary,
            boolean global) {
    }

    /** Result of a symbols query. */
    record SymbolsResult(boolean success, List<SymbolSummary> symbols, String error) {

        public static SymbolsResult failure(String error) {
            return new SymbolsResult(false, List.of(), error);
        }
    }

    /** Result of defining a function: {@code refusal} says why not, and a refusal is a successful answer. */
    record DefineFunctionResult(
            boolean success,
            String error,
            String refusal,
            String reason,
            String entry,
            String name,
            List<BodyRange> body,
            int instructionCount,
            String carvedFrom,
            List<DecodingStop> decodingStopped,
            boolean instructionSetBit,
            List<MadeFunction> alsoMade) {

        public static DefineFunctionResult failure(String error) {
            return new DefineFunctionResult(false, error, "", "", "", "", List.of(), 0, "", List.of(), false, List.of());
        }

        public static DefineFunctionResult refused(String refusal, String reason) {
            return new DefineFunctionResult(true, "", refusal, reason, "", "", List.of(), 0, "", List.of(), false, List.of());
        }
    }

    /** A function Ghidra made beside the one asked for: what a stub, or a stub behind it, jumps to. */
    record MadeFunction(String entry, String name, boolean instructionSetBit) {
    }

    /** Where a new function's flow went on and decoding could not follow, with the Error bookmark's comment. */
    record DecodingStop(String address, String reason) {
    }

    /** One place a byte pattern matched, with what memory holds there, so each wildcard's byte can be read. */
    record ByteMatch(
            String address, String block, String functionName, String functionEntry, byte[] bytes, long runCount, String runLast) {

        /** One match start, as a search that was not asked for runs gives each. */
        public ByteMatch(String address, String block, String functionName, String functionEntry, byte[] bytes) {
            this(address, block, functionName, functionEntry, bytes, 0L, "");
        }

        /** This match as the first of {@code count} starts that follow one another, the last at {@code last}. */
        public ByteMatch inRun(long count, String last) {
            return new ByteMatch(address, block, functionName, functionEntry, bytes, count, last);
        }
    }

    /** Which block, and how much of memory it is. */
    record BlockExtent(String name, String start, long size) {
    }

    /** Result of a byte search, with what it covered. */
    record FindBytesResult(
            boolean success,
            String error,
            List<ByteMatch> matches,
            String nextStart,
            List<BlockExtent> searchedBlocks,
            long searchedBytes,
            List<BlockExtent> skippedUninitialized,
            List<BlockExtent> skippedNotLoaded,
            List<BlockExtent> skippedMapped) {

        public static FindBytesResult failure(String error) {
            return new FindBytesResult(false, error, List.of(), "", List.of(), 0L, List.of(), List.of(), List.of());
        }
    }

    /** One place a value search matched; {@code codeUnit} is what the listing holds on its first byte. */
    record ValueMatch(
            String address,
            long value,
            String block,
            String functionName,
            String functionEntry,
            String codeUnit,
            String codeUnitStart,
            long runCount,
            String runLast,
            List<ValueReferrer> referrers,
            int referrerCount) {

        /** This match as the first of {@code count} matches that follow one another, the last at {@code last}. */
        public ValueMatch inRun(long count, String last) {
            return new ValueMatch(
                    address, value, block, functionName, functionEntry, codeUnit, codeUnitStart, count, last, referrers, referrerCount);
        }
    }

    /** A place that refers to what holds a value match, with the function whose body holds that place. */
    record ValueReferrer(String fromAddress, String referenceType, String functionName, String functionEntry) {
    }

    /** Result of a value search, with what it covered as a byte search reports it. */
    record FindValuesResult(
            boolean success,
            String error,
            List<ValueMatch> matches,
            String nextStart,
            List<BlockExtent> searchedBlocks,
            long searchedBytes,
            List<BlockExtent> skippedUninitialized,
            List<BlockExtent> skippedNotLoaded,
            List<BlockExtent> skippedMapped) {

        public static FindValuesResult failure(String error) {
            return new FindValuesResult(false, error, List.of(), "", List.of(), 0L, List.of(), List.of(), List.of());
        }
    }

    record RenameResult(boolean success, String error, String address, String newName, String replaced) {

        public static RenameResult failure(String error) {
            return new RenameResult(false, error, "", "", "");
        }
    }

    /**
     * What an address is; memoryBlock, the function and the code unit are empty where nothing holds it. codeUnit is
     * "instruction", "data" or "undefined", and codeUnitStart where that unit starts. lastAddress is empty where no run
     * was asked about, or where it goes past the end of the space.
     */
    record AddressResult(boolean success, String address, String memoryBlock, String functionName,
                         String functionEntry, String codeUnit, String codeUnitStart, String lastAddress, String error) {

        public static AddressResult failure(String error) {
            return new AddressResult(false, "", "", "", "", "", "", "", error);
        }
    }

    /** Result of a raw-bytes read; nextAddress is just past data, and empty at the top of the space. */
    record BytesResult(boolean success, byte[] data, String address, String nextAddress, String error) {

        public static BytesResult failure(String error) {
            return new BytesResult(false, new byte[0], "", "", error);
        }
    }

    /** One disassembled instruction. */
    record InstructionInfo(
            String address,
            String mnemonic,
            String representation,
            byte[] rawBytes,
            int length,
            String maskedRepresentation,
            List<ListingStackVariable> stackVariables,
            List<String> constants,
            List<ListingOperand> operands) {
    }

    /**
     * A place in the stack frame a listed instruction refers to: frameOffset is the stack reference's own offset, from the
     * stack pointer at the function's entry; name and storage are the frame variable holding it, both empty where none
     * does.
     */
    record ListingStackVariable(long frameOffset, String name, String storage) {
    }

    /**
     * One operand of a listed instruction: its text, and what masks it. address says it prints an address,
     * pcRelative that it names the program counter beside a number, flowTarget that analysis recorded a jump or a
     * call from it, which is no mask. separatorBefore is what prints before it, maskedText the operand as
     * maskedRepresentation prints it.
     */
    record ListingOperand(String text, boolean address, boolean pcRelative, boolean flowTarget,
            String separatorBefore, String maskedText) {
    }

    /**
     * Result of a disassembly-listing query. skippedBytes is how many bytes an address-order read passed before its
     * first instruction, and negative where it does not apply: nothing read, or a whole function's body.
     */
    /** {@code heldBy} is the entry of the function that holds the address, and then nothing else is filled. */
    record FlowBodyResult(
            boolean success,
            String error,
            String heldBy,
            String entry,
            List<BodyRange> body,
            long size,
            List<InstructionInfo> instructions,
            int decodedInstructions,
            List<String> calls,
            List<String> callEntries,
            boolean truncated,
            List<DecodingStop> stops) {

        public static FlowBodyResult failure(String error) {
            return new FlowBodyResult(false, error, "", "", List.of(), 0, List.of(), 0, List.of(), List.of(), false, List.of());
        }

        public static FlowBodyResult heldBy(String functionEntry) {
            return new FlowBodyResult(true, "", functionEntry, "", List.of(), 0, List.of(), 0, List.of(), List.of(), false, List.of());
        }
    }

    record InstructionsResult(boolean success, List<InstructionInfo> instructions, long skippedBytes, String error) {

        public InstructionsResult(boolean success, List<InstructionInfo> instructions, String error) {
            this(success, instructions, -1, error);
        }

        public static InstructionsResult failure(String error) {
            return new InstructionsResult(false, List.of(), error);
        }
    }

    /** One instruction decoded from bytes, and what the listing holds where it starts. */
    record DecodedInstruction(
            String address, String mnemonic, String representation, byte[] rawBytes, String flow, String inListing) {
    }

    /** Instructions decoded in address order, and where and why decoding stopped. */
    record DecodeResult(
            boolean success,
            String error,
            String languageId,
            List<DecodedInstruction> instructions,
            String stoppedAt,
            String stopReason) {

        public static DecodeResult failure(String error) {
            return new DecodeResult(false, error, "", List.of(), "", "");
        }
    }

    /** A parameter or local variable. */
    record VariableInfo(String name, String dataType, String storage) {
    }

    /** Full detail for one function. */
    record FunctionDetailInfo(
            String name,
            String entryAddress,
            String signature,
            String returnType,
            String callingConvention,
            boolean noReturn,
            boolean varargs,
            boolean inline,
            long size,
            List<VariableInfo> parameters,
            List<VariableInfo> localVariables,
            List<String> callers,
            String thunkTargetEntry) {
    }

    /** Result of a function-detail query. */
    record FunctionDetailResult(boolean success, FunctionDetailInfo function, String error, List<String> ambiguousEntries) {

        public FunctionDetailResult(boolean success, FunctionDetailInfo function, String error) {
            this(success, function, error, List.of());
        }

        /** Asked for by a name several functions have, so none was read. */
        public static FunctionDetailResult ambiguous(String error, List<String> entries) {
            return new FunctionDetailResult(false, null, error, entries);
        }

        public static FunctionDetailResult failure(String error) {
            return new FunctionDetailResult(false, null, error);
        }
    }

    /** A defined data item. */
    record DataItemInfo(
            String address,
            String dataType,
            int length,
            String value,
            boolean pointer,
            String pointerTarget,
            boolean defined) {
    }

    /** Result of a data query (GetDataAt / ApplyDataType). */
    record DataResult(boolean success, DataItemInfo data, String error) {

        public static DataResult failure(String error) {
            return new DataResult(false, null, error);
        }
    }

    /** One page of the data items over a range; {@code nextStart} is empty when none is left. */
    record DataItemsPage(boolean success, String error, List<DataItemInfo> items, String nextStart) {

        public static DataItemsPage failure(String error) {
            return new DataItemsPage(false, error, List.of(), "");
        }
    }

    /** One data type. */
    record DataTypeSummary(String name, String displayName, String path, String kind, int length) {
    }

    /** Result of a data-types query. */
    record DataTypesResult(boolean success, List<DataTypeSummary> dataTypes, String error) {

        public static DataTypesResult failure(String error) {
            return new DataTypesResult(false, List.of(), error);
        }
    }

    /** One processor language Ghidra supports. */
    record LanguageInfo(String id, String processor, String endian, int size, String variant, String description,
                        List<VariantGap> notDecoded) {

        public LanguageInfo(String id, String processor, String endian, int size, String variant, String description) {
            this(id, processor, endian, size, variant, description, List.of());
        }
    }

    /** What another variant of a language's processor decodes that it does not, over the encodings tried. */
    record VariantGap(String languageId, int encodings, List<String> mnemonics) {
    }

    /** Result of a languages query. */
    record LanguagesResult(boolean success, List<LanguageInfo> languages, String error) {

        public static LanguagesResult failure(String error) {
            return new LanguagesResult(false, List.of(), error);
        }
    }

    /** One memory block / section: name, range, size, permissions. */
    record MemoryBlockInfo(
            String name,
            String start,
            String end,
            long size,
            boolean initialized,
            boolean read,
            boolean write,
            boolean execute,
            boolean fileBacked,
            boolean loaded,
            boolean overlay,
            boolean isVolatile) {
    }

    /** Result of listing memory blocks. */
    record MemoryBlocksResult(boolean success, List<MemoryBlockInfo> blocks, String error) {

        public static MemoryBlocksResult failure(String error) {
            return new MemoryBlocksResult(false, List.of(), error);
        }
    }

    /** One defined string and the addresses that reference it. */
    record FoundStringInfo(
            String address, String text, boolean unicode, List<String> xrefFrom, String charset, int length) {
    }

    /**
     * Result of a find-strings query, with how many defined strings it read and the blocks a find-bytes search
     * walks that hold none: a search over defined strings finds nothing where Ghidra defined nothing.
     */
    record FindStringsResult(
            boolean success,
            List<FoundStringInfo> strings,
            String error,
            boolean truncated,
            long searchedStrings,
            List<BlockExtent> blocksWithoutStrings) {

        public static FindStringsResult failure(String error) {
            return new FindStringsResult(false, List.of(), error, false, 0L, List.of());
        }
    }

    /**
     * Result of running a GhidraScript. One that threw once started keeps what it printed, and {@code stack} says where
     * it threw, down to its own deepest frame; empty when it never started.
     */
    record ScriptResult(boolean success, String stdout, String stderr, String error, String stack, ScriptEffects effects) {

        public static ScriptResult failure(String error) {
            return new ScriptResult(false, "", "", error, "", null);
        }
    }

    /** What change events said while a script ran. */
    record ScriptEffects(Map<String, Integer> counts, List<ScriptEffectRow> rows, boolean complete, int rowsDropped) {
    }

    /** One effect a change record could state exactly. */
    record ScriptEffectRow(String kind, String address, String oldValue, String newValue, String commentSlot) {
    }

    /** A count, and at most 10 of the addresses counted: the lowest, or for runs the starts of the longest. */
    record Tally(int count, List<String> samples) {
        public static final Tally NONE = new Tally(0, List.of());
    }

    /** What the call and flow records of a program cannot show. */
    record FlowGapsResult(boolean success, String error, Tally unresolvedComputedJumps, Tally unresolvedCallSites, int unattributedCallRefs,
                          Tally undecodableFlowTargets, int undecodableFillTargets, List<VariantDecodes> decodedByVariants,
                          List<ContextDecodes> decodedUnderContext, Tally flowsIntoInstructions, Tally misalignedInstructions,
                          int instructionAlignment, Tally callsIntoNoFunction, int contextTriedTargets,
                          int instructionsOutsideFunctions, Tally runsOutsideFunctions) {

        public static FlowGapsResult failure(String error) {
            return new FlowGapsResult(false, error, Tally.NONE, Tally.NONE, 0, Tally.NONE, 0, List.of(), List.of(), Tally.NONE,
                    Tally.NONE, 0, Tally.NONE, 0, 0, Tally.NONE);
        }
    }

    /** How many of the places flow went on to and could not decode a language decodes, under its default context. */
    record VariantDecodes(String languageId, int flowTargets) {
    }

    /** How many of those places the program's own language decodes with one field of its context set to a value. */
    record ContextDecodes(String field, long value, int flowTargets) {
    }

    /**
     * One gap at one instruction: the function holding it, where its flow goes for a kind that has a place, and for a
     * call to where no function starts, the function whose body holds that place; empty where there is none.
     */
    record FlowGapSite(String kind, String address, String functionEntry, String functionName, String target,
                       String targetFunctionEntry, String targetFunctionName) {
    }

    /** A page of gaps in address order; nextStart is empty when the walk reached the end of its range. */
    record FlowGapSitesResult(boolean success, String error, List<FlowGapSite> sites, String nextStart) {

        public static FlowGapSitesResult failure(String error) {
            return new FlowGapSitesResult(false, error, List.of(), "");
        }
    }

    /** A run of undefined bytes that reads as instructions to one that ends a flow. */
    record UndefinedCodeRun(String address, long length, int instructions, String endsWith) {
    }

    /**
     * A page of such runs. complete is false when the sweep stopped short of the end of its range, and stoppedAt is
     * then where: total counts the runs below it, and nextStart is where the next page starts.
     */
    record UndefinedCodeResult(boolean success, String error, List<UndefinedCodeRun> runs, String nextStart, int total, boolean complete,
                               String stoppedAt) {

        public static UndefinedCodeResult failure(String error) {
            return new UndefinedCodeResult(false, error, List.of(), "", 0, false, "");
        }
    }

    /** A mnemonic and how many instructions have it; samples are the lowest addresses, where a list gives them. */
    record CensusMnemonic(String mnemonic, long count, List<String> samples) {
    }

    /** One read from an address its instruction fixes, and the value the program's bytes hold there. */
    record CensusLoad(String address, String readAddress, long value, int size) {
    }

    /** The loads whose values lie in one range, both ends included. */
    record CensusValueRange(long start, long end, long loads, List<CensusLoad> samples) {
    }

    /** What the instructions of a range are, by count. */
    record CensusResult(boolean success, String error, String languageId, String walk, int alignment, long instructions, long instructionBytes,
                        long undecodableBytes, long fillBytes, long dataBytes, long misalignedInstructions, int mnemonicsTotal,
                        List<CensusMnemonic> mnemonics, long variantOnlyInstructions, int variantOnlyMnemonics,
                        List<CensusMnemonic> variantOnly, long loads, long loadsWithoutValue, int valueRangesTotal,
                        List<CensusValueRange> valueRanges, String nextStart) {

        public static CensusResult failure(String error) {
            return new CensusResult(false, error, "", "", 0, 0, 0, 0, 0, 0, 0, 0, List.of(), 0, 0, List.of(), 0, 0, 0, List.of(), "");
        }
    }

    /** A page of the calls to one function, and what each passes. */
    record CallArgumentsResult(
            boolean success,
            String error,
            String functionEntry,
            int total,
            List<CallSiteArguments> sites,
            int otherReferences) {

        public static CallArgumentsResult failure(String error) {
            return new CallArgumentsResult(false, error, "", 0, List.of(), 0);
        }
    }

    /**
     * One call: where it is, who makes it, and its arguments, or why there are none; {@code convention} names the calling
     * convention an argument's place follows where its storage source is {@code convention}, and is empty where none does.
     */
    record CallSiteArguments(
            String address, String callerEntry, String callerName, String error, List<CallArgumentValue> arguments, String convention) {
    }

    /**
     * One argument; {@code constant} is null where the value is not one, and the targets empty where it names no place.
     * {@code storage} is where the call passes it and {@code storageSource} what says so, {@code recorded} or
     * {@code convention}, both empty where nothing does; {@code frameOffset} is null unless the value is the caller's stack
     * pointer at its entry plus a constant.
     */
    record CallArgumentValue(
            int index, String dataType, String constant, String variable, String targetName, String targetValue,
            String storage, String storageSource, Long frameOffset) {
    }

    /** Which accesses to keep: an empty base keeps every base, and a null offset every offset. */
    record FieldAccessFilter(String base, Long fieldOffset, int fieldSize) {
    }

    /** A page of functions, and the accesses in them the filter kept. */
    record FieldAccessResult(
            boolean success,
            String error,
            int total,
            int functionsRead,
            String stoppedBy,
            List<FieldAccessRow> accesses,
            List<FieldAccessFailure> failures) {

        public static FieldAccessResult failure(String error) {
            return new FieldAccessResult(false, error, 0, 0, "", List.of(), List.of());
        }
    }

    /**
     * One access: the instruction, what its address is made from, how far from that, and the bytes the instruction itself
     * reads or writes. {@code mergedWith} names the other instructions the decompiler reads or writes as one value with
     * this one; {@code widerThanInstruction} says offset and size are the decompiler's, wider than the instruction's.
     */
    record FieldAccessRow(
            String address,
            String functionEntry,
            String functionName,
            String kind,
            String base,
            String variable,
            long offset,
            int size,
            boolean indexed,
            boolean baseMayHaveChanged,
            List<String> mergedWith,
            boolean widerThanInstruction) {
    }

    /** A function of the page that did not decompile. */
    record FieldAccessFailure(String functionEntry, String functionName, String error) {
    }

    /** Result of saving the current program. */
    record SaveResult(boolean success, String error) {

        public static SaveResult failure(String error) {
            return new SaveResult(false, error);
        }
    }

    /** Generic ack for small mutating calls. */
    record AckResult(boolean success, String error) {

        public static AckResult ok() {
            return new AckResult(true, "");
        }

        public static AckResult failure(String error) {
            return new AckResult(false, error);
        }
    }

    /**
     * The ack of a markup write, carrying the value it overwrote. Only the mutation itself can supply
     * that: read it back afterwards and it is already gone, read it before and there is a window in
     * between — and the caller journals the edit, so the prior value has to travel with the reply.
     */
    record MarkupAckResult(boolean success, String error, String replaced) {

        public static MarkupAckResult ok(String replaced) {
            return new MarkupAckResult(true, "", replaced == null ? "" : replaced);
        }

        public static MarkupAckResult failure(String error) {
            return new MarkupAckResult(false, error, "");
        }
    }

    /**
     * A data type applied, plus the data its clear took, in {@code replaced} — analyzer-authored, so
     * unrecoverable otherwise. {@code resolved} is the full path of the type that landed, because a
     * name means only what the program's types happened to make of it; {@code displaced} is what its
     * bytes held: "instruction", "data" or "none".
     */
    record ApplyDataTypeResult(
            boolean success, DataItemInfo data, String error, String replaced, String resolved, String displaced,
            boolean unknownType) {

        public ApplyDataTypeResult(
                boolean success, DataItemInfo data, String error, String replaced, String resolved, String displaced) {
            this(success, data, error, replaced, resolved, displaced, false);
        }

        public static ApplyDataTypeResult failure(String error) {
            return failure(error, false);
        }

        /** {@code unknownType}: the refusal is that no type has the name or spelling asked for. */
        public static ApplyDataTypeResult failure(String error, boolean unknownType) {
            return new ApplyDataTypeResult(false, null, error, "", "", "", unknownType);
        }
    }

    /** A defined item as it stands; {@code madeOf} is the paths of the types it is made of by value (B79). */
    record TakenData(String address, String dataType, int length, List<String> madeOf) {
    }

    /**
     * See {@link ApplyDataTypeResult} for {@code replaced}, {@code displaced} and {@code unknownType}; {@code firstInstruction}
     * is the lowest one it would clear, {@code taken} each item it would take, and {@code heldShort} the data that holds a
     * refused type back, or null.
     */
    record DataTypePreview(
            boolean success, String error, String replaced, String displaced, String firstInstruction, boolean unknownType,
            List<TakenData> taken, TakenData heldShort) {

        public DataTypePreview(
                boolean success, String error, String replaced, String displaced, String firstInstruction, List<TakenData> taken) {
            this(success, error, replaced, displaced, firstInstruction, false, taken, null);
        }

        public static DataTypePreview failure(String error) {
            return failure(error, false);
        }

        public static DataTypePreview failure(String error, boolean unknownType) {
            return new DataTypePreview(false, error, "", "", "", unknownType, List.of(), null);
        }

        public static DataTypePreview heldShort(String error, TakenData by) {
            return new DataTypePreview(false, error, "", "", "", false, List.of(), by);
        }
    }

    /** Comments at an address (all five types). */
    record CommentsInfo(String address, String eol, String pre, String post, String plate, String repeatable) {
    }

    /** Result of a comments query. */
    record CommentsResult(boolean success, CommentsInfo comments, String error) {

        public static CommentsResult failure(String error) {
            return new CommentsResult(false, null, error);
        }
    }

    /** One page of commented addresses; {@code nextStart} is empty when none is left. */
    record CommentsPage(boolean success, String error, List<CommentsInfo> comments, String nextStart) {

        public static CommentsPage failure(String error) {
            return new CommentsPage(false, error, List.of(), "");
        }
    }

    /** One bookmark. */
    record BookmarkInfo(String address, String type, String category, String comment) {
    }

    /** Result of a bookmarks query. */
    record BookmarksResult(boolean success, List<BookmarkInfo> bookmarks, String error) {

        public static BookmarksResult failure(String error) {
            return new BookmarksResult(false, List.of(), error);
        }
    }

    /** One instruction operand. */
    record OperandInfo(int index, String representation, String type, String register, boolean hasScalar, long scalar) {
    }

    /** One raw PCode operation. */
    record PcodeOpInfo(String mnemonic, String output, List<String> inputs) {
    }

    /** One instruction in full. */
    record InstructionDetailInfo(
            String address,
            String mnemonic,
            String representation,
            byte[] rawBytes,
            int length,
            List<OperandInfo> operands,
            List<PcodeOpInfo> pcode) {
    }

    /** Result of an instruction-detail query. */
    record InstructionDetailResult(boolean success, InstructionDetailInfo instruction, String error) {

        public static InstructionDetailResult failure(String error) {
            return new InstructionDetailResult(false, null, error);
        }
    }

    /** One imported function/symbol and the library it comes from. */
    record ImportInfo(
            String name,
            String library,
            String externalAddress,
            String resolvedAddress,
            boolean isFunction,
            String originalName,
            int ordinal,
            String slotAddress) {
    }

    /** Result of an imports query. */
    record ImportsResult(boolean success, List<ImportInfo> imports, String error) {

        public static ImportsResult failure(String error) {
            return new ImportsResult(false, List.of(), error);
        }
    }

    /** One exported / entry-point symbol. */
    record ExportInfo(String address, String name) {
    }

    /** Result of an exports query. */
    record ExportsResult(boolean success, List<ExportInfo> exports, String error) {

        public static ExportsResult failure(String error) {
            return new ExportsResult(false, List.of(), error);
        }
    }

    /** One member of a struct or union. */
    record TypeMember(
            int ordinal,
            int offset,
            int length,
            String fieldName,
            String dataType,
            String comment,
            boolean bitfield) {
    }

    /** One constant of an enum. */
    record EnumConstant(String name, long value, String comment) {
    }

    /** Result of a type-layout query: struct/union members, or enum constants. */
    record DataTypeLayoutResult(
            boolean success,
            String kind,
            String name,
            int totalLength,
            boolean signed,
            List<TypeMember> members,
            List<EnumConstant> enumConstants,
            String error) {

        public static DataTypeLayoutResult failure(String error) {
            return new DataTypeLayoutResult(false, "", "", 0, false, List.of(), List.of(), error);
        }
    }

    /** One program in a project, with what it records about itself. */
    record ProjectProgram(String name, String path, String languageId, String sha256) {
    }

    /** Result of listing a project's programs. */
    record ProjectProgramsResult(boolean success, List<ProjectProgram> programs, String error) {

        public static ProjectProgramsResult failure(String error) {
            return new ProjectProgramsResult(false, List.of(), error);
        }
    }
}

package io.github.const24.ghidrasharp.server.engine;

import ghidra.GhidraApplicationLayout;
import generic.jar.ResourceFile;
import generic.util.FileLocker;
import generic.util.LockFactory;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.program.disassemble.Disassembler;
import ghidra.program.disassemble.DisassemblerMessageListener;
import ghidra.app.script.GhidraScript;
import ghidra.app.script.GhidraScriptLoadException;
import ghidra.app.script.GhidraScriptProvider;
import ghidra.app.script.GhidraScriptUtil;
import ghidra.app.script.GhidraState;
import ghidra.app.script.ScriptControls;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.importer.ProgramLoader;
import ghidra.app.util.opinion.LoadResults;
import ghidra.base.project.GhidraProject;
import ghidra.framework.data.DefaultProjectData;
import ghidra.framework.options.Options;
import ghidra.framework.model.ProjectLocator;
import ghidra.framework.store.LockException;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.Composite;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.DataTypeInstance;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.data.Union;
import ghidra.docking.settings.Settings;
import ghidra.program.model.mem.MemBuffer;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.ExternalManager;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.lang.InstructionBlock;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageDescription;
import ghidra.program.model.lang.LanguageService;
import ghidra.program.model.lang.OperandType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.util.DefaultLanguageService;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkManager;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.data.StringDataInstance;
import ghidra.program.util.DefinedDataIterator;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.scalar.Scalar;
import ghidra.app.util.opinion.BinaryLoader;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainFolder;
import ghidra.framework.model.TransactionInfo;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.mem.MemoryBufferImpl;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.StackReference;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolUtilities;
import ghidra.util.UndefinedFunction;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.stream.Collectors;
import java.util.stream.StreamSupport;

/**
 * {@link GhidraEngine} backed by Ghidra running as a library (headless).
 *
 * <p>Ghidra is initialized lazily on first use, then a single "current program"
 * is held across calls. Access is serialized: Ghidra's {@link DecompInterface}
 * and program access are not safe for concurrent use, and the vertical slice is
 * request-at-a-time. Batching/parallelism is a later concern.
 */
public final class GhidraLibraryEngine implements GhidraEngine {

    private static final int DEFAULT_FIND_BYTES = 100;
    private static final int MAX_FIND_BYTES = 10_000;
    // Each match carries the bytes it matched, so a long pattern times the cap could pass the message limit or the
    // heap; a page that would hold more ends early, and its next start is the match it left (B41).
    private static final long MAX_FOUND_BYTES_HELD = 16L * 1024 * 1024;
    // A range's pages hold one row per reference or item, so they are bounded as a byte search's are.
    private static final int DEFAULT_LIST_REFERENCES = 1000;
    private static final int MAX_LIST_REFERENCES = 10_000;
    private static final int DEFAULT_LIST_COMMENTS = 1000;
    private static final int MAX_LIST_COMMENTS = 10_000;
    private static final int DEFAULT_LIST_DATA = 1000;
    private static final int MAX_LIST_DATA = 10_000;
    // How much memory a value search reads at once; a value that starts in one read and ends in the next is read again.
    private static final int VALUE_SCAN_CHUNK = 1 << 16;

    // Referring places listed on one value match; the match says how many there are.
    private static final int MAX_VALUE_REFERRERS = 32;

    private static final int DEFAULT_TIMEOUT_SECONDS = 60;
    private static final int MAX_TIMEOUT_SECONDS = 600;       // ceiling on the client-supplied decompiler timeout
    private static final int DEFAULT_CALL_SITES = 100;
    private static final int MAX_CALL_SITES = 1000;
    // A page of call sites stops starting decompiles after this long and returns what it has, at least one site, so
    // one call never holds the engine lock for a thousand callers' worth of decompiling.
    private static final long CALL_SITES_PAGE_NANOS = 120L * 1_000_000_000L;
    private static final int MAX_FIELD_ACCESS_FUNCTIONS = 1000;
    private static final int DEFAULT_FIELD_ACCESS_ROWS = 5000;
    // A page of functions stops starting decompiles after this long, as a page of call sites does.
    private static final long FIELD_ACCESS_PAGE_NANOS = CALL_SITES_PAGE_NANOS;
    private static final String DECOMPILER_UNAVAILABLE =
            "decompiler unavailable: its native process could not be respawned; close and reopen the program";
    private static final String PROGRAM_CONTENT_TYPE = "Program";
    private static final int MAX_READ_BYTES = 1 << 20;       // 1 MiB cap per ReadBytes
    private static final int AMBIGUOUS_NAMES_SHOWN = 20;
    private static final String ADDRESS_MASK = "ADDR";          // part of every recorded code_hash: changing it changes them
    private static final int DEFAULT_INSTRUCTIONS = 64;       // when no count and not inside a function
    // Recycle the native decompiler process every N functions during a whole-program decompile. A single
    // DecompInterface owns one decompile.exe whose resident memory only GROWS across a run (it does not shrink
    // mid-batch); on a giant binary (e.g. ~90k functions) that creeps to multiple GB per server and breaks any
    // pool that runs several servers on a RAM-bounded host. Disposing + rebinding resets the process. See setOptions.
    private static final int DECOMP_RECYCLE_EVERY = 1500;
    private static final int DECOMP_MAX_PAYLOAD_MB = 50;      // cap a single function's decompile payload (Ghidra default)
    // Cap instructions the decompiler processes per function, BELOW Ghidra's 100k default. A single pathological
    // function (huge/obfuscated body) can make the NATIVE decompile.exe commit tens of GB — that peak lives outside
    // the JVM heap, so -Xmx does not bound it, and recycling only resets RSS BETWEEN functions, not within one. This
    // is the one lever that bounds a single function's peak: the decompiler bails early past the cap. 50k spares all
    // legit functions (<~10-20k instructions); a bailed monster (garbage decompile anyway) returns a failure result.
    private static final int DECOMP_MAX_INSTRUCTIONS = 50_000;
    // A byte array laid over a table can take thousands of items, and this text goes in a reply and a journal line.
    private static final int CLEARED_NAMED_AT_MOST = 8;

    private static final int NO_TRANSACTION = -1;

    private final Object lock = new Object();
    private final String installDir;

    private boolean initialized;
    private GhidraProject project;
    private Program program;
    private DecompInterface decomp;
    // Functions decompiled since the last recycle. Counted per engine, not per sweep: the RSS creep
    // DECOMP_RECYCLE_EVERY exists to bound belongs to the native process, which outlives any one call,
    // so an interactive session of thousands of single decompiles needs recycling exactly as a sweep does.
    private int sinceRecycle;
    private volatile String cachedGhidraVersion;
    private volatile boolean scriptRunning;
    // What the loader found before any analyzer ran. Reported so a caller can see whether analysis
    // is what produced the functions, instead of running one to watch the count move.
    private int importedFunctionsBeforeAnalysis;
    // An open pass's own transaction, on a program that stands in none of its project's.
    private int passTransaction = NO_TRANSACTION;
    // How many the program stood in once it was open: its project's one where it was opened writable, and else none.
    private int transactionsAtOpen;

    public GhidraLibraryEngine() {
        this.installDir = System.getenv("GHIDRA_INSTALL_DIR");
    }

    @Override
    public String name() {
        return "ghidra-library";
    }

    @Override
    public boolean scriptRunning() {
        return scriptRunning;
    }

    @Override
    public String ghidraVersion() {
        // Cached and read off the lock: Ping calls this, and the lock can be held for the whole of a
        // multi-hour whole-program sweep. A liveness check that blocks for hours is not a liveness check.
        String cached = cachedGhidraVersion;
        if (cached != null) {
            return cached;
        }
        ensureInitialized();
        cached = Application.getApplicationVersion();
        cachedGhidraVersion = cached;
        return cached;
    }

    private static String createdWith(Program p) {
        return p.getOptions(Program.PROGRAM_INFO).getString(Program.CREATED_WITH_GHIDRA_VERSION, "");
    }

    private void ensureInitialized() {
        synchronized (lock) {
            if (initialized) {
                return;
            }
            if (installDir == null || installDir.isBlank()) {
                throw new IllegalStateException("GHIDRA_INSTALL_DIR is not set, so there is no Ghidra to run on; point it at a Ghidra install");
            }
            try {
                if (!Application.isInitialized()) {
                    GhidraApplicationLayout layout = new GhidraApplicationLayout(new File(installDir));
                    Application.initializeApplication(layout, new HeadlessGhidraApplicationConfiguration());
                    try {
                        FileCacheFolders.make(Application.getUserCacheDirectory().toPath());
                    } catch (IOException | RuntimeException e) {
                        // The start goes on: an import that cannot make them either says so in Ghidra's words.
                    }
                }
                initialized = true;
            } catch (Exception e) {
                throw new IllegalStateException("Ghidra initialization failed (install=" + installDir + "): " + describe(e), e);
            }
        }
    }

    @Override
    public OpenResult open(String projectPath, String programPath, String programSha256, String languageId, boolean analyze, boolean writable) {
        try {
            boolean bySha256 = programSha256 != null && !programSha256.isBlank();
            if (bySha256 && (projectPath == null || projectPath.isBlank() || (programPath != null && !programPath.isBlank()))) {
                return OpenResult.failure("program_sha256 picks a program in a project: give project_path, and no program_path");
            }
            ensureInitialized();
            synchronized (lock) {
                closeCurrent();
                boolean opened = false;
                boolean analyzed = false;
                int before = 0;
                try {
                    boolean inProject = projectPath != null && !projectPath.isBlank();
                    if (inProject) {
                        openFromProject(projectPath, bySha256 ? null : programPath, bySha256 ? programSha256.trim() : null, writable);
                    } else if (programPath != null && new File(programPath).isFile()) {
                        importBinary(new File(programPath), languageId, analyze);
                        analyzed = analyze;
                        before = importedFunctionsBeforeAnalysis;
                    } else {
                        return OpenResult.failure(
                                "program_path is neither a file on disk nor accompanied by an existing project_path: " + programPath);
                    }

                    bindDecompiler(program);
                    transactionsAtOpen = openTransactions(program);
                    opened = true;
                    int count = definedFunctionCount(program);
                    return new OpenResult(
                            true,
                            program.getName(),
                            program.getLanguageID().getIdAsString(),
                            program.getImageBase().getOffset(),
                            count,
                            "",
                            analyzed,
                            analyzed ? before : count,
                            compilerSpecOf(program),
                            createdWith(program),
                            null,
                            isRawImage(program),
                            program.getListing().getNumInstructions(),
                            null,
                            inProject ? program.getDomainFile().getPathname() : "",
                            ProcessorDefaults.displacedBy(program, isRawImage(program)),
                            ProcessorDefaults.displacedEntryPoints(program, isRawImage(program)));
                } finally {
                    // A half-open program is worse than none: it keeps answering queries the caller was
                    // told had failed, and a project acquired before the failure would hold its on-disk
                    // lock until the next open, blocking the Ghidra GUI on the same project.
                    if (!opened) {
                        try {
                            closeCurrent();
                        } catch (Exception ignore) {
                            // Cleanup must not replace the in-flight exception: the caller needs to be
                            // told why the OPEN failed, not why the tidy-up afterwards did.
                        }
                    }
                }
            }
        } catch (Exception e) {
            return OpenResult.failure(describe(e));
        }
    }

    @Override
    public DecompileResult decompile(String address, String name, int timeoutSeconds) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return DecompileResult.failure("no program open; call OpenProgram first");
                }
                if (decomp == null) {
                    return DecompileResult.failure(DECOMPILER_UNAVAILABLE);
                }

                Function fn = resolveFunction(address, name);
                if (fn == null) {
                    String which = (address != null && !address.isBlank()) ? "address " + address : "name " + name;
                    return DecompileResult.failure("no function found at " + which);
                }
                DecompileResult result = decompileOne(fn, timeoutSeconds);
                // A failed recycle leaves decomp null; the next call reports it honestly rather than
                // failing this one, which has a perfectly good result in hand.
                countAndMaybeRecycle();
                return result;
            }
        } catch (AmbiguousNameException e) {
            return DecompileResult.ambiguous(e.getMessage(), e.entries());
        } catch (Exception e) {
            return DecompileResult.failure(describe(e));
        }
    }

    @Override
    public DecompileResult decompileAsEntry(String address, int timeoutSeconds) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return DecompileResult.failure("no program open; call OpenProgram first");
                }
                if (decomp == null) {
                    return DecompileResult.failure(DECOMPILER_UNAVAILABLE);
                }
                Address at = parseAddress(address);
                if (at == null) {
                    return DecompileResult.failure("bad address: " + address);
                }
                Function fn = program.getFunctionManager().getFunctionContaining(at);
                DecompileResult result;
                if (fn != null) {
                    result = decompileOne(fn, timeoutSeconds);
                } else {
                    String refusal = InstructionDecoder.whyNotAnEntry(program, at);
                    if (refusal != null) {
                        return DecompileResult.failureAt(at.toString(), refusal);
                    }
                    // A function the program does not hold: the decompiler decodes from its entry on its own and
                    // writes nothing (D127).
                    result = decompileOne(new UndefinedFunction(program, at), timeoutSeconds).withoutFunction();
                }
                countAndMaybeRecycle();
                return result;
            }
        } catch (Exception e) {
            return DecompileResult.failure(describe(e));
        }
    }

    @Override
    public void decompileMany(List<String> addresses, boolean all, int timeoutSeconds,
                              BooleanSupplier canceled, Consumer<DecompileResult> sink) {
        // The lock is taken for one function at a time and never across sink.accept, which waits for the
        // stream's consumer: held there, a consumer that stopped reading would stop every call on this server (B45).
        Program swept;
        List<Address> entries = List.of();
        String refused = null;
        synchronized (lock) {
            swept = program;
            if (program == null) {
                refused = "no program open; call OpenProgram first";
            } else if (decomp == null) {
                refused = DECOMPILER_UNAVAILABLE;
            } else if (all) {
                // The entries and not a live iterator: another call may define or remove a function between two of these.
                entries = new ArrayList<>(program.getFunctionManager().getFunctionCount());
                for (Function fn : definedFunctions(program)) {
                    entries.add(fn.getEntryPoint());
                }
            }
        }
        if (refused != null) {
            sink.accept(DecompileResult.failure(refused));
            return;
        }
        int count = all ? entries.size() : addresses.size();
        for (int i = 0; i < count; i++) {
            if (canceled.getAsBoolean()) {
                return;
            }
            DecompileResult result = null;
            String ended = null;
            synchronized (lock) {
                if (program != swept) {
                    ended = "the program was closed while the decompile sweep ran; ended it early with partial results";
                } else if (decomp == null) {
                    ended = DECOMPILER_UNAVAILABLE;
                } else {
                    result = all ? decompileAtEntry(entries.get(i), timeoutSeconds) : decompileAsked(addresses.get(i), timeoutSeconds);
                    // A recycle failure (the native process cannot be respawned under memory pressure — the
                    // very scenario a large pool creates) must NOT abort the whole stream: end the sweep cleanly
                    // so every function decompiled so far is preserved (the client's onCompleted still fires).
                    if (!countAndMaybeRecycle()) {
                        ended = "decompiler recycle failed; ended decompile sweep early with partial results";
                    }
                }
            }
            if (result != null) {
                sink.accept(result);
            }
            if (ended != null) {
                sink.accept(DecompileResult.failure(ended));
                return;
            }
        }
    }

    private DecompileResult decompileAtEntry(Address entry, int timeoutSeconds) {
        Function fn = program.getFunctionManager().getFunctionAt(entry);
        return fn == null
                ? DecompileResult.failureAt(entry.toString(), "the function at " + entry + " was removed while the decompile sweep ran")
                : safeDecompile(fn, timeoutSeconds);
    }

    private DecompileResult decompileAsked(String address, int timeoutSeconds) {
        Function fn = resolveFunction(address, null);
        return fn == null
                ? DecompileResult.failureAt(address, "no function found at address " + address)
                : safeDecompile(fn, timeoutSeconds);
    }

    /** Decompile one function; never throws (errors become a failure result for that function). */
    private DecompileResult safeDecompile(Function fn, int timeoutSeconds) {
        try {
            return decompileOne(fn, timeoutSeconds);
        } catch (Exception e) {
            return DecompileResult.failure(describe(e));
        }
    }

    private DecompileResult decompileOne(Function fn, int timeoutSeconds) {
        DecompileResults results = decomp.decompileFunction(fn, clampedTimeout(timeoutSeconds), TaskMonitor.DUMMY);
        if (results == null || !results.decompileCompleted()) {
            String err = (results != null && results.getErrorMessage() != null)
                    ? results.getErrorMessage()
                    : "decompiler returned no result";
            return DecompileResult.failureAt(fn.getEntryPoint().toString(),
                    err.isBlank() ? "decompilation did not complete" : err);
        }
        HighFunction high = results.getHighFunction();
        return new DecompileResult(
                true,
                results.getDecompiledFunction().getC(),
                results.getDecompiledFunction().getSignature(),
                fn.getEntryPoint().toString(),
                "",
                List.of(),
                high != null ? DecompiledDataFlow.inputsOf(high, program) : List.of());
    }

    // Clamp, don't trust: the timeout is client-supplied and the call holds the engine lock, so an
    // unclamped value pins the whole server on one pathological function for as long as it asks.
    private static int clampedTimeout(int timeoutSeconds) {
        return timeoutSeconds > 0 ? Math.min(timeoutSeconds, MAX_TIMEOUT_SECONDS) : DEFAULT_TIMEOUT_SECONDS;
    }

    @Override
    public ListResult listFunctions(boolean includeCalls) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return ListResult.failure("no program open; call OpenProgram first");
                }
                List<FunctionSummary> out = new ArrayList<>(program.getFunctionManager().getFunctionCount());
                for (Function fn : definedFunctions(program)) {
                    List<String> calls = List.of();
                    List<String> callEntries = List.of();
                    Function thunkTarget = null;
                    if (includeCalls) {
                        calls = new ArrayList<>();
                        callEntries = new ArrayList<>();
                        for (Function callee : fn.getCalledFunctions(TaskMonitor.DUMMY)) {
                            calls.add(callee.getName());
                            callEntries.add(edgeEnd(program, callee).getEntryPoint().toString());
                        }
                        thunkTarget = thunkTarget(program, fn);
                    }
                    out.add(new FunctionSummary(
                            fn.getName(),
                            fn.getEntryPoint().toString(),
                            fn.getBody().getNumAddresses(),
                            fn.getParameterCount(),
                            fn.isThunk(),
                            calls,
                            callEntries,
                            thunkTarget == null ? "" : thunkTarget.getName(),
                            thunkTarget == null ? "" : thunkTarget.getEntryPoint().toString(),
                            bodyRanges(fn)));
                }
                return new ListResult(true, out, "");
            }
        } catch (Exception e) {
            return ListResult.failure(describe(e));
        }
    }

    @Override
    public ReferencesResult referencesTo(String address) {
        return references(address, true);
    }

    @Override
    public ReferencesResult referencesFrom(String address) {
        return references(address, false);
    }

    @Override
    public ReferencesResult functionReferences(String address) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return ReferencesResult.failure("no program open; call OpenProgram first");
                }
                Address addr = parseAddress(address);
                if (addr == null) {
                    return ReferencesResult.failure("bad address: " + address);
                }
                Function fn = program.getFunctionManager().getFunctionContaining(addr);
                if (fn == null) {
                    return ReferencesResult.failure("no function at " + address);
                }
                ReferenceManager refs = program.getReferenceManager();
                List<ReferenceSummary> out = new ArrayList<>();
                for (Address a : fn.getBody().getAddresses(true)) {
                    addSummaries(java.util.Arrays.asList(refs.getReferencesFrom(a)), out);
                }
                return new ReferencesResult(true, out, "");
            }
        } catch (Exception e) {
            return ReferencesResult.failure(describe(e));
        }
    }

    private ReferencesResult references(String address, boolean to) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return ReferencesResult.failure("no program open; call OpenProgram first");
                }
                Address addr = parseAddress(address);
                if (addr == null) {
                    return ReferencesResult.failure("bad address: " + address);
                }
                ReferenceManager refs = program.getReferenceManager();
                List<ReferenceSummary> out = new ArrayList<>();
                Iterable<Reference> found = to
                        ? refs.getReferencesTo(addr)
                        : java.util.Arrays.asList(refs.getReferencesFrom(addr));
                addSummaries(found, out);
                if (to) {
                    for (Address thunk : thunksOfImport(addr)) {
                        addSummaries(refs.getReferencesTo(thunk), out);
                    }
                    for (Address local : localSymbolsOfDataImport(addr)) {
                        addSummaries(refs.getReferencesTo(local), out);
                    }
                }
                return new ReferencesResult(true, out, "");
            }
        } catch (Exception e) {
            return ReferencesResult.failure(describe(e));
        }
    }

    private void addSummaries(Iterable<Reference> found, List<ReferenceSummary> out) {
        for (Reference ref : found) {
            RefType type = ref.getReferenceType();
            // A jump to a PE's import keeps the type of a jump, as an override reaches only a target in memory (B75).
            boolean leaves = type.isCall() || (type.isJump() && ref.getToAddress().isExternalAddress());
            out.add(new ReferenceSummary(
                    ref.getFromAddress().toString(),
                    ref.getToAddress().toString(),
                    type.getName(),
                    type.isCall(),
                    type.isJump(),
                    type.isData(),
                    ref.getOperandIndex(),
                    ref.isPrimary(),
                    leaves && madeByJump(ref.getFromAddress())));
        }
    }

    // A jump to a function's entry that does not come back gets a flow override, and its reference the type of a call:
    // bra and jmp @rN read UNCONDITIONAL_CALL and COMPUTED_CALL, the types of a call. The prototype keeps the jump (B38).
    // A jump overridden to a plain call is one its analyst says comes back, so it is no tail call (B42).
    private boolean madeByJump(Address from) {
        Instruction instruction = from.isMemoryAddress() ? program.getListing().getInstructionAt(from) : null;
        return instruction != null
                && instruction.getFlowOverride() != FlowOverride.CALL
                && instruction.getPrototype().getFlowType(instruction.getInstructionContext()).isJump();
    }

    @Override
    public ReferencePage listReferences(String start, String end, String direction, int skip, int limit) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return ReferencePage.failure("no program open; call OpenProgram first");
                }
                boolean to = "to".equals(direction);
                if (!to && !"from".equals(direction)) {
                    return ReferencePage.failure("direction is to or from, not '" + direction + "'");
                }
                Address low = parseAddress(start);
                if (low == null) {
                    return ReferencePage.failure("bad start: " + start);
                }
                Address high = parseAddress(end);
                if (high == null) {
                    return ReferencePage.failure("bad end: " + end);
                }
                if (!low.getAddressSpace().equals(high.getAddressSpace())) {
                    return ReferencePage.failure("start " + low + " and end " + high + " are in different address spaces");
                }
                if (low.compareTo(high) > 0) {
                    return ReferencePage.failure("start " + low + " is past end " + high);
                }
                if (skip < 0) {
                    return ReferencePage.failure("skip is negative: " + skip);
                }
                int capped = limit <= 0 ? DEFAULT_LIST_REFERENCES : Math.min(limit, MAX_LIST_REFERENCES);
                ReferenceManager refs = program.getReferenceManager();
                AddressSet range = new AddressSet(low, high);
                AddressIterator addresses = to
                        ? refs.getReferenceDestinationIterator(range, true)
                        : refs.getReferenceSourceIterator(range, true);
                List<ReferenceSummary> out = new ArrayList<>();
                while (addresses.hasNext()) {
                    Address at = addresses.next();
                    List<Reference> here = new ArrayList<>();
                    if (to) {
                        refs.getReferencesTo(at).forEach(here::add);
                    } else {
                        here.addAll(java.util.Arrays.asList(refs.getReferencesFrom(at)));
                    }
                    // A function's entry can hold thousands of callers, so a page ends inside an address as readily as
                    // between two, and skip is a place in the manager's order of that address's references.
                    int first = at.equals(low) ? Math.min(skip, here.size()) : 0;
                    int last = Math.min(here.size(), first + capped - out.size());
                    addSummaries(here.subList(first, last), out);
                    if (last < here.size()) {
                        return new ReferencePage(true, "", out, at.toString(), last);
                    }
                }
                return new ReferencePage(true, "", out, "", 0);
            }
        } catch (Exception e) {
            return ReferencePage.failure(describe(e));
        }
    }

    /**
     * Where the calls to an import go when they do not reach it directly: on an ELF a call reaches a
     * stub, which jumps through a loader's placeholder to the import, and nothing refers to the import's
     * own address (D39). Null from Ghidra means no thunks, and asking of any other address means nothing.
     */
    private Address[] thunksOfImport(Address addr) {
        Function imported = addr.isExternalAddress() ? program.getFunctionManager().getFunctionAt(addr) : null;
        Address[] thunks = imported != null ? imported.getFunctionThunkAddresses(true) : null;
        return thunks != null ? thunks : new Address[0];
    }

    /**
     * Where the uses of an imported datum go: a loader gives it a local symbol of the same qualified name,
     * at the pointer's slot, and code reads that (D80). A datum has no function, so no thunks say this.
     */
    private List<Address> localSymbolsOfDataImport(Address addr) {
        List<Address> found = new ArrayList<>();
        Symbol imported = addr.isExternalAddress() ? program.getSymbolTable().getPrimarySymbol(addr) : null;
        if (imported == null || program.getFunctionManager().getFunctionAt(addr) != null) {
            return found;
        }
        // What follows the library, which is the first part of an import's qualified name. All of it has to agree.
        String qualified = imported.getName(true);
        String withinLibrary = qualified.substring(qualified.indexOf(Namespace.DELIMITER) + Namespace.DELIMITER.length());
        for (Symbol local : program.getSymbolTable().getSymbols(imported.getName())) {
            if (!local.isExternal() && local.getName(true).equals(withinLibrary) && !found.contains(local.getAddress())) {
                found.add(local.getAddress());
            }
        }
        return found;
    }

    @Override
    public SymbolsResult listSymbols(boolean includeDynamic, String name) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return SymbolsResult.failure("no program open; call OpenProgram first");
                }
                SymbolTable symbols = program.getSymbolTable();
                Iterable<Symbol> found = (name != null && !name.isBlank())
                        ? symbols.getSymbols(name)
                        : symbols.getAllSymbols(includeDynamic);
                List<SymbolSummary> out = new ArrayList<>();
                for (Symbol s : found) {
                    out.add(toSummary(s));
                }
                return new SymbolsResult(true, out, "");
            }
        } catch (Exception e) {
            return SymbolsResult.failure(describe(e));
        }
    }

    @Override
    public SymbolsResult symbolsAt(String address) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return SymbolsResult.failure("no program open; call OpenProgram first");
                }
                Address addr = parseAddress(address);
                if (addr == null) {
                    return SymbolsResult.failure("bad address: " + address);
                }
                List<SymbolSummary> out = new ArrayList<>();
                for (Symbol s : program.getSymbolTable().getSymbols(addr)) {
                    out.add(toSummary(s));
                }
                return new SymbolsResult(true, out, "");
            }
        } catch (Exception e) {
            return SymbolsResult.failure(describe(e));
        }
    }

    @Override
    public RenameResult renameSymbol(String address, String oldName, String newName) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return RenameResult.failure("no program open; call OpenProgram first");
                }
                if (newName == null || newName.isBlank()) {
                    return RenameResult.failure("new_name is required");
                }
                String rejected = screenName(program, newName.trim());
                if (rejected != null) {
                    return RenameResult.failure(rejected);
                }

                SymbolTable symbols = program.getSymbolTable();
                Symbol target = null;
                if (address != null && !address.isBlank()) {
                    Address addr = parseAddress(address);
                    if (addr == null) {
                        return RenameResult.failure("bad address: " + address);
                    }
                    target = symbols.getPrimarySymbol(addr);
                    if (target == null) {
                        return RenameResult.failure("no symbol at " + address);
                    }
                } else if (oldName != null && !oldName.isBlank()) {
                    for (Symbol s : symbols.getSymbols(oldName)) {
                        target = s;
                        break;
                    }
                    if (target == null) {
                        return RenameResult.failure("no symbol named " + oldName);
                    }
                } else {
                    return RenameResult.failure("provide an address or old_name");
                }

                Symbol renamed = target;
                // Read before the write, inside the same lock: afterwards it is gone, and the caller
                // journals this edit — so the only place the prior name can come from is right here.
                String previous = renamed.getName();
                try {
                    mutate("GhidraSharp rename", () -> {
                        renamed.setName(newName.trim(), SourceType.USER_DEFINED);
                        // A rename to the name it has leaves the source alone, and a name a caller stated
                        // is one later analysis must not take back.
                        if (renamed.getSource() != SourceType.USER_DEFINED) {
                            renamed.setSource(SourceType.USER_DEFINED);
                        }
                        return null;
                    });
                } catch (ghidra.util.exception.DuplicateNameException e) {
                    return RenameResult.failure(
                            "'" + newName.trim() + "' is already used in this namespace; pick another name");
                }
                return new RenameResult(true, "", renamed.getAddress().toString(), renamed.getName(), previous);
            }
        } catch (Exception e) {
            return RenameResult.failure(describe(e));
        }
    }

    @Override
    public FlowGapsResult flowGaps(List<String> addresses, List<String> languageIds) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return FlowGapsResult.failure("no program open; call OpenProgram first");
                }
                List<Language> named;
                try {
                    named = VariantDecoding.named(languageIds);
                } catch (IllegalArgumentException e) {
                    return FlowGapsResult.failure(e.getMessage());
                }
                FlowGapCounter counter = new FlowGapCounter(program);
                if (addresses.isEmpty()) {
                    counter.countWholeProgram();
                    return counter.result(named);
                }
                for (String text : addresses) {
                    Address at = parseAddress(text);
                    if (at == null) {
                        return FlowGapsResult.failure("bad address: " + text);
                    }
                    // An import has no body to walk and no calls of its own, and its callers are on record elsewhere.
                    Function function = program.getFunctionManager().getFunctionContaining(at);
                    if (function != null) {
                        counter.countFunction(function);
                    }
                }
                return counter.result(named);
            }
        } catch (Exception e) {
            return FlowGapsResult.failure(describe(e));
        }
    }

    @Override
    public FlowGapSitesResult flowGapSites(List<String> kinds, String start, String end, int limit) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return FlowGapSitesResult.failure("no program open; call OpenProgram first");
                }
                for (String kind : kinds) {
                    if (!FlowGapCounter.KINDS.contains(kind)) {
                        return FlowGapSitesResult.failure("no kind " + kind + "; the kinds are " + String.join(", ", FlowGapCounter.KINDS));
                    }
                }
                if (limit < 0 || limit > FlowGapCounter.MAX_SITES) {
                    return FlowGapSitesResult.failure("limit " + limit + " is out of range: 0 for " + FlowGapCounter.DEFAULT_SITES
                            + ", at most " + FlowGapCounter.MAX_SITES);
                }
                AddressSetView range;
                try {
                    range = rangeOf(start, end);
                } catch (IllegalArgumentException e) {
                    return FlowGapSitesResult.failure(e.getMessage());
                }
                return new FlowGapCounter(program).sites(
                        kinds.isEmpty() ? Set.copyOf(FlowGapCounter.KINDS) : Set.copyOf(kinds), range,
                        limit == 0 ? FlowGapCounter.DEFAULT_SITES : limit);
            }
        } catch (Exception e) {
            return FlowGapSitesResult.failure(describe(e));
        }
    }

    // The addresses from a start to an end, both included, each defaulting to the program's own; a bad one, or a start
    // above its end, throws in words for the caller. Called under the lock, with a program open.
    private AddressSetView rangeOf(String start, String end) {
        Address from = start.isBlank() ? program.getMinAddress() : parseAddress(start);
        Address to = end.isBlank() ? program.getMaxAddress() : parseAddress(end);
        if (from == null || to == null) {
            throw new IllegalArgumentException("bad address: " + (from == null ? start : end));
        }
        if (from.getAddressSpace().equals(to.getAddressSpace()) && from.compareTo(to) > 0) {
            throw new IllegalArgumentException("start " + from + " is above end " + to);
        }
        return program.getAddressFactory().getAddressSet(from, to);
    }

    @Override
    public UndefinedCodeResult findUndefinedCode(String start, String end, int minInstructions, int limit, boolean countAll) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return UndefinedCodeResult.failure("no program open; call OpenProgram first");
                }
                if (minInstructions < 0 || minInstructions > UndefinedCodeSweep.LONGEST_RUN) {
                    return UndefinedCodeResult.failure("min_instructions " + minInstructions + " is out of range: 0 for "
                            + UndefinedCodeSweep.DEFAULT_FLOOR + ", at most " + UndefinedCodeSweep.LONGEST_RUN);
                }
                if (limit < 0 || limit > UndefinedCodeSweep.MAX_RUNS) {
                    return UndefinedCodeResult.failure("limit " + limit + " is out of range: 0 for " + UndefinedCodeSweep.DEFAULT_RUNS
                            + ", at most " + UndefinedCodeSweep.MAX_RUNS);
                }
                AddressSetView range;
                try {
                    range = rangeOf(start, end);
                } catch (IllegalArgumentException e) {
                    return UndefinedCodeResult.failure(e.getMessage());
                }
                return UndefinedCodeSweep.sweep(program, range,
                        minInstructions == 0 ? UndefinedCodeSweep.DEFAULT_FLOOR : minInstructions,
                        limit == 0 ? UndefinedCodeSweep.DEFAULT_RUNS : limit, countAll);
            }
        } catch (Exception e) {
            return UndefinedCodeResult.failure(describe(e));
        }
    }

    @Override
    public CensusResult instructionCensus(String start, String end, String languageId, String walk, int valueBits, int limit) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return CensusResult.failure("no program open; call OpenProgram first");
                }
                if (limit < 0 || limit > InstructionCensus.MAX_ROWS) {
                    return CensusResult.failure("limit " + limit + " is out of range: 0 for " + InstructionCensus.DEFAULT_ROWS
                            + ", at most " + InstructionCensus.MAX_ROWS);
                }
                if (valueBits < 0 || valueBits > Long.SIZE) {
                    return CensusResult.failure("value_bits " + valueBits + " is out of range: 0 for "
                            + InstructionCensus.DEFAULT_VALUE_BITS + ", at most " + Long.SIZE);
                }
                Language language;
                AddressSetView range;
                try {
                    language = InstructionDecoder.languageOf(program, languageId);
                    range = rangeOf(start, end);
                } catch (IllegalArgumentException e) {
                    return CensusResult.failure(e.getMessage());
                }
                boolean own = language.getLanguageID().equals(program.getLanguageID());
                String walked = walk.isBlank() ? (own ? InstructionCensus.LISTING : InstructionCensus.BYTES) : walk.trim();
                int bits = valueBits == 0 ? InstructionCensus.DEFAULT_VALUE_BITS : valueBits;
                int rows = limit == 0 ? InstructionCensus.DEFAULT_ROWS : limit;
                if (walked.equals(InstructionCensus.LISTING)) {
                    if (!own) {
                        return CensusResult.failure("the listing holds the instructions of " + program.getLanguageID()
                                + ", not of " + language.getLanguageID() + ": another language takes a walk of bytes");
                    }
                    return InstructionCensus.ofListing(program, range, bits, rows);
                }
                if (!walked.equals(InstructionCensus.BYTES)) {
                    return CensusResult.failure("no walk " + walk + "; it is listing or bytes");
                }
                // Another language reads the same offsets in a space of its own, which has to hold them.
                Address highest = range.getMaxAddress();
                if (!own && Long.compareUnsigned(highest.getOffset(), language.getDefaultSpace().getMaxAddress().getOffset()) > 0) {
                    return CensusResult.failure("the address space of " + language.getLanguageID() + " ends at "
                            + language.getDefaultSpace().getMaxAddress() + ", below " + highest + ": state an end it holds");
                }
                return InstructionCensus.ofBytes(program, range, language, bits, rows);
            }
        } catch (Exception e) {
            return CensusResult.failure(describe(e));
        }
    }

    @Override
    public CallArgumentsResult callArguments(String address, String callSite, int offset, int limit, int timeoutSeconds) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return CallArgumentsResult.failure("no program open; call OpenProgram first");
                }
                if (decomp == null) {
                    return CallArgumentsResult.failure(DECOMPILER_UNAVAILABLE);
                }
                if (callSite != null && !callSite.isBlank()) {
                    return address == null || address.isBlank()
                            ? oneCallSite(callSite, timeoutSeconds)
                            : CallArgumentsResult.failure("address and call_site were both given: address reads the recorded calls "
                                    + "to a function, call_site one call instruction, so give one");
                }
                Function called = resolveFunction(address, null);
                if (called == null) {
                    return CallArgumentsResult.failure("no function found at address " + address);
                }
                Address[] thunks = called.getFunctionThunkAddresses(true);
                List<Address> targets = new ArrayList<>(List.of(called.getEntryPoint()));
                targets.addAll(thunks != null ? List.of(thunks) : List.of());
                TreeSet<Address> sites = new TreeSet<>();
                int otherReferences = 0;
                for (Address target : targets) {
                    for (Reference ref : program.getReferenceManager().getReferencesTo(target)) {
                        Address from = ref.getFromAddress();
                        Instruction instruction = program.getListing().getInstructionAt(from);
                        if (ref.getReferenceType().isCall() && instruction != null && instruction.getFlowType().isCall()) {
                            sites.add(from);
                        } else if (!forwards(from, targets)) {
                            otherReferences++;
                        }
                    }
                }
                int size = limit <= 0 ? DEFAULT_CALL_SITES : Math.min(limit, MAX_CALL_SITES);
                List<Address> page = sites.stream().skip(Math.max(offset, 0)).limit(size).toList();
                long deadline = System.nanoTime() + CALL_SITES_PAGE_NANOS;
                List<CallSiteArguments> read = new ArrayList<>();
                DecompiledCaller last = null;
                for (Address site : page) {
                    if (!read.isEmpty() && System.nanoTime() > deadline) {
                        break;
                    }
                    Function caller = program.getFunctionManager().getFunctionContaining(site);
                    if (caller == null) {
                        read.add(new CallSiteArguments(site.toString(), "", "", NO_CALLER, List.of(), ""));
                        continue;
                    }
                    // Sites come in address order, so the calls one caller makes arrive together.
                    if (last == null || !last.entry().equals(caller.getEntryPoint())) {
                        if (decomp == null) {
                            break;
                        }
                        last = decompileFor(caller, timeoutSeconds, "the caller");
                        countAndMaybeRecycle();
                    }
                    read.add(callSiteOf(site, caller, last));
                }
                return new CallArgumentsResult(true, "", called.getEntryPoint().toString(), sites.size(), read, otherReferences);
            }
        } catch (Exception e) {
            return CallArgumentsResult.failure(describe(e));
        }
    }

    @Override
    public FieldAccessResult fieldAccess(
            List<String> addresses, int offset, int limit, int timeoutSeconds, FieldAccessFilter filter, int maxRows) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return FieldAccessResult.failure("no program open; call OpenProgram first");
                }
                if (decomp == null) {
                    return FieldAccessResult.failure(DECOMPILER_UNAVAILABLE);
                }
                String refusal = DecompiledFieldAccess.refusalOf(filter);
                if (refusal != null) {
                    return FieldAccessResult.failure(refusal);
                }
                TreeMap<Address, Function> functions = new TreeMap<>();
                if (addresses.isEmpty()) {
                    for (Function fn : definedFunctions(program)) {
                        functions.put(fn.getEntryPoint(), fn);
                    }
                } else {
                    for (String address : addresses) {
                        Function fn = resolveFunction(address, null);
                        if (fn == null) {
                            return FieldAccessResult.failure("no function found at address " + address);
                        }
                        functions.put(fn.getEntryPoint(), fn);
                    }
                }
                int size = limit <= 0 ? MAX_FIELD_ACCESS_FUNCTIONS : Math.min(limit, MAX_FIELD_ACCESS_FUNCTIONS);
                int rowsWanted = maxRows <= 0 ? DEFAULT_FIELD_ACCESS_ROWS : maxRows;
                List<Function> page = functions.values().stream().skip(Math.max(offset, 0)).limit(size).toList();
                long deadline = System.nanoTime() + FIELD_ACCESS_PAGE_NANOS;
                List<FieldAccessRow> accesses = new ArrayList<>();
                List<FieldAccessFailure> failures = new ArrayList<>();
                int read = 0;
                String stoppedBy = "";
                for (Function fn : page) {
                    // At least one function a page, so that a caller going on from where a page stopped always moves.
                    if (read > 0 && System.nanoTime() > deadline) {
                        stoppedBy = "time";
                        break;
                    }
                    if (read > 0 && accesses.size() >= rowsWanted) {
                        stoppedBy = "rows";
                        break;
                    }
                    if (decomp == null) {
                        stoppedBy = "decompiler";
                        break;
                    }
                    DecompiledCaller decompiled = decompileFor(fn, timeoutSeconds, "the function");
                    countAndMaybeRecycle();
                    read++;
                    if (decompiled.high() == null) {
                        failures.add(new FieldAccessFailure(fn.getEntryPoint().toString(), fn.getName(true), decompiled.error()));
                        continue;
                    }
                    accesses.addAll(DecompiledFieldAccess.accessesOf(decompiled.high(), program, fn, filter));
                }
                return new FieldAccessResult(true, "", functions.size(), read, stoppedBy, accesses, failures);
            }
        } catch (Exception e) {
            return FieldAccessResult.failure(describe(e));
        }
    }

    private record DecompiledCaller(Address entry, HighFunction high, String error) {
    }

    // A stub's own jump to the function it forwards to is how the stub works, not a use of the function.
    private boolean forwards(Address from, List<Address> targets) {
        Function holder = program.getFunctionManager().getFunctionContaining(from);
        return holder != null && holder.isThunk() && targets.contains(holder.getEntryPoint());
    }

    private DecompiledCaller decompileFor(Function caller, int timeoutSeconds, String who) {
        try {
            DecompileResults results = decomp.decompileFunction(caller, clampedTimeout(timeoutSeconds), TaskMonitor.DUMMY);
            if (results != null && results.decompileCompleted() && results.getHighFunction() != null) {
                return new DecompiledCaller(caller.getEntryPoint(), results.getHighFunction(), "");
            }
            String error = results != null && results.getErrorMessage() != null && !results.getErrorMessage().isBlank()
                    ? results.getErrorMessage().trim()
                    : "decompilation did not complete";
            return new DecompiledCaller(caller.getEntryPoint(), null, who + " did not decompile: " + error);
        } catch (Exception e) {
            return new DecompiledCaller(caller.getEntryPoint(), null, who + " did not decompile: " + describe(e));
        }
    }

    private static final String NO_CALLER =
            "no function holds this call, so there is no decompiled code to read; define_function makes one";

    // One call instruction, read whether or not analysis resolved where it goes.
    private CallArgumentsResult oneCallSite(String callSite, int timeoutSeconds) {
        Address site = parseAddress(callSite);
        if (site == null) {
            return CallArgumentsResult.failure("bad address: " + callSite);
        }
        Instruction instruction = program.getListing().getInstructionAt(site);
        if (instruction == null) {
            return CallArgumentsResult.failure("no instruction starts at " + site + ", and call_site takes a call instruction's address");
        }
        if (!instruction.getFlowType().isCall()) {
            return CallArgumentsResult.failure("the instruction at " + site + ", " + instruction
                    + ", is no call, and call_site takes a call instruction's address");
        }
        Function caller = program.getFunctionManager().getFunctionContaining(site);
        if (caller == null) {
            return new CallArgumentsResult(
                    true, "", "", 1, List.of(new CallSiteArguments(site.toString(), "", "", NO_CALLER, List.of(), "")), 0);
        }
        DecompiledCaller decompiled = decompileFor(caller, timeoutSeconds, "the caller");
        countAndMaybeRecycle();
        PcodeOp call = decompiled.high() != null ? DecompiledDataFlow.callAt(decompiled.high(), site) : null;
        Function called = call != null ? DecompiledDataFlow.calledBy(call, program) : null;
        return new CallArgumentsResult(true, "", called != null ? called.getEntryPoint().toString() : "", 1,
                List.of(callSiteOf(site, caller, decompiled)), 0);
    }

    private CallSiteArguments callSiteOf(Address site, Function caller, DecompiledCaller decompiled) {
        String entry = caller.getEntryPoint().toString();
        String name = caller.getName(true);
        if (decompiled.high() == null) {
            return new CallSiteArguments(site.toString(), entry, name, decompiled.error(), List.of(), "");
        }
        PcodeOp call = DecompiledDataFlow.callAt(decompiled.high(), site);
        if (call == null) {
            return new CallSiteArguments(site.toString(), entry, name,
                    "the decompiled code of the caller has no call at this address", List.of(), "");
        }
        DecompiledDataFlow.Passed passed = DecompiledDataFlow.argumentsOf(call, program);
        return new CallSiteArguments(site.toString(), entry, name, "", passed.arguments(), passed.convention());
    }

    @Override
    public DefineFunctionResult defineFunction(String address, String name) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return DefineFunctionResult.failure("no program open; call OpenProgram first");
                }
                Address asked = parseAddress(address);
                if (asked == null) {
                    return DefineFunctionResult.failure("bad address: " + address);
                }
                String wanted = name == null ? "" : name.trim();
                String badName = wanted.isEmpty() ? null : screenName(program, wanted);
                if (badName != null) {
                    return DefineFunctionResult.refused("name_refused", badName);
                }
                // Null where the address names no instruction set: an even one, or a language that keeps none in the bit.
                RegisterValue named = PseudoDisassembler.getTargetContextRegisterValueForDisassembly(program, asked);
                Address entry = FlowBody.entryOf(program, asked);
                DefineFunctionResult refused = refusalAt(program, entry, named);
                if (refused != null) {
                    return refused;
                }
                return mutate("GhidraSharp define function", () -> {
                    if (named != null) {
                        PseudoDisassembler.setTargetContextForDisassembly(program, asked);
                    }
                    return defineAt(program, entry, wanted);
                });
            }
        } catch (Exception e) {
            return DefineFunctionResult.failure(describe(e));
        }
    }

    @Override
    public PointedFunctionsResult definePointedFunctions(String address, int count) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return PointedFunctionsResult.failure("no program open; call OpenProgram first");
                }
                if (parseAddress(address) == null) {
                    return PointedFunctionsResult.failure("bad address: " + address);
                }
                if (count < 1 || count > PointerTables.MOST_POINTERS) {
                    return PointedFunctionsResult.failure("count is " + count + "; it takes 1 to " + PointerTables.MOST_POINTERS);
                }
                long before = program.getModificationNumber();
                List<SeedOutcome> rows = mutate("GhidraSharp define pointed functions", () -> {
                    // The import's own steps in its order: the bit into the context, the code decoded, then the functions.
                    List<PointerTables.Pointed> pointed = PointerTables.read(program, List.of(new PointerTable(address, count)));
                    decodePointed(program, pointed);
                    return inTableOrder(pointed, seedPointedFunctions(program, pointed));
                });
                return new PointedFunctionsResult(true, "", rows, program.getModificationNumber() != before);
            }
        } catch (Exception e) {
            return PointedFunctionsResult.failure(describe(e));
        }
    }

    @Override
    public DefineStructResult defineStruct(
            String name, List<StructFieldSpec> fields, int size, String cSource, List<String> keepStanding, boolean replace,
            boolean checkOnly) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return DefineStructResult.failure("no program open; call OpenProgram first");
                }
                long before = program.getModificationNumber();
                DefineStructResult made = mutate("GhidraSharp define struct", () -> StructDefiner.define(
                        program, name, fields, size, cSource, keepStanding, replace, checkOnly, this::resolveDataType));
                return made.changedIs(program.getModificationNumber() != before);
            }
        } catch (Exception e) {
            return DefineStructResult.failure(describe(e));
        }
    }

    // seedPointedFunctions makes the highest first and gives its rows in that order; a caller reads a table top down.
    private static List<SeedOutcome> inTableOrder(List<PointerTables.Pointed> pointed, List<SeedOutcome> rows) {
        Map<String, SeedOutcome> bySlot = new HashMap<>();
        for (SeedOutcome row : rows) {
            bySlot.put(row.address(), row);
        }
        List<SeedOutcome> ordered = new ArrayList<>(rows.size());
        for (PointerTables.Pointed at : pointed) {
            ordered.add(bySlot.get(at.slot()));
        }
        return ordered;
    }

    @Override
    public AnalyzeResult analyze(Map<String, Boolean> analyzerOptions, String start, String end) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return AnalyzeResult.failure("no program open; call OpenProgram first");
                }
                boolean hasStart = start != null && !start.isBlank();
                boolean hasEnd = end != null && !end.isBlank();
                if (hasStart != hasEnd) {
                    return AnalyzeResult.failure("a range needs both start and end, or neither for the whole program");
                }
                AddressSet range = null;
                if (hasStart) {
                    Address from = parseAddress(start);
                    Address to = parseAddress(end);
                    if (from == null || to == null) {
                        return AnalyzeResult.failure("bad address: " + (from == null ? start : end));
                    }
                    if (from.compareTo(to) > 0) {
                        return AnalyzeResult.failure("start " + from + " is past end " + to);
                    }
                    if (!program.getMemory().intersects(from, to)) {
                        return AnalyzeResult.failure("no memory block holds any of " + from + ".." + to);
                    }
                    range = new AddressSet(from, to);
                }
                AddressSet set = range;
                return mutate("GhidraSharp analysis", () -> analyzeAgain(program, analyzerOptions, set));
            }
        } catch (Exception e) {
            return AnalyzeResult.failure(describe(e));
        }
    }

    // In the caller's transaction, which ends committed whatever happens here (mutate).
    private static AnalyzeResult analyzeAgain(Program p, Map<String, Boolean> analyzerOptions, AddressSet range) {
        Options options = p.getOptions(Program.ANALYSIS_PROPERTIES);
        // What each named analyzer ran with before, so that a switch lasts for this run alone and the next run, by
        // whoever asks, is not told something nobody stated to it.
        Map<String, Boolean> before = new TreeMap<>();
        for (String name : analyzerOptions.keySet()) {
            if (options.contains(name)) {
                before.put(name, options.getBoolean(name, false));
            }
        }
        int functionsBefore = definedFunctionCount(p);
        long instructionsBefore = p.getListing().getNumInstructions();
        long started = System.nanoTime();
        List<AnalyzerOutcome> analyzers = ImportPlanSteps.setAnalyzerOptions(p, analyzerOptions);
        try {
            AutoAnalysisManager manager = AutoAnalysisManager.getAnalysisManager(p);
            // A manager outlives a run and queues work for every later change, as a define_function makes. Dropped,
            // so that what runs is what this call names and not what this JVM happened to see since its last run.
            manager.cancelQueuedTasks();
            manager.initializeOptions();
            manager.reAnalyzeAll(range);
            manager.startAnalysis(TaskMonitor.DUMMY);
            ImportPlanSteps.requireInEffect(p, analyzers);
        } finally {
            for (AnalyzerOutcome outcome : analyzers) {
                if (!ImportPlanSteps.ANALYZER_SET.equals(outcome.status())) {
                    continue;
                }
                Boolean was = before.get(outcome.name());
                if (was == null) {
                    options.restoreDefaultValue(outcome.name());
                } else {
                    options.setBoolean(outcome.name(), was);
                }
            }
        }
        long elapsedMs = (System.nanoTime() - started) / 1_000_000;
        return new AnalyzeResult(
                true, "", analyzers, functionsBefore, definedFunctionCount(p),
                instructionsBefore, p.getListing().getNumInstructions(), elapsedMs);
    }

    // In the caller's transaction, after refusalAt has said yes.
    private static DefineFunctionResult defineAt(Program p, Address entry, String wanted) {
        Function holder = p.getFunctionManager().getFunctionContaining(entry);
        String carvedFrom = holder == null ? "" : holder.getEntryPoint().toString();
        new DisassembleCommand(entry, null, true).applyTo(p, TaskMonitor.DUMMY);
        // applyTo returns true with nothing decoded, so only the listing can say (D67). The checks asked what this
        // write would do, so this is one they did not foresee, and a failure: a refusal says the program is as it was,
        // and only not_a_function below is excepted (D113).
        if (p.getListing().getInstructionAt(entry) == null) {
            return DefineFunctionResult.failure(
                    "no instruction stands at " + entry + " after decoding; an Error bookmark there says why");
        }
        int stood = p.getFunctionManager().getFunctionCount();
        CreateFunctionCmd create = wanted.isEmpty()
                ? new CreateFunctionCmd(entry)
                : new CreateFunctionCmd(wanted, entry, null, SourceType.USER_DEFINED);
        if (!create.applyTo(p, TaskMonitor.DUMMY) || create.getFunction() == null) {
            // After the decoding above, which mutate commits: the code stays, and the proto and the descriptions say
            // so (D113).
            return DefineFunctionResult.refused("not_a_function", create.getStatusMsg());
        }
        Function created = create.getFunction();
        int instructions = 0;
        for (var ignored : p.getListing().getInstructions(created.getBody(), true)) {
            instructions++;
        }
        return new DefineFunctionResult(
                true, "", "", "",
                created.getEntryPoint().toString(),
                created.getName(),
                bodyRanges(created),
                instructions,
                carvedFrom,
                decodingStops(p, created),
                underTheLowBitSet(p, created.getEntryPoint()),
                madeBeside(p, created, p.getFunctionManager().getFunctionCount() - stood - 1));
    }

    // The functions Ghidra made with a stub, the first `made` links of its chain: it makes a link only where it made the one
    // before, so each past them stood already. Both counts have external functions in them, and the rows have none (B77).
    private static List<MadeFunction> madeBeside(Program p, Function created, int made) {
        List<MadeFunction> beside = new ArrayList<>();
        Function link = created.getThunkedFunction(false);
        for (int left = made; left > 0 && link != null; left--) {
            if (!link.isExternal() && !isImportPlaceholder(p, link)) {
                beside.add(new MadeFunction(link.getEntryPoint().toString(), link.getName(), underTheLowBitSet(p, link.getEntryPoint())));
            }
            link = link.getThunkedFunction(false);
        }
        return beside;
    }

    // Whether the instruction at entry stands under the instruction set an address's low bit names (ARM's Thumb):
    // what a journal line needs to make the same function again, whoever decoded the code and by what address.
    private static boolean underTheLowBitSet(Program p, Address entry) {
        if ((entry.getOffset() & 1) != 0) {
            return false;
        }
        RegisterValue named =
                PseudoDisassembler.getTargetContextRegisterValueForDisassembly(p, entry.getNewAddress(entry.getOffset() | 1));
        var standing = named == null ? null : p.getListing().getInstructionAt(entry);
        RegisterValue under = standing == null ? null : standing.getRegisterValue(named.getRegister());
        return under != null && under.getUnsignedValueIgnoreMask().equals(named.getUnsignedValueIgnoreMask());
    }

    // The body ends short of a place its flow could not decode, so it reads like a whole function, and only the
    // Error bookmark decoding left says otherwise. That bookmark is on the place, or on the instruction that flowed
    // there when the place is outside memory. Calls are left out: a callee that fails to decode does not cut this one.
    private static List<DecodingStop> decodingStops(Program p, Function f) {
        Listing listing = p.getListing();
        BookmarkManager bookmarks = p.getBookmarkManager();
        TreeMap<Address, String> stops = new TreeMap<>();
        for (Instruction i : listing.getInstructions(f.getBody(), true)) {
            List<Address> onward = new ArrayList<>();
            // A delay slot's fall-through is the branch's to state, and after a return there is none.
            if (!i.isInDelaySlot() && i.getFallThrough() != null) {
                onward.add(i.getFallThrough());
            }
            if (!i.getFlowType().isCall() && i.getFlows() != null) {
                onward.addAll(List.of(i.getFlows()));
            }
            for (Address to : onward) {
                if (stops.containsKey(to) || listing.getInstructionAt(to) != null) {
                    continue;
                }
                Address marked = p.getMemory().contains(to) ? to : i.getAddress();
                List<String> reasons = new ArrayList<>();
                for (Bookmark b : bookmarks.getBookmarks(marked, BookmarkType.ERROR)) {
                    reasons.add(b.getComment());
                }
                if (!reasons.isEmpty()) {
                    stops.put(to, String.join("; ", reasons));
                }
            }
        }
        List<DecodingStop> out = new ArrayList<>(stops.size());
        stops.forEach((at, reason) -> out.add(new DecodingStop(at.toString(), reason)));
        return out;
    }

    private static final String ALREADY_A_FUNCTION = "already_a_function";

    // Asked before anything is written: a disassembly that fails leaves an error bookmark behind, and a refusal
    // given here has to leave the program as it was. Only defineAt's not_a_function comes after decoding, and keeps
    // that code (D113).
    private static DefineFunctionResult refusalAt(Program program, Address entry) {
        return refusalAt(program, entry, null);
    }

    // named: the instruction set the address's low bit asked for, null where it asked for none.
    private static DefineFunctionResult refusalAt(Program program, Address entry, RegisterValue named) {
        MemoryBlock block = program.getMemory().getBlock(entry);
        if (block == null) {
            return DefineFunctionResult.refused("not_in_memory", entry + " is in no memory block");
        }
        if (!block.isInitialized()) {
            return DefineFunctionResult.refused("no_bytes", entry + " is in " + block.getName() + ", which holds no bytes");
        }
        int alignment = program.getLanguage().getInstructionAlignment();
        if (entry.getOffset() % alignment != 0) {
            return DefineFunctionResult.refused(
                    "unaligned", "instructions on this processor start on a multiple of " + alignment);
        }
        // A function of the other set than the one asked for is not the function asked for, so the set is asked first.
        if (program.getFunctionManager().getFunctionAt(entry) != null) {
            Instruction first = program.getListing().getInstructionAt(entry);
            DefineFunctionResult otherSet = first == null ? null : otherInstructionSet(first, named, entry);
            return otherSet != null
                    ? otherSet
                    : DefineFunctionResult.refused(ALREADY_A_FUNCTION, "a function starts at " + entry);
        }
        if (program.getListing().getDefinedDataContaining(entry) != null) {
            return DefineFunctionResult.refused(
                    "defined_data", entry + " holds defined data; clear it first if it is really code");
        }
        var holding = program.getListing().getInstructionContaining(entry);
        if (holding != null) {
            if (!holding.getAddress().equals(entry)) {
                return DefineFunctionResult.refused(
                        "inside_instruction", entry + " is inside the instruction at " + holding.getAddress());
            }
            return otherInstructionSet(holding, named, entry);
        }
        // The decoder the write would use: PseudoDisassembler passed words the listing then refused, leaving a bookmark.
        var decoded = Disassembler.getDisassembler(program, TaskMonitor.DUMMY, DisassemblerMessageListener.IGNORE)
                .pseudoDisassembleBlock(entry, named, 1);
        if (decoded == null || decoded.getInstructionAt(entry) == null) {
            return DefineFunctionResult.refused("undecodable", "no instruction decodes at " + entry);
        }
        Address conflict = conflictWithListing(program, decoded);
        return conflict == null
                ? null
                : DefineFunctionResult.refused(
                        "conflict", "the instruction decoded at " + entry + " runs into what stands at " + conflict);
    }

    // Code is not decoded twice, so a function made of the instruction standing at entry would be of the other set than
    // the one the address's low bit asked for. Null where it asked for none, or for the set the instruction stands under.
    private static DefineFunctionResult otherInstructionSet(Instruction standing, RegisterValue named, Address entry) {
        RegisterValue under = named == null ? null : standing.getRegisterValue(named.getRegister());
        return under == null || under.combineValues(named).equals(under)
                ? null
                : DefineFunctionResult.refused("other_instruction_set", "the instruction that stands at " + entry
                        + " was decoded under the other instruction set than the address's low bit names");
    }

    // What the listing refuses at the write, asked before it: an instruction or its delay slot over code or defined
    // data. The write takes over an instruction of the same length where a delay slot falls, so that one is no conflict.
    private static Address conflictWithListing(Program program, InstructionBlock decoded) {
        Listing listing = program.getListing();
        for (Instruction proposed : decoded) {
            Instruction there = listing.getInstructionAt(proposed.getMinAddress());
            if (there != null && proposed.isInDelaySlot() && !there.isInDelaySlot()
                    && there.getLength() == proposed.getLength()) {
                continue;
            }
            for (Address at : new AddressSet(proposed.getMinAddress(), proposed.getMaxAddress()).getAddresses(true)) {
                CodeUnit unit = listing.getCodeUnitContaining(at);
                if (unit instanceof Instruction || (unit instanceof Data data && data.isDefined())) {
                    return unit.getMinAddress();
                }
            }
        }
        return null;
    }

    @Override
    public FindBytesResult findBytes(
            byte[] pattern, byte[] mask, String start, String end, int limit, int alignment, boolean runs) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return FindBytesResult.failure("no program open; call OpenProgram first");
                }
                if (pattern == null || pattern.length == 0) {
                    return FindBytesResult.failure("pattern is required");
                }
                byte[] compared = mask == null || mask.length == 0 ? allBitsCompared(pattern.length) : mask;
                if (compared.length != pattern.length) {
                    return FindBytesResult.failure(
                            "mask has " + compared.length + " bytes for a pattern of " + pattern.length);
                }
                if (nothingCompared(compared)) {
                    return FindBytesResult.failure("every bit of the pattern is a wildcard, which matches everywhere");
                }
                Address from = null;
                if (start != null && !start.isBlank()) {
                    from = parseAddress(start);
                    if (from == null) {
                        return FindBytesResult.failure("bad start: " + start);
                    }
                }
                Address to = null;
                if (end != null && !end.isBlank()) {
                    to = parseAddress(end);
                    if (to == null) {
                        return FindBytesResult.failure("bad end: " + end);
                    }
                }
                if (from != null && to != null && from.compareTo(to) > 0) {
                    return FindBytesResult.failure("start " + from + " is past end " + to);
                }
                int capped = limit <= 0 ? DEFAULT_FIND_BYTES : Math.min(limit, MAX_FIND_BYTES);

                Memory memory = program.getMemory();
                List<ByteMatch> matches = new ArrayList<>();
                long searchedBytes = 0;
                Address stoppedAt = null;
                // In address order, so a pattern can run across two adjacent blocks: the set merges them into one range.
                search:
                for (AddressRange range : walkedByFindBytes(memory).getAddressRanges(true)) {
                    Address low = from != null && from.compareTo(range.getMinAddress()) > 0 ? from : range.getMinAddress();
                    Address high = to != null && to.compareTo(range.getMaxAddress()) < 0 ? to : range.getMaxAddress();
                    if (low.compareTo(high) > 0) {
                        continue;
                    }
                    Address at = low;
                    while (at != null && at.compareTo(high) <= 0) {
                        Address hit = memory.findBytes(at, high, pattern, compared, true, TaskMonitor.DUMMY);
                        if (hit == null) {
                            break;
                        }
                        // Before the cap, so the next start a full page names is a match the caller asked for.
                        if (alignment > 1 && Long.remainderUnsigned(hit.getOffset(), alignment) != 0) {
                            at = hit.next();
                            continue;
                        }
                        boolean full = matches.size() == capped
                                || (!matches.isEmpty() && (long) (matches.size() + 1) * pattern.length > MAX_FOUND_BYTES_HELD);
                        if (full) {
                            stoppedAt = hit;
                            searchedBytes += hit.subtract(low);
                            break search;
                        }
                        if (runs) {
                            // The whole run is one match, so a fill longer than the cap does not end the page.
                            Run run = runFrom(memory, hit, high, range.getMaxAddress(), pattern, compared, Math.max(alignment, 1));
                            matches.add(matchAt(memory, hit, pattern.length).inRun(run.count(), run.last().toString()));
                            at = run.last().next();
                        } else {
                            matches.add(matchAt(memory, hit, pattern.length));
                            at = hit.next();
                        }
                    }
                    searchedBytes += high.subtract(low) + 1;
                }

                Coverage covered = coverage(memory, from, to, stoppedAt);
                return new FindBytesResult(
                        true, "", matches, stoppedAt == null ? "" : stoppedAt.toString(),
                        covered.searched(), searchedBytes, covered.uninitialized(), covered.notLoaded(), covered.mapped());
            }
        } catch (Exception e) {
            return FindBytesResult.failure(describe(e));
        }
    }

    private record Run(long count, Address last) {
    }

    // The match starts after first, each one stride after the last, up to high, the last place one may start. Compared
    // here over chunks and not by a search per start: a fill is a start at every address, millions in one run.
    private static Run runFrom(
            Memory memory, Address first, Address high, Address rangeEnd, byte[] pattern, byte[] compared, int stride)
            throws MemoryAccessException {
        long count = 1;
        Address last = first;
        while (high.subtract(last) >= stride) {
            Address chunk = last.add(stride);
            long available = rangeEnd.subtract(chunk) + 1;
            byte[] bytes = new byte[(int) Math.min(Math.max(VALUE_SCAN_CHUNK, pattern.length), available)];
            int read = memory.getBytes(chunk, bytes);
            long room = high.subtract(chunk);
            boolean ended = false;
            long at = 0;
            for (; at + pattern.length <= read; at += stride) {
                if (at > room || !matchesAt(bytes, (int) at, pattern, compared)) {
                    ended = true;
                    break;
                }
                last = chunk.add(at);
                count++;
            }
            if (ended || at == 0) {
                break;
            }
        }
        return new Run(count, last);
    }

    // As Memory.findBytes compares: a bit takes part where the mask has it set.
    private static boolean matchesAt(byte[] bytes, int at, byte[] pattern, byte[] compared) {
        for (int i = 0; i < pattern.length; i++) {
            if ((bytes[at + i] & compared[i]) != (pattern[i] & compared[i])) {
                return false;
            }
        }
        return true;
    }

    private record Coverage(
            List<BlockExtent> searched, List<BlockExtent> uninitialized, List<BlockExtent> notLoaded, List<BlockExtent> mapped) {
    }

    // The blocks in [from, to] a search of walkedByFindBytes reached, and those it could not walk, by why.
    private static Coverage coverage(Memory memory, Address from, Address to, Address stoppedAt) {
        List<BlockExtent> searched = new ArrayList<>();
        List<BlockExtent> uninitialized = new ArrayList<>();
        List<BlockExtent> notLoaded = new ArrayList<>();
        List<BlockExtent> mapped = new ArrayList<>();
        for (MemoryBlock block : memory.getBlocks()) {
            boolean inBounds = (from == null || block.getEnd().compareTo(from) >= 0)
                    && (to == null || block.getStart().compareTo(to) <= 0);
            if (!inBounds) {
                continue;
            }
            BlockExtent extent = new BlockExtent(block.getName(), block.getStart().toString(), block.getSize());
            if (block.isMapped()) {
                mapped.add(extent);
            } else if (!block.isInitialized()) {
                uninitialized.add(extent);
            } else if (!block.isLoaded()) {
                notLoaded.add(extent);
            } else if (stoppedAt == null || block.getStart().compareTo(stoppedAt) <= 0) {
                searched.add(extent);
            }
        }
        return new Coverage(searched, uninitialized, notLoaded, mapped);
    }

    @Override
    public FindValuesResult findValues(
            long minValue, long maxValue, int valueSize, int alignment, String start, String end, int limit, boolean runs) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return FindValuesResult.failure("no program open; call OpenProgram first");
                }
                int size = valueSize == 0 ? 4 : valueSize;
                if (size != 1 && size != 2 && size != 4 && size != 8) {
                    return FindValuesResult.failure("value_size is 1, 2, 4 or 8 bytes, not " + valueSize);
                }
                int step = alignment == 0 ? size : alignment;
                if (step < 0) {
                    return FindValuesResult.failure("alignment " + alignment + " is not a positive number of bytes");
                }
                if (Long.compareUnsigned(minValue, maxValue) > 0) {
                    return FindValuesResult.failure("min_value " + hex(minValue) + " is above max_value " + hex(maxValue));
                }
                if (size < 8 && Long.compareUnsigned(maxValue, (1L << (8 * size)) - 1) > 0) {
                    return FindValuesResult.failure("max_value " + hex(maxValue) + " does not fit in " + size + " bytes");
                }
                Address from = null;
                if (start != null && !start.isBlank()) {
                    from = parseAddress(start);
                    if (from == null) {
                        return FindValuesResult.failure("bad start: " + start);
                    }
                }
                Address to = null;
                if (end != null && !end.isBlank()) {
                    to = parseAddress(end);
                    if (to == null) {
                        return FindValuesResult.failure("bad end: " + end);
                    }
                }
                if (from != null && to != null && from.compareTo(to) > 0) {
                    return FindValuesResult.failure("start " + from + " is past end " + to);
                }
                int capped = limit <= 0 ? DEFAULT_FIND_BYTES : Math.min(limit, MAX_FIND_BYTES);

                Memory memory = program.getMemory();
                boolean bigEndian = memory.isBigEndian();
                List<ValueMatch> matches = new ArrayList<>();
                long searchedBytes = 0;
                Address stoppedAt = null;
                // With runs, the last match is a run still open: how many matches it stands for and where the last starts.
                long runCount = 0;
                Address runLast = null;
                search:
                for (AddressRange range : walkedByFindBytes(memory).getAddressRanges(true)) {
                    Address low = from != null && from.compareTo(range.getMinAddress()) > 0 ? from : range.getMinAddress();
                    Address high = to != null && to.compareTo(range.getMaxAddress()) < 0 ? to : range.getMaxAddress();
                    if (low.compareTo(high) > 0) {
                        continue;
                    }
                    // No run goes on from one range to the next: bytes the search does not walk lie between them.
                    if (runLast != null) {
                        matches.set(matches.size() - 1, matches.getLast().inRun(runCount, runLast.toString()));
                        runLast = null;
                    }
                    long misaligned = Long.remainderUnsigned(low.getOffset(), step);
                    long toAligned = misaligned == 0 ? 0 : step - misaligned;
                    if (high.subtract(low) >= toAligned) {
                        Address chunk = low.add(toAligned);
                        chunks:
                        while (true) {
                            // A value may end past high, the last place one starts, but not past the bytes this range holds.
                            long available = range.getMaxAddress().subtract(chunk) + 1;
                            int length = (int) Math.min(VALUE_SCAN_CHUNK, available);
                            byte[] bytes = new byte[length];
                            int read = memory.getBytes(chunk, bytes);
                            int at = 0;
                            for (; at + size <= read; at += step) {
                                Address here = chunk.add(at);
                                if (here.compareTo(high) > 0) {
                                    break chunks;
                                }
                                long value = valueAt(bytes, at, size, bigEndian);
                                if (Long.compareUnsigned(value, minValue) >= 0 && Long.compareUnsigned(value, maxValue) <= 0) {
                                    // Before the cap: a match that goes on with the open run adds no row.
                                    if (runLast != null && here.subtract(runLast) == step) {
                                        runCount++;
                                        runLast = here;
                                        continue;
                                    }
                                    if (matches.size() == capped) {
                                        stoppedAt = here;
                                        searchedBytes += here.subtract(low);
                                        break search;
                                    }
                                    if (runLast != null) {
                                        matches.set(matches.size() - 1, matches.getLast().inRun(runCount, runLast.toString()));
                                    }
                                    matches.add(valueMatchAt(memory, here, value));
                                    if (runs) {
                                        runCount = 1;
                                        runLast = here;
                                    }
                                }
                            }
                            if (length == available || at == 0 || at >= available) {
                                break;
                            }
                            chunk = chunk.add(at);
                        }
                    }
                    searchedBytes += high.subtract(low) + 1;
                }
                if (runLast != null) {
                    matches.set(matches.size() - 1, matches.getLast().inRun(runCount, runLast.toString()));
                }
                Coverage covered = coverage(memory, from, to, stoppedAt);
                return new FindValuesResult(
                        true, "", matches, stoppedAt == null ? "" : stoppedAt.toString(),
                        covered.searched(), searchedBytes, covered.uninitialized(), covered.notLoaded(), covered.mapped());
            }
        } catch (Exception e) {
            return FindValuesResult.failure(describe(e));
        }
    }

    private static long valueAt(byte[] bytes, int at, int size, boolean bigEndian) {
        long value = 0;
        for (int i = 0; i < size; i++) {
            int b = bytes[at + (bigEndian ? i : size - 1 - i)] & 0xFF;
            value = (value << 8) | b;
        }
        return value;
    }

    private static String hex(long value) {
        return "0x" + Long.toHexString(value);
    }

    private ValueMatch valueMatchAt(Memory memory, Address at, long value) {
        MemoryBlock block = memory.getBlock(at);
        Function fn = program.getFunctionManager().getFunctionContaining(at);
        CodeUnit unit = program.getListing().getCodeUnitContaining(at);
        List<ValueReferrer> referrers = new ArrayList<>();
        int referrerCount = 0;
        // A reference to an instruction is a jump or a call to it, and says nothing of a value in its bytes.
        if (!(unit instanceof Instruction)) {
            Address item = unit != null ? unit.getMinAddress() : at;
            referrerCount = addReferrers(item, referrers);
            if (!item.equals(at)) {
                referrerCount += addReferrers(at, referrers);
            }
        }
        return new ValueMatch(
                at.toString(),
                value,
                block != null ? block.getName() : "",
                fn != null ? fn.getName() : "",
                fn != null ? fn.getEntryPoint().toString() : "",
                codeUnitKind(unit),
                unit != null ? unit.getMinAddress().toString() : "",
                0L,
                "",
                referrers,
                referrerCount);
    }

    // Counts every reference to the address and keeps the first of them, up to the cap a match's list has.
    private int addReferrers(Address to, List<ValueReferrer> out) {
        ReferenceManager references = program.getReferenceManager();
        if (out.size() < MAX_VALUE_REFERRERS) {
            for (Reference ref : references.getReferencesTo(to)) {
                if (out.size() == MAX_VALUE_REFERRERS) {
                    break;
                }
                Address from = ref.getFromAddress();
                Function holder = from.isMemoryAddress() ? program.getFunctionManager().getFunctionContaining(from) : null;
                out.add(new ValueReferrer(
                        from.toString(),
                        ref.getReferenceType().getName(),
                        holder != null ? holder.getName() : "",
                        holder != null ? holder.getEntryPoint().toString() : ""));
            }
        }
        return references.getReferenceCountTo(to);
    }

    // The set counts a mapped block as initialized when what it maps is, though the block itself says it is not.
    // Its bytes are that other block's, so walking it would report each of them twice.
    private static AddressSetView walkedByFindBytes(Memory memory) {
        AddressSet walked = new AddressSet(memory.getLoadedAndInitializedAddressSet());
        for (MemoryBlock block : memory.getBlocks()) {
            if (block.isMapped()) {
                walked.deleteRange(block.getStart(), block.getEnd());
            }
        }
        return walked;
    }

    private static byte[] allBitsCompared(int length) {
        byte[] mask = new byte[length];
        java.util.Arrays.fill(mask, (byte) 0xFF);
        return mask;
    }

    private static boolean nothingCompared(byte[] mask) {
        for (byte b : mask) {
            if (b != 0) {
                return false;
            }
        }
        return true;
    }

    // The bytes are read across the blocks the match runs over, as the search compared them.
    private ByteMatch matchAt(Memory memory, Address hit, int length) throws MemoryAccessException {
        MemoryBlock block = memory.getBlock(hit);
        Function fn = program.getFunctionManager().getFunctionContaining(hit);
        byte[] held = new byte[length];
        int read = memory.getBytes(hit, held);
        return new ByteMatch(
                hit.toString(),
                block == null ? "" : block.getName(),
                fn == null ? "" : fn.getName(),
                fn == null ? "" : fn.getEntryPoint().toString(),
                read == length ? held : java.util.Arrays.copyOf(held, read));
    }

    /**
     * Why a proposed name cannot be used, or null if it can. Every rule is Ghidra's own — a local
     * list of bad prefixes would drift from the generator that produces them.
     */
    private static String screenName(Program program, String name) {
        if (name.length() > SymbolUtilities.MAX_SYMBOL_NAME_LENGTH) {
            return "a name of " + name.length() + " characters is longer than the "
                    + SymbolUtilities.MAX_SYMBOL_NAME_LENGTH + " Ghidra takes";
        }
        if (SymbolUtilities.containsInvalidChars(name)) {
            return "'" + name + "' is not a legal symbol name (spaces and punctuation are not allowed); "
                    + "use underscores";
        }
        // The quiet one: Ghidra accepts FUN_0001234 as a name, and the symbol then reads as named
        // while carrying no information. Downstream that is worse than a refusal — the "is this a
        // real name" test the fingerprint and anchors rely on starts answering yes.
        if (SymbolUtilities.isReservedDynamicLabelName(name, program.getAddressFactory())) {
            return "'" + name + "' is one of Ghidra's placeholder names (FUN_/LAB_/SUB_/DAT_/EXT_ + an "
                    + "address); naming a symbol that makes it look named while saying nothing";
        }
        return null;
    }

    private static SymbolSummary toSummary(Symbol s) {
        return new SymbolSummary(
                s.getName(),
                s.getAddress().toString(),
                String.valueOf(s.getSymbolType()),
                String.valueOf(s.getSource()),
                s.isPrimary(),
                s.isGlobal());
    }

    @Override
    public BytesResult readBytes(String address, int length) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return BytesResult.failure("no program open; call OpenProgram first");
                }
                if (length <= 0) {
                    return BytesResult.failure("length must be > 0");
                }
                Address addr = parseAddress(address);
                if (addr == null) {
                    return BytesResult.failure("bad address: " + address);
                }
                int capped = Math.min(length, MAX_READ_BYTES);
                byte[] buf = new byte[capped];
                int read = program.getMemory().getBytes(addr, buf);
                byte[] data = (read == capped) ? buf : java.util.Arrays.copyOf(buf, Math.max(0, read));
                return new BytesResult(true, data, addr.toString(), addressPast(addr, data.length), "");
            }
        } catch (Exception e) {
            return BytesResult.failure(describe(e));
        }
    }

    private static String addressPast(Address start, int bytes) {
        try {
            return start.addNoWrap(bytes).toString();
        } catch (AddressOverflowException e) {
            return "";
        }
    }

    @Override
    public AddressResult describeAddress(String address, int length) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return AddressResult.failure("no program open; call OpenProgram first");
                }
                Address addr = parseAddress(address);
                if (addr == null) {
                    return AddressResult.failure("bad address: " + address);
                }
                MemoryBlock block = program.getMemory().getBlock(addr);
                Function fn = program.getFunctionManager().getFunctionContaining(addr);
                CodeUnit unit = program.getListing().getCodeUnitContaining(addr);
                return new AddressResult(
                        true,
                        addr.toString(),
                        block == null ? "" : block.getName(),
                        fn == null ? "" : fn.getName(),
                        fn == null ? "" : fn.getEntryPoint().toString(),
                        codeUnitKind(unit),
                        unit == null ? "" : unit.getMinAddress().toString(),
                        length > 0 ? lastOf(addr, length) : "",
                        "");
            }
        } catch (Exception e) {
            return AddressResult.failure(describe(e));
        }
    }

    private static String lastOf(Address first, int length) {
        try {
            return first.addNoWrap(length - 1).toString();
        } catch (AddressOverflowException e) {
            return "";
        }
    }

    // Bytes nothing defines come back as a Data too, of an undefined type, so a Data alone does not say "data".
    private static String codeUnitKind(CodeUnit unit) {
        if (unit == null) {
            return "";
        }
        if (unit instanceof Instruction) {
            return "instruction";
        }
        return unit instanceof Data data && data.isDefined() ? "data" : "undefined";
    }

    @Override
    public InstructionsResult instructionsAt(String address, int maxInstructions) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return InstructionsResult.failure("no program open; call OpenProgram first");
                }
                Address addr = parseAddress(address);
                if (addr == null) {
                    return InstructionsResult.failure("bad address: " + address);
                }

                // With no count, walk the containing function's BODY rather than the listing from the
                // address on: a split-body function's chunks are interleaved with other functions'
                // instructions in address order, so a listing walk bounded by the body's max address
                // returns code that is not this function's at all. All of it, not from the address on:
                // a chunk can sit below the entry (D37).
                AddressSetView body = null;
                int cap;
                if (maxInstructions > 0) {
                    cap = maxInstructions;
                } else {
                    Function fn = program.getFunctionManager().getFunctionContaining(addr);
                    if (fn != null) {
                        body = fn.getBody();
                        cap = Integer.MAX_VALUE;
                    } else {
                        cap = DEFAULT_INSTRUCTIONS;
                    }
                }

                List<InstructionInfo> out = new ArrayList<>();
                long skipped = -1;
                Iterable<Instruction> walk = body != null
                        ? program.getListing().getInstructions(body, true)
                        : program.getListing().getInstructions(new AddressSet(addr, addr.getAddressSpace().getMaxAddress()), true);
                for (Instruction ins : walk) {
                    if (out.isEmpty() && body == null) {
                        // Counted as addresses, so where addresses count words it is still bytes.
                        Address first = ins.getAddress();
                        skipped = first.equals(addr) ? 0 : new AddressSet(addr, first.previous()).getNumAddresses();
                    }
                    out.add(toInstruction(ins, stackVariables(ins)));
                    if (out.size() >= cap) {
                        break;
                    }
                }
                return new InstructionsResult(true, out, skipped, "");
            }
        } catch (Exception e) {
            return InstructionsResult.failure(describe(e));
        }
    }

    @Override
    public DecodeResult decodeInstructions(String address, int count, String languageId, List<ContextValue> context) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return DecodeResult.failure("no program open; call OpenProgram first");
                }
                Address at = parseAddress(address);
                if (at == null) {
                    return DecodeResult.failure("bad address: " + address);
                }
                return InstructionDecoder.decode(program, at, count, languageId, context);
            }
        } catch (Exception e) {
            return DecodeResult.failure(describe(e));
        }
    }

    @Override
    public FlowBodyResult flowBodyAt(String address, int maxInstructions) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return FlowBodyResult.failure("no program open; call OpenProgram first");
                }
                Address asked = parseAddress(address);
                if (asked == null) {
                    return FlowBodyResult.failure("bad address: " + address);
                }
                if (maxInstructions < 0 || maxInstructions > FlowBody.MAX_INSTRUCTIONS) {
                    return FlowBodyResult.failure("max_instructions " + maxInstructions + " is out of range: 0 for "
                            + FlowBody.DEFAULT_INSTRUCTIONS + ", at most " + FlowBody.MAX_INSTRUCTIONS);
                }
                Address entry = FlowBody.entryOf(program, asked);
                Function holder = program.getFunctionManager().getFunctionContaining(entry);
                if (holder != null) {
                    return FlowBodyResult.heldBy(holder.getEntryPoint().toString());
                }
                String refusal = InstructionDecoder.whyNotAnEntry(program, entry);
                if (refusal != null) {
                    return FlowBodyResult.failure(refusal);
                }
                FlowBody.Walk walk = FlowBody.from(
                        program, asked, maxInstructions == 0 ? FlowBody.DEFAULT_INSTRUCTIONS : maxInstructions);
                if (walk.instructions().isEmpty()) {
                    String why = walk.stops().isEmpty() ? "" : ": " + walk.stops().get(0).reason();
                    return FlowBodyResult.failure("the bytes at " + entry + " decode to no instruction" + why);
                }
                List<InstructionInfo> instructions = new ArrayList<>(walk.instructions().size());
                int decoded = 0;
                for (FlowBody.Found f : walk.instructions()) {
                    Instruction ins = f.instruction();
                    // What a decoded instruction's operands would refer to once written is where it flows.
                    instructions.add(toInstruction(ins, List.of(), f.decoded() ? Set.of(ins.getFlows()) : null));
                    decoded += f.decoded() ? 1 : 0;
                }
                List<BodyRange> ranges = new ArrayList<>();
                for (AddressRange range : walk.body().getAddressRanges()) {
                    ranges.add(new BodyRange(range.getMinAddress().toString(), range.getMaxAddress().toString()));
                }
                List<String> calls = new ArrayList<>();
                List<String> callEntries = new ArrayList<>();
                for (Function callee : walk.callees()) {
                    calls.add(callee.getName());
                    callEntries.add(edgeEnd(program, callee).getEntryPoint().toString());
                }
                List<DecodingStop> stops = new ArrayList<>();
                for (FlowBody.Stop stop : walk.stops()) {
                    stops.add(new DecodingStop(stop.address().toString(), stop.reason()));
                }
                return new FlowBodyResult(true, "", "", entry.toString(), ranges, walk.body().getNumAddresses(),
                        instructions, decoded, calls, callEntries, walk.truncated(), stops);
            }
        } catch (Exception e) {
            return FlowBodyResult.failure(describe(e));
        }
    }

    private static InstructionInfo toInstruction(Instruction ins, List<ListingStackVariable> stackVariables) {
        return toInstruction(ins, stackVariables, null);
    }

    private static InstructionInfo toInstruction(
            Instruction ins, List<ListingStackVariable> stackVariables, Set<Address> decodedFlows) {
        byte[] bytes;
        try {
            bytes = ins.getBytes();
        } catch (Exception e) {
            bytes = new byte[0];
        }
        return new InstructionInfo(
                ins.getAddress().toString(),
                ins.getMnemonicString(),
                ins.toString(),
                bytes,
                ins.getLength(),
                maskedRepresentation(ins),
                stackVariables,
                constants(ins),
                listingOperands(ins, decodedFlows));
    }

    // What maskedOperand decides, said of each operand, with what prints before it, so the client can tell which
    // operand a mask of the whole text falls on (B48). A flow reference is what analysis recorded: a register a
    // computed call was resolved through has one, and maskedOperand leaves the register as it is.
    // decodedFlows is where an instruction the listing does not hold flows, and null for one it holds.
    private static List<ListingOperand> listingOperands(Instruction ins, Set<Address> decodedFlows) {
        List<ListingOperand> operands = new ArrayList<>();
        for (int operand = 0; operand < ins.getNumOperands(); operand++) {
            List<Object> pieces = ins.getDefaultOperandRepresentationList(operand);
            boolean address = pieces != null && pieces.stream().anyMatch(p -> p instanceof Address);
            // Only beside a number the mask takes: `pop {pc}` names the register and nothing in it moves with the code.
            boolean relativeToPc = pieces != null
                    && pieces.stream().anyMatch(p -> p instanceof Register r && r.isProgramCounter())
                    && pieces.stream().anyMatch(p -> p instanceof Address || p instanceof Scalar);
            boolean flowTarget = false;
            for (Reference ref : ins.getOperandReferences(operand)) {
                flowTarget |= ref.getReferenceType().isFlow();
            }
            if (decodedFlows != null && pieces != null) {
                flowTarget |= pieces.stream().anyMatch(decodedFlows::contains);
            }
            String before = ins.getSeparator(operand);
            operands.add(new ListingOperand(
                    ins.getDefaultOperandRepresentation(operand), address, relativeToPc, flowTarget,
                    before == null ? "" : before, maskedOperand(ins, operand)));
        }
        return operands;
    }

    // A scalar is a constant where nothing makes it an address or an offset: no reference analysis made from its
    // operand, and no register beside it, which would make it a displacement from a frame, a base or the program
    // counter (D108).
    private static List<String> constants(Instruction ins) {
        List<String> values = new ArrayList<>();
        for (int operand = 0; operand < ins.getNumOperands(); operand++) {
            List<Object> pieces = ins.getDefaultOperandRepresentationList(operand);
            if (pieces == null || ins.getOperandReferences(operand).length > 0
                    || pieces.stream().anyMatch(p -> p instanceof Register)) {
                continue;
            }
            for (Object piece : pieces) {
                if (piece instanceof Scalar scalar) {
                    values.add(scalar.toString());
                }
            }
        }
        return values;
    }

    // From the stack references analysis recorded, and not drawn into the text, which is hashed and compared across
    // programs whose variables are named apart (D107). The offset is the reference's own, which inside a buffer is not
    // the variable's start, and a reference no variable holds stays, as deleting a variable leaves its references (D235).
    private List<ListingStackVariable> stackVariables(Instruction ins) {
        List<ListingStackVariable> places = new ArrayList<>();
        Function fn = null;
        for (int operand = 0; operand < ins.getNumOperands(); operand++) {
            for (Reference ref : ins.getOperandReferences(operand)) {
                if (!(ref instanceof StackReference stack)) {
                    continue;
                }
                if (fn == null) {
                    fn = program.getFunctionManager().getFunctionContaining(ins.getAddress());
                    if (fn == null) {
                        return places;
                    }
                }
                int offset = stack.getStackOffset();
                Variable variable = fn.getStackFrame().getVariableContaining(offset);
                places.add(variable == null
                        ? new ListingStackVariable(offset, "", "")
                        : new ListingStackVariable(offset, variable.getName(), String.valueOf(variable.getVariableStorage())));
            }
        }
        return places;
    }

    /**
     * The text of an instruction with what moves with the code masked, built the way its toString() builds
     * it so that everything else prints as it does there (D57). The pieces say what the text cannot: a
     * bare 0x1028 is an address on one operand and a constant on the next.
     */
    private static String maskedRepresentation(Instruction ins) {
        StringBuilder text = new StringBuilder(ins.getMnemonicString());
        int operands = ins.getNumOperands();
        String separator = ins.getSeparator(0);
        if (separator != null || operands != 0) {
            text.append(' ');
        }
        if (separator != null) {
            text.append(separator);
        }
        for (int i = 0; i < operands; i++) {
            text.append(maskedOperand(ins, i));
            separator = ins.getSeparator(i + 1);
            if (separator != null) {
                text.append(separator);
            }
        }
        return text.toString();
    }

    private static String maskedOperand(Instruction ins, int operand) {
        List<Object> pieces = ins.getDefaultOperandRepresentationList(operand);
        if (pieces == null) {
            return ins.getDefaultOperandRepresentation(operand);
        }
        // SH-2 prints a literal load as @(0x1028,pc), where the number is the address it resolves to.
        boolean relativeToPc = pieces.stream().anyMatch(p -> p instanceof Register r && r.isProgramCounter());
        StringBuilder text = new StringBuilder();
        for (Object piece : pieces) {
            if (piece instanceof Address || (relativeToPc && piece instanceof Scalar)) {
                text.append(ADDRESS_MASK);
            } else {
                text.append(piece == null ? "<null>" : piece.toString());
            }
        }
        return text.toString();
    }

    @Override
    public OpenResult createProject(String binaryPath, String projectLocation, String projectName, ImportPlan plan) {
        try {
            ensureInitialized();
            synchronized (lock) {
                closeCurrent();
                File file = new File(binaryPath);
                if (!file.isFile()) {
                    return OpenResult.failure("binary not found: " + binaryPath);
                }

                GhidraProject created = GhidraProject.createProject(projectLocation, projectName, false);
                boolean opened = false;
                try {
                    Program imported = null;
                    PlacedEntry placed = null;
                    ImportReport report;
                    try (LoadResults<Program> results = loaderFor(file, plan.languageId())
                            .project(created.getProject())
                            .projectFolderPath("/")
                            .load()) {
                        imported = results.getPrimaryDomainObject(this);
                        // Everything that decides WHERE the bytes live has to happen before analysis:
                        // the analyzer follows pointers, and at the wrong base they point nowhere.
                        List<String> warnings = new ArrayList<>();
                        List<PointerTables.Pointed> pointed = new ArrayList<>();
                        Address start = prepareRawImage(imported, isRawImage(imported), plan, warnings, pointed);
                        List<SeedOutcome> seeds = new ArrayList<>(seedCode(imported, plan.codeSeeds()));
                        decodePointed(imported, pointed);
                        importedFunctionsBeforeAnalysis = definedFunctionCount(imported);
                        List<AnalyzerOutcome> analyzers =
                                ImportPlanSteps.setAnalyzerOptions(imported, plan.analyzerOptions());
                        if (plan.analyze()) {
                            analyzeInTransaction(imported);
                            ImportPlanSteps.requireInEffect(imported, analyzers);
                        }
                        seeds.addAll(seedFunctions(imported, plan.functionSeeds()));
                        seeds.addAll(seedPointedFunctions(imported, pointed));
                        report = new ImportReport(warnings, analyzers, seeds);
                        // After analysis, because what stands there now is what the caller goes on to read.
                        if (start != null) {
                            placed = new PlacedEntry(
                                    start.toString(),
                                    plan.entryPoint() != null && !plan.entryPoint().isBlank(),
                                    imported.getListing().getInstructionAt(start) != null,
                                    imported.getFunctionManager().getFunctionAt(start) != null);
                        }
                        results.save(TaskMonitor.DUMMY);   // persist into the new project
                    } finally {
                        if (imported != null) {
                            imported.release(this);        // drop temp consumer; reopen cleanly below
                        }
                    }

                    project = created;
                    program = openProgramFromProject(created, "", true /* writable */);
                    bindDecompiler(program);
                    transactionsAtOpen = openTransactions(program);
                    opened = true;
                    return new OpenResult(
                            true,
                            program.getName(),
                            program.getLanguageID().getIdAsString(),
                            program.getImageBase().getOffset(),
                            definedFunctionCount(program),
                            "",
                            plan.analyze(),
                            importedFunctionsBeforeAnalysis,
                            compilerSpecOf(program),
                            createdWith(program),
                            placed,
                            isRawImage(program),
                            program.getListing().getNumInstructions(),
                            report,
                            program.getDomainFile().getPathname(),
                            ProcessorDefaults.displacedBy(program, isRawImage(program)),
                            ProcessorDefaults.displacedEntryPoints(program, isRawImage(program)));
                } finally {
                    if (!opened) {
                        try {
                            created.close();
                        } catch (Exception ignore) {
                            // best effort
                        }
                        project = null;
                        program = null;
                    }
                }
            }
        } catch (Exception e) {
            return OpenResult.failure(describe(e));
        }
    }

    @Override
    public SaveResult saveProgram() {
        try {
            synchronized (lock) {
                if (program == null) {
                    return SaveResult.failure("no program open");
                }
                if (project == null) {
                    return SaveResult.failure("nothing to save to: the program was imported transiently; use CreateProject for a persistent project");
                }
                project.save(program);
                return new SaveResult(true, "");
            }
        } catch (Exception e) {
            return SaveResult.failure(describe(e));
        }
    }

    @Override
    public CommentsResult getComments(String address) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return CommentsResult.failure("no program open; call OpenProgram first");
                }
                Address addr = parseAddress(address);
                if (addr == null) {
                    return CommentsResult.failure("bad address: " + address);
                }
                var listing = program.getListing();
                CommentsInfo info = new CommentsInfo(
                        addr.toString(),
                        nz(listing.getComment(CommentType.EOL, addr)),
                        nz(listing.getComment(CommentType.PRE, addr)),
                        nz(listing.getComment(CommentType.POST, addr)),
                        nz(listing.getComment(CommentType.PLATE, addr)),
                        nz(listing.getComment(CommentType.REPEATABLE, addr)));
                return new CommentsResult(true, info, "");
            }
        } catch (Exception e) {
            return CommentsResult.failure(describe(e));
        }
    }

    @Override
    public CommentsPage listComments(String start, String end, int limit) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return CommentsPage.failure("no program open; call OpenProgram first");
                }
                boolean fromLowest = start == null || start.isBlank();
                Address low = fromLowest ? null : parseAddress(start);
                if (low == null && !fromLowest) {
                    return CommentsPage.failure("bad start: " + start);
                }
                boolean toHighest = end == null || end.isBlank();
                Address high = toHighest ? null : parseAddress(end);
                if (high == null && !toHighest) {
                    return CommentsPage.failure("bad end: " + end);
                }
                if (low != null && high != null && low.compareTo(high) > 0) {
                    return CommentsPage.failure("start " + low + " is past end " + high);
                }
                // Clipped a range at a time: one range of an address set stays in one address space, and the bounds
                // order across spaces as the set does.
                AddressSet within = new AddressSet();
                for (AddressRange range : program.getMemory()) {
                    Address from = low != null && low.compareTo(range.getMinAddress()) > 0 ? low : range.getMinAddress();
                    Address to = high != null && high.compareTo(range.getMaxAddress()) < 0 ? high : range.getMaxAddress();
                    if (from.compareTo(to) <= 0) {
                        within.add(from, to);
                    }
                }
                int capped = limit <= 0 ? DEFAULT_LIST_COMMENTS : Math.min(limit, MAX_LIST_COMMENTS);
                var listing = program.getListing();
                AddressIterator addresses = listing.getCommentAddressIterator(within, true);
                List<CommentsInfo> out = new ArrayList<>();
                while (addresses.hasNext()) {
                    Address at = addresses.next();
                    if (out.size() == capped) {
                        return new CommentsPage(true, "", out, at.toString());
                    }
                    out.add(new CommentsInfo(
                            at.toString(),
                            nz(listing.getComment(CommentType.EOL, at)),
                            nz(listing.getComment(CommentType.PRE, at)),
                            nz(listing.getComment(CommentType.POST, at)),
                            nz(listing.getComment(CommentType.PLATE, at)),
                            nz(listing.getComment(CommentType.REPEATABLE, at))));
                }
                return new CommentsPage(true, "", out, "");
            }
        } catch (Exception e) {
            return CommentsPage.failure(describe(e));
        }
    }

    @Override
    public MarkupAckResult setComment(String address, String type, String comment) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return MarkupAckResult.failure("no program open; call OpenProgram first");
                }
                Address addr = parseAddress(address);
                if (addr == null) {
                    return MarkupAckResult.failure("bad address: " + address);
                }
                CommentType ct = parseCommentType(type);
                if (ct == null) {
                    return MarkupAckResult.failure("bad comment type: " + type + " (EOL|PRE|POST|PLATE|REPEATABLE)");
                }
                String previous = nz(program.getListing().getComment(ct, addr));
                mutate("SetComment", () -> {
                    program.getListing().setComment(addr, ct,
                            (comment == null || comment.isEmpty()) ? null : comment);
                    return null;
                });
                return MarkupAckResult.ok(previous);
            }
        } catch (Exception e) {
            return MarkupAckResult.failure(describe(e));
        }
    }

    @Override
    public BookmarksResult getBookmarks(String address) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return BookmarksResult.failure("no program open; call OpenProgram first");
                }
                Address addr = parseAddress(address);
                if (addr == null) {
                    return BookmarksResult.failure("bad address: " + address);
                }
                List<BookmarkInfo> out = new ArrayList<>();
                for (Bookmark b : program.getBookmarkManager().getBookmarks(addr)) {
                    out.add(new BookmarkInfo(b.getAddress().toString(), nz(b.getTypeString()),
                            nz(b.getCategory()), nz(b.getComment())));
                }
                return new BookmarksResult(true, out, "");
            }
        } catch (Exception e) {
            return BookmarksResult.failure(describe(e));
        }
    }

    @Override
    public MarkupAckResult createLabel(String address, String name) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return MarkupAckResult.failure("no program open; call OpenProgram first");
                }
                Address addr = parseAddress(address);
                if (addr == null) {
                    return MarkupAckResult.failure("bad address: " + address);
                }
                if (name == null || name.isBlank()) {
                    return MarkupAckResult.failure("name is required");
                }
                String rejected = screenName(program, name.trim());
                if (rejected != null) {
                    return MarkupAckResult.failure(rejected);
                }
                mutate("GhidraSharp label", () ->
                        program.getSymbolTable().createLabel(addr, name.trim(), SourceType.USER_DEFINED));
                return MarkupAckResult.ok("");
            }
        } catch (Exception e) {
            return MarkupAckResult.failure(describe(e));
        }
    }

    @Override
    public MarkupAckResult setBookmark(String address, String type, String category, String comment) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return MarkupAckResult.failure("no program open; call OpenProgram first");
                }
                Address addr = parseAddress(address);
                if (addr == null) {
                    return MarkupAckResult.failure("bad address: " + address);
                }
                BookmarkManager bm = program.getBookmarkManager();
                String wanted = nz(type).isEmpty() ? "Note" : type;
                // Ghidra keys a bookmark by (address, type, category), so this call replaces only the one
                // matching all three — that is the note being overwritten, and the only one worth reporting.
                Bookmark existing = bm.getBookmark(addr, wanted, nz(category));
                String previous = existing == null ? "" : nz(existing.getComment());
                mutate("SetBookmark", () -> {
                    bm.setBookmark(addr, wanted, nz(category), nz(comment));
                    return null;
                });
                return MarkupAckResult.ok(previous);
            }
        } catch (Exception e) {
            return MarkupAckResult.failure(describe(e));
        }
    }

    @Override
    public InstructionDetailResult instructionDetail(String address) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return InstructionDetailResult.failure("no program open; call OpenProgram first");
                }
                Address addr = parseAddress(address);
                if (addr == null) {
                    return InstructionDetailResult.failure("bad address: " + address);
                }
                Instruction ins = program.getListing().getInstructionAt(addr);
                if (ins == null) {
                    return InstructionDetailResult.failure("no instruction at " + address);
                }

                List<OperandInfo> operands = new ArrayList<>();
                for (int i = 0; i < ins.getNumOperands(); i++) {
                    var register = ins.getRegister(i);
                    var scalar = ins.getScalar(i);
                    operands.add(new OperandInfo(
                            i,
                            ins.getDefaultOperandRepresentation(i),
                            OperandType.toString(ins.getOperandType(i)),
                            register != null ? register.getName() : "",
                            scalar != null,
                            scalar != null ? scalar.getValue() : 0L));
                }

                List<PcodeOpInfo> pcode = new ArrayList<>();
                for (PcodeOp op : ins.getPcode()) {
                    var output = op.getOutput();
                    List<String> inputs = new ArrayList<>();
                    for (var vn : op.getInputs()) {
                        inputs.add(vn.toString());
                    }
                    pcode.add(new PcodeOpInfo(op.getMnemonic(), output != null ? output.toString() : "", inputs));
                }

                byte[] bytes;
                try {
                    bytes = ins.getBytes();
                } catch (Exception e) {
                    bytes = new byte[0];
                }

                InstructionDetailInfo info = new InstructionDetailInfo(
                        ins.getAddress().toString(), ins.getMnemonicString(), ins.toString(),
                        bytes, ins.getLength(), operands, pcode);
                return new InstructionDetailResult(true, info, "");
            }
        } catch (Exception e) {
            return InstructionDetailResult.failure(describe(e));
        }
    }

    private static CommentType parseCommentType(String type) {
        if (type == null) {
            return null;
        }
        try {
            return CommentType.valueOf(type.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String nz(String s) {
        return s == null ? "" : s;
    }

    // --- open helpers -------------------------------------------------------

    private void openFromProject(String projectPath, String desiredProgram, String sha256, boolean writable) throws Exception {
        ProjectPlace place = locateProject(projectPath);
        project = GhidraProject.openProject(place.directory(), place.name(), false);
        program = sha256 == null
                ? openProgramFromProject(project, desiredProgram, writable)
                : openProgramRecording(project, sha256, writable);
    }

    // Read only after openProject has taken the lock, so a project another process holds is refused before any program
    // in it is read (B33).
    private Program openProgramRecording(GhidraProject project, String sha256, boolean writable) throws Exception {
        List<ProjectProgram> programs = programsIn(project.getRootFolder());
        List<ProjectProgram> recording = programs.stream().filter(p -> p.sha256().equalsIgnoreCase(sha256)).toList();
        if (recording.size() != 1) {
            String listed = programs.stream()
                    .map(p -> p.path() + " (" + (p.sha256().isEmpty() ? "no SHA-256 recorded" : p.sha256()) + ")")
                    .collect(Collectors.joining(", "));
            throw new IllegalArgumentException(
                    (recording.isEmpty() ? "no program in the project records" : recording.size() + " programs in the project record")
                    + " SHA-256 " + sha256 + "; it holds " + programs.size() + (programs.isEmpty() ? "" : ": " + listed));
        }
        DomainFile file = project.getProjectData().getFile(recording.get(0).path());
        return project.openProgram(file.getParent().getPathname(), file.getName(), !writable /* readOnly */);
    }

    /** Where a project is: the folder holding its {@code .gpr}, and the name before that suffix. */
    private record ProjectPlace(String directory, String name) {
    }

    private static ProjectPlace locateProject(String projectPath) {
        Path path = Path.of(projectPath);
        String fileName = path.getFileName().toString();
        if (fileName.endsWith(".gpr") || fileName.endsWith(".rep")) {
            return new ProjectPlace(path.getParent().toString(), fileName.substring(0, fileName.length() - 4));
        }
        if (Files.isDirectory(path)) {
            File gpr = findProjectFile(path.toFile());
            if (gpr == null) {
                throw new IllegalArgumentException("no .gpr project found under " + projectPath);
            }
            return new ProjectPlace(gpr.getParent(), gpr.getName().substring(0, gpr.getName().length() - 4));
        }
        throw new IllegalArgumentException("project_path is not a .gpr/.rep or a directory: " + projectPath);
    }

    private static File findProjectFile(File dir) {
        File[] matches = dir.listFiles((d, n) -> n.endsWith(".gpr"));
        return (matches != null && matches.length > 0) ? matches[0] : null;
    }

    private Program openProgramFromProject(GhidraProject project, String desiredProgram, boolean writable) throws Exception {
        // No name holds a '/', so one that starts with it is a path, and the only way to a program in a folder.
        if (desiredProgram != null && desiredProgram.startsWith("/")) {
            DomainFile file = project.getProjectData().getFile(desiredProgram);
            if (file == null || !PROGRAM_CONTENT_TYPE.equals(file.getContentType())) {
                throw new IllegalArgumentException(
                        "no program at '" + desiredProgram + "' in the project; ListProjectPrograms names what it holds");
            }
            return project.openProgram(file.getParent().getPathname(), file.getName(), !writable /* readOnly */);
        }
        DomainFolder root = project.getRootFolder();
        DomainFile chosen = null;
        for (DomainFile df : root.getFiles()) {
            if (!PROGRAM_CONTENT_TYPE.equals(df.getContentType())) {
                continue;
            }
            if (desiredProgram != null && !desiredProgram.isBlank() && df.getName().equals(desiredProgram)) {
                chosen = df;
                break;
            }
            if (chosen == null) {
                chosen = df; // first program as fallback
            }
        }
        if (chosen == null) {
            throw new IllegalStateException("no Program found in project root folder");
        }
        // Asking for a specific program and silently getting a different one is the worst outcome
        // here: the caller keys on success and then analyzes the wrong binary.
        if (desiredProgram != null && !desiredProgram.isBlank() && !chosen.getName().equals(desiredProgram)) {
            throw new IllegalArgumentException(
                    "no program named '" + desiredProgram + "' in the project (found '" + chosen.getName() + "')");
        }
        return project.openProgram(root.getPathname(), chosen.getName(), !writable /* readOnly */);
    }

    private void importBinary(File file, String languageId, boolean analyze) throws Exception {
        // Modern, non-deprecated import (GhidraProject.importProgram is forRemoval).
        // The program is loaded into memory with this engine as its consumer and
        // released in closeCurrent(); no scratch project is created.
        try (LoadResults<Program> results = loaderFor(file, languageId).load()) {
            program = results.getPrimaryDomainObject(this);
        }
        importedFunctionsBeforeAnalysis = definedFunctionCount(program);
        if (analyze) {
            analyzeInTransaction(program);
        }
    }

    /**
     * What "functions" means in every list, count and sweep (D36). Not {@code getFunctionCount()}, which
     * also counts each imported function, and not {@code getFunctions(true)} alone, which also walks the
     * placeholder a loader can make for one.
     */
    private static Iterable<Function> definedFunctions(Program p) {
        return () -> StreamSupport.stream(p.getFunctionManager().getFunctions(true).spliterator(), false)
                .filter(fn -> !isImportPlaceholder(p, fn))
                .iterator();
    }

    private static int definedFunctionCount(Program p) {
        int count = 0;
        for (Function ignored : definedFunctions(p)) {
            count++;
        }
        return count;
    }

    /**
     * An import over again: an ELF loader gives each one a one-byte thunk in a block holding no bytes.
     * All three conditions, because a PLT stub is a thunk of an import with code to read, and a function
     * someone defined at an address the image does not cover is theirs.
     */
    private static boolean isImportPlaceholder(Program p, Function fn) {
        if (!fn.isThunk() || !fn.getThunkedFunction(true).isExternal()) {
            return false;
        }
        MemoryBlock block = p.getMemory().getBlock(fn.getEntryPoint());
        return block != null && !block.isInitialized();
    }

    /**
     * The function an edge names: the import itself rather than its placeholder, which no list has, so
     * that a walk can start from the address imports gives for it.
     */
    private static Function edgeEnd(Program p, Function fn) {
        return isImportPlaceholder(p, fn) ? fn.getThunkedFunction(true) : fn;
    }

    private static List<BodyRange> bodyRanges(Function fn) {
        List<BodyRange> ranges = new ArrayList<>(1);
        for (AddressRange range : fn.getBody().getAddressRanges()) {
            ranges.add(new BodyRange(range.getMinAddress().toString(), range.getMaxAddress().toString()));
        }
        return ranges;
    }

    /** What a thunk forwards to, one hop on; null if it is not a thunk. */
    private static Function thunkTarget(Program p, Function fn) {
        return fn.isThunk() ? edgeEnd(p, fn.getThunkedFunction(false)) : null;
    }

    private static ProgramLoader.Builder loaderFor(File file, String languageId) {
        ProgramLoader.Builder builder = ProgramLoader.builder().source(file);
        if (languageId != null && !languageId.isBlank()) {
            builder.language(languageId);
        }
        return builder;
    }

    /**
     * Give a headerless image what its container never stated: where it runs, how its memory is laid out and
     * where its code starts. Nothing here applies to a binary whose loader knew them.
     *
     * <p>Order is the point. Rebasing after analysis would leave every reference resolved against the
     * old placement, and analyzing before there is a single disassembled instruction finds nothing to
     * follow. So a raw import is decoded at its stated entry, or at its base when none is stated, and
     * analysis starts from the function made there.
     */
    private static Address prepareRawImage(
            Program p, boolean raw, ImportPlan plan, List<String> warnings, List<PointerTables.Pointed> pointed)
            throws Exception {
        String baseAddress = plan.baseAddress();
        String entryPoint = plan.entryPoint();
        String base = baseAddress == null ? "" : baseAddress.trim();
        String entry = entryPoint == null ? "" : entryPoint.trim();
        if (base.isEmpty() && entry.isEmpty() && !raw && plan.memoryPlan().isEmpty() && plan.pointerTables().isEmpty()
                && plan.context().isEmpty()) {
            return null;
        }

        int tx = p.startTransaction("Place raw image");
        try {
            if (!base.isEmpty()) {
                Address at = parseAddressIn(p, base);
                if (at == null) {
                    throw new IllegalArgumentException("bad base_address: " + baseAddress);
                }
                // A container's loader placed everything in one layout, which moves as one. A raw image is the file's
                // bytes alone, and what else is in the program is the processor's, at the processor's addresses.
                if (raw) {
                    ProcessorDefaults.rebaseRawImage(p, at, warnings);
                } else {
                    p.setImageBase(at, true);
                }
            }
            if (raw) {
                // A raw block arrives without the execute permission, and a non-executable block is
                // one more reason the analyzer declines to look for code. A raw image is code; a block the
                // processor's definition added, such as registers, is not the image.
                for (ghidra.program.model.mem.MemoryBlock b : p.getMemory().getBlocks()) {
                    if (holdsFileBytes(b)) {
                        b.setExecute(true);
                    }
                }
            }
            // After the execute bit, so that a range can take it back, and before the entry, which decodes under it.
            ImportPlanSteps.applyMemoryPlan(p, plan.memoryPlan(), warnings);
            // Over the memory the plan left, and before the first instruction: Ghidra refuses a context change where one
            // stands, and the entry, the seeds and analysis all decode under what is set here.
            StatedContext.of(p.getLanguage(), plan.context(), text -> parseAddressIn(p, text)).applyTo(p);
            // Read through the plan's ranges, and before the entry, which may be one of the places they lead to.
            pointed.addAll(PointerTables.read(p, plan.pointerTables()));
            // For a raw import the base IS the natural start; a caller whose image opens with a vector
            // table rather than code says so with an explicit entry_point.
            Address start = entry.isEmpty()
                    ? (raw ? p.getImageBase() : null)
                    : parseAddressIn(p, entry);
            if (!entry.isEmpty() && start == null) {
                throw new IllegalArgumentException("bad entry_point: " + entryPoint);
            }
            if (start != null) {
                // Only the listing knows: applyTo returns true with nothing decoded, even off the map. A stated
                // entry that holds no instruction is a wrong fact. A defaulted one is a guess the reply reports,
                // so that a first look at an image of unknown layout stays possible.
                new DisassembleCommand(start, null, true).applyTo(p, TaskMonitor.DUMMY);
                boolean decoded = p.getListing().getInstructionAt(start) != null;
                if (!entry.isEmpty() && !decoded) {
                    throw new IllegalArgumentException("entry_point " + entryPoint + ": no instruction decodes there");
                }
                // Not on nothing: the command makes a function with no instruction at it, which then lists as code.
                if (decoded) {
                    new CreateFunctionCmd(start).applyTo(p, TaskMonitor.DUMMY);
                }
                if (!entry.isEmpty()) {
                    p.getSymbolTable().addExternalEntryPoint(start);
                }
            }
            return start;
        } finally {
            p.endTransaction(tx, true);
        }
    }

    // By the loader that ran, not by whether a language was stated: naming one does not stop an ELF's loader from running.
    private static boolean isRawImage(Program p) {
        return BinaryLoader.BINARY_NAME.equals(p.getExecutableFormat());
    }

    static boolean holdsFileBytes(MemoryBlock block) {
        return block.getSourceInfos().stream().anyMatch(info -> info.getFileBytes().isPresent());
    }

    private static String compilerSpecOf(Program p) {
        return p.getCompilerSpec().getCompilerSpecID().getIdAsString();
    }

    // parseAddress works off the current program; this one takes the program explicitly, because it
    // runs during an import, before the field is set.
    static Address parseAddressIn(Program p, String address) {
        String s = address.trim();
        try {
            Address a = p.getAddressFactory().getAddress(s);
            if (a != null) {
                return a;
            }
        } catch (Exception ignore) {
            // fall through to the bare-hex path
        }
        String hex = s.toLowerCase(Locale.ROOT).startsWith("0x") ? s.substring(2) : s;
        try {
            return p.getAddressFactory().getDefaultAddressSpace().getAddress(Long.parseUnsignedLong(hex, 16));
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private record LocatedSeed(String stated, Address at, String name) {
    }

    // Highest first, so that a body being computed stops at the entry above it instead of running through what the
    // next seed is about to claim.
    private static List<LocatedSeed> highestFirst(Program p, String kind, List<FunctionSeed> seeds, List<SeedOutcome> rows) {
        List<LocatedSeed> located = new ArrayList<>();
        for (FunctionSeed seed : seeds) {
            Address at = parseAddressIn(p, seed.address());
            if (at == null) {
                rows.add(SeedOutcome.failed(kind, seed.address(), "bad_address", "not an address: " + seed.address()));
            } else {
                located.add(new LocatedSeed(seed.address(), at, seed.name() == null ? "" : seed.name().trim()));
            }
        }
        located.sort(Comparator.comparing(LocatedSeed::at).reversed());
        return located;
    }

    private static List<SeedOutcome> seedCode(Program p, List<String> addresses) {
        List<SeedOutcome> rows = new ArrayList<>();
        int tx = p.startTransaction("Seed code");
        try {
            List<FunctionSeed> unnamed = addresses.stream().map(address -> new FunctionSeed(address, "")).toList();
            for (LocatedSeed seed : highestFirst(p, "code", unnamed, rows)) {
                rows.add(seedCodeAt(p, seed));
            }
        } finally {
            p.endTransaction(tx, true);
        }
        return rows;
    }

    private static SeedOutcome seedCodeAt(Program p, LocatedSeed seed) {
        DefineFunctionResult refused = refusalAt(p, seed.at());
        if (refused != null && !ALREADY_A_FUNCTION.equals(refused.refusal())) {
            return SeedOutcome.failed("code", seed.stated(), refused.refusal(), refused.reason());
        }
        if (p.getListing().getInstructionAt(seed.at()) != null) {
            return new SeedOutcome("code", seed.stated(), "existing", "", "", "", "", "");
        }
        new DisassembleCommand(seed.at(), null, true).applyTo(p, TaskMonitor.DUMMY);
        return p.getListing().getInstructionAt(seed.at()) != null
                ? new SeedOutcome("code", seed.stated(), "decoded", "", "", "", "", "")
                : SeedOutcome.failed("code", seed.stated(), "undecodable", "no instruction stands there after decoding");
    }

    // Before analysis, as a code seed is, so that analysis follows on from each place a pointer leads to.
    private static void decodePointed(Program p, List<PointerTables.Pointed> pointed) {
        if (pointed.isEmpty()) {
            return;
        }
        int tx = p.startTransaction("Decode pointed code");
        try {
            for (PointerTables.Pointed at : pointed) {
                if (at.target() != null && p.getListing().getInstructionAt(at.target()) == null
                        && refusalAt(p, at.target()) == null) {
                    new DisassembleCommand(at.target(), null, true).applyTo(p, TaskMonitor.DUMMY);
                }
            }
        } finally {
            p.endTransaction(tx, true);
        }
    }

    // After analysis and the stated function seeds, highest first as they are. One row for each pointer, where it is.
    private static List<SeedOutcome> seedPointedFunctions(Program p, List<PointerTables.Pointed> pointed) {
        List<SeedOutcome> rows = new ArrayList<>();
        if (pointed.isEmpty()) {
            return rows;
        }
        List<PointerTables.Pointed> leading = new ArrayList<>();
        for (PointerTables.Pointed at : pointed) {
            if (at.target() == null) {
                rows.add(SeedOutcome.failed("pointer", at.slot(), at.reason(), at.detail()));
            } else {
                leading.add(at);
            }
        }
        leading.sort(Comparator.comparing(PointerTables.Pointed::target).reversed());
        int tx = p.startTransaction("Seed pointed functions");
        try {
            for (PointerTables.Pointed at : leading) {
                String target = at.target().toString();
                SeedOutcome row = seedFunctionAt(p, new LocatedSeed(target, at.target(), ""));
                rows.add(row.ofPointer(at.slot(), target, !"failed".equals(row.outcome()) && underTheLowBitSet(p, at.target())));
            }
        } finally {
            p.endTransaction(tx, true);
        }
        return rows;
    }

    private static List<SeedOutcome> seedFunctions(Program p, List<FunctionSeed> seeds) {
        List<SeedOutcome> rows = new ArrayList<>();
        int tx = p.startTransaction("Seed functions");
        try {
            for (LocatedSeed seed : highestFirst(p, "function", seeds, rows)) {
                rows.add(seedFunctionAt(p, seed));
            }
        } finally {
            p.endTransaction(tx, true);
        }
        return rows;
    }

    private static SeedOutcome seedFunctionAt(Program p, LocatedSeed seed) {
        String badName = seed.name().isEmpty() ? null : screenName(p, seed.name());
        if (badName != null) {
            return SeedOutcome.failed("function", seed.stated(), "name_refused", badName);
        }
        DefineFunctionResult refused = refusalAt(p, seed.at());
        if (refused != null) {
            return ALREADY_A_FUNCTION.equals(refused.refusal())
                    ? nameFoundFunction(p.getFunctionManager().getFunctionAt(seed.at()), seed)
                    : SeedOutcome.failed("function", seed.stated(), refused.refusal(), refused.reason());
        }
        DefineFunctionResult made = defineAt(p, seed.at(), seed.name());
        if (!made.success()) {
            return SeedOutcome.failed("function", seed.stated(), "undecodable", made.error());
        }
        if (!made.refusal().isEmpty()) {
            return SeedOutcome.failed("function", seed.stated(), made.refusal(), made.reason());
        }
        String name = made.name();
        String reason = "";
        String detail = "";
        // Ghidra makes a stub without the name it is given, and takes one once the stub stands. Where it refuses that one the
        // function stands all the same, with what was made with it, so the row is of a function made (B76).
        if (!seed.name().isEmpty() && !seed.name().equals(name)) {
            SeedOutcome named = nameFoundFunction(p.getFunctionManager().getFunctionAt(seed.at()), seed);
            if ("failed".equals(named.outcome())) {
                reason = named.reason();
                detail = "The function was made, but the name " + seed.name() + " was refused (" + named.detail() + "): it is called "
                        + name + ".";
            } else {
                name = named.name();
            }
        }
        return new SeedOutcome(
                "function", seed.stated(), "created", reason, detail, name, made.carvedFrom(), "", "", false, made.alsoMade());
    }

    // A name in the seed file is the caller's word on what this function is called, whoever found the function.
    private static SeedOutcome nameFoundFunction(Function found, LocatedSeed seed) {
        String before = found.getName();
        if (seed.name().isEmpty()) {
            return new SeedOutcome("function", seed.stated(), "existing", "", "", before, "", "");
        }
        boolean placeholder = found.getSymbol().getSource() == SourceType.DEFAULT;
        try {
            found.setName(seed.name(), SourceType.USER_DEFINED);
            // A rename to the name it has leaves the source alone, and a name a caller stated is one later analysis must
            // not take back. A stub that reads the name as its target's stores none, and Ghidra refuses it a source (B76).
            if (found.getSymbol().getSource() != SourceType.DEFAULT) {
                found.getSymbol().setSource(SourceType.USER_DEFINED);
            }
        } catch (ghidra.util.exception.DuplicateNameException | ghidra.util.exception.InvalidInputException
                | IllegalArgumentException e) {
            return SeedOutcome.failed("function", seed.stated(), "name_refused", e.getMessage());
        }
        return before.equals(seed.name())
                ? new SeedOutcome("function", seed.stated(), "existing", "", "", before, "", "")
                : new SeedOutcome("function", seed.stated(), "named", "", "", seed.name(), "", placeholder ? "" : before);
    }

    private static void analyzeInTransaction(Program p) {
        // A freshly loaded program needs an open transaction for analyzers to write into it.
        // This one IS top-level (the program comes from the loader, not GhidraProject.openProgram),
        // so aborting a failed analysis discards only the analysis — see mutate() for why the
        // markup transactions must never abort.
        int tx = p.startTransaction("Analysis");
        boolean ok = false;
        try {
            GhidraProject.analyze(p);
            ok = true;
        } finally {
            p.endTransaction(tx, ok);
        }
    }

    /** A markup mutation; may throw, which is reported to the caller as a per-call failure. */
    @FunctionalInterface
    private interface Mutation<T> {
        T apply() throws Exception;
    }

    /**
     * Runs one markup mutation inside a transaction that is <b>always</b> ended as committed.
     *
     * <p>Ending with {@code commit=false} would be catastrophic here, not merely wasteful. A
     * writable program opened through {@link GhidraProject} carries an outer "Batch Processing"
     * transaction held open for the program's whole lifetime, so every transaction below is a
     * nested entry — and aborting one entry marks the <em>whole</em> transaction ABORTED
     * ({@code DomainObjectDBTransaction.endEntry}). Nothing ever resets that, so the next
     * SaveProgram rolls back everything since the last save and then persists the wiped state,
     * reporting success at every step. One routine failure — a type applied over existing code,
     * a duplicate name — would silently discard a whole session's renames and comments.
     *
     * <p>So a failed mutation keeps whatever it managed to apply, which for these single-step
     * edits is nothing or all of it. Ghidra's own GhidraScript ends its transaction the same way.
     * What takes edits back is the end of a pass, which ends the outer transaction itself ({@link #endPass}).
     */
    private <T> T mutate(String description, Mutation<T> body) throws Exception {
        int tx = program.startTransaction(description);
        try {
            return body.apply();
        } finally {
            program.endTransaction(tx, true);
        }
    }

    private static int openTransactions(Program program) {
        TransactionInfo current = program.getCurrentTransactionInfo();
        return current == null ? 0 : current.getOpenSubTransactions().size();
    }

    @Override
    public AckResult beginPass() {
        try {
            synchronized (lock) {
                if (program == null) {
                    return AckResult.failure("no program open; call OpenProgram first");
                }
                // One more than at the open is nobody's to end: with it neither a check point commits nor an abort takes back.
                if (openTransactions(program) > transactionsAtOpen) {
                    return AckResult.failure("the program holds a transaction that was started and never ended, as a script can leave"
                            + " one, so what a pass writes could not be taken back. A save fails for it too: a new server, on the"
                            + " program as it was saved last, is free of it");
                }
                // The one GhidraProject holds on a program it opened writable. The check point ends it as committed, so what
                // stood unsaved before the pass is behind the point a roll back returns to (B78).
                if (transactionsAtOpen > 0) {
                    project.checkPoint(program);
                } else {
                    passTransaction = program.startTransaction("GhidraSharp pass");
                }
                return AckResult.ok();
            }
        } catch (Exception e) {
            return AckResult.failure(describe(e));
        }
    }

    @Override
    public AckResult endPass(boolean keep) {
        try {
            synchronized (lock) {
                // Heard while what the events name still stands: a listener told afterwards of a function rolled back throws.
                program.flushEvents();
                if (passTransaction != NO_TRANSACTION) {
                    int own = passTransaction;
                    passTransaction = NO_TRANSACTION;
                    program.endTransaction(own, keep);
                } else if (keep) {
                    project.checkPoint(program);
                } else {
                    project.rollback(program);
                }
                return AckResult.ok();
            }
        } catch (Exception e) {
            return AckResult.failure(describe(e));
        }
    }

    @Override
    public FunctionDetailResult getFunction(String address, String name, boolean includeCallers) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return FunctionDetailResult.failure("no program open; call OpenProgram first");
                }
                Function fn = resolveFunction(address, name);
                if (fn == null) {
                    String which = (address != null && !address.isBlank()) ? "address " + address : "name " + name;
                    return FunctionDetailResult.failure("no function found at " + which);
                }

                List<VariableInfo> parameters = new ArrayList<>();
                for (Parameter p : fn.getParameters()) {
                    parameters.add(toVariable(p));
                }
                List<VariableInfo> locals = new ArrayList<>();
                for (Variable v : fn.getLocalVariables()) {
                    locals.add(toVariable(v));
                }
                List<String> callers = List.of();
                if (includeCallers) {
                    callers = new ArrayList<>();
                    for (Function caller : fn.getCallingFunctions(TaskMonitor.DUMMY)) {
                        callers.add(caller.getName());
                    }
                }

                FunctionDetailInfo info = new FunctionDetailInfo(
                        fn.getName(),
                        fn.getEntryPoint().toString(),
                        fn.getPrototypeString(true, false),
                        fn.getReturnType() != null ? fn.getReturnType().getDisplayName() : "",
                        fn.getCallingConventionName(),
                        fn.hasNoReturn(),
                        fn.hasVarArgs(),
                        fn.isInline(),
                        fn.getBody().getNumAddresses(),
                        parameters,
                        locals,
                        callers,
                        fn.isThunk() ? thunkTarget(program, fn).getEntryPoint().toString() : "");
                return new FunctionDetailResult(true, info, "");
            }
        } catch (AmbiguousNameException e) {
            return FunctionDetailResult.ambiguous(e.getMessage(), e.entries());
        } catch (Exception e) {
            return FunctionDetailResult.failure(describe(e));
        }
    }

    private static VariableInfo toVariable(Variable v) {
        return new VariableInfo(
                v.getName(),
                v.getDataType() != null ? v.getDataType().getDisplayName() : "",
                String.valueOf(v.getVariableStorage()));
    }

    @Override
    public DataResult dataAt(String address, String dataType) {
        try {
            synchronized (lock) {
                if (dataType != null && !dataType.isEmpty()) {
                    return readDataAs(address, dataType);
                }
                if (program == null) {
                    return DataResult.failure("no program open; call OpenProgram first");
                }
                Address addr = parseAddress(address);
                if (addr == null) {
                    return DataResult.failure("bad address: " + address);
                }
                Data data = program.getListing().getDataAt(addr);
                if (data == null) {
                    return new DataResult(true, new DataItemInfo(addr.toString(), "", 0, "", false, "", false), "");
                }
                return new DataResult(true, toDataItem(data), "");
            }
        } catch (Exception e) {
            return DataResult.failure(describe(e));
        }
    }

    @Override
    public DataItemsPage listDataItems(String start, String end, String dataType, int limit) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return DataItemsPage.failure("no program open; call OpenProgram first");
                }
                Address low = parseAddress(start);
                if (low == null) {
                    return DataItemsPage.failure("bad start: " + start);
                }
                Address high = parseAddress(end);
                if (high == null) {
                    return DataItemsPage.failure("bad end: " + end);
                }
                if (!low.getAddressSpace().equals(high.getAddressSpace())) {
                    return DataItemsPage.failure("start " + low + " and end " + high + " are in different address spaces");
                }
                if (low.compareTo(high) > 0) {
                    return DataItemsPage.failure("start " + low + " is past end " + high);
                }
                int capped = limit <= 0 ? DEFAULT_LIST_DATA : Math.min(limit, MAX_LIST_DATA);
                List<DataItemInfo> out = new ArrayList<>();
                if (dataType == null || dataType.isEmpty()) {
                    DataIterator defined = program.getListing().getDefinedData(new AddressSet(low, high), true);
                    while (defined.hasNext()) {
                        Data data = defined.next();
                        // The iterator also yields an item that starts below the range and runs into it.
                        if (data.getAddress().compareTo(low) < 0) {
                            continue;
                        }
                        if (out.size() == capped) {
                            return new DataItemsPage(true, "", out, data.getAddress().toString());
                        }
                        out.add(toDataItem(data));
                    }
                    return new DataItemsPage(true, "", out, "");
                }
                Address at = low;
                while (at.compareTo(high) <= 0) {
                    DataResult read = readDataAs(at.toString(), dataType);
                    if (!read.success()) {
                        // Past the first item, a refusal ends the page there, and asking from there says why.
                        return out.isEmpty() ? DataItemsPage.failure(read.error()) : new DataItemsPage(true, "", out, at.toString());
                    }
                    long length = read.data().length();
                    if (high.subtract(at) < length - 1) {
                        break;
                    }
                    if (out.size() == capped) {
                        return new DataItemsPage(true, "", out, at.toString());
                    }
                    out.add(read.data());
                    if (high.subtract(at) == length - 1) {
                        break;
                    }
                    at = at.add(length);
                }
                return new DataItemsPage(true, "", out, "");
            }
        } catch (Exception e) {
            return DataItemsPage.failure(describe(e));
        }
    }

    @Override
    public DataTypesResult listDataTypes(String nameContains) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return DataTypesResult.failure("no program open; call OpenProgram first");
                }
                String filter = (nameContains == null) ? "" : nameContains.toLowerCase(Locale.ROOT);
                List<DataTypeSummary> out = new ArrayList<>();
                Iterator<DataType> it = program.getDataTypeManager().getAllDataTypes();
                while (it.hasNext()) {
                    DataType dt = it.next();
                    if (!filter.isEmpty() && !dt.getName().toLowerCase(Locale.ROOT).contains(filter)) {
                        continue;
                    }
                    out.add(new DataTypeSummary(dt.getName(), dt.getDisplayName(), dt.getPathName(),
                            kindOf(dt), dt.getLength()));
                }
                return new DataTypesResult(true, out, "");
            }
        } catch (Exception e) {
            return DataTypesResult.failure(describe(e));
        }
    }

    @Override
    public LanguagesResult listLanguages(String nameContains, boolean compareVariants) {
        try {
            synchronized (lock) {
                ensureInitialized(); // language definitions come from the Ghidra app, not a program
                String filter = (nameContains == null) ? "" : nameContains.toLowerCase(Locale.ROOT);
                List<LanguageInfo> out = new ArrayList<>();
                LanguageService ls = DefaultLanguageService.getLanguageService();
                for (LanguageDescription ld : ls.getLanguageDescriptions(false)) {
                    String id = ld.getLanguageID().getIdAsString();
                    String processor = ld.getProcessor().toString();
                    String endian = ld.getEndian().toString();
                    String variant = ld.getVariant();
                    String description = (ld.getDescription() == null) ? "" : ld.getDescription();
                    if (!filter.isEmpty()
                            && !id.toLowerCase(Locale.ROOT).contains(filter)
                            && !processor.toLowerCase(Locale.ROOT).contains(filter)
                            && !description.toLowerCase(Locale.ROOT).contains(filter)) {
                        continue;
                    }
                    out.add(new LanguageInfo(id, processor, endian, ld.getSize(), variant, description,
                            compareVariants ? VariantDecoding.gaps(ld) : List.of()));
                }
                return new LanguagesResult(true, out, "");
            }
        } catch (Exception e) {
            return LanguagesResult.failure(describe(e));
        }
    }

    @Override
    public MemoryBlocksResult listMemoryBlocks() {
        try {
            synchronized (lock) {
                if (program == null) {
                    return MemoryBlocksResult.failure("no program open; call OpenProgram first");
                }
                List<MemoryBlockInfo> out = new ArrayList<>();
                for (ghidra.program.model.mem.MemoryBlock b : program.getMemory().getBlocks()) {
                    out.add(new MemoryBlockInfo(
                            b.getName(),
                            b.getStart().toString(),
                            b.getEnd().toString(),
                            b.getSize(),
                            b.isInitialized(),
                            b.isRead(),
                            b.isWrite(),
                            b.isExecute(),
                            holdsFileBytes(b),
                            b.isLoaded(),
                            b.isOverlay(),
                            b.isVolatile()));
                }
                return new MemoryBlocksResult(true, out, "");
            }
        } catch (Exception e) {
            return MemoryBlocksResult.failure(describe(e));
        }
    }

    @Override
    public FindStringsResult findStrings(String substring, int limit) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return FindStringsResult.failure("no program open; call OpenProgram first");
                }
                String filter = (substring == null) ? "" : substring.toLowerCase(Locale.ROOT);
                int cap = (limit > 0) ? limit : 200;
                ReferenceManager refMgr = program.getReferenceManager();
                List<FoundStringInfo> out = new ArrayList<>();
                boolean truncated = false;
                Memory memory = program.getMemory();
                long searched = 0;
                // By start rather than by block object, which Ghidra does not promise to hand out once per block.
                HashSet<Address> blocksWithStrings = new HashSet<>();
                // Iterate the program's DEFINED strings and match on the actual decoded text
                // (not the sanitized s_/u_ label), so multi-word / renamed / imported strings are found.
                for (Data data : DefinedDataIterator.byDataInstance(program, StringDataInstance::isString)) {
                    searched++;
                    MemoryBlock holding = memory.getBlock(data.getAddress());
                    if (holding != null) {
                        blocksWithStrings.add(holding.getStart());
                    }
                    StringDataInstance sdi = StringDataInstance.getStringDataInstance(data);
                    String text = sdi.getStringValue();
                    if (text == null) {
                        continue;
                    }
                    if (!filter.isEmpty() && !text.toLowerCase(Locale.ROOT).contains(filter)) {
                        continue;
                    }
                    // After the filter, so it means another match exists, not another string. Said rather than
                    // just stopping: "exactly cap matches" and "capped" are different answers, and a survey
                    // that cannot tell them apart misses strings.
                    if (out.size() >= cap) {
                        truncated = true;
                        break;
                    }
                    boolean unicode = data.getDataType().getName().toLowerCase(Locale.ROOT).contains("unicode");
                    LinkedHashSet<String> xrefs = new LinkedHashSet<>();
                    for (Reference ref : refMgr.getReferencesTo(data.getAddress())) {
                        xrefs.add(ref.getFromAddress().toString());
                    }
                    out.add(new FoundStringInfo(
                            data.getAddress().toString(), text, unicode, new ArrayList<>(xrefs),
                            sdi.getCharsetName(), data.getLength()));
                }
                // Only the blocks findBytes walks, since the list points there: the defined strings were read in a
                // block that is not loaded too, but its raw bytes are searched by neither. Unknown past a stop, so a
                // truncated search names none.
                List<BlockExtent> withoutStrings = new ArrayList<>();
                if (!truncated) {
                    for (MemoryBlock block : memory.getBlocks()) {
                        boolean walkedByFindBytes = !block.isMapped() && block.isInitialized() && block.isLoaded();
                        if (walkedByFindBytes && !blocksWithStrings.contains(block.getStart())) {
                            withoutStrings.add(new BlockExtent(block.getName(), block.getStart().toString(), block.getSize()));
                        }
                    }
                }
                return new FindStringsResult(true, out, "", truncated, searched, withoutStrings);
            }
        } catch (Exception e) {
            return FindStringsResult.failure(describe(e));
        }
    }

    @Override
    public ImportsResult listImports(String libraryFilter) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return ImportsResult.failure("no program open; call OpenProgram first");
                }
                String filter = (libraryFilter == null) ? "" : libraryFilter.toLowerCase(Locale.ROOT);
                ExternalManager em = program.getExternalManager();
                List<ImportInfo> out = new ArrayList<>();
                for (String library : em.getExternalLibraryNames()) {
                    if (!filter.isEmpty() && !library.toLowerCase(Locale.ROOT).contains(filter)) {
                        continue;
                    }
                    collectImports(em.getExternalLibrary(library), "", out);
                }
                return new ImportsResult(true, out, "");
            }
        } catch (Exception e) {
            return ImportsResult.failure(describe(e));
        }
    }

    /**
     * Not {@code getExternalLocations(library)}: that is the library's direct children, and demangling
     * moves a C++ import into namespaces under it (D35). The name carries those namespaces, because
     * the last word alone is shared as soon as two of them use it.
     */
    private void collectImports(Namespace parent, String prefix, List<ImportInfo> out) {
        ExternalManager em = program.getExternalManager();
        for (Symbol child : program.getSymbolTable().getChildren(parent.getSymbol())) {
            ExternalLocation loc = em.getExternalLocation(child);
            if (loc != null) {
                Address external = loc.getExternalSpaceAddress();  // placeholder, always present
                Address resolved = loc.getAddress();               // of a PE that is not bound, what the file has in the slot; may be null
                Address slot = external != null ? slotOfImport(external) : null;
                out.add(new ImportInfo(
                        prefix + nz(loc.getLabel()),
                        nz(loc.getLibraryName()),
                        external != null ? external.toString() : "",
                        resolved != null ? resolved.toString() : "",
                        loc.isFunction(),
                        nz(loc.getOriginalImportedName()),
                        out.size(),
                        slot != null ? slot.toString() : ""));
            } else if (child.getObject() instanceof Namespace nested) {
                collectImports(nested, prefix + child.getName() + Namespace.DELIMITER, out);
            }
        }
    }

    // The loader refers from each slot it fills to the import by a data reference, and code that reaches the import
    // refers to it from an instruction (B74).
    private Address slotOfImport(Address external) {
        Address lowest = null;
        for (Reference ref : program.getReferenceManager().getReferencesTo(external)) {
            Address from = ref.getFromAddress();
            if (ref.getReferenceType() == RefType.DATA && from.isMemoryAddress() && !inInstruction(from)
                    && (lowest == null || from.compareTo(lowest) < 0)) {
                lowest = from;
            }
        }
        return lowest;
    }

    // The unit at the address first: Ghidra has it in its cache, and the search for an instruction that contains the
    // address, which only an address inside a unit needs, took most of the time of a walk over the imports.
    private boolean inInstruction(Address address) {
        CodeUnit unit = program.getListing().getCodeUnitAt(address);
        return unit != null ? unit instanceof Instruction : program.getListing().getInstructionContaining(address) != null;
    }

    @Override
    public ExportsResult listExports() {
        try {
            synchronized (lock) {
                if (program == null) {
                    return ExportsResult.failure("no program open; call OpenProgram first");
                }
                SymbolTable symbols = program.getSymbolTable();
                List<ExportInfo> out = new ArrayList<>();
                AddressIterator it = symbols.getExternalEntryPointIterator();
                while (it.hasNext()) {
                    Address addr = it.next();
                    Symbol sym = symbols.getPrimarySymbol(addr);
                    out.add(new ExportInfo(addr.toString(), sym != null ? sym.getName() : ""));
                }
                return new ExportsResult(true, out, "");
            }
        } catch (Exception e) {
            return ExportsResult.failure(describe(e));
        }
    }

    @Override
    public DataTypeLayoutResult getDataType(String name) {
        try {
            synchronized (lock) {
                if (program == null) {
                    return DataTypeLayoutResult.failure("no program open; call OpenProgram first");
                }
                if (name == null || name.isBlank()) {
                    return DataTypeLayoutResult.failure("name is required");
                }
                DataTypeManager dtm = program.getDataTypeManager();
                DataType dt = dtm.getDataType(name);   // full-path lookup ("/winnt.h/IMAGE_DOS_HEADER")
                if (dt == null) {
                    List<DataType> matches = new ArrayList<>();
                    dtm.findDataTypes(name, matches);  // simple-name lookup across categories
                    if (!matches.isEmpty()) {
                        dt = matches.get(0);
                    }
                }
                if (dt == null) {
                    return DataTypeLayoutResult.failure("unknown data type: " + name);
                }

                if (dt instanceof Composite composite) {
                    // Same vocabulary as ListDataTypes (kindOf): one word per kind across the API, so a
                    // caller can filter a list and check a layout with the same literal.
                    String kind = kindOf(dt);
                    List<TypeMember> members = new ArrayList<>();
                    for (DataTypeComponent c : composite.getComponents()) {
                        members.add(new TypeMember(
                                c.getOrdinal(),
                                c.getOffset(),
                                c.getLength(),
                                nz(c.getFieldName()),
                                c.getDataType().getDisplayName(),
                                nz(c.getComment()),
                                c.isBitFieldComponent()));
                    }
                    return new DataTypeLayoutResult(true, kind, dt.getName(), dt.getLength(),
                            false, members, List.of(), "");
                }
                if (dt instanceof ghidra.program.model.data.Enum en) {
                    List<EnumConstant> constants = new ArrayList<>();
                    for (String constName : en.getNames()) {
                        constants.add(new EnumConstant(constName, en.getValue(constName), nz(en.getComment(constName))));
                    }
                    return new DataTypeLayoutResult(true, kindOf(dt), dt.getName(), dt.getLength(),
                            en.isSigned(), List.of(), constants, "");
                }
                return DataTypeLayoutResult.failure(
                        "data type is not a struct/union/enum: " + dt.getName() + " (" + kindOf(dt) + ")");
            }
        } catch (Exception e) {
            return DataTypeLayoutResult.failure(describe(e));
        }
    }

    @Override
    public ProjectProgramsResult listProjectPrograms(String projectPath) {
        try {
            if (projectPath == null || projectPath.isBlank()) {
                return ProjectProgramsResult.failure("project_path is required");
            }
            ensureInitialized();
            synchronized (lock) {
                ProjectPlace place = locateProject(projectPath);
                ProjectLocator locator = new ProjectLocator(place.directory(), place.name());
                if (project != null && sameProject(locator, project.getProject().getProjectLocator())) {
                    return new ProjectProgramsResult(true, programsIn(project.getRootFolder()), "");
                }
                // Ghidra's view takes no lock, and beside a holder that saved it wrote into the project and failed the
                // holder's deletes, so it reads under the lock Ghidra's open takes, and a held project is refused (B33).
                FileLocker projectLock = LockFactory.createFileLocker(locator.getProjectLockFile());
                if (!projectLock.lock()) {
                    throw new LockException("Unable to lock project! " + locator + ": another process holds it, and "
                            + lockFileHolder(locator.getProjectLockFile()) + "; list it once that process lets it go");
                }
                try {
                    DefaultProjectData data = new DefaultProjectData(locator, false, false);
                    try {
                        return new ProjectProgramsResult(true, programsIn(data.getRootFolder()), "");
                    } finally {
                        data.close();
                    }
                } finally {
                    projectLock.release();
                }
            }
        } catch (Exception e) {
            return ProjectProgramsResult.failure(describe(e));
        }
    }

    // ProjectLocator.equals compares the paths as spelled. Another case on Windows, or an 8.3 name, is the same project,
    // and the lock taken otherwise is this JVM's own, which Ghidra refuses as if another process held it.
    private static boolean sameProject(ProjectLocator asked, ProjectLocator open) {
        if (asked.equals(open)) {
            return true;
        }
        try {
            return asked.getMarkerFile().toPath().toRealPath().equals(open.getMarkerFile().toPath().toRealPath());
        } catch (IOException | InvalidPathException e) {
            return false;
        }
    }

    // Read through NIO, which shares delete on Windows, so the holder letting go meanwhile can still delete its lock file.
    private static String lockFileHolder(File lockFile) {
        Properties holder = new Properties();
        try (InputStream in = Files.newInputStream(lockFile.toPath())) {
            holder.load(in);
        } catch (IOException e) {
            return "its lock file " + lockFile + " could not be read (" + describe(e) + ")";
        }
        return "Ghidra's lock file " + lockFile + " names user '" + holder.getProperty("Username", "")
                + "' on host '" + holder.getProperty("Hostname", "") + "', locked at '" + holder.getProperty("Timestamp", "") + "'";
    }

    private static List<ProjectProgram> programsIn(DomainFolder root) {
        List<ProjectProgram> out = new ArrayList<>();
        collectPrograms(root, out);
        out.sort(Comparator.comparing(ProjectProgram::path));
        return out;
    }

    private static void collectPrograms(DomainFolder folder, List<ProjectProgram> out) {
        for (DomainFile file : folder.getFiles()) {
            if (PROGRAM_CONTENT_TYPE.equals(file.getContentType())) {
                Map<String, String> metadata = file.getMetadata();
                // Written with its version after it, "x86:LE:32:default (4.6)", where every other reply has the id alone.
                String language = nz(metadata.get("Language ID"));
                int version = language.indexOf(" (");
                out.add(new ProjectProgram(file.getName(), file.getPathname(),
                        version < 0 ? language : language.substring(0, version), nz(metadata.get("Executable SHA256"))));
            }
        }
        for (DomainFolder child : folder.getFolders()) {
            collectPrograms(child, out);
        }
    }

    @Override
    public ApplyDataTypeResult applyDataType(String address, String dataType) {
        try {
            synchronized (lock) {
                DataTypeFit fit = fitToClear(address, dataType);
                if (fit.refusal() != null) {
                    return ApplyDataTypeResult.failure(fit.refusal(), fit.unknownType());
                }

                // What the clear takes is almost always the analyzer's, never the agent's — so unlike a
                // rename it is in no journal entry anywhere, and this is its last moment.
                ClearedUnits cleared = clearedBetween(fit.start(), fit.last());

                // The only multi-step mutation here, and nothing known fails past the checks above. What
                // did would leave the whole range cleared and untyped, the cost of never aborting: see mutate().
                Data data = mutate("ApplyDataType", () -> {
                    program.getListing().clearCodeUnits(fit.start(), fit.last(), false);
                    return program.getListing().createData(fit.start(), fit.type());
                });
                return new ApplyDataTypeResult(
                        true, toDataItem(data), "", cleared.replaced(), nz(data.getDataType().getPathName()), cleared.displaced());
            }
        } catch (Exception e) {
            return ApplyDataTypeResult.failure(describe(e));
        }
    }

    @Override
    public DataTypePreview previewDataType(String address, String dataType) {
        try {
            synchronized (lock) {
                DataTypeFit fit = fitToClear(address, dataType);
                if (fit.heldShort() != null) {
                    return DataTypePreview.heldShort(fit.refusal(), taken(fit.heldShort(), new HashMap<>()));
                }
                if (fit.refusal() != null) {
                    return DataTypePreview.failure(fit.refusal(), fit.unknownType());
                }
                ClearedUnits cleared = clearedBetween(fit.start(), fit.last());
                Map<String, List<String>> walked = new HashMap<>();
                List<TakenData> taken = cleared.data().stream().map(data -> taken(data, walked)).toList();
                return new DataTypePreview(
                        true, "", cleared.replaced(), cleared.displaced(), cleared.firstInstruction(), taken);
            }
        } catch (Exception e) {
            return DataTypePreview.failure(describe(e));
        }
    }

    // walked holds what each type of the call's items is made of, by its path: a table has one type a thousand times.
    private static TakenData taken(Data data, Map<String, List<String>> walked) {
        DataType type = data.getDataType();
        return new TakenData(data.getAddress().toString(), nz(type.getName()), data.getLength(),
                walked.computeIfAbsent(type.getPathName(), path -> StructDefiner.madeOf(type)));
    }

    // Two refusals a caller acts on, apart from the rest: unknownType, no type has the name or spelling asked for, and
    // heldShort, the data that would grow over the place (D215).
    private record DataTypeFit(
            DataType type, Address start, Address last, String refusal, boolean unknownType, Data heldShort) {

        static DataTypeFit refused(String why) {
            return new DataTypeFit(null, null, null, why, false, null);
        }

        static DataTypeFit unknown(String why) {
            return new DataTypeFit(null, null, null, why, true, null);
        }

        static DataTypeFit behind(Data heldShort, String why) {
            return new DataTypeFit(null, null, null, why, false, heldShort);
        }
    }

    // Everything createData refuses that the clear does not cure, asked first: refused after the clear, the
    // caller gets an error while the code is gone from the listing.
    private DataTypeFit fitDataType(String address, String dataType) throws Exception {
        if (program == null) {
            return DataTypeFit.refused("no program open; call OpenProgram first");
        }
        Address addr = parseAddress(address);
        if (addr == null) {
            return DataTypeFit.refused("bad address: " + address);
        }
        DataType dt = resolveDataType(dataType);
        if (dt == null) {
            return DataTypeFit.unknown("unknown data type: " + dataType);
        }
        // Sized as createData sizes it, because a string's length is in the bytes it lands on.
        DataTypeInstance placed = DataTypeInstance.getDataTypeInstance(
                dt.clone(program.getDataTypeManager()),
                new MemoryBufferImpl(program.getMemory(), addr),
                false);
        if (placed == null || placed.getLength() <= 0) {
            return DataTypeFit.refused(dataType + " has no length of its own at " + address);
        }
        Address last = addr.addNoWrap(placed.getLength() - 1);
        if (!program.getMemory().contains(addr, last)) {
            return DataTypeFit.refused(
                    placed.getLength() + " bytes of " + dataType + " at " + address + " run past the memory there");
        }
        return new DataTypeFit(dt, addr, last, null, false, null);
    }

    // What a write that clears the place refuses, and its preview alike. Ghidra lays data out over its type's length cut
    // at the next defined unit, so data just before the place can be held short by a unit the clear takes; createData
    // then met that data grown into the place, or did not where an earlier read had cached its old length (D215).
    private DataTypeFit fitToClear(String address, String dataType) throws Exception {
        DataTypeFit fit = fitDataType(address, dataType);
        if (fit.refusal() != null) {
            return fit;
        }
        Listing listing = program.getListing();
        CodeUnit straddling = listing.getCodeUnitContaining(fit.start());
        Address cleared = straddling == null ? fit.start() : straddling.getMinAddress();
        Address before = cleared.previous();
        Data held = before == null ? null : listing.getDefinedDataContaining(before);
        if (held == null) {
            return fit;
        }
        int full = held.getDataType().getLength();
        long room = fit.start().subtract(held.getAddress());
        if (full <= held.getLength() || full <= room) {
            return fit;
        }
        String at = held.getAddress().toString();
        return DataTypeFit.behind(held, nz(held.getDataType().getName()) + " at " + at + " holds " + held.getLength() + " of its "
                + full + " bytes, cut short by what stands at " + cleared + ", and the clear this takes would let it take all "
                + full + ", which reach " + fit.start() + ": set_type " + at + " again first to give it its " + full
                + " bytes, or a type of at most " + room + " bytes there");
    }

    @Override
    public ScriptResult runScript(String scriptPath, List<String> args, BooleanSupplier canceled) {
        synchronized (lock) {
            scriptRunning = true;
            try {
                return runScriptHoldingLock(scriptPath, args, canceled);
            } finally {
                scriptRunning = false;
            }
        }
    }

    private ScriptResult runScriptHoldingLock(String scriptPath, List<String> args, BooleanSupplier canceled) {
        if (program == null) {
            return ScriptResult.failure("no program open; call OpenProgram first");
        }
        File original = new File(scriptPath);
        if (!original.isFile()) {
            return ScriptResult.failure("script not found: " + scriptPath);
        }
        File file = original;
        // Ghidra builds a Java script's whole folder as one bundle, so a neighbor declaring the same helper class
        // refused it and every error in the folder came back as its own. A copy in a folder of its own compiles alone (B37).
        Path alone = null;
        if (file.getName().endsWith(".java")) {
            try {
                alone = Files.createTempDirectory("ghs_script_");
                file = Files.copy(file.toPath(), alone.resolve(file.getName())).toFile();
            } catch (IOException e) {
                deleteTree(alone);
                return ScriptResult.failure("the script could not be copied to compile it alone: " + describe(e));
            }
        }
        ghidra.app.plugin.core.osgi.BundleHost bundleHost = GhidraScriptUtil.acquireBundleHostReference();
        ghidra.app.plugin.core.osgi.GhidraBundle added = null;
        ScriptEffectsRecorder effects = new ScriptEffectsRecorder();
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        GhidraScript script = null;
        // Flushed first, as what is still queued was done by whoever came before.
        program.flushEvents();
        program.addListener(effects);
        try {
            ResourceFile source = new ResourceFile(file);
            // The script's directory must be a known (enabled) source bundle before
            // its provider can compile/load the class.
            ResourceFile scriptDir = source.getParentFile();
            if (scriptDir != null && bundleHost.getGhidraBundle(scriptDir) == null) {
                added = bundleHost.add(scriptDir, true, false);
            }
            GhidraScriptProvider provider = GhidraScriptUtil.getProvider(source);
            if (provider == null) {
                return ScriptResult.failure("no GhidraScript provider for " + scriptPath);
            }
            StringWriter compiler = new StringWriter();
            try {
                script = provider.getScriptInstance(source, new PrintWriter(compiler, true));
            } catch (GhidraScriptLoadException e) {
                // A compile error comes out as a class that could not be found, and javac's diagnostic only on the writer.
                // It names the copy, which is gone by the time anyone reads it.
                String diagnostic = compiler.toString().strip();
                if (alone != null && original.getAbsoluteFile().getParent() != null) {
                    diagnostic = diagnostic.replace(alone.toString(), original.getAbsoluteFile().getParent());
                }
                return ScriptResult.failure(diagnostic.isEmpty() ? describe(e) : "the script does not compile:\n" + diagnostic);
            }
            // Only the compile needs the copy. A headless script's ask calls are answered from a .properties file beside
            // it, and what it reads beside itself it finds through getSourceFile().
            script.setSourceFile(new ResourceFile(original));
            if (args != null && !args.isEmpty()) {
                script.setScriptArgs(args.toArray(new String[0]));
            }
            GhidraState state = new GhidraState(null, null, program, null, null, null);
            ScriptControls controls = new ScriptControls(
                    new PrintWriter(out, true), new PrintWriter(err, true), new CallMonitor(canceled));
            try {
                script.execute(state, controls);
            } catch (OutOfMemoryError e) {
                throw e;   // the whole JVM's trouble, which ExitOnOutOfMemoryError ends, and no failure of this script
            } catch (Error e) {
                // An Error is no Exception, so it passed every handler and reached the caller as a bare UNKNOWN. A
                // script's StackOverflowError is unwound by now, and a LinkageError out of its own run is not the
                // install mismatch LinkageFailureInterceptor reports.
                return new ScriptResult(false, out.toString(), err.toString(), describe(e), scriptStack(e, script.getClass()),
                        effects.finish(program));
            }
            return new ScriptResult(true, out.toString(), err.toString(), "", "", effects.finish(program));
        } catch (Exception e) {
            // What it did before it threw still stands: nothing around a script rolls it back, and what it printed is
            // often the one clue to how far it got.
            return new ScriptResult(false, out.toString(), err.toString(), describe(e),
                    script == null ? "" : scriptStack(e, script.getClass()), effects.finish(program));
        } finally {
            program.removeListener(effects);
            forget(bundleHost, added);
            GhidraScriptUtil.releaseBundleHostReference();
            deleteTree(alone);
        }
    }

    // Each run's folder is a bundle of its own, compiled under Ghidra's user settings, where nothing else takes it away:
    // 9,060 of them had built up on one machine. Best effort, as what stays behind is disk, never a wrong answer.
    private static void forget(ghidra.app.plugin.core.osgi.BundleHost bundleHost, ghidra.app.plugin.core.osgi.GhidraBundle bundle) {
        if (bundle == null) {
            return;
        }
        try {
            if (bundle instanceof ghidra.app.plugin.core.osgi.GhidraSourceBundle compiled) {
                compiled.clean();
                // clean() only forgets the build errors of a build that had some and leaves its folder, so every script
                // that did not compile would leave one.
                deleteTree(ghidra.app.plugin.core.osgi.GhidraSourceBundle.getCompiledBundlesDir()
                        .resolve(ghidra.app.plugin.core.osgi.GhidraSourceBundle.sourceDirHash(bundle.getFile())));
            }
            bundleHost.remove(bundle);
        } catch (RuntimeException e) {
            // see above
        }
    }

    private static void deleteTree(Path root) {
        if (root == null) {
            return;
        }
        try (var walk = Files.walk(root)) {
            walk.sorted(java.util.Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
        } catch (IOException | RuntimeException e) {
            // a temp folder left behind costs nothing a caller sees
        }
    }

    private static final int SCRIPT_STACK_FRAMES = 40;

    // Where a script threw, from the top down to its own deepest frame: what Ghidra and this server ran it through says
    // nothing about the script. A run of one frame, as a stack overflow leaves 1,024 of, is one line and a count.
    static String scriptStack(Throwable thrown, Class<?> scriptClass) {
        String own = scriptClass.getName();
        StringBuilder sb = new StringBuilder();
        Throwable t = thrown;
        for (int depth = 0; t != null && depth < 6; depth++) {
            if (depth > 0) {
                sb.append("Caused by: ").append(t.getClass().getName());
                if (t.getMessage() != null) {
                    sb.append(": ").append(t.getMessage());
                }
                sb.append('\n');
            }
            StackTraceElement[] frames = t.getStackTrace();
            int end = frames.length;
            for (int i = frames.length - 1; i >= 0; i--) {
                String name = frames[i].getClassName();
                if (name.equals(own) || name.startsWith(own + "$")) {
                    end = i + 1;
                    break;
                }
            }
            int shown = 0;
            for (int i = 0; i < end; ) {
                int same = i + 1;
                while (same < end && frames[same].equals(frames[i])) {
                    same++;
                }
                if (shown == SCRIPT_STACK_FRAMES) {
                    sb.append("\t... ").append(end - i).append(" more frames\n");
                    break;
                }
                sb.append("\tat ").append(frame(frames[i])).append('\n');
                if (same - i > 1) {
                    sb.append("\t... the frame above ").append(same - i - 1).append(" more times\n");
                }
                shown++;
                i = same;
            }
            Throwable next = t.getCause();
            if (next == t) {
                break;
            }
            t = next;
        }
        return sb.toString().stripTrailing();
    }

    // StackTraceElement.toString prefixes the class loader's name, which for a script is the bundle's location.
    private static String frame(StackTraceElement e) {
        String where = e.isNativeMethod() ? "Native Method"
                : e.getFileName() == null ? "Unknown Source"
                : e.getLineNumber() >= 0 ? e.getFileName() + ":" + e.getLineNumber()
                : e.getFileName();
        return e.getClassName() + "." + e.getMethodName() + "(" + where + ")";
    }

    // Only a script that checks its monitor hears of this: nothing can stop one that does not.
    private static final class CallMonitor extends TaskMonitorAdapter {
        private final BooleanSupplier canceled;

        CallMonitor(BooleanSupplier canceled) {
            super(true);
            this.canceled = canceled;
        }

        @Override
        public boolean isCancelled() {
            return canceled.getAsBoolean() || super.isCancelled();
        }

        // The adapter's own check reads its field and not isCancelled().
        @Override
        public void checkCancelled() throws CancelledException {
            if (isCancelled()) {
                throw new CancelledException();
            }
        }
    }

    // The data both as rows and in words: the words name the first few, since they go in a reply and a journal line.
    private record ClearedUnits(String replaced, String displaced, String firstInstruction, List<Data> data) {}

    // What clearing this range takes with it, and a type's length can run past the unit at its start.
    // The clear also widens to a unit straddling either end, so the walk starts from the containing one.
    private ClearedUnits clearedBetween(Address first, Address last) {
        Listing listing = program.getListing();
        CodeUnit straddling = listing.getCodeUnitContaining(first);
        AddressSet range = new AddressSet(straddling == null ? first : straddling.getMinAddress(), last);

        List<Data> taken = new ArrayList<>();
        listing.getDefinedData(range, true).forEach(taken::add);
        List<String> named = new ArrayList<>();
        for (Data data : taken.subList(0, Math.min(taken.size(), CLEARED_NAMED_AT_MOST))) {
            // A bare name would say it sat at the address asked about.
            String name = nz(data.getDataType().getName());
            named.add(data.getAddress().equals(first) ? name : name + " at " + data.getAddress().toString(false, 1));
        }
        String more = taken.size() > CLEARED_NAMED_AT_MOST ? " and " + (taken.size() - CLEARED_NAMED_AT_MOST) + " more" : "";
        InstructionIterator instructions = listing.getInstructions(range, true);
        String firstInstruction = instructions.hasNext() ? instructions.next().getAddress().toString() : "";
        String displaced = !firstInstruction.isEmpty() ? "instruction" : !taken.isEmpty() ? "data" : "none";
        return new ClearedUnits(String.join(", ", named) + more, displaced, firstInstruction, taken);
    }

    // The type lands on a buffer over memory and not in the listing, so the program is left as it was, and the
    // item is not defined data (D106).
    private DataResult readDataAs(String address, String dataType) throws Exception {
        DataTypeFit fit = fitDataType(address, dataType);
        if (fit.refusal() != null) {
            return DataResult.failure(fit.refusal());
        }
        int length = (int) (fit.last().subtract(fit.start()) + 1);
        int read;
        try {
            read = program.getMemory().getBytes(fit.start(), new byte[length]);
        } catch (MemoryAccessException e) {
            read = 0;
        }
        // A value read off uninitialized memory would be Ghidra's "??", which reads as bytes that are there.
        if (read < length) {
            return DataResult.failure(length + " bytes of " + dataType + " at " + address
                    + " are not all initialized memory, so they hold no value to read");
        }
        DataType type = fit.type().clone(program.getDataTypeManager());
        MemBuffer bytes = new MemoryBufferImpl(program.getMemory(), fit.start());
        Settings settings = type.getDefaultSettings();
        Object value = type.getValue(bytes, settings, length);
        DataType base = type instanceof TypeDef def ? def.getBaseDataType() : type;
        boolean pointer = base instanceof Pointer;
        return new DataResult(true, new DataItemInfo(
                fit.start().toString(),
                type.getDisplayName(),
                length,
                type.getRepresentation(bytes, settings, length),
                pointer,
                pointer && value instanceof Address pointed ? pointed.toString() : "",
                false), "");
    }

    private DataType resolveDataType(String name) {
        DataTypeManager dtm = program.getDataTypeManager();
        DataType dt = dtm.getDataType(name);
        if (dt != null) {
            return dt;
        }
        // Handles built-ins ("float"), pointers ("int *"), arrays ("char[16]"), named types.
        try {
            return new ghidra.util.data.DataTypeParser(dtm, dtm, null,
                    ghidra.util.data.DataTypeParser.AllowedDataTypes.ALL).parse(name);
        } catch (Exception e) {
            return null;
        }
    }

    private static DataItemInfo toDataItem(Data data) {
        String target = "";
        if (data.isPointer() && data.getValue() instanceof Address pointed) {
            target = pointed.toString();
        }
        return new DataItemInfo(
                data.getAddress().toString(),
                data.getDataType().getDisplayName(),
                data.getLength(),
                data.getDefaultValueRepresentation(),
                data.isPointer(),
                target,
                // The listing answers undefined bytes with an item of type undefined, which is no defined data.
                data.isDefined());
    }

    static String kindOf(DataType dt) {
        if (dt instanceof ghidra.program.model.data.Structure) {
            return "Structure";
        }
        if (dt instanceof ghidra.program.model.data.Enum) {
            return "Enum";
        }
        if (dt instanceof ghidra.program.model.data.TypeDef) {
            return "TypeDef";
        }
        if (dt instanceof ghidra.program.model.data.Union) {
            return "Union";
        }
        if (dt instanceof ghidra.program.model.data.Pointer) {
            return "Pointer";
        }
        if (dt instanceof ghidra.program.model.data.Array) {
            return "Array";
        }
        if (dt instanceof ghidra.program.model.data.BuiltInDataType) {
            return "BuiltIn";
        }
        return "Other";
    }

    // --- decompile helpers --------------------------------------------------

    private Function resolveFunction(String address, String name) {
        if (address != null && !address.isBlank()) {
            Address at = parseAddress(address);
            // Containing, not entry-only: a mid-function address resolves to its function.
            return at == null ? null : program.getFunctionManager().getFunctionContaining(at);
        }
        return name == null || name.isBlank() ? null : functionNamed(name);
    }

    /**
     * The one function with this name, or null if there is none. Several is refused rather than answered
     * with the first: about half the functions of a C++ binary share a name (B14). An ELF import's stub and
     * its placeholder have one name, and the placeholder is the import over again, so it answers only
     * where nothing else has the name.
     */
    private Function functionNamed(String name) {
        List<Function> named = new ArrayList<>();
        List<Function> defined = new ArrayList<>();
        for (Function fn : program.getFunctionManager().getFunctions(true)) {
            if (fn.getName().equals(name)) {
                named.add(fn);
                if (!isImportPlaceholder(program, fn)) {
                    defined.add(fn);
                }
            }
        }
        List<Function> matches = defined.isEmpty() ? named : defined;
        if (matches.size() > 1) {
            throw new AmbiguousNameException(name, matches);
        }
        return matches.isEmpty() ? null : matches.get(0);
    }

    private static final class AmbiguousNameException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        private final transient List<String> entries;

        AmbiguousNameException(String name, List<Function> functions) {
            super(message(name, functions));
            entries = functions.stream().map(fn -> fn.getEntryPoint().toString()).toList();
        }

        List<String> entries() {
            return entries;
        }

        // The list is what corrects the next call, and a qualified name is how a reader picks from it.
        private static String message(String name, List<Function> functions) {
            StringBuilder text = new StringBuilder()
                    .append(functions.size()).append(" functions are named '").append(name).append("':");
            functions.stream().limit(AMBIGUOUS_NAMES_SHOWN).forEach(fn ->
                    text.append(' ').append(fn.getName(true)).append(" at ").append(fn.getEntryPoint()).append(','));
            if (functions.size() > AMBIGUOUS_NAMES_SHOWN) {
                text.append(" and ").append(functions.size() - AMBIGUOUS_NAMES_SHOWN)
                        .append(" more, which a list of functions shows,");
            }
            return text.append(" so ask for one by its entry address").toString();
        }
    }

    private Address parseAddress(String address) {
        if (address == null || address.isBlank()) {
            return null;
        }
        String s = address.trim();
        // Space-qualified ("ram:00010000", as JVM/Dalvik/Harvard targets use) or a
        // plain default-space address — let the AddressFactory parse it.
        try {
            Address a = program.getAddressFactory().getAddress(s);
            if (a != null) {
                return a;
            }
        } catch (Exception ignore) {
            // fall through to the bare-hex path
        }
        // Bare hex (optionally 0x-prefixed) into the default address space.
        String hex = s.toLowerCase(Locale.ROOT).startsWith("0x") ? s.substring(2) : s;
        try {
            // Unsigned: a top-half 64-bit address ("ffffffff80001000", kernel space) overflows a
            // signed parse and would be rejected as a bad address.
            long offset = Long.parseUnsignedLong(hex, 16);
            return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private void bindDecompiler(Program program) {
        decomp = new DecompInterface();
        // Pin the per-function decompile payload to Ghidra's own suggested default (50 MB) explicitly, so a future
        // Ghidra default change can't silently raise a single server's peak native memory. This equals today's
        // default, so it adds no protection now — the real RSS control is periodic recycling (DECOMP_RECYCLE_EVERY);
        // this is just a belt-and-braces ceiling.
        DecompileOptions options = new DecompileOptions();
        options.setMaxPayloadMBytes(DECOMP_MAX_PAYLOAD_MB);
        // Bound a single monstrous function's native decompiler peak — the only cap that does (see DECOMP_MAX_INSTRUCTIONS).
        options.setMaxInstructions(DECOMP_MAX_INSTRUCTIONS);
        decomp.setOptions(options);
        if (!decomp.openProgram(program)) {
            String msg = decomp.getLastMessage();
            decomp.dispose();
            decomp = null;
            throw new IllegalStateException("decompiler failed to open program: " + msg);
        }
    }

    /**
     * Dispose and rebind the decompiler on the current program, resetting the native decompile.exe process RSS.
     * Best-effort: returns {@code false} (instead of throwing) if the decompiler cannot be rebound, so a recycle
     * failure mid-batch degrades gracefully rather than aborting the whole decompile stream. On failure {@code decomp}
     * is left null, so any subsequent decompile attempt fails per-function via {@link #safeDecompile} rather than hard.
     */
    /** Count one decompiled function and reset the native process once enough have gone through. */
    private boolean countAndMaybeRecycle() {
        if (++sinceRecycle < DECOMP_RECYCLE_EVERY) {
            return true;
        }
        sinceRecycle = 0;
        return recycleDecompiler();
    }

    private boolean recycleDecompiler() {
        if (decomp != null) {
            decomp.dispose();
            decomp = null;
        }
        try {
            bindDecompiler(program);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    @Override
    public void closeProgram() {
        synchronized (lock) {
            closeCurrent();
        }
    }

    private void closeCurrent() {
        if (decomp != null) {
            decomp.dispose();
            decomp = null;
        }
        sinceRecycle = 0;
        try {
            if (project != null) {
                project.close();   // releases the project-opened program
            } else if (program != null) {
                program.release(this);   // imported via ProgramLoader (this engine is the consumer)
            }
        } finally {
            // Clear regardless: a throwing close must not leave the fields pointing at a half-closed
            // project, which would make every later call operate on it and the next open fail.
            project = null;
            program = null;
            passTransaction = NO_TRANSACTION;
            transactionsAtOpen = 0;
        }
    }

    // Walks the whole cause chain, not one level: Ghidra internals wrap freely (reflection,
    // InvocationTargetException), and one level often stops at a wrapper whose message says nothing.
    private static String describe(Throwable t) {
        StringBuilder sb = new StringBuilder(t.getClass().getSimpleName());
        if (t.getMessage() != null) {
            sb.append(": ").append(t.getMessage());
        }
        Throwable cause = t.getCause();
        for (int depth = 0; cause != null && cause != t && depth < 5; depth++) {
            sb.append(" <- ").append(cause.getClass().getSimpleName());
            if (cause.getMessage() != null) {
                sb.append(": ").append(cause.getMessage());
            }
            Throwable next = cause.getCause();
            if (next == cause) {
                break;
            }
            cause = next;
        }
        return sb.toString();
    }
}

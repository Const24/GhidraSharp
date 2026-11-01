namespace Const24.GhidraSharp.Mcp.Session;

/// <summary>
/// One known program. Ghidra is single-program-per-JVM, so a resident session owns its server
/// outright; the manager routes every tool call for this <see cref="ProgramId"/> here. A session
/// that has been evicted to free memory keeps everything needed to bring itself back and is resumed
/// on next use — so the <see cref="ProgramId"/> an agent wrote down hours ago still works.
/// </summary>
public sealed class ProgramSession
{
    /// <summary>Opaque, stable handle the agent passes on every call.</summary>
    public required string ProgramId { get; init; }

    /// <summary>The content sha256 this program was imported from.</summary>
    public required string Sha256 { get; init; }

    /// <summary>The source binary path (may be empty for a cached-only open).</summary>
    public required string SourcePath { get; init; }

    /// <summary>The persisted project this session opens.</summary>
    public required string GprPath { get; init; }

    /// <summary>The domain-file name inside the project — needed to reopen the program.</summary>
    public required string ProgramName { get; init; }

    /// <summary>How a headerless binary was placed at import — processor, base, entry point. Every
    /// field null when its container stated them. Fixed at import; a reopen cannot change it.</summary>
    public PersistStore.ImportSpec? Import { get; init; }

    /// <summary>Functions in the program when this session opened it.</summary>
    public required int Functions { get; init; }

    /// <summary>What the import found, or <c>null</c> when this session opened an already-imported
    /// project — the analysis it reports on ran at some earlier open, not here.</summary>
    public ImportOutcome? Imported { get; init; }

    private int _importClaimed;

    /// <summary>
    /// <see cref="Imported"/> for the first caller to ask and <c>null</c> after that. Later opens return
    /// this same session, and concurrent ones collapse onto it, but only one of them did the import.
    /// </summary>
    internal ImportOutcome? ClaimImport() => Interlocked.Exchange(ref _importClaimed, 1) == 0 ? Imported : null;

    /// <summary>
    /// The server JVM holding this program, or <c>null</c> while the session is suspended — evicted
    /// to free memory, but still known. Replaced by a transparent re-open if it dies.
    /// </summary>
    public GhidraServer? Server { get; set; }

    /// <summary>Whether a server JVM is currently holding this program (as opposed to suspended).</summary>
    public bool IsResident => Server is not null;

    /// <summary>How many times this session has been brought back after an eviction.</summary>
    public int ResumeCount { get; set; }

    /// <summary>Whether the program is open for modification.</summary>
    public required bool Writable { get; set; }

    /// <summary>True once a mutation (rename/comment/type) has been made but not yet saved.</summary>
    public bool IsDirty { get; set; }

    /// <summary>
    /// How many tool calls are using this session right now. A session is only safe to evict, reopen
    /// or dispose at zero: the client call runs outside the manager's lock, so disposing a busy
    /// session kills the JVM out from under an in-flight request.
    /// </summary>
    internal int BusyCount;

    /// <summary>When this session was last touched, for LRU eviction.</summary>
    public DateTime LastUsedUtc { get; set; }

    /// <summary>The typed client for this session's server. Only valid while a lease is held —
    /// the lease is what guarantees the session is resident.</summary>
    public GhidraClient Client => Server?.Client
        ?? throw new InvalidOperationException($"'{ProgramId}' is suspended; lease it before using its client.");
}

/// <summary>
/// What an import produced. For a headerless image the two numbers are the answer to "is this base
/// right": a wrong one imports and analyses successfully, into almost no code.
/// </summary>
/// <param name="Analyzed">Whether Ghidra's analyzers were run.</param>
/// <param name="FunctionsBeforeAnalysis">Functions the loader defined on its own.</param>
/// <param name="FunctionsAfterAnalysis">Functions once analysis finished.</param>
/// <param name="Program">The program's name in the project.</param>
/// <param name="Processor">The language id it was imported with.</param>
/// <param name="Compiler">The compiler spec it carries.</param>
/// <param name="Base">Its image base, hex.</param>
/// <param name="Entry">The entry point the caller named, or <c>null</c> when none was.</param>
/// <param name="EngineVersion">The Ghidra version that imported it.</param>
public sealed record ImportOutcome(
    bool Analyzed,
    int FunctionsBeforeAnalysis,
    int FunctionsAfterAnalysis,
    string Program,
    string Processor,
    string Compiler,
    string Base,
    string? Entry,
    string EngineVersion);

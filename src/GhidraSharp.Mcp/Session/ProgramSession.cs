using System.Diagnostics.CodeAnalysis;

namespace Const24.GhidraSharp.Mcp.Session;

/// <summary>
/// One known program. Ghidra is single-program-per-JVM, so a resident session owns its server
/// outright; the manager routes every tool call for this <see cref="ProgramId"/> here. A session
/// that has been evicted to free memory keeps everything needed to bring itself back and is resumed
/// on next use — so the <see cref="ProgramId"/> an agent wrote down hours ago still works.
/// </summary>
[SuppressMessage("Design", "CA1001", Justification =
    "Its write turn and closing token hold no timer and no wait handle, and disposing them would race the end of a script its caller left, which can outlive the session.")]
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

    /// <summary>
    /// Of those, the calls a forced close may end: writes, wherever they have got to, but not a script
    /// that has started, or a read. See <see cref="ProgramLease.TakeWriteTurnAsync"/>.
    /// </summary>
    internal int CallsGivingWayToForce;

    private readonly SemaphoreSlim _writeTurn = new(1, 1);
    private readonly CancellationTokenSource _closing = new();

    /// <summary>
    /// Wait for this session's one turn at writing, for as long as <paramref name="ct"/> and the session
    /// last: a write that gives up here was never sent, so it never happens and has no line.
    /// </summary>
    internal async Task<WriteTurn> TakeWriteTurnAsync(CancellationToken ct)
    {
        using var either = CancellationTokenSource.CreateLinkedTokenSource(ct, _closing.Token);
        await _writeTurn.WaitAsync(either.Token).ConfigureAwait(false);
        return new WriteTurn(_writeTurn, _closing.Token);
    }

    /// <summary>The session is going, and its JVM with it: nothing should wait on either any longer.</summary>
    internal void EndWrites() => _closing.Cancel();

    /// <summary>When this session was last touched, for LRU eviction.</summary>
    public DateTime LastUsedUtc { get; set; }

    /// <summary>The typed client for this session's server. Only valid while a lease is held —
    /// the lease is what guarantees the session is resident.</summary>
    public GhidraClient Client => Server?.Client
        ?? throw new InvalidOperationException($"'{ProgramId}' is suspended; lease it before using its client.");
}

/// <summary>
/// One write's turn at the engine, kept until its line is down: one at a time, so the journal's order is
/// the engine's. A save line then cannot land above an edit that reached the engine after the save, and
/// a save's clean flag cannot be set over an edit that followed it.
/// </summary>
internal sealed class WriteTurn(SemaphoreSlim turn, CancellationToken closing) : IDisposable
{
    private int _given;

    /// <summary>
    /// The token for the RPC that writes. Once sent, the engine does the write whether or not its caller
    /// still waits, and the line has to follow, so only the session going away ends that wait.
    /// </summary>
    public CancellationToken Closing => closing;

    /// <inheritdoc/>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _given, 1) == 0)
        {
            turn.Release();
        }
    }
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

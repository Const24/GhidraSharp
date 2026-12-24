using System.Diagnostics.CodeAnalysis;
using System.Globalization;

namespace Const24.GhidraSharp.Mcp.Session;

/// <summary>
/// One known program. Ghidra is single-program-per-JVM, so a resident session owns its server
/// outright; the manager routes every tool call for this <see cref="ProgramId"/> here. A session
/// that has been evicted to free memory keeps everything needed to bring itself back and is resumed
/// on next use — so the <see cref="ProgramId"/> an agent wrote down hours ago still works.
/// </summary>
[SuppressMessage("Design", "CA1001", Justification =
    "Its write turn and closing token hold no timer and no wait handle, and disposing them would race the end of a script its caller left, which can outlive the session.")]
public sealed partial class ProgramSession
{
    /// <summary>
    /// The handle the agent passes on every call. It comes from the binary's content, so one kept over a restart means that
    /// program or nothing; a separate copy's adds a number, and goes with the copy.
    /// </summary>
    public required string ProgramId { get; init; }

    /// <summary>
    /// The id of the program a store key names: sixteen hex digits of the binary's content, as an agent carries it on
    /// every call and a collision needs some four billion binaries, and for an import after the first a dash and its tag (D123).
    /// </summary>
    internal static string IdFor(string key) =>
        "prog_" + key[..16] + (PersistStore.ImportTagOfKey(key) is { } tag ? "-" + tag : "");

    /// <summary>The id of the <paramref name="number"/>th separate copy this server took of the program a store key names.</summary>
    internal static string CopyIdFor(string key, int number) =>
        IdFor(key) + "_copy" + number.ToString(CultureInfo.InvariantCulture);

    /// <summary>Whether <paramref name="text"/> has the shape <see cref="IdFor"/> and <see cref="CopyIdFor"/> give.</summary>
    internal static bool IsProgramId(string text) => ProgramIdShape().IsMatch(text);

    [System.Text.RegularExpressions.GeneratedRegex("^prog_[0-9a-f]{16}(-[0-9a-f]{8})?(_copy[0-9]+)?$", System.Text.RegularExpressions.RegexOptions.CultureInvariant)]
    private static partial System.Text.RegularExpressions.Regex ProgramIdShape();

    /// <summary>Whether this session is a copy opened beside the program's own session, under an id of its own.</summary>
    internal bool IsSeparateCopy => Snapshot is not null && ProgramId != IdFor(StoreKey);

    /// <summary>The language the program carries, whoever chose it. <see cref="Import"/> holds only what the caller named.</summary>
    public string? Language { get; init; }

    /// <summary>The compiler spec the program carries: the other half of what a decompile depends on.</summary>
    public string? CompilerSpec { get; init; }

    /// <summary>The Ghidra that created the program's database, as the program itself records it, or <c>null</c> if it does not say.</summary>
    public string? CreatedWith { get; init; }

    /// <summary>The server version that imported it, or <c>null</c> if the store did not record one.</summary>
    public string? AnalyzedByServer { get; init; }

    /// <summary>The content sha256 this program was imported from.</summary>
    public required string Sha256 { get; init; }

    /// <summary>The import's tag when this program is not its binary's first import, or <c>null</c> (D123).</summary>
    public string? ImportTag { get; init; }

    /// <summary>What names this program's project and journal: <see cref="Sha256"/>, and the tag of an import after the first.</summary>
    public string StoreKey => PersistStore.KeyFor(Sha256, ImportTag);

    /// <summary>The source binary path (may be empty for a cached-only open).</summary>
    public required string SourcePath { get; init; }

    /// <summary>The persisted project this session opens.</summary>
    public required string GprPath { get; init; }

    /// <summary>The copy <see cref="GprPath"/> is, when this session reads a copy of a project: one another process holds, or a separate copy.</summary>
    internal ProjectSnapshot? Snapshot { get; init; }

    /// <summary>The domain-file name inside the project — needed to reopen the program.</summary>
    public required string ProgramName { get; init; }

    /// <summary>How a headerless binary was placed at import — processor, base, entry point. Every
    /// field null when its container stated them. Fixed at import; a reopen cannot change it.</summary>
    public PersistStore.ImportSpec? Import { get; init; }

    /// <summary>Its image base when this session opened it, as the server prints it.</summary>
    public string? ImageBase { get; init; }

    /// <summary>Functions in the program when this session opened it.</summary>
    public required int Functions { get; init; }

    /// <summary>Whether the raw loader placed this program, read from the program rather than from a stated language.</summary>
    public bool RawImage { get; init; }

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
    /// to free memory, but still known. One that died stays here until a re-open replaces it.
    /// </summary>
    public GhidraServer? Server { get; set; }

    /// <summary>Whether a live server JVM is holding this program. A suspended session has none, and nor does one whose JVM died.</summary>
    public bool IsResident => Server is { HasExited: false };

    /// <summary>How many times this session has been given a new JVM, whatever ended the last one.</summary>
    public int ResumeCount { get; set; }

    /// <summary>How many of this session's JVMs died rather than being let go.</summary>
    public int JvmDeaths { get; private set; }

    /// <summary>The latest of those, or <c>null</c> if none has.</summary>
    public JvmDeath? LastDeath { get; private set; }

    /// <summary>Whether the program is open for modification.</summary>
    public required bool Writable { get; set; }

    /// <summary>
    /// When an open asking for a writable program changed this session, opened read-only, to writable, or <c>null</c> if
    /// none did. Every caller holding the id has a writable program from then on, whatever its own open answered (D166).
    /// </summary>
    public DateTime? MadeWritableUtc { get; internal set; }

    private int _noCopyAsImportedSaid;

    /// <summary>
    /// True the first time only: a save's reply says once in a session that the store holds no copy of the program as
    /// imported, and the saves after it would only repeat it.
    /// </summary>
    internal bool NoteNoCopyAsImportedSaid() => Interlocked.Exchange(ref _noCopyAsImportedSaid, 1) == 0;

    /// <summary>True once a mutation (rename/comment/type) or a script has reached this JVM with no save after it.</summary>
    public bool IsDirty => Volatile.Read(ref _unsavedEdits) + Volatile.Read(ref _unsavedScripts) > 0;

    /// <summary>What this JVM holds with no save after it, counted.</summary>
    public UnsavedWork Unsaved => new(Volatile.Read(ref _unsavedEdits), Volatile.Read(ref _unsavedScripts));

    private int _unsavedEdits;
    private int _unsavedScripts;
    private GhidraServer? _saveSentTo;
    private GhidraServer? _deadServerNoticed;
    private JvmDeath? _untoldDeath;
    private JvmDeath? _unrecordedDeath;

    /// <summary>An edit landed in this JVM, or the several of a replay's pass at once. Called under the write turn, as the next two are.</summary>
    internal void NoteEdit(int edits = 1) => Interlocked.Add(ref _unsavedEdits, edits);

    /// <summary>A script is going to run in this JVM, and what it changes is not known.</summary>
    internal void NoteScriptRun() => Interlocked.Increment(ref _unsavedScripts);

    /// <summary>
    /// That script never started, so it changed nothing. Called under the script's own write turn, which no save shares;
    /// a JVM that died in between has already zeroed the count, and it stays there.
    /// </summary>
    internal void NoteScriptNeverStarted()
    {
        int held;
        do
        {
            held = Volatile.Read(ref _unsavedScripts);
        }
        while (held > 0 && Interlocked.CompareExchange(ref _unsavedScripts, held - 1, held) != held);
    }

    /// <summary>A save is on its way, so what this JVM holds may reach the project with no word of it.</summary>
    internal void NoteSaveSent() => Volatile.Write(ref _saveSentTo, Server);

    /// <summary>The engine answered that it did not save, and still holds everything.</summary>
    internal void NoteSaveRefused() => Volatile.Write(ref _saveSentTo, null);

    /// <summary>What this JVM held has reached the project.</summary>
    internal void NoteSaved()
    {
        Volatile.Write(ref _unsavedEdits, 0);
        Volatile.Write(ref _unsavedScripts, 0);
        Volatile.Write(ref _saveSentTo, null);
    }

    /// <summary>
    /// If this session's JVM has died, read off what went with it, once and while the counts still mean
    /// that JVM. Called under the manager's gate, by whatever first looks at the session.
    /// </summary>
    internal void NoticeDeath()
    {
        if (Server is not { HasExited: true } dead || ReferenceEquals(dead, _deadServerNoticed))
        {
            return;
        }
        _deadServerNoticed = dead;
        JvmDeaths++;
        var death = new JvmDeath(
            dead.ExitCode, dead.KilledFor, _unsavedEdits, _unsavedScripts, ReferenceEquals(Volatile.Read(ref _saveSentTo), dead), dead.LastOutput, dead.CrashReport);
        LastDeath = death;
        NoteSaved();
        // A read-only JVM cannot save, so its going says nothing about any edit. Nothing lost means nothing
        // to report either: the caller's picture of the program is still right.
        _unrecordedDeath = Writable ? death : null;
        if (death.LostAnything)
        {
            _untoldDeath = death;
        }
    }

    /// <summary>A death that cost this session something, for the first caller to ask and <c>null</c> after that.</summary>
    internal JvmDeath? ClaimUntoldDeath() => Interlocked.Exchange(ref _untoldDeath, null);

    /// <summary>A death the journal has no line for yet, for the one that will write it.</summary>
    internal JvmDeath? ClaimUnrecordedDeath() => Interlocked.Exchange(ref _unrecordedDeath, null);

    /// <summary>A death of the session this one took the place of under the same id, which nobody has been told of yet.</summary>
    internal void InheritUntoldDeath(JvmDeath death) => Interlocked.CompareExchange(ref _untoldDeath, death, null);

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

    /// <summary>
    /// A script is running in this JVM, with or without a caller. Nothing stops a script but ending its JVM,
    /// so this holds the JVM as a call does, and a caller who left holds no lease to say so.
    /// </summary>
    internal bool IsRunningAScript => Volatile.Read(ref _scriptsRunning) > 0;

    private int _scriptsRunning;

    internal void NoteScriptStarted() => Interlocked.Increment(ref _scriptsRunning);

    internal void NoteScriptEnded() => Interlocked.Decrement(ref _scriptsRunning);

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

/// <summary>What went with a JVM that died: everything that reached it since the last save.</summary>
/// <param name="ExitCode">What it exited with, or <c>null</c> if that could not be read.</param>
/// <param name="KilledFor">Why this server killed it, or <c>null</c> if it died by itself.</param>
/// <param name="EditsHeld">Edits it held, with no save known to have reached them.</param>
/// <param name="ScriptsHeld">Script runs it had, likewise, whose changes are not recorded.</param>
/// <param name="SaveOnItsWay">A save had been sent and not answered, so what it held may be in the project after all.</param>
/// <param name="LastOutput">The last it printed, which is the only account of why.</param>
/// <param name="CrashReport">The crash report it wrote, by its full path, or <c>null</c> if it wrote none (<see cref="GhidraServer.CrashReport"/>).</param>
public sealed record JvmDeath(int? ExitCode, string? KilledFor, int EditsHeld, int ScriptsHeld, bool SaveOnItsWay, string LastOutput, string? CrashReport)
{
    internal bool LostAnything => EditsHeld > 0 || ScriptsHeld > 0;

    private string Why => KilledFor is { } reason
        ? $"{reason}, so this server killed it"
        : ExitCode is { } code ? $"exit code {code.ToString(CultureInfo.InvariantCulture)}" : "exit code unknown";

    private string Held => SaveOnItsWay
        ? $"{new UnsavedWork(EditsHeld, ScriptsHeld)} with a save on its way"
        : new UnsavedWork(EditsHeld, ScriptsHeld).WithNoSaveAfter;

    private string Where => $"{Saved} markup_history {Listed}";

    private string Saved =>
        SaveOnItsWay ? "That save may have landed, so whether they are in the project is unknown: read them back." : "None of it is in the project.";

    private const string Listed = "lists the edits: those with no save between them and the next writable_open.";

    private string LastWords => LastOutput.Length == 0 ? "" : $"\nIts last output:\n{LastOutput}";

    // In the words a death under a call and a failed start use (GhidraServerDiedException), by the path the caller can read:
    // the JVM's last output names the report relative to where it ran.
    private string Report => CrashReport is null ? "" : $" Its crash report is kept at {CrashReport}.";

    /// <summary>What the next call hears, instead of running, once the program has been reopened.</summary>
    internal string ToldOnTheNextCall(string programId) =>
        $"'{programId}' was reopened from its last save, because its JVM died ({Why}) holding {Held}. " +
        $"{Where} This call did not run, and can be repeated.{Report}{LastWords}";

    /// <summary>What a caller hears when the call it is waiting on is what the JVM died under, beside how it died.</summary>
    internal string ToldOnTheCallItEnded(string programId) => LostAnything
        ? $"'{programId}' {(SaveOnItsWay ? "may have lost" : "lost")} {Held}, and whatever this call was doing. {Where} The next call through this id reopens it from its last save."
        : $"'{programId}' held nothing unsaved, so it lost only whatever this call was doing. The next call through this id reopens it.";

    /// <summary>What a caller hears on closing a program whose JVM had already died.</summary>
    internal string ToldOnClose =>
        $"closed. Its JVM had already died ({Why}) holding {Held}. {Saved} Once open_program has opened it again, markup_history {Listed}{Report}";
}

/// <summary>What a program's JVM holds that no save has reached, which every caller of the program shares.</summary>
/// <param name="Edits">Edits that reached it.</param>
/// <param name="Scripts">Script runs it had, whose changes are not recorded.</param>
public readonly record struct UnsavedWork(int Edits, int Scripts)
{
    /// <summary>Whether it holds anything.</summary>
    public bool Any => Edits > 0 || Scripts > 0;

    /// <summary>The counts in words, naming only what there is: <c>2 edits and 1 script run</c>.</summary>
    public override string ToString()
    {
        var edits = Count(Edits, "edit");
        var scripts = Count(Scripts, "script run");
        return Edits > 0 && Scripts > 0 ? $"{edits} and {scripts}" : Edits > 0 ? edits : scripts;

        static string Count(int n, string what) => $"{n.ToString(CultureInfo.InvariantCulture)} {what}{(n == 1 ? "" : "s")}";
    }

    /// <summary>What stands for the counts after them: <c>it</c> for one edit or one script run, <c>them</c> for more.</summary>
    internal string Them => Edits + Scripts == 1 ? "it" : "them";

    /// <summary>The counts and that no save followed, in number with them: <c>1 edit with no save after it</c>.</summary>
    internal string WithNoSaveAfter => $"{this} with no save after {Them}";
}

/// <summary>What a close let go of.</summary>
/// <param name="UntoldDeath">A death of its JVM that cost something and that nobody has been told of, or <c>null</c>.</param>
/// <param name="Discarded">What a forced close discarded: the work no save had reached, gone for every caller of the program.</param>
public sealed record ClosedProgram(JvmDeath? UntoldDeath, UnsavedWork Discarded)
{
    /// <summary>What <c>close_program</c> answers: <c>closed</c>, and what went with it.</summary>
    internal string Reply => UntoldDeath?.ToldOnClose
        ?? (Discarded.Any ? $"closed, discarding {Discarded.WithNoSaveAfter}, for every caller of this program" : "closed");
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
/// right": a wrong one imports and analyzes successfully, into almost no code.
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
/// <param name="Placed">What the entry came to, on an image the import placed.</param>
public sealed record ImportOutcome(
    bool Analyzed,
    int FunctionsBeforeAnalysis,
    int FunctionsAfterAnalysis,
    string Program,
    string Processor,
    string Compiler,
    string Base,
    string? Entry,
    string EngineVersion,
    PlacedEntry? Placed = null)
{
    /// <summary>Instructions in the listing once the import was done.</summary>
    public long Instructions { get; init; }

    /// <summary>The sha256 of the sorted function entries once the import was done.</summary>
    public string? FunctionEntries { get; init; }

    /// <summary>What the plan came to.</summary>
    public ImportReport? Report { get; init; }

    /// <summary>What the caller stated, or a journal stated for them.</summary>
    public PersistStore.ImportSpec? Stated { get; init; }

    /// <summary>Nobody stated a placement at this import, and an earlier import's journal line supplied it.</summary>
    public bool PlacementFromJournal { get; init; }

    /// <summary>When the import finished, UTC, as the store's record of it says: what joins the journal's line to that record.</summary>
    public DateTime? ImportedAt { get; init; }
}

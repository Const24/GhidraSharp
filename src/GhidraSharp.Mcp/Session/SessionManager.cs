using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Const24.GhidraSharp.Mcp.Markup;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Mcp.Session;

/// <summary>
/// A borrowed session, held for the duration of one tool call. While a lease is outstanding the
/// session cannot be evicted, reopened or disposed — the gRPC call runs outside the manager's lock,
/// so tearing its server down mid-call would kill the request and silently void the caller's handle.
/// </summary>
public sealed class ProgramLease : IDisposable
{
    private int _released;
    private int _givingWay;

    internal ProgramLease(ProgramSession session)
    {
        Session = session;
    }

    /// <summary>The leased session.</summary>
    public ProgramSession Session { get; }

    /// <summary>
    /// Wait for the session's one turn at writing. From here this call also gives way to a forced close:
    /// what it waits on is the JVM that close is about to end, and a line for an edit that went with it
    /// would add nothing to what the next <c>writable_open</c> already says.
    /// </summary>
    internal Task<WriteTurn> TakeWriteTurnAsync(CancellationToken ct)
    {
        GiveWay();
        return Session.TakeWriteTurnAsync(ct);
    }

    /// <summary>A forced close may end this call.</summary>
    internal void GiveWay()
    {
        if (Interlocked.Exchange(ref _givingWay, 1) == 0)
        {
            Interlocked.Increment(ref Session.CallsGivingWayToForce);
        }
    }

    /// <summary>This call has what a caller is waiting on running in the engine, and it counts as busy again.</summary>
    internal void StopGivingWay()
    {
        if (Interlocked.Exchange(ref _givingWay, 0) == 1)
        {
            Interlocked.Decrement(ref Session.CallsGivingWayToForce);
        }
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _released, 1) == 0)
        {
            StopGivingWay();
            Interlocked.Decrement(ref Session.BusyCount);
        }
    }
}

/// <summary>
/// Holds up to N programs open at once — one server JVM each, since Ghidra is
/// single-program-per-JVM — and routes every tool call by <c>program_id</c>. Cross-binary
/// navigation (a call chain spanning several DLLs) is the whole point, so several programs
/// stay open across many calls in one investigation.
/// </summary>
/// <remarks>
/// Callers arrive concurrently: an agent can emit several tool calls in one turn. The lock is
/// therefore held only for bookkeeping — never across an import (minutes) or a client call — and
/// in-flight work is protected by leases rather than by holding the lock. Concurrent opens of the
/// same sha collapse onto one import; the cross-process lock in <see cref="PersistStore"/> does the
/// same across server instances.
/// </remarks>
public sealed class SessionManager(
    int maxOpen,
    GhidraServerOptions serverOptions,
    PersistStore store,
    IProgramResolver resolver,
    MarkupJournal journal) : IAsyncDisposable
{
    private static readonly Regex Sha256Pattern = new("^[0-9a-f]{64}$", RegexOptions.Compiled);

    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Dictionary<string, ProgramSession> _byId = [];
    private readonly Dictionary<string, string> _shaToId = [];
    private readonly Dictionary<string, SharedStart> _opening = [];
    private readonly Dictionary<string, SharedStart> _resuming = [];
    private readonly Lock _languagesGate = new();
    private readonly CancellationTokenSource _stopping = new();
    private Task<IReadOnlyList<GhidraLanguage>>? _languages;
    private bool _disposed;

    // Sessions currently holding a JVM. maxOpen bounds THIS, not how many programs are known:
    // a suspended session costs a dictionary entry, not 1.1 GB.
    private int ResidentCount
    {
        get
        {
            var n = 0;
            foreach (var s in _byId.Values)
            {
                if (s.IsResident)
                {
                    n++;
                }
            }
            return n;
        }
    }

    /// <summary>The persist store backing this manager.</summary>
    public PersistStore Store => store;

    /// <summary>
    /// Open <paramref name="shaOrPath"/> (a content sha or a binary path) and return its session.
    /// A program already open at the requested writability is returned as-is. A fresh binary is
    /// imported+analyzed into the persist store (blocking, minutes); a cached one reopens in seconds.
    /// </summary>
    /// <param name="shaOrPath">A content sha256 already in the store, or a path to the binary.</param>
    /// <param name="writable">Open for modification.</param>
    /// <param name="import">
    /// How to place a headerless binary: its processor, where it runs, where its code starts. Used only
    /// on the import — all three are baked into the project, so a cached open ignores them, and a cached
    /// open naming a DIFFERENT one is refused rather than silently answered with the original.
    /// </param>
    /// <param name="ct">Cancellation token.</param>
    public async Task<ProgramSession> OpenAsync(
        string shaOrPath, bool writable, PersistStore.ImportSpec? import = null, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(shaOrPath);
        var spec = import ?? new PersistStore.ImportSpec(null, null, null);
        var (sha, sourcePath) = ResolveInput(shaOrPath);
        RefuseImportChange(sha, spec);

        while (true)
        {
            Task<ProgramSession?> pending;
            ProgramSession? known = null;
            List<GhidraServer> toDispose = [];

            await _gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                ObjectDisposedException.ThrowIf(_disposed, this);

                if (_shaToId.TryGetValue(sha, out var openId) && _byId.TryGetValue(openId, out var open))
                {
                    open.NoticeDeath();
                    open.LastUsedUtc = DateTime.UtcNow;
                    if (open.Writable != writable)
                    {
                        // Changing writability means a new JVM, so the old one goes — but never with
                        // unsaved markup on it, and never while a call is still running against it.
                        if (open.IsDirty)
                        {
                            throw new McpException(
                                $"'{open.ProgramId}' has unsaved changes; save_program before reopening it " +
                                $"{(writable ? "writable" : "read-only")}");
                        }
                        if (Volatile.Read(ref open.BusyCount) > 0 || open.IsRunningAScript)
                        {
                            throw new McpException($"'{open.ProgramId}' is busy with another call; retry once it finishes");
                        }
                        // A resume in flight reads Writable outside the gate, so flipping it now would
                        // let that resume open at the old setting and publish under the new label —
                        // a program the descriptor calls writable while the JVM holds it read-only.
                        if (_resuming.ContainsKey(open.ProgramId))
                        {
                            throw new McpException($"'{open.ProgramId}' is starting up; retry once it finishes");
                        }
                        // Same program, same handle — only the JVM is replaced, by the resume below.
                        open.Writable = writable;
                        if (Suspend(open) is { } spent)
                        {
                            toDispose.Add(spent);
                        }
                    }
                    known = open;
                }

                // An import already running for this sha: wait for it rather than starting a second.
                if (known is null && _opening.TryGetValue(sha, out var inFlight))
                {
                    pending = inFlight.WaitAsync(ct);
                }
                else if (known is null)
                {
                    // Count what is starting as well as what is resident: an import and a resume both
                    // end in a JVM, and leaving either out lets the pool overshoot maxOpen for real.
                    if (ResidentCount + _opening.Count + _resuming.Count >= maxOpen)
                    {
                        var victim = PickEvictable() ?? throw NoSlot();
                        if (Suspend(victim) is { } spent)
                        {
                            toDispose.Add(spent);
                        }
                    }
                    var start = new SharedStart(stop => OpenAndRegisterAsync(sha, sourcePath, writable, spec, stop), _stopping.Token);
                    _opening[sha] = start;
                    pending = start.WaitAsync(ct);
                }
                else
                {
                    pending = Task.FromResult<ProgramSession?>(known);
                }
            }
            finally
            {
                _gate.Release();
            }

            // Outside the lock: shutting a JVM down waits on a bounded close, and holding the lock
            // through it would stall every other program's calls.
            foreach (var dead in toDispose)
            {
                await SafeDisposeAsync(dead).ConfigureAwait(false);
            }

            var session = await pending.ConfigureAwait(false);
            // An open told to stop before this call came is gone, and the one joined may have opened at the other writability.
            if (session is null || session.Writable != writable)
            {
                continue;
            }
            // open_program means "have it ready", so bring a suspended one back before answering.
            await EnsureResidentAsync(session, ct).ConfigureAwait(false);
            return session;
        }
    }

    /// <summary>
    /// Borrow the session for <paramref name="programId"/> for the duration of one call. A program
    /// that was suspended to free memory, or whose JVM died, is brought back from the persist store
    /// first (cached, so seconds rather than a re-analysis). Dispose the lease when the call completes.
    /// A JVM that died holding unsaved work refuses this one call, once, saying what went.
    /// </summary>
    public async Task<ProgramLease> LeaseAsync(string programId, CancellationToken ct)
    {
        while (true)
        {
            ProgramSession session;
            await _gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                if (!_byId.TryGetValue(programId, out var found))
                {
                    throw new McpException(
                        $"no program '{programId}'; call open_program first (list_programs shows what is known)");
                }
                found.NoticeDeath();
                // Take the lease under the same gate hold that saw it resident, or another call could
                // suspend it in between and hand this one a session with no JVM behind it.
                if (found.IsResident)
                {
                    // Whatever this call is, its caller's picture of the program is wrong until it knows.
                    if (found.ClaimUntoldDeath() is { } death)
                    {
                        throw new McpException(death.ToldOnTheNextCall(programId));
                    }
                    found.LastUsedUtc = DateTime.UtcNow;
                    Interlocked.Increment(ref found.BusyCount);
                    return new ProgramLease(found);
                }
                session = found;
            }
            finally
            {
                _gate.Release();
            }

            // Outside the gate: a resume starts a JVM, and holding the gate through that would stall
            // every other program's calls for its duration.
            await EnsureResidentAsync(session, ct).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Forget a program: free its JVM if it has one and drop its <c>program_id</c>. Refuses a program
    /// with unsaved markup unless <paramref name="force"/> is set (so a stray close can't silently
    /// discard analyst work). Note this is about the handle, not about memory — the pool already
    /// suspends idle programs on its own, and a suspended one costs nothing but a dictionary entry.
    /// A forced close also ends any write waiting on this program, and any script its caller has left.
    /// </summary>
    /// <returns>A death of its JVM that cost something and that nobody has been told of, or <c>null</c>.</returns>
    public async Task<JvmDeath?> CloseAsync(string programId, bool force, CancellationToken ct)
    {
        ProgramSession session;
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!_byId.TryGetValue(programId, out var found))
            {
                throw new McpException($"no program '{programId}' to close");
            }
            found.NoticeDeath();
            if (found.IsDirty && !force)
            {
                throw new McpException($"'{programId}' has unsaved changes; save_program first");
            }
            if (Volatile.Read(ref found.BusyCount) > (force ? Volatile.Read(ref found.CallsGivingWayToForce) : 0)
                || (found.IsRunningAScript && !force))
            {
                throw new McpException($"'{programId}' is busy with another call; cancel it, or retry once it finishes");
            }
            Unregister(found);
            session = found;
        }
        finally
        {
            _gate.Release();
        }
        session.EndWrites();
        await RecordDeathAsync(session).ConfigureAwait(false);
        await SafeDisposeAsync(session.Server).ConfigureAwait(false);
        return session.ClaimUntoldDeath();
    }

    /// <summary>
    /// What the caller of a call a JVM died under hears: what that means for the program, then how it died.
    /// That caller now knows, so the next call is not stopped to say it again.
    /// </summary>
    public string ExplainDeath(GhidraServerDiedException died)
    {
        ArgumentNullException.ThrowIfNull(died);
        _gate.Wait();
        try
        {
            foreach (var session in _byId.Values)
            {
                if (ReferenceEquals(session.Server, died.Server))
                {
                    session.NoticeDeath();
                    session.ClaimUntoldDeath();
                    return session.LastDeath!.ToldOnTheCallItEnded(session.ProgramId) + Environment.NewLine + died.Message;
                }
            }
            // No program behind it: an import, or a resume that had not published its JVM.
            return died.Message;
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>
    /// The processor languages this Ghidra install supports — the answer to "how is this id spelled",
    /// which <see cref="OpenAsync"/> needs for a headerless binary. Needs no open program, and the
    /// catalogue cannot change while the install does not, so it is fetched once per process: the
    /// first call pays for a short-lived JVM, later calls are free.
    /// </summary>
    public async Task<IReadOnlyList<GhidraLanguage>> LanguagesAsync(CancellationToken ct)
    {
        // Once even under concurrent callers, so the fetch cannot run on any one caller's token: every
        // other caller waits on this same task. Only an answer is kept, or one failure lasts the process.
        Task<IReadOnlyList<GhidraLanguage>> fetch;
        lock (_languagesGate)
        {
            fetch = _languages ??= FetchLanguagesAsync(_stopping.Token);
        }
        try
        {
            return await fetch.WaitAsync(ct).ConfigureAwait(false);
        }
        catch (Exception) when (fetch.IsFaulted || fetch.IsCanceled)
        {
            lock (_languagesGate)
            {
                if (ReferenceEquals(_languages, fetch))
                {
                    _languages = null;
                }
            }
            throw;
        }
    }

    private async Task<IReadOnlyList<GhidraLanguage>> FetchLanguagesAsync(CancellationToken ct)
    {
        await Task.Yield();
        // A scratch server rather than a borrowed session's: it takes no slot from the pool, cannot
        // disturb a program mid-analysis, and is gone before the answer is returned.
        var server = await GhidraServer.StartAsync(serverOptions, ct).ConfigureAwait(false);
        try
        {
            return await server.Client.ListLanguagesAsync(ct: ct).ConfigureAwait(false);
        }
        finally
        {
            await SafeDisposeAsync(server).ConfigureAwait(false);
        }
    }

    /// <summary>Every known session, resident or suspended (a snapshot).</summary>
    public IReadOnlyList<ProgramSession> OpenSessions()
    {
        _gate.Wait();
        try
        {
            foreach (var session in _byId.Values)
            {
                session.NoticeDeath();
            }
            return [.. _byId.Values];
        }
        finally
        {
            _gate.Release();
        }
    }

    // The long part of an open: runs OUTSIDE the gate so an import (minutes) never blocks reads on
    // other programs. Registration at the end retakes the gate briefly.
    private async Task<ProgramSession> OpenAndRegisterAsync(
        string sha, string sourcePath, bool writable, PersistStore.ImportSpec spec, CancellationToken ct)
    {
        await Task.Yield(); // release the caller's gate hold before doing any work
        try
        {
            using var importLock = await store.AcquireImportLockAsync(sha, ct).ConfigureAwait(false);
            // Another opener may have imported it while we waited for the lock, with its own placement.
            RefuseImportChange(sha, spec);
            var (server, name, opened, imported) = await OpenOrCreateAsync(sha, sourcePath, writable, spec, ct).ConfigureAwait(false);

            await _gate.WaitAsync(CancellationToken.None).ConfigureAwait(false);
            try
            {
                if (_disposed)
                {
                    await SafeDisposeAsync(server).ConfigureAwait(false);
                    throw new ObjectDisposedException(nameof(SessionManager));
                }
                var session = new ProgramSession
                {
                    ProgramId = ProgramSession.IdFor(sha),
                    Sha256 = sha,
                    SourcePath = sourcePath,
                    GprPath = store.GprPathFor(sha),
                    ProgramName = name,
                    // Read back from the store, not from the argument: for a cached open the argument
                    // is empty and the store holds what the binary was actually imported as.
                    Import = store.ReadImport(sha),
                    ImageBase = opened.ImageBase,
                    Functions = opened.FunctionCount,
                    RawImage = opened.RawImage,
                    Language = opened.LanguageId,
                    CompilerSpec = opened.CompilerSpec,
                    CreatedWith = opened.CreatedWith,
                    AnalyzedByServer = store.ReadAnalyzedByServer(sha),
                    Imported = imported,
                    Server = server,
                    Writable = writable,
                    LastUsedUtc = DateTime.UtcNow,
                };
                _byId[session.ProgramId] = session;
                _shaToId[sha] = session.ProgramId;
                return session;
            }
            finally
            {
                _gate.Release();
            }
        }
        catch (Exception failed) when (failed is not (OperationCanceledException or ObjectDisposedException))
        {
            if (await WhatIsSetAsideAsync(sha).ConfigureAwait(false) is { } aside)
            {
                throw new McpException($"{failed.Message} {aside}", failed);
            }
            throw;
        }
        finally
        {
            await _gate.WaitAsync(CancellationToken.None).ConfigureAwait(false);
            try { _opening.Remove(sha); }
            finally { _gate.Release(); }
        }
    }

    // An open that succeeds says this in prior_markup. One that fails gives its caller no program_id, and so
    // no way to ask, and its own words can read as if nothing was ever saved.
    private async Task<string?> WhatIsSetAsideAsync(string sha)
    {
        try
        {
            var aside = MarkupSummary.Of(await journal.ReadAsync(sha, CancellationToken.None).ConfigureAwait(false)).Quarantined;
            return aside.Count == 0
                ? null
                : "A damaged project of this binary is set aside, and may hold saved markup: " +
                  string.Join("; ", aside.Select(q => $"{q.Path} ({q.Reason})")) + ".";
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return null;   // the failure being reported is the one this call is about
        }
    }

    // Nobody stated anything at this open, so nobody asked for another program: without the file its journal names,
    // what got built would not be the program the journal's edits were made on, and every call after it would succeed.
    private static void RequireSeedFileUnchanged(ImportPlacement placement)
    {
        if (placement.SeedFile is not { } path)
        {
            return;
        }
        var now = File.Exists(path) ? SeedList.Read(path).Sha256 : null;
        if (now != placement.Seeds)
        {
            throw new McpException(
                $"the last import of this program applied seedFile '{path}' (sha256 {placement.Seeds}), and that file " +
                (now is null ? "is gone" : "now holds something else") +
                ". Put it back to rebuild the same program, or state the placement with whatever seedFile it should have now.");
        }
    }

    // The default file may change between imports, as adding to it is how a later one gets better. The open still has to
    // say so, as it can leave out functions the journal's edits were made on and otherwise reads as a faithful rebuild.
    private static ImportReport WithSeedsWarning(ImportReport? report, string? before, string? now) =>
        (report ?? new ImportReport { Warnings = [], Analyzers = [], Seeds = [] }) with
        {
            Warnings =
            [
                .. report?.Warnings ?? [],
                $"The last import applied seeds {before ?? "none"} and this one applied {now ?? "none"}, so this program can differ from the one the journal's edits were made on. replay_markup's baseline compares the two.",
            ],
        };

    // The language is chosen once, at import, and baked into the project. A caller who names a
    // different one for a cached binary is asking for something that will not happen — and would go on
    // believing it had, since everything afterwards succeeds. Naming the SAME id is the ordinary case
    // (an agent replaying its own recorded call after a restart) and passes silently.
    private void RefuseImportChange(string sha, PersistStore.ImportSpec wanted)
    {
        // Keyed on the program-name marker, not on the .gpr: a FAILED import leaves the project
        // behind, so the .gpr exists and IsAnalyzed says yes until Heal runs under the import lock.
        // Refusing on that would mean the first blind attempt at a headerless binary permanently
        // blocked the corrected one — which is exactly the sequence a caller walks.
        if (wanted.IsEmpty || store.ReadProgramName(sha) is null)
        {
            return;
        }
        var imported = store.ReadImport(sha);
        var differs =
            Conflict("languageId", wanted.LanguageId, imported.LanguageId, "left to its container", exact: true)
            ?? Conflict("baseAddress", wanted.BaseAddress, imported.BaseAddress, "left where the loader put it", exact: false)
            ?? Conflict("entryPoint", wanted.EntryPoint, imported.EntryPoint, "taken from the image base", exact: false)
            ?? Conflict("memoryPlan", MemoryPlanEntry.Canonical(wanted.MemoryPlan), MemoryPlanEntry.Canonical(imported.MemoryPlan), "absent", exact: true)
            ?? Conflict("analyzerOptions", MemoryPlanEntry.CanonicalAnalyzers(wanted.AnalyzerOptions), MemoryPlanEntry.CanonicalAnalyzers(imported.AnalyzerOptions), "absent", exact: true)
            // Only a file the caller named: the default one grows as a caller learns, and must not lock an old store.
            ?? Conflict("seedFile", wanted.SeedFile is null ? null : SeedList.Read(wanted.SeedFile).Sha256, imported.SeedsSha256, "absent", exact: true);
        if (differs is null)
        {
            return;
        }
        throw new McpException(
            $"{Short(sha)} is already imported {differs}. The processor, the base address, the entry point, the memory " +
            "plan, the analyzer options and the seeds are all fixed by the import — analysis follows from them, so " +
            "reopening cannot change any of them. Drop the " +
            "argument to open what is cached. Another placement is another project, and whether this one may go is for " +
            "whoever owns this store to decide: it may hold saved markup.");
    }

    // A value the caller did not supply is "don't care", not a conflict. Addresses compare by the
    // number they denote, so "0xFFFF3000" and "ffff3000" are the same request; a language id is a
    // literal and compares as one.
    private static string? Conflict(string name, string? wanted, string? imported, string whenAbsent, bool exact)
    {
        if (string.IsNullOrWhiteSpace(wanted))
        {
            return null;
        }
        var same = exact
            ? string.Equals(imported, wanted, StringComparison.OrdinalIgnoreCase)
            : string.Equals(AddressForm.Normalize(imported), AddressForm.Normalize(wanted), StringComparison.Ordinal);
        return same
            ? null
            : $"with {name} {(imported is null ? whenAbsent : $"'{imported}'")}, not '{wanted.Trim()}'";
    }

    // Ghidra has ~600 language ids and they are spelled exactly: "SuperH:BE:32:SH-2", not "sh2".
    private static async Task RequireKnownLanguageAsync(GhidraClient client, string languageId, CancellationToken ct)
    {
        var candidates = await client.ListLanguagesAsync(languageId, ct).ConfigureAwait(false);
        if (candidates.Any(l => string.Equals(l.Id, languageId, StringComparison.OrdinalIgnoreCase)))
        {
            return;
        }
        var near = candidates.Take(5).Select(l => l.Id).ToList();
        throw new McpException(
            $"'{languageId}' is not a Ghidra language id. " +
            (near.Count > 0
                ? $"Close matches: {string.Join(", ", near)}."
                : "Use list_languages with a processor name (e.g. 'superh') to find the right spelling."));
    }

    // The import is where a headerless binary fails, and Ghidra's own words for it —
    // "LoadException: No load spec found" — name neither the cause nor the cure.
    private static async Task<ProgramInfo> ImportAsync(
        GhidraServer server, string sourcePath, string projectDir, PersistStore.ImportSpec spec, SeedList? seeds, CancellationToken ct)
    {
        var languageId = spec.LanguageId?.Trim() ?? "";
        try
        {
            return await server.Client
                .CreateProjectAsync(
                    sourcePath,
                    projectDir,
                    PersistStore.ProjectName,
                    languageId,
                    baseAddress: spec.BaseAddress ?? "",
                    entryPoint: spec.EntryPoint ?? "",
                    plan: new ImportPlan
                    {
                        MemoryPlan = spec.MemoryPlan?.Select(entry => entry.ToRange()).ToList() ?? [],
                        AnalyzerOptions = spec.AnalyzerOptions ?? new Dictionary<string, bool>(),
                        CodeSeeds = seeds?.Code ?? [],
                        FunctionSeeds = seeds?.Functions ?? [],
                    },
                    ct: ct)
                .ConfigureAwait(false);
        }
        catch (GhidraException ex) when (ex is not GhidraServerDiedException)
        {
            throw new McpException(
                languageId.Length == 0
                    ? $"could not import {Path.GetFileName(sourcePath)}: {ex.Message}. If it is headerless — a raw " +
                      "image, a decrypted payload, a memory dump — Ghidra has no container to read the processor " +
                      "from and needs it named: pass languageId (list_languages finds the spelling, e.g. " +
                      "list_languages('superh') -> SuperH:BE:32:SH-2)."
                    : $"could not import {Path.GetFileName(sourcePath)} as '{languageId}': {ex.Message}",
                ex);
        }
    }

    private (string Sha, string SourcePath) ResolveInput(string shaOrPath)
    {
        if (File.Exists(shaOrPath))
        {
            var full = Path.GetFullPath(shaOrPath);
            return (PersistStore.Sha256OfFile(full), full);
        }
        // Anything not an existing file is treated as a content sha, and it lands in filesystem
        // paths (store directory, journal file) — so it must be a sha and nothing else. A model can
        // be steered into passing a path fragment here by the very binary it is reading.
        var sha = shaOrPath.Trim().ToLowerInvariant();
        if (!Sha256Pattern.IsMatch(sha))
        {
            throw new McpException(
                $"'{shaOrPath}' is neither an existing file nor a 64-character sha256; " +
                "pass a path to the binary, or the sha of one already in the store");
        }
        return (sha, resolver.ResolveSource(sha) ?? "");
    }

    private async Task<(GhidraServer Server, string ProgramName, ProgramInfo Opened, ImportOutcome? Imported)> OpenOrCreateAsync(
        string sha, string sourcePath, bool writable, PersistStore.ImportSpec spec, CancellationToken ct)
    {
        // Before trusting the cache: clear a lock whose owner is gone and clear away an entry a
        // killed import left half-written, so a previous crash can't make this open fail forever.
        if (store.Heal(sha) is { } quarantined)
        {
            await journal.AppendQuarantineAsync(sha, quarantined.Path, quarantined.Reason).ConfigureAwait(false);
        }

        var server = await GhidraServer.StartAsync(serverOptions, ct).ConfigureAwait(false);
        var importUnfinished = false;
        try
        {
            ImportOutcome? imported = null;
            if (!store.IsAnalyzed(sha))
            {
                if (string.IsNullOrEmpty(sourcePath))
                {
                    throw new McpException(
                        $"{Short(sha)} is not cached and its source binary could not be located; open_program with a path");
                }
                // A store wiped by hand leaves its placement on the journal's import line and nowhere else.
                var placementFromJournal = false;
                string? seedsLastTime = null;
                if (spec.IsEmpty && ImportLines.LastPlacement(await journal.ReadAsync(sha, ct).ConfigureAwait(false)) is { } placement)
                {
                    RequireSeedFileUnchanged(placement);
                    spec = placement.ToSpec();
                    placementFromJournal = true;
                    seedsLastTime = placement.Seeds;
                }
                var defaultSeeds = journal.SeedFilePathFor(sha);
                var seedPath = spec.SeedFile ?? (File.Exists(defaultSeeds) ? defaultSeeds : null);
                var seeds = seedPath is null ? null : SeedList.Read(seedPath);
                spec = spec with { SeedsSha256 = seeds?.Sha256 };
                var language = spec.LanguageId?.Trim() ?? "";
                if (language.Length > 0)
                {
                    // Checked here, against the server that is about to do the import, so a misspelled
                    // id fails now with the spelling in hand instead of inside the loader.
                    await RequireKnownLanguageAsync(server.Client, language, ct).ConfigureAwait(false);
                }
                importUnfinished = true;
                var created = await ImportAsync(server, sourcePath, store.DirectoryFor(sha), spec, seeds, ct)
                    .ConfigureAwait(false);
                var functions = await server.Client.ListFunctionsAsync(false, ct).ConfigureAwait(false);
                imported = new ImportOutcome(
                    created.Analyzed,
                    created.FunctionsBeforeAnalysis,
                    created.FunctionCount,
                    created.Name,
                    created.LanguageId,
                    created.CompilerSpec,
                    created.ImageBase,
                    spec.EntryPoint,
                    server.Info.GhidraVersion,
                    created.Entry)
                {
                    Instructions = created.InstructionCount,
                    FunctionEntries = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(
                        string.Join('\n', functions.Select(f => f.EntryPoint).Order(StringComparer.Ordinal))))),
                    Report = placementFromJournal && seedsLastTime != seeds?.Sha256
                        ? WithSeedsWarning(created.ImportReport, seedsLastTime, seeds?.Sha256)
                        : created.ImportReport,
                    Stated = spec,
                    PlacementFromJournal = placementFromJournal,
                };
                // Before the marker, which is what makes the project count: later opens are cached and
                // write nothing, so a project with no line would read as if old edits could be in it. A
                // kill in between leaves a spare line, beside the re-import Heal then forces.
                await journal.AppendImportAsync(sha, imported).ConfigureAwait(false);
                store.SaveProgramName(sha, created.Name);
                store.SaveImport(sha, spec with { CompilerSpec = created.CompilerSpec }, server.Info.ServerVersion);
                importUnfinished = false;
            }

            var name = store.ReadProgramName(sha)
                ?? throw new McpException($"cached project for {Short(sha)} is missing its program-name marker");
            var opened = await server.Client
                .OpenProgramAsync(name, projectPath: store.GprPathFor(sha), writable: writable, ct: ct)
                .ConfigureAwait(false);
            await RecordOpenAsync(sha, writable).ConfigureAwait(false);
            return (server, name, opened, imported);
        }
        catch
        {
            await SafeDisposeAsync(server).ConfigureAwait(false);
            // After the JVM, which holds the project. Left there, the next open could not tell it from a project whose marker went (D81).
            if (importUnfinished)
            {
                store.DiscardUnfinishedImport(sha);
            }
            throw;
        }
    }

    // Before any caller can reach this JVM, so no edit of its own lands above the line. A read-only JVM
    // cannot save, so nothing that follows it can vouch for anything and it has nothing to separate.
    private Task RecordOpenAsync(string sha, bool writable) =>
        writable ? journal.AppendWritableOpenAsync(sha) : Task.CompletedTask;

    private async Task RecordDeathAsync(ProgramSession session)
    {
        if (session.ClaimUnrecordedDeath() is { } death)
        {
            await journal.AppendJvmDeathAsync(session.Sha256, death.ExitCode, death.KilledFor, death.EditsHeld, death.ScriptsHeld).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Make sure a session has a live JVM behind it, starting one if it was suspended or died. The
    /// JVM start happens outside the gate; concurrent callers collapse onto one resume.
    /// </summary>
    private async Task EnsureResidentAsync(ProgramSession session, CancellationToken ct)
    {
        while (true)
        {
            Task resume;
            List<GhidraServer> toDispose = [];

            await _gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                if (session.IsResident)
                {
                    return;
                }
                session.NoticeDeath();
                if (session.Server is not null && Volatile.Read(ref session.BusyCount) > 0)
                {
                    throw new McpException($"'{session.ProgramId}' died while another call was using it; retry");
                }
                if (_resuming.TryGetValue(session.ProgramId, out var inFlight))
                {
                    resume = inFlight.WaitAsync(ct);
                }
                else
                {
                    if (ResidentCount + _opening.Count + _resuming.Count >= maxOpen)
                    {
                        var victim = PickEvictable() ?? throw NoSlot();
                        if (Suspend(victim) is { } spent)
                        {
                            toDispose.Add(spent);
                        }
                    }
                    var start = new SharedStart(stop => ResumeAsync(session, stop), _stopping.Token);
                    _resuming[session.ProgramId] = start;
                    resume = start.WaitAsync(ct);
                }
            }
            finally
            {
                _gate.Release();
            }

            foreach (var dead in toDispose)
            {
                await SafeDisposeAsync(dead).ConfigureAwait(false);
            }
            await resume.ConfigureAwait(false);
        }
    }

    // The JVM start, outside the gate. Registration of the result retakes it briefly.
    private async Task<ProgramSession> ResumeAsync(ProgramSession session, CancellationToken ct)
    {
        await Task.Yield(); // release the caller's gate hold before starting a JVM
        try
        {
            var stale = session.Server;
            var server = await GhidraServer.StartAsync(serverOptions, ct).ConfigureAwait(false);
            try
            {
                await server.Client
                    .OpenProgramAsync(session.ProgramName, projectPath: session.GprPath, writable: session.Writable, ct: ct)
                    .ConfigureAwait(false);
                await RecordDeathAsync(session).ConfigureAwait(false);
                await RecordOpenAsync(session.Sha256, session.Writable).ConfigureAwait(false);
            }
            catch
            {
                await SafeDisposeAsync(server).ConfigureAwait(false);
                throw;
            }

            await _gate.WaitAsync(CancellationToken.None).ConfigureAwait(false);
            try
            {
                if (_disposed)
                {
                    await SafeDisposeAsync(server).ConfigureAwait(false);
                    throw new ObjectDisposedException(nameof(SessionManager));
                }
                // close_program can land while this resume is off starting a JVM: it sees BusyCount 0
                // (the lease is only taken after residency) and no server to shut down, so it happily
                // unregisters. Publishing onto that session would strand a live 1.1 GB JVM outside
                // every count, list and disposal path. Throwing rather than returning quietly is
                // load-bearing: a silent return leaves the caller's loop starting resume after resume.
                if (!_byId.TryGetValue(session.ProgramId, out var current) || !ReferenceEquals(current, session))
                {
                    await SafeDisposeAsync(server).ConfigureAwait(false);
                    throw new McpException($"'{session.ProgramId}' was closed while it was starting up");
                }
                session.Server = server;
                session.ResumeCount++;
                // Keep it off the eviction block: a suspended session carries the oldest timestamp by
                // construction, so leaving it stale makes the program we just paid to restart the very
                // next victim — the retry loops then thrash under the workload this exists to serve.
                session.LastUsedUtc = DateTime.UtcNow;
            }
            finally
            {
                _gate.Release();
            }
            await SafeDisposeAsync(stale).ConfigureAwait(false);   // a corpse, if the JVM had died
            return session;
        }
        finally
        {
            await _gate.WaitAsync(CancellationToken.None).ConfigureAwait(false);
            try { _resuming.Remove(session.ProgramId); }
            finally { _gate.Release(); }
        }
    }

    // Called under the gate, when no slot can be freed. "Everything is busy" and "something is still
    // starting" both look full but call for opposite reactions: one needs the caller to save or close
    // a program, the other clears itself in seconds. Telling them apart keeps a timing condition from
    // sending an agent to the destructive tools.
    private McpException NoSlot() =>
        new(_opening.Count + _resuming.Count > 0
            ? $"all {maxOpen} program slots are taken and another program is still starting; retry shortly"
            : $"all {maxOpen} program slots are busy or hold unsaved changes; save_program or " +
              "close_program one before opening another");

    /// <summary>
    /// Free a session's JVM but keep the session. Called under the gate; returns the server to
    /// dispose outside it, or <c>null</c> if there was none. The descriptor stays registered, so the
    /// agent's program_id keeps working and the next call through it resumes from the cache.
    /// </summary>
    private static GhidraServer? Suspend(ProgramSession session)
    {
        var server = session.Server;
        session.Server = null;
        return server;
    }

    // Called under the gate. Only a resident, idle, clean session may give up its JVM.
    private ProgramSession? PickEvictable()
    {
        ProgramSession? victim = null;
        foreach (var s in _byId.Values)
        {
            if (!s.IsResident || s.IsDirty || Volatile.Read(ref s.BusyCount) > 0 || s.IsRunningAScript)
            {
                continue;
            }
            if (victim is null || s.LastUsedUtc < victim.LastUsedUtc)
            {
                victim = s;
            }
        }
        return victim;
    }

    // Called under the gate.
    private void Unregister(ProgramSession session)
    {
        _byId.Remove(session.ProgramId);
        if (_shaToId.TryGetValue(session.Sha256, out var id) && id == session.ProgramId)
        {
            _shaToId.Remove(session.Sha256);
        }
    }

    // Null is the ordinary case now: a suspended session has no server to shut down.
    private static async ValueTask SafeDisposeAsync(GhidraServer? server)
    {
        if (server is null)
        {
            return;
        }
        try { await server.DisposeAsync().ConfigureAwait(false); } catch (Exception) { /* best effort */ }
    }

    private static string Short(string sha) => sha.Length >= 12 ? sha[..12] : sha;

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        List<ProgramSession> open;
        List<Task> starting;
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_disposed)
            {
                return;
            }
            _disposed = true;
            _stopping.Cancel();
            open = [.. _byId.Values];
            starting = [.. _opening.Values.Concat(_resuming.Values).Select(start => start.Ended)];
            _byId.Clear();
            _shaToId.Clear();
        }
        finally
        {
            _gate.Release();
        }
        foreach (var session in open)
        {
            session.EndWrites();
            await SafeDisposeAsync(session.Server).ConfigureAwait(false);
        }
        lock (_languagesGate)
        {
            if (_languages is { } fetch)
            {
                starting.Add(Task.WhenAny(fetch));
            }
        }
        // A caller's cancel returns before its work has stopped, and left behind, that work's JVM holds the project (D82).
        await Task.WhenAll(starting).ConfigureAwait(false);
        _gate.Dispose();
        _stopping.Dispose();
    }
}

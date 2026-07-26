using System.Globalization;
using System.Text.RegularExpressions;
using Const24.GhidraSharp.Mcp.Provenance;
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

    internal ProgramLease(ProgramSession session)
    {
        Session = session;
    }

    /// <summary>The leased session.</summary>
    public ProgramSession Session { get; }

    /// <inheritdoc/>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _released, 1) == 0)
        {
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
    IProgramResolver resolver) : IAsyncDisposable
{
    private static readonly Regex Sha256Pattern = new("^[0-9a-f]{64}$", RegexOptions.Compiled);

    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Dictionary<string, ProgramSession> _byId = [];
    private readonly Dictionary<string, string> _shaToId = [];
    private readonly Dictionary<string, Task<ProgramSession>> _opening = [];
    private readonly Dictionary<string, Task> _resuming = [];
    private int _counter;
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

    /// <summary>The persist store backing this manager (for provenance/paths).</summary>
    public PersistStore Store => store;

    /// <summary>
    /// Open <paramref name="shaOrPath"/> (a content sha or a binary path) and return its session.
    /// A program already open at the requested writability is returned as-is. A fresh binary is
    /// imported+analyzed into the persist store (blocking, minutes); a cached one reopens in seconds.
    /// </summary>
    public async Task<ProgramSession> OpenAsync(string shaOrPath, bool writable, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(shaOrPath);
        var (sha, sourcePath) = ResolveInput(shaOrPath);

        while (true)
        {
            Task<ProgramSession> pending;
            ProgramSession? known = null;
            List<GhidraServer> toDispose = [];

            await _gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                ObjectDisposedException.ThrowIf(_disposed, this);

                if (_shaToId.TryGetValue(sha, out var openId) && _byId.TryGetValue(openId, out var open))
                {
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
                        if (Volatile.Read(ref open.BusyCount) > 0)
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
                    pending = inFlight;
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
                    pending = OpenAndRegisterAsync(sha, sourcePath, writable, ct);
                    _opening[sha] = pending;
                }
                else
                {
                    pending = Task.FromResult(known);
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
            // The in-flight open we joined may have opened at the other writability; loop and retry.
            if (session.Writable != writable)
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
                // Take the lease under the same gate hold that saw it resident, or another call could
                // suspend it in between and hand this one a session with no JVM behind it.
                if (found.IsResident && !found.Server!.HasExited)
                {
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
    /// </summary>
    public async Task CloseAsync(string programId, bool force, CancellationToken ct)
    {
        ProgramSession session;
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!_byId.TryGetValue(programId, out var found))
            {
                throw new McpException($"no program '{programId}' to close");
            }
            if (found.IsDirty && !force)
            {
                throw new McpException(
                    $"'{programId}' has unsaved changes; save_program first, or close_program with force to discard them");
            }
            if (Volatile.Read(ref found.BusyCount) > 0)
            {
                throw new McpException($"'{programId}' is busy with another call; retry once it finishes");
            }
            Unregister(found);
            session = found;
        }
        finally
        {
            _gate.Release();
        }
        await SafeDisposeAsync(session.Server).ConfigureAwait(false);
    }

    /// <summary>Every known session, resident or suspended (a snapshot).</summary>
    public IReadOnlyList<ProgramSession> OpenSessions()
    {
        _gate.Wait();
        try { return [.. _byId.Values]; }
        finally { _gate.Release(); }
    }

    // --- internals ---------------------------------------------------------------------------

    // The long part of an open: runs OUTSIDE the gate so an import (minutes) never blocks reads on
    // other programs. Registration at the end retakes the gate briefly.
    private async Task<ProgramSession> OpenAndRegisterAsync(
        string sha, string sourcePath, bool writable, CancellationToken ct)
    {
        await Task.Yield(); // release the caller's gate hold before doing any work
        try
        {
            using var importLock = await store.AcquireImportLockAsync(sha, ct).ConfigureAwait(false);
            var (server, name) = await OpenOrCreateAsync(sha, sourcePath, writable, ct).ConfigureAwait(false);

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
                    ProgramId = "prog_" + (++_counter).ToString(CultureInfo.InvariantCulture),
                    Sha256 = sha,
                    SourcePath = sourcePath,
                    GprPath = store.GprPathFor(sha),
                    ProgramName = name,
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
        finally
        {
            await _gate.WaitAsync(CancellationToken.None).ConfigureAwait(false);
            try { _opening.Remove(sha); }
            finally { _gate.Release(); }
        }
    }

    private (string Sha, string SourcePath) ResolveInput(string shaOrPath)
    {
        if (File.Exists(shaOrPath))
        {
            var full = Path.GetFullPath(shaOrPath);
            return (IdentityStamp.Sha256OfFile(full), full);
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

    private async Task<(GhidraServer Server, string ProgramName)> OpenOrCreateAsync(
        string sha, string sourcePath, bool writable, CancellationToken ct)
    {
        // Before trusting the cache: clear a lock whose owner is gone and discard an entry a
        // killed import left half-written, so a previous crash can't make this open fail forever.
        store.Heal(sha);

        var server = await GhidraServer.StartAsync(serverOptions, ct).ConfigureAwait(false);
        try
        {
            if (!store.IsAnalyzed(sha))
            {
                if (string.IsNullOrEmpty(sourcePath))
                {
                    throw new McpException(
                        $"{Short(sha)} is not cached and its source binary could not be located; open_program with a path");
                }
                var created = await server.Client
                    .CreateProjectAsync(sourcePath, store.DirectoryFor(sha), PersistStore.ProjectName, ct: ct)
                    .ConfigureAwait(false);
                store.SaveProgramName(sha, created.Name);
            }

            var name = store.ReadProgramName(sha)
                ?? throw new McpException($"cached project for {Short(sha)} is missing its program-name marker");
            await server.Client
                .OpenProgramAsync(name, projectPath: store.GprPathFor(sha), writable: writable, ct: ct)
                .ConfigureAwait(false);
            return (server, name);
        }
        catch
        {
            await SafeDisposeAsync(server).ConfigureAwait(false);
            throw;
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
                if (session.IsResident && !session.Server!.HasExited)
                {
                    return;
                }
                if (session.IsResident && Volatile.Read(ref session.BusyCount) > 0)
                {
                    throw new McpException($"'{session.ProgramId}' died while another call was using it; retry");
                }
                if (_resuming.TryGetValue(session.ProgramId, out var inFlight))
                {
                    resume = inFlight;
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
                    resume = ResumeAsync(session, ct);
                    _resuming[session.ProgramId] = resume;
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
    private async Task ResumeAsync(ProgramSession session, CancellationToken ct)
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
                // Clean by construction on the suspend path (nothing dirty is ever suspended). On the
                // crashed-JVM path the session may have been dirty and those edits are already gone
                // with the JVM; the reopened program is the saved state either way.
                session.IsDirty = false;
            }
            finally
            {
                _gate.Release();
            }
            await SafeDisposeAsync(stale).ConfigureAwait(false);   // a corpse, if the JVM had died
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
            if (!s.IsResident || s.IsDirty || Volatile.Read(ref s.BusyCount) > 0)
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
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_disposed)
            {
                return;
            }
            _disposed = true;
            open = [.. _byId.Values];
            _byId.Clear();
            _shaToId.Clear();
        }
        finally
        {
            _gate.Release();
        }
        foreach (var session in open)
        {
            await SafeDisposeAsync(session.Server).ConfigureAwait(false);
        }
        _gate.Dispose();
    }
}

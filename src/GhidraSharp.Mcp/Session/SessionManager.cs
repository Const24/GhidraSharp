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
    private int _counter;
    private bool _disposed;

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
            List<ProgramSession> toDispose = [];

            await _gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                ObjectDisposedException.ThrowIf(_disposed, this);

                if (_shaToId.TryGetValue(sha, out var openId) && _byId.TryGetValue(openId, out var open))
                {
                    if (open.Writable == writable)
                    {
                        open.LastUsedUtc = DateTime.UtcNow;
                        return open;
                    }
                    // Changing writability means a new JVM, so the old one goes — but never with
                    // unsaved markup on it, and never while a call is still running against it.
                    // Re-opening is how an agent recovers a lost handle; that must not cost work.
                    if (open.IsDirty)
                    {
                        throw new McpException(
                            $"'{open.ProgramId}' is open with unsaved changes; save_program before reopening it " +
                            $"{(writable ? "writable" : "read-only")} (list_programs shows what is open)");
                    }
                    if (Volatile.Read(ref open.BusyCount) > 0)
                    {
                        throw new McpException($"'{open.ProgramId}' is busy with another call; retry once it finishes");
                    }
                    Unregister(open);
                    toDispose.Add(open);
                }

                // An import already running for this sha: wait for it rather than starting a second.
                if (_opening.TryGetValue(sha, out var inFlight))
                {
                    pending = inFlight;
                }
                else
                {
                    if (_byId.Count + _opening.Count >= maxOpen)
                    {
                        var victim = PickEvictable()
                            ?? throw new McpException(
                                $"program pool is full ({maxOpen}) and every open program is busy or has unsaved " +
                                "changes; save_program or close_program one before opening another");
                        Unregister(victim);
                        toDispose.Add(victim);
                    }
                    pending = OpenAndRegisterAsync(sha, sourcePath, writable, ct);
                    _opening[sha] = pending;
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
                await SafeDisposeAsync(dead.Server).ConfigureAwait(false);
            }

            var session = await pending.ConfigureAwait(false);
            // The in-flight open we joined may have opened at the other writability; loop and retry.
            if (session.Writable == writable)
            {
                return session;
            }
        }
    }

    /// <summary>
    /// Borrow the session for <paramref name="programId"/> for the duration of one call. If its
    /// server JVM has died, the program is transparently reopened from the persist store first
    /// (cached, so seconds rather than a re-analysis). Dispose the lease when the call completes.
    /// </summary>
    public async Task<ProgramLease> LeaseAsync(string programId, CancellationToken ct)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_byId.TryGetValue(programId, out var session))
            {
                throw new McpException(
                    $"no open program '{programId}'; call open_program first (list_programs shows what is open)");
            }
            if (session.Server.HasExited)
            {
                if (Volatile.Read(ref session.BusyCount) > 0)
                {
                    throw new McpException($"'{programId}' died while another call was using it; retry");
                }
                await ReopenAsync(session, ct).ConfigureAwait(false);
            }
            session.LastUsedUtc = DateTime.UtcNow;
            Interlocked.Increment(ref session.BusyCount);
            return new ProgramLease(session);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Close a program and free its slot. Refuses a program with unsaved markup unless
    /// <paramref name="force"/> is set (so a stray close can't silently discard analyst work).</summary>
    public async Task CloseAsync(string programId, bool force, CancellationToken ct)
    {
        ProgramSession session;
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!_byId.TryGetValue(programId, out var found))
            {
                throw new McpException($"no open program '{programId}' to close");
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

    /// <summary>All currently open sessions (a snapshot).</summary>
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

    private async Task ReopenAsync(ProgramSession session, CancellationToken ct)
    {
        await SafeDisposeAsync(session.Server).ConfigureAwait(false);
        var server = await GhidraServer.StartAsync(serverOptions, ct).ConfigureAwait(false);
        try
        {
            await server.Client
                .OpenProgramAsync(session.ProgramName, projectPath: session.GprPath, writable: session.Writable, ct: ct)
                .ConfigureAwait(false);
            session.Server = server;
            session.IsDirty = false; // a crash lost any unsaved edits; the reopened program is the saved state
        }
        catch
        {
            await SafeDisposeAsync(server).ConfigureAwait(false);
            throw;
        }
    }

    // Called under the gate. Only an idle, clean, unused session may go.
    private ProgramSession? PickEvictable()
    {
        ProgramSession? victim = null;
        foreach (var s in _byId.Values)
        {
            if (s.IsDirty || Volatile.Read(ref s.BusyCount) > 0)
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

    private static async ValueTask SafeDisposeAsync(GhidraServer server)
    {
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

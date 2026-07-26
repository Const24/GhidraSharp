using System.Globalization;
using Const24.GhidraSharp.Mcp.Provenance;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Mcp.Session;

/// <summary>
/// Holds up to N programs open at once — one server JVM each, since Ghidra is
/// single-program-per-JVM — and routes every tool call by <c>program_id</c>. Cross-binary
/// navigation (a call chain spanning several DLLs) is the whole point, so several programs
/// stay open across many calls in one investigation.
/// </summary>
/// <remarks>
/// Opens are serialized (one at a time) — an interactive agent issues sequential calls, and
/// a first-analysis of a large binary blocks for minutes, so there is nothing to gain from
/// racing them. The cross-process lock in <see cref="PersistStore"/> guards against a second
/// server instance or a Ghidra GUI touching the same project.
/// </remarks>
public sealed class SessionManager(
    int maxOpen,
    GhidraServerOptions serverOptions,
    PersistStore store,
    IProgramResolver resolver) : IAsyncDisposable
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Dictionary<string, ProgramSession> _byId = [];
    private readonly Dictionary<string, string> _shaToId = [];
    private int _counter;
    private bool _disposed;

    /// <summary>The persist store backing this manager (for provenance/paths).</summary>
    public PersistStore Store => store;

    /// <summary>
    /// Open <paramref name="shaOrPath"/> (a content sha or a binary path) and return its session.
    /// Idempotent: a program already open at the requested writability is returned as-is. A fresh
    /// binary is imported+analyzed into the persist store (blocking, minutes); a cached one reopens
    /// in seconds.
    /// </summary>
    public async Task<ProgramSession> OpenAsync(string shaOrPath, bool writable, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(shaOrPath);
        var (sha, sourcePath) = ResolveInput(shaOrPath);

        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            // Already open? Reuse when writability matches; otherwise reopen at the new writability.
            if (_shaToId.TryGetValue(sha, out var openId) && _byId.TryGetValue(openId, out var open))
            {
                if (open.Writable == writable)
                {
                    open.LastUsedUtc = DateTime.UtcNow;
                    return open;
                }
                await DisposeSessionAsync(open).ConfigureAwait(false);
            }

            if (_byId.Count >= maxOpen && !TryEvictLruClean())
            {
                throw new McpException(
                    $"program pool is full ({maxOpen}) and every open program has unsaved changes; " +
                    "save_program or close_program one before opening another");
            }

            using (await store.AcquireImportLockAsync(sha, ct).ConfigureAwait(false))
            {
                var (server, name) = await OpenOrCreateAsync(sha, sourcePath, writable, ct).ConfigureAwait(false);
                var id = "prog_" + (++_counter).ToString(CultureInfo.InvariantCulture);
                var session = new ProgramSession
                {
                    ProgramId = id,
                    Sha256 = sha,
                    SourcePath = sourcePath,
                    GprPath = store.GprPathFor(sha),
                    ProgramName = name,
                    Server = server,
                    Writable = writable,
                    LastUsedUtc = DateTime.UtcNow,
                };
                _byId[id] = session;
                _shaToId[sha] = id;
                return session;
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>
    /// The live session for <paramref name="programId"/>. If its server JVM has died, the program
    /// is transparently reopened from the persist store onto a fresh server (the cache makes this
    /// a seconds-long reopen, not a re-analysis).
    /// </summary>
    public async Task<ProgramSession> GetAsync(string programId, CancellationToken ct)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_byId.TryGetValue(programId, out var session))
            {
                throw new McpException($"no open program '{programId}'; call open_program first");
            }
            if (session.Server.HasExited)
            {
                await ReopenAsync(session, ct).ConfigureAwait(false);
            }
            session.LastUsedUtc = DateTime.UtcNow;
            return session;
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
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!_byId.TryGetValue(programId, out var session))
            {
                return;
            }
            if (session.IsDirty && !force)
            {
                throw new McpException(
                    $"'{programId}' has unsaved changes; save_program first, or close_program with force to discard them");
            }
            await DisposeSessionAsync(session).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>All currently open sessions (a snapshot).</summary>
    public IReadOnlyList<ProgramSession> OpenSessions()
    {
        _gate.Wait();
        try { return [.. _byId.Values]; }
        finally { _gate.Release(); }
    }

    // --- internals (all called under _gate) -------------------------------------------------

    private (string Sha, string SourcePath) ResolveInput(string shaOrPath)
    {
        if (File.Exists(shaOrPath))
        {
            var full = Path.GetFullPath(shaOrPath);
            return (IdentityStamp.Sha256OfFile(full), full);
        }
        var sha = shaOrPath.Trim().ToLowerInvariant();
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

    private bool TryEvictLruClean()
    {
        ProgramSession? victim = null;
        foreach (var s in _byId.Values)
        {
            if (!s.IsDirty && (victim is null || s.LastUsedUtc < victim.LastUsedUtc))
            {
                victim = s;
            }
        }
        if (victim is null)
        {
            return false;
        }
        // Fire-and-forget dispose is unsafe here (we hold the gate); dispose synchronously-ish.
        DisposeSessionAsync(victim).AsTask().GetAwaiter().GetResult();
        return true;
    }

    private async ValueTask DisposeSessionAsync(ProgramSession session)
    {
        _byId.Remove(session.ProgramId);
        _shaToId.Remove(session.Sha256);
        await SafeDisposeAsync(session.Server).ConfigureAwait(false);
    }

    private static async ValueTask SafeDisposeAsync(GhidraServer server)
    {
        try { await server.DisposeAsync().ConfigureAwait(false); } catch (Exception) { /* best effort */ }
    }

    private static string Short(string sha) => sha.Length >= 12 ? sha[..12] : sha;

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_disposed)
            {
                return;
            }
            _disposed = true;
            foreach (var session in _byId.Values)
            {
                await SafeDisposeAsync(session.Server).ConfigureAwait(false);
            }
            _byId.Clear();
            _shaToId.Clear();
        }
        finally
        {
            _gate.Release();
            _gate.Dispose();
        }
    }
}

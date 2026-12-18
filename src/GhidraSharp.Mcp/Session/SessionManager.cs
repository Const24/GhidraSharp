using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Tools;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Mcp.Session;

/// <summary>
/// Holds up to N programs open at once — one server JVM each, since Ghidra is
/// single-program-per-JVM — and routes every tool call by <c>program_id</c>. Cross-binary
/// navigation (a call chain spanning several DLLs) is the whole point, so several programs
/// stay open across many calls in one investigation.
/// </summary>
/// <remarks>
/// Callers arrive concurrently: an agent can emit several tool calls in one turn. The lock is
/// therefore held only for bookkeeping — never across an import (minutes) or a client call — and
/// in-flight work is protected by leases rather than by holding the lock. Concurrent opens of one
/// placement of a binary collapse onto one import; the cross-process lock in <see cref="PersistStore"/> does the
/// same across server instances.
/// </remarks>
public sealed partial class SessionManager(
    int maxOpen,
    GhidraServerOptions serverOptions,
    PersistStore store,
    IProgramResolver resolver,
    MarkupJournal journal,
    Func<string, string?>? environment = null,
    Func<string?>? client = null) : IAsyncDisposable
{
    private readonly SemaphoreSlim _gate = new(1, 1);

    /// <summary>How many programs may hold a JVM at once.</summary>
    public int MaxOpen => maxOpen;
    private readonly Dictionary<string, ProgramSession> _byId = [];
    // Both by store key, so each placement of one binary is a program of its own (D123).
    private readonly Dictionary<string, string> _keyToId = [];
    private readonly Dictionary<string, SharedStart> _opening = [];
    private readonly Dictionary<string, SharedStart> _resuming = [];
    private readonly Lock _languagesGate = new();
    private readonly CancellationTokenSource _stopping = new();
    private int _separateCopies;
    // By the filter the server compared over; "" is the whole catalog, uncompared.
    private readonly Dictionary<string, Task<IReadOnlyList<GhidraLanguage>>> _languages = new(StringComparer.OrdinalIgnoreCase);
    // Set under the gate, and read under it by every entry point.
    private bool _disposed;
    private readonly Lock _ending = new();
    private Task? _end;

    /// <summary>The persist store backing this manager.</summary>
    public PersistStore Store => store;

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
                RefuseOnceDisposed();
                if (!_byId.TryGetValue(programId, out var found))
                {
                    throw new McpException(
                        $"no program '{programId}' is open; call open_program with its path or sha256 first (list_store lists " +
                        "every binary this server has imported, and a program_id is prog_ and the first sixteen hex digits of its " +
                        "sha256, then for an import after the first a dash and its tag, which the placement it was opened with reopens; a separate " +
                        "copy's id goes with the copy)");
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
    /// <returns>A death of its JVM that nobody has been told of, and what a forced close discarded.</returns>
    public async Task<ClosedProgram> CloseAsync(string programId, bool force, CancellationToken ct)
    {
        ProgramSession session;
        SharedStart? resuming;
        UnsavedWork discarded;
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            RefuseOnceDisposed();
            if (!_byId.TryGetValue(programId, out var found))
            {
                throw new McpException($"no program '{programId}' to close");
            }
            found.NoticeDeath();
            discarded = found.Unsaved;
            if (discarded.Any && !force)
            {
                throw new McpException(UnsavedRefusal(programId, discarded));
            }
            if (Volatile.Read(ref found.BusyCount) > (force ? Volatile.Read(ref found.CallsGivingWayToForce) : 0)
                || (found.IsRunningAScript && !force))
            {
                throw new McpException($"'{programId}' is busy with another call; cancel it, or retry once it finishes");
            }
            Unregister(found);
            session = found;
            resuming = _resuming.GetValueOrDefault(programId);
        }
        finally
        {
            _gate.Release();
        }
        session.EndWrites();
        await RecordDeathAsync(session).ConfigureAwait(false);
        await SafeDisposeAsync(session.Server).ConfigureAwait(false);
        await DeleteCopyAsync(session, resuming).ConfigureAwait(false);
        return new ClosedProgram(session.ClaimUntoldDeath(), discarded);
    }

    // The work is every caller's, as the program is (D139), so the way round keeps it for them and gives this caller
    // the program apart from it. It names no way to discard it (D46).
    private static string UnsavedRefusal(string programId, UnsavedWork unsaved) =>
        $"'{programId}' holds {unsaved.WithNoSaveAfter}, which every caller of this program shares; save_program keeps " +
        $"{unsaved.Them}. To work apart from {unsaved.Them}, open_program with separateCopy opens a read-only copy of the " +
        "program as last saved, and with asImported one as its import left it.";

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
            RefuseOnceDisposed();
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
    /// catalog cannot change while the install does not, so it is fetched once per process: the
    /// first call pays for a short-lived JVM, later calls are free.
    /// </summary>
    public Task<IReadOnlyList<GhidraLanguage>> LanguagesAsync(CancellationToken ct) => LanguagesAsync("", ct);

    /// <summary>
    /// The languages a filter matches, each with what the other variants of its processor decode that it does not
    /// (<see cref="GhidraLanguage.NotDecoded"/>); an empty filter is the whole catalog, not compared. A comparison loads
    /// every language it compares, so it is asked for a filter only, and kept per filter as the catalog is.
    /// </summary>
    public async Task<IReadOnlyList<GhidraLanguage>> LanguagesAsync(string comparedFilter, CancellationToken ct)
    {
        var key = comparedFilter.Trim();
        // Once even under concurrent callers, so the fetch cannot run on any one caller's token: every
        // other caller waits on this same task. Only an answer is kept, or one failure lasts the process.
        // Made under the gate, so a dispose that has begun sees every fetch it has to wait for.
        Task<IReadOnlyList<GhidraLanguage>>? fetch;
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            RefuseOnceDisposed();
            lock (_languagesGate)
            {
                if (!_languages.TryGetValue(key, out fetch))
                {
                    fetch = FetchLanguagesAsync(key, _stopping.Token);
                    _languages[key] = fetch;
                }
            }
        }
        finally
        {
            _gate.Release();
        }
        try
        {
            return await fetch.WaitAsync(ct).ConfigureAwait(false);
        }
        catch (Exception) when (fetch.IsFaulted || fetch.IsCanceled)
        {
            lock (_languagesGate)
            {
                if (_languages.TryGetValue(key, out var kept) && ReferenceEquals(kept, fetch))
                {
                    _languages.Remove(key);
                }
            }
            throw;
        }
    }

    private async Task<IReadOnlyList<GhidraLanguage>> FetchLanguagesAsync(string comparedFilter, CancellationToken ct)
    {
        await Task.Yield();
        // A scratch server rather than a borrowed session's: it takes no slot from the pool, cannot
        // disturb a program mid-analysis, and is gone before the answer is returned.
        var server = await StartServerAsync(ct).ConfigureAwait(false);
        try
        {
            return comparedFilter.Length == 0
                ? await server.Client.ListLanguagesAsync(ct: ct).ConfigureAwait(false)
                : await server.Client.ListLanguagesAsync(comparedFilter, compareVariants: true, ct).ConfigureAwait(false);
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
            RefuseOnceDisposed();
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

    // Called under the gate.
    private void Unregister(ProgramSession session)
    {
        _byId.Remove(session.ProgramId);
        if (_keyToId.TryGetValue(session.StoreKey, out var id) && id == session.ProgramId)
        {
            _keyToId.Remove(session.StoreKey);
        }
    }

    // A start that fails says what this process's environment lacks: the client that started it may have passed on only
    // part of the user's, and the JVM's own words cannot say so. One refused for the server it ran says which server
    // that was and what chose it: an older one named by a flag or a variable wins over the one beside the dll without a word.
    private async Task<GhidraServer> StartServerAsync(CancellationToken ct)
    {
        try
        {
            return await GhidraServer.StartAsync(serverOptions, ct).ConfigureAwait(false);
        }
        catch (Exception e) when (e is not (OperationCanceledException or McpException) && WhatAStartLacked(e) is { } more)
        {
            // The client refuses a start that found no server in a library user's words, its package and its options.
            // This process is the tool, so the tool user's fix leads there and the client's words follow it (D185).
            throw new McpException(
                e is InvalidOperationException && ServerDiagnostics.NoServerLocated(serverOptions)
                    ? $"{more}\nFor a program built on the client library instead: {e.Message}"
                    : $"{e.Message}\n{more}",
                e);
        }
    }

    // InvalidOperationException is what a server that names no port, as one older than this client does, fails a start with
    // (B24), and what a JVM that exited before listening does too: the type does not say which, so neither does the line.
    private string? WhatAStartLacked(Exception failure)
    {
        // A start refused before java ran, for its command line, a path Ghidra cannot work from or the folder java runs
        // in, started no server, so there is none to name: what to change is what the check's remedy says.
        var (refused, remedy) = failure is InvalidOperationException or IOException
            ? ServerDiagnostics.StartRefused(serverOptions)
            : (false, null);
        var lines = new[]
        {
            refused
                ? remedy
                : failure is GhidraServerTooOldException or InvalidOperationException
                    ? ServerDiagnostics.ServerStarted(serverOptions, knownOlder: failure is GhidraServerTooOldException)
                    : null,
            failure is IOException ? ServerDiagnostics.NamedServerGone(serverOptions) : null,
            ServerDiagnostics.StartHint(serverOptions, environment ?? Environment.GetEnvironmentVariable),
        }.OfType<string>().ToList();
        return lines.Count == 0 ? null : string.Join('\n', lines);
    }

    // Null is the ordinary case: a suspended session has no server to shut down.
    private static async ValueTask SafeDisposeAsync(GhidraServer? server)
    {
        if (server is null)
        {
            return;
        }
        try { await server.DisposeAsync().ConfigureAwait(false); } catch (Exception) { /* best effort */ }
    }

    private static string Short(string sha) => sha.Length >= 12 ? sha[..12] : sha;

    // Called under the gate by every entry point: once a dispose has begun, a call that waited for the gate gets this
    // rather than a gate or a token that went with the manager.
    private void RefuseOnceDisposed() => ObjectDisposedException.ThrowIf(_disposed, this);

    /// <summary>
    /// Ends every program's JVM and waits for every start under way. Safe to call more than once, and at once from several
    /// callers: the first call starts the end, and every call returns it.
    /// </summary>
    public ValueTask DisposeAsync()
    {
        // Started off this lock, as the end runs whatever the stop's cancel wakes.
        lock (_ending)
        {
            _end ??= Task.Run(EndAsync);
            return new ValueTask(_end);
        }
    }

    // The gate and the stop are kept, not disposed: neither holds a handle here, and a call still queued on the gate
    // takes it after the end and is refused as disposed, where a disposed gate failed it in the gate's own words.
    private async Task EndAsync()
    {
        List<ProgramSession> open;
        List<Task> starting;
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            _disposed = true;
            _stopping.Cancel();
            open = [.. _byId.Values];
            starting = [.. _opening.Values.Concat(_resuming.Values).Select(start => start.Ended)];
            _byId.Clear();
            _keyToId.Clear();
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
            foreach (var fetch in _languages.Values)
            {
                starting.Add(Task.WhenAny(fetch));
            }
        }
        // A caller's cancel returns before its work has stopped, and left behind, that work's JVM holds the project (D82).
        await Task.WhenAll(starting).ConfigureAwait(false);
        foreach (var session in open)
        {
            await DeleteCopyAsync(session, resuming: null).ConfigureAwait(false);
        }
    }
}

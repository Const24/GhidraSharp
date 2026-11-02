using ModelContextProtocol;

namespace Const24.GhidraSharp.Mcp.Session;

public sealed partial class SessionManager
{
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
}

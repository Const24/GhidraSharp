using ModelContextProtocol;

namespace Const24.GhidraSharp.Mcp.Session;

public sealed partial class SessionManager
{
    /// <summary>
    /// Open a read-only copy of the project of <paramref name="shaOrPath"/>, for a project another process holds: what
    /// that process last saved, to read now rather than once it lets go. The copy is deleted when the program is closed,
    /// and nothing done on it reaches the project. A program this server has open already is returned as it is, as a
    /// copy is for a project held elsewhere. One whose JVM this server let go, suspended or dead, is brought back, and if
    /// another process has taken the project meanwhile, the copy takes its place under the same program_id, with any
    /// death of that JVM nobody has been told of.
    /// </summary>
    /// <param name="shaOrPath">A content sha256 already in the store, or a path to a binary that is.</param>
    /// <param name="import">Checked against how the binary was imported, as for <see cref="OpenAsync"/>.</param>
    /// <param name="ct">Cancellation token.</param>
    public async Task<ProgramSession> OpenSnapshotAsync(
        string shaOrPath, PersistStore.ImportSpec? import = null, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(shaOrPath);
        var (sha, sourcePath) = ResolveInput(shaOrPath);
        RefuseImportChange(sha, import ?? new PersistStore.ImportSpec(null, null, null));

        JvmDeath? carried = null;
        while (true)
        {
            Task<ProgramSession?> pending;
            var joined = false;
            List<GhidraServer> toDispose = [];

            await _gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                if (_shaToId.TryGetValue(sha, out var openId) && _byId.TryGetValue(openId, out var open))
                {
                    open.NoticeDeath();
                    open.LastUsedUtc = DateTime.UtcNow;
                    pending = Task.FromResult<ProgramSession?>(open);
                }
                else if (_opening.TryGetValue(sha, out var inFlight))
                {
                    pending = inFlight.WaitAsync(ct);
                    joined = true;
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
                    var start = new SharedStart(stop => SnapshotAndRegisterAsync(sha, sourcePath, stop), _stopping.Token);
                    _opening[sha] = start;
                    pending = start.WaitAsync(ct);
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

            ProgramSession? session;
            try
            {
                session = await pending.ConfigureAwait(false);
            }
            catch (Exception) when (joined && !ct.IsCancellationRequested)
            {
                // The open joined was this server's own of the project itself, refused as another process holds it,
                // which is what a copy is for.
                continue;
            }
            if (session is null)
            {
                continue;
            }
            try
            {
                await EnsureResidentAsync(session, ct).ConfigureAwait(false);
            }
            catch (ProjectHeldException) when (session.Snapshot is null)
            {
                // This server's own session of the project had let its JVM go, and another process took the project
                // meanwhile: what a copy is for. Returned as it is, it met that refusal again with the same advice.
                carried = await GiveWayToCopyAsync(session).ConfigureAwait(false) ?? carried;
                continue;
            }
            if (carried is not null)
            {
                session.InheritUntoldDeath(carried);
            }
            return session;
        }
    }

    /// <summary>
    /// Open a read-only copy of the project of <paramref name="shaOrPath"/> as it was last saved, under a program_id of its
    /// own, whoever holds the project: this server, another process, or nobody. A session this server has of the program
    /// stays as it is for whoever uses it, and none of what it holds unsaved is in the copy. Each call takes another copy,
    /// on a JVM of its own, and closing it deletes it.
    /// </summary>
    /// <param name="shaOrPath">A content sha256 already in the store, or a path to a binary that is.</param>
    /// <param name="import">Checked against how the binary was imported, as for <see cref="OpenAsync"/>.</param>
    /// <param name="ct">Cancellation token.</param>
    public async Task<ProgramSession> OpenSeparateCopyAsync(
        string shaOrPath, PersistStore.ImportSpec? import = null, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(shaOrPath);
        var (sha, sourcePath) = ResolveInput(shaOrPath);
        RefuseImportChange(sha, import ?? new PersistStore.ImportSpec(null, null, null));

        SharedStart start;
        List<GhidraServer> toDispose = [];
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (ResidentCount + _opening.Count + _resuming.Count >= maxOpen)
            {
                var victim = PickEvictable() ?? throw NoSlot();
                if (Suspend(victim) is { } spent)
                {
                    toDispose.Add(spent);
                }
            }
            // Keyed by its id, which no content hash equals, so an open of the program never joins it and the slot is counted.
            var copyId = ProgramSession.CopyIdFor(sha, ++_separateCopies);
            start = new SharedStart(stop => SnapshotAndRegisterAsync(sha, sourcePath, stop, copyId), _stopping.Token);
            _opening[copyId] = start;
        }
        finally
        {
            _gate.Release();
        }

        foreach (var dead in toDispose)
        {
            await SafeDisposeAsync(dead).ConfigureAwait(false);
        }
        return await start.WaitAsync(ct).ConfigureAwait(false)
            ?? throw new McpException("the server is shutting down; the copy was not opened");
    }

    // Ends a session of the project itself that has no JVM, as close_program would, for a copy to take its place. Returns
    // its death nobody has been told of. Nothing is ended when it is gone or back already, and the caller looks again.
    private async Task<JvmDeath?> GiveWayToCopyAsync(ProgramSession session)
    {
        await _gate.WaitAsync(CancellationToken.None).ConfigureAwait(false);
        try
        {
            if (!_byId.TryGetValue(session.ProgramId, out var current) || !ReferenceEquals(current, session))
            {
                return null;
            }
            session.NoticeDeath();
            if (session.IsResident || _resuming.ContainsKey(session.ProgramId))
            {
                return null;
            }
            if (Volatile.Read(ref session.BusyCount) > 0 || session.IsRunningAScript)
            {
                throw new McpException($"'{session.ProgramId}' is busy with another call; retry once it finishes");
            }
            Unregister(session);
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

    private async Task<ProgramSession> SnapshotAndRegisterAsync(string sha, string sourcePath, CancellationToken ct, string? copyId = null)
    {
        await Task.Yield(); // release the caller's gate hold before doing any work
        try
        {
            // Before the import lock, whose taking makes the entry's folder.
            var notInStore = new McpException(
                $"{Short(sha)} has no project in the store to copy; open_program it without snapshot, which imports it");
            if (!store.IsAnalyzed(sha))
            {
                throw notInStore;
            }
            ProjectSnapshot copy;
            string? markedName;
            // Not while another opener imports it, or heals it, so that what is copied is a project and not one being made.
            using (await store.AcquireImportLockAsync(sha, ct).ConfigureAwait(false))
            {
                if (!store.IsAnalyzed(sha) || !store.IsImportFinished(sha))
                {
                    throw notInStore;
                }
                markedName = store.ReadProgramName(sha);
                copy = ProjectSnapshot.Take(store.SnapshotsDirectory, store.DirectoryFor(sha), sha, ct);
            }

            GhidraServer? server = null;
            try
            {
                server = await StartServerAsync(ct).ConfigureAwait(false);
                // With the marker gone the copy is opened by the hash its program records, and no marker is written into an
                // entry another process holds.
                var opened = markedName is null
                    ? await OpenProjectBySha256Async(server, sha, copy.GprPath, writable: false, ct).ConfigureAwait(false)
                    : await OpenProjectAsync(server, markedName, copy.GprPath, writable: false, ct).ConfigureAwait(false);
                var name = markedName ?? NameInProject(opened);
                await _gate.WaitAsync(CancellationToken.None).ConfigureAwait(false);
                try
                {
                    ObjectDisposedException.ThrowIf(_disposed, this);
                    return Register(sha, sourcePath, copy.GprPath, name, opened, imported: null, server, writable: false, copy, copyId);
                }
                finally
                {
                    _gate.Release();
                }
            }
            catch
            {
                await SafeDisposeAsync(server).ConfigureAwait(false);
                await copy.DeleteAsync().ConfigureAwait(false);
                throw;
            }
        }
        finally
        {
            await _gate.WaitAsync(CancellationToken.None).ConfigureAwait(false);
            try { _opening.Remove(copyId ?? sha); }
            finally { _gate.Release(); }
        }
    }

    // An open that did not ask for a copy is never handed one, and the copy has the program_id the project would.
    private static McpException CopyInTheWay(string programId) =>
        new($"'{programId}' is open here as a read-only copy of its project (snapshot); close_program it, then open " +
            "it again to open the project itself");

    // After the JVM that had the copy open has gone, and after any resume of it has given up.
    private static async Task DeleteCopyAsync(ProgramSession session, SharedStart? resuming)
    {
        if (session.Snapshot is not { } copy)
        {
            return;
        }
        if (resuming is not null)
        {
            await resuming.Ended.ConfigureAwait(false);
        }
        await copy.DeleteAsync().ConfigureAwait(false);
    }
}

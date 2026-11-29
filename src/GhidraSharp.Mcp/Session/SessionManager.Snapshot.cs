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
        var spec = import ?? new PersistStore.ImportSpec(null, null, null);

        JvmDeath? carried = null;
        while (true)
        {
            // On every pass, as for OpenAsync: an open this call joined can have taken the placement chosen.
            var key = KeyFor(sha, spec);
            RefuseImportChange(key, spec);
            Task<ProgramSession?> pending;
            var joined = false;
            List<GhidraServer> toDispose = [];

            await _gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                if (_keyToId.TryGetValue(key, out var openId) && _byId.TryGetValue(openId, out var open))
                {
                    open.NoticeDeath();
                    open.LastUsedUtc = DateTime.UtcNow;
                    pending = Task.FromResult<ProgramSession?>(open);
                }
                else if (_opening.TryGetValue(key, out var inFlight))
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
                    var start = new SharedStart(stop => SnapshotAndRegisterAsync(key, sourcePath, spec, stop), _stopping.Token);
                    _opening[key] = start;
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
            catch (Exception e) when (e is PlacementTakenException || (joined && !ct.IsCancellationRequested))
            {
                // The open joined was this server's own of the project itself, refused as another process holds it,
                // which is what a copy is for; or the placement chosen went to another key meanwhile (D123).
                continue;
            }
            if (session is null || (joined && KeyFor(sha, spec) != key))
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
        var spec = import ?? new PersistStore.ImportSpec(null, null, null);

        while (true)
        {
            // The copy is of the placement the call states: the first import, or another (D123).
            var key = KeyFor(sha, spec);
            RefuseImportChange(key, spec);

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
                // Keyed by its id, which no store key equals, so an open of the program never joins it and the slot is counted.
                var copyId = ProgramSession.CopyIdFor(key, ++_separateCopies);
                start = new SharedStart(stop => SnapshotAndRegisterAsync(key, sourcePath, spec, stop, copyId), _stopping.Token);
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
            try
            {
                return await start.WaitAsync(ct).ConfigureAwait(false)
                    ?? throw new McpException("the server is shutting down; the copy was not opened");
            }
            catch (PlacementTakenException)
            {
                // The placement went to another key between choosing and copying (D123): choose again.
            }
        }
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

    private async Task<ProgramSession> SnapshotAndRegisterAsync(string key, string sourcePath, PersistStore.ImportSpec spec, CancellationToken ct, string? copyId = null)
    {
        await Task.Yield(); // release the caller's gate hold before doing any work
        try
        {
            // Before the import lock, whose taking makes the entry's folder.
            var notInStore = new McpException(
                $"{Short(key)} has no project in the store to copy; open_program it without {(copyId is null ? "snapshot" : "separateCopy")}, " +
                "which imports it");
            if (!store.IsAnalyzed(key))
            {
                throw notInStore;
            }
            ProjectSnapshot copy;
            string? markedName;
            // Not while another opener imports it, or heals it, so that what is copied is a project and not one being made.
            using (await store.AcquireImportLockAsync(key, ct).ConfigureAwait(false))
            {
                if (!store.IsAnalyzed(key) || !store.IsImportFinished(key))
                {
                    throw notInStore;
                }
                if (KeyFor(PersistStore.Sha256OfKey(key), spec) != key)
                {
                    throw new PlacementTakenException();
                }
                markedName = store.ReadProgramName(key);
                copy = ProjectSnapshot.Take(store.SnapshotsDirectory, store.DirectoryFor(key), PersistStore.Sha256OfKey(key), ct);
            }

            GhidraServer? server = null;
            try
            {
                server = await StartServerAsync(ct).ConfigureAwait(false);
                // With the marker gone the copy is opened by the hash its program records, and no marker is written into an
                // entry another process holds.
                var opened = markedName is null
                    ? await OpenProjectBySha256Async(server, PersistStore.Sha256OfKey(key), copy.GprPath, writable: false, ct, store.DirectoryFor(key)).ConfigureAwait(false)
                    : await OpenProjectAsync(server, markedName, copy.GprPath, writable: false, ct, store.DirectoryFor(key)).ConfigureAwait(false);
                var name = markedName ?? NameInProject(opened);
                await _gate.WaitAsync(CancellationToken.None).ConfigureAwait(false);
                try
                {
                    ObjectDisposedException.ThrowIf(_disposed, this);
                    return Register(key, sourcePath, copy.GprPath, name, opened, imported: null, server, writable: false, copy, copyId);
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
            try { _opening.Remove(copyId ?? key); }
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

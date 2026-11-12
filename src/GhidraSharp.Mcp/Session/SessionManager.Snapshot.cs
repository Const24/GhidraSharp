using ModelContextProtocol;

namespace Const24.GhidraSharp.Mcp.Session;

public sealed partial class SessionManager
{
    /// <summary>
    /// Open a read-only copy of the project of <paramref name="shaOrPath"/>, for a project another process holds: what
    /// that process last saved, to read now rather than once it lets go. The copy is deleted when the program is closed,
    /// and nothing done on it reaches the project. A program this server has open already is returned as it is, as a
    /// copy is for a project held elsewhere.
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
            await EnsureResidentAsync(session, ct).ConfigureAwait(false);
            return session;
        }
    }

    private async Task<ProgramSession> SnapshotAndRegisterAsync(string sha, string sourcePath, CancellationToken ct)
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
            string name;
            // Not while another opener imports it, or heals it, so that what is copied is a project and not one being made.
            using (await store.AcquireImportLockAsync(sha, ct).ConfigureAwait(false))
            {
                name = (store.IsAnalyzed(sha) ? store.ReadProgramName(sha) : null) ?? throw notInStore;
                copy = ProjectSnapshot.Take(store.SnapshotsDirectory, store.DirectoryFor(sha), sha, ct);
            }

            GhidraServer? server = null;
            try
            {
                server = await GhidraServer.StartAsync(serverOptions, ct).ConfigureAwait(false);
                var opened = await OpenProjectAsync(server, name, copy.GprPath, writable: false, ct).ConfigureAwait(false);
                await _gate.WaitAsync(CancellationToken.None).ConfigureAwait(false);
                try
                {
                    ObjectDisposedException.ThrowIf(_disposed, this);
                    return Register(sha, sourcePath, copy.GprPath, name, opened, imported: null, server, writable: false, copy);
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
            try { _opening.Remove(sha); }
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

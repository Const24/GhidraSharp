using System.Text.RegularExpressions;
using Const24.GhidraSharp.Mcp.Markup;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Mcp.Session;

public sealed partial class SessionManager
{
    private static readonly Regex Sha256Pattern = new("^[0-9a-f]{64}$", RegexOptions.Compiled);

    /// <summary>
    /// Open <paramref name="shaOrPath"/> (a content sha or a binary path) and return its session.
    /// A program already open at the requested writability is returned as-is, and one open as a copy from
    /// <see cref="OpenSnapshotAsync"/> is refused. A fresh binary is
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
            var joined = false;
            List<GhidraServer> toDispose = [];

            await _gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                ObjectDisposedException.ThrowIf(_disposed, this);

                if (_shaToId.TryGetValue(sha, out var openId) && _byId.TryGetValue(openId, out var open))
                {
                    if (open.Snapshot is not null)
                    {
                        throw CopyInTheWay(open.ProgramId);
                    }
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
                    joined = true;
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
            // The import joined placed the binary as its own caller said, and nothing had recorded that when this call
            // checked: a second caller naming another base got the first one's program, and no word of it.
            if (joined && session is not null)
            {
                RefuseImportChange(sha, spec);
                if (session.Snapshot is not null)
                {
                    throw CopyInTheWay(session.ProgramId);
                }
            }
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
                return Register(sha, sourcePath, store.GprPathFor(sha), name, opened, imported, server, writable, snapshot: null);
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

    // Called under the gate, once the project at gprPath has opened on server. A separate copy comes with an id of its own,
    // and an open of the program by its content never finds it.
    private ProgramSession Register(
        string sha, string sourcePath, string gprPath, string name, ProgramInfo opened, ImportOutcome? imported,
        GhidraServer server, bool writable, ProjectSnapshot? snapshot, string? copyId = null)
    {
        var session = new ProgramSession
        {
            ProgramId = copyId ?? ProgramSession.IdFor(sha),
            Sha256 = sha,
            SourcePath = sourcePath,
            GprPath = gprPath,
            Snapshot = snapshot,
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
        if (copyId is null)
        {
            _shaToId[sha] = session.ProgramId;
        }
        return session;
    }

    // Every open of a project goes through here, the first and each resume, as another process can take it in between.
    private static Task<ProgramInfo> OpenProjectAsync(
        GhidraServer server, string programName, string gprPath, bool writable, CancellationToken ct) =>
        TakeProjectAsync(server, gprPath, writable, () => server.Client.OpenProgramAsync(programName, projectPath: gprPath, writable: writable, ct: ct));

    // For an entry whose name marker went: the server takes the project's lock and only then reads it for the program
    // that records this binary's hash, so a project another process holds is refused unread (D115).
    private static Task<ProgramInfo> OpenProjectBySha256Async(
        GhidraServer server, string sha, string gprPath, bool writable, CancellationToken ct) =>
        TakeProjectAsync(server, gprPath, writable, () => server.Client.OpenProgramBySha256Async(gprPath, sha, writable, ct));

    private static async Task<ProgramInfo> TakeProjectAsync(GhidraServer server, string gprPath, bool writable, Func<Task<ProgramInfo>> open)
    {
        ProgramInfo opened;
        try
        {
            opened = await open().ConfigureAwait(false);
        }
        catch (GhidraException e) when (e is not GhidraServerDiedException && e.Message.Contains(ProjectHolder.GhidraLockRefusal, StringComparison.Ordinal))
        {
            throw new ProjectHeldException(ProjectHolder.Refusal(gprPath), e);
        }
        ProjectHolder.Write(Path.GetDirectoryName(gprPath)!, server, writable);
        return opened;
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

    private (string Sha, string SourcePath) ResolveInput(string shaOrPath)
    {
        if (File.Exists(shaOrPath))
        {
            var full = Path.GetFullPath(shaOrPath);
            return (PersistStore.Sha256OfFile(full), full);
        }
        // A folder and a mistyped path both used to read "neither a file nor a sha", which sent a caller to check a
        // spelling that was right.
        if (Directory.Exists(shaOrPath))
        {
            throw new McpException($"'{FullPathOf(shaOrPath)}' is a folder; pass the binary inside it");
        }
        // Anything not an existing file is treated as a content sha, and it lands in filesystem
        // paths (store directory, journal file) — so it must be a sha and nothing else. A model can
        // be steered into passing a path fragment here by the very binary it is reading.
        var sha = shaOrPath.Trim().ToLowerInvariant();
        if (Sha256Pattern.IsMatch(sha))
        {
            return (sha, resolver.ResolveSource(sha) ?? "");
        }
        // The full path, as a relative one resolves against this server's directory, which need not be its caller's.
        throw new McpException(LooksLikeAPath(shaOrPath)
            ? $"no file at '{FullPathOf(shaOrPath)}'; pass a path to the binary, or the sha of one already in the store"
            : $"'{shaOrPath}' is neither an existing file nor a 64-character sha256; " +
              "pass a path to the binary, or the sha of one already in the store");
    }

    private static bool LooksLikeAPath(string text) =>
        text.Contains('/', StringComparison.Ordinal) || text.Contains('\\', StringComparison.Ordinal)
        || Path.IsPathRooted(text) || Path.HasExtension(text);

    private static string FullPathOf(string path)
    {
        try
        {
            return Path.GetFullPath(path);
        }
        catch (Exception e) when (e is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return path;
        }
    }
}

using System.Text.RegularExpressions;
using Const24.GhidraSharp.Mcp.Markup;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Mcp.Session;

public sealed partial class SessionManager
{
    private static readonly Regex Sha256Pattern = new("^[0-9a-f]{64}$", RegexOptions.Compiled);

    /// <summary>
    /// Open <paramref name="shaOrPath"/> (a content sha or a binary path) and return its session.
    /// A program already open is returned as-is, writable if it is, whatever <paramref name="writable"/> says: only an
    /// open asking for a writable program changes one open read-only (D166). One open as a copy from
    /// <see cref="OpenSnapshotAsync"/> is refused. A fresh binary is
    /// imported+analyzed into the persist store (blocking, minutes); a cached one reopens in seconds.
    /// </summary>
    /// <param name="shaOrPath">A content sha256 already in the store, or a path to the binary.</param>
    /// <param name="writable">Open for modification.</param>
    /// <param name="import">
    /// How to place a headerless binary: its processor, where it runs, where its code starts. Used only
    /// on the import, as all three are baked into the project. A cached open stating what its binary's first
    /// import agrees with gets that program, and one stating something it does not agree with gets another import
    /// beside it, under an id of its own (D123).
    /// </param>
    /// <param name="ct">Cancellation token.</param>
    public async Task<ProgramSession> OpenAsync(
        string shaOrPath, bool writable, PersistStore.ImportSpec? import = null, CancellationToken ct = default) =>
        (await OpenReportingAsync(shaOrPath, writable, import, ct).ConfigureAwait(false)).Session;

    /// <summary>What an open came to: the session, and whether this call is the one that made a read-only session writable.</summary>
    internal readonly record struct Opened(ProgramSession Session, bool MadeWritable);

    /// <summary><see cref="OpenAsync"/>, for a caller that tells its own caller what the open changed for everyone holding the id.</summary>
    internal async Task<Opened> OpenReportingAsync(
        string shaOrPath, bool writable, PersistStore.ImportSpec? import = null, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(shaOrPath);
        var spec = import ?? new PersistStore.ImportSpec(null, null, null);
        var (sha, sourcePath) = ResolveInput(shaOrPath);

        while (true)
        {
            // On every pass: an import this call joined, or one another process made, can have taken the placement chosen.
            var key = KeyFor(sha, spec);
            RefuseImportChange(key, spec);
            Task<ProgramSession?> pending;
            ProgramSession? known = null;
            var joined = false;
            var madeWritable = false;
            List<GhidraServer> toDispose = [];

            await _gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                ObjectDisposedException.ThrowIf(_disposed, this);

                if (_keyToId.TryGetValue(key, out var openId) && _byId.TryGetValue(openId, out var open))
                {
                    if (open.Snapshot is not null)
                    {
                        throw CopyInTheWay(open.ProgramId);
                    }
                    open.NoticeDeath();
                    open.LastUsedUtc = DateTime.UtcNow;
                    // One session of a program serves every caller of this server, so only an open that asks for a writable
                    // program changes it. A default open of a writable one took it read-only under whoever was editing,
                    // or told a reader to save other callers' work first (D166).
                    if (writable && !open.Writable)
                    {
                        // Raising it means a new JVM, so the old one goes, but never while a call is still running
                        // against it. A read-only session holds nothing unsaved to lose with it.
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
                        open.Writable = true;
                        open.MadeWritableUtc = DateTime.UtcNow;
                        madeWritable = true;
                        if (Suspend(open) is { } spent)
                        {
                            toDispose.Add(spent);
                        }
                    }
                    known = open;
                }

                // An import already running for this key: wait for it rather than starting a second.
                if (known is null && _opening.TryGetValue(key, out var inFlight))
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
                    var start = new SharedStart(stop => OpenAndRegisterAsync(key, sourcePath, writable, spec, stop), _stopping.Token);
                    _opening[key] = start;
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

            ProgramSession? session;
            try
            {
                session = await pending.ConfigureAwait(false);
            }
            catch (PlacementTakenException)
            {
                continue;
            }
            // The import joined placed the binary as its own caller said, and nothing had recorded that when this call
            // chose: a second caller naming another base got the first one's program, and no word of it. Now it is another import.
            if (joined && session is not null)
            {
                if (KeyFor(sha, spec) != key)
                {
                    continue;
                }
                if (session.Snapshot is not null)
                {
                    throw CopyInTheWay(session.ProgramId);
                }
            }
            // An open told to stop before this call came is gone, and the one joined may have opened read-only for a caller
            // that asked for no more: the next pass raises it.
            if (session is null || (writable && !session.Writable))
            {
                continue;
            }
            // open_program means "have it ready", so bring a suspended one back before answering.
            await EnsureResidentAsync(session, ct).ConfigureAwait(false);
            KeepBinaryInHand(sha, shaOrPath);
            return new Opened(session, madeWritable);
        }
    }

    // The long part of an open: runs OUTSIDE the gate so an import (minutes) never blocks reads on
    // other programs. Registration at the end retakes the gate briefly.
    private async Task<ProgramSession> OpenAndRegisterAsync(
        string key, string sourcePath, bool writable, PersistStore.ImportSpec spec, CancellationToken ct)
    {
        await Task.Yield(); // release the caller's gate hold before doing any work
        try
        {
            using var importLock = await store.AcquireImportLockAsync(key, ct).ConfigureAwait(false);
            // Another process may have imported it while we waited for the lock, with its own placement.
            if (KeyFor(PersistStore.Sha256OfKey(key), spec) != key)
            {
                throw new PlacementTakenException();
            }
            RefuseImportChange(key, spec);
            (var server, var name, var opened, var imported, sourcePath) =
                await OpenOrCreateAsync(key, sourcePath, writable, spec, ct).ConfigureAwait(false);

            await _gate.WaitAsync(CancellationToken.None).ConfigureAwait(false);
            try
            {
                if (_disposed)
                {
                    await SafeDisposeAsync(server).ConfigureAwait(false);
                    throw new ObjectDisposedException(nameof(SessionManager));
                }
                return Register(key, sourcePath, store.GprPathFor(key), name, opened, imported, server, writable, snapshot: null);
            }
            finally
            {
                _gate.Release();
            }
        }
        catch (Exception failed) when (failed is not (OperationCanceledException or ObjectDisposedException or PlacementTakenException))
        {
            if (await WhatIsSetAsideAsync(key).ConfigureAwait(false) is { } aside)
            {
                throw new McpException($"{failed.Message} {aside}", failed);
            }
            throw;
        }
        finally
        {
            await _gate.WaitAsync(CancellationToken.None).ConfigureAwait(false);
            try { _opening.Remove(key); }
            finally { _gate.Release(); }
        }
    }

    // What an open's start throws when, by the time it held the import lock, another process had imported the key it
    // was started for with a placement its caller did not state. Every caller waiting on it chooses again.
    private sealed class PlacementTakenException() : Exception("another process imported this placement's key first");

    // Called under the gate, once the project at gprPath has opened on server. A separate copy comes with an id of its own,
    // and an open of the program by its content never finds it.
    private ProgramSession Register(
        string key, string sourcePath, string gprPath, string name, ProgramInfo opened, ImportOutcome? imported,
        GhidraServer server, bool writable, ProjectSnapshot? snapshot, string? copyId = null)
    {
        var session = new ProgramSession
        {
            ProgramId = copyId ?? ProgramSession.IdFor(key),
            Sha256 = PersistStore.Sha256OfKey(key),
            ImportTag = PersistStore.ImportTagOfKey(key),
            SourcePath = sourcePath,
            GprPath = gprPath,
            Snapshot = snapshot,
            ProgramName = name,
            // Read back from the store, not from the argument: for a cached open the argument
            // is empty and the store holds what the binary was actually imported as.
            Import = store.ReadImport(key),
            ImageBase = opened.ImageBase,
            Functions = opened.FunctionCount,
            RawImage = opened.RawImage,
            Language = opened.LanguageId,
            CompilerSpec = opened.CompilerSpec,
            CreatedWith = opened.CreatedWith,
            AnalyzedByServer = store.ReadAnalyzedByServer(key),
            Imported = imported,
            Server = server,
            Writable = writable,
            LastUsedUtc = DateTime.UtcNow,
        };
        _byId[session.ProgramId] = session;
        if (copyId is null)
        {
            _keyToId[key] = session.ProgramId;
        }
        return session;
    }

    // Every open of a project goes through here, the first and each resume, as another process can take it in between.
    private static Task<ProgramInfo> OpenProjectAsync(
        GhidraServer server, string programName, string gprPath, bool writable, CancellationToken ct, string? storeEntry = null) =>
        TakeProjectAsync(
            server, gprPath, writable, storeEntry, () => server.Client.OpenProgramAsync(programName, projectPath: gprPath, writable: writable, ct: ct));

    // For an entry whose name marker went: the server takes the project's lock and only then reads it for the program
    // that records this binary's hash, so a project another process holds is refused unread (D115).
    private static Task<ProgramInfo> OpenProjectBySha256Async(
        GhidraServer server, string sha, string gprPath, bool writable, CancellationToken ct, string? storeEntry = null) =>
        TakeProjectAsync(server, gprPath, writable, storeEntry, () => server.Client.OpenProgramBySha256Async(gprPath, sha, writable, ct));

    private static async Task<ProgramInfo> TakeProjectAsync(
        GhidraServer server, string gprPath, bool writable, string? storeEntry, Func<Task<ProgramInfo>> open)
    {
        ProgramInfo opened;
        try
        {
            opened = await open().ConfigureAwait(false);
        }
        catch (GhidraException e) when (AnalysisStore.IsHeldByAnother(e))
        {
            throw new ProjectHeldException(ProjectHolder.Refusal(gprPath), e);
        }
        if (opened.DisplacedBlocks.Count > 0 || opened.DisplacedEntryPoints.Count > 0)
        {
            // Not held open for a caller that was refused it: the project's lock would outlast the refusal.
            await server.Client.CloseProgramAsync(CancellationToken.None).ConfigureAwait(false);
            throw opened.DisplacedBlocks.Count > 0
                ? DisplacedBlocksRefusal(opened.DisplacedBlocks, storeEntry ?? Path.GetDirectoryName(gprPath)!)
                : DisplacedEntryPointsRefusal(opened.DisplacedEntryPoints, storeEntry ?? Path.GetDirectoryName(gprPath)!);
        }
        ProjectHolder.Write(Path.GetDirectoryName(gprPath)!, server, writable);
        return opened;
    }

    // An import made before a raw image's base stopped moving the processor's blocks (D-A2-2). It keeps its key, and
    // what the key opens would answer for the processor's addresses with another block's names, so it is not opened.
    internal static McpException DisplacedBlocksRefusal(IReadOnlyList<DisplacedBlock> displaced, string storeEntry)
    {
        var first = displaced[0];
        var others = displaced.Count == 1 ? "" : $", and {displaced.Count - 1} more likewise";
        return new McpException(
            "This import was made by a server that moved the blocks the processor's definition places along with the image's " +
            $"base, as servers before this fix did, 0.8.0's candidates among them: {first.Name} starts at {first.Address} " +
            $"and the processor has it at {first.DefinedAddress}{others}. Code that reaches the processor's own addresses " +
            $"resolves to the wrong block there, or to none, so the import is not opened. {TheWayOut(storeEntry)} with " +
            "those blocks where the processor has them, and replay_markup puts the journal's edits back.");
    }

    // The same imports under a language that names entry points and places no blocks (D-A2-2): what the key opens is not
    // what an import under it makes now, since analysis started at the image's words and not at the processor's.
    internal static McpException DisplacedEntryPointsRefusal(IReadOnlyList<DisplacedEntryPoint> displaced, string storeEntry)
    {
        var first = displaced[0];
        var others = displaced.Count == 1 ? "" : $", and {displaced.Count - 1} more likewise";
        return new McpException(
            "This import was made by a server that moved the entry points the processor's definition names along with the " +
            $"image's base, as servers before this fix did, 0.8.0's candidates among them: {first.Label} is an entry point at " +
            $"{first.Address} and the processor has it at {first.DefinedAddress}{others}. Its analysis started at the image's " +
            $"words there, which an import with this placement no longer does, so the import is not opened. {TheWayOut(storeEntry)} " +
            "with the entry points where the processor has them, and replay_markup puts the journal's edits back; where the " +
            "image's own words are where its code starts, state entryPoint, or code or pointers rows in seedFile.");
    }

    private static string TheWayOut(string storeEntry) =>
        $"Move its folder {storeEntry} out of the store and open the program again with the same placement: that imports it afresh";

    // An open that succeeds says this in prior_markup. One that fails gives its caller no program_id, and so
    // no way to ask, and its own words can read as if nothing was ever saved.
    private async Task<string?> WhatIsSetAsideAsync(string key)
    {
        try
        {
            var aside = MarkupSummary.Of(await journal.ReadAsync(key, CancellationToken.None).ConfigureAwait(false), store, key).Quarantined;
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

    // An entry stored before the store kept binaries gets its own at the first open with the file in hand, so a later
    // placement of the sha needs no path (D168). Once the open has its program, a program open already too, and not
    // before: an open that is refused leaves the store as it was (D173).
    private void KeepBinaryInHand(string sha, string shaOrPath)
    {
        if (File.Exists(shaOrPath))
        {
            _ = store.KeepBinary(sha, Path.GetFullPath(shaOrPath));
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

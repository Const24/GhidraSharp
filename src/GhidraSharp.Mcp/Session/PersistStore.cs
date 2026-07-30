namespace Const24.GhidraSharp.Mcp.Session;

/// <summary>
/// Content-addressed cache of analyzed Ghidra projects: one <c>.gpr</c> per input sha256,
/// at <c>&lt;base&gt;/&lt;aa&gt;/&lt;sha&gt;/prog.gpr</c>. Treated as a REGENERABLE cache — safe to delete
/// and rebuild; the irreplaceable analyst markup lives in the journal, never only here.
/// </summary>
public sealed class PersistStore(string baseDir)
{
    /// <summary>The directory a program's project lives in (<c>&lt;base&gt;/&lt;aa&gt;/&lt;sha&gt;</c>).</summary>
    public string DirectoryFor(string sha256) => Path.Combine(baseDir, sha256[..2], sha256);

    /// <summary>The project location passed to the Ghidra client for this sha.</summary>
    public string GprPathFor(string sha256) => Path.Combine(DirectoryFor(sha256), "prog.gpr");

    /// <summary>The project name (the <c>&lt;name&gt;.gpr</c> stem) for this sha.</summary>
    public static string ProjectName => "prog";

    /// <summary>True when this sha has already been imported and analyzed.</summary>
    public bool IsAnalyzed(string sha256) => File.Exists(GprPathFor(sha256));

    /// <summary>
    /// Make a cache entry openable again after a previous run died mid-flight: drop a project lock
    /// whose owner is gone, and delete an entry too damaged to open so the caller re-imports it.
    /// Call before deciding whether the sha is analyzed.
    /// </summary>
    public void Heal(string sha256)
    {
        var dir = DirectoryFor(sha256);
        if (!Directory.Exists(dir))
        {
            return;
        }
        ClearAbandonedLock(dir);
        if (File.Exists(GprPathFor(sha256)) && !IsProjectUsable(dir))
        {
            DeleteEntry(dir);
        }
    }

    // A Ghidra project's real lock is an OS byte-range lock on "<name>.lock~", which the kernel
    // releases when its owner dies; the sibling "<name>.lock" is only an advisory properties file
    // (no pid in it — username/hostname/timestamp, and Ghidra never reads the timestamp back).
    // So the one sound liveness test is to take that byte-range lock ourselves: if we get it the
    // owner is gone and both files are litter; if we don't, a live process owns the project and
    // touching either file would break its mutual exclusion.
    private static void ClearAbandonedLock(string dir)
    {
        // No byte-range locks on macOS, so the liveness probe is impossible there — and an
        // unprovable lock must be treated as live rather than risk breaking a running instance.
        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsLinux())
        {
            return;
        }
        var lockFile = Path.Combine(dir, ProjectName + ".lock");
        var channelLock = lockFile + "~";
        if (!File.Exists(lockFile) && !File.Exists(channelLock))
        {
            return;
        }
        try
        {
            if (File.Exists(channelLock))
            {
                using (var probe = new FileStream(channelLock, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite))
                {
                    probe.Lock(0, long.MaxValue);
                    probe.Unlock(0, long.MaxValue);
                }
                File.Delete(channelLock);
            }
            File.Delete(lockFile);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
        {
            // Held by a live owner (or unprobeable): leave the project alone.
        }
    }

    // Ghidra validates a project by existence, and the .gpr is a 0-byte marker by design — its size
    // says nothing. These are the structures a killed import leaves missing.
    private static bool IsProjectUsable(string dir)
    {
        // The program-name marker is written after the project itself; a crash in between leaves a
        // structurally complete project that can never be opened, because nothing records what the
        // program inside is called. Treat it as damage so the entry re-imports.
        if (!File.Exists(Path.Combine(dir, ".program")))
        {
            return false;
        }
        var rep = Path.Combine(dir, ProjectName + ".rep");
        if (!Directory.Exists(rep) || !File.Exists(Path.Combine(rep, "project.prp")))
        {
            return false;
        }
        var idata = Path.Combine(rep, "idata");
        var data = Path.Combine(rep, "data");
        if (!Directory.Exists(idata))
        {
            return Directory.Exists(data); // legacy layout, no index to check
        }
        if (File.Exists(Path.Combine(idata, "~rebuild.err")))
        {
            return false; // a previous index rebuild already gave up on this project
        }
        var index = new FileInfo(Path.Combine(idata, "~index.dat"));
        return index.Exists && index.Length > 0;
    }

    // The .gpr and .rep must go together: either left orphaned makes the next import fail with
    // "already exists". Our own marker files go too, so the entry re-imports from scratch.
    private static void DeleteEntry(string dir)
    {
        TryDelete(() => Directory.Delete(Path.Combine(dir, ProjectName + ".rep"), recursive: true));
        TryDelete(() => File.Delete(Path.Combine(dir, ProjectName + ".gpr")));
        TryDelete(() => File.Delete(Path.Combine(dir, ProjectName + ".lock")));
        TryDelete(() => File.Delete(Path.Combine(dir, ProjectName + ".lock~")));
        TryDelete(() => File.Delete(Path.Combine(dir, ".program")));
        TryDelete(() => File.Delete(Path.Combine(dir, ".language")));
    }

    private static void TryDelete(Action delete)
    {
        try { delete(); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { /* best effort */ }
    }

    /// <summary>Record the domain-file name Ghidra gave the imported program, so a later cold
    /// session can reopen it without having imported it this run.</summary>
    public void SaveProgramName(string sha256, string name) =>
        File.WriteAllText(Path.Combine(DirectoryFor(sha256), ".program"), name);

    /// <summary>The recorded program name for a cached sha, or <c>null</c> if not recorded.</summary>
    public string? ReadProgramName(string sha256)
    {
        var path = Path.Combine(DirectoryFor(sha256), ".program");
        return File.Exists(path) ? File.ReadAllText(path).Trim() : null;
    }

    /// <summary>
    /// Record the language id a headerless binary was imported with. The language is fixed at import
    /// and cannot be changed by reopening, so this is the only place the answer to "what was this
    /// disassembled as" survives — and what lets a later open with a *different* id be refused
    /// instead of silently ignored. Empty for a binary whose container named its own processor.
    /// </summary>
    public void SaveLanguageId(string sha256, string languageId) =>
        File.WriteAllText(Path.Combine(DirectoryFor(sha256), ".language"), languageId);

    /// <summary>The language id a cached sha was imported with; <c>null</c> when it was not recorded
    /// (either the loader inferred it, or the entry predates this marker).</summary>
    public string? ReadLanguageId(string sha256)
    {
        var path = Path.Combine(DirectoryFor(sha256), ".language");
        if (!File.Exists(path))
        {
            return null;
        }
        var id = File.ReadAllText(path).Trim();
        return id.Length == 0 ? null : id;
    }

    /// <summary>
    /// Acquire an exclusive, cross-process lock over the import+analyze+save of one sha, so two
    /// concurrent opens of the same not-yet-cached binary can't both write the same project and
    /// corrupt it (first writer wins; the loser waits and then opens the finished project).
    /// The returned handle releases the lock on dispose.
    /// </summary>
    public async Task<IDisposable> AcquireImportLockAsync(string sha256, CancellationToken ct)
    {
        var dir = DirectoryFor(sha256);
        Directory.CreateDirectory(dir);
        var lockPath = Path.Combine(dir, ".import.lock");
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                var stream = new FileStream(
                    lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
                return new LockHandle(stream, lockPath);
            }
            catch (IOException)
            {
                // Held by another opener (this process or another) — back off and retry.
                await Task.Delay(100, ct).ConfigureAwait(false);
            }
        }
    }

    private sealed class LockHandle(FileStream stream, string path) : IDisposable
    {
        public void Dispose()
        {
            stream.Dispose();
            try { File.Delete(path); } catch (IOException) { /* another waiter re-created it */ }
        }
    }
}

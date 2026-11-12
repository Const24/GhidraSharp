using System.Globalization;
using System.Security.Cryptography;

namespace Const24.GhidraSharp.Mcp.Session;

/// <summary>
/// Content-addressed cache of analyzed Ghidra projects: one <c>.gpr</c> per input sha256,
/// at <c>&lt;base&gt;/&lt;aa&gt;/&lt;sha&gt;/prog.gpr</c>. Regenerable in that deleting it re-imports,
/// not in that nothing is lost: the journal says what was done, and only a project holds its result.
/// </summary>
public sealed class PersistStore(string baseDir)
{
    /// <summary>SHA-256 of a file's bytes, lowercase hex: the content address a program is keyed by.</summary>
    public static string Sha256OfFile(string path)
    {
        using var stream = File.OpenRead(path);
        return Convert.ToHexStringLower(SHA256.HashData(stream));
    }

    /// <summary>The directory a program's project lives in (<c>&lt;base&gt;/&lt;aa&gt;/&lt;sha&gt;</c>).</summary>
    public string DirectoryFor(string sha256) => Path.Combine(baseDir, sha256[..2], sha256);

    /// <summary>The project location passed to the Ghidra client for this sha.</summary>
    public string GprPathFor(string sha256) => Path.Combine(DirectoryFor(sha256), "prog.gpr");

    // Its name is no two-letter fan-out folder, so Entries never takes it for one.
    internal string SnapshotsDirectory => Path.Combine(baseDir, ProjectSnapshot.FolderName);

    /// <summary>The project name (the <c>&lt;name&gt;.gpr</c> stem) for this sha.</summary>
    public static string ProjectName => "prog";

    /// <summary>True when this sha has already been imported and analyzed.</summary>
    public bool IsAnalyzed(string sha256) => File.Exists(GprPathFor(sha256));

    /// <summary>A damaged project moved out of the cache, with whatever had been saved in it.</summary>
    /// <param name="Path">The folder it is in now, which nothing here reads again.</param>
    /// <param name="Reason">Why it could not be opened where it was.</param>
    public sealed record QuarantinedEntry(string Path, string Reason);

    /// <summary>
    /// Make a cache entry openable again after a previous run died mid-flight: drop a project lock whose
    /// owner is gone, and clear an entry too damaged to open so the caller re-imports it. An entry that
    /// holds a program is moved aside and returned, because saved markup may be in it and a re-import
    /// cannot give that back. One that holds none, such as a failed import's, is deleted. Call before
    /// deciding whether the sha is analyzed.
    /// </summary>
    /// <exception cref="IOException">A damaged project could not be moved aside; nothing was deleted.</exception>
    /// <exception cref="PartlySetAsideException">The project was moved aside and the rest of its entry was not; nothing was deleted.</exception>
    public QuarantinedEntry? Heal(string sha256)
    {
        var dir = DirectoryFor(sha256);
        if (!Directory.Exists(dir) || HasLiveOwnerAfterClearingAbandonedLock(dir))
        {
            return null;
        }
        // The .gpr is what makes an entry count as imported, so with it gone the import would replace the folder.
        var reason = File.Exists(GprPathFor(sha256))
            ? WhyUnusable(dir)
            : Directory.Exists(Path.Combine(dir, ProjectName + ".rep")) ? "its .gpr file is gone, so nothing can open the project folder" : null;
        if (reason is null)
        {
            return null;
        }
        if (!HoldsAProgram(dir))
        {
            DeleteEntry(dir);
            return null;
        }
        return MoveAside(sha256, dir, reason);
    }

    // A Ghidra project's real lock is an OS byte-range lock on "<name>.lock~", which the kernel
    // releases when its owner dies; the sibling "<name>.lock" is only an advisory properties file
    // (no pid in it — username/hostname/timestamp, and Ghidra never reads the timestamp back).
    // So the one sound liveness test is to take that byte-range lock ourselves: if we get it the
    // owner is gone and both files are litter; if we don't, a live process owns the project and
    // touching either file would break its mutual exclusion.
    private static bool HasLiveOwnerAfterClearingAbandonedLock(string dir)
    {
        var lockFile = Path.Combine(dir, ProjectName + ".lock");
        var channelLock = lockFile + "~";
        if (!File.Exists(lockFile) && !File.Exists(channelLock))
        {
            return false;
        }
        // No byte-range locks on macOS, so the liveness probe is impossible there — and an
        // unprovable lock must be treated as live rather than risk breaking a running instance.
        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsLinux())
        {
            return true;
        }
        if (File.Exists(channelLock) && LockStaysHeld(channelLock))
        {
            return true;
        }
        // The lock was free, so nobody owns this. A refused delete says only that something has the file open,
        // and Ghidra takes a free lock over an old file.
        TryDelete(() => File.Delete(channelLock));
        TryDelete(() => File.Delete(lockFile));
        return false;
    }

    // The owner it points at may be a JVM on its way out: a kill only starts that, and its handles close last.
    [System.Runtime.Versioning.UnsupportedOSPlatform("macos")]
    private static bool LockStaysHeld(string channelLock)
    {
        var giveUp = Environment.TickCount64 + (long)LockSettleTime.TotalMilliseconds;
        while (true)
        {
            try
            {
                using var probe = new FileStream(channelLock, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
                probe.Lock(0, long.MaxValue);
                probe.Unlock(0, long.MaxValue);
                return false;
            }
            catch (FileNotFoundException)
            {
                return false;
            }
            catch (IOException) when (Environment.TickCount64 < giveUp)
            {
                Thread.Sleep(LockProbeInterval);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
            {
                // Held by a live owner (or unprobeable): leave the project alone.
                return true;
            }
        }
    }

    // Ghidra validates a project by existence, and the .gpr is a 0-byte marker by design — its size
    // says nothing. These are the structures a killed import leaves missing. Null when none is.
    private static string? WhyUnusable(string dir)
    {
        // The markers are written after the project itself; a crash before them leaves a structurally complete
        // project that nothing says was finished. Either marker says it, and the program's name, should its marker go,
        // is read back from the project (decision pending: an import counts as finished by either marker, and the
        // program's name comes from its project).
        if (!File.Exists(Path.Combine(dir, ImportMarker)) && !File.Exists(Path.Combine(dir, ProgramMarker)))
        {
            return "nothing records that its import finished: neither its .import nor its .program file is there";
        }
        var rep = Path.Combine(dir, ProjectName + ".rep");
        if (!Directory.Exists(rep) || !File.Exists(Path.Combine(rep, "project.prp")))
        {
            return "its project folder is missing or incomplete";
        }
        var idata = Path.Combine(rep, "idata");
        var data = Path.Combine(rep, "data");
        if (!Directory.Exists(idata))
        {
            // Legacy layout, no index to check.
            return Directory.Exists(data) ? null : "its project folder holds no data folder";
        }
        if (File.Exists(Path.Combine(idata, "~rebuild.err")))
        {
            return "a previous rebuild of its index already gave up on it";
        }
        var index = new FileInfo(Path.Combine(idata, "~index.dat"));
        return index.Exists && index.Length > 0 ? null : "its index is missing or empty";
    }

    // A program lives in Ghidra's database files. A failed import leaves the project's folders and empty
    // indexes and none of those, and it is what a headerless binary's first blind open always leaves.
    private static bool HoldsAProgram(string dir)
    {
        var rep = Path.Combine(dir, ProjectName + ".rep");
        return Directory.Exists(rep) && Directory.EnumerateFiles(rep, "*.gbf", SearchOption.AllDirectories).Any();
    }

    // Piece by piece, not the entry's folder: the import lock the caller holds is open inside that.
    private QuarantinedEntry MoveAside(string sha256, string dir, string reason)
    {
        var stamp = DateTime.UtcNow.ToString("yyyyMMdd'T'HHmmssfff'Z'", CultureInfo.InvariantCulture);
        var aside = Path.Combine(baseDir, QuarantineFolder, $"{sha256}.{stamp}");
        var projectMoved = false;
        try
        {
            Directory.CreateDirectory(aside);
            // The project first: what holds a file open refuses this one, and then nothing has moved.
            var rep = Path.Combine(dir, ProjectName + ".rep");
            if (Directory.Exists(rep))
            {
                Directory.Move(rep, Path.Combine(aside, ProjectName + ".rep"));
                projectMoved = true;
            }
            foreach (var file in EntryFiles)
            {
                var path = Path.Combine(dir, file);
                if (File.Exists(path))
                {
                    File.Move(path, Path.Combine(aside, file));
                }
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // With the project gone from the entry, the next Heal finds nothing saved there and clears the rest, so this
            // throw is the last time anything knows where the project went.
            if (projectMoved)
            {
                throw new PartlySetAsideException(
                    new QuarantinedEntry(aside, reason),
                    $"a damaged project under {dir} was moved to {aside}, and the rest of its entry could not follow, so nothing was deleted: {e.Message}",
                    e);
            }
            throw new IOException($"a damaged project under {dir} could not be moved to {aside}, and nothing was deleted: {e.Message}", e);
        }
        return new QuarantinedEntry(aside, reason);
    }

    /// <summary>
    /// <see cref="Heal"/> moved a damaged project aside and could not move the rest of its entry after it. The project is
    /// in <see cref="Entry"/>'s folder, which the caller has to record, and the entry left behind opens nothing.
    /// </summary>
    public sealed class PartlySetAsideException(QuarantinedEntry entry, string message, Exception inner) : IOException(message, inner)
    {
        /// <summary>Where the project is now, and why it was moved.</summary>
        public QuarantinedEntry Entry { get; } = entry;
    }

    /// <summary>
    /// Clear what an import left that this server saw end before its markers: no caller reached that project,
    /// so nothing can be saved in it, whatever files it holds. Call under the import lock, once the import's
    /// JVM is on its way out. A lock that stays held leaves the entry to the next <see cref="Heal"/>.
    /// </summary>
    public void DiscardUnfinishedImport(string sha256)
    {
        var dir = DirectoryFor(sha256);
        if (!Directory.Exists(dir) || HasLiveOwnerAfterClearingAbandonedLock(dir))
        {
            return;
        }
        // The lock can go free with the JVM's other handles still closing, and an open file refuses the delete.
        var rep = Path.Combine(dir, ProjectName + ".rep");
        var giveUp = Environment.TickCount64 + (long)LockSettleTime.TotalMilliseconds;
        DeleteEntry(dir);
        while (Directory.Exists(rep) && Environment.TickCount64 < giveUp)
        {
            Thread.Sleep(LockProbeInterval);
            DeleteEntry(dir);
        }
    }

    // The .gpr and .rep must go together: either left orphaned makes the next import fail with
    // "already exists". Our own marker files go too, so the entry re-imports from scratch.
    private static void DeleteEntry(string dir)
    {
        TryDelete(() => Directory.Delete(Path.Combine(dir, ProjectName + ".rep"), recursive: true));
        foreach (var file in EntryFiles)
        {
            TryDelete(() => File.Delete(Path.Combine(dir, file)));
        }
    }

    private static void TryDelete(Action delete)
    {
        try { delete(); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { /* best effort */ }
    }

    /// <summary>Record the domain-file name Ghidra gave the imported program, so a later cold
    /// session can reopen it without having imported it this run.</summary>
    public void SaveProgramName(string sha256, string name) =>
        File.WriteAllText(Path.Combine(DirectoryFor(sha256), ProgramMarker), name);

    /// <summary>The recorded program name for a cached sha, or <c>null</c> if not recorded.</summary>
    public string? ReadProgramName(string sha256)
    {
        var path = Path.Combine(DirectoryFor(sha256), ProgramMarker);
        return File.Exists(path) ? File.ReadAllText(path).Trim() : null;
    }

    /// <summary>
    /// Whether this sha's import finished, which either marker says. The import writes the program's name and then
    /// its record; an entry from before the record has the name alone, and one whose name went has the record.
    /// </summary>
    public bool IsImportFinished(string sha256)
    {
        var dir = DirectoryFor(sha256);
        return File.Exists(Path.Combine(dir, ImportMarker)) || File.Exists(Path.Combine(dir, ProgramMarker));
    }

    /// <summary>
    /// How a headerless binary was placed at import: the processor, where it runs, and where its code
    /// starts. All three are fixed by the import and cannot be changed by reopening, so this record is
    /// the only surviving answer to "what was this disassembled as, and where" — and what lets a later
    /// open naming something *different* be refused instead of silently ignored. Every field is null
    /// for a binary whose container stated its own.
    /// </summary>
    public sealed record ImportSpec(string? LanguageId, string? BaseAddress, string? EntryPoint, string? CompilerSpec = null)
    {
        /// <summary>The ranges a raw image was told about, or <c>null</c>.</summary>
        public IReadOnlyList<MemoryPlanEntry>? MemoryPlan { get; init; }

        /// <summary>Analyzers turned on or off for this import, or <c>null</c>.</summary>
        public IReadOnlyDictionary<string, bool>? AnalyzerOptions { get; init; }

        /// <summary>A seed file the caller named. A request and a journal's import line say this: the store keeps its digest.</summary>
        public string? SeedFile { get; init; }

        /// <summary>The sha256 of the seed file an import applied, or <c>null</c>.</summary>
        public string? SeedsSha256 { get; init; }

        /// <summary>Nothing was specified — the loader knew everything it needed.</summary>
        public bool IsEmpty =>
            LanguageId is null && BaseAddress is null && EntryPoint is null
            && MemoryPlan is null or { Count: 0 } && AnalyzerOptions is null or { Count: 0 }
            && SeedFile is null && SeedsSha256 is null;
    }

    /// <summary>Record how this sha was imported, next to the project it produced.</summary>
    /// <param name="sha256">The binary.</param>
    /// <param name="spec">How it was placed.</param>
    /// <param name="analyzedByServer">The server version doing the import; <c>null</c> or empty if it does not know its own.</param>
    public void SaveImport(string sha256, ImportSpec spec, string? analyzedByServer = null)
    {
        ArgumentNullException.ThrowIfNull(spec);
        // key=value lines rather than JSON: this is read by a human looking at a cache directory as
        // often as by us, and one field per line diffs and greps as itself.
        var lines = new List<string>();
        Append("language", spec.LanguageId);
        Append("base", spec.BaseAddress);
        Append("entry", spec.EntryPoint);
        Append("compiler", spec.CompilerSpec);
        Append("memory_plan", MemoryPlanEntry.Canonical(spec.MemoryPlan));
        Append("analyzers", MemoryPlanEntry.CanonicalAnalyzers(spec.AnalyzerOptions));
        Append("seeds", spec.SeedsSha256);
        Append(AnalyzedByServerKey, analyzedByServer);
        File.WriteAllLines(Path.Combine(DirectoryFor(sha256), ImportMarker), lines);

        void Append(string key, string? value)
        {
            if (!string.IsNullOrWhiteSpace(value))
            {
                lines.Add($"{key}={value.Trim()}");
            }
        }
    }

    /// <summary>How a cached sha was imported; every field null when nothing was specified.</summary>
    public ImportSpec ReadImport(string sha256)
    {
        var dir = DirectoryFor(sha256);
        var path = Path.Combine(dir, ImportMarker);
        if (!File.Exists(path))
        {
            // Entries written before this record kept the language alone in its own file.
            var legacy = Path.Combine(dir, ".language");
            var id = File.Exists(legacy) ? File.ReadAllText(legacy).Trim() : "";
            return new ImportSpec(id.Length == 0 ? null : id, null, null);
        }
        string? language = null, baseAddress = null, entry = null, compiler = null, memoryPlan = null, analyzers = null, seeds = null;
        foreach (var line in File.ReadAllLines(path))
        {
            var split = line.IndexOf('=', StringComparison.Ordinal);
            if (split <= 0)
            {
                continue;
            }
            var value = line[(split + 1)..].Trim();
            switch (line[..split].Trim())
            {
                case "language": language = value; break;
                case "base": baseAddress = value; break;
                case "entry": entry = value; break;
                case "compiler": compiler = value; break;
                case "memory_plan": memoryPlan = value; break;
                case "analyzers": analyzers = value; break;
                case "seeds": seeds = value; break;
                default: break;
            }
        }
        return new ImportSpec(Nullify(language), Nullify(baseAddress), Nullify(entry), Nullify(compiler))
        {
            MemoryPlan = MemoryPlanEntry.ParseCanonical(memoryPlan),
            AnalyzerOptions = MemoryPlanEntry.ParseCanonicalAnalyzers(analyzers),
            SeedsSha256 = Nullify(seeds),
        };

        static string? Nullify(string? v) => string.IsNullOrWhiteSpace(v) ? null : v;
    }

    /// <summary>A binary in the cache, open or not: what <c>open_program(sha)</c> would open.</summary>
    /// <param name="Sha256">Its content address.</param>
    /// <param name="ProgramName">Its name in the project, or <c>null</c> when its marker went; opening it reads the name from the project.</param>
    /// <param name="Import">How it was placed, every field null if its container said.</param>
    /// <param name="AnalyzedByServer">The GhidraSharp server version that imported it, or <c>null</c> if that was not recorded.</param>
    public sealed record StoreEntry(string Sha256, string? ProgramName, ImportSpec Import, string? AnalyzedByServer);

    /// <summary>Every binary in the cache. Nothing else can say: a session only knows what it opened.</summary>
    public IReadOnlyList<StoreEntry> Entries()
    {
        if (!Directory.Exists(baseDir))
        {
            return [];
        }
        var entries = new List<StoreEntry>();
        // Only the two-letter folders hold entries: the quarantine beside them holds what is not to be opened.
        foreach (var fan in Directory.EnumerateDirectories(baseDir).Where(d => Path.GetFileName(d).Length == 2))
        {
            foreach (var sha in Directory.EnumerateDirectories(fan).Select(Path.GetFileName).OfType<string>())
            {
                // A marker as well as the .gpr: a failed import leaves the project, and only a finished one gets markers.
                if (sha.Length == 64 && IsAnalyzed(sha) && IsImportFinished(sha))
                {
                    entries.Add(new StoreEntry(sha, ReadProgramName(sha), ReadImport(sha), ReadAnalyzedByServer(sha)));
                }
            }
        }
        entries.Sort((a, b) => string.CompareOrdinal(a.Sha256, b.Sha256));
        return entries;
    }

    /// <summary>The server version that imported this sha, or <c>null</c> if that was not recorded.</summary>
    public string? ReadAnalyzedByServer(string sha256)
    {
        var path = Path.Combine(DirectoryFor(sha256), ImportMarker);
        return !File.Exists(path)
            ? null
            : File.ReadLines(path)
                .Where(l => l.StartsWith(AnalyzedByServerKey + "=", StringComparison.Ordinal))
                .Select(l => l[(AnalyzedByServerKey.Length + 1)..].Trim())
                .FirstOrDefault(v => v.Length > 0);
    }

    private const string ImportMarker = ".import";
    private const string ProgramMarker = ".program";
    // Beside the placement and no part of it: ReadImport decides whether a reopen is refused, and skips this key.
    private const string AnalyzedByServerKey = "analyzed_server";
    private const string QuarantineFolder = "quarantine";
    private static readonly TimeSpan LockSettleTime = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan LockProbeInterval = TimeSpan.FromMilliseconds(100);
    private static readonly TimeSpan LockDeniedPatience = TimeSpan.FromSeconds(5);

    // All of an entry but its project folder, and not its import lock, which belongs to whoever is healing it.
    private static readonly string[] EntryFiles =
        [ProjectName + ".gpr", ProjectName + ".lock", ProjectName + ".lock~", ProgramMarker, ".language", ImportMarker, ProjectHolder.FileName];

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
        DateTime? deniedSince = null;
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
                // Held by another opener (this process or another) — back off and retry. The next refusal is that
                // opener's release racing, which gets a wait of its own however long ago an earlier one was.
                deniedSince = null;
                await Task.Delay(100, ct).ConfigureAwait(false);
            }
            // On Windows a lock file its holder has just deleted refuses every open as access denied until the last handle
            // on it closes, a scanner's among them, and that failed an open racing the release. One refused for longer is a
            // store this process cannot write.
            catch (UnauthorizedAccessException) when (DateTime.UtcNow - (deniedSince ??= DateTime.UtcNow) < LockDeniedPatience)
            {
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

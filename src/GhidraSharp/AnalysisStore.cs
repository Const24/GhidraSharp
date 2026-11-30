using System.Globalization;
using System.Security.Cryptography;

namespace Const24.GhidraSharp;

/// <summary>
/// Content-addressed store of analyzed Ghidra projects, one <c>.gpr</c> per placement of an input: a binary's first
/// import at <c>&lt;base&gt;/&lt;aa&gt;/&lt;sha&gt;/prog.gpr</c>, and each other import beside it at
/// <c>&lt;base&gt;/&lt;aa&gt;/&lt;sha&gt;-&lt;tag&gt;/prog.gpr</c>. Regenerable in that deleting it re-imports,
/// not in that nothing is lost: only a project holds what was saved in it. <see cref="BatchExtractor"/> caches its
/// analyses in one, and the MCP server keeps its programs in one, so either reads what the other imported.
/// </summary>
/// <param name="baseDirectory">
/// The folder the store is in; created when the first entry is. A relative one is taken against the current directory
/// here, once: Ghidra makes a project only at an absolute path.
/// </param>
public partial class AnalysisStore(string baseDirectory)
{
    /// <summary>The folder the store is in, as an absolute path.</summary>
    public string BaseDirectory { get; } = Path.GetFullPath(baseDirectory);

    /// <summary>SHA-256 of a file's bytes, lowercase hex: the content address a program is keyed by.</summary>
    public static string Sha256OfFile(string path)
    {
        using var stream = File.OpenRead(path);
        return Convert.ToHexStringLower(SHA256.HashData(stream));
    }

    /// <summary>
    /// The store key of one placement of a binary: its sha256 for the first import, and the sha256, a dash and the
    /// tag of any other import. Folders, journal files and program ids are named by it.
    /// </summary>
    /// <param name="sha256">The binary's content address.</param>
    /// <param name="importTag">The import's tag, or <c>null</c> for the first import.</param>
    public static string KeyFor(string sha256, string? importTag) => importTag is null ? sha256 : $"{sha256}-{importTag}";

    /// <summary>The binary a store key names: its content address, whatever placement the key is.</summary>
    public static string Sha256OfKey(string key) => key[..Sha256Length];

    /// <summary>The import's tag in a store key, or <c>null</c> for a binary's first import.</summary>
    public static string? ImportTagOfKey(string key) => key.Length > Sha256Length ? key[(Sha256Length + 1)..] : null;

    // A key is all that names a folder here, so a name of any other shape is no entry: the quarantine is beside them.
    private static bool IsKey(string name) => KeyShape().IsMatch(name);

    [System.Text.RegularExpressions.GeneratedRegex("^[0-9a-f]{64}(?:-[0-9a-f]{8})?$")]
    private static partial System.Text.RegularExpressions.Regex KeyShape();

    private const int Sha256Length = 64;

    /// <summary>The directory a program's project lives in (<c>&lt;base&gt;/&lt;aa&gt;/&lt;key&gt;</c>).</summary>
    public string DirectoryFor(string key) => Path.Combine(BaseDirectory, key[..2], key);

    /// <summary>The project location passed to the Ghidra client for this key.</summary>
    public string GprPathFor(string key) => Path.Combine(DirectoryFor(key), "prog.gpr");

    /// <summary>The keys of a binary's imports after the first that have a folder in the store, finished or not, in key order.</summary>
    public IReadOnlyList<string> OtherImportKeys(string sha256)
    {
        var fan = Path.Combine(BaseDirectory, sha256[..2]);
        return !Directory.Exists(fan)
            ? []
            : [.. Directory.EnumerateDirectories(fan, sha256 + "-*").Select(Path.GetFileName).OfType<string>().Where(IsKey).Order(StringComparer.Ordinal)];
    }

    /// <summary>The project name (the <c>&lt;name&gt;.gpr</c> stem), the same in every entry.</summary>
    public static string ProjectName => "prog";

    /// <summary>True when this key has already been imported and analyzed.</summary>
    public bool IsAnalyzed(string key) => File.Exists(GprPathFor(key));

    /// <summary>A damaged project moved out of the cache, with whatever had been saved in it.</summary>
    /// <param name="Path">The folder it is in now, which nothing here reads again.</param>
    /// <param name="Reason">Why it could not be opened where it was.</param>
    public sealed record QuarantinedEntry(string Path, string Reason);

    /// <summary>
    /// Make a cache entry openable again after a previous run died mid-flight: drop a project lock whose
    /// owner is gone, drop the file of a save that never finished, and clear an entry too damaged to open
    /// so the caller re-imports it. An entry that holds a program is moved aside and returned, because
    /// saved markup may be in it and a re-import cannot give that back. One that holds none, such as a
    /// failed import's, is deleted. Call before deciding whether the key is analyzed.
    /// </summary>
    /// <exception cref="IOException">A damaged project could not be moved aside; nothing was deleted.</exception>
    /// <exception cref="PartlySetAsideException">The project was moved aside and the rest of its entry was not; nothing was deleted.</exception>
    public QuarantinedEntry? Heal(string key)
    {
        var dir = DirectoryFor(key);
        if (!Directory.Exists(dir) || HasLiveOwnerAfterClearingAbandonedLock(dir))
        {
            return null;
        }
        // The .gpr is what makes an entry count as imported, so with it gone the import would replace the folder.
        var reason = File.Exists(GprPathFor(key))
            ? WhyUnusable(dir)
            : Directory.Exists(Path.Combine(dir, ProjectName + ".rep")) ? "its .gpr file is gone, so nothing can open the project folder" : null;
        if (reason is null)
        {
            DropSavesNeverFinished(dir);
            return null;
        }
        if (!HoldsAProgram(dir))
        {
            DeleteEntry(dir);
            return null;
        }
        return MoveAside(key, dir, reason);
    }

    // Ghidra writes a database file's header last and opens the highest version in the folder. A save killed while it
    // wrote leaves its new version at full length with no header, and every later open fails on it as an unrecognized
    // file, with the save before it whole beside it. That file goes: no reader takes it, and what it was to hold is in the
    // caller's own record of its edits, if it keeps one. Called only with no live owner, whose save in progress looks the same.
    private static void DropSavesNeverFinished(string dir)
    {
        var rep = Path.Combine(dir, ProjectName + ".rep");
        if (!Directory.Exists(rep))
        {
            return;
        }
        var databases = Directory.EnumerateFiles(rep, "db.*.gbf", SearchOption.AllDirectories)
            .Select(file => (File: file, Version: DatabaseVersion(file)))
            .Where(v => v.Version is not null)
            .GroupBy(v => Path.GetDirectoryName(v.File), StringComparer.Ordinal);
        foreach (var database in databases)
        {
            var newestFirst = database.OrderByDescending(v => v.Version).Select(v => v.File).ToList();
            if (newestFirst.Count > 1 && !HasDatabaseHeader(newestFirst[0]) && HasDatabaseHeader(newestFirst[1]))
            {
                TryDelete(() => File.Delete(newestFirst[0]));
            }
        }
    }

    private static int? DatabaseVersion(string file) =>
        Path.GetFileName(file).Split('.') is ["db", var version, "gbf"]
            && int.TryParse(version, NumberStyles.None, CultureInfo.InvariantCulture, out var parsed)
                ? parsed
                : null;

    // A file that cannot be read is not shown to have no header.
    private static bool HasDatabaseHeader(string file)
    {
        try
        {
            using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            Span<byte> head = stackalloc byte[DatabaseMagic.Length];
            return stream.ReadAtLeast(head, head.Length, throwOnEndOfStream: false) == head.Length && head.SequenceEqual(DatabaseMagic);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return true;
        }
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
        // is read back from the project (D114).
        if (!IsMarkedFinished(dir))
        {
            return "nothing records that its import finished: neither its .import nor its .program file is there, or the .program file is empty";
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

    /// <summary>
    /// The folders the damaged projects of a key were moved to, oldest first, whichever process moved them: each says why
    /// only to its own caller, and each folder may hold saved markup.
    /// </summary>
    /// <param name="key">The program's store key.</param>
    public IReadOnlyList<string> QuarantinedFolders(string key)
    {
        var quarantine = Path.Combine(BaseDirectory, QuarantineFolder);
        return !Directory.Exists(quarantine)
            ? []
            : [.. Directory.EnumerateDirectories(quarantine, key + ".*", ExactNames)
                .Where(dir => Path.GetFileName(dir) is { } name
                    && name.StartsWith(key + ".", StringComparison.Ordinal)
                    && QuarantineStamp().IsMatch(name[(key.Length + 1)..])
                    && HoldsAnything(dir))
                .Order(StringComparer.Ordinal)];
    }

    // MoveAside makes the folder before it moves anything in, so a process killed in between leaves it empty, which sets
    // no project aside. One it cannot read may hold one.
    private static bool HoldsAnything(string dir)
    {
        try
        {
            return Directory.EnumerateFileSystemEntries(dir).Any();
        }
        catch (DirectoryNotFoundException)
        {
            return false;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return true;
        }
    }

    private static readonly EnumerationOptions ExactNames = new() { MatchType = MatchType.Simple, IgnoreInaccessible = true };

    [System.Text.RegularExpressions.GeneratedRegex(@"^\d{8}T\d{9}Z$")]
    private static partial System.Text.RegularExpressions.Regex QuarantineStamp();

    // Piece by piece, not the entry's folder: the import lock the caller holds is open inside that.
    private QuarantinedEntry MoveAside(string key, string dir, string reason)
    {
        // QuarantineStamp reads this back.
        var stamp = DateTime.UtcNow.ToString("yyyyMMdd'T'HHmmssfff'Z'", CultureInfo.InvariantCulture);
        var aside = Path.Combine(BaseDirectory, QuarantineFolder, $"{key}.{stamp}");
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
            // Left there, the quarantine would gain an empty folder with each refusal. Not recursive, so a folder something
            // did reach stays.
            try { Directory.Delete(aside); }
            catch (Exception gone) when (gone is IOException or UnauthorizedAccessException) { /* never made, or not empty */ }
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
    public void DiscardUnfinishedImport(string key)
    {
        var dir = DirectoryFor(key);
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
    public void SaveProgramName(string key, string name) =>
        WriteMarker(Path.Combine(DirectoryFor(key), ProgramMarker), name);

    /// <summary>The recorded program name for a cached key, or <c>null</c> if not recorded.</summary>
    public string? ReadProgramName(string key)
    {
        var path = Path.Combine(DirectoryFor(key), ProgramMarker);
        return File.Exists(path) && File.ReadAllText(path).Trim() is { Length: > 0 } name ? name : null;
    }

    /// <summary>
    /// Whether this key's import finished, which either marker says. The import writes its record and then the
    /// program's name; an entry from before the record has the name alone, and one whose name went has the record.
    /// </summary>
    public bool IsImportFinished(string key) => IsMarkedFinished(DirectoryFor(key));

    // A name file with nothing in it is what a process killed while it wrote the name left, before a marker appeared
    // whole: it names no program, so it says nothing finished.
    private static bool IsMarkedFinished(string dir) =>
        File.Exists(Path.Combine(dir, ImportMarker)) || new FileInfo(Path.Combine(dir, ProgramMarker)) is { Exists: true, Length: > 0 };

    // A marker says an import finished, so it appears whole or not at all: written in place, a process killed
    // meanwhile leaves an empty or cut file, which says so of an import with no name or half a placement.
    private static void WriteMarker(string path, string text)
    {
        var whole = path + MarkerBeingWritten;
        File.WriteAllText(whole, text);
        File.Move(whole, path, overwrite: true);
    }

    /// <summary>
    /// Record how this key was imported, next to the project it produced: one <c>name=value</c> line a field, the
    /// placement the caller stated first.
    /// </summary>
    /// <param name="key">The program's store key.</param>
    /// <param name="placement">What the caller stated of where the bytes go, by field name; a blank value writes no line.</param>
    /// <param name="analyzedByServer">The server version doing the import; <c>null</c> or empty if it does not know its own.</param>
    /// <param name="importedAs">What the import came to, or <c>null</c> if that is not known.</param>
    /// <param name="importedBy">Who made the import, or <c>null</c> if that is not known.</param>
    public void SaveImportRecord(
        string key,
        IEnumerable<KeyValuePair<string, string?>> placement,
        string? analyzedByServer = null,
        ImportedPlacement? importedAs = null,
        ImportProvenance? importedBy = null)
    {
        ArgumentNullException.ThrowIfNull(placement);
        // key=value lines rather than JSON: this is read by a human looking at a cache directory as
        // often as by us, and one field per line diffs and greps as itself.
        var lines = new List<string>();
        foreach (var (name, value) in placement)
        {
            Append(name, value);
        }
        Append(AnalyzedByServerKey, analyzedByServer);
        // None of these is part of the placement.
        Append(ImportedLanguageKey, importedAs?.LanguageId);
        Append(ImportedBaseKey, importedAs?.ImageBase);
        Append(ImportedEntryKey, importedAs?.EntryPoint);
        Append(ImportedAtKey, importedBy?.At?.ToString("o", CultureInfo.InvariantCulture));
        Append(ImportedByClientKey, importedBy?.Client);
        Append(ImportedByProcessKey, importedBy?.Process?.ToString(CultureInfo.InvariantCulture));
        Append(ImportedByProcessStartedKey, importedBy?.ProcessStarted?.ToString("o", CultureInfo.InvariantCulture));
        Append(ImportedByMachineKey, importedBy?.Machine);
        WriteMarker(Path.Combine(DirectoryFor(key), ImportMarker), string.Concat(lines.Select(line => line + Environment.NewLine)));

        void Append(string name, string? value)
        {
            if (!string.IsNullOrWhiteSpace(value))
            {
                // A client names itself, and a line break in its name would write a line of its own, a placement among them.
                lines.Add($"{name}={string.Concat(value.Trim().Select(c => char.IsControl(c) ? ' ' : c))}");
            }
        }
    }

    /// <summary>
    /// The import record of a key, the first non-empty value of each field, or <c>null</c> for an entry with no record:
    /// one from before the record, or one whose import did not finish.
    /// </summary>
    /// <param name="key">The program's store key.</param>
    public IReadOnlyDictionary<string, string>? ReadImportRecord(string key) =>
        File.Exists(Path.Combine(DirectoryFor(key), ImportMarker)) ? ReadMarkerFields(key) : null;

    /// <summary>Who made the import at a key, or <c>null</c> for an import from before that was recorded.</summary>
    /// <param name="key">The program's store key.</param>
    public ImportProvenance? ReadImportedBy(string key) => ImportedByIn(ReadMarkerFields(key));

    /// <summary>
    /// The key of every finished import in the store, in key order, so a binary's first import comes before its others.
    /// Nothing else can say what the store holds: a session only knows what it opened.
    /// </summary>
    public IReadOnlyList<string> FinishedKeys()
    {
        if (!Directory.Exists(BaseDirectory))
        {
            return [];
        }
        var keys = new List<string>();
        // Only the two-letter folders hold entries: the quarantine beside them holds what is not to be opened.
        foreach (var fan in Directory.EnumerateDirectories(BaseDirectory).Where(d => Path.GetFileName(d).Length == 2))
        {
            // A marker as well as the .gpr: a failed import leaves the project, and only a finished one gets markers.
            keys.AddRange(Directory.EnumerateDirectories(fan).Select(Path.GetFileName).OfType<string>()
                .Where(key => IsKey(key) && IsAnalyzed(key) && IsImportFinished(key)));
        }
        keys.Sort(string.CompareOrdinal);
        return keys;
    }

    /// <summary>What the import at a key came to, or <c>null</c> for an import from before that was recorded.</summary>
    /// <param name="key">The program's store key.</param>
    public ImportedPlacement? ReadImportedAs(string key) => ImportedAsIn(ReadMarkerFields(key));

    /// <summary>What an import came to, as Ghidra placed it: a stated placement can leave each of these to the loader.</summary>
    /// <param name="LanguageId">The language the program has.</param>
    /// <param name="ImageBase">Where the program was loaded, as hex.</param>
    /// <param name="EntryPoint">Where disassembly started, as hex, or <c>null</c> on a program nothing placed.</param>
    public sealed record ImportedPlacement(string? LanguageId, string? ImageBase, string? EntryPoint);

    /// <summary>Who made an import and when, which a store shared by several processes cannot otherwise say.</summary>
    /// <param name="At">When the import finished, UTC.</param>
    /// <param name="Client">The name and version of what asked for the import, as it gave them, or <c>null</c> if it gave none.</param>
    /// <param name="Process">The process that made it: the one that started the Ghidra server.</param>
    /// <param name="ProcessStarted">When that process started, UTC, so a later process that took its pid is not taken for it.</param>
    /// <param name="Machine">The machine that process ran on.</param>
    public sealed record ImportProvenance(DateTime? At, string? Client, int? Process, DateTime? ProcessStarted, string? Machine)
    {
        private static readonly Lazy<DateTime> ThisProcessStarted = new(() =>
        {
            using var self = System.Diagnostics.Process.GetCurrentProcess();
            return self.StartTime.ToUniversalTime();
        });

        /// <summary>An import this process is making now, for a client that gave the name <paramref name="client"/>.</summary>
        public static ImportProvenance OfThisProcess(string? client) =>
            new(DateTime.UtcNow, client, Environment.ProcessId, ThisProcessStarted.Value, Environment.MachineName);

        /// <summary>Whether this process made the import: the same machine, pid and start, as a pid alone can be reused.</summary>
        public bool IsThisProcess() =>
            Process == Environment.ProcessId
            && string.Equals(Machine, Environment.MachineName, StringComparison.OrdinalIgnoreCase)
            && ProcessStarted is { } started && (started - ThisProcessStarted.Value).Duration() < ProcessStartSlack;
    }

    /// <summary>The server version that imported this key, or <c>null</c> if that was not recorded.</summary>
    public string? ReadAnalyzedByServer(string key) => ReadMarkerFields(key).GetValueOrDefault(AnalyzedByServerKey);

    // The first non-empty value of each key in the import record, and nothing when there is no record.
    private Dictionary<string, string> ReadMarkerFields(string key)
    {
        var path = Path.Combine(DirectoryFor(key), ImportMarker);
        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
        if (!File.Exists(path))
        {
            return fields;
        }
        foreach (var line in File.ReadLines(path))
        {
            var split = line.IndexOf('=', StringComparison.Ordinal);
            var value = split <= 0 ? "" : line[(split + 1)..].Trim();
            if (value.Length > 0)
            {
                fields.TryAdd(line[..split].Trim(), value);
            }
        }
        return fields;
    }

    private static ImportedPlacement? ImportedAsIn(Dictionary<string, string> fields) =>
        fields.ContainsKey(ImportedLanguageKey) || fields.ContainsKey(ImportedBaseKey) || fields.ContainsKey(ImportedEntryKey)
            ? new ImportedPlacement(
                fields.GetValueOrDefault(ImportedLanguageKey), fields.GetValueOrDefault(ImportedBaseKey), fields.GetValueOrDefault(ImportedEntryKey))
            : null;

    private static ImportProvenance? ImportedByIn(Dictionary<string, string> fields)
    {
        int? process = int.TryParse(fields.GetValueOrDefault(ImportedByProcessKey), NumberStyles.None, CultureInfo.InvariantCulture, out var pid)
            ? pid
            : null;
        var at = Time(fields.GetValueOrDefault(ImportedAtKey));
        var client = fields.GetValueOrDefault(ImportedByClientKey);
        var machine = fields.GetValueOrDefault(ImportedByMachineKey);
        return at is null && client is null && process is null && machine is null
            ? null
            : new ImportProvenance(at, client, process, Time(fields.GetValueOrDefault(ImportedByProcessStartedKey)), machine);

        static DateTime? Time(string? text) =>
            DateTime.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var when)
                ? when
                : null;
    }

    private const string ImportMarker = ".import";
    private const string ProgramMarker = ".program";
    private const string MarkerBeingWritten = ".new";
    // Beside the placement, which the caller's own fields state: a reopen's agreement reads only the imported_* three, for
    // a field the caller left to the loader.
    private const string AnalyzedByServerKey = "analyzed_server";
    private const string ImportedLanguageKey = "imported_language";
    private const string ImportedBaseKey = "imported_base";
    private const string ImportedEntryKey = "imported_entry";
    private const string ImportedAtKey = "imported_at";
    private const string ImportedByClientKey = "imported_by_client";
    private const string ImportedByProcessKey = "imported_by_process";
    private const string ImportedByProcessStartedKey = "imported_by_process_started";
    private const string ImportedByMachineKey = "imported_by_machine";
    private const string QuarantineFolder = "quarantine";

    /// <summary>
    /// The file in an entry that names the process holding its project open. The store only moves and deletes it with
    /// the rest of the entry; whoever holds a project writes it.
    /// </summary>
    public const string HolderFileName = ".holder";

    /// <summary>Ghidra's words for a project another process has open, which name neither the holder nor a way on.</summary>
    public const string GhidraLockRefusal = "Unable to lock project";

    /// <summary>Whether an open failed because another process has the project open, and not because the server died.</summary>
    /// <param name="failure">What the open threw.</param>
    public static bool IsHeldByAnother(GhidraException failure)
    {
        ArgumentNullException.ThrowIfNull(failure);
        return failure is not GhidraServerDiedException && failure.Message.Contains(GhidraLockRefusal, StringComparison.Ordinal);
    }

    /// <summary>How far two readings of one process's start time can lie apart and still be the same process.</summary>
    public static readonly TimeSpan ProcessStartSlack = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan LockSettleTime = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan LockProbeInterval = TimeSpan.FromMilliseconds(100);
    private static readonly TimeSpan LockDeniedPatience = TimeSpan.FromSeconds(5);

    // All of an entry but its project folder, and not its import lock, which belongs to whoever is healing it.
    private static readonly string[] EntryFiles =
        [
            ProjectName + ".gpr", ProjectName + ".lock", ProjectName + ".lock~", ProgramMarker, ".language", ImportMarker, HolderFileName,
            ProgramMarker + MarkerBeingWritten, ImportMarker + MarkerBeingWritten,
        ];

    // The first eight bytes of a Ghidra database file that was written to its end.
    private static ReadOnlySpan<byte> DatabaseMagic => [0x2f, 0x30, 0x31, 0x2c, 0x34, 0x29, 0x2c, 0x2a];

    /// <summary>
    /// Acquire an exclusive, cross-process lock over the import+analyze+save of one key, so two
    /// concurrent opens of the same not-yet-cached binary can't both write the same project and
    /// corrupt it (first writer wins; the loser waits and then opens the finished project).
    /// The returned handle releases the lock on dispose.
    /// </summary>
    public async Task<IDisposable> AcquireImportLockAsync(string key, CancellationToken ct)
    {
        var dir = DirectoryFor(key);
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

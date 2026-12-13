using System.Globalization;

namespace Const24.GhidraSharp.Mcp.Session;

// What the store keeps beside its projects: each binary as it was first imported, and each program as its import left it
// (D167, D168). Both folders sit at the store's root under names no two-letter fan-out folder has.
public sealed partial class PersistStore
{
    internal const string BinariesFolder = "binaries";
    internal const string AsImportedFolder = "as-imported";

    private const string CopyingPrefix = ".copying.";
    private const string AsImportedRecord = "record";
    private const string AsImportedProject = "project";
    private const string ImportedAtField = "imported_at";
    private const string SavedFilesField = "saved_files";
    private const int KeepAttempts = 3;
    private static readonly TimeSpan AbandonedCopyAge = TimeSpan.FromHours(1);

    /// <summary>
    /// Why an entry has no copy as imported, as a refusal or a reply says it. A version would mislead: builds of one version
    /// came before the store kept such copies and after.
    /// </summary>
    internal const string NoAsImportedCause =
        "it was imported, or saved since, by a server from before the store kept such copies or by another tool, or its " +
        "first save could not copy it, which that save's reply said";

    /// <summary>What holds a program as its import left it.</summary>
    internal enum AsImportedSource
    {
        /// <summary>
        /// Nothing: the entry was imported or saved by a server from before the store kept such copies, or by another tool,
        /// or its copy went.
        /// </summary>
        None,

        /// <summary>The project itself, which nothing has saved since its import.</summary>
        UnsavedProject,

        /// <summary>The copy taken before the project's first save.</summary>
        KeptCopy,
    }

    private string BinaryDirectoryFor(string sha256) => Path.Combine(BaseDirectory, BinariesFolder, sha256[..2], sha256);

    /// <summary>The binary the store kept for <paramref name="sha256"/>, under the file name it was imported by, or <c>null</c>.</summary>
    internal string? KeptBinaryPath(string sha256)
    {
        var dir = BinaryDirectoryFor(sha256);
        return Directory.Exists(dir)
            ? Directory.EnumerateFiles(dir)
                .Where(f => !Path.GetFileName(f).StartsWith(CopyingPrefix, StringComparison.Ordinal))
                .Order(StringComparer.Ordinal)
                .FirstOrDefault()
            : null;
    }

    /// <summary>
    /// The kept binary of <paramref name="sha256"/>, once it is seen to hash to that still: an import under a sha's key
    /// must read the bytes the sha names. <c>null</c> when none is kept, and when the one kept hashes to something else:
    /// <paramref name="damaged"/> then names it, and it is deleted, so the next open with the file in hand keeps a whole one.
    /// </summary>
    internal string? KeptBinary(string sha256, out string? damaged)
    {
        damaged = null;
        if (KeptBinaryPath(sha256) is not { } path)
        {
            return null;
        }
        try
        {
            if (string.Equals(Sha256OfFile(path), sha256, StringComparison.Ordinal))
            {
                return path;
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // Unreadable now is not changed: it stays, and this open goes without it.
            damaged = $"{path} ({e.Message})";
            return null;
        }
        TryDeleteFile(path);
        damaged = path;
        return null;
    }

    /// <summary>
    /// Keep the binary at <paramref name="sourcePath"/> as the one <paramref name="sha256"/> names, unless one is kept
    /// already. Returns <c>null</c> once the store holds it, and otherwise why it does not.
    /// </summary>
    internal string? KeepBinary(string sha256, string sourcePath)
    {
        var dir = BinaryDirectoryFor(sha256);
        var temp = Path.Combine(dir, $"{CopyingPrefix}{Environment.ProcessId}.{Guid.NewGuid():N}");
        try
        {
            // Before the look below: a server killed while it copied leaves its part beside the whole copy a later open
            // keeps, and once one is kept no later keep gets past the look.
            if (Directory.Exists(dir))
            {
                SweepAbandonedCopies(dir);
            }
            // Inside the try: a folder this keep cannot list is a reason it kept nothing, not the import's failure (D226).
            if (KeptBinaryPath(sha256) is not null)
            {
                return null;
            }
            Directory.CreateDirectory(dir);
            // Written here and not by File.Copy, which gives the copy its source's write time: a part whose source was an
            // hour old read to another keep's sweep as abandoned while this one still held it (D227).
            using (var from = new FileStream(sourcePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (var to = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                from.CopyTo(to);
            }
            // The file can have changed since it was hashed for the key: what is kept must be what the sha names.
            if (!string.Equals(Sha256OfFile(temp), sha256, StringComparison.Ordinal))
            {
                File.Delete(temp);
                return $"{sourcePath} no longer hashes to {sha256}";
            }
            // The name is the one the import named the program by.
            File.Move(temp, Path.Combine(dir, Path.GetFileName(sourcePath)));
            return null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            TryDeleteFile(temp);
            // Another process kept it between the look and the move.
            return KeptNow(sha256) ? null : e.Message;
        }
    }

    // The look again, after a keep failed: a folder it cannot list keeps nothing it can name.
    private bool KeptNow(string sha256)
    {
        try
        {
            return KeptBinaryPath(sha256) is not null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static void SweepAbandonedCopies(string dir)
    {
        try
        {
            foreach (var file in Directory.EnumerateFiles(dir, CopyingPrefix + "*"))
            {
                if (DateTime.UtcNow - File.GetLastWriteTimeUtc(file) > AbandonedCopyAge)
                {
                    TryDeleteFile(file);
                }
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // A later keep sweeps what this one could not list.
        }
    }

    private static void TryDeleteFile(string path)
    {
        try { File.Delete(path); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { /* a later keep sweeps it */ }
    }

    private string AsImportedDirectoryFor(string key) => Path.Combine(BaseDirectory, AsImportedFolder, key[..2], key);

    /// <summary>The folder of the copy taken before the first save of <paramref name="key"/>, a project folder like the entry's.</summary>
    internal string AsImportedCopyDirectoryFor(string key) => Path.Combine(AsImportedDirectoryFor(key), AsImportedProject);

    /// <summary>
    /// Record what the import of <paramref name="key"/> left on disk, so that a later look can tell a project nothing has
    /// saved since. Call before the import's markers, under its import lock: the record names its import by
    /// <paramref name="importedAt"/>, so it reads as no record until the entry's own says that time, and an entry whose
    /// import finished is never without it. A copy of an earlier import goes.
    /// </summary>
    internal void NoteImported(string key, DateTime? importedAt)
    {
        var dir = AsImportedDirectoryFor(key);
        ProjectSnapshot.DeleteNow(dir);
        if (AsRead(importedAt) is not { } importedAtText)
        {
            return;
        }
        try
        {
            Directory.CreateDirectory(dir);
            File.WriteAllLines(Path.Combine(dir, AsImportedRecord), [$"{ImportedAtField}={importedAtText}", $"{SavedFilesField}={SavedFiles(key)}"]);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // With no record the entry reads as one that has no such copy, which list_store says.
        }
    }

    /// <summary>What holds the program of <paramref name="key"/> as its import left it.</summary>
    internal AsImportedSource AsImported(string key)
    {
        var dir = AsImportedDirectoryFor(key);
        var record = Path.Combine(dir, AsImportedRecord);
        if (!File.Exists(record) || !IsAnalyzed(key))
        {
            return AsImportedSource.None;
        }
        var fields = ReadFields(record);
        // A record of an import the entry no longer is of: the project was set aside or deleted, and imported again elsewhere.
        if (ImportedAtText(key) is not { } importedAt
            || !string.Equals(fields.GetValueOrDefault(ImportedAtField), importedAt, StringComparison.Ordinal))
        {
            return AsImportedSource.None;
        }
        if (File.Exists(Path.Combine(AsImportedCopyDirectoryFor(key), ProjectName + ".gpr")))
        {
            return AsImportedSource.KeptCopy;
        }
        return string.Equals(fields.GetValueOrDefault(SavedFilesField), SavedFiles(key), StringComparison.Ordinal)
            ? AsImportedSource.UnsavedProject
            : AsImportedSource.None;
    }

    /// <summary>
    /// Before a save of <paramref name="key"/>: while its project is still what the import wrote, copy it aside, so the
    /// save about to replace it leaves the program as imported in the store. Returns <c>null</c> when there was nothing to
    /// keep or it is kept, and otherwise why it could not be.
    /// </summary>
    internal string? KeepAsImportedBeforeSave(string key, CancellationToken ct)
    {
        var dir = AsImportedDirectoryFor(key);
        // What a server killed while it copied left: its save never began, so the project is still what the import wrote.
        // Before the look below, since the save that comes after such a kill keeps the copy, and no later one would sweep.
        if (Directory.Exists(dir))
        {
            foreach (var abandoned in Directory.EnumerateDirectories(dir, CopyingPrefix + "*"))
            {
                if (DateTime.UtcNow - Directory.GetLastWriteTimeUtc(abandoned) > AbandonedCopyAge)
                {
                    ProjectSnapshot.DeleteNow(abandoned);
                }
            }
        }
        if (AsImported(key) != AsImportedSource.UnsavedProject)
        {
            return null;
        }
        string? failure = null;
        for (var attempt = 1; attempt <= KeepAttempts; attempt++)
        {
            var temp = Path.Combine(dir, $"{CopyingPrefix}{Environment.ProcessId}.{Guid.NewGuid():N}");
            failure = ProjectSnapshot.CopyProject(DirectoryFor(key), temp, ct);
            if (failure is not null)
            {
                continue;
            }
            try
            {
                Directory.Move(temp, AsImportedCopyDirectoryFor(key));
                return null;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                ProjectSnapshot.DeleteNow(temp);
                failure = e.Message;
            }
        }
        return failure;
    }

    private string? ImportedAtText(string key) => ReadImportedBy(key)?.At?.ToString("o", CultureInfo.InvariantCulture);

    // A time as the entry's record gives it back, which is what the two are compared by.
    private static string? AsRead(DateTime? at) =>
        at is { } stated
        && DateTime.TryParse(
            stated.ToString("o", CultureInfo.InvariantCulture),
            CultureInfo.InvariantCulture,
            DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal,
            out var read)
            ? read.ToString("o", CultureInfo.InvariantCulture)
            : null;

    // The database files a project's saves write, by name and length: a save adds one, so the set an import left is the
    // project's until its first save, whatever opened and closed it meanwhile.
    private string SavedFiles(string key)
    {
        var rep = Path.Combine(DirectoryFor(key), ProjectName + ".rep");
        if (!Directory.Exists(rep))
        {
            return "";
        }
        return string.Join(
            ';',
            Directory.EnumerateFiles(rep, "*.gbf", SearchOption.AllDirectories)
                .Select(f => $"{Path.GetRelativePath(rep, f).Replace('\\', '/')}:{new FileInfo(f).Length.ToString(CultureInfo.InvariantCulture)}")
                .Order(StringComparer.Ordinal));
    }

    private static Dictionary<string, string> ReadFields(string path)
    {
        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var line in File.ReadAllLines(path))
        {
            var at = line.IndexOf('=', StringComparison.Ordinal);
            if (at > 0)
            {
                fields.TryAdd(line[..at], line[(at + 1)..]);
            }
        }
        return fields;
    }
}

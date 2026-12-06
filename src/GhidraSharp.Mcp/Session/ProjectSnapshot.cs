using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Mcp.Session;

/// <summary>
/// A copy of a project another process holds, so that it can be read now rather than once that process lets go: the
/// project as last saved, opened read-only, and deleted when its program is closed. Nothing done on it reaches the project.
/// </summary>
/// <param name="Folder">The copy, in a folder of its own under the store's snapshots folder.</param>
/// <param name="OfProject">The <c>.gpr</c> of the project it is a copy of.</param>
/// <param name="TakenUtc">When the copy was taken.</param>
// Why a copy, and not Ghidra's lock-free view of the project: D99, D116.
internal sealed record ProjectSnapshot(string Folder, string OfProject, DateTime TakenUtc)
{
    /// <summary>The folder in the store root that holds every copy.</summary>
    internal const string FolderName = "snapshots";

    // <sha prefix>.<pid of the server that took it>.<when>: enough for a later server to tell a copy whose taker is gone.
    private const string StampFormat = "yyyyMMdd'T'HHmmssfffffff'Z'";
    private const int CopyAttempts = 3;
    private const int DeleteAttempts = 5;
    private static readonly TimeSpan DeleteRetryDelay = TimeSpan.FromMilliseconds(200);
    private static readonly TimeSpan StartTimeSlack = TimeSpan.FromSeconds(2);

    /// <summary>Whether the copy is of the program as its import left it, rather than as it was last saved.</summary>
    internal bool AsImported { get; init; }

    /// <summary>
    /// For a <c>snapshot</c>, whether another process held the project as the copy was taken, which is where an edit with
    /// no save after it can still be: <c>null</c> where that could not be told, and for any other copy.
    /// </summary>
    internal bool? HeldByAnotherProcess { get; init; }

    /// <summary>The copy's own <c>.gpr</c>, which is what its JVM opens.</summary>
    internal string GprPath => Path.Combine(Folder, PersistStore.ProjectName + ".gpr");

    /// <summary>
    /// Copy the project in <paramref name="projectDir"/>, its <c>.gpr</c> and <c>.rep</c> and not the lock files of the
    /// process holding it. Files are read as shared, since the holder keeps some of them open.
    /// </summary>
    internal static ProjectSnapshot Take(string snapshotsRoot, string projectDir, string sha256, CancellationToken ct)
    {
        SweepAbandoned(snapshotsRoot);
        var gpr = Path.Combine(projectDir, PersistStore.ProjectName + ".gpr");
        for (var attempt = 1; ; attempt++)
        {
            var taken = DateTime.UtcNow;
            var folder = FreshFolder(snapshotsRoot, sha256, taken);
            if (CopyProject(projectDir, folder, ct) is not { } failure)
            {
                return new ProjectSnapshot(folder, gpr, taken);
            }
            if (attempt == CopyAttempts)
            {
                throw new McpException($"could not copy the project {gpr} in {CopyAttempts} attempts: {failure}; retry shortly");
            }
        }
    }

    /// <summary>
    /// Copy the project in <paramref name="projectDir"/> into the empty folder <paramref name="folder"/>, once. Returns
    /// <c>null</c> when the copy is whole, and otherwise why it is not, with the folder deleted.
    /// </summary>
    internal static string? CopyProject(string projectDir, string folder, CancellationToken ct)
    {
        var gpr = Path.Combine(projectDir, PersistStore.ProjectName + ".gpr");
        var rep = Path.Combine(projectDir, PersistStore.ProjectName + ".rep");
        string failure;
        try
        {
            var before = Inventory(gpr, rep);
            CopyFile(gpr, Path.Combine(folder, Path.GetFileName(gpr)), ct);
            foreach (var file in Directory.EnumerateFiles(rep, "*", SearchOption.AllDirectories).Where(file => !IsHolderScratch(file)))
            {
                CopyFile(file, Path.Combine(folder, Path.GetRelativePath(projectDir, file)), ct);
            }
            // A save the holder made meanwhile leaves files from both sides of it, which open as neither.
            if (Inventory(gpr, rep).SequenceEqual(before))
            {
                return null;
            }
            failure = "it changed while it was copied, as its holder was saving it";
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            failure = e.Message;
        }
        catch
        {
            DeleteNow(folder);
            throw;
        }
        DeleteNow(folder);
        return failure;
    }

    /// <summary>Delete the copy, once the JVM that had it open has gone. One still in use stays, for a later sweep.</summary>
    internal async Task DeleteAsync()
    {
        for (var attempt = 1; attempt <= DeleteAttempts && Directory.Exists(Folder); attempt++)
        {
            // A process that has exited can take a moment to let go of its files on Windows.
            if (DeleteNow(Folder) || attempt == DeleteAttempts)
            {
                return;
            }
            await Task.Delay(DeleteRetryDelay).ConfigureAwait(false);
        }
    }

    private static string FreshFolder(string snapshotsRoot, string sha256, DateTime taken)
    {
        var pid = Environment.ProcessId.ToString(CultureInfo.InvariantCulture);
        while (true)
        {
            var folder = Path.Combine(snapshotsRoot, $"{sha256[..16]}.{pid}.{taken.ToString(StampFormat, CultureInfo.InvariantCulture)}");
            if (!Directory.Exists(folder))
            {
                Directory.CreateDirectory(folder);
                return folder;
            }
            taken = taken.AddTicks(1);
        }
    }

    private static void CopyFile(string from, string to, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        Directory.CreateDirectory(Path.GetDirectoryName(to)!);
        using var source = new FileStream(from, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var target = new FileStream(to, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        source.CopyTo(target);
    }

    // Ghidra's buffer of what an open program has not saved, tmp<n>.ps beside the database file, as large as that file:
    // no part of the project as saved, and every edit of the holder's writes to it.
    private static bool IsHolderScratch(string file) =>
        Path.GetFileName(file) is var name
        && name.StartsWith("tmp", StringComparison.Ordinal)
        && name.EndsWith(".ps", StringComparison.Ordinal);

    private static List<(string Path, long Length, DateTime Written)> Inventory(string gpr, string rep) =>
    [
        .. new DirectoryInfo(rep).EnumerateFiles("*", SearchOption.AllDirectories)
            .Where(f => !IsHolderScratch(f.FullName))
            .Append(new FileInfo(gpr))
            .Select(f => (f.FullName, f.Length, f.LastWriteTimeUtc))
            .Order(),
    ];

    // A server that ends without closing its programs leaves its copies behind, and nothing else would ever delete them.
    private static void SweepAbandoned(string snapshotsRoot)
    {
        if (!Directory.Exists(snapshotsRoot))
        {
            return;
        }
        foreach (var folder in Directory.EnumerateDirectories(snapshotsRoot))
        {
            var parts = Path.GetFileName(folder).Split('.');
            if (parts.Length == 3
                && int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var pid)
                && DateTime.TryParseExact(parts[2], StampFormat, CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var taken)
                && !TakerStillRuns(pid, taken))
            {
                DeleteNow(folder);
            }
        }
    }

    // A process with that id that started after the copy was taken is not the one that took it.
    private static bool TakerStillRuns(int pid, DateTime taken)
    {
        try
        {
            using var process = Process.GetProcessById(pid);
            return !process.HasExited && process.StartTime.ToUniversalTime() <= taken + StartTimeSlack;
        }
        catch (ArgumentException)
        {
            return false;   // no process has that id
        }
        catch (Exception e) when (e is InvalidOperationException or Win32Exception or NotSupportedException)
        {
            return true;    // there, and not ours to look into, so its copies are left alone
        }
    }

    internal static bool DeleteNow(string folder)
    {
        try
        {
            Directory.Delete(folder, recursive: true);
            return true;
        }
        catch (DirectoryNotFoundException)
        {
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return false;   // a JVM still has it open
        }
    }
}

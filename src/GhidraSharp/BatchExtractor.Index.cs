using System.Globalization;
using System.Text;

namespace Const24.GhidraSharp;

public static partial class BatchExtractor
{
    // The file in the output folder a run holds open from its start to its end. It stays there after the run.
    private const string RunLockFileName = ".batch.lock";

    private static readonly EnumerationOptions EveryEntry = new()
    {
        AttributesToSkip = 0,
        IgnoreInaccessible = true,
        MatchType = MatchType.Simple,
        RecurseSubdirectories = false,
    };

    // Two runs into one folder at once each read index.tsv, added their rows and wrote it back, so the rows of one went, and
    // both wrote index.tsv.partial, so one of them threw (B51). The operating system lets go of the file when its holder dies.
    private static FileStream HoldOutputFolder(string outDir)
    {
        var path = Path.Combine(outDir, RunLockFileName);
        try
        {
            return new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        }
        catch (IOException ex)
        {
            throw new IOException(
                $"another run is writing into {outDir}, as {path} is held open: give each of two runs at once a folder of its own. {ex.Message}", ex);
        }
    }

    // A row for each input path. Rows an earlier run wrote for other paths stay, so a folder filled over several runs
    // still says which path each of its hashes is. A path given again, in this run or an earlier one, has one row, the later.
    private static async Task WriteIndexAsync(string outDir, IReadOnlyList<BinaryExtractSummary> summaries, CancellationToken ct)
    {
        var file = Path.Combine(outDir, IndexFileName);
        var given = summaries.Select(s => (Path: FullPathOrAsGiven(s.Path), Summary: s)).ToList();
        List<(string Path, string Line)> earlier = [];
        if (File.Exists(file))
        {
            var lines = await File.ReadAllLinesAsync(file, ct).ConfigureAwait(false);
            // Rows under any other header are another format's, and their columns would be read wrong.
            if (lines.Length > 0 && lines[0] == IndexHeader)
            {
                earlier = [.. lines.Skip(1).Select(line => (Fields: line.Split('\t'), Line: line)).Where(r => r.Fields.Length > 1).Select(r => (r.Fields[1], r.Line))];
            }
        }

        var fileOf = FileKeys([.. given.Select(r => r.Path), .. earlier.Select(r => r.Path)]);
        var lastGiven = new Dictionary<string, int>(StringComparer.Ordinal);
        for (var i = 0; i < given.Count; i++)
        {
            lastGiven[fileOf(given[i].Path)] = i;
        }
        var lastEarlier = new Dictionary<string, int>(StringComparer.Ordinal);
        for (var i = 0; i < earlier.Count; i++)
        {
            lastEarlier[fileOf(earlier[i].Path)] = i;
        }

        var sb = new StringBuilder(IndexHeader).Append('\n');
        for (var i = 0; i < earlier.Count; i++)
        {
            var key = fileOf(earlier[i].Path);
            if (!lastGiven.ContainsKey(key) && lastEarlier[key] == i)
            {
                sb.Append(earlier[i].Line).Append('\n');
            }
        }
        for (var i = 0; i < given.Count; i++)
        {
            var (path, s) = given[i];
            if (lastGiven[fileOf(path)] != i)
            {
                continue;
            }
            sb.Append(s.OutputStem).Append('\t').Append(OneLine(path)).Append('\t')
              .Append(s.OutputStem.Length == 0 ? "" : s.Size.ToString(CultureInfo.InvariantCulture)).Append('\t')
              .Append(s.LanguageId).Append('\t')
              .Append(s.LanguageId.Length == 0 ? "" : s.FromCache ? "cached" : "analyzed").Append('\t')
              .Append(s.Error is null ? "ok" : "failed: " + OneLine(s.Error)).Append('\n');
        }
        await WriteArtifactAsync(file, sb.ToString(), ct).ConfigureAwait(false);
    }

    private static string FullPathOrAsGiven(string path)
    {
        try { return Path.GetFullPath(path); }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException) { return path; }
    }

    // Which path each spelling names, as a key. Two spellings that differ in case alone are one path where the file system
    // folds case, as NTFS and APFS do by default, and two where it does not, as ext4 does and as a folder Windows marked
    // case-sensitive does. That is a property of each folder and not of the operating system, so the names the folders
    // store say which, and only paths that meet another spelling so are looked up. No link is followed.
    private static Func<string, string> FileKeys(IReadOnlyList<string> paths)
    {
        var keys = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var spellings in paths.Distinct(StringComparer.Ordinal).GroupBy(p => p, StringComparer.OrdinalIgnoreCase).Where(g => g.Skip(1).Any()))
        {
            foreach (var path in spellings)
            {
                keys[path] = StoredSpelling(path) ?? path;
            }
        }
        return path => keys.GetValueOrDefault(path, path);
    }

    // The path of a file as its folders store each name in it, or null where it names no file. A name stored as given is
    // taken first: a folder that tells case apart can hold a.bin beside A.BIN.
    private static string? StoredSpelling(string path)
    {
        try
        {
            var root = Path.GetPathRoot(path);
            if (string.IsNullOrEmpty(root) || !File.Exists(path))
            {
                return null;
            }
            // A drive letter or a share names one volume in either case, whatever its folders do.
            var stored = OperatingSystem.IsWindows() ? root.ToUpperInvariant() : root;
            foreach (var part in path[root.Length..].Split([Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar], StringSplitOptions.RemoveEmptyEntries))
            {
                var names = Directory.EnumerateFileSystemEntries(stored, "*", EveryEntry)
                    .Select(Path.GetFileName)
                    .OfType<string>()
                    .Where(name => string.Equals(name, part, StringComparison.OrdinalIgnoreCase))
                    .ToList();
                var name = names.Contains(part, StringComparer.Ordinal) ? part : names.Count == 1 ? names[0] : null;
                if (name is null)
                {
                    return null;
                }
                stored = Path.Combine(stored, name);
            }
            return stored;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }
}

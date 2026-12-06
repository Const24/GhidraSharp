using System.Globalization;
using System.Text.RegularExpressions;
using Const24.GhidraSharp.Mcp.Session;

namespace Const24.GhidraSharp.Mcp;

/// <summary>
/// Where a tool writes what is too large for a reply. Only under the host's own export folder, by program and kind, never at a
/// path the caller names: a caller steered by a program's own content could otherwise overwrite any file the user can (D136).
/// Each call writes files of its own, named by the time they were written, and replaces none, and what these tools wrote
/// ages out (D169, D196).
/// </summary>
internal static partial class ExportFiles
{
    /// <summary>How long an export stays once written: an older one is deleted when any program's next export is written.</summary>
    internal static readonly TimeSpan Kept = TimeSpan.FromDays(7);

    /// <summary>The folder a program's exports go to, created.</summary>
    internal static Folder FolderFor(McpOptions options, string programId)
    {
        // A program_id comes from content, and this keeps it a file name whatever it holds.
        var directory = Path.Combine(options.ExportDir, FileName(programId));
        Directory.CreateDirectory(directory);
        return new Folder(options.ExportDir, directory);
    }

    /// <summary>
    /// <paramref name="text"/> as one file name, whatever it holds: a separator or a colon in it becomes an underscore, on
    /// every platform, so a range's file has one name wherever the server runs.
    /// </summary>
    internal static string FileName(string text) =>
        string.Concat(text.Select(c => c is ':' or '/' or '\\' || Path.GetInvalidFileNameChars().Contains(c) ? '_' : c));

    /// <summary>What one call wrote: its files in the order asked, when, and how many older exports went.</summary>
    internal sealed record Written(IReadOnlyList<string> Paths, DateTime AtUtc, int OlderRemoved);

    /// <summary>One program's export folder.</summary>
    /// <param name="ExportDir">The export folder it is in, whose every program folder a write ages.</param>
    /// <param name="Directory">The folder, which exists.</param>
    /// <param name="Clock">The time a file is named and aged by; the system's when null.</param>
    internal sealed record Folder(string ExportDir, string Directory, TimeProvider? Clock = null)
    {
        /// <summary>
        /// Writes one call's files, each as <c>&lt;kind&gt;-&lt;UTC time&gt;&lt;extension&gt;</c> under one time, and deletes the
        /// exports of every program that are older than <see cref="Kept"/>. Each is written beside its place and moved there, so a call cut
        /// off leaves no short file that reads as whole, and no file is replaced: a reader holding an earlier export keeps
        /// it, and loses no pass of this one.
        /// </summary>
        internal async Task<Written> WriteAsync(
            string kind, IReadOnlyList<(string Extension, string Content)> files, CancellationToken ct)
        {
            var temps = new List<string>(files.Count);
            try
            {
                foreach (var (_, content) in files)
                {
                    var temp = TempFor(kind);
                    temps.Add(temp);
                    await File.WriteAllTextAsync(temp, content, ct).ConfigureAwait(false);
                }
                return Place(kind, [.. temps.Zip(files, (temp, file) => (temp, file.Extension))]);
            }
            finally
            {
                foreach (var temp in temps)
                {
                    File.Delete(temp);
                }
            }
        }

        /// <summary>
        /// Where a call writes a file of <paramref name="kind"/> before <see cref="Place"/> names it: beside its place, under
        /// a name a write ages as what a cut-off call left.
        /// </summary>
        internal string TempFor(string kind) => Path.Combine(Directory, $"{kind}.{Guid.NewGuid():N}.partial");

        /// <summary>
        /// Moves one call's files, each written whole at its <c>Temp</c>, to <c>&lt;kind&gt;-&lt;UTC time&gt;&lt;extension&gt;</c>
        /// under one time, replacing none, and deletes the exports of every program that are older than <see cref="Kept"/>.
        /// </summary>
        internal Written Place(string kind, IReadOnlyList<(string Temp, string Extension)> files)
        {
            var at = (Clock ?? TimeProvider.System).GetUtcNow().UtcDateTime;
            // The first file takes the name: two calls ending in one millisecond, of two servers sharing the folder too, would
            // otherwise share it, and the later one takes the next.
            for (var named = at; ; named = named.AddMilliseconds(1))
            {
                var paths = files.Select(f => Path.Combine(Directory, $"{kind}-{Stamp(named)}{f.Extension}")).ToList();
                try
                {
                    File.Move(files[0].Temp, paths[0], overwrite: false);
                }
                catch (IOException) when (File.Exists(paths[0]) && File.Exists(files[0].Temp))
                {
                    continue;
                }
                for (var i = 1; i < paths.Count; i++)
                {
                    // Under a name this call owns, so what is there is what a call killed between its moves left.
                    File.Move(files[i].Temp, paths[i], overwrite: true);
                }
                return new Written(paths, named, RemoveOlder(at, paths));
            }
        }

        // In every program's folder, since a program exported once and never again would keep its files for good; and only
        // the names these tools write, in the folders they write them in: what a user put there is the user's.
        private int RemoveOlder(DateTime now, IReadOnlyList<string> written)
        {
            var removed = 0;
            foreach (var file in ProgramFolders().SelectMany(FilesOf))
            {
                if (!OwnName().IsMatch(file.Name) || written.Contains(file.FullName, StringComparer.OrdinalIgnoreCase))
                {
                    continue;
                }
                try
                {
                    if (now - file.LastWriteTimeUtc > Kept)
                    {
                        file.Delete();
                        removed += file.Name.EndsWith(".partial", StringComparison.Ordinal) ? 0 : 1;
                    }
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                {
                    // A reader has it open: it goes at a later write.
                }
            }
            return removed;
        }

        // The folders FolderFor makes, which a program_id names: any other is a user's, whatever it holds.
        private IEnumerable<DirectoryInfo> ProgramFolders()
        {
            try
            {
                return [.. new DirectoryInfo(ExportDir).EnumerateDirectories().Where(d => ProgramSession.IsProgramId(d.Name))];
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                return [new DirectoryInfo(Directory)];
            }
        }

        private static IEnumerable<FileInfo> FilesOf(DirectoryInfo folder)
        {
            try
            {
                return [.. folder.EnumerateFiles()];
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                // Another server deleted it, or a user's folder this one may not list.
                return [];
            }
        }
    }

    private static string Stamp(DateTime utc) => utc.ToString("yyyyMMdd'T'HHmmssfff'Z'", CultureInfo.InvariantCulture);

    // What these tools write, and what a call cut off left; then the one name per kind that builds before D169 rewrote, and
    // what such a build cut off left. A range's address is any text FileName leaves.
    [GeneratedRegex(
        @"^((fingerprints-\d{8}T\d{9}Z\.tsv|decompiled-\d{8}T\d{9}Z\.(c|failures\.tsv)|bytes_.+_\d+-\d{8}T\d{9}Z\.bin)" +
        @"|(fingerprints|decompiled|bytes)\.[0-9a-f]{32}\.partial" +
        @"|(fingerprints\.tsv|decompiled\.c|decompiled\.failures\.tsv)(\.[0-9a-f]{32}\.partial)?)$",
        RegexOptions.CultureInvariant)]
    private static partial Regex OwnName();

    /// <summary>A field of a tab-separated row: a tab or a line break in a name would split it.</summary>
    internal static string Field(string? text) =>
        text is null ? "" : string.Join(' ', text.Split(['\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries));
}

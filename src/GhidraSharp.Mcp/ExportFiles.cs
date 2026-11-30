namespace Const24.GhidraSharp.Mcp;

/// <summary>
/// Where a tool writes what is too large for a reply. Only under the host's own export folder, by program and kind, never at a
/// path the caller names: a caller steered by a program's own content could otherwise overwrite any file the user can (D136).
/// </summary>
internal static class ExportFiles
{
    /// <summary>The file of <paramref name="kind"/> for <paramref name="programId"/>, its folder created.</summary>
    internal static string PathFor(McpOptions options, string programId, string kind) =>
        Path.Combine(FolderFor(options, programId), kind);

    /// <summary>The folder of <paramref name="programId"/>'s files, created.</summary>
    internal static string FolderFor(McpOptions options, string programId)
    {
        // A program_id comes from content, and this keeps it a file name whatever it holds.
        var directory = Path.Combine(options.ExportDir, FileName(programId));
        Directory.CreateDirectory(directory);
        return directory;
    }

    /// <summary>
    /// <paramref name="text"/> as one file name, whatever it holds: a separator or a colon in it becomes an underscore, on
    /// every platform, so a range's file has one name wherever the server runs.
    /// </summary>
    internal static string FileName(string text) =>
        string.Concat(text.Select(c => c is ':' or '/' or '\\' || Path.GetInvalidFileNameChars().Contains(c) ? '_' : c));

    /// <summary>
    /// Writes beside the file and then moves it there, so a call cut off leaves the last whole file rather than a short one that
    /// reads as whole; two hosts writing one file at once each leave a whole one.
    /// </summary>
    internal static async Task WriteAsync(string path, string content, CancellationToken ct)
    {
        var temp = $"{path}.{Guid.NewGuid():N}.partial";
        try
        {
            await File.WriteAllTextAsync(temp, content, ct).ConfigureAwait(false);
            File.Move(temp, path, overwrite: true);
        }
        finally
        {
            File.Delete(temp);
        }
    }

    /// <summary>A field of a tab-separated row: a tab or a line break in a name would split it.</summary>
    internal static string Field(string? text) =>
        text is null ? "" : string.Join(' ', text.Split(['\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries));
}

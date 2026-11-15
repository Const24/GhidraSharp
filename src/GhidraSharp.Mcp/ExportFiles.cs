namespace Const24.GhidraSharp.Mcp;

/// <summary>
/// Where a tool writes what is too large for a reply. Only under the host's own export folder, by program and kind, never at a
/// path the caller names: a caller steered by a program's own content could otherwise overwrite any file the user can (D136).
/// </summary>
internal static class ExportFiles
{
    /// <summary>The file of <paramref name="kind"/> for <paramref name="programId"/>, its folder created.</summary>
    internal static string PathFor(McpOptions options, string programId, string kind)
    {
        // A program_id comes from content, and this keeps it a file name whatever it holds.
        var folder = string.Concat(programId.Select(c => Path.GetInvalidFileNameChars().Contains(c) ? '_' : c));
        var directory = Path.Combine(options.ExportDir, folder);
        Directory.CreateDirectory(directory);
        return Path.Combine(directory, kind);
    }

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

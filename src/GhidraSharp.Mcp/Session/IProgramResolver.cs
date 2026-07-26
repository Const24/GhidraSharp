namespace Const24.GhidraSharp.Mcp.Session;

/// <summary>
/// Maps a content sha256 to the source binary on disk. The MCP server is domain-neutral:
/// it never knows what a sha "means" (which ECU, release, module). A caller from the
/// domain side injects a resolver; <see cref="DirectoryProgramResolver"/> is the default.
/// </summary>
public interface IProgramResolver
{
    /// <summary>The source binary for this content sha, or <c>null</c> if it cannot be located.</summary>
    string? ResolveSource(string sha256);
}

/// <summary>
/// Default resolver: a content-addressed directory tree, <c>&lt;base&gt;/&lt;aa&gt;/&lt;sha&gt;/&lt;binary&gt;</c>
/// (<c>aa</c> = first two hex chars of the sha), matching the corpus L2 store layout. Returns the first
/// regular file in that directory. Works out of the box; a domain caller can substitute its own.
/// </summary>
public sealed class DirectoryProgramResolver(string sourceBaseDir) : IProgramResolver
{
    private static readonly HashSet<string> SidecarExtensions =
        new([".json", ".txt", ".md", ".sha256", ".yaml", ".yml", ".xml"], StringComparer.OrdinalIgnoreCase);


    public string? ResolveSource(string sha256)
    {
        if (string.IsNullOrWhiteSpace(sha256) || sha256.Length < 2)
        {
            return null;
        }
        var dir = Path.Combine(sourceBaseDir, sha256[..2], sha256);
        if (!Directory.Exists(dir))
        {
            return null;
        }
        // Never guess when the entry holds more than the binary: importing a sidecar (a manifest, a
        // note) as if it were the program fails in a confusing way far from here.
        var candidates = Directory.EnumerateFiles(dir)
            .Where(f => !SidecarExtensions.Contains(Path.GetExtension(f)))
            .Take(2)
            .ToList();
        return candidates.Count == 1 ? candidates[0] : null;
    }
}

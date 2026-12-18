using System.Globalization;
using System.Security.Cryptography;

namespace Const24.GhidraSharp.Tests;

/// <summary>
/// Whether the server build the integration tests start is of the sources the tree holds. <c>writeServerArgs</c> writes,
/// beside the argfile, a line for each file the build is made from, its SHA-256 and its path; this recomputes the lines
/// from the files, so a source changed since the build is caught by its content and a file time a checkout sets is not
/// (D237).
/// </summary>
internal static class ServerBuild
{
    /// <summary>What makes the build of the sources the tree holds again, the dist with it.</summary>
    public const string Rebuild = "cd server && ./gradlew writeServerArgs installDist";

    /// <summary>The record's name, beside the argfile in <c>server/build</c>.</summary>
    public const string RecordName = "ghidrasharp-sources.sha256";

    // As build.gradle's serverSources has them: two folders taken whole, and the build file.
    private static readonly string[] Sources = ["server/src/main", "proto", "server/build.gradle"];

    private const int Named = 3;

    /// <summary>The record <c>writeServerArgs</c> wrote of the build under <paramref name="root"/>.</summary>
    public static string RecordPath(string root) => Path.Combine(root, "server", "build", RecordName);

    /// <summary>Why the build under <paramref name="root"/> is not of the sources there, or <c>null</c> when it is.</summary>
    public static string? Stale(string root)
    {
        var record = RecordPath(root);
        if (!File.Exists(record))
        {
            return $"server/build holds no {RecordName}, so nothing says what sources its server was built from; run `{Rebuild}`";
        }
        var built = Parse(File.ReadAllLines(record));
        var now = Hashes(root);
        var differing = now.Keys.Union(built.Keys, StringComparer.Ordinal)
            .Where(path => !now.TryGetValue(path, out var hash) || !built.TryGetValue(path, out var was) || hash != was)
            .Order(StringComparer.Ordinal)
            .ToList();
        if (differing.Count == 0)
        {
            return null;
        }
        var named = string.Join(", ", differing.Take(Named));
        var more = differing.Count > Named ? string.Create(CultureInfo.InvariantCulture, $" and {differing.Count - Named} more") : "";
        return $"the server in server/build was built from other sources than the tree holds, differing in {named}{more}; " +
            $"run `{Rebuild}`";
    }

    /// <summary>Each file of the sources under <paramref name="root"/>, by its path from there, with its SHA-256 in hex.</summary>
    public static Dictionary<string, string> Hashes(string root)
    {
        var hashes = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var source in Sources)
        {
            var place = Path.Combine(root, source);
            var files = Directory.Exists(place)
                ? Directory.EnumerateFiles(place, "*", SearchOption.AllDirectories)
                : File.Exists(place) ? [place] : [];
            foreach (var file in files)
            {
                var path = Path.GetRelativePath(root, file).Replace('\\', '/');
                hashes[path] = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(file)));
            }
        }
        return hashes;
    }

    // sha256sum's form: the hash, two spaces, the path.
    private static Dictionary<string, string> Parse(string[] lines)
    {
        var parsed = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var line in lines)
        {
            var gap = line.IndexOf("  ", StringComparison.Ordinal);
            if (gap > 0)
            {
                parsed[line[(gap + 2)..]] = line[..gap];
            }
        }
        return parsed;
    }
}

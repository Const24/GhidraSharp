using System.Reflection;

namespace Const24.GhidraSharp.Mcp;

/// <summary>What this assembly's build says of itself: the version its package states, and the commit it was built from.</summary>
internal static class ThisBuild
{
    private static readonly (string Version, string? SourceRevision) Stated =
        Parse(typeof(ThisBuild).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion);

    /// <summary>The version as the package states it, a candidate's with its suffix: the assembly's own has a fourth part.</summary>
    public static string Version => Stated.Version;

    /// <summary>
    /// The commit the build read from its git checkout, whole, or <c>null</c> where it read none. The build names the
    /// checkout's HEAD, so a tree with uncommitted changes builds under the commit it started from (D164).
    /// </summary>
    public static string? SourceRevision => Stated.SourceRevision;

    /// <summary>
    /// The two halves of an informational version, <c>X.Y.Z[-suffix][+metadata]</c>. The SDK puts the commit last in the
    /// metadata, after a dot where a suffix brought metadata of its own (<c>rc.1+lab</c>), so the revision is the last
    /// part, and only where it is a whole hash: a build outside a checkout has none, whatever else follows the plus.
    /// </summary>
    internal static (string Version, string? SourceRevision) Parse(string? informationalVersion)
    {
        var parts = (informationalVersion ?? "").Split('+', 2);
        var last = parts.Length > 1 ? parts[1][(parts[1].LastIndexOf('.') + 1)..] : "";
        return (parts[0].Length > 0 ? parts[0] : "unknown", IsWholeHash(last) ? last : null);
    }

    // SHA-1 or, in a repository that uses it, SHA-256.
    private static bool IsWholeHash(string text) => text.Length is 40 or 64 && text.All(char.IsAsciiHexDigit);
}

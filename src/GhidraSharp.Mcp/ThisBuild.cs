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

    /// <summary>The two halves of an informational version, <c>X.Y.Z[-suffix][+revision]</c>.</summary>
    internal static (string Version, string? SourceRevision) Parse(string? informationalVersion)
    {
        var parts = (informationalVersion ?? "").Split('+', 2);
        return (parts[0].Length > 0 ? parts[0] : "unknown", parts.Length > 1 && parts[1].Length > 0 ? parts[1] : null);
    }
}

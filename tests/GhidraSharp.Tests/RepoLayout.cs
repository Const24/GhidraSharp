using System.Runtime.CompilerServices;

namespace Const24.GhidraSharp.Tests;

/// <summary>
/// Where the repo is, for the gated tiers that need source-built artifacts (the server argfile).
/// </summary>
/// <remarks>
/// Anchored on this file's compile-time path, not the output directory: an output layout the tests
/// don't control — <c>--artifacts-path</c>, a publish dir, a copied test bundle — would otherwise
/// leave the walk-up empty, and every integration test would report as skipped instead of run.
/// That silent skip is the failure mode this repo cares most about hiding.
/// </remarks>
internal static class RepoLayout
{
    /// <summary>The repository root (the directory holding <c>GhidraSharp.slnx</c>), or null if absent.</summary>
    public static string? Root { get; } = FindRoot();

    /// <summary>
    /// The Java launch argfile produced by <c>server/gradlew writeServerArgs</c>, if the repo is present. Where it is there,
    /// a build that is not of the sources the tree holds fails the test that asks, strict or not: that build is present,
    /// not missing, and a run on it tests other code than the tree's (<see cref="ServerBuild"/>).
    /// </summary>
    public static string? ArgFile
    {
        get
        {
            if (Root is null)
            {
                return null;
            }
            var argFile = Path.Combine(Root, "server", "build", "ghidrasharp-java.args");
            if (File.Exists(argFile) && StaleBuild.Value is { } stale)
            {
                Assert.Fail(stale);
            }
            return argFile;
        }
    }

    /// <summary>
    /// The server's dist as <c>server/gradlew installDist</c> lays it, if the repo is present. Where it holds <c>lib/</c>, a
    /// dist that is not of the sources the tree holds fails the test that asks, as the argfile's build does (D248).
    /// </summary>
    public static string? Dist
    {
        get
        {
            if (Root is null)
            {
                return null;
            }
            var dist = Path.Combine(Root, "server", "build", "install", "ghidrasharp-server");
            if (Directory.Exists(Path.Combine(dist, "lib")) && StaleDist.Value is { } stale)
            {
                Assert.Fail(stale);
            }
            return dist;
        }
    }

    // Once a run: the builds under test do not change while it runs.
    private static readonly Lazy<string?> StaleBuild = new(() => ServerBuild.Stale(Root!));

    private static readonly Lazy<string?> StaleDist = new(() => ServerBuild.Stale(Root!, ServerBuild.Built.Dist));

    /// <summary>
    /// The MCP server as its project builds it, in this test run's configuration: the copy beside the test assembly
    /// lacks the hosting assemblies it runs on.
    /// </summary>
    public static string? McpServerDll =>
        Root is null ? null : Path.Combine(Root, "src", "GhidraSharp.Mcp", "bin", Configuration, "net10.0", "Const24.GhidraSharp.Mcp.dll");

#if DEBUG
    private const string Configuration = "Debug";
#else
    private const string Configuration = "Release";
#endif

    private static string? FindRoot([CallerFilePath] string sourceFile = "")
    {
        var dir = new DirectoryInfo(Path.GetDirectoryName(sourceFile) ?? AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "GhidraSharp.slnx")))
        {
            dir = dir.Parent;
        }
        return dir?.FullName;
    }
}

using System.IO.Compression;
using System.Text.RegularExpressions;

namespace Const24.GhidraSharp.Tests;

/// <summary>
/// A server dist folder as a pack asks for one (Directory.Build.targets): the jar of the version packed, whose manifest
/// names the commit git gives for the checkout's server sources. A jar of a manifest alone: these tests pack it, and
/// none runs it.
/// </summary>
internal static class PackableDist
{
    /// <summary>The version the projects pack, which the server's jar is named for.</summary>
    public static string VersionOf(string repo) =>
        Regex.Match(File.ReadAllText(Path.Combine(repo, "src", "GhidraSharp.Server", "GhidraSharp.Server.csproj")), "<Version>([^<]+)</Version>").Groups[1].Value;

    /// <summary>The commit <c>server/</c> and <c>proto/</c> last changed at, asked as the pack asks it.</summary>
    public static async Task<string> SourcesCommitAsync(string repo)
    {
        Prerequisite.Require(CommandLine.IsAvailable("git"), "git is not on PATH: a pack asks it which commit the server sources are at");
        var (exit, said) = await CommandLine.RunAsync("git", ["rev-list", "-1", "HEAD", "--", "server", "proto"], repo);
        Assert.True(exit == 0 && said.Trim().Length >= 40, said);
        return said.Trim();
    }

    /// <summary>Lays <c>lib/GhidraSharpServer-&lt;version&gt;.jar</c> under the folder and returns the jar's name.</summary>
    /// <param name="dist">The dist folder, made where it is not there.</param>
    /// <param name="version">The version in the jar's name.</param>
    /// <param name="sourcesCommit">The commit the manifest names, or <c>null</c> for a manifest that names none.</param>
    /// <param name="folded">
    /// Whether the commit goes on two lines, the second opening with a space, as a manifest writer folds a line past 72
    /// bytes: a SHA-256 commit always is.
    /// </param>
    public static string Lay(string dist, string version, string? sourcesCommit, bool folded = false)
    {
        var name = $"GhidraSharpServer-{version}.jar";
        using var jar = ZipFile.Open(Path.Combine(Directory.CreateDirectory(Path.Combine(dist, "lib")).FullName, name), ZipArchiveMode.Create);
        using var manifest = new StreamWriter(jar.CreateEntry("META-INF/MANIFEST.MF").Open());
        manifest.Write($"Manifest-Version: 1.0\r\nImplementation-Version: {version}\r\n");
        if (sourcesCommit is not null)
        {
            manifest.Write(folded
                ? $"Server-Sources-Commit: {sourcesCommit[..20]}\r\n {sourcesCommit[20..]}\r\n"
                : $"Server-Sources-Commit: {sourcesCommit}\r\n");
        }
        manifest.Write("\r\n");
        return name;
    }

    /// <summary>A dist a pack of this checkout takes, and the name of its jar.</summary>
    public static async Task<string> LayForAsync(string repo, string dist) => Lay(dist, VersionOf(repo), await SourcesCommitAsync(repo));
}

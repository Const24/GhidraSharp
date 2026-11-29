using System.IO.Compression;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// The server package carries whatever the Gradle dist folder holds, and a published version cannot be replaced: a pack
/// with no dist made a package with no server in it, and a dist left from an earlier commit would pack an older server
/// under the new one. Packs the server project against a folder this test lays out.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Packs of the server project")]
public sealed class ServerPackageTests
{
#if DEBUG
    private const string Configuration = "Debug";
#else
    private const string Configuration = "Release";
#endif

    // The last row is the control, and each row above differs from it in the one thing it names.
    [Theory]
    [InlineData("no lib folder", false)]
    [InlineData("an empty lib folder", false)]
    [InlineData("the jar of another version", false)]
    [InlineData("a jar built from another commit", false)]
    [InlineData("a jar that names no commit", false)]
    [InlineData("a jar naming its commit on a folded line", true)]
    [InlineData("this version's jar, built from these sources", true)]
    public async Task A_server_package_packs_only_this_versions_server_built_from_this_checkouts_sources(string dist, bool packs)
    {
        var repo = RepoLayout.Root;
        Prerequisite.Require(repo is not null, "run from the repo");
        Prerequisite.Require(CommandLine.IsAvailable("dotnet"), "dotnet is not on PATH");
        var version = PackableDist.VersionOf(repo!);
        var commit = await PackableDist.SourcesCommitAsync(repo!);

        var work = Directory.CreateTempSubdirectory("ghs_serverpack_").FullName;
        try
        {
            var folder = Directory.CreateDirectory(Path.Combine(work, "dist")).FullName;
            var jar = dist switch
            {
                "no lib folder" => null,
                "an empty lib folder" => Directory.CreateDirectory(Path.Combine(folder, "lib")).Name,
                "the jar of another version" => PackableDist.Lay(folder, "1" + version, commit),
                "a jar built from another commit" => PackableDist.Lay(folder, version, new string('a', commit.Length)),
                "a jar that names no commit" => PackableDist.Lay(folder, version, sourcesCommit: null),
                "a jar naming its commit on a folded line" => PackableDist.Lay(folder, version, commit, folded: true),
                _ => PackableDist.Lay(folder, version, commit),
            };
            var feed = Path.Combine(work, "feed");

            var (exit, output) = await CommandLine.RunAsync(
                "dotnet",
                ["pack", Path.Combine(repo!, "src", "GhidraSharp.Server"), "-c", Configuration, "--no-build", "-o", feed, "-nr:false",
                    $"-p:GhidraServerDistDir={folder}", DatedChangelogHeadingTests.RehearsalSwitch],
                repo!);

            if (packs)
            {
                Assert.True(exit == 0, output);
                using var package = ZipFile.OpenRead(Assert.Single(Directory.GetFiles(feed, "*.nupkg")));
                Assert.Contains(package.Entries, e => e.FullName == $"ghidrasharp-server/lib/{jar}");
            }
            else
            {
                Assert.True(exit != 0, output);
                Assert.Contains("installDist", output, StringComparison.Ordinal);
                Assert.False(Directory.Exists(feed) && Directory.GetFiles(feed, "*.nupkg").Length > 0, "a package was written: " + output);
            }
        }
        finally
        {
            Directory.Delete(work, recursive: true);
        }
    }
}

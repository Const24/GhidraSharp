using System.IO.Compression;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// The server package carries whatever the Gradle dist folder holds, so a pack with no dist made a package with no server
/// in it, and a published version cannot be replaced. Packs the server project against a folder this test lays out.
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

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_server_package_with_no_dist_under_it_is_refused_and_the_refusal_names_installDist(bool withLib)
    {
        var repo = RepoLayout.Root;
        Prerequisite.Require(repo is not null, "run from the repo");
        Prerequisite.Require(CommandLine.IsAvailable("dotnet"), "dotnet is not on PATH");

        var work = Directory.CreateTempSubdirectory("ghs_serverpack_").FullName;
        try
        {
            // The control: a dist is a folder with lib/ in it, and that alone lets the pack through.
            var dist = Directory.CreateDirectory(Path.Combine(work, "dist")).FullName;
            if (withLib)
            {
                File.WriteAllText(Path.Combine(Directory.CreateDirectory(Path.Combine(dist, "lib")).FullName, "server.jar"), "");
            }
            var feed = Path.Combine(work, "feed");

            var (exit, output) = await CommandLine.RunAsync(
                "dotnet",
                ["pack", Path.Combine(repo!, "src", "GhidraSharp.Server"), "-c", Configuration, "--no-build", "-o", feed, "-nr:false",
                    $"-p:GhidraServerDistDir={dist}", DatedChangelogHeadingTests.RehearsalSwitch],
                repo!);

            if (withLib)
            {
                Assert.True(exit == 0, output);
                using var package = ZipFile.OpenRead(Assert.Single(Directory.GetFiles(feed, "*.nupkg")));
                Assert.Contains(package.Entries, e => e.FullName == "ghidrasharp-server/lib/server.jar");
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

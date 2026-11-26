using System.Globalization;
using System.Text.RegularExpressions;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// A published version cannot be replaced, and one packed while the changelog still said "not published" would say so
/// for good. Packs the server project, as <see cref="ServerPackageTests"/> does, against a changelog this test writes.
/// </summary>
/// <remarks>One collection with that class: two packs of one project at once write the same nuspec under its obj folder.</remarks>
[Trait("Category", "Integration")]
[Collection("Packs of the server project")]
public sealed class DatedChangelogHeadingTests
{
    /// <summary>What a test or a rehearsal passes to pack a tree whose changelog heading has no date yet.</summary>
    internal const string RehearsalSwitch = "-p:ReleaseRehearsal=true";

#if DEBUG
    private const string Configuration = "Debug";
#else
    private const string Configuration = "Release";
#endif

    // {0} is the version the project packs, {1} another one. An older heading of the packed version, dated, sits under
    // each, so a refusal also shows that the newest heading is the one read.
    [Theory]
    [InlineData("## {0} — 2026-03-09", false, true)]
    [InlineData("## {0} — not published", false, false)]
    [InlineData("## {0} — not published", true, true)]
    [InlineData("## {1} — 2026-03-09", false, false)]
    public async Task A_pack_needs_the_newest_changelog_heading_dated_and_of_its_own_version(string newestHeading, bool rehearsal, bool packs)
    {
        var repo = RepoLayout.Root;
        Prerequisite.Require(repo is not null, "run from the repo");
        Prerequisite.Require(CommandLine.IsAvailable("dotnet"), "dotnet is not on PATH");

        var project = Path.Combine(repo!, "src", "GhidraSharp.Server");
        var packed = Version.Parse(Regex.Match(File.ReadAllText(Path.Combine(project, "GhidraSharp.Server.csproj")), "<Version>([^<]+)</Version>").Groups[1].Value);
        var another = new Version(packed.Major, packed.Minor, packed.Build + 1);

        var work = Directory.CreateTempSubdirectory("ghs_datedheading_").FullName;
        try
        {
            var changelog = Path.Combine(work, "CHANGELOG.md");
            File.WriteAllText(
                changelog,
                "# Changelog\n\n" + string.Format(CultureInfo.InvariantCulture, newestHeading, packed, another) + $"\n\nWhat changed.\n\n## {packed} — 2026-01-05\n");
            var dist = Directory.CreateDirectory(Path.Combine(work, "dist")).FullName;
            File.WriteAllText(Path.Combine(Directory.CreateDirectory(Path.Combine(dist, "lib")).FullName, "server.jar"), "");
            var feed = Path.Combine(work, "feed");

            List<string> args = ["pack", project, "-c", Configuration, "--no-build", "-o", feed, "-nr:false", $"-p:GhidraServerDistDir={dist}", $"-p:ChangelogPath={changelog}"];
            if (rehearsal)
            {
                args.Add(RehearsalSwitch);
            }
            var (exit, output) = await CommandLine.RunAsync("dotnet", args, repo!);

            var packages = Directory.Exists(feed) ? Directory.GetFiles(feed, "*.nupkg") : [];
            if (packs)
            {
                Assert.True(exit == 0, output);
                Assert.Single(packages);
            }
            else
            {
                Assert.True(exit != 0, output);
                Assert.Contains(RehearsalSwitch, output, StringComparison.Ordinal);
                Assert.True(packages.Length == 0, "a package was written: " + output);
            }
        }
        finally
        {
            Directory.Delete(work, recursive: true);
        }
    }
}

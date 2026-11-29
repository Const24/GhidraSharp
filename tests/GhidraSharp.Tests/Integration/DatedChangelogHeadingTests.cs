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

    // A pack reads these from the environment as it does from a switch, and a shell left over from a rehearsal would
    // decide the rows below.
    private static readonly string[] ReadFromTheEnvironment = ["ReleaseRehearsal", "PackageVersion", "VersionSuffix"];

#if DEBUG
    private const string Configuration = "Debug";
#else
    private const string Configuration = "Release";
#endif

    // {0} is the version the project packs, {1} another one. An older heading of the packed version, dated, sits under
    // each, so a refusal also shows that the newest heading is the one read.
    [Theory]
    [InlineData("## {0} — 2026-03-09", null, true)]
    [InlineData("## {0} — not published", null, false)]
    [InlineData("## {0} — not published", RehearsalSwitch, true)]
    [InlineData("## {1} — 2026-03-09", null, false)]
    // The package's version is PackageVersion, which a switch sets apart from the project's Version.
    [InlineData("## {0} — 2026-03-09", "-p:PackageVersion={1}", false)]
    // A candidate's suffix makes the package X.Y.Z-rc.1, which the release's dated heading does not name: a candidate
    // goes out only under a heading of its own, and packs with the rehearsal switch until then.
    [InlineData("## {0} — 2026-03-09", "-p:VersionSuffix=rc.1", false)]
    [InlineData("## {0}-rc.1 — 2026-03-09", "-p:VersionSuffix=rc.1", true)]
    // A switch can empty the list that puts the check before the build, and the check still stands before the nuspec.
    [InlineData("## {0} — not published", "-p:BeforePack=", false)]
    // A dated line Markdown does not show, above the heading it does.
    [InlineData("<!--\n## {0} — 2026-03-09\n-->\n\n## {0} — not published", null, false)]
    // An undated heading Markdown shows first, though no line starts with its `##`.
    [InlineData("> ## {0} — not published\n\n## {0} — 2026-03-09", null, false)]
    [InlineData("- ## {0} — not published\n\n## {0} — 2026-03-09", null, false)]
    public async Task A_pack_needs_the_newest_changelog_heading_dated_and_of_its_own_version(string newestHeading, string? withSwitch, bool packs)
    {
        var (exit, output, packages) = await PackAsync(newestHeading, withSwitch, build: false);

        if (packs)
        {
            Assert.True(exit == 0, output);
            Assert.Equal(1, packages);
            // A pack that goes through says so when the check was off, or it would pass for a dated heading.
            Assert.Equal(withSwitch == RehearsalSwitch, output.Contains("GHS0001", StringComparison.Ordinal));
        }
        else
        {
            Assert.True(exit != 0, output);
            Assert.Contains(RehearsalSwitch, output, StringComparison.Ordinal);
            Assert.True(packages == 0, "a package was written: " + output);
        }
    }

    // The rows above pack what is already built, which hides the order: a pack of an undated tree stops before the build
    // and a tool's publish, not after them.
    [Fact]
    public async Task A_refusal_comes_before_the_build()
    {
        var (exit, output, packages) = await PackAsync("## {0} — not published", withSwitch: null, build: true);

        Assert.True(exit != 0, output);
        Assert.Contains(RehearsalSwitch, output, StringComparison.Ordinal);
        // The line a build prints for each project it builds, "name -> path", in every locale.
        Assert.DoesNotContain(" -> ", output, StringComparison.Ordinal);
        Assert.True(packages == 0, "a package was written: " + output);
    }

    private static async Task<(int Exit, string Output, int Packages)> PackAsync(string newestHeading, string? withSwitch, bool build)
    {
        var repo = RepoLayout.Root;
        Prerequisite.Require(repo is not null, "run from the repo");
        Prerequisite.Require(CommandLine.IsAvailable("dotnet"), "dotnet is not on PATH");

        var project = Path.Combine(repo!, "src", "GhidraSharp.Server");
        var packed = Regex.Match(File.ReadAllText(Path.Combine(project, "GhidraSharp.Server.csproj")), "<Version>([^<]+)</Version>").Groups[1].Value;
        var another = "1" + packed;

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

            List<string> args = ["pack", project, "-c", Configuration, build ? "--no-restore" : "--no-build", "-o", feed, "-nr:false",
                $"-p:GhidraServerDistDir={dist}", $"-p:ChangelogPath={changelog}"];
            if (withSwitch is not null)
            {
                args.Add(string.Format(CultureInfo.InvariantCulture, withSwitch, packed, another));
            }
            var (exit, output) = await CommandLine.RunAsync("dotnet", args, repo!, withoutVariables: ReadFromTheEnvironment);

            return (exit, output, Directory.Exists(feed) ? Directory.GetFiles(feed, "*.nupkg").Length : 0);
        }
        finally
        {
            Directory.Delete(work, recursive: true);
        }
    }
}

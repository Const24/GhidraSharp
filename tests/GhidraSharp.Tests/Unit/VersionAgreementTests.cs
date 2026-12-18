using System.Globalization;
using System.Reflection;
using System.Text.Json;
using System.Text.RegularExpressions;
using Const24.GhidraSharp.Mcp;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using ModelContextProtocol;
using ModelContextProtocol.Client;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>
/// The version is stamped in five places and reported in two, server_info and the MCP handshake, and they must not drift.
/// They are not single-sourced: one MSBuild file could carry the version of the three csprojs only, and Gradle and the
/// changelog would still hold their own, so this test is needed either way and covers every place.
/// </summary>
public sealed class VersionAgreementTests
{
    [Fact]
    public async Task Every_place_the_version_is_stamped_or_reported_agrees()
    {
        Prerequisite.Require(RepoLayout.Root is not null, "not run from the repo");
        var root = RepoLayout.Root!;

        var stamped = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["client"] = Match(Path.Combine(root, "src", "GhidraSharp", "GhidraSharp.csproj"), @"<Version>([^<]+)</Version>"),
            ["server package"] = Match(Path.Combine(root, "src", "GhidraSharp.Server", "GhidraSharp.Server.csproj"), @"<Version>([^<]+)</Version>"),
            ["mcp tool"] = Match(Path.Combine(root, "src", "GhidraSharp.Mcp", "GhidraSharp.Mcp.csproj"), @"<Version>([^<]+)</Version>"),
            ["java server"] = Match(Path.Combine(root, "server", "build.gradle"), @"(?m)^version\s*=\s*'([^']+)'"),
            // The changelog's newest heading. A release with no section is the failure this catches:
            // the packages ship and the only page saying what broke still describes the version before.
            ["changelog"] = ChangelogVersion(Path.Combine(root, "CHANGELOG.md")),
            ["server_info"] = WithoutTheSuffixOfThisBuild(await ServerInfoVersionAsync(), BuildSuffix),
        };

        var distinct = stamped.Values.Distinct(StringComparer.Ordinal).ToList();
        Assert.True(
            distinct.Count == 1,
            "the version must be the same everywhere: " + string.Join(", ", stamped.Select(p => $"{p.Key}={p.Value}")));
    }

    // A candidate is built with -p:VersionSuffix=rc.1 from files that state the release's version, and reports X.Y.Z-rc.1.
    // Only the suffix the build was given comes off: a build given none that reports one has drifted, as has another suffix.
    [Theory]
    [InlineData("0.8.0-rc.1", "rc.1", "0.8.0")]
    [InlineData("0.8.0-rc.1", "", "0.8.0-rc.1")]
    [InlineData("0.8.0-rc.2", "rc.1", "0.8.0-rc.2")]
    [InlineData("0.8.0", "rc.1", "0.8.0")]
    public void A_reported_version_loses_only_the_suffix_its_build_was_given(string reported, string suffix, string compared) =>
        Assert.Equal(compared, WithoutTheSuffixOfThisBuild(reported, suffix));

    // What the build stamps is one string, X.Y.Z[-suffix][+commit]: the version is its first half whole, a candidate's
    // suffix with it, and the commit the second, which a build outside a git checkout does not have.
    [Theory]
    [InlineData("0.8.0+0123456789abcdef0123456789abcdef01234567", "0.8.0", "0123456789abcdef0123456789abcdef01234567")]
    [InlineData("0.8.0-rc.1+0123456789abcdef0123456789abcdef01234567", "0.8.0-rc.1", "0123456789abcdef0123456789abcdef01234567")]
    [InlineData("0.8.0", "0.8.0", null)]
    [InlineData(null, "unknown", null)]
    // A suffix can bring build metadata of its own, and the SDK then joins the commit to it with a dot. The commit is
    // the last part, and only a whole hash is one: metadata alone, outside a checkout, names no commit.
    [InlineData("0.8.0-rc.1+lab.0123456789abcdef0123456789abcdef01234567", "0.8.0-rc.1", "0123456789abcdef0123456789abcdef01234567")]
    [InlineData("0.8.0-rc.1+lab", "0.8.0-rc.1", null)]
    [InlineData("0.8.0+0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "0.8.0", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")]
    public void A_build_states_its_version_and_the_commit_it_was_built_from_apart(string? stamped, string version, string? sourceRevision) =>
        Assert.Equal((version, sourceRevision), ThisBuild.Parse(stamped));

    // A reply leaves out a value nobody observed (D31), so a build that read no commit, as one outside a checkout, has no
    // source_revision in its server_info at all: a reader takes the field as one that may be absent. A journal line of
    // the same build says null instead, since every line ends with the field.
    [Fact]
    public async Task Server_info_from_a_build_that_read_no_commit_has_no_source_revision_field()
    {
        var dir = Directory.CreateTempSubdirectory("ghs_norevision_").FullName;
        var options = new McpOptions { StoreDir = Path.Combine(dir, "store"), JournalDir = Path.Combine(dir, "journal") };
        await using var sessions = new SessionManager(
            1, options.ToServerOptions(), new PersistStore(options.StoreDir), new DirectoryProgramResolver(dir), new MarkupJournal(options.JournalDir));

        var none = JsonSerializer.SerializeToElement(ServerInfoTools.ServerInfo(options, sessions, sourceRevision: null), McpJsonUtilities.DefaultOptions);
        var some = JsonSerializer.SerializeToElement(ServerInfoTools.ServerInfo(options, sessions, sourceRevision: "0123"), McpJsonUtilities.DefaultOptions);

        Assert.False(none.TryGetProperty("source_revision", out _), none.GetRawText());
        Assert.Equal("0123", some.GetProperty("source_revision").GetString());
        Assert.True(none.TryGetProperty("version", out _));
    }

    // The handshake's serverInfo is the host's to fill, and left to the SDK it is the assembly version, which has
    // a fourth part the package version does not.
    [Fact]
    public async Task The_handshake_reports_the_version_server_info_does()
    {
        var dll = RepoLayout.McpServerDll;
        Prerequisite.Require(File.Exists(dll), "needs the MCP server built in this checkout, which --artifacts-path moves");

        var transport = new StdioClientTransport(new StdioClientTransportOptions
        {
            Command = "dotnet",
            Arguments = SuiteTemp.McpServerArguments(dll!, "--data-dir", Directory.CreateTempSubdirectory("ghs_version_").FullName),
        });
        await using var client = await McpClient.CreateAsync(transport, cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(ServerInfoTools.Version, client.ServerInfo?.Version);
    }

    // A pack refuses a heading with no date in it, and reads the heading by the same two forms: a third spelling taken
    // here would stay green until the day of the release.
    [Theory]
    [InlineData("## 0.8.0 — not published", true)]
    [InlineData("## 0.8.0 — 2026-03-09", true)]
    [InlineData("## 0.9.0-rc.1 — 2026-03-09", true)]
    [InlineData("## 0.8.0 — unreleased", false)]
    [InlineData("## 0.8.0 - 2026-03-09", false)]
    [InlineData("## 0.8.0", false)]
    // Markdown's heading still, with a space before it: the line read, so the heading under it is not taken for the newest.
    [InlineData(" ## 0.8.0 — not published", false)]
    public void The_newest_changelog_heading_takes_one_of_two_forms(string heading, bool taken)
    {
        var newest = ChangelogHeading.NewestIn($"# Changelog\n\nWhat changed.\n\n{heading}\n\n## 0.7.0 — 2026-01-05\n");

        Assert.Equal(heading, newest);
        Assert.Equal(taken, ChangelogHeading.VersionOf(newest) is not null);
    }

    // A checkout with CRLF line ends gives the same heading, with no carriage return in it for a form to refuse.
    [Fact]
    public void The_newest_changelog_heading_is_read_without_its_line_end() =>
        Assert.Equal("## 0.8.0 — 2026-03-09", ChangelogHeading.NewestIn("# Changelog\r\n\r\n## 0.8.0 — 2026-03-09\r\n\r\n## 0.7.0 — 2026-01-05\r\n"));

    // The heading is read as a line, and Markdown can hide a line that starts "##" or make a heading with none. A dated
    // line in a comment or a fence would pass for the newest heading over the real one, so a pack refuses what stands above.
    [Theory]
    [InlineData("<!--\n## 0.8.0 — 2026-03-09\n-->", "<!--")]
    [InlineData("```md\n## 0.8.0 — 2026-03-09\n```", "```md")]
    [InlineData("0.8.0 — not published\n---------", "---------")]
    [InlineData("Words with a - dash, a <tag> and a ``` inside a line.", "")]
    public void A_line_above_the_newest_heading_that_could_hide_one_is_found(string above, string found)
    {
        var changelog = $"# Changelog\n\n{above}\n\n## 0.8.0 — not published\n\n```sh\na command under the heading\n```\n";

        Assert.Equal(found, ChangelogHeading.LineHidingAHeadingIn(changelog));
    }

    // The date's form is a regular expression, which a pack can evaluate with no task of its own, so it spells the
    // calendar out: month lengths and leap years, 1900 and 2000 among them.
    [Fact]
    public void A_dated_heading_takes_the_days_the_calendar_has_and_no_others()
    {
        var wrong = new List<string>();
        for (var year = 1896; year <= 2404; year++)
        {
            for (var month = 0; month <= 13; month++)
            {
                for (var day = 0; day <= 32; day++)
                {
                    var date = string.Create(CultureInfo.InvariantCulture, $"{year:D4}-{month:D2}-{day:D2}");
                    var real = DateOnly.TryParseExact(date, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out _);
                    if (ChangelogHeading.IsDated($"## 0.8.0 — {date}") != real)
                    {
                        wrong.Add(date);
                    }
                }
            }
        }

        Assert.True(wrong.Count == 0, $"{wrong.Count} dates read against the calendar, the first: " + string.Join(", ", wrong.Take(10)));
    }

    private static string ChangelogVersion(string path)
    {
        Assert.True(File.Exists(path), $"{path} is missing");
        var changelog = File.ReadAllText(path);
        var hiding = ChangelogHeading.LineHidingAHeadingIn(changelog);
        Assert.True(hiding.Length == 0, $"the changelog's line '{hiding}' stands above its newest heading and could hide one, which a pack refuses");
        var heading = ChangelogHeading.NewestIn(changelog);
        var version = ChangelogHeading.VersionOf(heading);
        Assert.True(version is not null, $"the changelog's newest heading is '{heading}', and a heading is {ChangelogHeading.Forms}");
        return version;
    }

    private static string BuildSuffix { get; } =
        typeof(VersionAgreementTests).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>().Single(a => a.Key == "VersionSuffix").Value ?? "";

    private static string WithoutTheSuffixOfThisBuild(string reported, string suffix) =>
        suffix.Length > 0 && reported.EndsWith("-" + suffix, StringComparison.Ordinal) ? reported[..^(suffix.Length + 1)] : reported;

    private static async Task<string> ServerInfoVersionAsync()
    {
        var dir = Directory.CreateTempSubdirectory("ghs_version_").FullName;
        var options = new McpOptions { StoreDir = Path.Combine(dir, "store"), JournalDir = Path.Combine(dir, "journal") };
        await using var sessions = new SessionManager(
            1, options.ToServerOptions(), new PersistStore(options.StoreDir), new DirectoryProgramResolver(dir), new MarkupJournal(options.JournalDir));
        var info = ServerInfoTools.ServerInfo(options, sessions);
        return (string)info.GetType().GetProperty("version")!.GetValue(info)!;
    }

    private static string Match(string path, string pattern)
    {
        Assert.True(File.Exists(path), $"{path} is missing");
        var m = Regex.Match(File.ReadAllText(path), pattern);
        Assert.True(m.Success, $"no version found in {Path.GetFileName(path)}");
        return m.Groups[1].Value.Trim();
    }
}

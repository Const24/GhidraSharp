using System.Globalization;
using System.Text.RegularExpressions;
using Const24.GhidraSharp.Mcp;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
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
            ["server_info"] = await ServerInfoVersionAsync(),
        };

        var distinct = stamped.Values.Distinct(StringComparer.Ordinal).ToList();
        Assert.True(
            distinct.Count == 1,
            "the version must be the same everywhere: " + string.Join(", ", stamped.Select(p => $"{p.Key}={p.Value}")));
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
            Arguments = [dll!, "--data-dir", Directory.CreateTempSubdirectory("ghs_version_").FullName],
        });
        await using var client = await McpClient.CreateAsync(transport, cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(ServerInfoTools.Version, client.ServerInfo?.Version);
    }

    // A pack refuses a heading with no date in it, and reads the heading by the same two forms: a third spelling taken
    // here would stay green until the day of the release.
    [Theory]
    [InlineData("## 0.8.0 — not published", true)]
    [InlineData("## 0.8.0 — 2026-03-09", true)]
    [InlineData("## 0.8.0 — unreleased", false)]
    [InlineData("## 0.8.0 - 2026-03-09", false)]
    [InlineData("## 0.8.0", false)]
    public void The_newest_changelog_heading_takes_one_of_two_forms(string heading, bool taken)
    {
        var newest = ChangelogHeading.NewestIn($"# Changelog\n\nWhat changed.\n\n{heading}\n\n## 0.7.0 — 2026-01-05\n");

        Assert.Equal(heading, newest);
        Assert.Equal(taken, ChangelogHeading.VersionOf(newest) is not null);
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
        var heading = ChangelogHeading.NewestIn(File.ReadAllText(path));
        var version = ChangelogHeading.VersionOf(heading);
        Assert.True(version is not null, $"the changelog's newest heading is '{heading}', and a heading is {ChangelogHeading.Forms}");
        return version;
    }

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

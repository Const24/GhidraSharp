using System.Text.RegularExpressions;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>
/// The version is stamped in five places and they must not drift. Single-sourcing them was
/// considered and rejected: the only file MSBuild imports automatically is
/// <c>Directory.Build.props</c>, which is kept byte-identical to another repository's copy.
/// A test costs nothing and catches the same mistake at the same moment.
/// </summary>
public sealed class VersionAgreementTests
{
    [Fact]
    public void Every_place_the_version_is_stamped_agrees()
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
            ["changelog"] = Match(Path.Combine(root, "CHANGELOG.md"), @"(?m)^##\s+(\d+\.\d+\.\d+)"),
        };

        var distinct = stamped.Values.Distinct(StringComparer.Ordinal).ToList();
        Assert.True(
            distinct.Count == 1,
            "the version must be the same everywhere: " + string.Join(", ", stamped.Select(p => $"{p.Key}={p.Value}")));
    }

    private static string Match(string path, string pattern)
    {
        Assert.True(File.Exists(path), $"{path} is missing");
        var m = Regex.Match(File.ReadAllText(path), pattern);
        Assert.True(m.Success, $"no version found in {Path.GetFileName(path)}");
        return m.Groups[1].Value.Trim();
    }
}

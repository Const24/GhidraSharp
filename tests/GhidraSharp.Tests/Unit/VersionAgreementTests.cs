using System.Text.RegularExpressions;
using Const24.GhidraSharp.Mcp;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using ModelContextProtocol.Client;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>
/// The version is stamped in five places and reported in two, server_info and the MCP handshake, and they must not drift. Single-sourcing them was
/// considered and rejected: the only file MSBuild imports automatically is
/// <c>Directory.Build.props</c>, which is kept byte-identical to another repository's copy.
/// A test costs nothing and catches the same mistake at the same moment.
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
            ["changelog"] = Match(Path.Combine(root, "CHANGELOG.md"), @"(?m)^##\s+(\d+\.\d+\.\d+)"),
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

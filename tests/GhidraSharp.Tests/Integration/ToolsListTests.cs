using System.Text.Json;
using ModelContextProtocol.Client;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// What an agent is told before its first call, read from a real server process over real stdio. Needs no
/// Ghidra: nothing starts a JVM until a program opens. A parameter attribute that the SDK ignored would
/// still compile, so the schema it produces is the only thing worth asserting on.
/// </summary>
public sealed class ToolsListTests
{
#if DEBUG
    private const string Configuration = "Debug";
#else
    private const string Configuration = "Release";
#endif

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Each_option_advertises_the_values_it_takes()
    {
        var tools = await ToolsAsync();

        Assert.Equal(["summary", "full"], Values(tools, "function", "detail"));
        Assert.Equal(["up", "down", "path"], Values(tools, "call_graph", "direction"));
        Assert.Equal(["to", "from", "function"], Values(tools, "xrefs", "direction"));
        Assert.Equal(["ascii", "utf8", "utf16", "utf16le", "utf16be"], Values(tools, "read_string", "encoding"));
        Assert.Equal(["Eol", "Pre", "Post", "Plate", "Repeatable"], Values(tools, "comment", "commentType"));
    }

    [Fact]
    public async Task Every_limit_states_its_ceiling()
    {
        var tools = await ToolsAsync();

        var limits = tools
            .Where(t => Properties(t).TryGetProperty("limit", out _))
            .Select(t => (t.Name, Description: Properties(t).GetProperty("limit").GetProperty("description").GetString()!))
            .ToList();

        // A scan that saw nothing would pass the line below for ever.
        Assert.Contains(limits, l => l.Name == "list_functions");
        Assert.Contains(limits, l => l.Name == "find_strings");
        Assert.All(limits, l => Assert.Contains("at most 1000", l.Description, StringComparison.Ordinal));
    }

    private static async Task<IList<McpClientTool>> ToolsAsync()
    {
        // The project's own output: the copy beside this test assembly has the dll but not its dependencies.
        var dll = RepoLayout.Root is { } root
            ? Path.Combine(root, "src", "GhidraSharp.Mcp", "bin", Configuration, "net10.0", "Const24.GhidraSharp.Mcp.dll")
            : null;
        Prerequisite.Require(File.Exists(dll), "needs the MCP server built in this checkout, which --artifacts-path moves");

        var transport = new StdioClientTransport(new StdioClientTransportOptions
        {
            Command = "dotnet",
            Arguments = [dll!, "--data-dir", Directory.CreateTempSubdirectory("ghs_tools_").FullName],
        });
        await using var client = await McpClient.CreateAsync(transport, cancellationToken: Ct);
        return await client.ListToolsAsync(cancellationToken: Ct);
    }

    private static JsonElement Properties(McpClientTool tool) => tool.JsonSchema.GetProperty("properties");

    private static List<string> Values(IList<McpClientTool> tools, string tool, string parameter) =>
        [.. Properties(tools.Single(t => t.Name == tool))
            .GetProperty(parameter)
            .GetProperty("enum")
            .EnumerateArray()
            .Select(v => v.GetString()!)];
}

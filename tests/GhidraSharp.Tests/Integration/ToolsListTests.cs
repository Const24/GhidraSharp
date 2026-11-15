using System.Text.Json;
using System.Text.RegularExpressions;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// What an agent is told before its first call, read from a real server process over real stdio. Needs no
/// Ghidra: nothing starts a JVM until a program opens. A parameter attribute that the SDK ignored would
/// still compile, so the schema it produces is the only thing worth asserting on.
/// </summary>
public sealed class ToolsListTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Each_option_advertises_the_values_it_takes()
    {
        var tools = await ToolsAsync();

        Assert.Equal(["summary", "full", "calls"], Values(tools, "function", "detail"));
        Assert.Equal(["up", "down", "path"], Values(tools, "call_graph", "direction"));
        Assert.Equal(["to", "from", "function"], Values(tools, "xrefs", "direction"));
        // One set of names for both, so a name carried from one to the other is not refused (D118).
        Assert.Equal(["ascii", "utf-8", "utf-16le", "utf-16be"], Values(tools, "read_string", "encoding"));
        Assert.Equal(["ascii", "utf-8", "utf-16le", "utf-16be"], Values(tools, "find_bytes", "encoding"));
        Assert.Equal(["Eol", "Pre", "Post", "Plate", "Repeatable"], Values(tools, "comment", "commentType"));
        Assert.Equal(
            [1, 2, 4, 8],
            Properties(tools.Single(t => t.Name == "find_values")).GetProperty("size").GetProperty("enum")
                .EnumerateArray().Select(v => v.GetInt32()));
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

    [Fact]
    public async Task Every_schema_says_it_takes_nothing_but_its_options()
    {
        var tools = await ToolsAsync();

        Assert.True(tools.Count >= 30, $"only {tools.Count} tools listed");
        Assert.All(tools, t => Assert.False(t.JsonSchema.GetProperty("additionalProperties").GetBoolean(), t.Name));
    }

    // A caller who sends an option under the name a description gives it is refused when that name is the
    // reply-field spelling: data_at said as_type, and the schema takes asType. program_id is the field
    // open_program returns the id in, and the descriptions that say it name that value.
    [Fact]
    public async Task Each_description_names_an_option_as_the_schema_takes_it()
    {
        var tools = await ToolsAsync();

        var options = (from t in tools
                       from p in Properties(t).EnumerateObject()
                       let snake = Regex.Replace(p.Name, "(?<=[a-z0-9])([A-Z])", "_$1").ToLowerInvariant()
                       where snake != p.Name && snake != "program_id"
                       select (Tool: t, Option: p.Name, Snake: snake)).ToList();
        var misnamed = options
            .Where(o => Descriptions(o.Tool).Any(text => Regex.IsMatch(text, $@"\b{o.Snake}\b")))
            .Select(o => $"{o.Tool.Name} says {o.Snake} for {o.Option}")
            .ToList();

        // A scan that read no options would pass the line below for ever.
        Assert.Contains(options, o => o.Tool.Name == "data_at" && o.Option == "asType");
        Assert.Empty(misnamed);
    }

    // Ignored, each of these answers as if the option had not been given: a summary, a comment in the wrong
    // slot, references in the other direction.
    [Theory]
    [InlineData("function", "details", "full", "detail")]
    [InlineData("function", "Detail", "full", "detail")]
    [InlineData("comment", "comment_type", "Pre", "commentType")]
    [InlineData("xrefs", "dir", "from", "direction")]
    public async Task An_option_under_an_unknown_name_is_refused_and_the_real_names_given(
        string tool, string wrongName, string value, string realName)
    {
        await using var client = await StartAsync();

        var arguments = RealArguments(tool);
        arguments[wrongName] = value;

        var reply = await client.CallToolAsync(tool, arguments, cancellationToken: Ct);

        Assert.True(reply.IsError);
        var text = Text(reply);
        Assert.Contains($"'{wrongName}'", text, StringComparison.Ordinal);
        Assert.Contains(realName, text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_tool_with_no_options_refuses_one_too()
    {
        await using var client = await StartAsync();

        var reply = await client.CallToolAsync(
            "list_programs", new Dictionary<string, object?> { ["verbose"] = "true" }, cancellationToken: Ct);

        Assert.True(reply.IsError);
        Assert.Contains("'verbose'", Text(reply), StringComparison.Ordinal);
    }

    // The control: names it does take get past the check, and fail on what they name.
    [Fact]
    public async Task The_real_names_get_through()
    {
        await using var client = await StartAsync();

        Assert.NotEqual(true, (await client.CallToolAsync("list_programs", cancellationToken: Ct)).IsError);

        var arguments = RealArguments("function");
        arguments["detail"] = "full";
        var reply = await client.CallToolAsync("function", arguments, cancellationToken: Ct);
        Assert.True(reply.IsError);
        Assert.Contains("no program", Text(reply), StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_id_this_process_does_not_know_is_refused_with_where_known_binaries_are_listed()
    {
        await using var client = await StartAsync();

        var arguments = RealArguments("function");
        arguments["detail"] = "full";
        var reply = await client.CallToolAsync("function", arguments, cancellationToken: Ct);

        Assert.True(reply.IsError);
        Assert.Contains("list_store", Text(reply), StringComparison.Ordinal);
    }

    // Every required option, against a program that does not exist: past the check, a call fails on that.
    private static Dictionary<string, object?> RealArguments(string tool) => tool switch
    {
        "function" => new() { ["programId"] = "no_such_program", ["nameOrAddress"] = "f" },
        "comment" => new() { ["programId"] = "no_such_program", ["address"] = "0x1000", ["text"] = "c" },
        "xrefs" => new() { ["programId"] = "no_such_program", ["address"] = "0x1000" },
        _ => throw new ArgumentOutOfRangeException(nameof(tool), tool, null),
    };

    private static string Text(CallToolResult reply) => Assert.IsType<TextContentBlock>(reply.Content[0]).Text;

    private static async Task<IList<McpClientTool>> ToolsAsync()
    {
        await using var client = await StartAsync();
        return await client.ListToolsAsync(cancellationToken: Ct);
    }

    private static async Task<McpClient> StartAsync()
    {
        var dll = RepoLayout.McpServerDll;
        Prerequisite.Require(File.Exists(dll), "needs the MCP server built in this checkout, which --artifacts-path moves");

        var transport = new StdioClientTransport(new StdioClientTransportOptions
        {
            Command = "dotnet",
            Arguments = [dll!, "--data-dir", Directory.CreateTempSubdirectory("ghs_tools_").FullName],
        });
        return await McpClient.CreateAsync(transport, cancellationToken: Ct);
    }

    private static JsonElement Properties(McpClientTool tool) => tool.JsonSchema.GetProperty("properties");

    private static IEnumerable<string> Descriptions(McpClientTool tool) =>
        Properties(tool).EnumerateObject()
            .Select(p => p.Value.TryGetProperty("description", out var d) ? d.GetString() ?? "" : "")
            .Prepend(tool.Description);

    private static List<string> Values(IList<McpClientTool> tools, string tool, string parameter) =>
        [.. Properties(tools.Single(t => t.Name == tool))
            .GetProperty(parameter)
            .GetProperty("enum")
            .EnumerateArray()
            .Select(v => v.GetString()!)];
}

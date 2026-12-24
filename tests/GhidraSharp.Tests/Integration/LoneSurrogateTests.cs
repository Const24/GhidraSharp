using System.Text.Json;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// A text that holds half of a surrogate pair, sent to the real server process over its stdio as a JavaScript or a Python
/// client writes it. The MCP SDK's own client cannot send one: .NET writes U+FFFD in its place.
/// </summary>
[Trait("Category", "Integration")]
public sealed class LoneSurrogateTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // No call here reaches a tool that needs a JVM, so the server is given neither a server build nor a Ghidra.
    private static async Task<RawMcpServer> StartAsync()
    {
        TestEngine.McpServer();
        return await RawMcpServer.StartAsync(Directory.CreateTempSubdirectory("ghs_surrogate_").FullName, "none", "none");
    }

    private static Task<JsonElement> CallAsync(RawMcpServer server, string tool, string arguments) =>
        server.AskAsync("tools/call", $$"""{"name":"{{tool}}","arguments":{{arguments}}}""").WaitAsync(TimeSpan.FromMinutes(1), Ct);

    private static string Refusal(string tool, string said) => $"An error occurred invoking '{tool}': '{tool}' {said}";

    // Such a call was answered with a JSON-RPC error, "An error occurred.", naming neither the tool nor the option (D269).
    [Theory]
    [InlineData("comment", """{"programId":"p","address":"0x1000","text":"a\ud83d"}""", "'text'", 1, @"\ud83d")]
    [InlineData("find_bytes", """{"programId":"p","text":"ab\ude00c"}""", "'text'", 2, @"\ude00")]
    [InlineData("anchors", """{"programId":"p","apiFragments":["whole","\ud83dx"]}""", "'apiFragments[1]'", 0, @"\ud83d")]
    [InlineData("define_struct", """{"programId":"p","name":"s","fields":[{"offset":0,"type":"int"},{"offset":4,"type":"int","name":"b\udbff"}]}""", "'name' in fields[1]", 1, @"\udbff")]
    // An escape is one character of the text and a whole pair two, so the half after them is the fifth.
    [InlineData("run_script", """{"programId":"p","args":["\n\"\ud83d\ude00\ud83d"]}""", "'args[0]'", 4, @"\ud83d")]
    // A high half before another is the one with no other half.
    [InlineData("comment", """{"programId":"p","address":"0x1000","text":"\ud83d\ud83d\ude00"}""", "'text'", 0, @"\ud83d")]
    // An entry with a field given twice cannot be looked into, and stays as it came beside the option at fault.
    [InlineData("define_struct", """{"programId":"p","name":"s\ude00","fields":[{"offset":0,"offset":4,"type":"int"}]}""", "'name'", 1, @"\ude00")]
    // The first in the order the call gives them, under the name the call gives.
    [InlineData("function", """{"nameOrAddress":"\udc00","programId":"\ud800"}""", "'nameOrAddress'", 0, @"\udc00")]
    public async Task Half_a_surrogate_pair_is_refused_naming_the_option_its_place_and_the_half(
        string tool, string arguments, string place, int at, string half)
    {
        await using var server = await StartAsync();

        var reply = await CallAsync(server, tool, arguments);

        Assert.True(reply.TryGetProperty("result", out _), reply.GetRawText());
        Assert.True(McpReply.IsError(reply));
        Assert.Equal(
            Refusal(tool, $"cannot read option {place}: character {at} of it is {half}, half of a surrogate pair with no other half"),
            McpReply.Text(reply));
    }

    // Each place a tool's schema takes a text: an option, an entry of a list, and a field of an entry.
    private static IEnumerable<(string Place, string Value)> Texts(string name, JsonElement schema)
    {
        var types = schema.TryGetProperty("type", out var type)
            ? type.ValueKind == JsonValueKind.Array ? [.. type.EnumerateArray().Select(t => t.GetString()!)] : new List<string> { type.GetString()! }
            : [];
        if (types.Contains("string"))
        {
            yield return ($"'{name}'", @"""\ud83d""");
        }
        if (!types.Contains("array"))
        {
            yield break;
        }
        var items = schema.GetProperty("items");
        foreach (var (place, value) in Texts($"{name}[0]", items))
        {
            yield return (place, $"[{value}]");
        }
        if (items.TryGetProperty("properties", out var fields))
        {
            foreach (var field in fields.EnumerateObject())
            {
                foreach (var (place, value) in Texts(field.Name, field.Value))
                {
                    yield return ($"{place} in {name}[0]", $$"""[{"{{field.Name}}":{{value}}}]""");
                }
            }
        }
    }

    [Fact]
    public async Task Every_text_option_of_every_tool_refuses_half_a_pair()
    {
        await using var server = await StartAsync();
        var listed = await server.AskAsync("tools/list", "{}").WaitAsync(TimeSpan.FromMinutes(1), Ct);
        var asked = new List<string>();
        var differing = new List<string>();

        foreach (var tool in listed.GetProperty("result").GetProperty("tools").EnumerateArray())
        {
            var name = tool.GetProperty("name").GetString()!;
            if (!tool.GetProperty("inputSchema").TryGetProperty("properties", out var options))
            {
                continue;
            }
            foreach (var option in options.EnumerateObject())
            {
                foreach (var (place, value) in Texts(option.Name, option.Value))
                {
                    asked.Add($"{name} {place}");
                    var reply = await CallAsync(server, name, $$"""{"{{option.Name}}":{{value}}}""");
                    var expected = Refusal(name, $@"cannot read option {place}: character 0 of it is \ud83d, half of a surrogate pair with no other half");
                    if (!reply.TryGetProperty("result", out _) || !McpReply.IsError(reply) || McpReply.Text(reply) != expected)
                    {
                        differing.Add($"{name} {place}: {reply.GetRawText()}");
                    }
                }
            }
        }

        // One of each kind of place, or the walk above read nothing.
        Assert.Contains("comment 'text'", asked);
        Assert.Contains("comment 'commentType'", asked);
        Assert.Contains("run_script 'args[0]'", asked);
        Assert.Contains("open_program 'start' in memoryPlan[0]", asked);
        Assert.True(differing.Count == 0, string.Join(Environment.NewLine, differing));
    }

    // The control: a look into every call's arguments would refuse an option given twice, which binds its last value.
    [Theory]
    [InlineData("comment", """{"programId":"p","address":"0x1000","text":"\ud83d\ude00"}""", "'p'")]
    [InlineData("function", """{"programId":"p","programId":"q","address":"0x1000"}""", "'q'")]
    public async Task A_whole_pair_and_an_option_given_twice_pass_as_before(string tool, string arguments, string program)
    {
        await using var server = await StartAsync();

        var reply = await CallAsync(server, tool, arguments);

        Assert.True(reply.TryGetProperty("result", out _), reply.GetRawText());
        Assert.StartsWith($"An error occurred invoking '{tool}': no program {program} is open; ", McpReply.Text(reply), StringComparison.Ordinal);
    }

    // A name that holds the half cannot be told back, and a list of the names stands in for it.
    [Theory]
    [InlineData("bookmark", """{"programId":"p","addr\ud83dess":"0x1000"}""", "was given an option whose name", "programId, address, ", "")]
    [InlineData(
        "define_struct", """{"programId":"p","name":"s","fields":[{"offset":0,"type":"int"},{"offset":4,"ty\ude00pe":"int"}]}""",
        "was given an option in fields[1] whose name", "offset, type, name", " there")]
    public async Task An_option_name_with_half_a_pair_is_refused_and_the_next_call_is_answered(
        string tool, string arguments, string given, string takes, string there)
    {
        await using var server = await StartAsync();

        var reply = await CallAsync(server, tool, arguments);
        var next = await CallAsync(server, "list_programs", "{}");

        Assert.True(reply.TryGetProperty("result", out _), reply.GetRawText());
        Assert.True(McpReply.IsError(reply));
        Assert.StartsWith(Refusal(tool, $"{given} holds half of a surrogate pair; it takes {takes}"), McpReply.Text(reply), StringComparison.Ordinal);
        Assert.EndsWith(there, McpReply.Text(reply), StringComparison.Ordinal);
        Assert.False(McpReply.IsError(next));
    }
}

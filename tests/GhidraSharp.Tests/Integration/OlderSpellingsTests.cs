using System.Text.Json;
using Const24.GhidraSharp.Tests.Correctness;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// 0.7.0's option spellings sent to a real server process, past the filter that takes them, with values a function's
/// name and an address: the filter must hand the value on as it came, and the tool read it as its option reads one.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class OlderSpellingsTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // A function named as another function's address is the case only the name-first reading tells apart (D228): 0.7.0
    // answered the named one, and reading the value as an address would answer the other.
    [Fact]
    public async Task A_function_name_sent_as_nameOrAddress_finds_that_function_as_0_7_0_did()
    {
        await using var client = await StartAsync();
        var id = await OpenAsync(client);
        await CallAsync(client, "rename", new() { ["programId"] = id, ["address"] = "0x" + Sh2Image.LeafOne, ["name"] = "2030" });

        foreach (var tool in new[] { "function", "decompile" })
        {
            var named = await CallAsync(client, tool, new() { ["programId"] = id, ["nameOrAddress"] = "2030" });
            Assert.Equal(Sh2Image.LeafOne, named.GetProperty("entry").GetString());
            var addressed = await CallAsync(client, tool, new() { ["programId"] = id, ["nameOrAddress"] = "0x2030" });
            Assert.Equal(Sh2Image.LeafTwo, addressed.GetProperty("entry").GetString());
        }
    }

    [Fact]
    public async Task A_symbol_name_sent_as_addressOrCurrentName_renames_that_symbol_as_0_7_0_did()
    {
        await using var client = await StartAsync();
        var id = await OpenAsync(client);
        await CallAsync(client, "rename", new() { ["programId"] = id, ["address"] = "0x" + Sh2Image.LeafOne, ["name"] = "leaf_one" });

        await CallAsync(client, "rename", new() { ["programId"] = id, ["addressOrCurrentName"] = "leaf_one", ["name"] = "leaf_renamed" });

        var renamed = await CallAsync(client, "function", new() { ["programId"] = id, ["address"] = "0x" + Sh2Image.LeafOne });
        Assert.Equal("leaf_renamed", renamed.GetProperty("name").GetString());
    }

    private static async Task<McpClient> StartAsync()
    {
        var options = ToolBench.RealEngine();
        var dll = RepoLayout.McpServerDll;
        Prerequisite.Require(File.Exists(dll), "needs the MCP server built in this checkout, which --artifacts-path moves");
        var data = Directory.CreateTempSubdirectory("ghs_older_spellings_").FullName;
        var transport = new StdioClientTransport(new StdioClientTransportOptions
        {
            Command = "dotnet",
            Arguments = SuiteTemp.McpServerArguments(dll!, "--data-dir", data, "--argfile", options.ArgFile!, "--ghidra", options.GhidraInstallDir!),
        });
        return await McpClient.CreateAsync(transport, cancellationToken: Ct);
    }

    private static async Task<string?> OpenAsync(McpClient client)
    {
        var image = Path.Combine(Directory.CreateTempSubdirectory("ghs_older_spellings_image_").FullName, "image.bin");
        await File.WriteAllBytesAsync(image, Sh2Image.Build(), Ct);
        var opened = await CallAsync(
            client, "open_program", new() { ["program"] = image, ["languageId"] = Sh2Image.Language, ["baseAddress"] = Sh2Image.Base, ["writable"] = true });
        return opened.GetProperty("program_id").GetString();
    }

    private static async Task<JsonElement> CallAsync(McpClient client, string tool, Dictionary<string, object?> arguments)
    {
        var reply = await client.CallToolAsync(tool, arguments, cancellationToken: Ct);
        var text = Assert.IsType<TextContentBlock>(reply.Content[0]).Text;
        Assert.True(reply.IsError != true, $"{tool}: {text}");
        return text.StartsWith('{') ? JsonSerializer.Deserialize<JsonElement>(text) : default;
    }
}

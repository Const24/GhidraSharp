using System.Text.Json;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// A JVM going while a call is on it, as a client sees that: through the real server, its filter and its pipes.
/// Each JVM here is one this test's server started, reached through its own process id and no other way.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class JvmDeathTests
{
    private static readonly TimeSpan LongerThanAnyAnswer = TimeSpan.FromSeconds(90);

    [Fact]
    public async Task A_JVM_that_dies_mid_call_is_described_to_the_caller_on_that_call()
    {
        // It used to be told to download a server, for one this process had started and watched die.
        const string LastWords = "last words of this JVM";
        const int ExitCode = 173;
        await using var run = await Program.OpenAsync("ghs_death_midcall_");
        await run.CallAsync("comment", new() { ["address"] = "1000", ["text"] = "gone with its JVM" });

        var reply = await run.CallAsync("run_script", new()
        {
            ["inlineText"] = $"System.err.println(\"{LastWords}\"); System.err.flush(); Runtime.getRuntime().halt({ExitCode});",
        });

        Assert.True(McpReply.IsError(reply));
        var told = McpReply.Text(reply);
        Assert.Contains(LastWords, told, StringComparison.Ordinal);
        Assert.Matches($@"\b{ExitCode}\b", told);
        Assert.DoesNotContain("releases", told, StringComparison.Ordinal);

        var death = (await run.ListedRowAsync()).GetProperty("last_jvm_death");
        Assert.Equal(ExitCode, death.GetProperty("exit_code").GetInt32());
        Assert.Equal(1, death.GetProperty("edits_lost").GetInt32());

        // That caller knows now, so the next one is not stopped to hear it again.
        var next = await run.CallAsync("memory_map", []);
        Assert.False(McpReply.IsError(next), McpReply.Text(next));
    }

    private sealed class Program(RawMcpServer server, string id) : IAsyncDisposable
    {
        public static async Task<Program> OpenAsync(string prefix, params string[] flags)
        {
            var ghidra = Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR");
            var argFile = RepoLayout.ArgFile;
            Prerequisite.Require(
                !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("JAVA_HOME"))
                    && !string.IsNullOrEmpty(ghidra) && argFile is not null && File.Exists(argFile)
                    && File.Exists(RawMcpServer.ServerDll),
                "set GHIDRA_INSTALL_DIR + JAVA_HOME, run `server/gradlew writeServerArgs`, and build in the source tree");

            var folder = Directory.CreateTempSubdirectory(prefix).FullName;
            var image = Path.Combine(folder, "image.bin");
            var bytes = new byte[0x400];
            for (var i = 1; i < 0x10; i += 2)
            {
                bytes[i] = 0x09;   // nop
            }
            await File.WriteAllBytesAsync(image, bytes, TestContext.Current.CancellationToken);

            var server = await RawMcpServer.StartAsync(folder, argFile!, ghidra!, flags);
            var opened = await server.CallAsync("open_program", new()
            {
                ["program"] = image,
                ["writable"] = true,
                ["languageId"] = "SuperH:BE:32:SH-2",
                ["baseAddress"] = "0x1000",
            }).WaitAsync(LongerThanAnyAnswer, TestContext.Current.CancellationToken);
            return new Program(server, JsonDocument.Parse(McpReply.Text(opened)).RootElement.GetProperty("program_id").GetString()!);
        }

        public Task<JsonElement> CallAsync(string tool, Dictionary<string, object?> arguments)
        {
            arguments["programId"] = id;
            return server.CallAsync(tool, arguments).WaitAsync(LongerThanAnyAnswer, TestContext.Current.CancellationToken);
        }

        public async Task<JsonElement> ListedRowAsync()
        {
            var listed = await server.CallAsync("list_programs", []).WaitAsync(LongerThanAnyAnswer, TestContext.Current.CancellationToken);
            return JsonDocument.Parse(McpReply.Text(listed)).RootElement[0].Clone();
        }

        public ValueTask DisposeAsync() => server.DisposeAsync();
    }
}

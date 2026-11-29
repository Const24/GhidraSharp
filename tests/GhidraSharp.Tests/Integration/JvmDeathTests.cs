using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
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
        // Not the advice to start a server: this process started that one and watched it die.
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
        Assert.DoesNotContain("Could not reach a GhidraSharpServer", told, StringComparison.Ordinal);

        var death = (await run.ListedRowAsync()).GetProperty("last_jvm_death");
        Assert.Equal(ExitCode, death.GetProperty("exit_code").GetInt32());
        Assert.Equal(1, death.GetProperty("edits_lost").GetInt32());

        // That caller knows now, so the next one is not stopped to hear it again.
        var next = await run.CallAsync("memory_map", []);
        Assert.False(McpReply.IsError(next), McpReply.Text(next));
    }

    [Fact]
    public async Task A_call_that_never_returns_ends_in_a_kill_that_says_what_went_and_the_program_comes_back()
    {
        // Nothing else gets such a call back: a cancel stops only the wait, and the JVM keeps its engine lock
        // with every later call queued behind it. A frozen JVM is that call, with no script to excuse it.
        Assert.SkipUnless(OperatingSystem.IsWindows(), "freezes the JVM through ntdll");
        await using var run = await Program.OpenAsync("ghs_death_watchdog_", "--call-limit-seconds", "5");
        await run.CallAsync("comment", new() { ["address"] = "1000", ["text"] = "gone with its JVM" });
        await run.FreezeJvmAsync();

        var reply = await run.CallAsync("memory_map", []);

        Assert.True(McpReply.IsError(reply));
        var death = (await run.ListedRowAsync()).GetProperty("last_jvm_death");
        Assert.Equal(1, death.GetProperty("edits_lost").GetInt32());
        Assert.Equal(1, death.GetProperty("scripts_lost").GetInt32());
        Assert.Contains("memory", death.GetProperty("killed_for").GetString()!, StringComparison.OrdinalIgnoreCase);

        var next = await run.CallAsync("memory_map", []);
        Assert.False(McpReply.IsError(next), McpReply.Text(next));
        var saved = await run.CallAsync("save_program", []);
        Assert.False(McpReply.IsError(saved), McpReply.Text(saved));
    }

    [Fact]
    public async Task A_frozen_JVM_is_killed_under_a_host_that_times_out_every_call_before_the_limit_and_the_program_comes_back()
    {
        // Each cancel ended a call's count and each retry began its own, so a kill needed a host that waits the
        // full limit, and any other left the program frozen for good.
        Assert.SkipUnless(OperatingSystem.IsWindows(), "freezes the JVM through ntdll");
        await using var run = await Program.OpenAsync("ghs_death_host_timeout_", "--call-limit-seconds", "5");
        await run.FreezeJvmAsync();

        for (var attempt = 0; attempt < 20 && !(await run.ListedRowAsync()).TryGetProperty("last_jvm_death", out _); attempt++)
        {
            var call = run.Begin("memory_map", []);
            await Task.Delay(TimeSpan.FromSeconds(1.5), TestContext.Current.CancellationToken);
            run.Cancel(call);
            await Task.Delay(TimeSpan.FromSeconds(0.2), TestContext.Current.CancellationToken);
        }

        var death = (await run.ListedRowAsync()).GetProperty("last_jvm_death");
        Assert.Contains("memory", death.GetProperty("killed_for").GetString()!, StringComparison.OrdinalIgnoreCase);
        // The first may be stopped to hear of the loss, or told a call was still on the way out.
        await run.CallAsync("memory_map", []);
        var back = await run.CallAsync("memory_map", []);
        Assert.False(McpReply.IsError(back), McpReply.Text(back));
    }

    [Fact]
    public async Task A_script_sent_behind_a_frozen_call_is_not_run_and_the_JVM_is_killed()
    {
        // A script stops the count, because it may rightly take hours. This one could never start, and with the
        // read given up on nothing ever counted again. Nothing short of killing the JVM by hand got the program back.
        Assert.SkipUnless(OperatingSystem.IsWindows(), "freezes the JVM through ntdll");
        await using var run = await Program.OpenAsync("ghs_death_script_behind_", "--call-limit-seconds", "5");
        await run.FreezeJvmAsync();
        var linesBefore = await run.JournalLineCountAsync("run_script");

        var read = run.Begin("memory_map", []);
        await Task.Delay(TimeSpan.FromSeconds(0.5), TestContext.Current.CancellationToken);
        var script = run.Begin("run_script", new() { ["inlineText"] = "println(\"never\");" });
        await Task.Delay(TimeSpan.FromSeconds(0.5), TestContext.Current.CancellationToken);
        run.Cancel(read);

        Assert.True(McpReply.IsError(await run.ReplyTo(script)));
        Assert.Contains("memory", (await run.ListedRowAsync()).GetProperty("last_jvm_death").GetProperty("killed_for").GetString()!, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(linesBefore, await run.JournalLineCountAsync("run_script"));
    }

    [Fact]
    public async Task A_caller_who_left_the_edit_its_JVM_died_under_leaves_the_report_for_the_next_call()
    {
        // A write's RPC outlives its caller, so a host that timed out left the tool waiting when the JVM went.
        // The report was then claimed for a reply nobody gets, and the next save answered "saved" over a clean reopen.
        Assert.SkipUnless(OperatingSystem.IsWindows(), "freezes the JVM through ntdll");
        await using var run = await Program.OpenAsync("ghs_death_left_edit_", "--call-limit-seconds", "5");
        await run.CallAsync("comment", new() { ["address"] = "1000", ["text"] = "gone with its JVM" });
        await run.FreezeJvmAsync();

        var hung = run.Begin("comment", new() { ["address"] = "1002", ["text"] = "sent to a frozen JVM" });
        await Task.Delay(TimeSpan.FromSeconds(1), TestContext.Current.CancellationToken);
        run.Cancel(hung);
        await run.WaitUntilJvmIsKilledAsync();
        // Time for the tool's own failure to reach the filter, which is what took the report.
        await Task.Delay(TimeSpan.FromSeconds(2), TestContext.Current.CancellationToken);

        var saved = await run.CallAsync("save_program", []);

        Assert.True(McpReply.IsError(saved), McpReply.Text(saved));
    }

    private static void NtSuspendProcess(int processId)
    {
        using var process = Process.GetProcessById(processId);
        Assert.Equal(0, NtSuspendProcess(process.Handle));
    }

    // SYSLIB1054 wants the LibraryImport source generator, which needs AllowUnsafeBlocks for one blittable call.
#pragma warning disable SYSLIB1054
    [DllImport("ntdll.dll")]
    private static extern int NtSuspendProcess(nint process);
#pragma warning restore SYSLIB1054

    private sealed class Program(RawMcpServer server, string id) : IAsyncDisposable
    {
        public static async Task<Program> OpenAsync(string prefix, params string[] flags)
        {
            var ghidra = Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR");
            var argFile = RepoLayout.ArgFile;
            Prerequisite.Require(
                !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("JAVA_HOME"))
                    && !string.IsNullOrEmpty(ghidra) && argFile is not null && File.Exists(argFile)
                    && File.Exists(RepoLayout.McpServerDll),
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

        public int Begin(string tool, Dictionary<string, object?> arguments)
        {
            arguments["programId"] = id;
            return server.Begin(tool, arguments);
        }

        public void Cancel(int call) => server.Cancel(call);

        public async Task<int> JournalLineCountAsync(string kind)
        {
            var history = await CallAsync("markup_history", new() { ["limit"] = 1000 });
            return JsonDocument.Parse(McpReply.Text(history)).RootElement.GetProperty("items").EnumerateArray()
                .Count(line => line.GetProperty("kind").GetString() == kind);
        }

        public Task<JsonElement> ReplyTo(int call) =>
            server.ReplyTo(call).WaitAsync(LongerThanAnyAnswer, TestContext.Current.CancellationToken);

        public async Task<JsonElement> ListedRowAsync()
        {
            var listed = await server.CallAsync("list_programs", []).WaitAsync(LongerThanAnyAnswer, TestContext.Current.CancellationToken);
            return JsonDocument.Parse(McpReply.Text(listed)).RootElement[0].Clone();
        }

        /// <summary>Freeze this server's own JVM, whose id it asks the JVM for. That takes a script, which counts as unsaved.</summary>
        public async Task FreezeJvmAsync()
        {
            var script = await CallAsync("run_script", new() { ["inlineText"] = "println(\"pid=\" + ProcessHandle.current().pid());" });
            var stdout = JsonDocument.Parse(McpReply.Text(script)).RootElement.GetProperty("stdout").GetString()!;
            NtSuspendProcess(int.Parse(stdout[(stdout.IndexOf("pid=", StringComparison.Ordinal) + 4)..].Trim(), CultureInfo.InvariantCulture));
        }

        public async Task WaitUntilJvmIsKilledAsync()
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
            limit.CancelAfter(LongerThanAnyAnswer);
            while (!(await ListedRowAsync()).TryGetProperty("last_jvm_death", out _))
            {
                await Task.Delay(100, limit.Token);
            }
        }

        public ValueTask DisposeAsync() => server.DisposeAsync();
    }
}

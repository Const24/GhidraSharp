using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text;
using System.Text.Json;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// The real server process, on its real stdio, with a client that cancels and goes the way a client does.
/// The SDK's own client would kill the process when it is disposed, which is the very thing to be seen here.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class ClientDepartureTests
{
    private static readonly TimeSpan TenSecondReleaseAndMargin = TimeSpan.FromSeconds(30);

    private static string Forever(string started) =>
        $"new java.io.File(\"{started.Replace('\\', '/')}\").createNewFile(); while (true) Thread.sleep(200);";

    [Fact]
    public async Task A_force_close_ends_a_script_that_never_ends_with_a_cancelled_edit_queued_behind_it()
    {
        await using var run = await Scenario.StartAsync("ghs_departure_close_");
        await run.QueueACommentBehindAScriptThatNeverEndsAsync();
        run.Server.Cancel(run.ScriptCall);
        run.Server.Cancel(run.CommentCall);

        // Force close was the way out of a runaway script, so being refused for a queue that can never
        // move left none. A refusal says "retry once it finishes", which never comes.
        await run.ForceCloseAsync();

        run.Server.Leave();
        Assert.True(await run.Server.ExitsWithinAsync(TenSecondReleaseAndMargin), "the server outlived its client");
        await run.AssertAnotherServerCanOpenTheProjectAsync();
    }

    [Fact]
    public async Task A_force_close_tells_the_caller_still_waiting_on_a_queued_edit_what_became_of_it()
    {
        await using var run = await Scenario.StartAsync("ghs_departure_told_");
        await run.QueueACommentBehindAScriptThatNeverEndsAsync();
        run.Server.Cancel(run.ScriptCall);

        await run.ForceCloseAsync();

        var comment = await run.Server.ReplyTo(run.CommentCall).WaitAsync(TenSecondReleaseAndMargin, TestContext.Current.CancellationToken);
        Assert.True(McpReply.IsError(comment), McpReply.Text(comment));
        Assert.Contains("closed", McpReply.Text(comment), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_client_that_cancels_and_goes_takes_the_server_and_the_project_lock_with_it()
    {
        await using var run = await Scenario.StartAsync("ghs_departure_cancel_");
        await run.QueueACommentBehindAScriptThatNeverEndsAsync();
        run.Server.Cancel(run.ScriptCall);
        run.Server.Cancel(run.CommentCall);

        run.Server.Leave();
        Assert.True(await run.Server.ExitsWithinAsync(TenSecondReleaseAndMargin), "the server outlived its client");
        await run.AssertAnotherServerCanOpenTheProjectAsync();
    }

    [Fact]
    public async Task A_client_that_goes_without_a_word_takes_the_server_and_the_project_lock_with_it()
    {
        await using var run = await Scenario.StartAsync("ghs_departure_gone_");
        await run.QueueACommentBehindAScriptThatNeverEndsAsync();

        run.Server.Leave();
        Assert.True(await run.Server.ExitsWithinAsync(TenSecondReleaseAndMargin), "the server outlived its client");
        await run.AssertAnotherServerCanOpenTheProjectAsync();
    }

    private sealed class Scenario(RawMcpServer server, string root, string image) : IAsyncDisposable
    {
        public RawMcpServer Server { get; } = server;
        public string ProgramId { get; private set; } = "";
        public int ScriptCall { get; private set; }
        public int CommentCall { get; private set; }

        public static async Task<Scenario> StartAsync(string prefix)
        {
            var (argFile, ghidra) = RequireServer();
            var folder = Directory.CreateTempSubdirectory(prefix).FullName;
            var path = Path.Combine(folder, "image.bin");
            var bytes = new byte[0x400];
            for (var i = 1; i < 0x10; i += 2)
            {
                bytes[i] = 0x09;   // nop
            }
            await File.WriteAllBytesAsync(path, bytes, TestContext.Current.CancellationToken);

            var run = new Scenario(await RawMcpServer.StartAsync(folder, argFile, ghidra), folder, path);
            var opened = JsonDocument.Parse(McpReply.Text(await run.Server.CallAsync("open_program", new()
            {
                ["program"] = path,
                ["writable"] = true,
                ["languageId"] = "SuperH:BE:32:SH-2",
                ["baseAddress"] = "0x1000",
            })));
            run.ProgramId = opened.RootElement.GetProperty("program_id").GetString()!;
            return run;
        }

        public async Task QueueACommentBehindAScriptThatNeverEndsAsync()
        {
            var ct = TestContext.Current.CancellationToken;
            var started = Path.Combine(root, "started");
            ScriptCall = Server.Begin("run_script", new() { ["programId"] = ProgramId, ["inlineText"] = Forever(started) });
            while (!File.Exists(started))
            {
                await Task.Delay(20, ct);
            }

            CommentCall = Server.Begin("comment", new()
            {
                ["programId"] = ProgramId,
                ["address"] = "1000",
                ["text"] = "queued behind the script",
            });
            // Long enough to have been sent, if sending is what it does.
            await Task.Delay(1000, ct);
        }

        // A cancel and the close behind it are handled side by side, so the call it cancelled can still be
        // on its way out for a moment, and a retry is what the refusal asks for. Forever is what it must not take.
        public async Task ForceCloseAsync()
        {
            var ct = TestContext.Current.CancellationToken;
            var reply = "";
            for (var attempt = 0; attempt < 25; attempt++)
            {
                var closing = Server.CallAsync("close_program", new() { ["programId"] = ProgramId, ["force"] = true });
                reply = McpReply.Text(await closing.WaitAsync(TenSecondReleaseAndMargin, ct));
                if (reply == "closed")
                {
                    return;
                }
                await Task.Delay(200, ct);
            }
            Assert.Fail("a forced close was still refused: " + reply);
        }

        public async Task AssertAnotherServerCanOpenTheProjectAsync()
        {
            var (argFile, ghidra) = RequireServer();
            await using var next = await RawMcpServer.StartAsync(root, argFile, ghidra);
            foreach (var writable in new[] { true, false })
            {
                var reply = await next.CallAsync("open_program", new() { ["program"] = image, ["writable"] = writable });
                Assert.False(McpReply.IsError(reply), McpReply.Text(reply));
                var id = JsonDocument.Parse(McpReply.Text(reply)).RootElement.GetProperty("program_id").GetString();
                Assert.Equal("closed", McpReply.Text(await next.CallAsync("close_program", new() { ["programId"] = id, ["force"] = true })));
            }
        }

        public ValueTask DisposeAsync() => Server.DisposeAsync();

        private static (string ArgFile, string Ghidra) RequireServer()
        {
            var ghidra = Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR");
            var argFile = RepoLayout.ArgFile;
            Prerequisite.Require(
                !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("JAVA_HOME"))
                    && !string.IsNullOrEmpty(ghidra) && argFile is not null && File.Exists(argFile)
                    && File.Exists(RawMcpServer.ServerDll),
                "set GHIDRA_INSTALL_DIR + JAVA_HOME, run `server/gradlew writeServerArgs`, and build in the source tree");
            return (argFile!, ghidra!);
        }
    }
}

/// <summary>What a raw tool reply says.</summary>
internal static class McpReply
{
    public static string Text(JsonElement reply) =>
        reply.GetProperty("result").GetProperty("content")[0].GetProperty("text").GetString()!;

    public static bool IsError(JsonElement reply) =>
        reply.GetProperty("result").TryGetProperty("isError", out var error) && error.GetBoolean();
}

/// <summary>The server as a client sees it: line-framed JSON-RPC over the pipes of a process it can walk away from.</summary>
internal sealed class RawMcpServer : IAsyncDisposable
{
#if DEBUG
    private const string Configuration = "Debug";
#else
    private const string Configuration = "Release";
#endif

    private readonly Process _process;
    private readonly ConcurrentDictionary<int, TaskCompletionSource<JsonElement>> _pending = new();
    private readonly ConcurrentQueue<JsonElement> _progress = new();
    private readonly Lock _stdin = new();
    private int _lastId;

    private RawMcpServer(Process process)
    {
        _process = process;
    }

    /// <summary>The reply to <c>initialize</c>.</summary>
    public JsonElement Hello { get; private set; }

    /// <summary>The server's own build: this test project's output lacks the hosting assemblies it runs on.</summary>
    public static string? ServerDll =>
        RepoLayout.Root is null
            ? null
            : Path.Combine(RepoLayout.Root, "src", "GhidraSharp.Mcp", "bin", Configuration, "net10.0", "Const24.GhidraSharp.Mcp.dll");

    public static async Task<RawMcpServer> StartAsync(string root, string argFile, string ghidra, params string[] flags)
    {
        var psi = new ProcessStartInfo("dotnet")
        {
            WorkingDirectory = root,
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardInputEncoding = new UTF8Encoding(false),
            StandardOutputEncoding = new UTF8Encoding(false),
            CreateNoWindow = true,
        };
        foreach (var arg in new[]
        {
            ServerDll!,
            "--argfile", argFile,
            "--ghidra", ghidra,
            "--data-dir", Path.Combine(root, "data"),
            "--dangerously-allow-scripts",
        }.Concat(flags))
        {
            psi.ArgumentList.Add(arg);
        }

        var server = new RawMcpServer(Process.Start(psi)!);
        server._process.ErrorDataReceived += static (_, _) => { };
        server._process.BeginErrorReadLine();
        _ = Task.Run(server.ReadRepliesAsync);

        var hello = server.NextId();
        var reply = server.Expect(hello);
        server.Write(new
        {
            jsonrpc = "2.0",
            id = hello,
            method = "initialize",
            @params = new
            {
                protocolVersion = "2025-06-18",
                capabilities = new { },
                clientInfo = new { name = "departure-test", version = "1" },
            },
        });
        server.Hello = await reply.WaitAsync(TimeSpan.FromSeconds(60), TestContext.Current.CancellationToken);
        server.Write(new { jsonrpc = "2.0", method = "notifications/initialized" });
        return server;
    }

    /// <summary>Send a tool call and return its request id, for a cancel or <see cref="ReplyTo"/>.</summary>
    public int Begin(string tool, Dictionary<string, object?> arguments, string? progressToken = null)
    {
        var id = NextId();
        _ = Expect(id);
        SendCall(id, tool, arguments, progressToken);
        return id;
    }

    /// <summary>The next progress notification, in the order the server sent them.</summary>
    public async Task<JsonElement> NextProgressAsync(TimeSpan limit)
    {
        using var patience = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        patience.CancelAfter(limit);
        JsonElement report;
        while (!_progress.TryDequeue(out report))
        {
            await Task.Delay(50, patience.Token);
        }
        return report;
    }

    public Task<JsonElement> CallAsync(string tool, Dictionary<string, object?> arguments) =>
        ReplyTo(Begin(tool, arguments));

    public Task<JsonElement> ReplyTo(int requestId) => _pending[requestId].Task;

    public void Cancel(int requestId) =>
        Write(new { jsonrpc = "2.0", method = "notifications/cancelled", @params = new { requestId, reason = "the caller left" } });

    /// <summary>Close the pipe, which is all a client going away looks like from here.</summary>
    public void Leave()
    {
        lock (_stdin)
        {
            _process.StandardInput.Close();
        }
    }

    public async Task<bool> ExitsWithinAsync(TimeSpan limit)
    {
        try
        {
            await _process.WaitForExitAsync(TestContext.Current.CancellationToken).WaitAsync(limit, TestContext.Current.CancellationToken);
            return true;
        }
        catch (TimeoutException)
        {
            return false;
        }
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            if (!_process.HasExited)
            {
                _process.Kill(entireProcessTree: true);
                await _process.WaitForExitAsync(CancellationToken.None);
            }
        }
        catch (InvalidOperationException)
        {
            // Already gone.
        }
        _process.Dispose();
    }

    private int NextId() => Interlocked.Increment(ref _lastId);

    private Task<JsonElement> Expect(int id)
    {
        var pending = new TaskCompletionSource<JsonElement>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pending[id] = pending;
        return pending.Task;
    }

    private void SendCall(int id, string tool, Dictionary<string, object?> arguments, string? progressToken)
    {
        if (progressToken is null)
        {
            Write(new { jsonrpc = "2.0", id, method = "tools/call", @params = new { name = tool, arguments } });
            return;
        }
        Write(new { jsonrpc = "2.0", id, method = "tools/call", @params = new { name = tool, arguments, _meta = new { progressToken } } });
    }

    private void Write<T>(T message)
    {
        lock (_stdin)
        {
            _process.StandardInput.WriteLine(JsonSerializer.Serialize(message));
            _process.StandardInput.Flush();
        }
    }

    private async Task ReadRepliesAsync()
    {
        while (await _process.StandardOutput.ReadLineAsync() is { } line)
        {
            var message = JsonDocument.Parse(line).RootElement;
            if (message.TryGetProperty("id", out var id) && id.ValueKind == JsonValueKind.Number
                && _pending.TryGetValue(id.GetInt32(), out var pending))
            {
                pending.TrySetResult(message.Clone());
            }
            else if (message.TryGetProperty("method", out var method) && method.GetString() == "notifications/progress")
            {
                _progress.Enqueue(message.Clone());
            }
        }
    }
}

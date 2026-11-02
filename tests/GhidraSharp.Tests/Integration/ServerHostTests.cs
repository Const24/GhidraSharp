using System.Collections.Concurrent;
using Const24.GhidraSharp.Mcp;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Console;
using ModelContextProtocol.Client;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>The default host watches the working directory and files failed calls in the event log (D92).</summary>
public sealed class ServerHostTests
{
#if DEBUG
    private const string Configuration = "Debug";
#else
    private const string Configuration = "Release";
#endif

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // The watcher comes in with a settings file's reload, and an environment source would bring the log filters back
    // through variables nobody documented, so the bar is no source that holds anything.
    [Fact]
    public void The_host_reads_no_settings_from_anywhere()
    {
        using var host = ServerHost.CreateBuilder().Build();

        var configuration = (IConfigurationRoot)host.Services.GetRequiredService<IConfiguration>();

        Assert.DoesNotContain(configuration.Providers, p => p is FileConfigurationProvider);
        Assert.Empty(configuration.AsEnumerable());
    }

    [Fact]
    public void The_console_is_the_only_log_provider()
    {
        using var host = ServerHost.CreateBuilder().Build();

        var provider = Assert.Single(host.Services.GetServices<ILoggerProvider>());
        Assert.IsType<ConsoleLoggerProvider>(provider);
    }

    [Fact]
    public void The_log_stays_at_information()
    {
        using var host = ServerHost.CreateBuilder().Build();

        var logger = host.Services.GetRequiredService<ILoggerFactory>().CreateLogger("any");

        Assert.True(logger.IsEnabled(LogLevel.Information));
        Assert.False(logger.IsEnabled(LogLevel.Debug));
    }

    // Program.cs is what runs, and it could stop going through ServerHost: only a real process shows which host it took.
    // Under the default builder this settings file silences every log line.
    [Fact]
    public async Task A_running_server_ignores_a_settings_file_in_its_working_directory()
    {
        var dll = RepoLayout.Root is { } root
            ? Path.Combine(root, "src", "GhidraSharp.Mcp", "bin", Configuration, "net10.0", "Const24.GhidraSharp.Mcp.dll")
            : null;
        Prerequisite.Require(File.Exists(dll), "needs the MCP server built in this checkout, which --artifacts-path moves");

        var work = Directory.CreateTempSubdirectory("ghs_host_").FullName;
        await File.WriteAllTextAsync(
            Path.Combine(work, "appsettings.json"), """{"Logging":{"LogLevel":{"Default":"None"}}}""", Ct);

        var lines = new ConcurrentQueue<string>();
        var logged = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var transport = new StdioClientTransport(new StdioClientTransportOptions
        {
            Command = "dotnet",
            Arguments = [dll!, "--data-dir", Path.Combine(work, "data")],
            WorkingDirectory = work,
            StandardErrorLines = line =>
            {
                lines.Enqueue(line);
                if (line.StartsWith("info: ", StringComparison.Ordinal))
                {
                    logged.TrySetResult();
                }
            },
        });

        await using var client = await McpClient.CreateAsync(transport, cancellationToken: Ct);
        await client.ListToolsAsync(cancellationToken: Ct);

        var waited = await Task.WhenAny(logged.Task, Task.Delay(TimeSpan.FromSeconds(20), Ct));
        Assert.True(waited == logged.Task, "no log line reached stderr:\n" + string.Join('\n', lines));
    }
}

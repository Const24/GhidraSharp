using System.Text.Json;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// The suite's temp folder: what its tests and the servers they start put there goes with it (D230), the launch folder of
/// a start that names none among them, and Ghidra's cache (D253).
/// </summary>
[Trait("Category", "Integration")]
[Collection(SerialCore.Name)]
public sealed class SuiteTempTests
{
    [Fact]
    public void A_temp_folder_a_test_makes_is_in_the_suites_home_and_a_process_it_starts_inherits_the_home()
    {
        var folder = Directory.CreateTempSubdirectory("ghs_suite_check_").FullName;
        Directory.Delete(folder);

        Assert.Equal(SuiteTemp.Home, Path.GetDirectoryName(folder));
        Assert.Equal(SuiteTemp.Home, Environment.GetEnvironmentVariable(OperatingSystem.IsWindows() ? "TMP" : "TMPDIR"));
    }

    [Fact]
    public void The_home_goes_with_everything_in_it_when_the_suite_ends()
    {
        var home = Directory.CreateTempSubdirectory("ghs_suite_home_").FullName;
        var file = Path.Combine(Directory.CreateDirectory(Path.Combine(home, "store", "project")).FullName, "marked.db");
        File.WriteAllText(file, "a file a server marked read-only");
        File.SetAttributes(file, FileAttributes.ReadOnly);

        new SuiteTemp(home).Dispose();

        Assert.False(Directory.Exists(home), home);
    }

    [Fact]
    public async Task A_run_of_the_suite_leaves_nothing_in_the_temp_folder_it_was_started_with()
    {
        // Its stores, and with Ghidra configured two servers on one store, with their JVMs' own folders.
        string[] tests = ["*.PersistStoreKeptTests.*", "*.HeldProjectTests.A_project_another_server_holds_is_refused_with_the_jvm_that_holds_it_named"];
        var temp = Directory.CreateTempSubdirectory("ghs_suite_run_").FullName;

        var (exit, output) = await CommandLine.RunAsync(
            "dotnet",
            [typeof(SuiteTemp).Assembly.Location, .. tests.SelectMany(test => new[] { "-method", test })],
            AppContext.BaseDirectory,
            withVariables: new Dictionary<string, string> { ["TMP"] = temp, ["TEMP"] = temp, ["TMPDIR"] = temp });

        Assert.True(exit == 0, output);
        var left = Directory.EnumerateFileSystemEntries(temp)
            .SelectMany(entry => (string[])[entry, .. Directory.Exists(entry) ? Directory.EnumerateFileSystemEntries(entry) : []])
            .Select(entry => Path.GetRelativePath(temp, entry))
            .ToList();
        Assert.True(left.Count == 0, $"the run left {string.Join(", ", left)}");
        Directory.Delete(temp);
    }

    // A start that names no launch folder took the user's own, so a run of the suite wrote jars and its JVMs' folders under
    // the user's local application data, and removed there what had aged (D253). The default is read first, so a revert
    // fails before it writes there.
    [Fact]
    public async Task A_start_that_names_no_launch_folder_runs_java_in_the_suites_home()
    {
        Assert.Equal(SuiteTemp.LaunchFolder, LaunchJar.DefaultFolder());
        var root = Directory.CreateTempSubdirectory("ghs_suite_launch_").FullName;
        var record = Path.Combine(root, "launch.txt");
        var options = new GhidraServerOptions
        {
            ServerDirectory = Written(Path.Combine(root, "ghidrasharp-server", "lib", "server.jar"), up: 2),
            GhidraInstallDir = Written(Path.Combine(root, "ghidra", "Ghidra", "Framework", "lib", "framework.jar"), up: 4),
            JavaExe = FakeJava.RecordingItsLaunch(record, 3),
        };

        var start = await Record.ExceptionAsync(() => GhidraServer.StartAsync(options, TestContext.Current.CancellationToken));

        Assert.Contains("exited with code 3", Assert.IsType<InvalidOperationException>(start).Message, StringComparison.Ordinal);
        Assert.Equal(SuiteTemp.LaunchFolder, Path.GetDirectoryName(FakeJava.ReadRecord(record)["CD"]));
        Assert.True(File.Exists(Path.Combine(SuiteTemp.LaunchFolder, GhidraServer.PlanLaunch(options).Jar!.FileName)));
    }

    // An MCP server a test starts is another process, which the override does not reach: it is given the suite's launch
    // folder, and its launch check, which makes sure of the jar there at its start, names it (D253).
    [Fact]
    public async Task An_MCP_server_a_test_starts_runs_java_in_the_suites_launch_folder()
    {
        var engine = TestEngine.Real();
        var dll = TestEngine.McpServer();
        var transport = new StdioClientTransport(new StdioClientTransportOptions
        {
            Command = "dotnet",
            Arguments = SuiteTemp.McpServerArguments(
                dll, "--data-dir", Directory.CreateTempSubdirectory("ghs_suite_mcp_").FullName, "--argfile", engine.ArgFile!, "--ghidra", engine.GhidraInstallDir!),
        });
        await using var client = await McpClient.CreateAsync(transport, cancellationToken: TestContext.Current.CancellationToken);

        var result = await client.CallToolAsync("server_info", new Dictionary<string, object?>(), cancellationToken: TestContext.Current.CancellationToken);

        var info = JsonSerializer.Deserialize<JsonElement>(Assert.Single(result.Content.OfType<TextContentBlock>()).Text);
        var launch = info.GetProperty("checks").EnumerateArray().Single(c => c.GetProperty("name").GetString() == "launch");
        Assert.Equal(
            $"java runs in a folder of each JVM's own in {SuiteTemp.LaunchFolder}, from --launch-dir, which holds the jar that carries its classpath",
            launch.GetProperty("detail").GetString());
    }

    // Ghidra keeps its cache of unpacked archives in LOCALAPPDATA on Windows, which it reads from the environment, and a run
    // of the suite rewrote the user's cache map there (D253). The variable is read first, so a revert fails before a JVM runs.
    // In a whole run another of the suite's JVMs may have written the map: this test run alone, and GhidraCacheFoldersTests on
    // homes of their own, hold that this JVM's cache is the home's.
    [Fact]
    public async Task A_JVM_the_suite_starts_keeps_Ghidra_s_cache_in_the_suites_home()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Ghidra reads its cache folder from LOCALAPPDATA on Windows alone");
        Assert.Equal(SuiteTemp.Home, Environment.GetEnvironmentVariable("LOCALAPPDATA"));

        await using (await ToolBench.OpenAsync(X86Image.FiveFunctions(), writable: false))
        {
        }

        Assert.True(File.Exists(GhidraCacheFoldersTests.CacheMap(SuiteTemp.Home)), $"no Ghidra cache in {SuiteTemp.Home}");
    }

    // An empty file at path, and the folder up levels above it.
    private static string Written(string path, int up)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, "");
        var folder = path;
        for (var i = 0; i < up; i++)
        {
            folder = Path.GetDirectoryName(folder)!;
        }
        return folder;
    }
}

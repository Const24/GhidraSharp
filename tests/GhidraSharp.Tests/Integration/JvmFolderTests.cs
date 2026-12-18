namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// Each JVM a start runs has a folder of its own in the launch folder (B69): its temp folder, where Ghidra keeps the cache
/// files its load wipes, and where it writes a crash report. Real JVMs, each on a launch folder of the test's own.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class JvmFolderTests
{
    private const string Sh2 = "SuperH:BE:32:SH-2";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // What a JVM keeps in its temp folder, its performance data among it, is in its own folder while it runs, and the
    // folder goes with the server's dispose, leaving the launch folder as the start found it.
    [Fact]
    public async Task A_running_JVM_keeps_its_temp_files_in_its_own_folder_which_goes_with_the_server()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "java takes its temp folder from TMP on Windows alone");
        var argFile = StubGate();
        using var stub = new EnvVarScope("GHIDRASHARP_ENGINE", "stub");
        var launch = Directory.CreateTempSubdirectory("ghs_jvm_folder_").FullName;
        var options = new GhidraServerOptions { ArgFile = argFile, LaunchDirectory = launch };
        string own;
        await using (var server = await GhidraServer.StartAsync(options, Ct))
        {
            own = server.OwnFolder!;
            Assert.Equal([own], Directory.EnumerateDirectories(launch));
            Assert.NotEmpty(Directory.EnumerateDirectories(own, "hsperfdata_*"));
        }

        Assert.False(Directory.Exists(own), $"{own} is still there");
        Assert.Equal([GhidraServer.PlanLaunch(options).Jar!.FileName], Directory.EnumerateFileSystemEntries(launch).Select(Path.GetFileName));
    }

    // Ghidra's load deletes every cache file of its own name in its temp folder, held open or not by whoever made it: a cache
    // file of one server's, in the temp folder every JVM of the user shared, went at the next server's start.
    [Fact]
    public async Task A_server_s_Ghidra_load_leaves_the_cache_files_in_another_server_s_temp_folder()
    {
        var (argFile, ghidra) = RealGate();
        var work = Directory.CreateTempSubdirectory("ghs_jvm_cache_").FullName;
        var options = new GhidraServerOptions { ArgFile = argFile, GhidraInstallDir = ghidra, LaunchDirectory = Path.Combine(work, "launch") };
        var image = Path.Combine(work, "image.bin");
        await File.WriteAllBytesAsync(image, new byte[64], Ct);
        var script = Path.Combine(work, "GhidraTemp.java");
        await File.WriteAllTextAsync(script, """
            import ghidra.app.script.GhidraScript;
            import ghidra.framework.Application;

            public class GhidraTemp extends GhidraScript {
                @Override protected void run() throws Exception {
                    println("temp=" + Application.getUserTempDirectory().getAbsolutePath());
                }
            }
            """, Ct);

        await using var first = await GhidraServer.StartAsync(options, Ct);
        await first.Client.CreateProjectAsync(image, Directory.CreateDirectory(Path.Combine(work, "first")).FullName, "prog", Sh2, ct: Ct);
        var output = (await first.Client.RunScriptAsync(script, ct: Ct)).Stdout;
        var temp = output[(output.IndexOf("temp=", StringComparison.Ordinal) + "temp=".Length)..].Split('\n')[0].Trim();
        // A cache file by Ghidra's prefix and extension that nothing holds open, which a load deletes wherever it finds one.
        var planted = Path.Combine(temp, "ghidra1.cache");
        await File.WriteAllBytesAsync(planted, [], Ct);

        await using var second = await GhidraServer.StartAsync(options, Ct);
        await second.Client.CreateProjectAsync(image, Directory.CreateDirectory(Path.Combine(work, "second")).FullName, "prog", Sh2, ct: Ct);

        Assert.True(File.Exists(planted), $"{planted}, in the first server's temp folder, went with the second server's load");
        Assert.Equal(first.OwnFolder, Path.GetDirectoryName(temp));
    }

    // A crash under a call: the JVM's report is in its own folder, the exception names it, and the server's dispose keeps it.
    [Fact]
    public async Task A_JVM_that_crashes_under_a_call_leaves_its_report_in_its_own_folder_named_and_kept()
    {
        var (argFile, ghidra) = RealGate();
        var work = Directory.CreateTempSubdirectory("ghs_jvm_crash_").FullName;
        var launch = Path.Combine(work, "launch");
        var image = Path.Combine(work, "image.bin");
        await File.WriteAllBytesAsync(image, new byte[64], Ct);
        var script = Path.Combine(work, "Crash.java");
        await File.WriteAllTextAsync(script, """
            import ghidra.app.script.GhidraScript;

            public class Crash extends GhidraScript {
                static class GhsCrashHere extends RuntimeException {
                }

                @Override protected void run() throws Exception {
                    throw new GhsCrashHere();
                }
            }
            """, Ct);
        var options = new GhidraServerOptions
        {
            ArgFile = argFile,
            GhidraInstallDir = ghidra,
            LaunchDirectory = launch,
            // A fatal error at the throw of that one exception: the JVM writes a crash report and dies, as on any crash.
            JvmArgs = ["-XX:+UnlockDiagnosticVMOptions", "-XX:AbortVMOnException=GhsCrashHere", "-XX:-CreateCoredumpOnCrash"],
        };

        GhidraServerDiedException died;
        await using (var server = await GhidraServer.StartAsync(options, Ct))
        {
            await server.Client.CreateProjectAsync(image, work, "prog", Sh2, ct: Ct);
            died = await Assert.ThrowsAsync<GhidraServerDiedException>(() => server.Client.RunScriptAsync(script, ct: Ct));
            Assert.Equal(server.OwnFolder, Path.GetDirectoryName(died.CrashReport));
        }

        Assert.Matches(@"^hs_err_pid\d+\.log$", Path.GetFileName(died.CrashReport));
        Assert.Contains($"Its crash report is kept at {died.CrashReport}.", died.Message, StringComparison.Ordinal);
        Assert.Contains("GhsCrashHere", await File.ReadAllTextAsync(died.CrashReport!, Ct), StringComparison.Ordinal);
        Assert.Empty(Directory.EnumerateFiles(launch, "hs_err_pid*"));
    }

    // A crash before the server listens: the start's failure names the report, in the JVM's own folder, which stays.
    [Fact]
    public async Task A_JVM_that_crashes_at_its_start_leaves_its_report_in_its_own_folder_named_by_the_start()
    {
        Prerequisite.Require(!string.IsNullOrEmpty(Environment.GetEnvironmentVariable("JAVA_HOME")), "set JAVA_HOME");
        var work = Directory.CreateTempSubdirectory("ghs_jvm_crash_start_").FullName;
        var launch = Path.Combine(work, "launch");
        var argFile = Path.Combine(work, "crash.args");
        await File.WriteAllTextAsync(argFile, "-cp missing.jar\nNoSuchMain\n", Ct);
        var options = new GhidraServerOptions
        {
            ArgFile = argFile,
            LaunchDirectory = launch,
            // The class java looks for first is the main class, which is not there: a fatal error at once.
            JvmArgs = ["-XX:+UnlockDiagnosticVMOptions", "-XX:AbortVMOnException=java.lang.ClassNotFoundException", "-XX:-CreateCoredumpOnCrash"],
        };

        var start = await Record.ExceptionAsync(() => GhidraServer.StartAsync(options, Ct));

        var message = Assert.IsType<InvalidOperationException>(start).Message;
        var report = Assert.Single(Directory.EnumerateFiles(launch, "hs_err_pid*.log", SearchOption.AllDirectories));
        Assert.Matches("^jvm-[0-9a-f]{16}$", Path.GetFileName(Path.GetDirectoryName(report)));
        Assert.Contains($"Its crash report is kept at {report}.", message, StringComparison.Ordinal);
    }

    private static string StubGate()
    {
        var argFile = RepoLayout.ArgFile;
        Prerequisite.Require(
            !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("JAVA_HOME")) && argFile is not null && File.Exists(argFile),
            "set JAVA_HOME and run `server/gradlew writeServerArgs`");
        return argFile!;
    }

    private static (string ArgFile, string Ghidra) RealGate()
    {
        var options = ToolBench.RealEngine();
        return (options.ArgFile!, options.GhidraInstallDir!);
    }
}

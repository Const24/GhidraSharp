namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// Each JVM a start runs has a folder of its own in the launch folder (B69): its temp folder, where Ghidra keeps the cache
/// files its load wipes, and where it writes a crash report. Real JVMs, each on a launch folder of the test's own.
/// </summary>
[Trait("Category", "Integration")]
[Collection(SerialCore.Name)]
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
            Assert.NotEmpty(Directory.EnumerateDirectories(Path.Combine(own, "tmp"), "hsperfdata_*"));
        }

        Assert.False(Directory.Exists(own), $"{own} is still there");
        Assert.Equal([GhidraServer.PlanLaunch(options).Jar!.FileName], Directory.EnumerateFileSystemEntries(launch).Select(Path.GetFileName));
    }

    // Java runs in the JVM's own folder, so a file an option names relatively is that JVM's, and the dispose that takes its
    // temp folder leaves the file, and the folder for it, to its reader: a start removes the folder once it is a week old.
    [Fact]
    public async Task A_file_a_JVM_option_names_relatively_is_in_the_JVM_s_own_folder_and_stays_after_the_dispose()
    {
        var argFile = StubGate();
        using var stub = new EnvVarScope("GHIDRASHARP_ENGINE", "stub");
        var launch = Directory.CreateTempSubdirectory("ghs_jvm_relative_").FullName;
        var options = new GhidraServerOptions { ArgFile = argFile, LaunchDirectory = launch, JvmArgs = ["-Xlog:gc:file=gc.log"] };
        string own;
        await using (var server = await GhidraServer.StartAsync(options, Ct))
        {
            own = server.OwnFolder!;
        }

        Assert.Equal(["gc.log"], Directory.EnumerateFileSystemEntries(own).Select(Path.GetFileName));
        Assert.Equal(
            new[] { GhidraServer.PlanLaunch(options).Jar!.FileName, Path.GetFileName(own) }.Order(StringComparer.Ordinal),
            Directory.EnumerateFileSystemEntries(launch).Select(Path.GetFileName).Order(StringComparer.Ordinal));
    }

    // Ghidra's load deletes every cache file of its own name in its temp folder, held open or not by whoever made it: a cache
    // file of one server's, in the temp folder every JVM of the user shared, went at the next server's start.
    [Fact]
    public async Task A_server_s_Ghidra_load_leaves_the_cache_files_in_another_server_s_temp_folder()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "java takes its temp folder from TMP on Windows alone");
        var (argFile, ghidra) = RealGate();
        var work = Directory.CreateTempSubdirectory("ghs_jvm_cache_").FullName;
        var options = new GhidraServerOptions { ArgFile = argFile, GhidraInstallDir = ghidra, LaunchDirectory = Path.Combine(work, "launch") };
        var image = Path.Combine(work, "image.bin");
        await File.WriteAllBytesAsync(image, new byte[64], Ct);

        var first = await GhidraServer.StartAsync(options, Ct);
        string temp, planted;
        await using (first)
        {
            await first.Client.CreateProjectAsync(image, Directory.CreateDirectory(Path.Combine(work, "first")).FullName, "prog", Sh2, ct: Ct);
            temp = await GhidraTempAsync(first, work);
            // A cache file by Ghidra's prefix and extension that nothing holds open, which a load deletes wherever it finds one.
            planted = Path.Combine(temp, "ghidra1.cache");
            await File.WriteAllBytesAsync(planted, [], Ct);

            await using var second = await GhidraServer.StartAsync(options, Ct);
            await second.Client.CreateProjectAsync(image, Directory.CreateDirectory(Path.Combine(work, "second")).FullName, "prog", Sh2, ct: Ct);

            Assert.True(File.Exists(planted), $"{planted}, in the first server's temp folder, went with the second server's load");
            Assert.Equal(Path.Combine(first.OwnFolder!, "tmp"), Path.GetDirectoryName(temp));
        }

        // Ghidra's load, an import and a script write nothing where java runs, so a dispose leaves no folder behind.
        Assert.Equal([GhidraServer.PlanLaunch(options).Jar!.FileName], Directory.EnumerateFileSystemEntries(options.LaunchDirectory!).Select(Path.GetFileName));
    }

    // The temp folder of a JVM under the longest launch folder a start takes is at the 259 characters java reads of TMP whole,
    // and what is made in it lies past the 260 that Windows calls a long path: Ghidra's own folder there, and the copy of a
    // script the server compiles. So real Ghidra loads, imports, compiles and runs one there.
    [Fact]
    public async Task Under_the_longest_launch_folder_a_start_takes_Ghidra_s_temp_folder_is_the_JVM_s_own()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "java takes its temp folder from TMP on Windows alone");
        var (argFile, ghidra) = RealGate();
        var work = Directory.CreateTempSubdirectory("ghs_jvm_longest_").FullName;
        var longest = JvmFolder.LongestLaunchFolder!.Value;
        var launch = Path.Combine(work, new string('p', longest - work.Length - "//launch".Length), "launch");
        Assert.Equal(longest, launch.Length);
        var options = new GhidraServerOptions { ArgFile = argFile, GhidraInstallDir = ghidra, LaunchDirectory = launch };
        var image = Path.Combine(work, "image.bin");
        await File.WriteAllBytesAsync(image, new byte[64], Ct);

        string own, temp;
        await using (var server = await GhidraServer.StartAsync(options, Ct))
        {
            own = server.OwnFolder!;
            await server.Client.CreateProjectAsync(image, Directory.CreateDirectory(Path.Combine(work, "project")).FullName, "prog", Sh2, ct: Ct);
            temp = await GhidraTempAsync(server, work);
        }

        Assert.Equal(Path.Combine(own, "tmp"), Path.GetDirectoryName(temp));
        Assert.Equal(259, Path.GetDirectoryName(temp)!.Length);
        Assert.Equal([GhidraServer.PlanLaunch(options).Jar!.FileName], Directory.EnumerateFileSystemEntries(launch).Select(Path.GetFileName));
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
        var server = await GhidraServer.StartAsync(options, Ct);
        await using (server)
        {
            await server.Client.CreateProjectAsync(image, work, "prog", Sh2, ct: Ct);
            died = await Assert.ThrowsAsync<GhidraServerDiedException>(() => server.Client.RunScriptAsync(script, ct: Ct));
            Assert.Equal(server.OwnFolder, Path.GetDirectoryName(died.CrashReport));
        }

        // The server names it too, after its dispose, which kept the folder for it.
        Assert.Equal(died.CrashReport, server.CrashReport);
        Assert.Matches(@"^hs_err_pid\d+\.log$", Path.GetFileName(died.CrashReport));
        Assert.Contains($"Its crash report is kept at {died.CrashReport}.", died.Message, StringComparison.Ordinal);
        Assert.Contains("GhsCrashHere", await File.ReadAllTextAsync(died.CrashReport!, Ct), StringComparison.Ordinal);
        Assert.Empty(Directory.EnumerateFiles(launch, "hs_err_pid*"));
    }

    // A crash before the server listens: the start's failure names the report, in the JVM's own folder, which stays.
    [Fact]
    public async Task A_JVM_that_crashes_at_its_start_leaves_its_report_in_its_own_folder_named_by_the_start()
    {
        TestEngine.Java();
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

    // The dump a crash writes on Windows, which no option moves, goes where java runs: by default on a Server edition, by
    // the option on any. It is in the JVM's own folder, beside its report, and not at the top of the launch folder.
    [Fact]
    public async Task A_JVM_that_crashes_with_a_dump_leaves_the_dump_in_its_own_folder()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "a crash writes a minidump where java runs on Windows alone");
        TestEngine.Java();
        var work = Directory.CreateTempSubdirectory("ghs_jvm_crash_dump_").FullName;
        var launch = Path.Combine(work, "launch");
        var argFile = Path.Combine(work, "crash.args");
        await File.WriteAllTextAsync(argFile, "-cp missing.jar\nNoSuchMain\n", Ct);
        var options = new GhidraServerOptions
        {
            ArgFile = argFile,
            LaunchDirectory = launch,
            // A small heap keeps the dump, which holds the process's whole memory, small.
            JvmMaxHeapMb = 64,
            JvmArgs = ["-XX:+UnlockDiagnosticVMOptions", "-XX:AbortVMOnException=java.lang.ClassNotFoundException", "-XX:+CreateCoredumpOnCrash"],
        };

        var start = await Record.ExceptionAsync(() => GhidraServer.StartAsync(options, Ct));

        Assert.IsType<InvalidOperationException>(start);
        var dump = Assert.Single(Directory.EnumerateFiles(launch, "*.mdmp", SearchOption.AllDirectories));
        Assert.Matches(@"^hs_err_pid\d+\.mdmp$", Path.GetFileName(dump));
        Assert.Matches("^jvm-[0-9a-f]{16}$", Path.GetFileName(Path.GetDirectoryName(dump)));
        Assert.Single(Directory.EnumerateFiles(Path.GetDirectoryName(dump)!, "hs_err_pid*.log"));
    }

    // The folder Ghidra keeps its temp files in, as a script on the server's open program reads it.
    private static async Task<string> GhidraTempAsync(GhidraServer server, string work)
    {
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
        var output = (await server.Client.RunScriptAsync(script, ct: Ct)).Stdout;
        return output[(output.IndexOf("temp=", StringComparison.Ordinal) + "temp=".Length)..].Split('\n')[0].Trim();
    }

    private static string StubGate() => TestEngine.Stub().ArgFile!;

    private static (string ArgFile, string Ghidra) RealGate()
    {
        var options = TestEngine.Real();
        return (options.ArgFile!, options.GhidraInstallDir!);
    }
}

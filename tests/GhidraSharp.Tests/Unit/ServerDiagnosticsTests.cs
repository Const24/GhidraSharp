using System.Globalization;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.RegularExpressions;
using Const24.GhidraSharp.Mcp;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>server_info's answers about a machine, on installs written here. Nothing in them runs.</summary>
[Collection(SerialCore.Name)]
public sealed class ServerDiagnosticsTests
{
    [Fact]
    public void A_good_setup_has_nothing_to_report()
    {
        var run = new Scene();

        Assert.All(run.Checks(), c => Assert.Equal(ServerDiagnostics.Ok, c.Status));
    }

    // Ghidra reads its version from the layout, so a stale argfile reports the new version while running the old
    // jars. A java whose files do not say its version is unknown: nothing here runs a process to read it, and a
    // working setup must not be told it is broken. A 32-bit java fails on the heap before Ghidra is reached.
    [Theory]
    [InlineData("argfile from another install", "argfile_ghidra", ServerDiagnostics.Failed)]
    [InlineData("JDK below the install's minimum", "jdk", ServerDiagnostics.Failed)]
    [InlineData("a 32-bit JDK by its release file", "jdk", ServerDiagnostics.Failed)]
    [InlineData("a 32-bit launcher with no runtime around it", "jdk", ServerDiagnostics.Failed)]
    [InlineData("--java naming nothing", "jdk", ServerDiagnostics.Failed)]
    [InlineData("a java whose files do not say its version", "jdk", ServerDiagnostics.Unknown)]
    [InlineData("no Ghidra in the install folder", "ghidra_install", ServerDiagnostics.Failed)]
    [InlineData("no decompiler for this platform", "decompiler", ServerDiagnostics.Failed)]
    [InlineData("a store that cannot be written", "store", ServerDiagnostics.Failed)]
    [InlineData("an argfile whose class directories hold no wire revision", "server_wire", ServerDiagnostics.Failed)]
    [InlineData("an argfile for a server of an older wire", "server_wire", ServerDiagnostics.Failed)]
    [InlineData("a server folder whose jars hold no wire revision", "server_wire", ServerDiagnostics.Failed)]
    public void A_broken_part_is_reported_by_its_own_check(string broken, string check, string status)
    {
        var run = broken switch
        {
            "argfile from another install" => new Scene { ArgFileInstall = "another-install" },
            "JDK below the install's minimum" => new Scene { JdkVersion = "21.0.5" },
            "a 32-bit JDK by its release file" => new Scene { JdkArch = "i586" },
            "a 32-bit launcher with no runtime around it" => new Scene { Launcher = true },
            "--java naming nothing" => new Scene { JavaMissing = true },
            "a java whose files do not say its version" => new Scene { JdkVersion = null },
            "no Ghidra in the install folder" => new Scene { WithGhidraFolder = false },
            "no decompiler for this platform" => new Scene { WithDecompiler = false },
            "an argfile whose class directories hold no wire revision" => new Scene { ServerWire = null },
            "an argfile for a server of an older wire" => new Scene { ServerWire = GhidraClient.WireRevision - 1 },
            "a server folder whose jars hold no wire revision" => new Scene { WithServerDir = true, ServerWire = null },
            _ => new Scene(),
        };
        if (broken == "a store that cannot be written")
        {
            run.BlockTheStore();
        }

        Assert.Equal(status, run.StatusOf(check));
    }

    [Fact]
    public void An_argfile_the_launch_passes_over_for_a_server_folder_is_not_judged()
    {
        var run = new Scene { ArgFileInstall = "another-install", WithServerDir = true };

        Assert.DoesNotContain(run.Checks(), c => c.Name == "argfile_ghidra");
        Assert.All(run.Checks(), c => Assert.Equal(ServerDiagnostics.Ok, c.Status));
    }

    // A 0.7.0 folder named by a flag wins over the server beside the dll without a word, so the check says what chose it.
    [Fact]
    public void A_server_refused_for_its_wire_is_named_with_what_chose_it_and_what_to_change()
    {
        var run = new Scene { WithServerDir = true, ServerWire = null };

        var wire = run.Checks().Single(c => c.Name == "server_wire");

        Assert.Contains($"{run.Options.ServerDir}, from --server-dir", wire.Detail, StringComparison.Ordinal);
        Assert.Contains("--server-dir", wire.Remedy, StringComparison.Ordinal);
    }

    // A build run from its output folder has no server beside its dll, and "leave it out for the one beside this dll"
    // would lead it to a start that finds none. Each remedy there names where this version's server is: with the installed
    // tool or a published copy, or built from source. No release has attached a server to download since 0.8.0.
    [Fact]
    public void With_no_server_beside_this_dll_each_remedy_names_the_tool_and_the_build_that_have_one_and_no_download()
    {
        Assert.False(Directory.Exists(Path.Combine(AppContext.BaseDirectory, "ghidrasharp-server")), "the test needs no server beside its dll");
        using var env = new EnvVarScope("GHIDRASHARP_SERVER_DIR", null);
        var old = new Scene { WithServerDir = true, ServerWire = null };
        var none = new Scene();

        var wire = old.Checks().Single(c => c.Name == "server_wire");
        var server = ServerDiagnostics.Run(none.Options with { ArgFile = null }, none.Environment).Single(c => c.Name == "server");
        var gone = ServerDiagnostics.Run(none.Options with { ServerDir = Path.Combine(none.Options.StoreDir, "no-server") }, none.Environment).Single(c => c.Name == "server");
        var start = ServerDiagnostics.ServerStarted(new GhidraServerOptions(), knownOlder: false);

        Assert.DoesNotContain("for the one beside this dll", wire.Remedy, StringComparison.Ordinal);
        Assert.Equal(ServerDiagnostics.Failed, server.Status);
        // In the order a failed start gives: the folder --server-dir would be pointed at first is the one that went away.
        var toolsFix = server.Remedy!.IndexOf("Install this version of the tool again", StringComparison.Ordinal);
        Assert.True(toolsFix >= 0 && toolsFix < server.Remedy.IndexOf("--server-dir", StringComparison.Ordinal), server.Remedy);
        Assert.Equal(ServerDiagnostics.Failed, gone.Status);
        Assert.All((string[])[wire.Remedy!, server.Remedy!, gone.Remedy!, start], text =>
        {
            Assert.Contains($"the installed Const24.GhidraSharp.Mcp {ServerInfoTools.Version} tool", text, StringComparison.Ordinal);
            Assert.Contains("'installDist'", text, StringComparison.Ordinal);
            Assert.DoesNotContain(".zip", text, StringComparison.Ordinal);
            Assert.DoesNotContain("releases", text, StringComparison.OrdinalIgnoreCase);
        });
    }

    // A flag that names a server no longer there is given already, so "pass --server-dir" says nothing: the remedy is
    // another value for it. No server is beside this dll here, so neither remedy offers leaving the flag out.
    [Theory]
    [InlineData(true, "Point --server-dir at the server of this version")]
    [InlineData(false, "Point --argfile at one that exists")]
    public void A_flag_naming_a_server_that_is_gone_is_told_what_to_point_it_at(bool serverDir, string remedy)
    {
        using var env = new EnvVarScope("GHIDRASHARP_SERVER_DIR", null);
        var run = new Scene();
        var nowhere = Path.Combine(run.Options.StoreDir, "gone");
        var options = serverDir ? run.Options with { ServerDir = nowhere } : run.Options with { ArgFile = nowhere };

        var server = ServerDiagnostics.Run(options, run.Environment).Single(c => c.Name == "server");
        var atAStart = ServerDiagnostics.NamedServerGone(options.ToServerOptions());

        Assert.Equal(ServerDiagnostics.Failed, server.Status);
        Assert.Contains($"{nowhere}, from {(serverDir ? "--server-dir" : "--argfile")}, does not exist.", server.Detail, StringComparison.Ordinal);
        Assert.Contains(remedy, server.Remedy, StringComparison.Ordinal);
        Assert.DoesNotContain("Pass --server-dir", server.Remedy, StringComparison.Ordinal);
        Assert.Equal($"{server.Detail} {server.Remedy}", atAStart);
        Assert.Null(ServerDiagnostics.NamedServerGone(run.Options.ToServerOptions()));
    }

    // The tool's own server sits under the user's profile, and java on Windows reads its command line through the ANSI
    // code page. The classpath is not on that line, so a profile name the code page lacks keeps no start from its jars.
    [Fact]
    public void A_server_under_a_folder_the_code_page_cannot_write_passes_the_command_line_check()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "only Windows hands java its command line through a code page");
        var run = new Scene { WithServerDir = true, ServerFolder = "\u5de5\u5177" };

        var line = run.Checks().Single(c => c.Name == "command_line");

        Assert.Equal(ServerDiagnostics.Ok, line.Status);
        Assert.Contains("not on the line", line.Detail, StringComparison.Ordinal);
        Assert.Null(ServerDiagnostics.CommandLineRefused(run.Options.ToServerOptions()));
    }

    // Java finds its own runtime from its path, through that code page: this one no launch can keep off the line.
    [Fact]
    public void A_java_under_a_folder_the_code_page_cannot_write_fails_the_command_line_check_which_says_what_to_point_at_another()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "only Windows hands java its command line through a code page");
        var run = new Scene { WithServerDir = true, JavaFolder = "\u5de5\u5177" };
        var good = new Scene { WithServerDir = true };

        var line = run.Checks().Single(c => c.Name == "command_line");
        var refused = ServerDiagnostics.CommandLineRefused(run.Options.ToServerOptions());

        Assert.Equal(ServerDiagnostics.Ok, good.StatusOf("command_line"));
        Assert.Null(ServerDiagnostics.CommandLineRefused(good.Options.ToServerOptions()));
        if (GhidraServer.MeasureCommandLine(run.Options.ToServerOptions()).CodePage == 65001)
        {
            // A machine set to UTF-8 writes every path, and java takes this one there.
            Assert.Equal(ServerDiagnostics.Ok, line.Status);
            return;
        }
        Assert.Equal(ServerDiagnostics.Failed, line.Status);
        Assert.Contains($"'{run.Java}'", line.Detail, StringComparison.Ordinal);
        Assert.Contains("ANSI code page", line.Detail, StringComparison.Ordinal);
        Assert.Contains("point --java or JAVA_HOME at it", line.Remedy, StringComparison.Ordinal);
        Assert.Equal(line.Remedy, refused);
    }

    // What an argfile leaves on the line is its options: one the code page cannot write need name no file, so the
    // remedy is first to change it.
    [Fact]
    public void An_option_in_the_argfile_that_the_code_page_cannot_write_fails_the_command_line_check_which_says_to_change_it()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "only Windows hands java its command line through a code page");
        const string option = "-Dprobe.name=\u5de5\u5177";
        var run = new Scene { ArgFileOptions = [option] };

        var line = run.Checks().Single(c => c.Name == "command_line");
        var refused = ServerDiagnostics.CommandLineRefused(run.Options.ToServerOptions());

        if (GhidraServer.MeasureCommandLine(run.Options.ToServerOptions()).CodePage == 65001)
        {
            // A machine set to UTF-8 writes every text, and java takes this one there.
            Assert.Equal(ServerDiagnostics.Ok, line.Status);
            return;
        }
        Assert.Equal(ServerDiagnostics.Failed, line.Status);
        Assert.StartsWith($"'{option}' is on java's command line, and this machine's ANSI code page (", line.Detail, StringComparison.Ordinal);
        Assert.EndsWith("so this is from the argfile: an option in it, or the argfile's own path where it names no classpath.", line.Detail, StringComparison.Ordinal);
        Assert.Equal(
            "Change that option to text the code page writes, such as plain ASCII; where what it cannot write is the name of a file, the " +
            "argfile's own among them, put that file under a folder whose name the code page writes. Or leave --argfile out where a server is beside this dll.",
            line.Remedy);
        Assert.Equal(line.Remedy, refused);
    }

    // The jars are off the line, so only an argfile's options can fill the 32,766 characters Windows takes.
    [Fact]
    public void An_argfile_whose_options_overfill_the_line_fails_the_command_line_check_which_says_to_give_fewer()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "only Windows limits the command line this way");
        var run = new Scene { ArgFileOptions = ["-Dfill=" + new string('a', 32766)] };

        var line = run.Checks().Single(c => c.Name == "command_line");

        Assert.Equal(ServerDiagnostics.Failed, line.Status);
        Assert.Matches("^[0-9]+ of the 32766 characters Windows takes: Windows would refuse to start java\\.", line.Detail);
        Assert.EndsWith("so what fills it is the argfile's options.", line.Detail, StringComparison.Ordinal);
        Assert.Equal("Give the argfile fewer options, or shorter ones.", line.Remedy);
        Assert.Equal(line.Remedy, ServerDiagnostics.CommandLineRefused(run.Options.ToServerOptions()));
    }

    // A start reads an argfile itself: as UTF-8, else through the ANSI code page as java read it, and a folder/* entry
    // as the jars of that folder. The checks read it the same way, or they fail a server that starts.
    [Theory]
    [InlineData("its server's jars named by a wildcard")]
    [InlineData("written in the ANSI code page")]
    public void An_argfile_a_start_takes_is_read_by_the_checks_as_the_start_reads_it(string form)
    {
        var ansi = form == "written in the ANSI code page";
        if (ansi)
        {
            Assert.SkipUnless(OperatingSystem.IsWindows(), "only Windows has an ANSI code page for java to read an argfile through");
        }
        // 0xE0 to 0xE4 alone are no UTF-8, and a letter in every single-byte code page of Windows.
        var run = ansi
            ? new Scene { ArgFileInAnsi = true, InstallFolder = Marshal.PtrToStringAnsi(Marshal.UnsafeAddrOfPinnedArrayElement((byte[])[0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0], 0))! }
            : new Scene { ServerJarsByWildcard = true };
        if (ansi && GhidraServer.MeasureCommandLine(run.Options.ToServerOptions()).CodePage == 65001)
        {
            // A machine set to UTF-8 has no other reading of a file than UTF-8.
            return;
        }

        var checks = run.Checks();

        Assert.All(checks, c => Assert.True(c.Status == ServerDiagnostics.Ok, $"{c.Name}: {c.Detail}"));
        Assert.Contains(checks, c => c.Name == "server_wire");
        Assert.Equal($"The argfile and the install are both {run.Options.GhidraInstallDir}", checks.Single(c => c.Name == "argfile_ghidra").Detail);
    }

    // 0.7 wrote nothing at a start. Now a start keeps a jar in a folder of its own, and runs java in a folder of the JVM's
    // own there, and a launch folder that cannot be written failed every open while every check read ok.
    [Fact]
    public void A_launch_folder_that_cannot_be_written_fails_the_launch_check_which_names_the_flag_that_moves_it()
    {
        var run = new Scene();
        var good = new Scene();
        run.BlockTheLaunchFolder();

        var launch = run.Checks().Single(c => c.Name == "launch");
        var ok = good.Checks().Single(c => c.Name == "launch");

        Assert.Equal(ServerDiagnostics.Ok, ok.Status);
        Assert.Equal($"java runs in a folder of each JVM's own in {good.Options.LaunchDir}, from --launch-dir, which holds the jar that carries its classpath", ok.Detail);
        Assert.Equal((false, null), ServerDiagnostics.StartRefused(good.Options.ToServerOptions()));
        Assert.Equal(ServerDiagnostics.Failed, launch.Status);
        Assert.StartsWith(
            $"A start keeps the jar that carries the classpath in {run.Options.LaunchDir}, from --launch-dir, and runs java in a folder of the JVM's own there, " +
            "and cannot: the jar", launch.Detail, StringComparison.Ordinal);
        Assert.Contains("could not be written", launch.Detail, StringComparison.Ordinal);
        Assert.StartsWith("Point --launch-dir at a folder this user can write and no other user can", launch.Remedy, StringComparison.Ordinal);
        Assert.Equal((true, launch.Remedy), ServerDiagnostics.StartRefused(run.Options.ToServerOptions()));
    }

    // A check that kept a limit of its own read ok over a launch folder a start had stopped taking, or under one it had stopped
    // using. So the check's verdict, the words for it and the length its remedy names are each held to a start's.
    [Theory]
    [InlineData(234, true)]
    [InlineData(235, false)]
    public async Task The_launch_check_fails_a_launch_folder_past_the_length_a_start_takes(int launchLength, bool taken)
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "only Windows limits the launch folder's path");
        var run = new Scene { LaunchLength = launchLength };
        var launchDir = run.Options.LaunchDir!;
        Assert.Equal(launchLength, launchDir.Length);

        var check = run.Checks().Single(c => c.Name == "launch");
        var start = await StartAsync(run);

        if (taken)
        {
            Assert.Contains("exited with code 3", Assert.IsType<InvalidOperationException>(start).Message, StringComparison.Ordinal);
            Assert.Equal(ServerDiagnostics.Ok, check.Status);
            Assert.Equal(RunsInItsOwnFolder(launchDir), check.Detail);
            return;
        }
        AssertFailedAsTheStart(check, start, launchDir);
        var problem = $"cannot: its path is {launchLength} characters, and on Windows a start takes one of at most 234: a JVM's temp folder in it is " +
            "25 characters longer, and java reads that path whole only up to 259.";
        Assert.EndsWith(problem, check.Detail, StringComparison.Ordinal);
        var refusal = Assert.IsType<IOException>(start).Message;
        Assert.Contains(problem, refusal, StringComparison.Ordinal);
        Assert.Equal("234", LengthNamed(refusal));
        Assert.Equal("234", LengthNamed(check.Remedy!));

        static string LengthNamed(string text) => Regex.Match(text, "with a path of at most ([0-9]+) characters").Groups[1].Value;
    }

    // A launch folder that holds the jar and takes no new folder failed no check while java ran in it with no folder of its own,
    // and the tool made a folder there itself to know. The client's call makes a JVM's folder as a start does and removes it: the
    // check fails where the start does, passes where it passes, and leaves nothing in the folder but the jar.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [SupportedOSPlatform("windows")]
    public async Task The_launch_check_fails_a_launch_folder_that_takes_no_new_folder_as_a_start_does(bool takesNoFolder)
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "the folder that holds the jar and takes no folder is made by an access rule");
        var run = new Scene();
        var launchDir = run.Options.LaunchDir!;
        var jar = GhidraServer.PlanLaunch(run.Options.ToServerOptions()).Jar!.FileName;
        Assert.Null(GhidraServer.PrepareLaunchFolder(run.Options.ToServerOptions())!.Problem);
        var launch = new DirectoryInfo(launchDir);
        var noFolders = new FileSystemAccessRule(WindowsIdentity.GetCurrent().User!, FileSystemRights.CreateDirectories, AccessControlType.Deny);
        var rules = launch.GetAccessControl();
        if (takesNoFolder)
        {
            rules.AddAccessRule(noFolders);
            launch.SetAccessControl(rules);
        }
        ServerDiagnostics.Check check;
        Exception? start;
        try
        {
            check = run.Checks().Single(c => c.Name == "launch");
            Assert.Equal([jar], launch.EnumerateFileSystemInfos().Select(entry => entry.Name));
            start = await StartAsync(run);
        }
        finally
        {
            if (takesNoFolder)
            {
                rules.RemoveAccessRule(noFolders);
                launch.SetAccessControl(rules);
            }
        }

        if (takesNoFolder)
        {
            AssertFailedAsTheStart(check, start, launchDir);
            Assert.Contains("cannot: it takes no new folder, and each JVM runs in a folder of its own there. ", check.Detail, StringComparison.Ordinal);
        }
        else
        {
            Assert.Contains("exited with code 3", Assert.IsType<InvalidOperationException>(start).Message, StringComparison.Ordinal);
            Assert.Equal(ServerDiagnostics.Ok, check.Status);
            Assert.Equal(RunsInItsOwnFolder(launchDir), check.Detail);
        }
        Assert.Equal([jar], launch.EnumerateFileSystemInfos().Select(entry => entry.Name));
    }

    // A start of the scene's options, on a java that exits with 3 where the start runs it.
    private static ValueTask<Exception?> StartAsync(Scene run) =>
        Record.ExceptionAsync(() => GhidraServer.StartAsync(
            (run.Options with { JavaExe = FakeJava.ExitingWith(3) }).ToServerOptions(), TestContext.Current.CancellationToken));

    private static string RunsInItsOwnFolder(string launchDir) =>
        $"java runs in a folder of each JVM's own in {launchDir}, from --launch-dir, which holds the jar that carries its classpath";

    // The check failed, on the folder and with the flag that moves it, over a start that was refused on the folder before java ran.
    private static void AssertFailedAsTheStart(ServerDiagnostics.Check check, Exception? start, string launchDir)
    {
        var refusal = Assert.IsType<IOException>(start).Message;
        Assert.Contains($"'{launchDir}', from GhidraServerOptions.LaunchDirectory. It cannot: ", refusal, StringComparison.Ordinal);
        Assert.Equal(ServerDiagnostics.Failed, check.Status);
        Assert.StartsWith(
            $"A start keeps the jar that carries the classpath in {launchDir}, from --launch-dir, and runs java in a folder of the JVM's own there, " +
            "and cannot: ", check.Detail, StringComparison.Ordinal);
        Assert.StartsWith("Point --launch-dir at a folder this user can write and no other user can", check.Remedy, StringComparison.Ordinal);
    }

    // The client refuses a path Ghidra cannot work from in words that name the path and where to move it: the check
    // passes them on, and the command line of a launch that is refused is not measured.
    [Fact]
    public void A_server_under_a_path_a_start_refuses_fails_the_launch_check_in_the_clients_words()
    {
        var run = new Scene { WithServerDir = true, ServerFolder = $"semi{Path.PathSeparator}colon" };

        var checks = run.Checks();

        var launch = checks.Single(c => c.Name == "launch");
        Assert.Equal(ServerDiagnostics.Failed, launch.Status);
        Assert.StartsWith($"A start is refused before java runs. The classpath entry '{Path.Combine(run.Options.ServerDir!, "lib", "GhidraSharpServer.jar")}' holds '{Path.PathSeparator}'", launch.Detail, StringComparison.Ordinal);
        Assert.Null(launch.Remedy);
        Assert.Equal((true, null), ServerDiagnostics.StartRefused(run.Options.ToServerOptions()));
        if (OperatingSystem.IsWindows())
        {
            var line = checks.Single(c => c.Name == "command_line");
            Assert.Equal(ServerDiagnostics.Unknown, line.Status);
            Assert.EndsWith("or a start refuses its path, as the launch check says.", line.Detail, StringComparison.Ordinal);
        }
    }

    // Windows runs no program whose path is 260 characters or more, and decompile.exe is 55 below the install: the file
    // is there, Ghidra says it is not found, and no program opens. At 259 it runs.
    [Theory]
    [InlineData(204, ServerDiagnostics.Ok)]
    [InlineData(205, ServerDiagnostics.Failed)]
    public void A_decompiler_at_a_path_too_long_for_Windows_to_run_fails_its_check_and_the_launch(int installLength, string status)
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "only Windows limits the path of a program it starts");
        var run = new Scene { InstallLength = installLength };

        var checks = run.Checks();

        var decompiler = checks.Single(c => c.Name == "decompiler");
        var launch = checks.Single(c => c.Name == "launch");
        Assert.Equal(installLength, run.Options.GhidraInstallDir!.Length);
        Assert.Equal((status, status), (decompiler.Status, launch.Status));
        if (status == ServerDiagnostics.Failed)
        {
            Assert.EndsWith(
                "decompile.exe is 260 characters, and Windows starts no program whose path is longer than 259: Ghidra would say the " +
                "decompiler is not found, and no program would open.", decompiler.Detail, StringComparison.Ordinal);
            Assert.Equal("Point --ghidra or GHIDRA_INSTALL_DIR at an install under a path of at most 204 characters.", decompiler.Remedy);
            Assert.EndsWith("Use an install under a path of at most 204 characters.", launch.Detail, StringComparison.Ordinal);
        }
    }

    // An open that fails on the folder java runs in ran no server, so it names none: it ends with the flag to change.
    [Fact]
    public async Task A_start_refused_for_its_launch_folder_in_a_session_ends_with_the_flag_and_names_no_server()
    {
        var run = new Scene();
        run.BlockTheLaunchFolder();
        var options = run.Options;
        await using var sessions = Integration.ToolBench.NewSessions(
            options.ToServerOptions(), new PersistStore(options.StoreDir), new MarkupJournal(options.JournalDir), maxOpen: 1, resolver: new DirectoryProgramResolver(options.StoreDir), environment: _ => null);

        var failed = await Assert.ThrowsAsync<McpException>(() => sessions.LanguagesAsync(TestContext.Current.CancellationToken));

        Assert.IsType<IOException>(failed.InnerException);
        Assert.Contains("in GhidraServerOptions.LaunchDirectory.\nPoint --launch-dir at a folder this user can write", failed.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("The server it started is", failed.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void The_report_at_start_names_the_server_that_won_what_it_passed_over_and_what_is_broken()
    {
        var run = new Scene { JdkVersion = "21.0.5" };
        var passedOver = Directory.CreateTempSubdirectory("ghs_passed_over_").FullName;
        Directory.CreateDirectory(Path.Combine(passedOver, "lib"));
        using var env = new EnvVarScope("GHIDRASHARP_SERVER_DIR", passedOver);

        var report = string.Join('\n', ServerDiagnostics.StartupReport(run.Options, run.Environment));

        Assert.Contains(run.Options.ArgFile!, report, StringComparison.Ordinal);
        Assert.Contains(passedOver, report, StringComparison.Ordinal);
        Assert.Contains("jdk", report, StringComparison.Ordinal);
    }

    [Fact]
    public void The_jdk_check_names_the_java_a_start_runs_what_chose_it_and_its_version()
    {
        var run = new Scene { JdkArch = "x86_64" };

        var jdk = run.Checks().Single(c => c.Name == "jdk");

        Assert.Equal($"java 25.0.1, x64, at {run.Java}, from --java", jdk.Detail);
    }

    // Seen live: server_info called a java "x86" that the failed start, a line further on, called "32-bit x86".
    [Fact]
    public void The_jdk_check_spells_an_architecture_as_a_failed_start_does()
    {
        var run = new Scene { Launcher = true };
        var java = GhidraServer.LocateJava(run.Options.ToServerOptions());

        var jdk = run.Checks().Single(c => c.Name == "jdk");

        Assert.Contains($", {GhidraServer.ArchitectureText(java.Architecture)},", jdk.Detail, StringComparison.Ordinal);
    }

    // A client that passes on part of the environment leaves GHIDRA_INSTALL_DIR out on a machine that has it, so
    // "set GHIDRA_INSTALL_DIR" alone sends the user to a variable they already set.
    [Fact]
    public void With_no_install_named_the_remedy_points_at_the_entry_of_this_server()
    {
        var run = new Scene();

        var install = ServerDiagnostics.Run(run.Options with { GhidraInstallDir = null }, run.Environment)
            .Single(c => c.Name == "ghidra_install");

        Assert.Equal(ServerDiagnostics.Failed, install.Status);
        Assert.Contains("--ghidra", install.Remedy, StringComparison.Ordinal);
        Assert.Contains("in the env of this server's entry", install.Remedy, StringComparison.Ordinal);
    }

    // A client that starts a stdio server with only part of the user's environment leaves both out.
    [Fact]
    public void A_start_hint_names_what_neither_a_flag_nor_the_environment_gives()
    {
        static string? Hint(GhidraServerOptions server, string? javaHome = null) =>
            ServerDiagnostics.StartHint(server, name => name == "JAVA_HOME" ? javaHome : null);

        var neither = Hint(new GhidraServerOptions());
        var javaByFlag = Hint(new GhidraServerOptions { JavaExe = "java" });
        var both = Hint(new GhidraServerOptions { GhidraInstallDir = "install" }, javaHome: "home");

        Assert.Contains("no JAVA_HOME and GHIDRA_INSTALL_DIR", neither, StringComparison.Ordinal);
        Assert.Contains("--java <java executable> and --ghidra <install>", neither, StringComparison.Ordinal);
        Assert.DoesNotContain("JAVA_HOME", javaByFlag, StringComparison.Ordinal);
        Assert.Null(both);
    }

    [Fact]
    public async Task A_start_that_fails_in_a_session_says_what_the_environment_lacks()
    {
        var root = Directory.CreateTempSubdirectory("ghs_start_hint_").FullName;
        var argFile = Path.Combine(root, "server.args");
        File.WriteAllText(argFile, "-cp\nnothing\nsome.Main\n");
        var options = new McpOptions
        {
            StoreDir = Path.Combine(root, "store"),
            JournalDir = Path.Combine(root, "journal"),
            LaunchDir = Path.Combine(root, "launch"),
            ArgFile = argFile,
            JavaExe = FakeJava.ExitingWith(3),
        };
        await using var sessions = Integration.ToolBench.NewSessions(
            options.ToServerOptions(), new PersistStore(options.StoreDir), new MarkupJournal(options.JournalDir), maxOpen: 1, resolver: new DirectoryProgramResolver(root), environment: _ => null);

        var failed = await Assert.ThrowsAsync<McpException>(() => sessions.LanguagesAsync(TestContext.Current.CancellationToken));

        Assert.Contains($"It ran {options.JavaExe}", failed.Message, StringComparison.Ordinal);
        Assert.Contains("This server's environment has no GHIDRA_INSTALL_DIR.", failed.Message, StringComparison.Ordinal);
    }

    // The client's refusal of a folder with no lib speaks of its package and of an option, and a host's entry has a flag.
    [Fact]
    public async Task A_start_on_a_server_folder_that_is_gone_says_which_flag_named_it_and_what_to_point_it_at()
    {
        using var env = new EnvVarScope("GHIDRASHARP_SERVER_DIR", null);
        var root = Directory.CreateTempSubdirectory("ghs_gone_server_").FullName;
        var options = new McpOptions
        {
            StoreDir = Path.Combine(root, "store"),
            JournalDir = Path.Combine(root, "journal"),
            LaunchDir = Path.Combine(root, "launch"),
            ServerDir = Path.Combine(root, "old-unzipped", "ghidrasharp-server"),
            JavaExe = FakeJava.ExitingWith(3),
        };
        await using var sessions = Integration.ToolBench.NewSessions(
            options.ToServerOptions(), new PersistStore(options.StoreDir), new MarkupJournal(options.JournalDir), maxOpen: 1, resolver: new DirectoryProgramResolver(root), environment: _ => null);

        var failed = await Assert.ThrowsAsync<McpException>(() => sessions.LanguagesAsync(TestContext.Current.CancellationToken));

        Assert.Contains($"{options.ServerDir}, from --server-dir, does not exist.", failed.Message, StringComparison.Ordinal);
        Assert.Contains("Point --server-dir at", failed.Message, StringComparison.Ordinal);
    }

    // The folder beside an installed tool's dll goes with an update or an uninstall of the tool, under a server that is
    // running. Its user has a tool to install again, and no package to add and no option to set.
    [Fact]
    public async Task A_start_that_finds_no_server_gives_the_tool_users_fix_before_the_library_users()
    {
        var beside = Path.Combine(AppContext.BaseDirectory, "ghidrasharp-server");
        Assert.False(Directory.Exists(beside), "the test needs no server beside its dll");
        using var env = new EnvVarScope("GHIDRASHARP_SERVER_DIR", null);
        var root = Directory.CreateTempSubdirectory("ghs_no_server_").FullName;
        var options = new McpOptions
        {
            StoreDir = Path.Combine(root, "store"),
            JournalDir = Path.Combine(root, "journal"),
            JavaExe = FakeJava.ExitingWith(3),
        };
        await using var sessions = Integration.ToolBench.NewSessions(
            options.ToServerOptions(), new PersistStore(options.StoreDir), new MarkupJournal(options.JournalDir), maxOpen: 1, resolver: new DirectoryProgramResolver(root), environment: _ => null);

        var failed = await Assert.ThrowsAsync<McpException>(() => sessions.LanguagesAsync(TestContext.Current.CancellationToken));

        int At(string text) => failed.Message.IndexOf(text, StringComparison.Ordinal);
        Assert.Equal(0, At($"This tool has no Java server to start: {beside} holds none"));
        Assert.True(At("Install this version of the tool again") > 0, failed.Message);
        Assert.True(At("Or point --server-dir at") > At("Install this version of the tool again"), failed.Message);
        // The client's own words, for a program built on the library, come last and are marked as that.
        Assert.True(At("For a program built on the client library instead: No GhidraSharpServer found.") > At("Or point --server-dir at"), failed.Message);
        Assert.True(At("Const24.GhidraSharp.Server package") > At("For a program built on the client library instead"), failed.Message);
    }

    [Fact]
    public void A_start_that_finds_no_server_names_a_variable_that_points_at_no_server()
    {
        var empty = Directory.CreateTempSubdirectory("ghs_no_lib_").FullName;
        using var env = new EnvVarScope("GHIDRASHARP_SERVER_DIR", empty);

        var start = ServerDiagnostics.ServerStarted(new GhidraServerOptions(), knownOlder: false);

        Assert.Contains($"GHIDRASHARP_SERVER_DIR names {empty}, which holds no lib folder", start, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_snapshot_whose_start_fails_says_what_the_environment_lacks()
    {
        // The copy's JVM started past the hint every other start gives.
        var root = Directory.CreateTempSubdirectory("ghs_snapshot_hint_").FullName;
        var argFile = Path.Combine(root, "server.args");
        File.WriteAllText(argFile, "-cp\nnothing\nsome.Main\n");
        var options = new McpOptions
        {
            StoreDir = Path.Combine(root, "store"),
            JournalDir = Path.Combine(root, "journal"),
            LaunchDir = Path.Combine(root, "launch"),
            ArgFile = argFile,
            JavaExe = FakeJava.ExitingWith(3),
        };
        var image = Path.Combine(root, "image.bin");
        File.WriteAllBytes(image, [0x90, 0xC3]);
        var store = new PersistStore(options.StoreDir);
        var entry = store.DirectoryFor(PersistStore.Sha256OfFile(image));
        Directory.CreateDirectory(Path.Combine(entry, PersistStore.ProjectName + ".rep"));
        File.WriteAllText(Path.Combine(entry, PersistStore.ProjectName + ".gpr"), "");
        File.WriteAllText(Path.Combine(entry, ".program"), "image.bin");
        await using var sessions = Integration.ToolBench.NewSessions(
            options.ToServerOptions(), store, new MarkupJournal(options.JournalDir), maxOpen: 1, resolver: new DirectoryProgramResolver(root), environment: _ => null);

        var failed = await Assert.ThrowsAsync<McpException>(
            () => sessions.OpenSnapshotAsync(image, ct: TestContext.Current.CancellationToken));

        Assert.Contains($"It ran {options.JavaExe}", failed.Message, StringComparison.Ordinal);
        Assert.Contains("This server's environment has no GHIDRA_INSTALL_DIR.", failed.Message, StringComparison.Ordinal);
    }

    private sealed class Scene
    {
        private readonly string _root = Directory.CreateTempSubdirectory("ghs_doctor_").FullName;
        private string? _blockedStore;
        private string? _blockedLaunch;

        public string ArgFileInstall { get; init; } = "install";

        public string? JdkVersion { get; init; } = "25.0.1";

        public string? JdkArch { get; init; }

        public bool Launcher { get; init; }

        public bool JavaMissing { get; init; }

        // The java goes in through --java: a check that read this process's JAVA_HOME or PATH would judge the machine.
        public string Java => JavaMissing
            ? Path.Combine(_root, "nowhere", FakeJava.FileName)
            : Launcher
                ? FakeJava.Launcher(Path.Combine(_root, "launchers"), 0x014C)
                : FakeJava.Runtime(Path.Combine(_root, JavaFolder, "jdk"), JdkVersion, JdkArch);

        public bool WithGhidraFolder { get; init; } = true;

        public bool WithDecompiler { get; init; } = true;

        public bool WithServerDir { get; init; }

        /// <summary>The folder the server folder is in, under the scene's root.</summary>
        public string ServerFolder { get; init; } = "";

        /// <summary>The folder the java's runtime is in, under the scene's root.</summary>
        public string JavaFolder { get; init; } = "";

        /// <summary>The number in the server's <c>wire-revision</c>, or <c>null</c> for a server from before it had one.</summary>
        public int? ServerWire { get; init; } = GhidraClient.WireRevision;

        /// <summary>The folder the install is in, under the scene's root.</summary>
        public string InstallFolder { get; init; } = "";

        /// <summary>How long the install's path is to be, or <c>null</c> for one just under the root.</summary>
        public int? InstallLength { get; init; }

        /// <summary>JVM options the argfile holds before its classpath.</summary>
        public string[] ArgFileOptions { get; init; } = [];

        /// <summary>The argfile is written through the ANSI code page, as one made by hand for java itself.</summary>
        public bool ArgFileInAnsi { get; init; }

        /// <summary>The argfile names the server by <c>folder/*</c>, the jars of a folder, and not by its class directories.</summary>
        public bool ServerJarsByWildcard { get; init; }

        /// <summary>How long the launch folder's path is to be, or <c>null</c> for one just under the root.</summary>
        public int? LaunchLength { get; init; }

        private string Launch => LaunchLength is { } length
            ? Path.Combine(_root, new string('l', length - _root.Length - "//launch".Length), "launch")
            : Path.Combine(_root, "launch");

        private string Install => InstallLength is { } length
            ? Path.Combine(_root, new string('i', length - _root.Length - "//install".Length), "install")
            : Path.Combine(_root, InstallFolder, "install");

        public McpOptions Options
        {
            get
            {
                Directory.CreateDirectory(Install);
                if (WithGhidraFolder)
                {
                    Write(Path.Combine(Install, "Ghidra", "application.properties"), "application.version=99.1\napplication.java.min=25\napplication.java.max=\n");
                    var platform = OperatingSystem.IsWindows() ? "win_x86_64" : OperatingSystem.IsLinux() ? "linux_x86_64" : "mac_arm_64";
                    if (WithDecompiler)
                    {
                        Write(Path.Combine(Install, "Ghidra", "Features", "Decompiler", "os", platform, OperatingSystem.IsWindows() ? "decompile.exe" : "decompile"), "");
                    }
                }
                var argFile = Path.Combine(_root, "server.args");
                var jar = Path.Combine(ArgFileInstall == "install" ? Install : Path.Combine(_root, ArgFileInstall), "Ghidra", "Framework", "Generic", "lib", "Generic.jar");
                // As 'writeServerArgs' writes it: the server's class and resource directories among Ghidra's jars, each
                // with forward slashes, since a backslash inside an argfile's quotes escapes what follows it.
                var resources = Path.Combine(_root, InstallFolder, "server-build", "resources", "main");
                var jars = Path.Combine(_root, "server-jars");
                var classPath = $"{jar}{Path.PathSeparator}{(ServerJarsByWildcard ? Path.Combine(jars, "*") : resources)}".Replace('\\', '/');
                var text = string.Concat(ArgFileOptions.Select(option => option + "\n")) + $"-cp\n\"{classPath}\"\nsome.Main\n";
                if (ArgFileInAnsi)
                {
                    var bytes = Marshal.StringToHGlobalAnsi(text);
                    try
                    {
                        var written = new byte[text.Length];
                        Marshal.Copy(bytes, written, 0, written.Length);
                        File.WriteAllBytes(argFile, written);
                    }
                    finally
                    {
                        Marshal.FreeHGlobal(bytes);
                    }
                }
                else
                {
                    File.WriteAllText(argFile, text);
                }
                var wire = ServerWire?.ToString(CultureInfo.InvariantCulture);
                if (wire is not null && !ServerJarsByWildcard)
                {
                    Write(Path.Combine(resources, ServerDiagnostics.WireRevisionResource), wire + "\n");
                }
                if (ServerJarsByWildcard && !File.Exists(Path.Combine(jars, "GhidraSharpServer.jar")))
                {
                    Directory.CreateDirectory(jars);
                    using var packed = ZipFile.Open(Path.Combine(jars, "GhidraSharpServer.jar"), ZipArchiveMode.Create);
                    using var entry = new StreamWriter(packed.CreateEntry(ServerDiagnostics.WireRevisionResource).Open());
                    entry.Write(wire + "\n");
                }
                var serverDir = Path.Combine(_root, ServerFolder, "server");
                var serverJar = Path.Combine(serverDir, "lib", "GhidraSharpServer.jar");
                if (WithServerDir && !File.Exists(serverJar))
                {
                    Directory.CreateDirectory(Path.Combine(serverDir, "lib"));
                    using var packed = ZipFile.Open(serverJar, ZipArchiveMode.Create);
                    using var entry = new StreamWriter(packed.CreateEntry(wire is null ? "META-INF/MANIFEST.MF" : ServerDiagnostics.WireRevisionResource).Open());
                    entry.Write(wire + "\n");
                }
                return new McpOptions
                {
                    StoreDir = _blockedStore ?? Path.Combine(_root, "store"),
                    JournalDir = Path.Combine(_root, "journal"),
                    ArgFile = argFile,
                    LaunchDir = _blockedLaunch ?? Launch,
                    ServerDir = WithServerDir ? serverDir : null,
                    GhidraInstallDir = Install,
                    JavaExe = Java,
                };
            }
        }

        public string? Environment(string name) => null;

        public void BlockTheStore()
        {
            var file = Path.Combine(_root, "a-file");
            File.WriteAllText(file, "");
            _blockedStore = Path.Combine(file, "store");
        }

        public void BlockTheLaunchFolder()
        {
            var file = Path.Combine(_root, "another-file");
            File.WriteAllText(file, "");
            _blockedLaunch = Path.Combine(file, "launch");
        }

        public IReadOnlyList<ServerDiagnostics.Check> Checks() => ServerDiagnostics.Run(Options, Environment);

        public string StatusOf(string check) => Checks().Single(c => c.Name == check).Status;

        private static void Write(string path, string text)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, text);
        }
    }
}

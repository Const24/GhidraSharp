namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>
/// What a launch asks of its command line before java gets it. Java on Windows reads the line, and finds its own
/// runtime, through the ANSI code page, and Windows takes 32,767 characters: the classpath is kept off the line, and a
/// start that still runs into either says what to change.
/// </summary>
public sealed class ServerCommandLineTests
{
    private const string Java = @"C:\j\java.exe";

    // Two characters no single-byte code page has.
    private const string OutsideEveryAnsiCodePage = "\u5de5\u5177";

    // The line as System.Diagnostics.Process writes it from an argument list, which is what the limit counts.
    [Theory]
    [InlineData(@"""C:\j\java.exe"" -Xmx1m -cp C:\s\a.jar;C:\g\b.jar Main", @"-Xmx1m|-cp|C:\s\a.jar;C:\g\b.jar|Main")]
    [InlineData(@"""C:\j\java.exe"" -cp ""C:\my server\a.jar"" Main", @"-cp|C:\my server\a.jar|Main")]
    [InlineData(@"""C:\j\java.exe"" ""-Dp=C:\a b\\"" ""say \""hi\"""" """"", @"-Dp=C:\a b\|say ""hi""|")]
    public void The_length_is_that_of_the_line_a_start_hands_the_operating_system(string line, string args) =>
        Assert.Equal(line.Length, GhidraServer.CommandLineLength(Java, args.Split('|')));

    [Fact]
    public void A_line_longer_than_Windows_takes_does_not_fit_and_the_refusal_says_what_to_shorten()
    {
        // "C:\j\java.exe" is 15 with its quotes, " -Dp=" 5, " -cp a.jar" 10 and " Main" 5, so the option decides the length.
        var most = GhidraServer.MeasureCommandLine(Java, ["-Dp=" + new string('a', 32766 - 35), "-cp", "a.jar", "Main"], ansiCodePage: 1252);
        var over = GhidraServer.MeasureCommandLine(Java, ["-Dp=" + new string('a', 32767 - 35), "-cp", "a.jar", "Main"], ansiCodePage: 1252);

        Assert.Equal((32766, true), (most.Length, most.Fits));
        Assert.Equal((32767, false), (over.Length, over.Fits));
        var refusal = GhidraServer.CommandLineRefusal(over, Java);
        Assert.Contains("32767 characters, and Windows takes 32766", refusal, StringComparison.Ordinal);
        Assert.Contains("JVM options", refusal, StringComparison.Ordinal);
    }

    // One folder name under two code pages: 1252 has the e with an acute accent (U+00E9) and no Cyrillic (U+0418 and
    // on), 1251 the reverse. A nearest match does not count: 1251 would write a plain e, which names another folder.
    [Theory]
    [InlineData(1252, "Jos\u00e9", true)]
    [InlineData(1251, "Jos\u00e9", false)]
    [InlineData(1251, "\u0418\u0432\u0430\u043d", true)]
    [InlineData(1252, "\u0418\u0432\u0430\u043d", false)]
    [InlineData(65001, OutsideEveryAnsiCodePage, true)]
    public void An_option_the_code_page_cannot_write_is_named_whole(int codePage, string folder, bool written)
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "only Windows hands java its command line through a code page");
        var option = $@"-XX:HeapDumpPath=C:\Users\{folder}\dumps";

        var line = GhidraServer.MeasureCommandLine(Java, ["-Xmx1m", option, "-cp", "a.jar", "Main"], codePage);

        Assert.Equal(written ? null : option, line.UnwritableText);
        Assert.Equal(written, line.Fits);
        if (!written)
        {
            var refusal = GhidraServer.CommandLineRefusal(line, Java);
            Assert.Contains($"'{option}'", refusal, StringComparison.Ordinal);
            Assert.Contains("JVM option", refusal, StringComparison.Ordinal);
        }
    }

    // An option need not name a file: -Dname=value with such a value has no file to move, so the remedy is first to
    // change the option, and to move a file only where a file's name is what the code page cannot write.
    [Fact]
    public void The_refusal_of_an_option_the_code_page_cannot_write_says_to_change_the_option_before_it_speaks_of_a_file()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "only Windows hands java its command line through a code page");
        var option = $"-Dprobe.name={OutsideEveryAnsiCodePage}";

        var line = GhidraServer.MeasureCommandLine(Java, [option, "-cp", "a.jar", "Main"], ansiCodePage: 1252);

        Assert.Equal(option, line.UnwritableText);
        var refusal = GhidraServer.CommandLineRefusal(line, Java);
        Assert.EndsWith(
            "or the path of an argfile that names no classpath. Change the option to text that code page writes, such as plain ASCII; " +
            "where what it cannot write is the name of a file, the argfile's own among them, move that file under a folder whose name " +
            "the code page writes.", refusal, StringComparison.Ordinal);
        Assert.DoesNotContain("Name its file", refusal, StringComparison.Ordinal);
    }

    // Java finds its runtime from its own path, read through the code page: under one it cannot write, java exits
    // saying it could not find java.dll, which names neither the folder nor the cause.
    [Fact]
    public void A_java_under_a_path_the_code_page_cannot_write_is_named_before_any_argument()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "only Windows hands java its command line through a code page");
        var java = $@"C:\{OutsideEveryAnsiCodePage}\jdk\bin\java.exe";

        var line = GhidraServer.MeasureCommandLine(java, [$"-Dp={OutsideEveryAnsiCodePage}", "-cp", "a.jar", "Main"], ansiCodePage: 1252);

        Assert.Equal(java, line.UnwritableText);
        var refusal = GhidraServer.CommandLineRefusal(line, java);
        Assert.Contains($"'{java}'", refusal, StringComparison.Ordinal);
        Assert.Contains("java.dll", refusal, StringComparison.Ordinal);
        Assert.Contains("JAVA_HOME", refusal, StringComparison.Ordinal);
    }

    // An argfile that names no classpath is one java reads itself, so its path is still on the line.
    [Fact]
    public void An_argfile_the_code_page_cannot_write_is_named()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "only Windows hands java its command line through a code page");
        var argFile = $@"C:\Users\{OutsideEveryAnsiCodePage}\server.args";

        var line = GhidraServer.MeasureCommandLine(Java, ["-Xmx1m", "@" + argFile], ansiCodePage: 1252);

        Assert.Equal(argFile, line.UnwritableText);
    }

    [Fact]
    public void Off_Windows_nothing_limits_the_line()
    {
        var line = GhidraServer.MeasureCommandLine(
            "/usr/bin/java", ["-Dp=" + new string('a', 40000) + $"/{OutsideEveryAnsiCodePage}/a", "-cp", "a.jar", "Main"], ansiCodePage: null);

        Assert.True(line.Fits);
        Assert.Null(line.Limit);
    }

    // The fake java exits with 3, so a start that says so ran it: neither folder's name kept anything from the line.
    [Fact]
    public async Task A_server_and_a_Ghidra_the_code_page_cannot_write_are_not_on_the_line_and_java_is_run()
    {
        var root = Directory.CreateTempSubdirectory("ghs_cmdline_").FullName;
        try
        {
            var server = Path.Combine(root, OutsideEveryAnsiCodePage, "ghidrasharp-server");
            File.WriteAllText(Path.Combine(Directory.CreateDirectory(Path.Combine(server, "lib")).FullName, "server.jar"), "");
            var ghidra = Directory.CreateDirectory(Path.Combine(root, OutsideEveryAnsiCodePage, "ghidra", "Ghidra")).Parent!.FullName;
            File.WriteAllText(Path.Combine(Directory.CreateDirectory(Path.Combine(ghidra, "Ghidra", "Framework", "lib")).FullName, "framework.jar"), "");
            var options = new GhidraServerOptions
            {
                ServerDirectory = server,
                GhidraInstallDir = ghidra,
                JavaExe = FakeJava.ExitingWith(3),
                LaunchDirectory = Path.Combine(root, "launch"),
            };

            var measured = GhidraServer.MeasureCommandLine(options);
            var launch = GhidraServer.PlanLaunch(options);
            var launchJar = Path.Combine(root, "launch", launch.Jar!.FileName);
            var start = await Record.ExceptionAsync(() => GhidraServer.StartAsync(options, TestContext.Current.CancellationToken));

            Assert.True(measured.Fits);
            Assert.Null(measured.UnwritableText);
            Assert.All(launch.Args, arg => Assert.True(arg.All(char.IsAscii), arg));
            Assert.Contains("exited with code 3", Assert.IsType<InvalidOperationException>(start).Message, StringComparison.Ordinal);
            // The start wrote the jar its line names, in the folder it ran java from.
            Assert.True(File.Exists(launchJar), launchJar);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    // A java that ran would exit with 3 and the start would say so: the refusal comes first, and names the option.
    [Fact]
    public async Task A_start_refuses_an_option_java_could_not_read_before_it_runs_java()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "only Windows hands java its command line through a code page");
        var root = Directory.CreateTempSubdirectory("ghs_cmdline_").FullName;
        try
        {
            var server = Path.Combine(root, "ghidrasharp-server");
            File.WriteAllText(Path.Combine(Directory.CreateDirectory(Path.Combine(server, "lib")).FullName, "server.jar"), "");
            var ghidra = Directory.CreateDirectory(Path.Combine(root, "ghidra", "Ghidra")).Parent!.FullName;
            var option = $"-XX:HeapDumpPath={Path.Combine(root, OutsideEveryAnsiCodePage)}";
            var options = new GhidraServerOptions
            {
                ServerDirectory = server,
                GhidraInstallDir = ghidra,
                JavaExe = FakeJava.ExitingWith(3),
                LaunchDirectory = Path.Combine(root, "launch"),
                JvmArgs = [option],
            };

            var measured = GhidraServer.MeasureCommandLine(options);
            var start = await Record.ExceptionAsync(() => GhidraServer.StartAsync(options, TestContext.Current.CancellationToken));

            var refusal = Assert.IsType<InvalidOperationException>(start);
            if (measured.CodePage == 65001)
            {
                // A machine set to UTF-8 writes every path, and java takes this one there.
                Assert.True(measured.Fits);
                Assert.Contains("exited with code 3", refusal.Message, StringComparison.Ordinal);
            }
            else
            {
                Assert.Equal(option, measured.UnwritableText);
                Assert.Contains($"'{option}'", refusal.Message, StringComparison.Ordinal);
                Assert.Contains($"ANSI code page ({measured.CodePage})", refusal.Message, StringComparison.Ordinal);
                Assert.DoesNotContain("exited with code", refusal.Message, StringComparison.Ordinal);
            }
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }
}

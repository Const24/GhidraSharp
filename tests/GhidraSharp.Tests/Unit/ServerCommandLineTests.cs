namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>
/// What a launch asks of its command line before java gets it. Java on Windows reads its classpath through the ANSI
/// code page and Windows takes 32,767 characters, and a start that runs into either says nothing of what to move.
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
        // "C:\j\java.exe" is 15 with its quotes, " -cp " 5 and " Main" 5, so the classpath decides the length.
        var most = GhidraServer.MeasureCommandLine(Java, ["-cp", new string('a', 32766 - 25), "Main"], ansiCodePage: 1252);
        var over = GhidraServer.MeasureCommandLine(Java, ["-cp", new string('a', 32767 - 25), "Main"], ansiCodePage: 1252);

        Assert.Equal((32766, true), (most.Length, most.Fits));
        Assert.Equal((32767, false), (over.Length, over.Fits));
        Assert.Contains("32767 characters, and Windows takes 32766", GhidraServer.CommandLineRefusal(over), StringComparison.Ordinal);
    }

    // One folder name under two code pages: 1252 has the e with an acute accent (U+00E9) and no Cyrillic (U+0418 and
    // on), 1251 the reverse. A nearest match does not count: 1251 would write a plain e, which names another folder.
    [Theory]
    [InlineData(1252, "Jos\u00e9", true)]
    [InlineData(1251, "Jos\u00e9", false)]
    [InlineData(1251, "\u0418\u0432\u0430\u043d", true)]
    [InlineData(1252, "\u0418\u0432\u0430\u043d", false)]
    [InlineData(65001, OutsideEveryAnsiCodePage, true)]
    public void A_classpath_entry_the_code_page_cannot_write_is_named(int codePage, string folder, bool written)
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "only Windows hands java its command line through a code page");
        var jar = $@"C:\Users\{folder}\server\lib\a.jar";

        var line = GhidraServer.MeasureCommandLine(Java, ["-Xmx1m", "-cp", @"C:\ghidra\a.jar;" + jar, "Main"], codePage);

        Assert.Equal(written ? null : jar, line.UnwritablePath);
        Assert.Equal(written, line.Fits);
    }

    [Fact]
    public void An_argfile_the_code_page_cannot_write_is_named()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "only Windows hands java its command line through a code page");
        var argFile = $@"C:\Users\{OutsideEveryAnsiCodePage}\server.args";

        var line = GhidraServer.MeasureCommandLine(Java, ["-Xmx1m", "@" + argFile], ansiCodePage: 1252);

        Assert.Equal(argFile, line.UnwritablePath);
    }

    [Fact]
    public void Off_Windows_nothing_limits_the_line()
    {
        var line = GhidraServer.MeasureCommandLine(
            "/usr/bin/java", ["-cp", new string('a', 40000) + $"/{OutsideEveryAnsiCodePage}/a.jar", "Main"], ansiCodePage: null);

        Assert.True(line.Fits);
        Assert.Null(line.Limit);
    }

    // A java that ran would exit with 3 and the start would say so: the refusal comes first, and names the folder.
    [Fact]
    public async Task A_start_refuses_a_server_folder_java_could_not_read_before_it_runs_java()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "only Windows hands java its command line through a code page");
        var root = Directory.CreateTempSubdirectory("ghs_cmdline_").FullName;
        try
        {
            var server = Path.Combine(root, OutsideEveryAnsiCodePage, "ghidrasharp-server");
            var jar = Path.Combine(Directory.CreateDirectory(Path.Combine(server, "lib")).FullName, "server.jar");
            File.WriteAllText(jar, "");
            var ghidra = Directory.CreateDirectory(Path.Combine(root, "ghidra", "Ghidra")).Parent!.FullName;
            var options = new GhidraServerOptions { ServerDirectory = server, GhidraInstallDir = ghidra, JavaExe = FakeJava.ExitingWith(3) };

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
                Assert.Equal(jar, measured.UnwritablePath);
                Assert.Contains($"'{jar}'", refusal.Message, StringComparison.Ordinal);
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

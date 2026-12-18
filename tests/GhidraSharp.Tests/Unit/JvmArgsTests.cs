namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>
/// JVM options go before the classpath <c>@argfile</c>, because the JVM ignores those that follow the main class.
/// An explicit ArgFile beats the GHIDRASHARP_SERVER_DIR fallback (pinned in <see cref="ServerResolutionTests"/>),
/// so these tests are parallel-safe outside that collection.
/// </summary>
public sealed class JvmArgsTests
{
    private static void WithArgFile(Action<string> test)
    {
        var argFile = Path.GetTempFileName();
        try { test(argFile); }
        finally { File.Delete(argFile); }
    }

    // The OOM kill is on by default: a JVM that survives an OOM is alive but wedged, which the pool cannot
    // heal because its only health signal is process exit.
    [Fact]
    public void Default_options_give_the_heap_cap_and_the_OOM_kill_then_the_classpath() =>
        WithArgFile(argFile => Assert.Equal(
            ["-Xmx8192m", "-XX:+ExitOnOutOfMemoryError", "@" + Path.GetFullPath(argFile)],
            GhidraServer.BuildLaunchArgs(new GhidraServerOptions { ArgFile = argFile })));

    // A JVM writes its crash report, and its compiler a replay file, where it runs unless told: the launch folder every start
    // shares. A launch with a jar names both in the folder of the JVM's own, by a path relative to where java runs, so that
    // nothing absolute reaches the line (B55), and before the caller's options, so that one of theirs naming a place wins.
    [Fact]
    public void A_launch_with_a_jar_puts_its_crash_files_in_its_own_folder_before_the_callers_options()
    {
        var argFile = Path.GetTempFileName();
        try
        {
            File.WriteAllText(argFile, "-cp server.jar\nio.example.Main\n");
            var options = new GhidraServerOptions { ArgFile = argFile, JvmArgs = ["-XX:+UseG1GC"] };

            var launch = GhidraServer.PlanLaunch(options);

            Assert.Matches("^jvm-[0-9a-f]{16}$", launch.OwnFolder);
            Assert.Equal(
                [
                    "-Xmx8192m", "-XX:+ExitOnOutOfMemoryError",
                    $"-XX:ErrorFile={Path.Combine(launch.OwnFolder!, "hs_err_pid%p.log")}",
                    $"-XX:ReplayDataFile={Path.Combine(launch.OwnFolder!, "replay_pid%p.log")}",
                    "-XX:+UseG1GC", "-cp", launch.Jar!.FileName, "io.example.Main",
                ],
                launch.Args);
            Assert.NotEqual(launch.OwnFolder, GhidraServer.PlanLaunch(options).OwnFolder);
        }
        finally
        {
            File.Delete(argFile);
        }
    }

    [Theory]
    [InlineData(null, true, null, "-XX:+ExitOnOutOfMemoryError")]
    [InlineData(2048, false, null, "-Xmx2048m")]
    [InlineData(2048, false, "-XX:+UseG1GC", "-Xmx2048m -XX:+UseG1GC")]
    public void Each_option_is_given_only_when_set_and_all_precede_the_classpath(
        int? maxHeapMb, bool exitOnOutOfMemory, string? extra, string expected) =>
        WithArgFile(argFile => Assert.Equal(
            [.. expected.Split(' '), "@" + Path.GetFullPath(argFile)],
            GhidraServer.BuildLaunchArgs(new GhidraServerOptions
            {
                ArgFile = argFile,
                JvmMaxHeapMb = maxHeapMb,
                ExitOnOutOfMemory = exitOnOutOfMemory,
                JvmArgs = extra is null ? null : [extra],
            })));
}

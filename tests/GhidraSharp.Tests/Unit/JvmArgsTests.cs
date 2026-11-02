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

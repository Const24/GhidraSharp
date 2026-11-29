using Const24.GhidraSharp.Mcp;
using Const24.GhidraSharp.Mcp.Tools;

namespace Const24.GhidraSharp.Tests.Unit;

public sealed class McpOptionsTests
{
    [Fact]
    public void The_heap_and_startup_flags_reach_the_JVM_launch()
    {
        var server = McpOptions.Parse(["--jvm-max-heap-mb", "2048", "--startup-timeout-seconds", "300"]).ToServerOptions();

        Assert.Equal(2048, server.JvmMaxHeapMb);
        Assert.Equal(TimeSpan.FromSeconds(300), server.StartupTimeout);
    }

    // A client that passes on only part of its environment leaves no JAVA_HOME, and this is the way around it from args.
    [Fact]
    public void The_java_flag_reaches_the_JVM_launch()
    {
        var java = Path.Combine("jdk", "bin", "java");

        Assert.Equal(java, McpOptions.Parse(["--java", java]).ToServerOptions().JavaExe);
        Assert.Contains("--java <file>", McpOptions.Printout(["--help"]), StringComparison.Ordinal);
    }

    // Java runs in a folder a start keeps a jar in, and a host whose user cannot write the default names another.
    [Fact]
    public void The_launch_dir_flag_names_the_folder_a_JVM_runs_in_and_without_it_the_library_picks()
    {
        var folder = Path.Combine("somewhere", "launch");

        Assert.Equal(folder, McpOptions.Parse(["--launch-dir", folder]).ToServerOptions().LaunchDirectory);
        Assert.Null(McpOptions.Parse([]).ToServerOptions().LaunchDirectory);
        Assert.Contains("--launch-dir <dir>", McpOptions.Printout(["--help"]), StringComparison.Ordinal);
    }

    [Fact]
    public void With_neither_flag_the_library_defaults_stand()
    {
        var defaults = new GhidraServerOptions();

        var server = McpOptions.Parse([]).ToServerOptions();

        Assert.Equal(defaults.JvmMaxHeapMb, server.JvmMaxHeapMb);
        Assert.Equal(defaults.StartupTimeout, server.StartupTimeout);
    }

    [Fact]
    public void A_call_limit_of_zero_is_no_limit() =>
        Assert.Null(McpOptions.Parse(["--call-limit-seconds", "0"]).CallLimit);

    [Fact]
    public void Version_and_help_are_printed_instead_of_starting_the_server()
    {
        Assert.Equal(ServerInfoTools.Version, McpOptions.Printout(["--version"]));
        Assert.Contains("--journal-dir <dir>", McpOptions.Printout(["--help"]), StringComparison.Ordinal);
        Assert.Null(McpOptions.Printout(["--max-open", "2"]));
    }

    [Theory]
    [InlineData("--jvm-max-heap-mb lots")]
    [InlineData("--startup-timeout-seconds lots")]
    [InlineData("--max-open eight")]
    [InlineData("--max-open 0")]
    [InlineData("--call-limit-seconds -1")]
    [InlineData("--call-limit-seconds 1h")]
    [InlineData("--jornal-dir X")]
    [InlineData("--journal-dir")]
    [InlineData("--jvm-max-heap-mb=700")]
    [InlineData("store")]
    [InlineData("--dangerously-allow-scripts yes")]
    // Running on a default would leave a host believing it had set what it had not.
    public void A_command_line_the_server_cannot_read_stops_the_start(string line) =>
        Assert.Throws<ArgumentException>(() => McpOptions.Parse(line.Split(' ')));
}

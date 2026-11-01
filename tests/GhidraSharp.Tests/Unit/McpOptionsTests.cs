using Const24.GhidraSharp.Mcp;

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

    [Fact]
    public void With_neither_flag_the_library_defaults_stand()
    {
        var defaults = new GhidraServerOptions();

        var server = McpOptions.Parse([]).ToServerOptions();

        Assert.Equal(defaults.JvmMaxHeapMb, server.JvmMaxHeapMb);
        Assert.Equal(defaults.StartupTimeout, server.StartupTimeout);
    }

    [Theory]
    [InlineData("--jvm-max-heap-mb")]
    [InlineData("--startup-timeout-seconds")]
    public void A_value_that_is_not_a_positive_number_stops_the_start(string flag)
    {
        // Falling back to the default would leave a host believing it had capped what it had not.
        Assert.Throws<ArgumentException>(() => McpOptions.Parse([flag, "lots"]));
    }
}

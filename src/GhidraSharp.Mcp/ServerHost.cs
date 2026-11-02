using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Const24.GhidraSharp.Mcp;

internal static class ServerHost
{
    /// <summary>
    /// The empty builder and not the default one: the default's settings reload watches the whole working directory and
    /// can die on a rename from a pool thread, and its event log provider files each failed call's arguments (D92).
    /// </summary>
    internal static HostApplicationBuilder CreateBuilder()
    {
        // No args: our own flags (e.g. --dangerously-allow-scripts) are not host config.
        var builder = Host.CreateEmptyApplicationBuilder(new HostApplicationBuilderSettings());

        // stdio transport: stdout carries the MCP protocol framing, so EVERY log line must go to stderr —
        // a stray stdout write corrupts the session.
        builder.Logging.AddConsole(o => o.LogToStandardErrorThreshold = LogLevel.Trace);
        return builder;
    }
}

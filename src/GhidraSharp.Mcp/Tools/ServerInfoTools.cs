using System.ComponentModel;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

/// <summary>Server self-report — the one tool that needs no open program or Ghidra connection.</summary>
[McpServerToolType]
public sealed class ServerInfoTools
{
    /// <summary>The version as the package states it: the assembly's own has a fourth part, and its informational one carries the source revision.</summary>
    public static string Version => ThisBuild.Version;

    [McpServerTool(Name = "server_info", ReadOnly = false, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "The GhidraSharp MCP server's version and the commit it was built from, which Ghidra server it starts and what that passed over, and whether this " +
        "machine can run it. Each check says ok, failed or unknown, and what to do about a failure: ask this first when " +
        "open_program will not start. Needs no open program or Ghidra connection, and starts nothing. Not read-only: its " +
        "store and journal checks create each folder where it is missing, and write and delete an empty probe file there.")]
    public static object ServerInfo(McpOptions options, SessionManager sessions) => ServerInfo(options, sessions, ThisBuild.SourceRevision);

    // The commit apart: a build that read none leaves the field out of its reply, as a reply leaves out any value nobody
    // observed (D31), and a build in a checkout cannot show that.
    internal static object ServerInfo(McpOptions options, SessionManager sessions, string? sourceRevision)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(sessions);
        var server = GhidraServer.Locate(options.ToServerOptions());
        var running = sessions.OpenSessions().Where(s => s.IsResident).Select(s => s.Server!);
        return new
        {
            version = Version,
            source_revision = sourceRevision,
            server = new { source = server.Source.ToString(), path = server.Path, passed_over = server.PassedOver },
            checks = ServerDiagnostics.Run(options, Environment.GetEnvironmentVariable)
                .Append(ServerDiagnostics.JvmLifetime(running))
                .Select(c => new { name = c.Name, status = c.Status, detail = c.Detail, remedy = c.Remedy })
                .ToList(),
        };
    }
}

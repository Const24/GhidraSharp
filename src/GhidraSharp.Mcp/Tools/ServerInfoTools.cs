using System.ComponentModel;
using System.Reflection;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

/// <summary>Server self-report — the one tool that needs no open program or Ghidra connection.</summary>
[McpServerToolType]
public sealed class ServerInfoTools
{
    [McpServerTool(Name = "server_info")]
    [Description(
        "The GhidraSharp MCP server's version, which Ghidra server it starts and what that passed over, and whether this " +
        "machine can run it. Each check says ok, failed or unknown, and what to do about a failure: ask this first when " +
        "open_program will not start. Needs no open program or Ghidra connection, and starts nothing.")]
    public static object ServerInfo(McpOptions options, SessionManager sessions)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(sessions);
        var server = GhidraServer.Locate(options.ToServerOptions());
        var running = sessions.OpenSessions().Where(s => s.IsResident).Select(s => s.Server!);
        return new
        {
            version = Assembly.GetExecutingAssembly().GetName().Version?.ToString() ?? "unknown",
            server = new { source = server.Source.ToString(), path = server.Path, passed_over = server.PassedOver },
            checks = ServerDiagnostics.Run(options, Environment.GetEnvironmentVariable)
                .Append(ServerDiagnostics.JvmLifetime(running))
                .Select(c => new { name = c.Name, status = c.Status, detail = c.Detail, remedy = c.Remedy })
                .ToList(),
        };
    }
}

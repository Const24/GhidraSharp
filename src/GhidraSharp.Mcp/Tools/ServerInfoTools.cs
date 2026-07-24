using System.ComponentModel;
using System.Reflection;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

/// <summary>Server self-report — the one tool that needs no open program or Ghidra connection.</summary>
[McpServerToolType]
public sealed class ServerInfoTools
{
    [McpServerTool(Name = "server_info")]
    [Description("Version and status of the GhidraSharp MCP server itself. Needs no open program or Ghidra connection.")]
    public static string ServerInfo()
    {
        var version = Assembly.GetExecutingAssembly().GetName().Version?.ToString() ?? "unknown";
        return $"GhidraSharp MCP server {version}";
    }
}

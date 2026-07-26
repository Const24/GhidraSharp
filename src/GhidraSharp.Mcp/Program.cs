using Const24.GhidraSharp;
using Const24.GhidraSharp.Mcp;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using ModelContextProtocol;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;

var options = McpOptions.Parse(args);

// No args to the host builder: our own flags (e.g. --dangerously-allow-scripts) are not host config.
var builder = Host.CreateApplicationBuilder();

// stdio transport: stdout carries the MCP protocol framing, so EVERY log line must go to stderr —
// a stray stdout write corrupts the session.
builder.Logging.AddConsole(o => o.LogToStandardErrorThreshold = LogLevel.Trace);

builder.Services.AddSingleton(options);
builder.Services.AddSingleton(new PersistStore(options.StoreDir));
// Registered through a factory, not as a prebuilt instance: the container only disposes what it
// creates, and on shutdown these must release their handles.
builder.Services.AddSingleton(_ => new MarkupJournal(options.JournalDir));
builder.Services.AddSingleton<IProgramResolver>(new DirectoryProgramResolver(options.SourceDir ?? options.StoreDir));
builder.Services.AddSingleton(sp => new SessionManager(
    options.MaxOpen,
    options.ToServerOptions(),
    sp.GetRequiredService<PersistStore>(),
    sp.GetRequiredService<IProgramResolver>()));

// Register tools explicitly (not WithToolsFromAssembly) so the script tool is only advertised when
// enabled — a gated capability should be invisible, not merely refused.
// The SDK reports any exception that is not an McpException as "An error occurred invoking 'X'" with
// the cause dropped, so a plain "that address is not inside a function" reached the agent as a dead
// end it had to spend a turn guessing at. Ghidra's own diagnosis is the useful part, and this is a
// local single-user tool, so pass it through instead of hiding it.
static McpRequestHandler<CallToolRequestParams, CallToolResult> ExplainFailures(
    McpRequestHandler<CallToolRequestParams, CallToolResult> next) =>
    async (context, ct) =>
    {
        try
        {
            return await next(context, ct);
        }
        catch (Exception ex) when (ex is not (McpException or OperationCanceledException))
        {
            throw new McpException(
                ex is GhidraException ? ex.Message : $"{ex.GetType().Name}: {ex.Message}", ex);
        }
    };

var mcp = builder.Services
    .AddMcpServer()
    .WithStdioServerTransport()
    .WithRequestFilters(filters => filters.AddCallToolFilter(ExplainFailures))
    .WithTools<ServerInfoTools>()
    .WithTools<ProgramTools>()
    .WithTools<NavigationTools>()
    .WithTools<CodeTools>()
    .WithTools<GraphTools>()
    .WithTools<AnnotationTools>();

if (options.AllowScripts)
{
    mcp.WithTools<ScriptTools>();
}

if (options.AllowScripts)
{
    // A loud one-time banner, straight to stderr (stdout is the protocol channel).
    Console.Error.WriteLine(
        "[GhidraSharp.Mcp] run_script is ENABLED (--dangerously-allow-scripts): arbitrary code execution " +
        "with your privileges. A binary's own content can steer the agent into running code (prompt " +
        $"injection). Only for binaries you trust. Every invocation is journaled under {options.JournalDir}.");
}

await builder.Build().RunAsync();

using Const24.GhidraSharp.Mcp;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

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
var mcp = builder.Services
    .AddMcpServer()
    .WithStdioServerTransport()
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

using System.ComponentModel;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

/// <summary>The arbitrary-script escape hatch. Registered only when <c>--dangerously-allow-scripts</c> is set.</summary>
[McpServerToolType]
public sealed class ScriptTools
{
    [McpServerTool(Name = "run_script", Destructive = true, OpenWorld = true)]
    [Description(
        "Run an arbitrary GhidraScript (Java) against the program and capture its output — the escape " +
        "hatch for anything the typed tools don't cover. DANGER: this executes code with your privileges; " +
        "the full script text is journaled. Prefer a typed tool where one exists.")]
    public static async Task<object> RunScript(
        SessionManager sessions,
        MarkupJournal journal,
        [Description("The program_id to run against.")] string programId,
        [Description("Inline GhidraScript text (Java). Provide this or scriptPath.")] string? inlineText = null,
        [Description("Path to a GhidraScript file on disk. Provide this or inlineText.")] string? scriptPath = null,
        [Description("Arguments passed to the script.")] string[]? args = null,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var session = lease.Session;

        string path;
        var temp = false;
        if (!string.IsNullOrWhiteSpace(inlineText))
        {
            path = Path.Combine(Path.GetTempPath(), $"ghs_{Guid.NewGuid():N}.java");
            await File.WriteAllTextAsync(path, inlineText, ct).ConfigureAwait(false);
            temp = true;
        }
        else
        {
            path = !string.IsNullOrWhiteSpace(scriptPath)
                ? scriptPath
                : throw new McpException("run_script needs either inlineText or scriptPath");
        }

        // Journal the FULL script text before running — forensics survive whatever the script does.
        await journal.AppendAsync(
            session.Sha256, "agent", "run_script", "run", "", null, inlineText ?? $"file:{scriptPath}", ct)
            .ConfigureAwait(false);
        session.IsDirty = true; // a script may have mutated the program; force a save decision on close

        try
        {
            var output = await session.Client.RunScriptAsync(path, args, ct).ConfigureAwait(false);
            return new { stdout = output.Stdout, stderr = output.Stderr };
        }
        finally
        {
            if (temp)
            {
                try { File.Delete(path); } catch (IOException) { /* best effort */ }
            }
        }
    }
}

using System.ComponentModel;
using System.Text;
using System.Text.RegularExpressions;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

/// <summary>The arbitrary-script escape hatch. Registered only when <c>--dangerously-allow-scripts</c> is set.</summary>
[McpServerToolType]
public sealed partial class ScriptTools
{
    [McpServerTool(Name = "run_script", Destructive = true, OpenWorld = true)]
    [Description(
        "Run an arbitrary GhidraScript (Java) against the program, capture its output and say what its change " +
        "events reported under effects — the escape hatch for anything the typed tools don't cover. inlineText takes either a bare statement body " +
        "(e.g. println(currentProgram.getName());) or a complete 'class X extends GhidraScript'. A bare " +
        "body is wrapped in run(), so: put any import lines at the very top (they are lifted above the " +
        "class) and declare helpers as local classes or lambdas, not as methods. " +
        "On a program opened read-only a script runs as on any other, and what it changes is not saved: the reply says " +
        "writable false, and a notice says so. A script that throws once it has started may have changed the program too, and its " +
        "error carries the same notice. " +
        "Nothing stops a script once it runs but ending its JVM: canceling only stops the waiting, and until it ends other writes to " +
        "this program wait behind it. Cancel this call, then close_program with force: that is the way out of one that never ends. " +
        "DANGER: this executes code with your privileges; the script's source and outcome are journaled, except on a snapshot, " +
        "whose changes cannot reach the project the journal is of. Prefer a " +
        "typed tool where one exists.")]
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
        // A copy's journal is its project's, which a holder may be writing meanwhile: a line from here among its lines
        // would read as a script run on the project and saved with it.
        var journaled = session.Snapshot is null;

        string path;
        string? tempDir = null;
        string? source;
        if (!string.IsNullOrWhiteSpace(inlineText))
        {
            // Ghidra compiles a script as a Java source file, so the class MUST be named after the
            // file. A generated name the caller cannot know made every inline script fail to compile.
            // The generated name is unique per call: each run registers its scratch directory as a
            // source bundle in the JVM and they are never removed, so a fixed name would leave several
            // live bundles all exporting the same default-package class.
            var (fileName, wrapped) = PrepareInline(inlineText, $"GhsInline_{Guid.NewGuid():N}"[..24]);
            tempDir = Directory.CreateTempSubdirectory("ghs_script_").FullName;
            path = Path.Combine(tempDir, fileName);
            await File.WriteAllTextAsync(path, wrapped, ct).ConfigureAwait(false);
            // What the agent wrote, not the wrapping: that carries a class name unique to this run, so
            // the same script would never hash the same twice.
            source = journaled
                ? await journal.StoreScriptSourceAsync(Encoding.UTF8.GetBytes(inlineText), ".java", ct).ConfigureAwait(false)
                : null;
        }
        else
        {
            path = !string.IsNullOrWhiteSpace(scriptPath)
                ? scriptPath
                : throw new McpException("run_script needs either inlineText or scriptPath");
            source = journaled ? await StoreFileAsync(journal, path, ct).ConfigureAwait(false) : null;
        }

        // A script takes its turn as any write does, so a cancel in that wait means it never ran.
        WriteTurn? turn = null;
        try
        {
            turn = await lease.TakeWriteTurnAsync(ct).ConfigureAwait(false);
            // Once a script is first in line nothing is counted, and a call given up on leaves no trace of the
            // engine being stuck on it. An ordinary call first shows the engine answers, or goes the way of any
            // other that does not, and the script never runs (D51).
            using (var either = CancellationTokenSource.CreateLinkedTokenSource(ct, turn.Closing))
            {
                await session.Client.ListMemoryBlocksAsync(either.Token).ConfigureAwait(false);
            }
            // The source and the attempt before running — forensics survive whatever the script does.
            if (journaled)
            {
                await journal.AppendRunScriptAsync(session.StoreKey, source, tempDir is null ? path : null, args).ConfigureAwait(false);
            }
        }
        catch
        {
            turn?.Dispose();
            DeleteScratch(tempDir);
            throw;
        }
        // A script may have mutated the program, which forces a save decision. A read-only JVM cannot save, so
        // there the flag could never clear, and nothing could ever evict it or close it without force.
        if (session.Writable)
        {
            session.NoteScriptRun();
        }
        session.NoteScriptStarted();
        lease.StopGivingWay();

        // Whichever comes first says how the run ended for its caller, and a caller who left hears nothing.
        var outcomeRecorded = 0;
        var run = RunToItsEndAsync(turn);
        try
        {
            var output = await run.WaitAsync(ct).ConfigureAwait(false);
            return new
            {
                stdout = output!.Stdout,
                stderr = output.Stderr,
                effects = EffectsReply(output.Effects),
                writable = session.Writable,
                notice = session.Writable ? null : ReadOnlyNotice,
            };
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            if (Interlocked.Exchange(ref outcomeRecorded, 1) == 0)
            {
                await RecordOutcomeAsync(journal, session, source, "caller_left", null, null, null, null).ConfigureAwait(false);
            }
            throw;
        }
        catch (GhidraScriptFailedException failed) when (ReadOnlyFailure(failed, session.Writable) is { } told)
        {
            throw told;
        }

        // Keeps the turn after the caller goes, for as long as the script really runs: nothing stops one,
        // and a write sent to the engine behind it would wait where no cancel reaches.
        async Task<ScriptOutput?> RunToItsEndAsync(WriteTurn held)
        {
            using (held)
            {
                try
                {
                    var output = await session.Client.RunScriptAsync(path, args, held.Closing).ConfigureAwait(false);
                    if (Interlocked.Exchange(ref outcomeRecorded, 1) == 0)
                    {
                        await RecordOutcomeAsync(journal, session, source, "ok", Encoding.UTF8.GetByteCount(output.Stdout), output.Stderr, null, output.Effects)
                            .ConfigureAwait(false);
                    }
                    return output;
                }
                catch (Exception e)
                {
                    if (Interlocked.Exchange(ref outcomeRecorded, 1) == 1)
                    {
                        return null;
                    }
                    await RecordOutcomeAsync(journal, session, source, "error", null, null, e.Message, (e as GhidraScriptFailedException)?.Effects).ConfigureAwait(false);
                    throw;
                }
                finally
                {
                    session.NoteScriptEnded();
                    DeleteScratch(tempDir);
                }
            }
        }
    }

    // A change on a read-only program reads back like any other, and unsaved_changes stays false, so this is the one
    // place a caller learns it will not last.
    private const string ReadOnlyNotice =
        "This program is open read-only, so what this script changed will not be saved: it lasts until the program is " +
        "closed or evicted or its JVM ends. Run a script whose changes should be kept on a program opened with writable: true.";

    // What a script did before it threw stands, so its caller needs the notice as much as one whose script ended. A script
    // with no effects never started, and changed nothing.
    internal static McpException? ReadOnlyFailure(GhidraScriptFailedException failed, bool writable) =>
        writable || failed.Effects is null ? null : new McpException(failed.Message + Environment.NewLine + ReadOnlyNotice, failed);

    // The first rows here and all of them on the script_result line, as one script's renames can outrun any reply.
    private static object? EffectsReply(ScriptEffects? effects) => effects is null ? null : new
    {
        effects_complete = effects.Complete,
        counts = effects.Counts,
        rows = effects.Rows.Take(EffectRowsInReply).Select(MarkupJournal.EffectRow).ToList(),
        rows_total = effects.Rows.Count + effects.RowsDropped,
        note = effects.Complete
            ? null
            : "The program said to re-read it, as a rollback, an undo, a script with events off and a new block all do, so these rows may name edits that did not stand, and miss some that did.",
    };

    private const int EffectRowsInReply = 50;

    // Best effort means best effort: a cleanup failure must not replace a good result.
    private static void DeleteScratch(string? tempDir)
    {
        if (tempDir is not null)
        {
            try { Directory.Delete(tempDir, recursive: true); } catch (Exception) { /* best effort */ }
        }
    }

    // A script's own failure is the engine's to report, and one that cannot be read gets that report
    // too. The attempt is still worth a line, with a null source to say the text is not on record.
    private static async Task<string?> StoreFileAsync(MarkupJournal journal, string path, CancellationToken ct)
    {
        byte[] bytes;
        try
        {
            bytes = await File.ReadAllBytesAsync(path, ct).ConfigureAwait(false);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return null;
        }
        return await journal.StoreScriptSourceAsync(bytes, MarkupJournal.ScriptExtension(path), ct).ConfigureAwait(false);
    }

    // The script has run by now. A journal that cannot take this line must not replace its result with
    // an I/O error, and the format reads a missing line as an unknown outcome, which is then the truth.
    private static async Task RecordOutcomeAsync(
        MarkupJournal journal, ProgramSession session, string? source, string outcome, int? stdoutBytes, string? stderr, string? error, ScriptEffects? effects)
    {
        if (session.Snapshot is not null)
        {
            return;
        }
        try
        {
            await journal.AppendScriptResultAsync(session.StoreKey, source, outcome, stdoutBytes, stderr, error, effects).ConfigureAwait(false);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // See above.
        }
    }

    /// <summary>
    /// Turn inline text into a compilable GhidraScript source file and the file name it must have.
    /// A complete class keeps its own name; anything else — a bare statement or two, which is what an
    /// agent naturally writes — is wrapped in <paramref name="generatedClassName"/>, which the caller
    /// makes unique per run.
    /// </summary>
    internal static (string FileName, string Source) PrepareInline(string text, string generatedClassName)
    {
        var declared = ScriptClass().Match(text);
        if (declared.Success)
        {
            return (declared.Groups[1].Value + ".java", text);
        }
        // A complete script whose base class we do not recognize must not be wrapped: it would land
        // inside run() as a local class, where `public` is illegal, and javac would complain about
        // the modifier rather than about the thing that is actually wrong.
        var foreignBase = ForeignScriptClass().Match(text);
        if (foreignBase.Success)
        {
            throw new McpException(
                $"'{foreignBase.Groups[1].Value}' looks like a complete script extending " +
                $"'{foreignBase.Groups[2].Value}', which this tool cannot wrap. Extend GhidraScript, " +
                "or pass the file through scriptPath.");
        }

        // Imports have to precede the class, so lift the ones written at the top of the snippet.
        // A `package` line cannot survive at all: the script is compiled from a scratch directory.
        var imports = new List<string>();
        var body = new List<string>();
        var header = true;               // still in the zone where imports may appear
        var heldComments = new List<string>();
        foreach (var line in text.ReplaceLineEndings("\n").Split('\n'))
        {
            var trimmed = line.TrimStart();
            if (header)
            {
                if (trimmed.StartsWith("package ", StringComparison.Ordinal))
                {
                    continue;
                }
                if (trimmed.StartsWith("import ", StringComparison.Ordinal))
                {
                    imports.Add(trimmed.TrimEnd());
                    continue;
                }
                // A comment or a blank line above the imports must not end the header zone: a snippet
                // that opens with "// what this does" would otherwise leave every following import
                // inside run(), where it is not legal Java and the failure names a missing class.
                if (trimmed.Length == 0 || trimmed.StartsWith("//", StringComparison.Ordinal))
                {
                    heldComments.Add(line.TrimEnd());
                    continue;
                }
                header = false;
                body.AddRange(heldComments);
                heldComments.Clear();
            }
            body.Add(line.TrimEnd());
        }
        body.AddRange(heldComments);     // a snippet of nothing but comments still round-trips

        // An import below the first statement cannot be hoisted — Java has no such position — so it
        // would be wrapped into run(), where javac's complaint is "the class could not be found",
        // naming the generated class and not the misplaced line. Say which line it was instead.
        var strayImport = body.Find(l => l.TrimStart().StartsWith("import ", StringComparison.Ordinal));
        if (strayImport is not null)
        {
            throw new McpException(
                $"imports must come before the code: '{strayImport.Trim()}' appears after a statement, and Java " +
                "has nowhere to put it. Move every import to the top of the snippet, or use fully-qualified names.");
        }

        var source = new StringBuilder("import ghidra.app.script.GhidraScript;\n");
        foreach (var import in imports)
        {
            source.Append(import).Append('\n');
        }
        source.Append("\npublic class ").Append(generatedClassName).Append(" extends GhidraScript {\n")
              .Append("    @Override\n    public void run() throws Exception {\n");
        foreach (var line in body)
        {
            source.Append(line.Length == 0 ? "" : "        ").Append(line).Append('\n');
        }
        source.Append("    }\n}\n");
        return (generatedClassName + ".java", source.ToString());
    }

    [GeneratedRegex(@"\bclass\s+([A-Za-z_]\w*)\s+extends\s+(?:GhidraScript|HeadlessScript)\b")]
    private static partial Regex ScriptClass();

    [GeneratedRegex(@"\bclass\s+([A-Za-z_]\w*)(?:\s*<[^>]*>)?\s+extends\s+([A-Za-z_][\w.]*)")]
    private static partial Regex ForeignScriptClass();
}

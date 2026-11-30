using System.ComponentModel;
using System.Text;
using System.Text.RegularExpressions;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol;
using ModelContextProtocol.Server;
using static System.FormattableString;

namespace Const24.GhidraSharp.Mcp.Tools;

/// <summary>The arbitrary-script escape hatch. Registered only when <c>--dangerously-allow-scripts</c> is set.</summary>
[McpServerToolType]
public sealed partial class ScriptTools
{
    [McpServerTool(Name = "run_script", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = true)]
    [Description(
        "Run an arbitrary GhidraScript (Java) against the program, capture its output and say what its change " +
        "events reported under effects — the escape hatch for anything the typed tools don't cover. inlineText takes either a bare statement body " +
        "(e.g. println(currentProgram.getName());) or a complete 'class X extends GhidraScript'. A bare " +
        "body is wrapped in run(), so: put any import lines at the very top (they are lifted above the " +
        "class) and declare helpers as local classes or lambdas, not as methods; its lines keep their numbers. " +
        "Output too long for the reply goes whole to a file: stdout_file and stdout_chars (and the stderr pair) say where " +
        "and how long, and stdout holds its head. A script that throws is told where, in its own frames, and what it printed first. " +
        "On a program opened read-only a script runs as on any other, and what it changes is not saved: the reply says " +
        "writable false, and a notice says so. A script that throws once it has started may have changed the program too, and its " +
        "error carries the same notice. A program_id and its writability belong to every caller of this server: an open_program " +
        "with writable:true by anyone makes the id writable for all who hold it, and a run on it is then journaled and can be " +
        "saved, whatever your own open answered. expectReadOnly:true refuses the run on a writable program before anything is " +
        "stored; without it, the reply's notice, or the error of a run that failed, says when the program was made writable " +
        "after it was opened read-only. A " +
        "throwaway script belongs on open_program's separateCopy. " +
        "Nothing stops a script once it runs but ending its JVM: canceling only stops the waiting, and until it ends other writes to " +
        "this program wait behind it. Cancel this call, then close_program with force: that is the way out of one that never ends. " +
        "DANGER: this executes code with your privileges. On a writable program the script's source and outcome are journaled; " +
        "on a read-only program or a snapshot nothing is, as nothing it changes there can reach the project the journal is of. " +
        "Prefer a typed tool where one exists.")]
    public static async Task<object> RunScript(
        SessionManager sessions,
        MarkupJournal journal,
        [Description("The program_id to run against.")] string programId,
        [Description("Inline GhidraScript text (Java). Provide this or scriptPath.")] string? inlineText = null,
        [Description("Path to a GhidraScript file on disk. Provide this or inlineText. A .java file compiles alone: a class " +
            "it uses from another file in its folder belongs in this file.")] string? scriptPath = null,
        [Description("Arguments passed to the script.")] string[]? args = null,
        [Description(
            "Refuse the run when the program is writable, before the script is stored, journaled or run: for a script whose " +
            "changes must not reach the project. Another caller's open_program can have made the id writable since you opened it.")]
        bool expectReadOnly = false,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var session = lease.Session;
        // The journal is of the project, and nothing a script changes on a read-only program or on a copy can reach it: there
        // its lines only counted as script runs that might have changed the program, and filled the consumer's folder (D129).
        var journaled = session.Writable && session.Snapshot is null;
        // The server cannot tell its callers apart, so what a caller expects travels with the call (D-B1-1).
        if (expectReadOnly && session.Writable)
        {
            throw new McpException(WritableRefusal(session));
        }

        string path;
        string? tempDir = null;
        string? source;
        if (!string.IsNullOrWhiteSpace(inlineText))
        {
            // Ghidra compiles a script as a Java source file, so the class MUST be named after the
            // file. A generated name the caller cannot know made every inline script fail to compile.
            // The generated name is unique per call: the engine removes each run's bundle, but only as
            // best effort, and one left behind would export the same default-package class as the next.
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
            var printed = Printed(output!.Stdout, output.Stderr, session.Sha256, OutputFolder);
            return new
            {
                stdout = printed.Stdout,
                stderr = printed.Stderr,
                stdout_file = printed.StdoutFile,
                stdout_chars = printed.StdoutFile is null ? (int?)null : output.Stdout.Length,
                stderr_file = printed.StderrFile,
                stderr_chars = printed.StderrFile is null ? (int?)null : output.Stderr.Length,
                effects = EffectsReply(output.Effects),
                writable = session.Writable,
                notice = session.Writable ? MadeWritableNotice(session.MadeWritableUtc) : ReadOnlyNotice,
            };
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            if (Interlocked.Exchange(ref outcomeRecorded, 1) == 0)
            {
                await RecordOutcomeAsync(journal, journaled, session, source, "caller_left", null, null, null, null).ConfigureAwait(false);
            }
            throw;
        }
        catch (GhidraScriptFailedException failed)
        {
            throw Failure(failed, session.Writable, session.Sha256, OutputFolder, session.MadeWritableUtc);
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
                        await RecordOutcomeAsync(journal, journaled, session, source, "ok", Encoding.UTF8.GetByteCount(output.Stdout), output.Stderr, null, output.Effects)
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
                    // One that did not compile never started: the attempt keeps its lines (D22), and the program is as clean
                    // as it was, so nothing asks for a save or holds back an eviction on its account (D-B1-1).
                    if (e is GhidraScriptFailedException { Effects: null } && session.Writable)
                    {
                        session.NoteScriptNeverStarted();
                    }
                    await RecordOutcomeAsync(journal, journaled, session, source, "error", null, null, e.Message, (e as GhidraScriptFailedException)?.Effects).ConfigureAwait(false);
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

    // To a caller whose own open answered writable false, and who has heard nothing since: its runs are journaled now. A
    // script that never started changed nothing, and its source is journaled all the same.
    private static string? MadeWritableNotice(DateTime? madeWritableUtc, bool started = true) => madeWritableUtc is not { } at
        ? null
        : Invariant($"This program was opened read-only, and an open_program with writable:true made it writable at {at:o} for every ") +
          (started
              ? "caller holding this id: this run is journaled, and the next save_program saves what it changed. "
              : "caller holding this id: this run is journaled, though the script never started and changed nothing, and " +
                "the next save_program saves what a run that starts changes. ") +
          "For a script whose changes should not last, open_program with separateCopy:true and run it there, or pass " +
          "expectReadOnly:true to be refused on a writable program.";

    private static string WritableRefusal(ProgramSession session) =>
        $"'{session.ProgramId}' is writable" +
        (session.MadeWritableUtc is { } at
            ? Invariant($": it was opened read-only, and an open_program with writable:true made it writable at {at:o} for every caller holding this id")
            : "") +
        ", so this script would be journaled and what it changed could be saved. Nothing was stored or run. " +
        "open_program with separateCopy:true gives a read-only copy under an id of its own, which nothing saves: run it there, " +
        "or drop expectReadOnly to run it here.";

    // Where it threw and what it printed first, which is often the one clue to how far it got (D130). What a script did
    // before it threw stands, so on a read-only program its caller needs the notice as much as one whose script ended. A
    // script with no effects never started, and changed nothing.
    internal static McpException Failure(
        GhidraScriptFailedException failed, bool writable, string sha256, string folder, DateTime? madeWritableUtc = null)
    {
        var text = new StringBuilder(failed.Message);
        // Frames that alternate do not fold into a count, so a deep recursion's stack alone passed the ceiling (D131).
        var stack = failed.ScriptStack.Length <= StackCap
            ? failed.ScriptStack
            : Truncate.Text(failed.ScriptStack, 0, StackCap).Text.TrimEnd('\n')
                + Invariant($"\n(the first {StackCap} of the stack's {failed.ScriptStack.Length} characters)");
        if (stack.Length > 0)
        {
            text.Append('\n').Append(stack);
        }
        var printed = Printed(failed.Stdout, failed.Stderr, sha256, folder, Math.Max(0, PrintedCap - stack.Length));
        AppendPrinted(text, "It printed before it failed", printed.Stdout, failed.Stdout.Length, printed.StdoutFile);
        AppendPrinted(text, "On standard error", printed.Stderr, failed.Stderr.Length, printed.StderrFile);
        if (!writable && failed.Effects is not null)
        {
            text.Append('\n').Append(ReadOnlyNotice);
        }
        if (writable && MadeWritableNotice(madeWritableUtc, started: failed.Effects is not null) is { } madeWritable)
        {
            text.Append('\n').Append(madeWritable);
        }
        return new McpException(text.ToString(), failed);
    }

    private static void AppendPrinted(StringBuilder text, string what, string shown, int total, string? file)
    {
        if (total == 0)
        {
            return;
        }
        text.Append('\n').Append(what)
            .Append(file is null ? ":\n" : Invariant($" ({shown.Length} of {total} characters here, all of them in {file}):\n"))
            .Append(shown.TrimEnd('\n'));
    }

    // What a script prints shares a reply with its effects rows and with the escaping JSON adds, under the host's ceiling of
    // 50,000 characters a result (D131), so it takes three quarters of the budget a text reply has.
    internal const int PrintedCap = Truncate.SoftCapChars * 3 / 4;

    // A failure's frames come out of the same budget, and take at most a quarter of it.
    internal const int StackCap = PrintedCap / 4;

    // A file, because a script's output has no offset to read on from: it exists once, in this reply (D130). Out of the
    // consumer's folders, as nothing here is worth keeping past its reading.
    private static readonly string OutputFolder = Path.Combine(Path.GetTempPath(), "ghidrasharp-mcp", "script-output");

    private static readonly TimeSpan OutputKept = TimeSpan.FromDays(7);

    internal sealed record PrintedOutput(string Stdout, string Stderr, string? StdoutFile, string? StderrFile);

    /// <summary>
    /// What fits under <paramref name="cap"/> of what a script printed, cut at a line, and each stream that did not fit
    /// written whole to a file in <paramref name="folder"/>. Standard error keeps a quarter of the room when both are long.
    /// </summary>
    internal static PrintedOutput Printed(string stdout, string stderr, string sha256, string folder, int cap = PrintedCap)
    {
        if (stdout.Length + stderr.Length <= cap)
        {
            return new PrintedOutput(stdout, stderr, null, null);
        }
        var errRoom = Math.Min(stderr.Length, Math.Max(cap / 4, cap - stdout.Length));
        var stamp = Invariant(
            $"{sha256[..Math.Min(12, sha256.Length)]}-{DateTime.UtcNow:yyyyMMdd'T'HHmmssfff}-{Guid.NewGuid().ToString("N")[..8]}");
        var (outShown, outFile) = Spill(stdout, cap - errRoom, folder, stamp + ".stdout.txt");
        var (errShown, errFile) = Spill(stderr, errRoom, folder, stamp + ".stderr.txt");
        return new PrintedOutput(outShown, errShown, outFile, errFile);
    }

    private static (string Shown, string? File) Spill(string text, int room, string folder, string name)
    {
        if (text.Length <= room)
        {
            return (text, null);
        }
        var path = Path.Combine(folder, name);
        try
        {
            Directory.CreateDirectory(folder);
            SweepOld(folder);
            File.WriteAllText(path, text, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // Better past the host's ceiling, where it can still keep the text, than cut with nowhere to read the rest.
            return (text, null);
        }
        return (Truncate.Text(text, 0, room).Text, path);
    }

    private static void SweepOld(string folder)
    {
        foreach (var old in new DirectoryInfo(folder).EnumerateFiles("*.txt"))
        {
            try
            {
                if (DateTime.UtcNow - old.LastWriteTimeUtc > OutputKept)
                {
                    old.Delete();
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                // one a reader holds goes next time
            }
        }
    }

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
        MarkupJournal journal, bool journaled, ProgramSession session, string? source, string outcome, int? stdoutBytes, string? stderr, string? error,
        ScriptEffects? effects)
    {
        if (!journaled)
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

        // Imports have to precede the class, and they already do when written at the top of the snippet, so the class opens
        // on the line of the first statement and every line keeps its number: a compile error or a stack frame names the
        // caller's line, not one shifted by a wrapper the caller never saw. A `package` line cannot survive at all, as the
        // script is compiled from a scratch directory, and leaves its line blank.
        var classOpen = $"public class {generatedClassName} extends GhidraScript {{ @Override public void run() throws Exception {{ ";
        var lines = new List<string>();
        var header = true;               // still in the zone where imports may appear
        foreach (var line in text.ReplaceLineEndings("\n").Split('\n'))
        {
            var trimmed = line.TrimStart();
            if (header)
            {
                if (trimmed.StartsWith("package ", StringComparison.Ordinal))
                {
                    lines.Add("");
                    continue;
                }
                // A comment or a blank line above the imports must not end the header zone: a snippet
                // that opens with "// what this does" would otherwise leave every following import
                // inside run(), where it is not legal Java and the failure names a missing class.
                if (trimmed.StartsWith("import ", StringComparison.Ordinal) || trimmed.Length == 0
                    || trimmed.StartsWith("//", StringComparison.Ordinal))
                {
                    lines.Add(line.TrimEnd());
                    continue;
                }
                header = false;
                lines.Add(classOpen + line.TrimEnd());
                continue;
            }
            // An import below the first statement cannot be hoisted — Java has no such position — so it
            // would be wrapped into run(), where javac's complaint is "the class could not be found",
            // naming the generated class and not the misplaced line. Say which line it was instead.
            if (trimmed.StartsWith("import ", StringComparison.Ordinal))
            {
                throw new McpException(
                    $"imports must come before the code: '{line.Trim()}' appears after a statement, and Java " +
                    "has nowhere to put it. Move every import to the top of the snippet, or use fully-qualified names.");
            }
            lines.Add(line.TrimEnd());
        }
        if (header)
        {
            lines.Add(classOpen);        // a snippet of nothing but comments still compiles
        }
        lines[0] = "import ghidra.app.script.GhidraScript; " + lines[0];
        return (generatedClassName + ".java", string.Join('\n', lines) + "\n} }\n");
    }

    [GeneratedRegex(@"\bclass\s+([A-Za-z_]\w*)\s+extends\s+(?:GhidraScript|HeadlessScript)\b")]
    private static partial Regex ScriptClass();

    [GeneratedRegex(@"\bclass\s+([A-Za-z_]\w*)(?:\s*<[^>]*>)?\s+extends\s+([A-Za-z_][\w.]*)")]
    private static partial Regex ForeignScriptClass();
}

using System.ComponentModel;
using System.ComponentModel.DataAnnotations;
using System.Text.Json;
using System.Text.Json.Nodes;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

/// <summary>
/// Markup that records findings back onto the program. Every mutation marks the session dirty and is
/// journaled with what it replaced; all require a program opened with writable:true. A save is
/// journaled too: without that line the log cannot say which of its edits reached the project. It
/// speaks only for edits since the last writable open, because a JVM can end with edits unsaved.
/// </summary>
/// <remarks>
/// Journaled AFTER the write succeeds, not before. An entry for an edit that never happened actively
/// lies — it makes a name look agent-set when it is not, and a revert built on it would restore
/// something that was never there — while a missing entry merely omits. Of the two failure modes, the
/// one that under-claims is the safe one. <c>run_script</c> is the deliberate exception: there the
/// record is forensic and the code is arbitrary, so a failed run is exactly what must be kept.
/// The residual window — the write lands, the process dies before the append — is accepted; closing
/// it would mean moving the journal inside the server, which is what D6 keeps it out of.
/// <para>
/// A write waits for the session's one turn, sends its RPC, and keeps the turn until its line is down
/// (D42). A cancel in that wait means it never happened. Once sent, the engine does it whether or not
/// anyone still waits, so the RPC takes the turn's token and not the caller's, and the line still follows.
/// </para>
/// </remarks>
[McpServerToolType]
public sealed partial class AnnotationTools
{
    [McpServerTool(Name = "rename", ReadOnly = false, Destructive = true, Idempotent = true, OpenWorld = false)]
    [Description(
        "Rename a symbol — a function, label or global — identified by its address or by its current " +
        "name. Journaled; needs a writable program.")]
    public static async Task<string> Rename(
        SessionManager sessions,
        MarkupJournal journal,
        [Description("The program_id to edit.")] string programId,
        [Description(
            "Address of the symbol (hex, with or without 0x — the form other tools return works), or " +
            "its current name. Prefix an address with 0x when a symbol of that literal name may also " +
            "exist; an unprefixed value that means both is refused rather than guessed, as is a name " +
            "several symbols have.")]
        string addressOrCurrentName,
        [Description("The new name.")] string name,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var s = lease.Session;
        RequireWritable(s);
        // The turn first: those reads queue behind whatever holds the engine, and only a call waiting on a turn gives way to a forced close.
        using var turn = await lease.TakeWriteTurnAsync(ct).ConfigureAwait(false);
        var address = await ResolveTargetAsync(s.Client, addressOrCurrentName, ct).ConfigureAwait(false);
        var replaced = await s.Client.RenameSymbolAtAsync(address, name, turn.Closing).ConfigureAwait(false);
        s.NoteEdit();
        var unrecorded = await RecordAsync(() => journal.AppendRenameAsync(s.StoreKey, address, replaced, name), EditUnrecorded).ConfigureAwait(false);
        return WithNotice($"renamed (was {replaced ?? "unnamed"})", unrecorded);
    }

    [McpServerTool(Name = "define_function", ReadOnly = false, Destructive = true, Idempotent = true, OpenWorld = false)]
    [Description(
        "Decode code at an address and make a function there, for code analysis did not reach. Decoding follows " +
        "the flow from that address and nothing is re-analyzed, so what the new function calls is decoded but not " +
        "made a function: define those too, or run analyze. A jump is followed where a call is not: one into code no function " +
        "holds takes that code into the body, so a routine this one ends by jumping to, a tail call, is absorbed. body then has " +
        "more than one range and notice names where each further one starts; define_function there takes it out again, with " +
        "carved_from naming this function, and defining the target first, or analyze, does the same. " +
        "Decoding also stops where the flow meets a word that does not decode, " +
        "defined data or memory that does not exist: the function then ends short of that place, decoding_stopped " +
        "lists each with Ghidra's reason, and the Error bookmark decoding left stays in the program, where list_bookmarks " +
        "reads it. decoding_stopped is empty when the flow ended in code. An address or name that cannot take a function is a normal reply with " +
        "defined false: refusal is one of not_in_memory, no_bytes, unaligned, already_a_function, defined_data, " +
        "inside_instruction, undecodable, conflict, name_refused, not_a_function, and the program stays as it was, " +
        "except after not_a_function: Ghidra refused the function once the code was decoded, and that code stays, " +
        "counted as an unsaved change, with no journal line, so replay_markup does not put it back; notice says so. " +
        "conflict means the bytes decode, and the instruction or its delay slot would run over code or data already " +
        "there, which is a question about the layout and not about whether they are code. Inside " +
        "another function's body it takes what it reaches out of that function, and carved_from names it. unaligned " +
        "goes by what the processor's language declares, and SH-2's declares no alignment. " +
        "Journaled; needs a writable program.")]
    public static async Task<object> DefineFunction(
        SessionManager sessions,
        MarkupJournal journal,
        [Description("The program_id to edit.")] string programId,
        [Description("Where the function starts, hex.")] string address,
        [Description("Its name; omit for Ghidra's default.")] string? name = null,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var s = lease.Session;
        RequireWritable(s);
        using var turn = await lease.TakeWriteTurnAsync(ct).ConfigureAwait(false);
        var outcome = await s.Client.DefineFunctionAsync(address, name, turn.Closing).ConfigureAwait(false);
        return await AnswerDefineFunctionAsync(s, journal, outcome).ConfigureAwait(false);
    }

    [McpServerTool(Name = "analyze", ReadOnly = false, Destructive = true, Idempotent = false, OpenWorld = false)]
    [Description(
        "Run Ghidra's auto-analysis again, as the import ran it, for code it did not reach then: after define_function or a " +
        "script decoded code, what that code calls and refers to is followed, and the code it calls is made functions. Over " +
        "the whole program, or over start..end, which analysis looks at again and may follow code out of. analyzerOptions " +
        "switches analyzers on or off for this run alone, as open_program's do for an import, and each is put back as it was " +
        "afterwards; an unknown name is refused with the registered ones, and one that declines this program is not_applicable. " +
        "The reply counts functions and instructions before and after. It can take as long as the import's analysis did, and " +
        "every other call on this program waits for it. What it made is an unsaved change like any edit, and save_program " +
        "keeps it. Journaled, and replay_markup does not run it again, so call analyze after a replay that put code back. " +
        "Needs a writable program.")]
    public static async Task<object> Analyze(
        SessionManager sessions,
        MarkupJournal journal,
        [Description("The program_id to analyze.")] string programId,
        [Description(
            "Analyzer name to true or false, for this run alone. Omitted, analysis runs with what the program has, which is " +
            "what its import was told.")]
        IReadOnlyDictionary<string, bool>? analyzerOptions = null,
        [Description("Where the range starts, hex; give end too, or neither for the whole program.")] string? start = null,
        [Description("Where the range ends, hex, included.")] string? end = null,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(start) != string.IsNullOrWhiteSpace(end))
        {
            throw new McpException("a range needs both start and end; give neither to analyze the whole program");
        }
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var s = lease.Session;
        RequireWritable(s);
        using var turn = await lease.TakeWriteTurnAsync(ct).ConfigureAwait(false);
        // Nothing is counted against the limit while a run of analysis is first in line, so an ordinary call first shows
        // the engine answers, as run_script's does (D51).
        using (var either = CancellationTokenSource.CreateLinkedTokenSource(ct, turn.Closing))
        {
            await s.Client.ListMemoryBlocksAsync(either.Token).ConfigureAwait(false);
        }
        var run = await s.Client.AnalyzeAsync(analyzerOptions, start, end, turn.Closing).ConfigureAwait(false);
        s.NoteEdit();
        var notice = await RecordAsync(() => journal.AppendAnalyzeAsync(s.StoreKey, run, start, end), AnalysisUnrecorded).ConfigureAwait(false);
        return new
        {
            range = string.IsNullOrWhiteSpace(start) ? null : new { start = AddressForm.Normalize(start), end = AddressForm.Normalize(end) },
            analyzers = run.Analyzers.Count == 0
                ? null
                : run.Analyzers.Select(a => new { name = a.Name, enabled = a.Enabled, status = a.Status }).ToList(),
            functions = new { before = run.FunctionsBefore, after = run.FunctionsAfter },
            instructions = new { before = run.InstructionsBefore, after = run.InstructionsAfter },
            elapsed_ms = (long)run.Elapsed.TotalMilliseconds,
            notice,
        };
    }

    /// <summary>Whether a refusal came after decoding, whose code stays in the program (D113).</summary>
    internal static bool DecodedBeforeRefusing(DefineFunctionOutcome outcome) => outcome.Refusal == "not_a_function";

    internal static async Task<object> AnswerDefineFunctionAsync(ProgramSession s, MarkupJournal journal, DefineFunctionOutcome outcome)
    {
        string? notice = null;
        if (outcome.Refusal is null)
        {
            s.NoteEdit();
            notice = await RecordAsync(
                () => journal.AppendDefineFunctionAsync(s.StoreKey, outcome.Entry!, outcome.CarvedFrom, outcome.Name!), EditUnrecorded).ConfigureAwait(false);
            notice = Joined(AbsorbedByJump(outcome), notice);
        }
        else if (DecodedBeforeRefusing(outcome))
        {
            // Unsaved like any edit, so a close asks for force and a suspension keeps the JVM.
            s.NoteEdit();
            notice = DecodedUnrecorded;
        }
        return new
        {
            defined = outcome.Refusal is null,
            refusal = outcome.Refusal,
            reason = outcome.Reason,
            entry = outcome.Entry,
            name = outcome.Name,
            body = outcome.Body.Select(r => new { start = r.Start, end = r.End }).ToList(),
            instruction_count = outcome.InstructionCount,
            carved_from = outcome.CarvedFrom,
            decoding_stopped = outcome.DecodingStopped.Select(stop => new { at = stop.Address, reason = stop.Reason }).ToList(),
            notice,
        };
    }

    // Ghidra follows a jump into code no function holds and stops at a call, so a body in more than one range is the usual
    // mark of a tail-called routine taken in. The ranges are named, not judged: a function can be split for other reasons.
    internal static string? AbsorbedByJump(DefineFunctionOutcome outcome)
    {
        var elsewhere = outcome.Body.Where(r => r.Start != outcome.Entry).Select(r => r.Start).ToList();
        return elsewhere.Count == 0 || outcome.Body.Count < 2
            ? null
            : $"The body is {outcome.Body.Count} ranges. A jump into code no function holds is followed into the body, so a range " +
              $"that starts elsewhere than the entry can be another routine, one this function ends by jumping to: {string.Join(", ", elsewhere)}. " +
              $"If one is, define_function at its start takes it out of this function, with carved_from naming {outcome.Entry}, and " +
              "analyze splits it off too.";
    }

    private static string? Joined(string? first, string? second) =>
        first is null ? second : second is null ? first : $"{first} {second}";

    // Which symbol the caller meant, as an address — so the journal records where the edit landed and
    // not whatever spelling reached the tool. "abcd0000" is both a valid address and a legal name, and
    // every address this API hands out is bare hex, so a syntactic guess renames the wrong symbol on
    // real input. Both readings are resolved and a genuine collision is refused, not decided: this
    // tool writes, and a silently wrong write is the failure worth two read-only calls to avoid.
    private static async Task<string> ResolveTargetAsync(GhidraClient client, string target, CancellationToken ct)
    {
        if (target.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            return target;   // spelled as an address; nothing to resolve
        }

        var named = await client.ListSymbolsAsync(exactName: target, ct: ct).ConfigureAwait(false);
        var atAddress = await SymbolsAtAsync(client, target, ct).ConfigureAwait(false);

        // Both readings hitting the SAME symbol is not a collision — a symbol named after its own
        // address is odd, not ambiguous, and refusing it would be pedantry with no wrong answer behind it.
        if (named.Count > 0 && atAddress.Count > 0 && named[0].Address != atAddress[0].Address)
        {
            throw new McpException(
                $"'{target}' is both an address in this program and the name of a symbol at " +
                $"{named[0].Address}; say which — '0x{target}' for the address, or rename the symbol " +
                "by an unambiguous name first");
        }
        var namedAt = named.Select(n => n.Address).Distinct(StringComparer.Ordinal).ToList();
        if (namedAt.Count > 1)
        {
            throw new McpException(
                $"'{target}' names {namedAt.Count} symbols, at {string.Join(", ", namedAt)}: say which by its address");
        }
        if (named.Count > 0)
        {
            return named[0].Address;
        }
        if (atAddress.Count > 0)
        {
            return target;
        }
        throw new McpException(
            $"'{target}' names no symbol, and no symbol sits at that address — check list_symbols");
    }

    // An argument that is not an address at all is a name, not an error: the caller is told so by
    // ResolveTargetAsync in the caller's own terms.
    private static async Task<IReadOnlyList<GhidraSymbol>> SymbolsAtAsync(
        GhidraClient client, string address, CancellationToken ct)
    {
        try
        {
            return await client.GetSymbolsAtAsync(address, ct).ConfigureAwait(false);
        }
        catch (GhidraException e) when (e is not GhidraServerDiedException)
        {
            return [];
        }
    }

    [McpServerTool(Name = "comment", ReadOnly = false, Destructive = true, Idempotent = true, OpenWorld = false)]
    [Description("Set a comment of the given type (Eol, Pre, Post, Plate, Repeatable) at an address; empty text clears it. Journaled; needs a writable program.")]
    public static async Task<string> Comment(
        SessionManager sessions,
        MarkupJournal journal,
        [Description("The program_id to edit.")] string programId,
        [Description("The address (hex).")] string address,
        [Description("The comment text; empty clears it.")] string text,
        [Description("Comment type: Eol (default), Pre, Post, Plate, or Repeatable."), AllowedValues("Eol", "Pre", "Post", "Plate", "Repeatable")] string commentType = "Eol",
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var s = lease.Session;
        RequireWritable(s);
        var type = ParseCommentType(commentType);
        using var turn = await lease.TakeWriteTurnAsync(ct).ConfigureAwait(false);
        var replaced = await s.Client.SetCommentAsync(address, type, text, turn.Closing).ConfigureAwait(false);
        s.NoteEdit();
        var unrecorded = await RecordAsync(() => journal.AppendCommentAsync(s.StoreKey, address, type.ToString(), replaced, text), EditUnrecorded)
            .ConfigureAwait(false);
        return WithNotice(replaced is null ? "comment set" : "comment replaced", unrecorded);
    }

    [McpServerTool(Name = "bookmark", ReadOnly = false, Destructive = true, Idempotent = true, OpenWorld = false)]
    [Description("Add a Note bookmark at an address, with an optional category and note. Journaled; needs a writable program.")]
    public static async Task<string> Bookmark(
        SessionManager sessions,
        MarkupJournal journal,
        [Description("The program_id to edit.")] string programId,
        [Description("The address (hex).")] string address,
        [Description("Optional note text.")] string? note = null,
        [Description("Optional category.")] string? category = null,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var s = lease.Session;
        RequireWritable(s);
        using var turn = await lease.TakeWriteTurnAsync(ct).ConfigureAwait(false);
        var replaced = await s.Client
            .SetBookmarkAsync(address, note ?? "", category ?? "", BookmarkType.Note, turn.Closing).ConfigureAwait(false);
        s.NoteEdit();
        var unrecorded = await RecordAsync(
            () => journal.AppendBookmarkAsync(s.StoreKey, address, nameof(BookmarkType.Note), category ?? "", replaced, note), EditUnrecorded)
            .ConfigureAwait(false);
        return WithNotice(replaced is null ? "bookmarked" : "bookmark replaced", unrecorded);
    }

    [McpServerTool(Name = "set_type", ReadOnly = false, Destructive = true, Idempotent = true, OpenWorld = false)]
    [Description(
        "Apply a named data type at an address (by name or path). The type takes its whole length there and clears what stood on " +
        "those bytes, data or an instruction; the reply says what that was. To take a type off without placing one, clear_data, " +
        "which refuses an instruction. Journaled; needs a writable program.")]
    public static async Task<string> SetType(
        SessionManager sessions,
        MarkupJournal journal,
        [Description("The program_id to edit.")] string programId,
        [Description("Where to apply the type (hex).")] string address,
        [Description("Type name or path, e.g. 'float' or '/MyStructs/Header'.")] string type,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var s = lease.Session;
        RequireWritable(s);
        using var turn = await lease.TakeWriteTurnAsync(ct).ConfigureAwait(false);
        var applied = await s.Client.ApplyDataTypeAsync(address, type, turn.Closing).ConfigureAwait(false);
        s.NoteEdit();
        var unrecorded = await RecordAsync(
            () => journal.AppendSetTypeAsync(s.StoreKey, address, applied.ResolvedPath, applied.Displaced, applied.Replaced, type), EditUnrecorded)
            .ConfigureAwait(false);
        // Replaced names data only, and the clear that took it can have taken code too.
        return WithNotice(
            applied switch
            {
                { Replaced: { } data, Displaced: "instruction" } => $"type applied (was {data}, and an instruction)",
                { Replaced: { } data } => $"type applied (was {data})",
                { Displaced: "instruction" } => "type applied (was an instruction)",
                _ => "type applied",
            },
            unrecorded);
    }

    [McpServerTool(Name = "save_program", ReadOnly = false, Destructive = true, Idempotent = true, OpenWorld = false)]
    [Description(
        "Persist what this program's JVM holds to its project on disk; needs a writable program. Before a program's first " +
        "save the store copies its project aside as the import left it, which open_program asImported opens, for an " +
        "import the store recorded; the reply says when the store holds no such copy, as for an entry imported before it " +
        "kept them. Journaled: " +
        "that line says the edits since the last writable_open line reached the project, and says nothing " +
        "of edits above that line, which went with the JVM that held them if no save came first.")]
    public static async Task<string> SaveProgram(
        SessionManager sessions,
        MarkupJournal journal,
        [Description("The program_id to save.")] string programId,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var s = lease.Session;
        RequireWritable(s);
        var engine = await s.Client.PingAsync(ct).ConfigureAwait(false);
        using var turn = await lease.TakeWriteTurnAsync(ct).ConfigureAwait(false);
        // A forced close would cut the save off with the engine still going to do it, so it waits, for as long as
        // a caller does: one who left has nobody to tell, and a save stuck behind a read must not hold the close (D77).
        lease.StopGivingWay();
        using var callerLeft = ct.Register(lease.GiveWay);
        // Before the RPC, unlike any edit's line. A missing edit line only omits, but with no trace of a save
        // that landed unconfirmed, the next open would say flatly that its edits are not in the project (D49).
        // A JVM that died while this waited for the turn cannot save, and its line would make what went with it read
        // as unknown: the RPC alone fails as any call on a dead JVM does.
        string? asImportedNotKept = null;
        if (s.Server is { HasExited: false })
        {
            // Under the write turn, so no other save of this program runs beside the copy, and before the save replaces
            // what the import wrote (D-B1-2).
            asImportedNotKept = await Task.Run(() => sessions.KeepAsImportedBeforeSave(s, turn.Closing), turn.Closing).ConfigureAwait(false);
            try
            {
                await journal.AppendSaveAttemptAsync(s.StoreKey).ConfigureAwait(false);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                // The I/O error alone reads as a failed save that may have half landed, and says nothing of the way out.
                throw new McpException(
                    $"Nothing was saved: the journal did not take the line a save leaves before it is sent ({e.Message}), and " +
                    "a save it cannot know of would let a later open call these edits lost. Make the journal writable and save again.",
                    e);
            }
            s.NoteSaveSent();
        }
        try
        {
            await s.Client.SaveProgramAsync(turn.Closing).ConfigureAwait(false);
        }
        catch (GhidraException refused) when (refused is not GhidraServerDiedException)
        {
            s.NoteSaveRefused();
            throw;
        }
        s.NoteSaved();
        var saved = asImportedNotKept is not null
            ? $"saved. The program as imported could not be copied aside before this, its first save ({asImportedNotKept}), so " +
              "open_program asImported has nothing to open for it"
            : sessions.SayNoCopyAsImported(s)
                ? "saved. The store holds no copy of this program as imported, so open_program asImported has nothing to " +
                  $"open for it: {PersistStore.NoAsImportedCause}. list_store says as_imported of each entry"
                : "saved";
        return WithNotice(saved, await RecordAsync(() => journal.AppendSaveAsync(s.StoreKey, engine.GhidraVersion), SaveUnrecorded).ConfigureAwait(false));
    }

    [McpServerTool(Name = "replay_markup", ReadOnly = false, Destructive = true, Idempotent = true, OpenWorld = false)]
    [Description(
        "Compare the journal's last word on each place with what this program holds and, with dryRun false, write " +
        "the difference, in the order define_function, set_type, rename, comment, bookmark. For a project rebuilt " +
        "after its markup was made, and as a check: on a program that already carries its journal, a dry run should " +
        "find everything existing. A pass with completed true counts every line under applied, existing, conflict, failed, unmapped or " +
        "refused, per kind, or under journal.records, journal.damaged or journal.superseded, and only what was not " +
        "clean has a row. conflict means the place holds a value the journal never recorded, or that a type's bytes " +
        "reach code or data past its first byte; onConflict says whose stands, and keeping the journal's writes a line " +
        "with actor replay holding what it displaced. A second replay " +
        "writes nothing. run_script lines are refused and never run; their rows name calls the text mentions, which is " +
        "a hint and not proof. Writing needs a writable program, and save_program keeps it. A journal that refuses a line " +
        "does not make the reply a failure: what was written is counted, notice says what the journal lacks, and a pass " +
        "stops at a refused line holding what it displaced, with completed false and no line after it counted.")]
    public static async Task<object> ReplayMarkup(
        SessionManager sessions,
        MarkupJournal journal,
        [Description("The program_id to compare with its journal.")] string programId,
        [Description("Read and report, writing nothing. Defaults to true.")] bool dryRun = true,
        [Description("Who wins where the program holds a value the journal never recorded: keep_journal (default), since analysis can be run again and the journal cannot, or keep_program."), AllowedValues("keep_journal", "keep_program")] string onConflict = "keep_journal",
        [Description("Row offset to start the page at.")] int offset = 0,
        [Description(Paginate.LimitDescription)] int limit = 100,
        CancellationToken ct = default)
    {
        if (onConflict is not ("keep_journal" or "keep_program"))
        {
            throw new McpException($"unknown onConflict '{onConflict}'; use keep_journal or keep_program");
        }
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var s = lease.Session;
        if (!dryRun)
        {
            RequireWritable(s);
        }
        // The one turn for the whole pass: compare-then-write holds only if no other edit lands in between (D42).
        using var turn = dryRun ? null : await lease.TakeWriteTurnAsync(ct).ConfigureAwait(false);
        var history = await journal.ReadAsync(s.StoreKey, ct).ConfigureAwait(false);
        var fold = MarkupFold.Of(history);
        var baseline = ImportLines.Compare(history);
        var journalSha = await journal.DigestAsync(s.StoreKey, ct).ConfigureAwait(false);
        var replay = new MarkupReplay(s, journal, fold, dryRun, onConflict == "keep_journal", turn?.Closing ?? ct);
        var completed = false;
        string? lineRefused = null;
        try
        {
            completed = await replay.RunAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            // A pass cut off has still written what it wrote.
            if (!dryRun && (completed || replay.Wrote))
            {
                lineRefused = await RecordAsync(
                    () => journal.AppendReplayAsync(
                        s.StoreKey,
                        journalSha,
                        replay.Report(journalSha, s.ImageBase, onConflict, baseline, offset, limit).Digest,
                        onConflict,
                        completed,
                        replay.Total(MarkupReplay.Applied),
                        replay.Total(MarkupReplay.Conflict)),
                    ReplayUnrecorded,
                    "this pass's replay line").ConfigureAwait(false);
            }
        }
        // Answered as a failure, the writes would read as not made, and a caller would act on a program that holds them.
        var notice = string.Join(' ', new[] { replay.Unrecorded, lineRefused }.OfType<string>());
        return replay.Report(journalSha, s.ImageBase, onConflict, baseline, offset, limit, notice.Length == 0 ? null : notice).Reply;
    }

    [McpServerTool(Name = "markup_history", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "The append-only journal of this program, oldest first and paginated: each edit with what it replaced, " +
        "each script run and its outcome, each import, writable_open and save. A writable_open is a new JVM " +
        "taking the project from disk. An edit above the last import is not in this project, an edit with no " +
        "save between it and the next writable_open is lost, and one below the last save may be. A save_attempt " +
        "with no save after it was sent and may have landed, so the edits above it are unknown. A row with " +
        "v:1 comes from an earlier format: " +
        "old_captured:false there means the replaced value was not recorded, not that nothing was there. " +
        "kinds, since, until and fromProgram each keep only the rows they match, and together only the rows all of them " +
        "match; total then counts the rows kept and unfiltered_total the whole journal. A filtered view is not the " +
        "journal: whether an edit reached the project is said by the import, writable_open, save_attempt and save rows " +
        "around it, and any filter can drop them, one by kind or source always and a bound in time where they lie outside " +
        "it. So read the journal unfiltered, or those kinds too over a span wide enough to hold them, before calling an " +
        "edit saved or lost. newestFirst pages from the last row back.")]
    public static async Task<object> MarkupHistory(
        SessionManager sessions,
        MarkupJournal journal,
        [Description("The program_id to query.")] string programId,
        [Description("Also return each stored script's text on its run_script row.")] bool includeScriptSource = false,
        [Description("Row offset to start the page at, counted in the rows kept and in the order asked for.")] int offset = 0,
        [Description(Paginate.LimitDescription)] int limit = 100,
        [Description("Only rows of these kinds, as [\"rename\", \"comment\"]; omitted, every kind."), HistoryFilter.Kinds] string[]? kinds = null,
        [Description("Only rows written at or after this UTC instant, as a row's ts prints it: 2026-01-31T12:00:00Z. A date alone, 2026-01-31, is from that day's first instant. A row with no ts is left out.")] string? since = null,
        [Description("Only rows written at or before this UTC instant, as a row's ts prints it. A date alone is through that day's last instant, so one date as since and until keeps that day. A row with no ts is left out.")] string? until = null,
        [Description("Only the rows transfer_markup wrote from this program: its program_id, or the source such a row names.")] string? fromProgram = null,
        [Description("The newest row first; false, the default, is oldest first.")] bool newestFirst = false,
        CancellationToken ct = default)
    {
        // Before any session is touched: a mistyped kind must not pay for bringing a suspended program back.
        var filter = HistoryFilter.Parse(kinds, since, until, fromProgram);
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var s = lease.Session;
        var all = await journal.ReadAsync(s.StoreKey, ct).ConfigureAwait(false);
        var page = HistoryPage(all, filter, newestFirst, offset, limit);
        var rows = new List<MarkupEntry>(page.Items.Count);
        foreach (var row in page.Items)
        {
            // Only for the page in hand, and only on request: this is the text kept out of the rows.
            var replied = SnakeCased(row);
            rows.Add(includeScriptSource && row.Kind == MarkupEntry.RunScriptKind && row.Detail("source") is { } source
                ? replied with { ScriptSource = await journal.ReadScriptSourceAsync(source, ct).ConfigureAwait(false) }
                : replied);
        }
        return page with { Items = rows };
    }

    /// <summary>The page of a journal a filter and an order leave, with the journal's own count beside the filtered one (D-B2-2).</summary>
    internal static Page<MarkupEntry> HistoryPage(IReadOnlyList<MarkupEntry> all, HistoryFilter filter, bool newestFirst, int offset, int limit)
    {
        var kept = filter.Filters ? all.Where(filter.Keeps) : all;
        var ordered = (newestFirst ? kept.Reverse() : kept).ToList();
        return Paginate.Of(ordered, offset, limit) with { UnfilteredTotal = filter.Filters ? all.Count : null };
    }

    // The journal keeps the field names its lines were written with, engineVersion and scriptPath among them and fileOffset
    // in an import's memory plan, and a reply spells every field in snake_case (D55).
    private static MarkupEntry SnakeCased(MarkupEntry row) =>
        row.Details is null
            ? row
            : row with
            {
                Details = row.Details.ToDictionary(
                    field => JsonNamingPolicy.SnakeCaseLower.ConvertName(field.Key),
                    field => field.Key == "placement" ? WithPlanAsReplied(field.Value) : field.Value,
                    StringComparer.Ordinal),
            };

    private static JsonElement WithPlanAsReplied(JsonElement placement)
    {
        if (JsonNode.Parse(placement.GetRawText()) is not JsonObject fields || fields["memory_plan"] is not JsonArray plan)
        {
            return placement;
        }
        fields["memory_plan"] = JsonSerializer.SerializeToNode(
            MemoryPlanEntry.Reply(plan.Deserialize<List<MemoryPlanEntry>>()), McpJsonUtilities.DefaultOptions);
        return JsonSerializer.SerializeToElement(fields, McpJsonUtilities.DefaultOptions);
    }

    // What a landed edit or save is answered with when the journal refused its line. Answered as a failure, it would
    // be made again, and a missing line only omits, which the reply says (D22).
    private const string EditUnrecorded = "The edit is in the program, but markup_history will not list it and replay_markup will not put it back.";

    private const string AnalysisUnrecorded =
        "What analysis made is in the program, and save_program keeps it, but markup_history will not list the run and open_program " +
        "will not count it.";

    private const string SaveUnrecorded = "The save reached the project, but the journal will count the edits it covered as save_unknown, not as saved.";

    // The replay line is what tells an open what a pass wrote and, if it completed, that the journal's edits are in this project again (MarkupSummary).
    private const string ReplayUnrecorded =
        "What the pass wrote is in this JVM, and save_program keeps it, but open_program will not know the pass ran: after a new " +
        "import it still says the journal's edits are not in this project, and it counts none of what the pass wrote as unsaved. " +
        "A later replay_markup finds what this pass wrote existing, and does not write it again.";

    // Ghidra refused the function after the decoding was committed (D113), and no line replays that code (D119).
    private const string DecodedUnrecorded =
        "The code decoded on the way stays in the program, with any Error bookmark decoding left, and save_program keeps it. No " +
        "journal line holds it, so markup_history will not list it and replay_markup will not put it back.";

    private static async Task<string?> RecordAsync(Func<Task> append, string unrecorded, string line = "its line")
    {
        try
        {
            await append().ConfigureAwait(false);
            return null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return $"The journal did not take {line} ({e.Message}). {unrecorded}";
        }
    }

    private static string WithNotice(string reply, string? notice) => notice is null ? reply : $"{reply}. {notice}";

    private static void RequireWritable(ProgramSession s)
    {
        if (!s.Writable)
        {
            throw new McpException("open_program with writable:true to edit");
        }
    }

    internal static CommentType ParseCommentType(string? value)
    {
        if (value is null)
        {
            return CommentType.Eol;
        }
        // The names first: Enum.Parse alone also takes "1" and "Eol,Pre", and lands them on a real member.
        return Enum.GetNames<CommentType>().Contains(value, StringComparer.OrdinalIgnoreCase)
            ? Enum.Parse<CommentType>(value, ignoreCase: true)
            : throw new McpException($"unknown commentType '{value}'; use Eol, Pre, Post, Plate, or Repeatable");
    }
}

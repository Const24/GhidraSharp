using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;

namespace Const24.GhidraSharp.Mcp.Markup;

/// <summary>One thing a replay has to say about a place, because a count alone would not be enough to act on.</summary>
internal sealed record ReplayRow
{
    /// <summary>The edit's kind, or <c>run_script</c>.</summary>
    [JsonPropertyName("kind")] public required string Kind { get; init; }

    /// <summary>The bucket this row is counted under.</summary>
    [JsonPropertyName("outcome")] public required string Outcome { get; init; }

    /// <summary>Where, or <c>null</c> on a script.</summary>
    [JsonPropertyName("address")] public string? Address { get; init; }

    /// <summary>Why, from a closed set: the refusals of <c>define_function</c>, those in <see cref="ReplayReason"/> and on a line in another form those in <see cref="OtherForm"/>.</summary>
    [JsonPropertyName("reason")] public string? Reason { get; init; }

    /// <summary>On a line in another form: where it stands in the journal, counted from 0, its offset in markup_history read unfiltered and oldest first.</summary>
    [JsonPropertyName("line")] public int? Line { get; init; }

    /// <summary>A comment's type, on a comment's row.</summary>
    [JsonPropertyName("slot")] public string? Slot { get; init; }

    /// <summary>What the program holds there.</summary>
    [JsonPropertyName("current")] public string? Current { get; init; }

    /// <summary>What the journal wants there.</summary>
    [JsonPropertyName("wanted")] public string? Wanted { get; init; }

    /// <summary>On a conflict, whose value stands after this call: <c>journal</c> or <c>program</c>.</summary>
    [JsonPropertyName("kept")] public string? Kept { get; init; }

    /// <summary><c>true</c> when the line says a function stood there and none does now: a seed for the next import.</summary>
    [JsonPropertyName("function_missing")] public bool? FunctionMissing { get; init; }

    /// <summary>The engine's own words.</summary>
    [JsonPropertyName("detail")] public string? Detail { get; init; }

    /// <summary>When a script ran.</summary>
    [JsonPropertyName("ts")] public string? Timestamp { get; init; }

    /// <summary>The hash of a script's text, as the journal keeps it.</summary>
    [JsonPropertyName("script_sha256")] public string? ScriptSha256 { get; init; }

    /// <summary>How a script ended; absent when no line says.</summary>
    [JsonPropertyName("script_outcome")] public string? ScriptOutcome { get; init; }

    /// <summary><c>false</c> when the journal holds no text of a script, as for one whose text could not be read.</summary>
    [JsonPropertyName("source_kept")] public bool? SourceKept { get; init; }

    /// <summary>Calls that change a program which a script's text names. A hint: an empty list proves nothing.</summary>
    [JsonPropertyName("mentions")] public IReadOnlyList<string>? Mentions { get; init; }
}

/// <summary>Reasons a replay gives of its own; a <c>define_function</c> refusal is passed on under its own code.</summary>
internal static class ReplayReason
{
    public const string ValueDiffers = "value_differs";
    public const string InstructionInRange = "instruction_in_range";
    public const string DataInRange = "data_in_range";
    public const string NoSymbol = "no_symbol";
    public const string DuplicateName = "duplicate_name";
    public const string RejectedName = "rejected_name";
    public const string NameDidNotHold = "name_did_not_hold";
    public const string UnresolvedType = "unresolved_type";
    public const string OtherBase = "other_base";
    public const string UnknownSlot = "unknown_slot";
    public const string EngineRefused = "engine_refused";
}

/// <summary>
/// One pass of a journal's fold over one program: each place is compared before anything is written, so a place
/// that already holds what the journal wants takes no write and no line, and a second pass finds nothing to do.
/// </summary>
internal sealed partial class MarkupReplay(
    ProgramSession session,
    MarkupJournal journal,
    JournalFold fold,
    bool dryRun,
    bool keepJournal,
    CancellationToken ct)
{
    public const string Applied = "applied";
    public const string Existing = "existing";
    public const string Conflict = "conflict";
    public const string Failed = "failed";
    public const string Unmapped = "unmapped";
    public const string Refused = "refused";
    public const string InOtherForm = "other_form";

    private const string Source = "USER_DEFINED";
    private const string Placeholder = "DEFAULT";

    private readonly GhidraClient _client = session.Client;
    private readonly Dictionary<string, SortedDictionary<string, int>> _counts = new()
    {
        [Applied] = [],
        [Existing] = [],
        [Conflict] = [],
        [Failed] = [],
        [Unmapped] = [],
        [Refused] = [],
        [InOtherForm] = [],
    };

    private readonly List<ReplayRow> _rows = [];
    // Each type the journal places, spelled as the engine names it where it stands, with the journal line that placed it last.
    private readonly Dictionary<string, int> _journalTypes = fold.Edits
        .Where(edit => edit.Kind == MarkupEntry.SetTypeKind)
        .GroupBy(TypeAt)
        .ToDictionary(placed => placed.Key, placed => placed.Max(edit => edit.Line));
    private int _scriptsMentioningChange;
    // The comments at each address, read before any of them is written.
    private readonly Dictionary<string, GhidraComments> _comments = new(StringComparer.Ordinal);
    // Lines a dry run counts by what writing would do, unchecked: each names a type a define_struct line this replay
    // states before it makes, which a dry run does not write, so the store has no such type to ask about.
    private int _uncheckedInDryRun;
    // Where this pass made a function, by its line or with a stub, and in a dry run where it counted one as made (D279).
    private readonly HashSet<string> _made = new(StringComparer.Ordinal);

    /// <summary>
    /// Walk every type definition, every edit and then every script, stopping between them if <paramref name="caller"/> leaves. <c>false</c>
    /// when the journal refused a line holding what a write displaced, after which nothing more is written.
    /// </summary>
    public async Task<bool> RunAsync(CancellationToken caller)
    {
        // Named before anything is written, so a pass that stops still names each (D219).
        foreach (var other in fold.InOtherForm ?? [])
        {
            Count(InOtherForm, other.Kind, new ReplayRow
            {
                Kind = other.Kind,
                Outcome = InOtherForm,
                Address = other.Address,
                Line = other.Line,
                Reason = other.Reason,
                Detail = OtherFormDetail(other),
            });
        }
        // Where the journal holds a type line, its type lines and set_type lines replay as a journal of their own where the
        // set_type pass stands: after the functions, whose bodies data must not cut, and before the names, which label it.
        var typesReplayed = !fold.InJournalOrder;
        foreach (var edit in fold.Edits)
        {
            caller.ThrowIfCancellationRequested();
            if (!typesReplayed && edit.Kind != MarkupEntry.DefineFunctionKind)
            {
                typesReplayed = true;
                if (!await ReplayInJournalOrderAsync(caller).ConfigureAwait(false))
                {
                    return false;
                }
            }
            if (fold.InJournalOrder && edit.Kind == MarkupEntry.SetTypeKind)
            {
                continue;
            }
            await PlaceAsync(edit).ConfigureAwait(false);
            if (Unrecorded is not null)
            {
                return false;
            }
        }
        if (!typesReplayed && !await ReplayInJournalOrderAsync(caller).ConfigureAwait(false))
        {
            return false;
        }
        foreach (var script in fold.Scripts)
        {
            await RefuseAsync(script).ConfigureAwait(false);
        }
        Completed = true;
        return true;
    }

    /// <summary>Whether the pass reached the end of the fold, so that every line of the journal is counted somewhere.</summary>
    public bool Completed { get; private set; }

    /// <summary>Whether this pass wrote to the program, so that a pass cut off still has a line to leave.</summary>
    public bool Wrote { get; private set; }

    /// <summary>What the journal could not record of this pass, for the caller, who holds the only copy; <c>null</c> when it took every line.</summary>
    public string? Unrecorded { get; private set; }

    /// <summary>How many fell in <paramref name="bucket"/>, across every kind.</summary>
    public int Total(string bucket) => _counts[bucket].Values.Sum();

    /// <summary>The report, with one page of its rows.</summary>
    public (object Reply, string Digest) Report(string journalSha256, string? imageBase, string onConflict, object? baseline, int offset, int limit, string? notice = null)
    {
        var body = new
        {
            format = 1,
            sha256 = session.Sha256,
            image_base = imageBase,
            dry_run = dryRun,
            on_conflict = onConflict,
            journal = new
            {
                sha256 = journalSha256,
                entries = fold.Entries,
                records = fold.Records,
                damaged = fold.Damaged,
                superseded = fold.Superseded,
            },
            applied = _counts[Applied],
            existing = _counts[Existing],
            conflict = _counts[Conflict],
            failed = _counts[Failed],
            unmapped = _counts[Unmapped],
            refused = _counts[Refused],
            other_form = _counts[InOtherForm],
        };
        var digest = Convert.ToHexStringLower(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new { body, rows = _rows })));
        return (new
        {
            body.format,
            body.sha256,
            body.image_base,
            body.dry_run,
            // Beside the digest, as on the pass's replay line: a pass that stopped counts no line after the stop (D120).
            completed = Completed,
            body.on_conflict,
            body.journal,
            body.applied,
            body.existing,
            body.conflict,
            body.failed,
            body.unmapped,
            body.refused,
            body.other_form,
            baseline,
            report_sha256 = digest,
            rows = Paginate.Of(_rows, offset, limit),
            note = Note(),
            notice,
        }, digest);
    }

    private string Note()
    {
        var note = new StringBuilder(dryRun
            ? "Nothing was written: the buckets say what writing would do, except that a define_function may still be refused when tried."
            : "Written to this JVM: save_program keeps it.");
        if (_uncheckedInDryRun > 0)
        {
            note.Append(FormattableString.Invariant(
                $" Counted as applied unchecked: {_uncheckedInDryRun}, the lines that name a type a define_struct line of this replay makes, which a dry run does not write."));
        }
        if (fold.Scripts.Count > 0)
        {
            note.Append(FormattableString.Invariant(
                $" {fold.Scripts.Count} script runs are on record and none was run, so what they did is not replayed; {_scriptsMentioningChange} name a call that changes a program, which is a hint from their text and not proof either way."));
        }
        if (fold.InOtherForm is { Count: > 0 } other)
        {
            note.Append(FormattableString.Invariant(
                $" {other.Count} lines are in a form this version does not write, 0.7.0's or a shape no tool of it writes, and none was applied: each has a row of outcome other_form whose line is its offset in markup_history."));
        }
        if (fold.Analyses > 0)
        {
            note.Append(FormattableString.Invariant(
                $" {fold.Analyses} runs of analyze are on record and none was run again, so the functions they made are back only where an edit names them; analyze after this replay follows the code it put back."));
        }
        return note.ToString();
    }

    private async Task PlaceAsync(FoldedEdit edit)
    {
        if (UnderOtherBase(edit) is { } now)
        {
            Count(Failed, edit, new ReplayRow { Kind = edit.Kind, Outcome = Failed, Address = edit.Address, Reason = ReplayReason.OtherBase, Current = now, Wanted = edit.ImportBase });
            return;
        }
        AddressDescription where;
        try
        {
            where = await _client.DescribeAddressAsync(edit.Address, ct).ConfigureAwait(false);
        }
        catch (GhidraException e) when (e is not GhidraServerDiedException)
        {
            Count(Failed, edit, new ReplayRow { Kind = edit.Kind, Outcome = Failed, Address = edit.Address, Reason = ReplayReason.EngineRefused, Detail = e.Message });
            return;
        }
        if (where.MemoryBlock is null)
        {
            Count(Unmapped, edit, new ReplayRow { Kind = edit.Kind, Outcome = Unmapped, Address = edit.Address });
            return;
        }

        var place = where.Address;
        try
        {
            await (edit.Kind switch
            {
                MarkupEntry.DefineFunctionKind => DefineAsync(edit, place),
                MarkupEntry.SetTypeKind => SetTypeAsync(edit, place),
                MarkupEntry.RenameKind => RenameAsync(edit, place),
                MarkupEntry.CommentKind => CommentAsync(edit, place),
                _ => BookmarkAsync(edit, place),
            }).ConfigureAwait(false);
        }
        catch (GhidraException e) when (e is not GhidraServerDiedException)
        {
            // A read or a write no closer reason is given for: the line fails and the pass goes on (D275). Each of these
            // methods counts its line last, so none is counted twice.
            Count(Failed, edit, new ReplayRow
            {
                Kind = edit.Kind,
                Outcome = Failed,
                Address = edit.Address,
                Reason = ReplayReason.EngineRefused,
                Slot = edit.Slot,
                Wanted = edit.Wanted,
                Detail = e.Message,
            });
        }
    }

    // As RecordDisplacedAsync: the layout a replace took is on record nowhere else.
    private async Task RecordReplacedTypesAsync(FoldedType type, string stood)
    {
        try
        {
            await journal.AppendDefineStructAsync(session.StoreKey, type.Definition, type.Types, stood, MarkupEntry.ReplayActor).ConfigureAwait(false);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Unrecorded =
                $"The journal did not take the line holding what this pass displaced ({e.Message}): the define_struct replaced {stood}, " +
                "and this reply is the only record of that. The pass stopped there, so nothing after it " +
                "was written; what was is counted above, is in this JVM, and save_program keeps it. A replay_markup once the journal " +
                "takes lines finds that existing and goes on from there.";
        }
    }

    private async Task DefineAsync(FoldedEdit edit, string place)
    {
        var symbols = await _client.GetSymbolsAtAsync(place, ct).ConfigureAwait(false);
        if (symbols.Any(symbol => symbol.SymbolType == "Function"))
        {
            // The function stands, but a name its line gave it may not.
            if (edit.Wanted is null)
            {
                Count(StoodOrMade(edit, place), edit);
            }
            else
            {
                await RenameAsync(edit, place).ConfigureAwait(false);
            }
            return;
        }
        if (dryRun)
        {
            _made.Add(place);
            Count(Applied, edit);
            return;
        }
        DefineFunctionOutcome outcome;
        try
        {
            outcome = await _client.DefineFunctionAsync(edit.InstructionSetBit ? AddressForm.WithLowBit(place) : place, edit.Wanted, ct).ConfigureAwait(false);
        }
        catch (GhidraException e) when (e is not GhidraServerDiedException)
        {
            // The server can fail such a call after the decoding is committed, and what it decoded stays.
            NoteWrite();
            throw;
        }
        if (outcome.Refusal is null)
        {
            NoteWrite();
            _made.Add(place);
            _made.UnionWith(outcome.AlsoMade.Select(also => also.Entry));
            if (outcome.CarvedFrom is { } holder)
            {
                await RecordDisplacedAsync(edit, holder, outcome.Name, carved: true).ConfigureAwait(false);
            }
            Count(Applied, edit);
            return;
        }
        if (AnnotationTools.DecodedBeforeRefusing(outcome))
        {
            NoteWrite();
        }
        var bucket = outcome.Refusal == "not_in_memory" ? Unmapped : Failed;
        Count(bucket, edit, new ReplayRow { Kind = edit.Kind, Outcome = bucket, Address = edit.Address, Reason = outcome.Refusal, Detail = outcome.Reason });
    }

    // What a define_function line counts where its function stands: a stub's definition of this pass can have made it, and
    // the dry run, which made nothing, counted the line applied (D279).
    private string StoodOrMade(FoldedEdit edit, string place) =>
        edit.Kind == MarkupEntry.DefineFunctionKind && _made.Contains(place) ? Applied : Existing;

    private async Task SetTypeAsync(FoldedEdit edit, string place)
    {
        // The caller's spelling is what the engine parses; it refuses a resolved path. The path is what compares.
        var spelled = edit.Wanted!;
        var wanted = TypeName(edit.ResolvedType ?? spelled);
        var data = await _client.GetDataAtAsync(place, ct).ConfigureAwait(false);
        // Bare bytes answer with a type called undefined, and undefined4 gives a size with no claim about what it holds:
        // the line that laid it finds it, and any other line writes over it.
        var current = data.Defined ? data.DataType : null;
        var standing = ReplayRule.Of(current, wanted, [.. edit.HeldEarlier.Select(TypeName)], ClaimsNothing(current));
        if (standing == Standing.Existing)
        {
            Count(Existing, edit);
            return;
        }
        DataTypePreview taking;
        try
        {
            taking = await _client.PreviewDataTypeAsync(place, spelled, ct).ConfigureAwait(false);
        }
        catch (GhidraException e) when (e is not GhidraServerDiedException)
        {
            Count(Failed, edit, new ReplayRow { Kind = edit.Kind, Outcome = Failed, Address = edit.Address, Reason = TypeRefusal(e), Wanted = spelled, Detail = e.Message });
            return;
        }
        // The type that defines nothing is a clear (D181), and bytes that hold nothing already are what it wants: without
        // this every pass would count the line applied and write it again.
        var clears = wanted == Undefined;
        if (clears && taking.Displaced == "none")
        {
            Count(Existing, edit);
            return;
        }
        // A type's bytes run past the place it starts, and what they take there was never compared with anything.
        // Unless the line is a clear that took an instruction starting here: analysis decodes that code again at every
        // import, so finding it is the journal's own past, as finding the type a clear took is.
        var ownCode = clears && edit.TookCode && AddressForm.Normalize(taking.FirstInstruction) == edit.Address;
        var onCode = taking.FirstInstruction is not null && !ownCode;
        // Unless it is the journal's own other line, as of two types that overlap the later line is the one that stood.
        var turnOfTaken = TakenTypeAt(taking.Replaced, edit.Address) is { } taken && _journalTypes.TryGetValue(taken, out var turn) ? turn : (int?)null;
        if (!onCode && turnOfTaken > _journalTypes[TypeAt(edit)])
        {
            Count(Existing, edit);
            return;
        }
        var onDataPastStart = !onCode && turnOfTaken is null && taking.Replaced?.Contains(" at ", StringComparison.Ordinal) == true;
        var row = onCode || onDataPastStart || standing == Standing.Conflict
            ? new ReplayRow
            {
                Kind = edit.Kind,
                Outcome = Conflict,
                Address = edit.Address,
                Reason = onCode ? ReplayReason.InstructionInRange : onDataPastStart ? ReplayReason.DataInRange : ReplayReason.ValueDiffers,
                Current = onDataPastStart ? taking.Replaced : current,
                Wanted = wanted,
                Kept = keepJournal ? "journal" : "program",
                Detail = onCode ? $"keeping the journal clears the code from {taking.FirstInstruction}" : null,
            }
            : null;
        if (dryRun || (row is not null && !keepJournal))
        {
            Count(row is null ? Applied : Conflict, edit, row);
            return;
        }
        AppliedDataType applied;
        try
        {
            applied = await _client.ApplyDataTypeAsync(place, spelled, ct).ConfigureAwait(false);
        }
        catch (GhidraException e) when (e is not GhidraServerDiedException)
        {
            Count(Failed, edit, new ReplayRow { Kind = edit.Kind, Outcome = Failed, Address = edit.Address, Reason = TypeRefusal(e), Wanted = spelled, Detail = e.Message });
            return;
        }
        NoteWrite();
        if (applied.Displaced != "none")
        {
            await RecordDisplacedAsync(edit, applied.Replaced ?? applied.Displaced, spelled).ConfigureAwait(false);
        }
        Count(row is null ? Applied : Conflict, edit, row);
    }

    private async Task RenameAsync(FoldedEdit edit, string place)
    {
        var wanted = edit.Wanted!;
        var symbols = await _client.GetSymbolsAtAsync(place, ct).ConfigureAwait(false);
        if (symbols.FirstOrDefault(symbol => symbol.IsPrimary) is not { } primary)
        {
            // A dry run makes no function, and the wet pass finds the one this pass made there to name.
            if (_made.Contains(place))
            {
                Count(Applied, edit);
                return;
            }
            await LabelAsync(edit, place, wanted).ConfigureAwait(false);
            return;
        }

        var stood = StoodOrMade(edit, place);
        var standing = ReplayRule.Of(primary.Name, wanted, edit.HeldEarlier, primary.Source == Placeholder);
        // Ghidra computes such a name on each read and stores none, so there is nothing to pin, and it refuses to (D261).
        if (primary.Source == Placeholder && (standing == Standing.Existing || await IsTheLineOfAThunkAsync(edit, place).ConfigureAwait(false)))
        {
            Count(stood, edit);
            return;
        }
        if (standing == Standing.Existing)
        {
            // Analysis gave it the same name, which later analysis could take back. Writing the name changes its
            // source and nothing a reader compares, so this stays an existing with no line of its own.
            if (!dryRun && primary.Source != Source)
            {
                try
                {
                    await _client.RenameSymbolAtAsync(place, wanted, ct).ConfigureAwait(false);
                }
                catch (GhidraException e) when (e is not GhidraServerDiedException)
                {
                    Count(Failed, edit, new ReplayRow { Kind = edit.Kind, Outcome = Failed, Address = edit.Address, Reason = ReplayReason.RejectedName, Current = primary.Name, Wanted = wanted, Detail = e.Message });
                    return;
                }
                NoteWrite();
            }
            Count(stood, edit);
            return;
        }
        // Of a function this pass made too: it took the name of a label that stood there, which this write takes away.
        var row = standing == Standing.Conflict
            ? new ReplayRow
            {
                Kind = edit.Kind,
                Outcome = Conflict,
                Address = edit.Address,
                Reason = ReplayReason.ValueDiffers,
                Current = primary.Name,
                Wanted = wanted,
                Kept = keepJournal ? "journal" : "program",
            }
            : null;
        if (dryRun || (row is not null && !keepJournal))
        {
            Count(row is null ? Applied : Conflict, edit, row);
            return;
        }
        try
        {
            await _client.RenameSymbolAtAsync(place, wanted, ct).ConfigureAwait(false);
        }
        catch (GhidraException e) when (e is not GhidraServerDiedException)
        {
            var reason = e.Message.Contains("already used", StringComparison.Ordinal) ? ReplayReason.DuplicateName : ReplayReason.RejectedName;
            Count(Failed, edit, new ReplayRow { Kind = edit.Kind, Outcome = Failed, Address = edit.Address, Reason = reason, Current = primary.Name, Wanted = wanted, Detail = e.Message });
            return;
        }
        NoteWrite();
        if (row is not null)
        {
            await RecordDisplacedAsync(edit, primary.Name, wanted).ConfigureAwait(false);
        }
        var after = await _client.GetSymbolsAtAsync(place, ct).ConfigureAwait(false);
        if (after.FirstOrDefault(symbol => symbol.IsPrimary)?.Name != wanted)
        {
            Count(Failed, edit, new ReplayRow { Kind = edit.Kind, Outcome = Failed, Address = edit.Address, Reason = ReplayReason.NameDidNotHold, Current = primary.Name, Wanted = wanted });
            return;
        }
        Count(row is null ? Applied : Conflict, edit, row);
    }

    // define_function keeps no caller's name on a stub that only jumps away, so the name its line holds is one Ghidra computed
    // then, or a label's that stood there. The first, written, would stand there as the caller's, and the stub follow its
    // target no more; a label's name comes back by its rename line alone.
    private async Task<bool> IsTheLineOfAThunkAsync(FoldedEdit edit, string place) =>
        edit.Kind == MarkupEntry.DefineFunctionKind
        && (await _client.GetFunctionAtAsync(place, includeCallers: false, ct).ConfigureAwait(false)).ThunkTargetEntry is not null;

    // Fresh analysis found no symbol here, and the name is still worth having. A function name recorded as replaced
    // says a function stood here, which a label cannot bring back: that is a seed for the next import.
    private async Task LabelAsync(FoldedEdit edit, string place, string wanted)
    {
        var row = new ReplayRow
        {
            Kind = edit.Kind,
            Outcome = Applied,
            Address = edit.Address,
            Reason = ReplayReason.NoSymbol,
            Wanted = wanted,
            FunctionMissing = edit.HeldEarlier.Any(old => old.StartsWith("FUN_", StringComparison.Ordinal)) ? true : null,
        };
        if (!dryRun)
        {
            try
            {
                await _client.CreateLabelAsync(place, wanted, ct).ConfigureAwait(false);
            }
            catch (GhidraException e) when (e is not GhidraServerDiedException)
            {
                Count(Failed, edit, row with { Outcome = Failed, Reason = ReplayReason.RejectedName, Detail = e.Message });
                return;
            }
            NoteWrite();
        }
        Count(Applied, edit, row);
    }

    private async Task CommentAsync(FoldedEdit edit, string place)
    {
        if (StatedSlot(edit) is not { } slot)
        {
            Count(Failed, edit, new ReplayRow { Kind = edit.Kind, Outcome = Failed, Address = edit.Address, Reason = ReplayReason.UnknownSlot, Slot = edit.Slot });
            return;
        }
        var wanted = edit.Wanted ?? "";
        var current = TextOf(await CommentsAtAsync(edit.Address, place).ConfigureAwait(false), slot);
        var standing = ReplayRule.Of(current, wanted, edit.HeldEarlier);
        if (standing == Standing.Existing)
        {
            Count(Existing, edit);
            return;
        }
        var row = standing == Standing.Conflict
            ? new ReplayRow
            {
                Kind = edit.Kind,
                Outcome = Conflict,
                Address = edit.Address,
                Reason = ReplayReason.ValueDiffers,
                Slot = slot.ToString(),
                Current = current,
                Wanted = wanted,
                Kept = keepJournal ? "journal" : "program",
            }
            : null;
        if (!dryRun && (standing != Standing.Conflict || keepJournal))
        {
            await _client.SetCommentAsync(place, slot, wanted, ct).ConfigureAwait(false);
            NoteWrite();
            if (standing == Standing.Conflict)
            {
                await RecordDisplacedAsync(edit, current, wanted).ConfigureAwait(false);
            }
        }
        Count(standing == Standing.Conflict ? Conflict : Applied, edit, row);
    }

    // The comments at one address are read once, before any of them is written, so a dry run decides as a wet one does
    // where two lines name one slot in two spellings.
    private async Task<GhidraComments> CommentsAtAsync(string address, string place)
    {
        if (!_comments.TryGetValue(address, out var present))
        {
            _comments[address] = present = await _client.GetCommentsAsync(place, ct).ConfigureAwait(false);
        }
        return present;
    }

    private async Task BookmarkAsync(FoldedEdit edit, string place)
    {
        var present = await _client.GetBookmarksAsync(place, ct).ConfigureAwait(false);
        var match = present.FirstOrDefault(mark => mark.Type == edit.BookmarkType && mark.Category == edit.Category);
        var wanted = edit.Wanted ?? "";
        var standing = match is null ? Standing.Apply : ReplayRule.Of(match.Comment, wanted, edit.HeldEarlier);
        if (standing == Standing.Existing)
        {
            Count(Existing, edit);
            return;
        }
        var row = standing == Standing.Conflict
            ? new ReplayRow
            {
                Kind = edit.Kind,
                Outcome = Conflict,
                Address = edit.Address,
                Reason = ReplayReason.ValueDiffers,
                Current = match?.Comment,
                Wanted = wanted,
                Kept = keepJournal ? "journal" : "program",
            }
            : null;
        if (!dryRun && (row is null || keepJournal))
        {
            if (!Enum.TryParse<BookmarkType>(edit.BookmarkType, out var type))
            {
                Count(Failed, edit, new ReplayRow { Kind = edit.Kind, Outcome = Failed, Address = edit.Address, Reason = ReplayReason.EngineRefused, Detail = $"unknown bookmark type '{edit.BookmarkType}'" });
                return;
            }
            await _client.SetBookmarkAsync(place, wanted, edit.Category!, type, ct).ConfigureAwait(false);
            NoteWrite();
            if (row is not null)
            {
                await RecordDisplacedAsync(edit, match?.Comment, wanted).ConfigureAwait(false);
            }
        }
        Count(row is null ? Applied : Conflict, edit, row);
    }

    private async Task RefuseAsync(RecordedScript script)
    {
        var text = script.Source is { } source ? await journal.ReadScriptSourceAsync(source, ct).ConfigureAwait(false) : null;
        var bytes = Encoding.UTF8.GetBytes(text ?? "");
        var mentions = ScriptMentions.Of(text);
        if (mentions.Count > 0)
        {
            _scriptsMentioningChange++;
        }
        _counts[Refused][MarkupEntry.RunScriptKind] = _counts[Refused].GetValueOrDefault(MarkupEntry.RunScriptKind) + 1;
        _rows.Add(new ReplayRow
        {
            Kind = MarkupEntry.RunScriptKind,
            Outcome = Refused,
            Timestamp = script.Timestamp,
            ScriptSha256 = Convert.ToHexStringLower(SHA256.HashData(bytes)),
            ScriptOutcome = script.Outcome,
            SourceKept = text is null ? false : null,
            Mentions = mentions,
        });
    }

    private void NoteWrite()
    {
        session.NoteEdit();
        Wrote = true;
    }

    // The line is the only record of what the write displaced, so a pass that goes on past a refused one displaces more
    // values with no record either, as a save the journal cannot record is not sent (D110, D119).
    private async Task RecordDisplacedAsync(FoldedEdit edit, string? old, string? @new, bool carved = false)
    {
        try
        {
            await journal.AppendReplayEditAsync(session.StoreKey, edit, old, @new).ConfigureAwait(false);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // A function made inside another leaves that one standing, with less code, and old is its entry. The caller
            // says which: a define_function line can also just rename the function standing at its place.
            var displaced = carved
                ? $"took its code out of the function at {old}"
                : $"replaced {old ?? "nothing"}";
            Unrecorded =
                $"The journal did not take the line holding what this pass displaced ({e.Message}): the {edit.Kind} at {edit.Address} " +
                $"{displaced}, and this reply is the only record of that. The pass stopped there, so nothing after it " +
                "was written; what was is counted above, is in this JVM, and save_program keeps it. A replay_markup once the journal " +
                "takes lines finds that existing and goes on from there.";
        }
    }

    private void Count(string bucket, FoldedEdit edit, ReplayRow? row = null) => Count(bucket, edit.Kind, row);

    private void Count(string bucket, string kind, ReplayRow? row = null)
    {
        _counts[bucket][kind] = _counts[bucket].GetValueOrDefault(kind) + 1;
        if (row is not null)
        {
            _rows.Add(row);
        }
    }

    // Only a type no name or spelling resolves is unresolved, as one a script made is on a rebuilt program; the engine's
    // refusal of a type it found, data held short (D215) or bytes past the memory, is its own.
    private static string TypeRefusal(GhidraException refused) =>
        refused is UnknownDataTypeException ? ReplayReason.UnresolvedType : ReplayReason.EngineRefused;

    // A line keeps a type's full path or its name as the caller spelled it, and the listing prints the bare name.
    private static string TypeName(string type) => type[(type.LastIndexOf('/') + 1)..];

    private const string Undefined = "undefined";

    private static bool ClaimsNothing(string? type) => type?.StartsWith(Undefined, StringComparison.Ordinal) == true;

    /// <summary>
    /// The journal with each address a line carries made the program's own print of it, in <see cref="AddressForm"/>'s
    /// form, asked once per address before anything is written: two spellings the program reads as one address are one
    /// place, and one offset in two spaces stays two (D218). An address the engine refuses keeps its text, and so
    /// does a format 1 line's symbol name.
    /// </summary>
    internal static async Task<IReadOnlyList<MarkupEntry>> ResolvedAsync(ProgramSession session, IReadOnlyList<MarkupEntry> entries, CancellationToken ct)
    {
        var printed = new Dictionary<string, string>(StringComparer.Ordinal);
        var resolved = new List<MarkupEntry>(entries.Count);
        foreach (var entry in entries)
        {
            if (entry.Address is not { } address || !AddressForm.ReadsAsAddress(address))
            {
                resolved.Add(entry);
                continue;
            }
            if (!printed.TryGetValue(address, out var print))
            {
                try
                {
                    print = AddressForm.Normalize((await session.Client.DescribeAddressAsync(address, ct).ConfigureAwait(false)).Address) ?? address;
                }
                catch (GhidraException e) when (e is not GhidraServerDiedException)
                {
                    print = address;
                }
                printed[address] = print;
            }
            resolved.Add(print == address ? entry : entry with { Address = print });
        }
        return resolved;
    }

    private static string TypeAt(FoldedEdit edit) => $"{TypeName(edit.ResolvedType ?? edit.Wanted!)} at {edit.Address}";

    // What the engine says a type's bytes would take, as TypeAt spells a journal line's type: the engine prints the
    // place without its space, which is the line's own.
    private static string? TakenTypeAt(string? replaced, string address) =>
        MarkupFold.TakenAt(replaced, address).ToList() is [(var name, { } at)] ? $"{name} at {at}" : null;

    // The image base the program stands at, where the edit was written under another.
    private string? UnderOtherBase(FoldedEdit edit) =>
        edit.ImportBase is { } recorded && AddressForm.Normalize(session.ImageBase) is { } now && recorded != now ? now : null;

    private static CommentType? StatedSlot(FoldedEdit edit) =>
        Enum.TryParse<CommentType>(edit.Slot, ignoreCase: true, out var slot) ? slot : null;

    private static string OtherFormDetail(OtherFormLine line) => line.Reason switch
    {
        OtherForm.FormatOne => "a line with no v, in the form 0.7.0 wrote, which this version does not replay: nothing was written for it",
        OtherForm.OtherFormat => "a line of a format this version does not write, which it does not replay: nothing was written for it",
        OtherForm.OtherKind => $"a line of kind {line.Kind}, which no tool of this version writes, so it does not replay it: nothing was written for it",
        _ => $"a {line.Kind} line with no {line.Field}, which this version writes on every {line.Kind} line, so it does not replay it: nothing was written for it",
    };

    private static string TextOf(GhidraComments comments, CommentType slot) => slot switch
    {
        CommentType.Eol => comments.Eol,
        CommentType.Pre => comments.Pre,
        CommentType.Post => comments.Post,
        CommentType.Plate => comments.Plate,
        CommentType.Repeatable => comments.Repeatable,
        _ => throw new ArgumentOutOfRangeException(nameof(slot)),
    };
}

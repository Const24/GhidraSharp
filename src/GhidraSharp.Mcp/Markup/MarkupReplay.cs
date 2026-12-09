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

    /// <summary>Why, from a closed set: the refusals of <c>define_function</c> and those in <see cref="ReplayReason"/>.</summary>
    [JsonPropertyName("reason")] public string? Reason { get; init; }

    /// <summary>A comment's type, when it was recovered or assumed.</summary>
    [JsonPropertyName("slot")] public string? Slot { get; init; }

    /// <summary><c>true</c> when a comment went on a slot its line did not name, or a bookmark with no note a later line may have replaced is taken as standing.</summary>
    [JsonPropertyName("assumed")] public bool? Assumed { get; init; }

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

    /// <summary><c>false</c> when a script's line holds only a path, so its text is gone.</summary>
    [JsonPropertyName("source_kept")] public bool? SourceKept { get; init; }

    /// <summary>Calls that change a program which a script's text names. A hint: an empty list proves nothing.</summary>
    [JsonPropertyName("mentions")] public IReadOnlyList<string>? Mentions { get; init; }

    /// <summary>On a correction that settles no comment: the words of the format 1 comments standing at its address, each of which a text can name.</summary>
    [JsonPropertyName("standing")] public IReadOnlyList<string>? Standing { get; init; }

    /// <summary>On a format 1 comment whose slot the replay assumed or could not tell: the correction line that settles these words, to append with <c>&lt;slot&gt;</c> made the slot they stood in.</summary>
    [JsonPropertyName("correction")] public string? Correction { get; init; }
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
    public const string SlotRecovered = "slot_recovered";
    public const string SlotAssumed = "slot_assumed";
    public const string SlotAmbiguous = "slot_ambiguous";
    public const string CategoryAmbiguous = "category_ambiguous";
    public const string MaybeReplaced = "maybe_replaced";
    public const string UnknownSlot = "unknown_slot";
    public const string EngineRefused = "engine_refused";
    public const string NothingToSettle = "nothing_to_settle";
    public const string SlotContested = "slot_contested";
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
    };

    private readonly List<ReplayRow> _rows = [];
    // Each type the journal places, spelled as the engine names it where it stands, with the journal line that placed it last.
    private readonly Dictionary<string, int> _journalTypes = fold.Edits
        .Where(edit => edit.Kind == MarkupEntry.SetTypeKind)
        .GroupBy(TypeAt)
        .ToDictionary(placed => placed.Key, placed => placed.Max(edit => edit.Line));
    private int _scriptsMentioningChange;
    private ILookup<(string Kind, string Address, string? BookmarkType), FoldedEdit>? _annotations;
    private readonly Dictionary<FoldedEdit, CommentPlace> _commentPlaces = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<FoldedEdit, BookmarkPlace> _bookmarkPlaces = new(ReferenceEqualityComparer.Instance);
    // Lines a dry run counts by what writing would do, unchecked: each names a type a define_struct line this replay
    // states before it makes, which a dry run does not write, so the store has no such type to ask about.
    private int _uncheckedInDryRun;

    /// <summary>
    /// Walk every type definition, every edit and then every script, stopping between them if <paramref name="caller"/> leaves. <c>false</c>
    /// when the journal refused a line holding what a write displaced, after which nothing more is written.
    /// </summary>
    public async Task<bool> RunAsync(CancellationToken caller)
    {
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
        foreach (var correction in fold.Unsettled ?? [])
        {
            Count(Existing, MarkupEntry.CorrectionKind, new ReplayRow
            {
                Kind = MarkupEntry.CorrectionKind,
                Outcome = Existing,
                Address = correction.Address,
                Reason = correction.Reason,
                Slot = correction.Slot,
                Wanted = correction.Text,
                Standing = correction.Standing,
                Detail = UnsettledDetail(correction),
            });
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
        switch (edit.Kind)
        {
            case MarkupEntry.DefineFunctionKind:
                await DefineAsync(edit, place).ConfigureAwait(false);
                break;
            case MarkupEntry.SetTypeKind:
                await SetTypeAsync(edit, place).ConfigureAwait(false);
                break;
            case MarkupEntry.RenameKind:
                await RenameAsync(edit, place).ConfigureAwait(false);
                break;
            case MarkupEntry.CommentKind:
                await CommentAsync(edit, place).ConfigureAwait(false);
                break;
            default:
                await BookmarkAsync(edit, place).ConfigureAwait(false);
                break;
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
                Count(Existing, edit);
            }
            else
            {
                await RenameAsync(edit, place).ConfigureAwait(false);
            }
            return;
        }
        if (dryRun)
        {
            Count(Applied, edit);
            return;
        }
        var outcome = await _client.DefineFunctionAsync(edit.InstructionSetBit ? AddressForm.WithLowBit(place) : place, edit.Wanted, ct).ConfigureAwait(false);
        if (outcome.Refusal is null)
        {
            NoteWrite();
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
            await LabelAsync(edit, place, wanted).ConfigureAwait(false);
            return;
        }

        var standing = ReplayRule.Of(primary.Name, wanted, edit.HeldEarlier, primary.Source == Placeholder);
        if (standing == Standing.Existing)
        {
            // Analysis gave it the same name, which later analysis could take back. Writing the name changes its
            // source and nothing a reader compares, so this stays an existing with no line of its own.
            if (!dryRun && primary.Source != Source)
            {
                await _client.RenameSymbolAtAsync(place, wanted, ct).ConfigureAwait(false);
                NoteWrite();
            }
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
        var wanted = edit.Wanted ?? "";
        var assumed = edit.Slot is null;
        if (!assumed && StatedSlot(edit) is null)
        {
            Count(Failed, edit, new ReplayRow { Kind = edit.Kind, Outcome = Failed, Address = edit.Address, Reason = ReplayReason.UnknownSlot, Slot = edit.Slot });
            return;
        }
        if (assumed && wanted.Length == 0)
        {
            // A format 1 clear: nothing says of which slot, and nothing it wants is missing.
            Count(Existing, edit);
            return;
        }
        var placed = await CommentPlaceAsync(edit, place).ConfigureAwait(false);
        if (placed.Slot is not { } slot)
        {
            Count(Failed, edit, new ReplayRow
            {
                Kind = edit.Kind,
                Outcome = Failed,
                Address = edit.Address,
                Reason = ReplayReason.SlotAmbiguous,
                Wanted = wanted,
                Correction = CorrectionLine(edit.Address, wanted),
                Detail = "these words stand in no slot here that is not another line's, and Eol, where a line naming no slot goes, is " +
                    "another line's, so they were not written; the line in correction, appended with the slot they stood in, settles them there",
            });
            return;
        }
        if (placed.Found)
        {
            Count(Existing, edit, new ReplayRow
            {
                Kind = edit.Kind,
                Outcome = Existing,
                Address = edit.Address,
                Reason = ReplayReason.SlotRecovered,
                Slot = slot.ToString(),
                Wanted = wanted,
                Detail = edit.Settled
                    ? $"a correction line puts these words in {edit.Slot}, and the program holds them in {slot}, which no line naming its slot takes: " +
                        "they stay there, as the program outranks the correction, and nothing is written"
                    : null,
            });
            return;
        }
        var current = placed.Current;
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
                Assumed = assumed ? true : null,
                Current = current,
                Wanted = wanted,
                Kept = keepJournal ? "journal" : "program",
                Correction = assumed ? CorrectionLine(edit.Address, wanted) : null,
            }
            : assumed
                ? new ReplayRow
                {
                    Kind = edit.Kind,
                    Outcome = Applied,
                    Address = edit.Address,
                    Reason = ReplayReason.SlotAssumed,
                    Slot = slot.ToString(),
                    Assumed = true,
                    Wanted = wanted,
                    Correction = CorrectionLine(edit.Address, wanted),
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

    // The comments at one address are placed together, from one read taken before any of them is written, so a dry run
    // decides as a wet one does. A line naming a slot takes it. A format 1 comment a correction settled takes the slot the
    // correction names where that holds its words; else, as the program outranks the correction, a slot holding them
    // that no line naming its slot takes; else the correction's slot. A format 1 line, which names none, takes the slot
    // holding its words that no other line takes, else Eol where no other line takes that, else none: two lines in one
    // slot would put one line's words over the other's.
    private async Task<CommentPlace> CommentPlaceAsync(FoldedEdit edit, string place)
    {
        if (_commentPlaces.TryGetValue(edit, out var placed))
        {
            return placed;
        }
        var present = await _client.GetCommentsAsync(place, ct).ConfigureAwait(false);
        var beside = Beside(edit);
        var taken = new HashSet<CommentType>();
        var named = beside.Select(StatedSlot).OfType<CommentType>().ToHashSet();
        foreach (var stated in beside.Where(other => other.Slot is not null && !other.Settled))
        {
            if (StatedSlot(stated) is { } slot)
            {
                taken.Add(slot);
                _commentPlaces[stated] = new CommentPlace(slot, TextOf(present, slot), Found: false);
            }
        }
        var settled = beside.Where(other => other.Settled).ToList();
        // The fold leaves no stated line in a settled comment's slot, but a hand-written line naming it in another case,
        // which the fold keys apart; that line takes the slot, and the settled words are not written over it.
        foreach (var crowded in settled.Where(other => taken.Contains(StatedSlot(other)!.Value)).ToList())
        {
            _commentPlaces[crowded] = new CommentPlace(null, "", Found: false);
            settled.Remove(crowded);
        }
        foreach (var inItsSlot in settled.Where(other => TextOf(present, StatedSlot(other)!.Value) == other.Wanted).ToList())
        {
            taken.Add(StatedSlot(inItsSlot)!.Value);
            _commentPlaces[inItsSlot] = new CommentPlace(StatedSlot(inItsSlot), inItsSlot.Wanted!, Found: false);
            settled.Remove(inItsSlot);
        }
        foreach (var other in settled)
        {
            var found = Enum.GetValues<CommentType>()
                .Where(slot => !taken.Contains(slot) && !named.Contains(slot) && TextOf(present, slot) == other.Wanted)
                .Select(slot => (CommentType?)slot)
                .FirstOrDefault();
            var slot = found ?? StatedSlot(other)!.Value;
            taken.Add(slot);
            _commentPlaces[other] = new CommentPlace(slot, TextOf(present, slot), Found: found is not null);
        }
        foreach (var formatOne in beside.Where(other => other.Slot is null && !string.IsNullOrEmpty(other.Wanted)))
        {
            var found = Enum.GetValues<CommentType>()
                .Where(slot => !taken.Contains(slot) && TextOf(present, slot) == formatOne.Wanted)
                .Select(slot => (CommentType?)slot)
                .FirstOrDefault();
            var slot = found ?? (taken.Contains(CommentType.Eol) ? null : CommentType.Eol);
            if (slot is { } at)
            {
                taken.Add(at);
            }
            _commentPlaces[formatOne] = new CommentPlace(slot, slot is { } there ? TextOf(present, there) : "", Found: found is not null);
        }
        return _commentPlaces[edit];
    }

    // As the bookmarks of one type at one address. A format 1 line, which names no category, takes the bookmark holding
    // its words in a category no other line takes, else the empty category where no other line takes that, else none.
    // One with no note that a later line may have replaced is never written, as nothing says whether it still stands.
    private async Task<BookmarkPlace> BookmarkPlaceAsync(FoldedEdit edit, string place)
    {
        if (_bookmarkPlaces.TryGetValue(edit, out var placed))
        {
            return placed;
        }
        var present = (await _client.GetBookmarksAsync(place, ct).ConfigureAwait(false)).Where(mark => mark.Type == edit.BookmarkType).ToList();
        var beside = Beside(edit);
        var taken = beside.Select(other => other.Category).OfType<string>().ToHashSet(StringComparer.Ordinal);
        foreach (var stated in beside.Where(other => other.Category is not null))
        {
            _bookmarkPlaces[stated] = new BookmarkPlace(stated.Category, present.FirstOrDefault(mark => mark.Category == stated.Category), Found: false);
        }
        foreach (var formatOne in beside.Where(other => other.Category is null))
        {
            if (formatOne.MayBeReplaced)
            {
                _bookmarkPlaces[formatOne] = new BookmarkPlace(null, present.FirstOrDefault(), Found: false);
                continue;
            }
            var found = present.FirstOrDefault(mark => mark.Comment == (formatOne.Wanted ?? "") && !taken.Contains(mark.Category));
            var category = found?.Category ?? (taken.Contains("") ? null : "");
            if (category is not null)
            {
                taken.Add(category);
            }
            _bookmarkPlaces[formatOne] = new BookmarkPlace(category, found ?? present.FirstOrDefault(mark => mark.Category == category), Found: found is not null);
        }
        return _bookmarkPlaces[edit];
    }

    private async Task BookmarkAsync(FoldedEdit edit, string place)
    {
        var wanted = edit.Wanted ?? "";
        var placed = await BookmarkPlaceAsync(edit, place).ConfigureAwait(false);
        if (edit.MayBeReplaced)
        {
            // Taken as standing where the program holds a bookmark of its type here, which may be the one that replaced it.
            var stands = placed.Match is not null;
            Count(stands ? Existing : Failed, edit, new ReplayRow
            {
                Kind = edit.Kind,
                Outcome = stands ? Existing : Failed,
                Address = edit.Address,
                Reason = ReplayReason.MaybeReplaced,
                Assumed = stands ? true : null,
                Wanted = wanted,
                Detail = "a later bookmark line of its type here says it replaced nothing, which it also says over a bookmark with no note, " +
                    "so nothing says whether this one still stands, and it was not written",
            });
            return;
        }
        if (placed.Category is not { } category)
        {
            Count(Failed, edit, new ReplayRow
            {
                Kind = edit.Kind,
                Outcome = Failed,
                Address = edit.Address,
                Reason = ReplayReason.CategoryAmbiguous,
                Wanted = wanted,
                Detail = "no bookmark of its type here holds these words in a category that is not another line's, and the empty " +
                    "category, where a line naming no category goes, is another line's, so they were not written",
            });
            return;
        }
        var match = placed.Match;
        var standing = placed.Found ? Standing.Existing : match is null ? Standing.Apply : ReplayRule.Of(match.Comment, wanted, edit.HeldEarlier);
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
            await _client.SetBookmarkAsync(place, wanted, category, type, ct).ConfigureAwait(false);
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
        var text = script.Source is { } source
            ? await journal.ReadScriptSourceAsync(source, ct).ConfigureAwait(false)
            : script.FormatOneText;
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
            SourceKept = HoldsOnlyAPath(script, text) ? false : null,
            Mentions = mentions,
        });
    }

    // Format 1 wrote the path of a script that came from a file, and the file is not this journal's to keep.
    private static bool HoldsOnlyAPath(RecordedScript script, string? text) =>
        text is null
        || (script.Source is null && !text.Contains('\n', StringComparison.Ordinal) && (text.EndsWith(".java", StringComparison.OrdinalIgnoreCase) || text.EndsWith(".py", StringComparison.OrdinalIgnoreCase)));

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
    // refusal of a type it found, data held short (D-A2-12) or bytes past the memory, is its own.
    private static string TypeRefusal(GhidraException refused) =>
        refused is UnknownDataTypeException ? ReplayReason.UnresolvedType : ReplayReason.EngineRefused;

    // A line keeps a type's full path or its name as the caller spelled it, and the listing prints the bare name.
    private static string TypeName(string type) => type[(type.LastIndexOf('/') + 1)..];

    private const string Undefined = "undefined";

    private static bool ClaimsNothing(string? type) => type?.StartsWith(Undefined, StringComparison.Ordinal) == true;

    /// <summary>
    /// The length each type a set_type line from before <c>length</c> lays takes at its place in this program, by line,
    /// read before anything is written, so a dry run folds as a wet one does. A line whose type or place the program
    /// cannot read is left out, and is read by its <c>old</c> alone.
    /// </summary>
    internal static async Task<IReadOnlyDictionary<int, int>> LengthsReadAsync(ProgramSession session, IReadOnlyList<MarkupEntry> entries, CancellationToken ct)
    {
        var lengths = new Dictionary<int, int>();
        var now = AddressForm.Normalize(session.ImageBase);
        foreach (var (line, address, type, importBase) in MarkupFold.LinesWithoutLength(entries))
        {
            if (importBase is not null && now is not null && importBase != now)
            {
                continue;
            }
            try
            {
                lengths[line] = (await session.Client.ReadDataAsAsync(address, type, ct).ConfigureAwait(false)).Length;
            }
            catch (GhidraException e) when (e is not GhidraServerDiedException)
            {
                // Read by its old alone, as before lines had a length.
            }
        }
        return lengths;
    }

    /// <summary>
    /// The journal with each address a line carries made the program's own print of it, in <see cref="AddressForm"/>'s
    /// form, asked once per address before anything is written: two spellings the program reads as one address are one
    /// place, and one offset in two spaces stays two (D-A2-15). An address the engine refuses keeps its text, and so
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

    // The bookmarks of the edit's type or the comments at its address that this pass places.
    private List<FoldedEdit> Beside(FoldedEdit edit)
    {
        _annotations ??= fold.Edits
            .Where(other => other.Kind is MarkupEntry.CommentKind or MarkupEntry.BookmarkKind && UnderOtherBase(other) is null)
            .ToLookup(other => (other.Kind, other.Address, other.BookmarkType));
        return [.. _annotations[(edit.Kind, edit.Address, edit.BookmarkType)]];
    }

    private static CommentType? StatedSlot(FoldedEdit edit) =>
        Enum.TryParse<CommentType>(edit.Slot, ignoreCase: true, out var slot) ? slot : null;

    // Where a comment goes: the slot its line names, or for a format 1 line the one found holding its words or Eol; none
    // where another line takes every slot it could have. Current is what that slot held before this pass wrote. Found is
    // a format 1 comment found with its words in a slot no line names for it.
    private sealed record CommentPlace(CommentType? Slot, string Current, bool Found);

    private static readonly JsonSerializerOptions LineJson = new() { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    // The correction line that settles a format 1 comment's words, whoever learns their slot: its text names them, so it
    // settles these and no other comment at the address.
    private static string CorrectionLine(string address, string words) => JsonSerializer.Serialize(
        new { v = 2, kind = MarkupEntry.CorrectionKind, actor = "you", of = MarkupEntry.CommentKind, address, slot = "<slot>", text = words },
        LineJson);

    private static string UnsettledDetail(UnsettledCorrection correction) => correction.Reason switch
    {
        ReplayReason.UnknownSlot => "its slot is none of Eol, Pre, Post, Plate and Repeatable, so it settles no comment and changes nothing",
        ReplayReason.SlotContested =>
            "another correction puts another format 1 comment in this slot here, and neither is the other's past, so neither settles and " +
            "nothing changes: give each comment's correction the slot it stood in",
        _ when correction.Text == "" => "its text is empty, which names no comment, so it settles none and changes nothing",
        _ when correction.Text is null =>
            "no format 1 comment with words that no correction settled stands here before it, so it settles none and changes nothing",
        _ => "no format 1 comment standing here before it holds exactly its text, so it settles none and changes nothing: standing " +
            "gives the words a text can name",
    };

    // Where a bookmark goes: the category its line names, or for a format 1 line the one found holding its words or the
    // empty one; none where another line takes each. Match is the bookmark of its type there before this pass wrote; on
    // one that may have been replaced, any of its type here.
    private sealed record BookmarkPlace(string? Category, GhidraBookmark? Match, bool Found);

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

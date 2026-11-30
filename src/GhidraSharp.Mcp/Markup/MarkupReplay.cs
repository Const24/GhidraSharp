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

    /// <summary><c>true</c> when a comment went on a slot its line did not name.</summary>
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
    public const string UnknownSlot = "unknown_slot";
    public const string EngineRefused = "engine_refused";
}

/// <summary>
/// One pass of a journal's fold over one program: each place is compared before anything is written, so a place
/// that already holds what the journal wants takes no write and no line, and a second pass finds nothing to do.
/// </summary>
internal sealed class MarkupReplay(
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
    // The types a dry run's define_struct lines would make, by name. Nothing is written, so a line that names one finds
    // no such type to be checked against, and is counted by what writing would do, unchecked.
    private readonly HashSet<string> _wouldMake = new(StringComparer.Ordinal);
    private int _uncheckedInDryRun;

    /// <summary>
    /// Walk every type definition, every edit and then every script, stopping between them if <paramref name="caller"/> leaves. <c>false</c>
    /// when the journal refused a line holding what a write displaced, after which nothing more is written.
    /// </summary>
    public async Task<bool> RunAsync(CancellationToken caller)
    {
        // The type lines go among the set_type lines, all of them in the journal's order: a type is then made as it was
        // made live, and data placed before a replace is laid out again by it, as it was then. A set_type line naming a type
        // that no line before it states and a later line does waits for that line; nothing else moves.
        var typesStated = 0;
        var named = new HashSet<string>(StringComparer.Ordinal);
        var waiting = new List<(FoldedEdit Edit, int After)>();
        foreach (var edit in fold.Edits)
        {
            caller.ThrowIfCancellationRequested();
            var upTo = edit.Kind == MarkupEntry.SetTypeKind
                ? fold.Types.Count(type => type.Line < edit.Line)
                : edit.Kind == MarkupEntry.DefineFunctionKind ? 0 : fold.Types.Count;
            if (!await StateTypesAsync(Math.Max(upTo, typesStated)).ConfigureAwait(false))
            {
                return false;
            }
            if (edit.Kind == MarkupEntry.SetTypeKind && LineThatMakes(edit) is { } after)
            {
                waiting.Add((edit, after));
                continue;
            }
            await PlaceAsync(edit).ConfigureAwait(false);
            if (Unrecorded is not null)
            {
                return false;
            }
        }
        if (!await StateTypesAsync(fold.Types.Count).ConfigureAwait(false))
        {
            return false;
        }
        foreach (var script in fold.Scripts)
        {
            await RefuseAsync(script).ConfigureAwait(false);
        }
        Completed = true;
        return true;

        // The type lines before the one at end, each followed by the set_type lines that waited for it.
        async Task<bool> StateTypesAsync(int end)
        {
            for (; typesStated < end; typesStated++)
            {
                caller.ThrowIfCancellationRequested();
                var type = fold.Types[typesStated];
                await DefineTypeAsync(type).ConfigureAwait(false);
                if (Unrecorded is not null)
                {
                    return false;
                }
                named.UnionWith(type.Types.Select(TypeDefinition.NameOf));
                foreach (var (edit, _) in waiting.Where(waited => waited.After == typesStated))
                {
                    await PlaceAsync(edit).ConfigureAwait(false);
                    if (Unrecorded is not null)
                    {
                        return false;
                    }
                }
            }
            return true;
        }

        // The first type line still to come that states a type the set_type line names, where no line stated so far does.
        int? LineThatMakes(FoldedEdit edit)
        {
            var words = TypeDefinition.WordsOf(edit.Wanted ?? "");
            if (words.Overlaps(named))
            {
                return null;
            }
            for (var index = typesStated; index < fold.Types.Count; index++)
            {
                if (fold.Types[index].Types.Any(path => words.Contains(TypeDefinition.NameOf(path))))
                {
                    return index;
                }
            }
            return null;
        }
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
        if (edit.ImportBase is { } recorded && AddressForm.Normalize(session.ImageBase) is { } now && recorded != now)
        {
            Count(Failed, edit, new ReplayRow { Kind = edit.Kind, Outcome = Failed, Address = edit.Address, Reason = ReplayReason.OtherBase, Current = now, Wanted = recorded });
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

    private async Task DefineTypeAsync(FoldedType type)
    {
        const string Kind = MarkupEntry.DefineStructKind;
        var wanted = string.Join(", ", type.Types.Select(TypeDefinition.NameOf));
        DefineStructOutcome asked;
        try
        {
            // A type a later line states again stays as it stands, and this line's others are laid out around it: the
            // program then holds what the two lines made together, which this line's own text alone no longer says.
            asked = await type.Definition.DefineAsync(_client, replace: false, checkOnly: true, ct, type.StatedLater).ConfigureAwait(false);
        }
        catch (GhidraException e) when (e is not GhidraServerDiedException)
        {
            // A superseded line is counted nowhere: a line after it that needed what it makes fails on its own.
            if (!type.Superseded)
            {
                Count(Failed, Kind, new ReplayRow { Kind = Kind, Outcome = Failed, Reason = ReplayReason.EngineRefused, Wanted = wanted, Detail = e.Message });
            }
            return;
        }
        if (asked.Refusal is not (null or "differs"))
        {
            if (dryRun && asked.Refusal is "unknown_type" or "unsized_type" or "parse_failed" && type.Definition.Words().Overlaps(_wouldMake))
            {
                _wouldMake.UnionWith(type.Types.Select(TypeDefinition.NameOf));
                if (!type.Superseded)
                {
                    _uncheckedInDryRun++;
                    Count(Applied, Kind);
                }
                return;
            }
            if (!type.Superseded)
            {
                Count(Failed, Kind, new ReplayRow { Kind = Kind, Outcome = Failed, Reason = asked.Refusal, Wanted = wanted, Detail = asked.Reason });
            }
            return;
        }
        // A type a later line states again is that line's to judge: here it only has to be there for the lines between to
        // name, made as this line made it where the program lacks it.
        var own = asked.Types.Where(row => !type.StatedLater.Contains(row.Path)).ToList();
        var makes = asked.Types.Where(row => type.StatedLater.Contains(row.Path) && row.Outcome == "created").ToList();
        if (own.All(row => row.Outcome == "unchanged"))
        {
            if (makes.Count > 0 && dryRun)
            {
                _wouldMake.UnionWith(makes.Select(row => row.Name));
            }
            else if (makes.Count > 0)
            {
                var madeLater = await type.Definition.DefineAsync(_client, replace: false, checkOnly: false, ct, type.StatedLater).ConfigureAwait(false);
                if (madeLater.Refusal is null)
                {
                    NoteWrite();
                }
            }
            if (!type.Superseded)
            {
                Count(Existing, Kind);
            }
            return;
        }
        var unknown = new List<DefinedType>();
        foreach (var row in own.Where(row => row.Outcome == "differs"))
        {
            if (!await JournalHeldAsync(type, row.Path).ConfigureAwait(false))
            {
                unknown.Add(row);
            }
        }
        var conflict = unknown.Count == 0
            ? null
            : new ReplayRow
            {
                Kind = Kind,
                Outcome = Conflict,
                Reason = ReplayReason.ValueDiffers,
                Current = string.Join("; ", unknown.Select(row => $"{row.Name}: {row.Stood}")),
                Wanted = wanted,
                Kept = keepJournal ? "journal" : "program",
            };
        if (dryRun || (conflict is not null && !keepJournal))
        {
            if (dryRun && (conflict is null || keepJournal))
            {
                _wouldMake.UnionWith(type.Types.Select(TypeDefinition.NameOf));
            }
            Count(conflict is null ? Applied : Conflict, Kind, conflict);
            return;
        }
        var made = await type.Definition.DefineAsync(_client, replace: asked.Refusal is not null, checkOnly: false, ct, type.StatedLater).ConfigureAwait(false);
        if (made.Refusal is not null)
        {
            Count(Failed, Kind, new ReplayRow { Kind = Kind, Outcome = Failed, Reason = made.Refusal, Wanted = wanted, Detail = made.Reason });
            return;
        }
        NoteWrite();
        if (conflict is not null)
        {
            await RecordReplacedTypesAsync(type, conflict.Current!).ConfigureAwait(false);
        }
        Count(conflict is null ? Applied : Conflict, Kind, conflict);
    }

    // Whether the layout standing at a path is one an earlier line of the journal stated: the latest such line first.
    private async Task<bool> JournalHeldAsync(FoldedType type, string path)
    {
        foreach (var earlier in type.HeldEarlier)
        {
            try
            {
                var asked = await earlier.DefineAsync(_client, replace: false, checkOnly: true, ct).ConfigureAwait(false);
                if (asked.Types.Any(row => row.Path == path && row.Outcome == "unchanged"))
                {
                    return true;
                }
            }
            catch (GhidraException e) when (e is not GhidraServerDiedException)
            {
                // An earlier line the engine no longer takes says nothing of what stands.
            }
        }
        return false;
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

    private bool NamesOneMade(IReadOnlySet<string> words)
    {
        var named = words.Overlaps(_wouldMake);
        _uncheckedInDryRun += named ? 1 : 0;
        return named;
    }

    private async Task SetTypeAsync(FoldedEdit edit, string place)
    {
        // The caller's spelling is what the engine parses; it refuses a resolved path. The path is what compares.
        var spelled = edit.Wanted!;
        var wanted = TypeName(edit.ResolvedType ?? spelled);
        var data = await _client.GetDataAtAsync(place, ct).ConfigureAwait(false);
        // Bare bytes answer with a type called undefined, and undefined4 gives a size with no claim about what it holds.
        var current = data.Defined && !data.DataType.StartsWith("undefined", StringComparison.Ordinal) ? data.DataType : null;
        var standing = ReplayRule.Of(current, wanted, [.. edit.HeldEarlier.Select(TypeName)]);
        if (standing == Standing.Existing || (current is not null && edit.WantedLater?.Select(TypeName).Contains(current) == true))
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
            if (dryRun && NamesOneMade(TypeDefinition.WordsOf(spelled)))
            {
                Count(Applied, edit);
                return;
            }
            Count(Failed, edit, new ReplayRow { Kind = edit.Kind, Outcome = Failed, Address = edit.Address, Reason = ReplayReason.UnresolvedType, Wanted = spelled, Detail = e.Message });
            return;
        }
        // A type's bytes run past the place it starts, and what they take there was never compared with anything.
        var onCode = taking.FirstInstruction is not null;
        // Unless it is the journal's own other line, as of two types that overlap the later line is the one that stood.
        var turnOfTaken = taking.Replaced is { } taken && _journalTypes.TryGetValue(taken, out var turn) ? turn : (int?)null;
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
            Count(Failed, edit, new ReplayRow { Kind = edit.Kind, Outcome = Failed, Address = edit.Address, Reason = ReplayReason.UnresolvedType, Wanted = spelled, Detail = e.Message });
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
        var present = await _client.GetCommentsAsync(place, ct).ConfigureAwait(false);
        var wanted = edit.Wanted ?? "";
        var assumed = edit.Slot is null;
        var slot = CommentType.Eol;
        if (assumed && FormatOneSettled(edit, present, wanted))
        {
            return;
        }
        if (!assumed && !Enum.TryParse(edit.Slot, ignoreCase: true, out slot))
        {
            Count(Failed, edit, new ReplayRow { Kind = edit.Kind, Outcome = Failed, Address = edit.Address, Reason = ReplayReason.UnknownSlot, Slot = edit.Slot });
            return;
        }
        var current = TextOf(present, slot);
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
            }
            : assumed
                ? new ReplayRow { Kind = edit.Kind, Outcome = Applied, Address = edit.Address, Reason = ReplayReason.SlotAssumed, Slot = slot.ToString(), Assumed = true }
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

    // A format 1 comment names no slot. Finding its text says which it was, and that is the only way left to learn it.
    // Not finding it beside a later comment that named a slot leaves a guess that could bring back replaced words.
    private bool FormatOneSettled(FoldedEdit edit, GhidraComments present, string wanted)
    {
        var holder = Enum.GetValues<CommentType>().Where(slot => TextOf(present, slot) == wanted).Select(slot => (CommentType?)slot).FirstOrDefault();
        if (wanted.Length == 0)
        {
            Count(Existing, edit);
        }
        else if (holder is { } found)
        {
            Count(Existing, edit, new ReplayRow { Kind = edit.Kind, Outcome = Existing, Address = edit.Address, Reason = ReplayReason.SlotRecovered, Slot = found.ToString() });
        }
        else if (edit.SlotContested)
        {
            Count(Failed, edit, new ReplayRow
            {
                Kind = edit.Kind,
                Outcome = Failed,
                Address = edit.Address,
                Reason = ReplayReason.SlotAmbiguous,
                Wanted = wanted,
                Detail = "a later comment here names a slot and does not say it replaced these words, so they were not written; a comment call that states them in a slot settles it",
            });
        }
        else
        {
            return false;
        }
        return true;
    }

    private async Task BookmarkAsync(FoldedEdit edit, string place)
    {
        var present = await _client.GetBookmarksAsync(place, ct).ConfigureAwait(false);
        var match = present.FirstOrDefault(b => b.Type == edit.BookmarkType && b.Category == edit.Category);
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
            await _client.SetBookmarkAsync(place, wanted, edit.Category ?? "", type, ct).ConfigureAwait(false);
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

    // A line keeps a type's full path or its name as the caller spelled it, and the listing prints the bare name.
    private static string TypeName(string type) => type[(type.LastIndexOf('/') + 1)..];

    private static string TypeAt(FoldedEdit edit) => $"{TypeName(edit.ResolvedType ?? edit.Wanted!)} at {edit.Address}";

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

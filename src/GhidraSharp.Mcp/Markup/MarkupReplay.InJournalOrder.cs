namespace Const24.GhidraSharp.Mcp.Markup;

// A journal holding a type line replays its type lines and set_type lines as a journal of their own, line by line in its
// order: each was taken live on what the lines before it left, and replayed in that order it meets that again (D-A2-11).
internal sealed partial class MarkupReplay
{
    private sealed record TypeStep(int Line, FoldedType? Type, FoldedEdit? Edit);

    /// <summary>
    /// The store is compared first with what the journal leaves, each type as its last line states it and each place as its
    /// last line leaves it, and where all of that stands nothing is written. Otherwise the lines after the longest run from
    /// the start whose outcome the store holds are replayed in order, and a value no line explains is a conflict. Decided
    /// before any write, so a dry run decides the same.
    /// </summary>
    private async Task<bool> ReplayInJournalOrderAsync(CancellationToken caller)
    {
        var steps = new List<TypeStep>();
        var placeOf = new Dictionary<FoldedEdit, string>(ReferenceEqualityComparer.Instance);
        foreach (var step in fold.Types.Select(type => new TypeStep(type.Line, type, null))
            .Concat(fold.Edits.Where(edit => edit.Kind == MarkupEntry.SetTypeKind).Select(edit => new TypeStep(edit.Line, null, edit)))
            .OrderBy(step => step.Line))
        {
            caller.ThrowIfCancellationRequested();
            if (step.Edit is { } edit)
            {
                // A line no write can land is counted now, and leaves nothing to compare.
                if (await PlaceOfAsync(edit).ConfigureAwait(false) is not { } place)
                {
                    continue;
                }
                placeOf[edit] = place;
            }
            steps.Add(step);
        }
        steps = AfterTheLineThatMakesItsType(steps);

        var holds = new Dictionary<string, string?>(StringComparer.Ordinal);
        foreach (var edit in placeOf.Keys)
        {
            holds[edit.Address] = await DataNameAsync(placeOf[edit]).ConfigureAwait(false);
        }
        // Code a clear took, which analysis decodes again on every import: it stands where the clear left nothing (D187).
        foreach (var edit in placeOf.Keys.Where(edit => edit.TookCode && holds[edit.Address] is null))
        {
            holds[edit.Address] = await CodeStartsAtAsync(placeOf[edit]).ConfigureAwait(false) ? CodeAt : null;
        }
        foreach (var cleared in placeOf.Keys.SelectMany(edit => edit.ClearedAt ?? []).Where(at => !holds.ContainsKey(at)).ToList())
        {
            holds[cleared] = await DataNameAsync(cleared).ConfigureAwait(false);
        }

        var checks = new Dictionary<(int Line, string Kept), DefineStructOutcome?>();
        var held = steps.Count;
        while (held > 0 && !await HoldsPrefixAsync(held).ConfigureAwait(false))
        {
            caller.ThrowIfCancellationRequested();
            held--;
        }
        foreach (var step in steps.Take(held))
        {
            if (step.Edit is { } edit)
            {
                Count(Existing, edit);
            }
            else if (!step.Type!.Superseded)
            {
                Count(Existing, MarkupEntry.DefineStructKind);
            }
        }

        var suffix = steps.Skip(held).ToList();
        var foreignTypes = await ForeignTypesAsync().ConfigureAwait(false);
        var (conflicts, failures, notAsked) = await ConflictsAsync().ConfigureAwait(false);
        var made = new HashSet<string>(StringComparer.Ordinal);
        var recordedTypes = new HashSet<string>(StringComparer.Ordinal);
        var recordedPlaces = new HashSet<string>(StringComparer.Ordinal);
        foreach (var step in suffix)
        {
            caller.ThrowIfCancellationRequested();
            var went = step.Type is { } type
                ? await StateTypeAsync(type).ConfigureAwait(false)
                : await TypePlaceAsync(step.Edit!).ConfigureAwait(false);
            if (!went)
            {
                return false;
            }
            made.UnionWith(step.Type?.Types.Select(TypeDefinition.NameOf) ?? []);
        }
        return true;

        // Each type the first k lines state holds its last statement among them, laid out around those of its types a
        // later one of them states, and each place they typed or cleared holds what they left there.
        async Task<bool> HoldsPrefixAsync(int k)
        {
            // The places first: they ask the engine nothing more.
            var left = new Dictionary<string, string?>(StringComparer.Ordinal);
            foreach (var edit in steps.Take(k).Select(step => step.Edit).OfType<FoldedEdit>())
            {
                foreach (var cleared in edit.ClearedAt ?? [])
                {
                    left[cleared] = null;
                }
                // A clear leaves nothing starting at its place, as bare bytes read.
                left[edit.Address] = Clears(edit) ? null : TypeName(edit.ResolvedType ?? edit.Wanted!);
            }
            if (!left.All(place => holds.GetValueOrDefault(place.Key) == place.Value))
            {
                return false;
            }
            for (var i = 0; i < k; i++)
            {
                if (steps[i].Type is not { } type)
                {
                    continue;
                }
                var keep = type.Types.Where(path => steps.Skip(i + 1).Take(k - i - 1).Any(later => later.Type?.Types.Contains(path) == true)).ToList();
                var own = type.Types.Except(keep, StringComparer.Ordinal).ToList();
                if (own.Count > 0 && !Stands(await CheckAsync(type, keep).ConfigureAwait(false), own))
                {
                    return false;
                }
            }
            return true;
        }

        // A type with no row stood in for a tag the source only names, as it stands.
        static bool Stands(DefineStructOutcome? check, IEnumerable<string> own) =>
            check is { Refusal: null or "differs" }
            && own.All(path => check.Types.FirstOrDefault(stated => stated.Path == path) is not { } row || row.Outcome == "unchanged");

        async Task<DefineStructOutcome?> CheckAsync(FoldedType type, IReadOnlyCollection<string> keep)
        {
            var key = (type.Line, string.Join('\n', keep.Order(StringComparer.Ordinal)));
            if (!checks.TryGetValue(key, out var outcome))
            {
                try
                {
                    outcome = await type.Definition.DefineAsync(_client, replace: false, checkOnly: true, ct, keep).ConfigureAwait(false);
                }
                catch (GhidraException e) when (e is not GhidraServerDiedException)
                {
                    outcome = null;
                }
                checks[key] = outcome;
            }
            return outcome;
        }

        // Each type a replayed line states that stands with a layout no line of the journal states, by path, with that
        // layout. One that stands absent, empty as C's incomplete type, or as a line stated it, is the journal's own.
        async Task<Dictionary<string, string>> ForeignTypesAsync()
        {
            var foreign = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var path in suffix.SelectMany(step => step.Type?.Types ?? []).Distinct(StringComparer.Ordinal))
            {
                string? stood = null;
                var explained = false;
                foreach (var type in steps.Select(step => step.Type).OfType<FoldedType>().Where(type => type.Types.Contains(path)))
                {
                    await CheckAsync(type, []).ConfigureAwait(false);
                    foreach (var ((_, kept), check) in checks.Where(entry => entry.Key.Line == type.Line))
                    {
                        if (check is not { Refusal: null or "differs" } || kept.Split('\n').Contains(path))
                        {
                            continue;
                        }
                        var row = check.Types.FirstOrDefault(stated => stated.Path == path);
                        explained |= row is null || row.Outcome != "differs";
                        stood ??= row?.Outcome == "differs" ? $"{row.Name}: {row.Stood}" : null;
                    }
                }
                if (!explained && stood is not null)
                {
                    foreign[path] = stood;
                }
            }
            return foreign;
        }

        // The rows of replayed set_type lines decided now: a place holding what no line explains, and code or data no line
        // explains in the bytes a type takes, where its type stands now as it will when the line is replayed.
        async Task<(Dictionary<FoldedEdit, ReplayRow> Conflicts, Dictionary<FoldedEdit, ReplayRow> Failures, HashSet<FoldedEdit> Unchecked)> ConflictsAsync()
        {
            var rows = new Dictionary<FoldedEdit, ReplayRow>(ReferenceEqualityComparer.Instance);
            var refused = new Dictionary<FoldedEdit, ReplayRow>(ReferenceEqualityComparer.Instance);
            var unasked = new HashSet<FoldedEdit>(ReferenceEqualityComparer.Instance);
            var statedBefore = new HashSet<string>(StringComparer.Ordinal);
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var step in suffix)
            {
                if (step.Type is { } type)
                {
                    statedBefore.UnionWith(type.Types.Select(TypeDefinition.NameOf));
                    continue;
                }
                var edit = step.Edit!;
                if (edit.Repeated)
                {
                    continue;
                }
                var wanted = TypeName(edit.ResolvedType ?? edit.Wanted!);
                var first = seen.Add(edit.Address);
                // Code, and a size with no claim about what the bytes hold, are no value a line wrote.
                if (holds.GetValueOrDefault(edit.Address) is { } current && current != CodeAt && !ClaimsNothing(current) && !Explains(edit.Address, current))
                {
                    // Keeping the journal takes the value once, and the place's later lines meet the journal's own.
                    if (first || !keepJournal)
                    {
                        rows[edit] = ConflictRow(edit, ReplayReason.ValueDiffers, current, wanted);
                    }
                    continue;
                }
                if (TypeDefinition.WordsOf(edit.Wanted!).Overlaps(statedBefore))
                {
                    unasked.Add(edit);
                    continue;
                }
                try
                {
                    var taking = await _client.PreviewDataTypeAsync(placeOf[edit], edit.Wanted!, ct).ConfigureAwait(false);
                    if (InRange(edit, taking, wanted) is { } row)
                    {
                        rows[edit] = row;
                    }
                }
                catch (GhidraException e) when (e is not GhidraServerDiedException)
                {
                    refused[edit] = new ReplayRow { Kind = edit.Kind, Outcome = Failed, Address = edit.Address, Reason = TypeRefusal(e), Wanted = edit.Wanted, Detail = e.Message };
                }
            }
            return (rows, refused, unasked);
        }

        async Task<bool> StateTypeAsync(FoldedType type)
        {
            const string Kind = MarkupEntry.DefineStructKind;
            var wanted = string.Join(", ", type.Types.Select(TypeDefinition.NameOf));
            var foreign = type.Types.Where(foreignTypes.ContainsKey).ToList();
            var conflict = foreign.Count == 0
                ? null
                : new ReplayRow
                {
                    Kind = Kind,
                    Outcome = Conflict,
                    Reason = ReplayReason.ValueDiffers,
                    Current = string.Join("; ", foreign.Select(path => foreignTypes[path])),
                    Wanted = wanted,
                    Kept = keepJournal ? "journal" : "program",
                };
            // A superseded line is counted nowhere: a line after it that needed what it makes fails on its own.
            void Counted(string bucket, ReplayRow? row = null)
            {
                if (!type.Superseded)
                {
                    Count(bucket, Kind, row);
                }
            }
            if (conflict is not null && (dryRun || !keepJournal))
            {
                Counted(Conflict, conflict);
                return true;
            }
            if (dryRun)
            {
                var (bucket, row) = await WouldStateAsync(type, wanted).ConfigureAwait(false);
                Counted(bucket, row);
                return true;
            }
            DefineStructOutcome stated;
            try
            {
                stated = await type.Definition.DefineAsync(_client, replace: true, checkOnly: false, ct).ConfigureAwait(false);
            }
            catch (GhidraException e) when (e is not GhidraServerDiedException)
            {
                Counted(Failed, new ReplayRow { Kind = Kind, Outcome = Failed, Reason = ReplayReason.EngineRefused, Wanted = wanted, Detail = e.Message });
                return true;
            }
            if (stated.Refusal is not null)
            {
                Counted(Failed, new ReplayRow { Kind = Kind, Outcome = Failed, Reason = stated.Refusal, Wanted = wanted, Detail = stated.Reason });
                return true;
            }
            if (stated.Changed)
            {
                NoteWrite();
            }
            var displaced = foreign.Where(recordedTypes.Add).ToList();
            if (displaced.Count > 0)
            {
                await RecordReplacedTypesAsync(type, string.Join("; ", displaced.Select(path => foreignTypes[path]))).ConfigureAwait(false);
                if (Unrecorded is not null)
                {
                    return false;
                }
            }
            Counted(conflict is null ? Applied : Conflict, conflict);
            return true;
        }

        // What stating the line would do, from the store as it stands: where it needs a type a line replayed before it
        // makes, that type is not there, and the line is counted by what writing would do, unchecked.
        async Task<(string Bucket, ReplayRow? Row)> WouldStateAsync(FoldedType type, string wanted)
        {
            const string Kind = MarkupEntry.DefineStructKind;
            var check = await CheckAsync(type, []).ConfigureAwait(false);
            if (check is null)
            {
                return (Failed, new ReplayRow { Kind = Kind, Outcome = Failed, Reason = ReplayReason.EngineRefused, Wanted = wanted });
            }
            if (check.Refusal is "unknown_type" or "unsized_type" or "parse_failed" && type.Definition.Words().Overlaps(made))
            {
                _uncheckedInDryRun += type.Superseded ? 0 : 1;
                return (Applied, null);
            }
            if (check.Refusal is not (null or "differs"))
            {
                return (Failed, new ReplayRow { Kind = Kind, Outcome = Failed, Reason = check.Refusal, Wanted = wanted, Detail = check.Reason });
            }
            if (check.Types.All(row => row.Outcome is "unchanged" or "created"))
            {
                return (Applied, null);
            }
            try
            {
                var replacing = await type.Definition.DefineAsync(_client, replace: true, checkOnly: true, ct).ConfigureAwait(false);
                return replacing.Refusal is null
                    ? (Applied, null)
                    : (Failed, new ReplayRow { Kind = Kind, Outcome = Failed, Reason = replacing.Refusal, Wanted = wanted, Detail = replacing.Reason });
            }
            catch (GhidraException e) when (e is not GhidraServerDiedException)
            {
                return (Failed, new ReplayRow { Kind = Kind, Outcome = Failed, Reason = ReplayReason.EngineRefused, Wanted = wanted, Detail = e.Message });
            }
        }

        async Task<bool> TypePlaceAsync(FoldedEdit edit)
        {
            // It laid again what its place held, and changed nothing to write.
            if (edit.Repeated)
            {
                Count(Existing, edit);
                return true;
            }
            var place = placeOf[edit];
            var spelled = edit.Wanted!;
            var row = conflicts.GetValueOrDefault(edit);
            var uncheckedLine = notAsked.Contains(edit);
            if (dryRun)
            {
                if (row is null && failures.TryGetValue(edit, out var failure))
                {
                    Count(Failed, edit, failure);
                    return true;
                }
                _uncheckedInDryRun += row is null && uncheckedLine ? 1 : 0;
                Count(row is null ? Applied : Conflict, edit, row);
                return true;
            }
            if (row is null && uncheckedLine)
            {
                // Its type was not in the store to ask about before: asked now, as the lines before it left the store.
                try
                {
                    row = InRange(edit, await _client.PreviewDataTypeAsync(place, spelled, ct).ConfigureAwait(false), TypeName(edit.ResolvedType ?? spelled));
                }
                catch (GhidraException e) when (e is not GhidraServerDiedException)
                {
                    // The write below meets the same refusal and says so.
                }
            }
            if (row is not null && !keepJournal)
            {
                Count(Conflict, edit, row);
                return true;
            }
            AppliedDataType applied;
            try
            {
                applied = await _client.ApplyDataTypeAsync(place, spelled, ct).ConfigureAwait(false);
            }
            catch (GhidraException e) when (e is not GhidraServerDiedException)
            {
                Count(Failed, edit, new ReplayRow { Kind = edit.Kind, Outcome = Failed, Address = edit.Address, Reason = TypeRefusal(e), Wanted = spelled, Detail = e.Message });
                return true;
            }
            NoteWrite();
            if (row is not null && recordedPlaces.Add(edit.Address))
            {
                await RecordDisplacedAsync(edit, row.Reason == ReplayReason.InstructionInRange ? applied.Replaced ?? applied.Displaced : row.Current, spelled).ConfigureAwait(false);
                if (Unrecorded is not null)
                {
                    return false;
                }
            }
            Count(row is null ? Applied : Conflict, edit, row);
            return true;
        }

        // Code in the bytes, or data past the place that no line of the journal explains where it stands.
        ReplayRow? InRange(FoldedEdit edit, DataTypePreview taking, string wanted)
        {
            // A clear's own code is the journal's past, as analysis decodes it again on every import (D187).
            if (taking.FirstInstruction is { } code && !(Clears(edit) && edit.TookCode && AddressForm.Normalize(code) == edit.Address))
            {
                return ConflictRow(edit, ReplayReason.InstructionInRange, null, wanted) with { Detail = $"keeping the journal clears the code from {code}" };
            }
            var foreign = MarkupFold.TakenAt(taking.Replaced, edit.Address)
                .Where(taken => taken.Address is { } at && at != edit.Address && !Explains(at, taken.Name))
                .Select(taken => $"{taken.Name} at {taken.Address}")
                .ToList();
            return foreign.Count == 0 ? null : ConflictRow(edit, ReplayReason.DataInRange, string.Join(", ", foreign), wanted);
        }

        ReplayRow ConflictRow(FoldedEdit edit, string reason, string? current, string wanted) => new()
        {
            Kind = edit.Kind,
            Outcome = Conflict,
            Address = edit.Address,
            Reason = reason,
            Current = current,
            Wanted = wanted,
            Kept = keepJournal ? "journal" : "program",
        };
    }

    // A set_type line naming a type no line before it states, which a later line does, was taken on a type made outside
    // the journal, as a script makes one: it waits for the first such line, and nothing else moves.
    private static List<TypeStep> AfterTheLineThatMakesItsType(List<TypeStep> steps)
    {
        var ordered = new List<TypeStep>();
        var stated = new HashSet<string>(StringComparer.Ordinal);
        var waiting = new List<(TypeStep Step, int After)>();
        for (var i = 0; i < steps.Count; i++)
        {
            if (steps[i].Edit is { } edit)
            {
                var words = TypeDefinition.WordsOf(edit.Wanted ?? "");
                var maker = words.Overlaps(stated)
                    ? -1
                    : steps.FindIndex(i + 1, later => later.Type?.Types.Any(path => words.Contains(TypeDefinition.NameOf(path))) == true);
                if (maker >= 0)
                {
                    waiting.Add((steps[i], maker));
                    continue;
                }
                ordered.Add(steps[i]);
                continue;
            }
            ordered.Add(steps[i]);
            stated.UnionWith(steps[i].Type!.Types.Select(TypeDefinition.NameOf));
            ordered.AddRange(waiting.Where(waited => waited.After == i).Select(waited => waited.Step));
        }
        return ordered;
    }

    // A name a set_type line of the journal put at the place, or one an old names there: what a line took is the journal's past.
    private bool Explains(string address, string name)
    {
        _explained ??= [.. fold.Edits
            .Where(edit => edit.Kind == MarkupEntry.SetTypeKind)
            .SelectMany(edit => edit.HeldEarlier
                .SelectMany(held => MarkupFold.TakenAt(held, edit.Address))
                .Select(taken => (Address: taken.Address ?? edit.Address, Name: TypeName(taken.Name)))
                .Append((edit.Address, TypeName(edit.ResolvedType ?? edit.Wanted!))))];
        return _explained.Contains((address, TypeName(name)));
    }

    private HashSet<(string Address, string Name)>? _explained;

    // Where a set_type line's place is, in the engine's spelling; null, with the line counted, where no write can land.
    private async Task<string?> PlaceOfAsync(FoldedEdit edit)
    {
        if (edit.ImportBase is { } recorded && AddressForm.Normalize(session.ImageBase) is { } now && recorded != now)
        {
            Count(Failed, edit, new ReplayRow { Kind = edit.Kind, Outcome = Failed, Address = edit.Address, Reason = ReplayReason.OtherBase, Current = now, Wanted = recorded });
            return null;
        }
        AddressDescription where;
        try
        {
            where = await _client.DescribeAddressAsync(edit.Address, ct).ConfigureAwait(false);
        }
        catch (GhidraException e) when (e is not GhidraServerDiedException)
        {
            Count(Failed, edit, new ReplayRow { Kind = edit.Kind, Outcome = Failed, Address = edit.Address, Reason = ReplayReason.EngineRefused, Detail = e.Message });
            return null;
        }
        if (where.MemoryBlock is null)
        {
            Count(Unmapped, edit, new ReplayRow { Kind = edit.Kind, Outcome = Unmapped, Address = edit.Address });
            return null;
        }
        return where.Address;
    }

    // The type of the data that starts at the address, undefined4 among them, or null where none does.
    private async Task<string?> DataNameAsync(string address)
    {
        try
        {
            var data = await _client.GetDataAtAsync(address, ct).ConfigureAwait(false);
            return data.Defined ? data.DataType : null;
        }
        catch (GhidraException e) when (e is not GhidraServerDiedException)
        {
            return null;
        }
    }

    private async Task<bool> CodeStartsAtAsync(string address)
    {
        try
        {
            var where = await _client.DescribeAddressAsync(address, ct).ConfigureAwait(false);
            return where.CodeUnit == "instruction" && AddressForm.Normalize(where.CodeUnitStart ?? where.Address) == AddressForm.Normalize(address);
        }
        catch (GhidraException e) when (e is not GhidraServerDiedException)
        {
            return false;
        }
    }

    // What a place holding an instruction reads as, where a clear the journal holds took that code.
    private const string CodeAt = "<instruction>";

    private static bool Clears(FoldedEdit edit) => TypeName(edit.ResolvedType ?? edit.Wanted!) == Undefined;
}

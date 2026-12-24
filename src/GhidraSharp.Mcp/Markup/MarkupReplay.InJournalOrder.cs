namespace Const24.GhidraSharp.Mcp.Markup;

// A journal holding a type line replays its type lines and set_type lines as a journal of their own, line by line in its
// order: each was taken live on what the lines before it left, and replayed in that order it meets that again (D214).
internal sealed partial class MarkupReplay
{
    private sealed record TypeStep(int Line, FoldedType? Type, FoldedEdit? Edit);

    /// <summary>
    /// The store is compared first with what the journal leaves, each type as its last line states it and each place as its
    /// last line leaves it, and where all of that stands nothing is written. Otherwise the lines after the longest run from
    /// the start whose outcome the store holds are replayed in order, each asked at its turn what it would take, and a value
    /// no line explains is a conflict.
    /// </summary>
    private async Task ReplayInJournalOrderAsync(CancellationToken caller)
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
            holds[edit.Address] = (await DataAtAsync(placeOf[edit]).ConfigureAwait(false))?.DataType;
        }
        // Code a clear took, which analysis decodes again on every import: it stands where the clear left nothing (D187).
        foreach (var edit in placeOf.Keys.Where(edit => edit.TookCode && holds[edit.Address] is null))
        {
            holds[edit.Address] = await CodeStartsAtAsync(placeOf[edit]).ConfigureAwait(false) ? CodeAt : null;
        }
        foreach (var cleared in placeOf.Keys.SelectMany(edit => edit.ClearedAt ?? []).Where(at => !holds.ContainsKey(at)).ToList())
        {
            holds[cleared] = (await DataAtAsync(cleared).ConfigureAwait(false))?.DataType;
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
        var recordedTypes = new HashSet<string>(StringComparer.Ordinal);
        // By path, the layout in words that stood before a line of this pass replaced it, the types the pass made or completed
        // itself, which replaced none, and the last line to state each.
        var replacedLayouts = new Dictionary<string, string>(StringComparer.Ordinal);
        var made = new HashSet<string>(StringComparer.Ordinal);
        var statedBy = new Dictionary<string, FoldedType>(StringComparer.Ordinal);
        foreach (var step in suffix)
        {
            caller.ThrowIfCancellationRequested();
            await (step.Type is { } type ? StateTypeAsync(type) : TypePlaceAsync(step.Edit!)).ConfigureAwait(false);
        }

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

        // The layouts a line's types stood with that are gone at the pass's end, told on the last line of the pass that states each,
        // refused or not. One laid again as it stood is not gone.
        IEnumerable<string> LayoutsGone(FoldedType type) => type.Types
            .Where(path => replacedLayouts.ContainsKey(path)
                && suffix.FindLast(step => step.Type?.Types.Contains(path) == true)!.Type == type
                && !StoodAsStated(statedBy[path], path))
            .Select(path => replacedLayouts[path]);

        // From the checks made before the first write.
        bool StoodAsStated(FoldedType type, string path) => checks.Any(check => check.Key.Line == type.Line
            && !check.Key.Kept.Split('\n').Contains(path)
            && check.Value?.Types.FirstOrDefault(stated => stated.Path == path)?.Outcome == "unchanged");

        async Task StateTypeAsync(FoldedType type)
        {
            const string Kind = MarkupEntry.DefineStructKind;
            var wanted = string.Join(", ", type.Types.Select(TypeDefinition.NameOf));
            var foreign = type.Types.Where(foreignTypes.ContainsKey).ToList();
            // A superseded line is counted nowhere: a line after it that needed what it makes fails on its own.
            void Counted(string bucket, Func<List<string>, ReplayRow?> row)
            {
                if (!type.Superseded)
                {
                    CountOnceLaid(bucket, Kind, () => row([.. LayoutsGone(type)]));
                }
            }
            ReplayRow ConflictRow(List<string> gone) => new()
            {
                Kind = Kind,
                Outcome = Conflict,
                Reason = ReplayReason.ValueDiffers,
                // Where the line is laid, the layouts of the journal's own that go with it too.
                Current = string.Join("; ", foreign.Select(path => foreignTypes[path]).Union(gone)),
                Wanted = wanted,
                Kept = keepJournal ? "journal" : "program",
            };
            ReplayRow FailedRow(string reason, string? detail, List<string> gone) => new()
            {
                Kind = Kind,
                Outcome = Failed,
                Reason = reason,
                Current = gone.Count == 0 ? null : string.Join("; ", gone),
                Wanted = wanted,
                Detail = detail,
            };
            if (foreign.Count > 0 && !keepJournal)
            {
                Counted(Conflict, _ => ConflictRow([]));
                return;
            }
            DefineStructOutcome stated;
            try
            {
                stated = await type.Definition.DefineAsync(_client, replace: true, checkOnly: false, ct).ConfigureAwait(false);
            }
            catch (GhidraException e) when (e is not GhidraServerDiedException)
            {
                Counted(Failed, gone => FailedRow(ReplayReason.EngineRefused, e.Message, gone));
                return;
            }
            if (stated.Refusal is not null)
            {
                Counted(Failed, gone => FailedRow(stated.Refusal, stated.Reason, gone));
                return;
            }
            if (stated.Changed)
            {
                NoteWrite();
            }
            foreach (var row in stated.Types)
            {
                statedBy[row.Path] = type;
                if (row.Outcome is "created" or "completed")
                {
                    made.Add(row.Path);
                }
                else if (row.Outcome == "replaced" && !made.Contains(row.Path))
                {
                    replacedLayouts.TryAdd(row.Path, $"{row.Name}: {row.Stood}");
                }
            }
            var displaced = foreign.Where(recordedTypes.Add).ToList();
            if (displaced.Count > 0)
            {
                _displaced.Add(new DisplacedValue(null, type, string.Join("; ", displaced.Select(path => foreignTypes[path])), null));
            }
            Counted(foreign.Count == 0 ? Applied : Conflict, gone => foreign.Count > 0
                ? ConflictRow(gone)
                : gone.Count == 0
                    ? null
                    : new ReplayRow { Kind = Kind, Outcome = Applied, Reason = ReplayReason.ValueReplaced, Current = string.Join("; ", gone), Wanted = wanted });
        }

        async Task TypePlaceAsync(FoldedEdit edit)
        {
            // It laid again what its place held, and changed nothing to write.
            if (edit.Repeated)
            {
                Count(Existing, edit);
                return;
            }
            var place = placeOf[edit];
            var spelled = edit.Wanted!;
            DataTypePreview? taking = null;
            try
            {
                taking = await _client.PreviewDataTypeAsync(place, spelled, ct).ConfigureAwait(false);
            }
            catch (GhidraException e) when (e is not GhidraServerDiedException)
            {
                // The write below meets the same refusal and says so.
            }
            var met = taking is null ? null : MetNotTheJournals(taking, edit);
            if (met is not null && !keepJournal)
            {
                Count(Conflict, edit, ConflictRow(edit, met));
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
            if (met is not null)
            {
                _displaced.Add(new DisplacedValue(
                    edit, null, met.Reason == ReplayReason.InstructionInRange ? applied.Replaced ?? applied.Displaced : Worded(edit, met.Data), spelled));
            }
            CountLaid(edit, taking, met);
        }

        // A value at the place that no line of the journal explains there, code in the bytes, or such a value past the place, as
        // the program stands at the step's turn: null where the step takes only what is the journal's.
        MetByAType? MetNotTheJournals(DataTypePreview taking, FoldedEdit edit)
        {
            var foreign = Items(taking.Taken).Where(item => !Explains(item.Address, item.Type)).ToLookup(item => item.Address == edit.Address);
            // A size with no claim about what the bytes hold is no value where it stands at the line's own place.
            if (foreign[true].Where(item => !ClaimsNothing(item.Type)).ToList() is { Count: > 0 } own)
            {
                return new MetByAType(ReplayReason.ValueDiffers, own, null);
            }
            // A clear's own code is the journal's past, as analysis decodes it again on every import (D187).
            if (taking.FirstInstruction is { } code && !(Clears(edit) && edit.TookCode && AddressForm.Normalize(code) == edit.Address))
            {
                return new MetByAType(ReplayReason.InstructionInRange, [], $"keeping the journal clears the code from {code}");
            }
            return foreign[false].ToList() is { Count: > 0 } past ? new MetByAType(ReplayReason.DataInRange, past, null) : null;
        }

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

    // The data that starts at the address, undefined4 among it, or null where none does.
    private async Task<DataItem?> DataAtAsync(string address)
    {
        try
        {
            var data = await _client.GetDataAtAsync(address, ct).ConfigureAwait(false);
            return data.Defined ? data : null;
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

namespace Const24.GhidraSharp.Mcp.Markup;

// A journal holding a type line replays its type lines and set_type lines as a journal of their own, line by line in the
// order the program took them: each was taken live on what the lines before it left, and replayed in that order it meets
// that again (D214). A line no save reached comes after those taken without it (D276).
internal sealed partial class MarkupReplay
{
    /// <param name="Line">Where the line stands in the journal.</param>
    /// <param name="Type">What a type line states, or null.</param>
    /// <param name="Edit">What a set_type line lays, or null.</param>
    /// <param name="Held">The program held it when the journal ends; a line it lacks is replayed whatever stands.</param>
    /// <param name="Moved">Lines the journal wrote after this one, and the program took without it, stand ahead of it.</param>
    /// <param name="StatedWithoutIt">The paths of the types those lines state.</param>
    private sealed record TypeStep(int Line, FoldedType? Type, FoldedEdit? Edit, bool Held, bool Moved, IReadOnlySet<string> StatedWithoutIt);

    // The moved lines laid though data stood in their way, each with the lines behind it that say they take that data, by item; and
    // the set_type lines that did what they say, laid by this pass or found done.
    private readonly List<(int Line, List<List<FoldedEdit>> Takers)> _lookedAhead = [];
    private readonly HashSet<FoldedEdit> _did = new(ReferenceEqualityComparer.Instance);

    // A look ahead was wrong where every line that says it takes an item was left, refused or a conflict kept for the program.
    private List<int> LaidWrongly() =>
        [.. _lookedAhead.Where(looked => looked.Takers.Exists(takers => !takers.Exists(_did.Contains))).Select(looked => looked.Line)];

    /// <summary>
    /// The store is compared first with what the lines it held leave, each type as its last line states it and each place as its
    /// last line leaves it. The lines after the longest run from the first whose outcome it holds are replayed in order, each
    /// asked at its turn what it would take: a value no line explains is a conflict, and a line that lines were moved ahead of
    /// is left where it would take what is another line's word.
    /// </summary>
    private async Task ReplayInJournalOrderAsync(CancellationToken caller)
    {
        var steps = new List<TypeStep>();
        var placeOf = new Dictionary<FoldedEdit, string>(ReferenceEqualityComparer.Instance);
        foreach (var step in InTheOrderTaken())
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
        async Task ReadAsync(string address, string place)
        {
            var data = await DataAtAsync(place).ConfigureAwait(false);
            holds[address] = data?.DataType;
            _before[address] = (data?.DataType, data?.Length ?? 0);
        }
        foreach (var edit in placeOf.Keys)
        {
            await ReadAsync(edit.Address, placeOf[edit]).ConfigureAwait(false);
        }
        // Code a clear took, which analysis decodes again on every import: it stands where the clear left nothing (D187).
        foreach (var edit in placeOf.Keys.Where(edit => edit.TookCode && holds[edit.Address] is null))
        {
            holds[edit.Address] = await CodeStartsAtAsync(placeOf[edit]).ConfigureAwait(false) ? CodeAt : null;
        }
        foreach (var cleared in placeOf.Keys.SelectMany(edit => edit.ClearedAt ?? []).Where(at => !holds.ContainsKey(at)).ToList())
        {
            await ReadAsync(cleared, cleared).ConfigureAwait(false);
        }

        var checks = new Dictionary<(int Line, string Kept), DefineStructOutcome?>();
        var held = steps.TakeWhile(step => step.Held).Count();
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
        for (var i = 0; i < suffix.Count; i++)
        {
            caller.ThrowIfCancellationRequested();
            await (suffix[i].Type is { } type ? StateTypeAsync(type) : TypePlaceAsync(suffix[i], i)).ConfigureAwait(false);
        }
        _typesAsTheyStood &= made.Count == 0 && replacedLayouts.Keys.All(path => StoodAsStated(statedBy[path], path));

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
                left[edit.Address] = LeavesAtItsPlace(edit);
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
                var own = DecidedBy(type).Where(path => !steps.Skip(i + 1).Take(k - i - 1).Any(later => Decides(later, path))).ToList();
                var keep = type.Types.Except(own, StringComparer.Ordinal).ToList();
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
            foreach (var path in suffix.SelectMany(step => step.Type is { } type ? DecidedBy(type) : []).Distinct(StringComparer.Ordinal))
            {
                string? stood = null;
                var explained = false;
                foreach (var type in fold.Types.Where(type => type.Types.Contains(path)))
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
        IEnumerable<string> LayoutsGone(FoldedType type) => DecidedBy(type)
            .Where(path => replacedLayouts.ContainsKey(path)
                && suffix.FindLast(step => Decides(step, path))!.Type == type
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
            var foreign = DecidedBy(type).Where(foreignTypes.ContainsKey).ToList();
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
                stated = await type.Definition.DefineAsync(_client, replace: true, checkOnly: false, ct, type.StatedWithoutIt).ConfigureAwait(false);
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
                NoteTypeWrite();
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
            if (foreign.Count == 0 && !type.Superseded)
            {
                NoteTypeLineLaid(Kind);
            }
            Counted(foreign.Count == 0 ? Applied : Conflict, gone => foreign.Count > 0
                ? ConflictRow(gone)
                : gone.Count == 0
                    ? null
                    : new ReplayRow { Kind = Kind, Outcome = Applied, Reason = ReplayReason.ValueReplaced, Current = string.Join("; ", gone), Wanted = wanted });
        }

        async Task TypePlaceAsync(TypeStep step, int turn)
        {
            var edit = step.Edit!;
            // It laid again what its place held, and changed nothing to write. Where the pass left what it repeats, it is left too.
            if (edit.Repeated)
            {
                if (steps.Take(held + turn).LastOrDefault(ahead => ahead.Edit?.Address == edit.Address) is { } repeated && _left.Contains(repeated.Line))
                {
                    _left.Add(step.Line);
                }
                Count(Existing, edit);
                return;
            }
            var place = placeOf[edit];
            var spelled = edit.Wanted!;
            DataTypePreview? taking = null;
            IReadOnlyList<TakenData> meets = [];
            try
            {
                taking = await _client.PreviewDataTypeAsync(place, spelled, ct).ConfigureAwait(false);
                meets = taking.Taken;
            }
            catch (GhidraException e) when (e is not GhidraServerDiedException)
            {
                // The write below meets the same refusal and says so, unless what holds the line back is in its way.
                meets = e is DataHeldShortException { Held: var held } ? [held] : [];
            }
            if (Clears(edit) && _lookedAhead.Exists(looked => looked.Takers.Exists(takers => takers.Contains(edit)))
                && !meets.Any(item => Names(edit, AddressForm.Normalize(item.Address)!)))
            {
                // A line that looked ahead to this clear took the data first, so what it is there to do is done.
                _did.Add(edit);
                Count(Existing, edit);
                return;
            }
            if (step.Moved && meets.Where(item => IsAnotherLinesWord(item, step, turn)).ToList() is { Count: > 0 } inTheWay)
            {
                var takers = inTheWay.ConvertAll(item => TakersBehind(AddressForm.Normalize(item.Address)!, turn));
                var takenBehind = takers.TrueForAll(behind => behind.Count > 0);
                if (!takenBehind || !looksAhead || judgedAlone.Contains(step.Line))
                {
                    _left.Add(step.Line);
                    Count(Existing, edit, !takenBehind || looksAhead ? null : new ReplayRow
                    {
                        Kind = edit.Kind,
                        Outcome = Existing,
                        Address = edit.Address,
                        Reason = ReplayReason.OrderUnsettled,
                        Current = Worded(edit, Items(inTheWay)),
                        Wanted = TypeName(edit.ResolvedType ?? spelled),
                    });
                    return;
                }
                _lookedAhead.Add((step.Line, takers));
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
            NoteTypeWrite();
            if (met is not null)
            {
                _displaced.Add(new DisplacedValue(
                    edit, null, met.Reason == ReplayReason.InstructionInRange ? applied.Replaced ?? applied.Displaced : Worded(edit, met.Data), spelled));
            }
            CountLaid(edit, taking, met);
        }

        // The steps behind this one whose own line says it takes what stands at the address.
        List<FoldedEdit> TakersBehind(string address, int turn) =>
            [.. suffix.Skip(turn + 1).Select(step => step.Edit).OfType<FoldedEdit>().Where(edit => !edit.Repeated && Names(edit, address))];

        // Whether an item a moved step would take, or that holds it back, is another line's word than its own, which the pass
        // leaves standing. What the step's line says it took is not, nor an earlier line's data that stood where the step's own
        // reached then, unless a line taken without the step made it longer since. No line explains a foreign value: a conflict.
        bool IsAnotherLinesWord(TakenData item, TypeStep step, int turn)
        {
            var edit = step.Edit!;
            var at = AddressForm.Normalize(item.Address)!;
            return !Names(edit, at)
                && Explains(at, item.DataType)
                && !(LaidBy(at, item.DataType, turn) is { } by
                    && by.Line < step.Line
                    && MarkupFold.Offset(at) < MarkupFold.Offset(edit.Address) + (ulong)Math.Max(edit.Length, 1)
                    && (item.Length <= by.Length || !item.MadeOf.Any(step.StatedWithoutIt.Contains)));
        }

        // The line that laid what stands at the address: of this pass, else the last ahead of the step to lay that type there, else
        // one behind it, as a pass whose line the journal refused had laid it.
        FoldedEdit? LaidBy(string address, string type, int turn)
        {
            bool Lays(TypeStep step) => step.Edit is { Repeated: false } edit && edit.Address == address && LeavesAtItsPlace(edit) == type;
            return _laid.TryGetValue(address, out var laid) && LeavesAtItsPlace(laid) == type
                ? laid
                : (steps.Take(held + turn).LastOrDefault(Lays) ?? steps.Skip(held + turn).LastOrDefault(Lays))?.Edit;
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

    // Those of a line's types that are its to state: a line taken without it states the others again, and they are kept.
    private static IEnumerable<string> DecidedBy(FoldedType type) => type.Types.Except(type.StatedWithoutIt ?? [], StringComparer.Ordinal);

    private static bool Decides(TypeStep step, string path) => step.Type is { } type && DecidedBy(type).Contains(path);

    // Whether a set_type line's own word is that it takes what stands at the address.
    private static bool Names(FoldedEdit edit, string address) => edit.Address == address || edit.ClearedAt?.Contains(address) == true;

    // Each step of the fold in its order, with whether lines the journal wrote after it stand ahead of it.
    private IEnumerable<TypeStep> InTheOrderTaken()
    {
        var types = fold.Types.ToDictionary(type => type.Line);
        var edits = fold.Edits.Where(edit => edit.Kind == MarkupEntry.SetTypeKind).ToDictionary(edit => edit.Line);
        var ahead = new List<int>();
        foreach (var line in fold.Steps ?? [])
        {
            var since = ahead.Where(other => other > line).ToList();
            var stated = since.Where(types.ContainsKey).SelectMany(other => types[other].Types).ToHashSet(StringComparer.Ordinal);
            yield return new TypeStep(line, types.GetValueOrDefault(line), edits.GetValueOrDefault(line), ahead.Count < fold.HeldSteps, since.Count > 0, stated);
            ahead.Add(line);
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
        _explained ??= [.. fold.Edits.Concat(fold.Overtaken ?? [])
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

    // A clear leaves nothing starting at its place, as bare bytes read.
    private static string? LeavesAtItsPlace(FoldedEdit edit) => Clears(edit) ? null : TypeName(edit.ResolvedType ?? edit.Wanted!);
}

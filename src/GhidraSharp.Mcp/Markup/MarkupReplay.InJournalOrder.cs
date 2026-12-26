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
    private sealed record TypeStep(int Line, FoldedType? Type, FoldedEdit? Edit, bool Held);

    // The lines laid though data stood in their way, or though the journal overwrote theirs, each with the lines behind it that say
    // they take that data, by item; and the set_type lines that did what they say, laid by this pass or found done.
    private readonly List<(int Line, List<List<FoldedEdit>> Takers)> _lookedAhead = [];
    private readonly HashSet<FoldedEdit> _did = new(ReferenceEqualityComparer.Instance);
    // The set_type lines this play has left so far, with the row each has if it stays so.
    private readonly List<(TypeStep Step, ReplayRow? Row)> _waiting = [];

    // A look ahead was wrong where every line that says it takes an item was left, refused or a conflict kept for the program.
    private List<int> LaidWrongly() =>
        [.. _lookedAhead.Where(looked => looked.Takers.Exists(takers => !takers.Exists(_did.Contains))).Select(looked => looked.Line)];

    /// <summary>
    /// The store is compared first with what the lines it held leave, each type as its last line states it and each place as its
    /// last line leaves it. The lines after the longest run from the first whose outcome it holds are replayed in order, each
    /// asked at its turn what it would take: a value no line explains is a conflict, and a set_type line is left where it would
    /// take what is another line's word.
    /// </summary>
    private async Task ReplayInJournalOrderAsync(Func<int, Task> makeBehindAsync, CancellationToken caller)
    {
        var steps = new List<TypeStep>();
        var placeOf = new Dictionary<FoldedEdit, string>(ReferenceEqualityComparer.Instance);
        foreach (var step in InTheOrderTaken(fold))
        {
            caller.ThrowIfCancellationRequested();
            if (step.Edit is { } edit)
            {
                // A line no write can land is counted now, and leaves nothing to compare.
                if (await PlaceOfAsync(edit).ConfigureAwait(false) is not { } place)
                {
                    _left.Add(step.Line);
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
        // Code a clear took, which analysis decodes again on every import: it stands where the clear left nothing (D187), unless
        // it came since, the program holding the clear, or a later line made it (D286).
        foreach (var edit in placeOf.Keys.Where(edit => edit.TookCode && !IsHeld(edit) && holds[edit.Address] is null))
        {
            holds[edit.Address] = await CodeStartsAtAsync(placeOf[edit]).ConfigureAwait(false) is { } code
                && !await IsMadeSinceAsync(edit, code).ConfigureAwait(false) ? CodeAt : null;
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
            await makeBehindAsync(step.Line).ConfigureAwait(false);
        }

        var suffix = steps.Skip(held).ToList();
        var foreignTypes = await ForeignTypesAsync().ConfigureAwait(false);
        var recordedTypes = new HashSet<string>(StringComparer.Ordinal);
        // By path, the layout in words that stood before a line of this pass replaced it, the types the pass made or completed
        // itself, which replaced none, and the last line to state each.
        var replacedLayouts = new Dictionary<string, string>(StringComparer.Ordinal);
        var made = new HashSet<string>(StringComparer.Ordinal);
        var statedBy = new Dictionary<string, FoldedType>(StringComparer.Ordinal);
        // The types that stand otherwise than the last line of the pass to state each said, which was refused or kept back.
        var notAsStated = new HashSet<string>(StringComparer.Ordinal);
        var keptForTheProgram = KeptForTheProgram();
        // The latest line of the journal ahead of the step whose turn it is, and each line that laid again what its place held.
        var latest = steps.Take(held).Select(step => step.Line).DefaultIfEmpty(-1).Max();
        var repeated = new List<(int Line, int Repeats)>();
        var takenUnsaid = new List<(string At, string Name, int By)>();
        var lacking = new HashSet<int>();
        for (var i = 0; i < suffix.Count; i++)
        {
            caller.ThrowIfCancellationRequested();
            await (suffix[i].Type is { } type ? StateTypeAsync(type) : TakeTurnAsync(i)).ConfigureAwait(false);
            latest = Math.Max(latest, suffix[i].Line);
        }
        await AskAgainAsync().ConfigureAwait(false);
        foreach (var (step, row) in _waiting)
        {
            Count(Existing, step.Edit!, row);
        }
        // Data a step took though its line does not say so is gone with no word of it in the journal, so the lines that laid it are
        // named as those the pass did not lay are: the program lacks them all.
        foreach (var (at, name, by) in takenUnsaid)
        {
            await NameWhereGoneAsync([.. steps.Where(step => step.Line < by && step.Edit is { } edit && edit.Address == at && LeavesAtItsPlace(edit) == name)])
                .ConfigureAwait(false);
        }
        foreach (var (line, repeats) in repeated)
        {
            if (_left.Contains(repeats))
            {
                _left.Add(line);
            }
        }
        _typesAsTheyStood &= made.Count == 0 && replacedLayouts.Keys.All(path => StoodAsStated(statedBy[path], path));

        // Named with a line whose data is gone is the one whose data that line's own word had taken: nothing that stays says why it
        // is not there, and the next pass would lay it.
        async Task NameWhereGoneAsync(IReadOnlyList<TypeStep> laid)
        {
            foreach (var step in laid.Where(step => !lacking.Contains(step.Line)))
            {
                var edit = step.Edit!;
                if (LeavesAtItsPlace(edit) is not { } name || (await DataAtAsync(edit.Address).ConfigureAwait(false))?.DataType == name)
                {
                    continue;
                }
                lacking.Add(step.Line);
                _left.Add(step.Line);
                await NameWhereGoneAsync([.. (edit.ClearedAt ?? []).Append(edit.Address)
                    .Select(at => steps.Where(earlier => earlier.Line < step.Line && earlier.Edit?.Address == at).MaxBy(earlier => earlier.Line))
                    .OfType<TypeStep>()]).ConfigureAwait(false);
            }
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

        // What a play left is asked again behind its last step, as the next pass would ask it: a step behind may have taken the
        // data in its way, or made it shorter. A round that lays none is the last.
        async Task AskAgainAsync()
        {
            while (_waiting.Count > 0)
            {
                var again = _waiting.ConvertAll(left => left.Step);
                _waiting.Clear();
                _left.ExceptWith(again.Select(step => step.Line));
                var from = suffix.Count;
                suffix.AddRange(again);
                steps.AddRange(again);
                for (var i = from; i < suffix.Count; i++)
                {
                    caller.ThrowIfCancellationRequested();
                    await TakeTurnAsync(i).ConfigureAwait(false);
                }
                if (_waiting.Count == again.Count)
                {
                    return;
                }
            }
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
                    // Around those of its types another line states since, which stand as that one says.
                    var others = type.Types.Where(other => type.StatedLater.Contains(other) || type.StatedWithoutIt?.Contains(other) == true).ToList();
                    if (others.Count > 0 && others.Count < type.Types.Count)
                    {
                        await CheckAsync(type, others).ConfigureAwait(false);
                    }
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

        // Where the program's layout of a type is kept, the line that states it is kept back whole, and so no line ahead of it lays
        // one that it would have replaced: each such type stands as it was saved.
        HashSet<string> KeptForTheProgram()
        {
            var keptBack = keepJournal
                ? []
                : suffix.Where(step => step.Type is { } type && DecidedBy(type).Any(foreignTypes.ContainsKey)).ToList();
            return keptBack.SelectMany(step => DecidedBy(step.Type!).Where(path => suffix.FindLast(other => Decides(other, path)) == step))
                .ToHashSet(StringComparer.Ordinal);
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
            // The program lacks what the line says, whatever kept it back.
            void NotLaid()
            {
                _left.Add(type.Line);
                notAsStated.UnionWith(DecidedBy(type));
            }
            if (foreign.Count > 0 && !keepJournal)
            {
                NotLaid();
                Counted(Conflict, _ => ConflictRow([]));
                return;
            }
            var asSaved = DecidedBy(type).Where(keptForTheProgram.Contains).ToList();
            if (asSaved.Count > 0 && asSaved.Count == DecidedBy(type).Count())
            {
                NotLaid();
                Counted(Existing, _ => null);
                return;
            }
            DefineStructOutcome stated;
            try
            {
                stated = await type.Definition
                    .DefineAsync(_client, replace: true, checkOnly: false, ct, [.. type.StatedWithoutIt ?? [], .. asSaved]).ConfigureAwait(false);
            }
            catch (GhidraException e) when (e is not GhidraServerDiedException)
            {
                NotLaid();
                Counted(Failed, gone => FailedRow(ReplayReason.EngineRefused, e.Message, gone));
                return;
            }
            if (stated.Refusal is not null)
            {
                NotLaid();
                Counted(Failed, gone => FailedRow(stated.Refusal, stated.Reason, gone));
                return;
            }
            notAsStated.ExceptWith(DecidedBy(type));
            notAsStated.UnionWith(asSaved);
            if (stated.Changed)
            {
                NoteTypeWrite();
            }
            // A type kept as it stands is no statement of this line.
            foreach (var row in stated.Types.Where(row => DecidedBy(type).Contains(row.Path) && !asSaved.Contains(row.Path)))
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

        // The functions that go behind a step wait with it where it is left to be asked again.
        async Task TakeTurnAsync(int i)
        {
            await TypePlaceAsync(suffix[i], i).ConfigureAwait(false);
            if (!_waiting.Exists(left => left.Step.Line == suffix[i].Line))
            {
                await makeBehindAsync(suffix[i].Line).ConfigureAwait(false);
            }
        }

        async Task TypePlaceAsync(TypeStep step, int turn)
        {
            var edit = step.Edit!;
            // It laid again what its place held, and changed nothing to write. Where the pass does not lay what it repeats, it is left too.
            if (edit.Repeated)
            {
                if (steps.Take(held + turn).LastOrDefault(ahead => ahead.Edit?.Address == edit.Address) is { } first)
                {
                    repeated.Add((step.Line, first.Line));
                }
                Count(Existing, edit);
                return;
            }
            if (IsOvertaken(step, turn))
            {
                Leave(step, null);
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
            if (taking?.FirstInstruction is not null
                && (Clears(edit) ? await LeavesTheCodeAsync(edit, place).ConfigureAwait(false) : IsClearedSince(edit)))
            {
                _did.Add(edit);
                Count(Existing, edit);
                return;
            }
            var inTheWay = meets.Where(item => IsAnotherLinesWord(item, step, turn)).ToList();
            // Where its value stands, at the length what is in its way leaves it, laid again it would only be the longer. One the
            // program lacked that stands all the same is lacked no more.
            if ((inTheWay.Count > 0 || taking is null || edit.Overwritten) && !Clears(edit)
                && (await DataAtAsync(place).ConfigureAwait(false))?.DataType == LeavesAtItsPlace(edit))
            {
                _did.Add(edit);
                Count(Existing, edit);
                return;
            }
            var met = taking is null ? null : MetNotTheJournals(taking, edit);
            var takers = inTheWay.ConvertAll(item => TakersBehind(AddressForm.Normalize(item.Address)!, turn));
            // The program lacks what this line laid since a pass that said so, and a later line had taken it. It is no word on the place
            // any more: a value no line explains stays, and else it is laid for that later one to take again, or not at all.
            if (edit.Overwritten && taking is not null)
            {
                takers.Add(met is null ? TakersBehind(edit.Address, turn) : []);
            }
            if (takers.Count > 0)
            {
                var takenBehind = takers.TrueForAll(behind => behind.Count > 0);
                if (!takenBehind || !looksAhead || known.JudgedAlone.Contains(step.Line))
                {
                    Leave(step, !takenBehind || looksAhead || inTheWay.Count == 0 ? null : new ReplayRow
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
            if (taking is not null)
            {
                await NoteFunctionsMadeSinceAsync(edit, taking).ConfigureAwait(false);
            }
            if (met is not null && !keepJournal)
            {
                _left.Add(step.Line);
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
                _left.Add(step.Line);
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
            takenUnsaid.AddRange(meets.Select(item => (At: AddressForm.Normalize(item.Address)!, Name: item.DataType, By: step.Line))
                .Where(item => !Names(edit, item.At) && Explains(item.At, item.Name)));
        }

        void Leave(TypeStep step, ReplayRow? row)
        {
            _left.Add(step.Line);
            _waiting.Add((step, row));
        }

        // Whether a later line of the journal that stands ahead of the step was laid on its bytes: the program took that line
        // without the step or over it, and it is the last word there, its data gone since or not.
        bool IsOvertaken(TypeStep step, int turn)
        {
            if (latest < step.Line)
            {
                return false;
            }
            var bytes = Extent.Of(step.Edit!.Address, step.Edit.Last);
            return steps.Take(held + turn).Where((ahead, i) => ahead.Line > step.Line && ahead.Edit is { Repeated: false } later
                && (i < held || _did.Contains(later)) && Extent.Of(later.Address, later.Last).Meets(bytes)).Any();
        }

        // The steps behind this one whose own line says it takes what stands at the address.
        List<FoldedEdit> TakersBehind(string address, int turn) =>
            [.. suffix.Skip(turn + 1).Select(step => step.Edit).OfType<FoldedEdit>().Where(edit => !edit.Repeated && Names(edit, address))];

        // Whether an item a step would take, or that holds it back, is another line's word than its own, which the pass leaves
        // standing. What the step's line says it took is not, nor an earlier line's data that stood where the step's own reached
        // then, unless it is longer now by a type that does not stand as the lines before the step stated it. No line explains a
        // foreign value: a conflict.
        bool IsAnotherLinesWord(TakenData item, TypeStep step, int turn)
        {
            var edit = step.Edit!;
            var at = AddressForm.Normalize(item.Address)!;
            return !Names(edit, at)
                && Explains(at, item.DataType)
                && !(LaidBy(at, item.DataType, turn) is { } by
                    && by.Line < step.Line
                    && AddressPosition.Of(at).IsUpTo(AddressPosition.Of(edit.Last ?? edit.Address))
                    && (item.Length <= by.Length || !item.MadeOf.Any(path => notAsStated.Contains(path) || IsStatedAfter(path, step.Line))));
        }

        bool IsStatedAfter(string path, int line) => fold.Types.Any(type => type.Line > line && type.Types.Contains(path));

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

    // Each step of the fold in its order.
    private static IEnumerable<TypeStep> InTheOrderTaken(JournalFold fold)
    {
        var types = fold.Types.ToDictionary(type => type.Line);
        var edits = fold.Edits.Where(edit => edit.Kind == MarkupEntry.SetTypeKind).ToDictionary(edit => edit.Line);
        return (fold.Steps ?? []).Select((line, i) => new TypeStep(line, types.GetValueOrDefault(line), edits.GetValueOrDefault(line), i < fold.HeldSteps));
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

    // What the engine says of the address where an instruction starts there, or null.
    private async Task<AddressDescription?> CodeStartsAtAsync(string address) =>
        await DescribedAsync(address).ConfigureAwait(false) is { CodeUnit: "instruction" } where
        && AddressForm.Normalize(where.CodeUnitStart ?? where.Address) == AddressForm.Normalize(address) ? where : null;

    private async Task<AddressDescription?> DescribedAsync(string address)
    {
        try
        {
            return await _client.DescribeAddressAsync(address, ct).ConfigureAwait(false);
        }
        catch (GhidraException e) when (e is not GhidraServerDiedException)
        {
            return null;
        }
    }

    // What a place holding an instruction reads as, where a clear the journal holds took that code.
    private const string CodeAt = "<instruction>";

    private static bool Clears(FoldedEdit edit) => TypeName(edit.ResolvedType ?? edit.Wanted!) == Undefined;

    // A clear leaves nothing starting at its place, as bare bytes read.
    private static string? LeavesAtItsPlace(FoldedEdit edit) => Clears(edit) ? null : TypeName(edit.ResolvedType ?? edit.Wanted!);
}

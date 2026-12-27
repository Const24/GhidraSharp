using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;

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

    /// <summary>What the program holds there; on an applied line that replaces it, what stood there before the pass.</summary>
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
    public const string ValueReplaced = "value_replaced";
    public const string OrderUnsettled = "order_unsettled";
}

/// <summary>
/// One pass of a journal's fold over one program: each place is compared before it is written, so a place that already
/// holds what the journal wants takes no write and no line, and a second pass finds nothing to do. It is played in a pass
/// on the engine, so each line meets what those before it left, and a dry run is the same, rolled back (D281).
/// </summary>
internal sealed partial class MarkupReplay(
    ProgramSession session,
    GhidraClient client,
    MarkupJournal journal,
    JournalFold fold,
    bool dryRun,
    bool keepJournal,
    MarkupReplay.Shown known,
    bool looksAhead,
    CancellationToken ct)
{
    /// <summary>What the plays of a pass showed of the order it has to take: each play that shows more is rolled back, and the pass played again with it.</summary>
    internal sealed class Shown
    {
        /// <summary>The set_type lines laid by looking ahead to one behind them that then laid nothing (D276).</summary>
        public HashSet<int> JudgedAlone { get; } = [];

        /// <summary>The lines of functions made before what they jump to was decoded, each with the line of what it jumps to (D285).</summary>
        public Dictionary<int, int> MadeBefore { get; } = [];

        /// <summary>The lines of functions that meet the bytes of a set_type line above them, each with the last such line, which it goes just behind (D287).</summary>
        public Dictionary<int, int> Behind { get; } = [];

        public bool Any => JudgedAlone.Count + MadeBefore.Count + Behind.Count > 0;

        public void Add(Shown more)
        {
            JudgedAlone.UnionWith(more.JudgedAlone);
            foreach (var (made, target) in more.MadeBefore)
            {
                MadeBefore[made] = target;
            }
            foreach (var (made, step) in more.Behind)
            {
                Behind[made] = step;
            }
        }
    }

    public const string Applied = "applied";
    public const string Existing = "existing";
    public const string Conflict = "conflict";
    public const string Failed = "failed";
    public const string Unmapped = "unmapped";
    public const string Refused = "refused";
    public const string InOtherForm = "other_form";

    /// <summary>
    /// How many plays a pass takes that can show more of its order: a moved line laid because a line behind it takes what stands in
    /// its way was laid wrongly where that line then lays nothing, a function can come back a stub that was none or meet a type laid
    /// before it was made, and the pass is played again. The play after the last looks ahead no more, and each line goes as it comes.
    /// </summary>
    private const int MostPlaysLookingAhead = 8;

    private const string Source = "USER_DEFINED";
    private const string Placeholder = "DEFAULT";

    // The functions, and the set_type lines, each in the order this play takes them.
    private readonly IReadOnlyList<FoldedEdit> _functions = MarkupFold.InTheOrderMade(
        fold.Edits.TakeWhile(edit => edit.Kind == MarkupEntry.DefineFunctionKind), known.MadeBefore);
    private readonly List<FoldedEdit> _steps = fold.InJournalOrder
        ? [.. AfterTheLineThatMakesItsType([.. InTheOrderTaken(fold)]).Select(step => step.Edit).OfType<FoldedEdit>().Where(edit => !edit.Repeated)]
        : [.. fold.Edits.Where(edit => edit.Kind == MarkupEntry.SetTypeKind)];

    // The pass's own: a call through the session's client would wait for this pass, which waits for it.
    private readonly GhidraClient _client = client;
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

    // Null where a row is told once every type is laid, in the place it stands among the others.
    private readonly List<ReplayRow?> _rows = [];
    private readonly List<(int At, Func<ReplayRow?> Row)> _toldAfterTheTypes = [];
    // Each type the journal places, spelled as the engine names it where it stands, with the journal line that placed it last.
    private readonly Dictionary<string, int> _journalTypes = fold.Edits
        .Where(edit => edit.Kind == MarkupEntry.SetTypeKind)
        .GroupBy(TypeAt)
        .ToDictionary(placed => placed.Key, placed => placed.Max(edit => edit.Line));
    private int _scriptsMentioningChange;
    // The comments at each address, read before any of them is written.
    private readonly Dictionary<string, GhidraComments> _comments = new(StringComparer.Ordinal);
    // What each place a set_type line of this pass lays or takes held before the pass, its type null for bare bytes; the last line
    // to take that, and the line of the pass that laid at a place last: data none of them laid stood before the pass, and so did
    // a value they laid again (D277).
    private readonly Dictionary<string, (string? Type, int Length)> _before = new(StringComparer.Ordinal);
    private readonly Dictionary<string, FoldedEdit> _takenBy = new(StringComparer.Ordinal);
    private readonly Dictionary<string, FoldedEdit> _laid = new(StringComparer.Ordinal);
    // By the line that took them last, the values that stood, claimed something and do not stand once every type is laid.
    private readonly Dictionary<FoldedEdit, List<(string Address, string Type)>> _gone = new(ReferenceEqualityComparer.Instance);
    // What this pass took that no line of the journal holds, for the lines a pass kept leaves.
    private readonly List<DisplacedValue> _displaced = [];
    private readonly HashSet<int> _left = [];
    private readonly Dictionary<string, int> _typeLinesLaid = new(StringComparer.Ordinal);
    // Whether the types and the places the pass touched stand as they did before it, once every type is laid.
    private bool _typesAsTheyStood = true;
    private bool _tookCode;
    private bool _endedAsItBegan;
    private int _writes;
    private int _typeWrites;
    // What this play shows that those before it did not, for the play after it, where there is to be one.
    private readonly Shown _shows = new();
    private bool ShowsMore => looksAhead && _shows.Any;
    // The functions this pass made with a stub it defined: the line of such a one finds it standing, and the pass made it (D279).
    private readonly HashSet<string> _madeWithAStub = new(StringComparer.Ordinal);
    // By its line, the ranges of the body of each function this pass made.
    private readonly Dictionary<int, List<Extent>> _bodies = [];
    // The places a function's definition decoded again from one it calls or jumps to on, each clear of which leaves its code (D286).
    private readonly List<(FoldedEdit Function, HashSet<string> Places)> _decodedAgain = [];
    // Whether each clear has been asked for such a function since the pass last made one.
    private bool _clearsAsked;
    // Where a function this pass made goes on into bytes a clear has opened, with the data at which that flow stops, null until asked (D287).
    private readonly List<(FoldedEdit Function, string Place, HashSet<string>? StopsAt)> _opened = [];

    /// <summary>
    /// Plays the fold over the program in a pass and keeps it, or in a dry run rolls it back. The caller holds the program's write
    /// turn. An exception rolls it back too, <paramref name="caller"/> leaving among them, and so does a journal that refuses the
    /// lines of what the pass displaced: <see cref="Unrecorded"/> then says so. <paramref name="closing"/> ends every wait on the
    /// engine, as the session's JVM goes with it.
    /// </summary>
    public static async Task<MarkupReplay> RunAsync(
        ProgramSession session, MarkupJournal journal, JournalFold fold, bool dryRun, bool keepJournal, CancellationToken closing, CancellationToken caller)
    {
        using var either = CancellationTokenSource.CreateLinkedTokenSource(closing, caller);
        // Each play shows one line more at least, so the plays end by themselves, and the cap is for time (D276).
        var known = new Shown();
        for (var play = 1; ; play++)
        {
            caller.ThrowIfCancellationRequested();
            var pass = await session.Client.BeginPassAsync(either.Token).ConfigureAwait(false);
            MarkupReplay? replay = null;
            try
            {
                replay = new MarkupReplay(
                    session, pass.Client, journal, fold, dryRun, keepJournal, known, looksAhead: play <= MostPlaysLookingAhead, closing)
                {
                    Plays = play,
                };
                await replay.PlayAsync(caller).ConfigureAwait(false);
                if (replay.ShowsMore)
                {
                    known.Add(replay._shows);
                    continue;
                }
                if (replay.EndsAsItBegan())
                {
                    // Rolled back wet too: what it wrote is what stood, and a journal's every pass would write it again.
                    replay._endedAsItBegan = true;
                    return replay;
                }
                if (!dryRun && await replay.RecordDisplacedAsync().ConfigureAwait(false))
                {
                    await EndAsync(pass.KeepAsync(closing)).ConfigureAwait(false);
                    // Not as each is written: a pass rolled back leaves nothing unsaved.
                    session.NoteEdit(replay._writes);
                }
                return replay;
            }
            finally
            {
                await EndAsync(pass.DisposeAsync().AsTask()).ConfigureAwait(false);
            }

            // An engine that could not end the pass leaves its writes in the program, kept or not, so they count as unsaved.
            async Task EndAsync(Task end)
            {
                try
                {
                    await end.ConfigureAwait(false);
                }
                catch (GhidraException e) when (e is not GhidraServerDiedException && e.InnerException is null)
                {
                    session.NoteEdit(Math.Max(replay?._writes ?? 0, 1));
                    throw;
                }
            }
        }
    }

    // Every function, every type definition, every other edit and then every script, stopping between them if the caller leaves.
    // Ends once the functions are made, or the types laid, where that showed more of the order the pass has to take.
    private async Task PlayAsync(CancellationToken caller)
    {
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
        var (inFront, behind) = InTheirPlaces();
        foreach (var function in inFront)
        {
            caller.ThrowIfCancellationRequested();
            await PlaceAsync(function).ConfigureAwait(false);
        }
        if (ShowsMore)
        {
            return;
        }
        // Where the journal holds a type line, its type lines and set_type lines replay as a journal of their own where the
        // set_type pass stands: after the functions, whose bodies data must not cut, and before the names, which label it.
        var typesReplayed = false;
        foreach (var edit in fold.Edits.Skip(_functions.Count))
        {
            caller.ThrowIfCancellationRequested();
            if (!typesReplayed && (fold.InJournalOrder || edit.Kind != MarkupEntry.SetTypeKind))
            {
                typesReplayed = true;
                await EndTypesAsync().ConfigureAwait(false);
                if (ShowsMore)
                {
                    return;
                }
            }
            if (fold.InJournalOrder && edit.Kind == MarkupEntry.SetTypeKind)
            {
                continue;
            }
            await PlaceAsync(edit).ConfigureAwait(false);
            if (edit.Kind == MarkupEntry.SetTypeKind)
            {
                await MakeBehindAsync(edit.Line).ConfigureAwait(false);
            }
        }
        if (!typesReplayed)
        {
            await EndTypesAsync().ConfigureAwait(false);
        }
        foreach (var script in fold.Scripts)
        {
            await RefuseAsync(script).ConfigureAwait(false);
        }

        async Task EndTypesAsync()
        {
            if (fold.InJournalOrder)
            {
                await ReplayInJournalOrderAsync(MakeBehindAsync, caller).ConfigureAwait(false);
            }
            // Those whose step had no turn, or waits still.
            foreach (var step in behind.Keys.OrderBy(TurnOf).ToList())
            {
                await MakeBehindAsync(step).ConfigureAwait(false);
            }
            await TellWhatTheTypesReplacedAsync().ConfigureAwait(false);
            // What a line laid by looking ahead came to says nothing where a function stood in the wrong place.
            _shows.JudgedAlone.UnionWith(_shows.Behind.Count > 0 ? [] : LaidWrongly());
        }

        async Task MakeBehindAsync(int step)
        {
            if (behind.Remove(step, out var functions))
            {
                foreach (var function in functions)
                {
                    caller.ThrowIfCancellationRequested();
                    await PlaceAsync(function).ConfigureAwait(false);
                }
            }
        }
    }

    // The functions made ahead of the types, and by the line of a set_type step those that go just behind it: behind the one known
    // of the function's own line, or a later one that what goes before the function waits for, as a stub follows its target.
    private (List<FoldedEdit> InFront, Dictionary<int, List<FoldedEdit>> Behind) InTheirPlaces()
    {
        var inFront = new List<FoldedEdit>();
        var behind = new Dictionary<int, List<FoldedEdit>>();
        var stepOf = new Dictionary<int, int>(known.Behind);
        var lineAt = new Dictionary<string, int>(StringComparer.Ordinal);
        var ahead = known.MadeBefore.ToLookup(before => before.Value, before => before.Key);
        foreach (var function in _functions)
        {
            lineAt[function.Address] = function.Line;
            List<int> steps = [.. ahead[function.Line].Append(function.Line).Append(function.StubOf is { } target ? lineAt.GetValueOrDefault(target, -1) : -1)
                .Where(stepOf.ContainsKey).Select(line => stepOf[line])];
            if (steps.Count == 0)
            {
                inFront.Add(function);
                continue;
            }
            var step = steps.MaxBy(TurnOf);
            stepOf[function.Line] = step;
            if (!behind.TryGetValue(step, out var functions))
            {
                behind[step] = functions = [];
            }
            functions.Add(function);
        }
        return (inFront, behind);
    }

    // Asked once every type is laid: a pass takes data and lays the same again on its way, which replaces nothing (D277).
    private async Task TellWhatTheTypesReplacedAsync()
    {
        // A program that carries a journal of thousands of places is not read twice for a pass that wrote none of them.
        foreach (var (at, (stood, length)) in _before.Where(_ => _typeWrites > 0))
        {
            // Once one differs, the others are asked for only where a line took what stood there.
            if (!_typesAsTheyStood && !_takenBy.ContainsKey(at))
            {
                continue;
            }
            var now = await DataAtAsync(at).ConfigureAwait(false);
            _typesAsTheyStood &= now?.DataType == stood && (now?.Length ?? 0) == length;
            if (now?.DataType != stood && stood is not null && !ClaimsNothing(stood) && _takenBy.TryGetValue(at, out var line))
            {
                if (!_gone.TryGetValue(line, out var values))
                {
                    _gone[line] = values = [];
                }
                values.Add((at, stood));
            }
        }
        foreach (var (at, row) in _toldAfterTheTypes)
        {
            _rows[at] = row();
        }
        _rows.RemoveAll(row => row is null);
    }

    // A pass can lay again what stood, as behind a line the engine refuses at every pass: each line it laid is then in the program
    // already, and nothing is to be written (D276).
    private bool EndsAsItBegan()
    {
        if (_writes > _typeWrites || _tookCode || !_typesAsTheyStood)
        {
            return false;
        }
        foreach (var (kind, laid) in _typeLinesLaid)
        {
            var others = _counts[Applied][kind] - laid;
            _counts[Applied].Remove(kind);
            if (others > 0)
            {
                _counts[Applied][kind] = others;
            }
            _counts[Existing][kind] = _counts[Existing].GetValueOrDefault(kind) + laid;
        }
        return true;
    }

    /// <summary>How many times the pass was played: more than once where a play showed more of the order the pass has to take.</summary>
    public int Plays { get; private init; }

    /// <summary>
    /// The type lines and set_type lines the pass did not lay, by their place in the journal counted from 0: those it left for data
    /// that is another line's word, those a refusal or a conflict kept for the program kept back, and those whose data is gone with
    /// no line that stays to say so; and the define_function lines whose function it did not make (D288). The program lacks each.
    /// </summary>
    public IReadOnlyCollection<int> Left => _left;

    /// <summary>Why the pass was rolled back, where the journal refused the lines of what it displaced; else <c>null</c>.</summary>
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
        // The replaced values' rows last, so that the many of a rebuild push no row that asks for something off the first page.
        var rows = _rows.OfType<ReplayRow>().OrderBy(row => row.Reason == ReplayReason.ValueReplaced).ToList();
        var digest = Convert.ToHexStringLower(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new { body, rows })));
        return (new
        {
            body.format,
            body.sha256,
            body.image_base,
            body.dry_run,
            // Beside the digest, as on the pass's replay line (D120): false of a pass the journal had rolled back (D282).
            completed = Unrecorded is null,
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
            rows = Paginate.Of(rows, offset, limit),
            note = Note(),
            notice,
        }, digest);
    }

    private string Note()
    {
        var note = new StringBuilder(dryRun || Unrecorded is not null
            ? "Nothing was written: the buckets say what writing would do."
            : _endedAsItBegan
                ? "Nothing was written: the pass ended with the program as it was."
                : "Written to this JVM: save_program keeps it.");
        if (_rows.Count(row => row?.Reason == ReplayReason.OrderUnsettled) is > 0 and var unsettled)
        {
            note.Append(FormattableString.Invariant(
                $" {unsettled} lines are left because each can be laid only if a line behind it is, which a pass asks {MostPlaysLookingAhead} times and no more: each has a row of reason order_unsettled. A replay of the same journal on the same program gives the same rows; one after the program or the journal has changed can lay such a line."));
        }
        if (_rows.Count(row => row?.Reason == ReplayReason.ValueReplaced) is > 0 and var replaced)
        {
            note.Append(FormattableString.Invariant(
                $" {replaced} applied lines replace a value that stands: each has a row of reason value_replaced, with that value in current."));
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
        if (edit.Kind == MarkupEntry.DefineFunctionKind)
        {
            // Until a function is seen to stand there, whatever ends the line's turn.
            _left.Add(edit.Line);
        }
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

    private async Task DefineAsync(FoldedEdit edit, string place)
    {
        var symbols = await _client.GetSymbolsAtAsync(place, ct).ConfigureAwait(false);
        if (symbols.Any(symbol => symbol.SymbolType == "Function"))
        {
            _left.Remove(edit.Line);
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
        if (await StepInTheWayAsync(edit, place, outcome).ConfigureAwait(false) is { } step)
        {
            _shows.Behind[edit.Line] = step;
        }
        if (outcome.Refusal is null)
        {
            _left.Remove(edit.Line);
            NoteWrite();
            _bodies[edit.Line] = [.. outcome.Body.Select(range => Extent.Of(range.Start, range.End))];
            _clearsAsked = false;
            _madeWithAStub.UnionWith(outcome.AlsoMade.Select(also => also.Entry));
            if (await JumpsToOneMadeSinceAsync(edit, place, outcome.Name!).ConfigureAwait(false) is { } since)
            {
                _shows.MadeBefore[edit.Line] = since.Line;
            }
            if (outcome.CarvedFrom is { } holder)
            {
                _displaced.Add(new DisplacedValue(edit, null, holder, outcome.Name));
            }
            Count(Applied, edit);
            return;
        }
        if (DecodedBeforeRefusing(outcome))
        {
            NoteWrite();
        }
        var bucket = outcome.Refusal == "not_in_memory" ? Unmapped : Failed;
        Count(bucket, edit, new ReplayRow { Kind = edit.Kind, Outcome = bucket, Address = edit.Address, Reason = outcome.Refusal, Detail = outcome.Reason });
    }

    /// <summary>Whether a refusal came after decoding, whose code stays in the program (D113).</summary>
    internal static bool DecodedBeforeRefusing(DefineFunctionOutcome outcome) => outcome.Refusal == "not_a_function";

    // The line of what a function just made jumps to, where that line says the function was made before it: the function came back
    // a stub, its line says of no stub, and its target's stands below it and was not written by the call that made it (D285).
    private async Task<FoldedEdit?> JumpsToOneMadeSinceAsync(FoldedEdit edit, string place, string name)
    {
        if (edit.StubOf is not null || edit.ReadsAsAStub || known.MadeBefore.ContainsKey(edit.Line) || MarkupFold.IsGhidrasNameFor(name, edit.Address))
        {
            return null;
        }
        string? target;
        try
        {
            target = AddressForm.Normalize((await _client.GetFunctionAtAsync(place, includeCallers: false, ct).ConfigureAwait(false)).ThunkTargetEntry);
        }
        catch (GhidraException e) when (e is not GhidraServerDiedException)
        {
            return null;
        }
        return _functions.FirstOrDefault(made => made.Address == target) is { } since && since.Line > edit.Line
            && since.MadeWithStub != edit.Address && (since.MadeWithStub is null || since.MadeWithStub != edit.MadeWithStub)
            ? since
            : null;
    }

    // The last set_type step above a function's line whose word is another than what stands in the function's way: the engine refused
    // the function for it, or cut it short there. Null where there is none, or none later than the step the function goes behind.
    private async Task<int?> StepInTheWayAsync(FoldedEdit function, string place, DefineFunctionOutcome outcome)
    {
        IReadOnlyList<string> stops = outcome.Refusal switch
        {
            null => [.. outcome.DecodingStopped.Select(stop => stop.Address)],
            "defined_data" or "conflict" or "inside_instruction" or "other_instruction_set" => [place],
            _ => [],
        };
        if (stops.Count == 0 || !_steps.Exists(step => IsAbove(step, function)))
        {
            return null;
        }
        var inTheWay = new List<int>();
        foreach (var stop in stops)
        {
            foreach (var (address, holds) in await WhatStandsInTheWayAsync(stop, function.InstructionSetBit).ConfigureAwait(false))
            {
                if (_steps.FindLast(step => IsAbove(step, function) && Names(step, address)) is { } last
                    && (last.Address == address ? LeavesAtItsPlace(last) : null) != holds && IsLater(last, function))
                {
                    inTheWay.Add(last.Line);
                }
            }
        }
        return inTheWay.Count == 0 ? null : inTheWay.MaxBy(TurnOf);
    }

    private int TurnOf(int line) => _steps.FindIndex(step => step.Line == line);

    // Whether the function was made on a program that had the step: its line stands below, under the same base, and was not taken
    // with the step lost.
    private static bool IsAbove(FoldedEdit step, FoldedEdit function) =>
        step.Line < function.Line && step.ImportBase == function.ImportBase && function.TakenWithout?.Contains(step.Line) != true;

    private bool IsLater(FoldedEdit step, FoldedEdit function) =>
        !known.Behind.TryGetValue(function.Line, out var its) || TurnOf(step.Line) > TurnOf(its);

    // What stands where a function's flow goes on, by address, in the words LeavesAtItsPlace has: in the bytes of the next instruction
    // and of its delay slot, whose data stops the decoding at the branch. A decode and a preview, which write nothing.
    private async Task<IReadOnlyList<(string Address, string Holds)>> WhatStandsInTheWayAsync(string at, bool instructionSetBit)
    {
        var stands = new List<(string, string)>();
        try
        {
            var next = (await _client.DecodeInstructionsAsync(instructionSetBit ? AddressForm.WithLowBit(at) : at, 2, ct: ct).ConfigureAwait(false)).Instructions;
            foreach (var instruction in next.Where((instruction, i) => i == 0 || instruction.Representation.StartsWith('_')))
            {
                var taking = await _client.PreviewDataTypeAsync(instruction.Address, $"byte[{instruction.Bytes.Length}]", ct).ConfigureAwait(false);
                stands.AddRange(taking.Taken.Select(item => (AddressForm.Normalize(item.Address)!, TypeName(item.DataType))));
                if (AddressForm.Normalize(taking.FirstInstruction) is { } code)
                {
                    stands.Add((code, CodeAt));
                }
            }
        }
        catch (GhidraException e) when (e is not GhidraServerDiedException)
        {
            // Nothing decodes there, or data held short stands before it: the line goes as it comes.
        }
        return stands;
    }

    // The functions this pass made that a step stands above and meets go behind the last step above them that says what its place
    // holds. A type meets the code it would take: the engine names the first instruction, and the bodies this pass made say whose
    // others there are; what is not a later line's function's own is of those that go to it. A clear meets a function that goes to
    // the data it takes, which the definition passed over (D287).
    private async Task NoteFunctionsMadeSinceAsync(FoldedEdit step, DataTypePreview taking)
    {
        if (!_functions.Any(function => IsAbove(step, function) && _bodies.ContainsKey(function.Line)))
        {
            return;
        }
        IReadOnlyCollection<FoldedEdit> met;
        if (Clears(step))
        {
            met = taking.Taken.Count > 0 ? await StoppedAtAsync(step).ConfigureAwait(false) : [];
        }
        else if (taking.FirstInstruction is { } code)
        {
            var bytes = Extent.Of(step.Address, step.Last);
            var holder = LineOf((await DescribedAsync(code).ConfigureAwait(false))?.FunctionEntry);
            var going = holder?.Line > step.Line ? [] : await GoingToAsync(AddressForm.Normalize(code)!).ConfigureAwait(false);
            met = [.. _functions.Where(function => _bodies.TryGetValue(function.Line, out var body)
                && (function == holder || going.Contains(function) || body.Exists(bytes.Meets)))];
        }
        else
        {
            return;
        }
        foreach (var function in met.Where(function => IsAbove(step, function) && _bodies.ContainsKey(function.Line)))
        {
            if (Clears(step))
            {
                _opened.Add((function, step.Address, null));
            }
            var last = _steps.FindLast(other => IsAbove(other, function) && Names(other, step.Address))!;
            if (IsLater(last, function))
            {
                _shows.Behind[function.Line] = last.Line;
            }
        }
    }

    // What a define_function line counts where its function stands.
    private string StoodOrMade(FoldedEdit edit, string place) =>
        edit.Kind == MarkupEntry.DefineFunctionKind && _madeWithAStub.Contains(place) ? Applied : Existing;

    private async Task SetTypeAsync(FoldedEdit edit, string place)
    {
        // The caller's spelling is what the engine parses; it refuses a resolved path. The path is what compares.
        var spelled = edit.Wanted!;
        var wanted = TypeName(edit.ResolvedType ?? spelled);
        var data = await _client.GetDataAtAsync(place, ct).ConfigureAwait(false);
        _before.TryAdd(edit.Address, data.Defined ? (data.DataType, data.Length) : (null, 0));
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
        // this every pass would count the line applied and write it again. So is code the clear leaves.
        var clears = wanted == Undefined;
        if (clears && (taking.Displaced == "none" || (taking.FirstInstruction is not null && await LeavesTheCodeAsync(edit, place).ConfigureAwait(false))))
        {
            Count(Existing, edit);
            return;
        }
        // A type's bytes run past the place it starts, and what they take there was never compared with anything.
        // Unless the line is a clear that took an instruction starting here: analysis decodes that code again at every
        // import, so finding it is the journal's own past, as finding the type a clear took is.
        var ownCode = clears && edit.TookCode && AddressForm.Normalize(taking.FirstInstruction) == edit.Address;
        var onCode = taking.FirstInstruction is not null && !ownCode;
        await NoteFunctionsMadeSinceAsync(edit, taking).ConfigureAwait(false);
        // Unless it is the journal's own other line, as of two types that overlap the later line is the one that stood.
        var turnOfTaken = TakenTypeAt(taking.Replaced, edit.Address) is { } taken && _journalTypes.TryGetValue(taken, out var turn) ? turn : (int?)null;
        if (!onCode && turnOfTaken > _journalTypes[TypeAt(edit)])
        {
            Count(Existing, edit);
            return;
        }
        var onDataPastStart = !onCode && turnOfTaken is null && taking.Replaced?.Contains(" at ", StringComparison.Ordinal) == true;
        var met = onCode || onDataPastStart || standing == Standing.Conflict
            ? new MetByAType(
                onCode ? ReplayReason.InstructionInRange : onDataPastStart ? ReplayReason.DataInRange : ReplayReason.ValueDiffers,
                [.. Items(taking.Taken).Where(item => onDataPastStart || item.Address == edit.Address)],
                onCode ? $"keeping the journal clears the code from {taking.FirstInstruction}" : null)
            : null;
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
        if (applied.Displaced != "none")
        {
            _displaced.Add(new DisplacedValue(edit, null, applied.Replaced ?? applied.Displaced, spelled));
        }
        CountLaid(edit, taking, met);
    }

    // Whether the program holds a set_type line, so that code at the place of a clear came since (D286). The journal's account is of
    // the program a writable session holds: one opened to read, a separate copy among them, can stand elsewhere.
    private bool IsHeld(FoldedEdit step) => step.HeldByProgram && session.Writable;

    // Whether the program holds a type line and a clear of its place behind it, so that code there came since both.
    private bool IsClearedSince(FoldedEdit type) =>
        IsHeld(type) && _steps.Exists(later => later.Line > type.Line && later.Address == type.Address && Clears(later) && IsHeld(later));

    // Whether a clear leaves the code at its place (D286): no call there took any, the program holds the clear, or a later line made it.
    private async Task<bool> LeavesTheCodeAsync(FoldedEdit clear, string place) =>
        !(clear.TookCode || clear.EarlierTookCode) || IsHeld(clear)
        || (await DescribedAsync(place).ConfigureAwait(false) is { } code && await IsMadeSinceAsync(clear, code).ConfigureAwait(false));

    // A line that made the function which holds the code, or one whose function goes to it or to code it flows on from: by the lines'
    // order alone, since a clear lost before the function was made cuts nothing of it either.
    private async Task<bool> IsMadeSinceAsync(FoldedEdit clear, AddressDescription code)
    {
        if (LineOf(code.FunctionEntry)?.Line > clear.Line)
        {
            return true;
        }
        // All of them ahead of the first answer: the clear of the place a function goes to can have its turn last.
        if (!_clearsAsked)
        {
            _clearsAsked = true;
            foreach (var other in ClearsUnderThisBase().Where(step => !WasDecodedAgain(step)))
            {
                // The first function to go there decoded it again, and any after that found it standing.
                if ((await GoingToAsync(other.Address).ConfigureAwait(false)).Where(function => function.Line > other.Line).MinBy(function => function.Line) is { } first)
                {
                    _decodedAgain.Add((first, await DecodedAgainFromAsync(other.Address, first).ConfigureAwait(false)));
                }
            }
        }
        return WasDecodedAgain(clear);
    }

    private bool WasDecodedAgain(FoldedEdit clear) =>
        _decodedAgain.Exists(run => run.Function.Line > clear.Line && run.Places.Contains(clear.Address));

    private IEnumerable<FoldedEdit> ClearsUnderThisBase() => _steps.Where(step => Clears(step) && UnderOtherBase(step) is null);

    private FoldedEdit? LineOf(string? entry) =>
        AddressForm.Normalize(entry) is { } at ? _functions.FirstOrDefault(made => made.Address == at && UnderOtherBase(made) is null) : null;

    // The functions of the journal that call a place or jump to it directly, which a definition follows and decodes. Not through a
    // register or a table, whose reference is analysis's and which it does not follow.
    private async Task<HashSet<FoldedEdit>> GoingToAsync(string place)
    {
        var going = new HashSet<FoldedEdit>(ReferenceEqualityComparer.Instance);
        try
        {
            foreach (var flow in await _client.GetReferencesToAsync(place, ct).ConfigureAwait(false))
            {
                if (flow.ReferenceType is "UNCONDITIONAL_CALL" or "CONDITIONAL_CALL" or "UNCONDITIONAL_JUMP" or "CONDITIONAL_JUMP"
                    && LineOf((await DescribedAsync(flow.FromAddress).ConfigureAwait(false))?.FunctionEntry) is { } function)
                {
                    going.Add(function);
                }
            }
        }
        catch (GhidraException e) when (e is not GhidraServerDiedException)
        {
            // Nothing is known of who goes there: the line goes as it comes.
        }
        return going;
    }

    // The instructions a definition decoded again from the place of a clear on. It stops at code that stands, and what stood when the
    // function was made the journal says: all but the bytes a clear above its line had opened. A delay slot goes with its branch.
    private async Task<HashSet<string>> DecodedAgainFromAsync(string place, FoldedEdit function)
    {
        var places = new HashSet<string>(StringComparer.Ordinal);
        var opened = ClearsUnderThisBase().Where(step => step.Line < function.Line).Select(step => Extent.Of(step.Address, step.EarlierLast)).ToList();
        try
        {
            var flow = await _client.GetFlowBodyAsync(place, ct: ct).ConfigureAwait(false);
            var code = flow.HeldBy is null ? flow.Instructions : await _client.GetInstructionsAsync(place, 0, ct).ConfigureAwait(false);
            foreach (var instruction in code.SkipWhile(instruction => AddressForm.Normalize(instruction.Address) != place))
            {
                var next = AddressForm.Normalize(instruction.Address)!;
                if (!instruction.Representation.StartsWith('_') && !opened.Exists(bytes => bytes.Holds(next)))
                {
                    break;
                }
                places.Add(next);
            }
        }
        catch (GhidraException e) when (e is not GhidraServerDiedException)
        {
            // Data stands there, or bytes that decode to nothing.
        }
        return places;
    }

    // The functions that go to the place of a clear, or into bytes a clear ahead of it opened and on from there to its place.
    private async Task<IReadOnlyCollection<FoldedEdit>> StoppedAtAsync(FoldedEdit clear)
    {
        var stopped = await GoingToAsync(clear.Address).ConfigureAwait(false);
        for (var i = 0; i < _opened.Count; i++)
        {
            var (function, place, stops) = _opened[i];
            // Asked at the next clear, since the one that opened the place writes after this look.
            stops ??= await FlowStopsAtAsync(place).ConfigureAwait(false);
            _opened[i] = (function, place, stops);
            if (stops.Contains(clear.Address))
            {
                stopped.Add(function);
            }
        }
        return stopped;
    }

    private async Task<HashSet<string>> FlowStopsAtAsync(string place)
    {
        var stops = new HashSet<string>(StringComparer.Ordinal);
        try
        {
            foreach (var stop in (await _client.GetFlowBodyAsync(place, ct: ct).ConfigureAwait(false)).DecodingStopped)
            {
                stops.UnionWith((await WhatStandsInTheWayAsync(stop.Address, instructionSetBit: false).ConfigureAwait(false)).Select(stands => stands.Address));
            }
        }
        catch (GhidraException e) when (e is not GhidraServerDiedException)
        {
            // Code cannot start there: nothing flows on.
        }
        return stops;
    }

    // What a set_type line met that is not the journal's to take: why it is a conflict, the data, and the code in words.
    private sealed record MetByAType(string Reason, IReadOnlyList<(string Address, string Type)> Data, string? Detail);

    private static IEnumerable<(string Address, string Type)> Items(IEnumerable<TakenData> taken) =>
        taken.Select(item => (AddressForm.Normalize(item.Address)!, item.DataType));

    // Counts a set_type line laid, and keeps what it took for the row that is told once every type is.
    private void CountLaid(FoldedEdit edit, DataTypePreview? took, MetByAType? met)
    {
        _tookCode |= took?.FirstInstruction is not null;
        foreach (var item in took?.Taken ?? [])
        {
            var at = AddressForm.Normalize(item.Address)!;
            if (!_laid.TryGetValue(at, out var laid))
            {
                _before.TryAdd(at, (item.DataType, item.Length));
                _takenBy[at] = edit;
            }
            else if (LeavesAtItsPlace(laid) == _before[at].Type)
            {
                _takenBy[at] = edit;
            }
        }
        _laid[edit.Address] = edit;
        _did.Add(edit);
        if (met is null)
        {
            NoteTypeLineLaid(edit.Kind);
        }
        CountOnceLaid(met is null ? Applied : Conflict, edit.Kind, () => met is not null
            ? ConflictRow(edit, met)
            : _gone.TryGetValue(edit, out var gone) ? ReplacedRow(edit, Worded(edit, gone), TypeName(edit.ResolvedType ?? edit.Wanted!)) : null);
    }

    // Where the journal's value is kept, the line takes the journal's own values in its bytes too, which no other row names (D277).
    private ReplayRow ConflictRow(FoldedEdit edit, MetByAType met) => new()
    {
        Kind = edit.Kind,
        Outcome = Conflict,
        Address = edit.Address,
        Reason = met.Reason,
        Current = Worded(edit, met.Data.Concat(_gone.GetValueOrDefault(edit, []))) is { Length: > 0 } current ? current : null,
        Wanted = TypeName(edit.ResolvedType ?? edit.Wanted!),
        Kept = keepJournal ? "journal" : "program",
        Detail = met.Detail,
    };

    // The row of an applied line that replaces a value standing in the program (D277).
    private static ReplayRow ReplacedRow(FoldedEdit edit, string current, string wanted) => new()
    {
        Kind = edit.Kind,
        Outcome = Applied,
        Address = edit.Address,
        Reason = ReplayReason.ValueReplaced,
        Current = current,
        Wanted = wanted,
    };

    // As the engine words what a set_type takes, but every item: the data at the line's own place bare, the rest with where it stands.
    private static string Worded(FoldedEdit edit, IEnumerable<(string Address, string Type)> data) => string.Join(", ", data.Distinct()
        .OrderBy(item => AddressPosition.Of(item.Address) is var at ? (at.Word, at.Byte) : default)
        .Select(item => item.Address == edit.Address ? item.Type : $"{item.Type} at {item.Address}"));

    private async Task RenameAsync(FoldedEdit edit, string place)
    {
        var wanted = edit.Wanted!;
        var symbols = await _client.GetSymbolsAtAsync(place, ct).ConfigureAwait(false);
        if (symbols.FirstOrDefault(symbol => symbol.IsPrimary) is not { } primary)
        {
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
            if (primary.Source != Source)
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
        if (row is not null && !keepJournal)
        {
            Count(Conflict, edit, row);
            return;
        }
        // A name Ghidra computes is no value anyone chose.
        var replaced = primary.Source == Placeholder ? null : ReplacedRow(edit, primary.Name, wanted);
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
            _displaced.Add(new DisplacedValue(edit, null, primary.Name, wanted));
        }
        var after = await _client.GetSymbolsAtAsync(place, ct).ConfigureAwait(false);
        if (after.FirstOrDefault(symbol => symbol.IsPrimary)?.Name != wanted)
        {
            Count(Failed, edit, new ReplayRow { Kind = edit.Kind, Outcome = Failed, Address = edit.Address, Reason = ReplayReason.NameDidNotHold, Current = primary.Name, Wanted = wanted });
            return;
        }
        Count(row is null ? Applied : Conflict, edit, row ?? replaced);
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
        if (standing != Standing.Conflict || keepJournal)
        {
            await _client.SetCommentAsync(place, slot, wanted, ct).ConfigureAwait(false);
            NoteWrite();
            if (standing == Standing.Conflict)
            {
                _displaced.Add(new DisplacedValue(edit, null, current, wanted));
            }
        }
        var replaced = current.Length == 0 ? null : ReplacedRow(edit, current, wanted) with { Slot = slot.ToString() };
        Count(standing == Standing.Conflict ? Conflict : Applied, edit, row ?? replaced);
    }

    // The comments at one address are read once, before any of them is written: two lines that name one slot in two spellings
    // are each compared with what stood there.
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
        if (row is null || keepJournal)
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
                _displaced.Add(new DisplacedValue(edit, null, match?.Comment, wanted));
            }
        }
        var replaced = match is { Comment.Length: > 0 } ? ReplacedRow(edit, match.Comment, wanted) : null;
        Count(row is null ? Applied : Conflict, edit, row ?? replaced);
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

    private void NoteWrite() => _writes++;

    private void NoteTypeWrite()
    {
        _writes++;
        _typeWrites++;
    }

    private void NoteTypeLineLaid(string kind) => _typeLinesLaid[kind] = _typeLinesLaid.GetValueOrDefault(kind) + 1;

    // The lines are the only record of what the pass displaced, so a pass whose lines the journal refuses is not kept, as a
    // save the journal cannot record is not sent (D110, D282).
    private async Task<bool> RecordDisplacedAsync()
    {
        try
        {
            await journal.AppendDisplacedAsync(session.StoreKey, _displaced).ConfigureAwait(false);
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Unrecorded =
                $"The journal did not take the lines holding what this pass displaced ({e.Message}), so the pass was rolled back: " +
                "nothing was written, and the counts say what it came to. A replay_markup once the journal takes lines does it from the start.";
            return false;
        }
    }

    private void Count(string bucket, FoldedEdit edit, ReplayRow? row = null)
    {
        // What the pass did not lay, which its line names (D276, D286).
        if (edit.Kind == MarkupEntry.SetTypeKind && (bucket is Failed or Unmapped || (bucket == Conflict && !keepJournal)))
        {
            _left.Add(edit.Line);
        }
        Count(bucket, edit.Kind, row);
    }

    private void Count(string bucket, string kind, ReplayRow? row = null)
    {
        _counts[bucket][kind] = _counts[bucket].GetValueOrDefault(kind) + 1;
        if (row is not null)
        {
            _rows.Add(row);
        }
    }

    // A line whose row, if it has one, waits for what the types after it leave.
    private void CountOnceLaid(string bucket, string kind, Func<ReplayRow?> row)
    {
        Count(bucket, kind);
        _toldAfterTheTypes.Add((_rows.Count, row));
        _rows.Add(null);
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
    /// place, and one offset in two spaces stays two (D218). A set_type line has with it where the last byte its data took
    /// lies. An address the engine refuses keeps its text, and so does a format 1 line's symbol name.
    /// </summary>
    internal static async Task<IReadOnlyList<MarkupEntry>> ResolvedAsync(ProgramSession session, IReadOnlyList<MarkupEntry> entries, CancellationToken ct)
    {
        var printed = new Dictionary<(string Address, int Length), (string Address, string? Last)>();
        var resolved = new List<MarkupEntry>(entries.Count);
        foreach (var entry in entries)
        {
            if (entry.Address is not { } address || !AddressForm.ReadsAsAddress(address))
            {
                resolved.Add(entry);
                continue;
            }
            var asked = (address, entry.Kind == MarkupEntry.SetTypeKind ? Math.Max(entry.DetailCount("length"), 0) : 0);
            if (!printed.TryGetValue(asked, out var print))
            {
                try
                {
                    var described = await session.Client.DescribeAddressAsync(address, asked.Item2, ct).ConfigureAwait(false);
                    print = (AddressForm.Normalize(described.Address) ?? address, AddressForm.Normalize(described.LastAddress));
                }
                catch (GhidraException e) when (e is not GhidraServerDiedException)
                {
                    print = (address, null);
                }
                printed[asked] = print;
            }
            resolved.Add(entry with { Address = print.Address, LastAddress = print.Last });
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

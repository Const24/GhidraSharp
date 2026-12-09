using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Const24.GhidraSharp.Mcp.Markup;

/// <summary>The journal's last word on one place in a program: what a replay has to make true there.</summary>
/// <param name="Kind">rename, comment, bookmark, set_type or define_function.</param>
/// <param name="Address">Where, as the line gives it; in a replay, the program's own print of it in <see cref="AddressForm"/>'s form.</param>
/// <param name="Slot">A comment's type; <c>null</c> on a format 1 comment, which did not record one, unless a correction line settled it.</param>
/// <param name="BookmarkType">A bookmark's type.</param>
/// <param name="Category">A bookmark's category; <c>null</c> on a format 1 bookmark, which did not record one.</param>
/// <param name="Wanted">What the last line wrote. An empty comment means cleared. On a function, the name it was given; <c>null</c> when Ghidra chose that or a later rename took over.</param>
/// <param name="ResolvedType">A type's full path, where the line has one.</param>
/// <param name="HeldEarlier">What the journal says this place held before <paramref name="Wanted"/>. Finding one of these is the journal's own past, not a conflict.</param>
/// <param name="ImportBase">The image base of the import the last line was written under, where a line says.</param>
/// <param name="Timestamp">When the last line was written.</param>
/// <param name="InstructionSetBit">On a define_function: the function was decoded under the instruction set its address's low bit named, and is made again by giving the address with the bit.</param>
/// <param name="MayBeReplaced">On a format 1 bookmark with no note: a later bookmark line of its type here says it replaced nothing, which is also what it says over a bookmark with no note, so nothing says whether this one still stands.</param>
/// <param name="Line">Where the last line stands in the journal, counted from 0.</param>
/// <param name="ClearedAt">On a set_type in a journal replayed in its order: the other places whose data its clear took, from the names its <c>old</c> gives with an address and every place of the journal its <c>length</c> covers; on a format 1 line also the unit that reached its place.</param>
/// <param name="Repeated">On a set_type in a journal replayed in its order: it laid again the type its place held and took nothing else, so it changed nothing a replay writes.</param>
/// <param name="TookCode">On a type: the last line says its bytes held an instruction, which a line names by kind alone and not in <paramref name="HeldEarlier"/>.</param>
/// <param name="Settled">On a comment: a format 1 line a correction line put in <paramref name="Slot"/>. A program that holds its words in a slot no line naming its slot takes outranks the correction.</param>
internal sealed record FoldedEdit(
    string Kind,
    string Address,
    string? Slot,
    string? BookmarkType,
    string? Category,
    string? Wanted,
    string? ResolvedType,
    IReadOnlyList<string> HeldEarlier,
    string? ImportBase,
    string? Timestamp,
    bool MayBeReplaced = false,
    bool InstructionSetBit = false,
    int Line = 0,
    IReadOnlyList<string>? ClearedAt = null,
    bool Repeated = false,
    bool TookCode = false,
    bool Settled = false);

/// <summary>A correction line that settles no comment, which a replay names by a row and writes nothing for.</summary>
/// <param name="Address">Where it points, as the line gives it; in a replay, the program's own print of it.</param>
/// <param name="Slot">The slot it names, as written.</param>
/// <param name="Text">The words it names, where it names any.</param>
/// <param name="Reason"><c>nothing_to_settle</c>, <c>slot_contested</c> or <c>unknown_slot</c>.</param>
/// <param name="Standing">The words of the format 1 comments standing at its address, each of which a text can name.</param>
/// <param name="Line">Where it stands in the journal, counted from 0.</param>
internal sealed record UnsettledCorrection(string Address, string? Slot, string? Text, string Reason, IReadOnlyList<string> Standing, int Line);

/// <summary>A struct as stated field by field, or the C source that declares one or more types: what a define_struct line holds.</summary>
/// <param name="Name">The struct's name, where it is stated by fields.</param>
/// <param name="Fields">Its fields; empty where <paramref name="Source"/> states the types.</param>
/// <param name="Size">Its length in bytes, 0 for where the last field ends.</param>
/// <param name="Source">C declarations, where the types are stated so.</param>
internal sealed partial record TypeDefinition(string? Name, IReadOnlyList<StructField> Fields, int Size, string? Source)
{
    /// <summary>
    /// States the definition to the engine, as the tool that journaled it did. <paramref name="keepStanding"/> names the
    /// types of a source that a later line states, which stay as they stand.
    /// </summary>
    public Task<DefineStructOutcome> DefineAsync(
        GhidraClient client, bool replace, bool checkOnly, CancellationToken ct, IReadOnlyCollection<string>? keepStanding = null) =>
        Source is not null
            ? client.DefineTypesFromSourceAsync(Source, replace, checkOnly, keepStanding, ct)
            : client.DefineStructAsync(Name!, Fields, Size, replace, checkOnly, ct);

    /// <summary>A type's name, from its path.</summary>
    public static string NameOf(string path) => path[(path.LastIndexOf('/') + 1)..];

    /// <summary>The words its source or its fields' types are written in: every type it names is among them.</summary>
    public IReadOnlySet<string> Words() => WordsOf(Source ?? string.Join(' ', Fields.Select(field => field.Type)));

    /// <summary>The words of a type's spelling or of C declarations, a name being one word.</summary>
    public static IReadOnlySet<string> WordsOf(string text) =>
        Word().Matches(text).Select(match => match.Value).ToHashSet(StringComparer.Ordinal);

    [GeneratedRegex("[A-Za-z_][A-Za-z0-9_]*")]
    private static partial Regex Word();

    /// <summary>What a line states, or <c>null</c> where it states neither form whole.</summary>
    public static TypeDefinition? Of(MarkupEntry entry)
    {
        if (entry.Detail("source") is { Length: > 0 } source)
        {
            return new TypeDefinition(null, [], 0, source);
        }
        if (entry.Detail("name") is not { Length: > 0 } name)
        {
            return null;
        }
        var fields = new List<StructField>();
        if (entry.Details!.TryGetValue("fields", out var stated) && stated.ValueKind == JsonValueKind.Array)
        {
            foreach (var field in stated.EnumerateArray())
            {
                if (field.ValueKind != JsonValueKind.Object
                    || !field.TryGetProperty("offset", out var offset) || !offset.TryGetInt32(out var at) || at < 0
                    || !field.TryGetProperty("type", out var type) || type.ValueKind != JsonValueKind.String)
                {
                    return null;
                }
                var called = field.TryGetProperty("name", out var fieldName) && fieldName.ValueKind == JsonValueKind.String ? fieldName.GetString() : null;
                fields.Add(new StructField(at, type.GetString()!, called));
            }
        }
        var size = entry.DetailCount("size");
        return size < 0 || (size == 0 && fields.Count == 0) ? null : new TypeDefinition(name, fields, size, null);
    }
}

/// <summary>A define_struct line, which a replay states again where the journal wrote it.</summary>
/// <param name="Definition">What the line stated.</param>
/// <param name="Types">The paths of the types it names.</param>
/// <param name="StatedLater">Those of them a later line states again, which that line and not this one decides.</param>
/// <param name="HeldEarlier">What earlier lines stated for any of its types. A program holding one of these holds the journal's own past, not a conflict.</param>
/// <param name="Timestamp">When the line was written.</param>
/// <param name="Line">Where it stands in the journal, counted from 0.</param>
internal sealed record FoldedType(
    TypeDefinition Definition,
    IReadOnlyList<string> Types,
    IReadOnlyCollection<string> StatedLater,
    IReadOnlyList<TypeDefinition> HeldEarlier,
    string? Timestamp,
    int Line = 0)
{
    /// <summary>
    /// Every type it states a later line states again, so it decides none of them. A replay still states it, to make those
    /// the program lacks as the line made them, for the lines after it that name them, and counts it nowhere else.
    /// </summary>
    public bool Superseded => StatedLater.Count == Types.Count;
}

/// <summary>A script run on record. Its text is never run again, so this is what a reader needs to judge it by.</summary>
/// <param name="Timestamp">When it ran.</param>
/// <param name="Source">Where a format 2 line keeps its text.</param>
/// <param name="FormatOneText">What a format 1 line held instead: the text, or only a path to it.</param>
/// <param name="Outcome">How it ended, from its <c>script_result</c> line; <c>null</c> when no such line says.</param>
internal sealed record RecordedScript(string? Timestamp, string? Source, string? FormatOneText, string? Outcome);

/// <summary>A journal folded into intent, with every line accounted for.</summary>
/// <param name="Edits">One per place, in the order a replay writes them; where <paramref name="InJournalOrder"/>, one per set_type line.</param>
/// <param name="Types">Every type definition, in the journal's order, which a replay keeps: each was made live in that order, so each meets there what it met then. The superseded ones too.</param>
/// <param name="Scripts">Every script run, none of which a replay executes.</param>
/// <param name="Entries">Lines read: the edits, the type definitions not superseded, the scripts, the corrections in <paramref name="Unsettled"/>, and the three counts below.</param>
/// <param name="Records">Lines that are not intent: imports, saves, script results, corrections that settled a comment or name none, and anything another actor wrote.</param>
/// <param name="Damaged">Lines that could not be read or placed.</param>
/// <param name="Superseded">Edits a later line at the same place replaced, set_type lines whose place a later type's data took where no line is a step, and type definitions whose every type a later line states again.</param>
/// <param name="Analyses">Runs of analysis among the records, which a replay does not run again.</param>
/// <param name="InJournalOrder">The journal holds a type line, so its type lines and set_type lines replay as one journal of their own, line by line in its order.</param>
/// <param name="Unsettled">The corrections of a comment that settle none, in the journal's order.</param>
internal sealed record JournalFold(
    IReadOnlyList<FoldedEdit> Edits,
    IReadOnlyList<FoldedType> Types,
    IReadOnlyList<RecordedScript> Scripts,
    int Entries,
    int Records,
    int Damaged,
    int Superseded,
    int Analyses = 0,
    bool InJournalOrder = false,
    IReadOnlyList<UnsettledCorrection>? Unsettled = null);

/// <summary>The journal as intent. A function of its lines alone, so it holds without Ghidra.</summary>
internal static partial class MarkupFold
{
    private static readonly string[] Passes =
        [MarkupEntry.DefineFunctionKind, MarkupEntry.SetTypeKind, MarkupEntry.RenameKind, MarkupEntry.CommentKind, MarkupEntry.BookmarkKind];

    /// <summary>
    /// Folds the journal. <paramref name="lengthsRead"/> holds, by line, the length each type a line from before
    /// <c>length</c> names takes at its place, read from the program for the lines <see cref="LinesWithoutLength"/> gives.
    /// </summary>
    public static JournalFold Of(IReadOnlyList<MarkupEntry> entries, IReadOnlyDictionary<int, int>? lengthsRead = null)
    {
        ArgumentNullException.ThrowIfNull(entries);
        // A null value is a format 1 bookmark or comment a later line replaced, or a type a later type took: its entry stays
        // so that the order below holds. A format 1 bookmark or comment named no category or slot, so its line is a place
        // of its own, keyed by the line; every other place has -1 there.
        var places = new Dictionary<(string Kind, string Address, string? Slot, string? Type, string? Category, int FormatOneLine), FoldedEdit?>();
        // Those lines' keys by kind, address and a bookmark's type, in the journal's order.
        var formatOnes = new Dictionary<(string Kind, string Address, string? Type), List<(string, string, string?, string?, string?, int)>>();
        // A type line changes lengths, and data it lays out again grows as far as what stands after it lets it then, so
        // what a set_type did depends on every type line before it, and what it cleared on every set_type: in a journal
        // holding a type line each set_type line is a step of its own, none folded into a later one (D-A2-11).
        var inJournalOrder = entries.Any(entry => entry.Actor == MarkupEntry.Agent && entry.Kind == MarkupEntry.DefineStructKind
            && TypeDefinition.Of(entry) is { } stated && PathsOf(entry, stated).Count > 0);
        var steps = new List<(FoldedEdit Edit, int Length, string? Old, bool FormatOne)>();
        var scripts = new List<RecordedScript>();
        var types = new List<(TypeDefinition Definition, IReadOnlyList<string> Paths, HashSet<string> StatedLater, List<TypeDefinition> Held, string? At, int Line)>();
        int records = 0, damaged = 0, superseded = 0, analyses = 0;
        string? importBase = null;
        var corrections = CorrectionsOf(entries);
        var unsettled = corrections.Unsettled.Select(correction => correction.Line).ToHashSet();

        for (var line = 0; line < entries.Count; line++)
        {
            var entry = entries[line];
            if (entry.Kind == MarkupEntry.DamagedKind)
            {
                damaged++;
            }
            else if (entry.Kind == MarkupEntry.CorrectionKind)
            {
                // From any actor, as no tool writes one (D109). One that settles no comment is counted by the replay's row.
                records += unsettled.Contains(line) ? 0 : 1;
            }
            else if (entry.Actor != MarkupEntry.Agent)
            {
                records++;
            }
            else if (entry.Kind == MarkupEntry.DefineStructKind)
            {
                var definition = TypeDefinition.Of(entry);
                var paths = PathsOf(entry, definition);
                if (definition is null || paths.Count == 0)
                {
                    damaged++;
                    continue;
                }
                // The latest first. A line stays where it stands when a later one states all its types: removed, it took
                // with it a type that a line between the two holds, which that line then named before anything made it.
                var held = new List<TypeDefinition>();
                for (var i = types.Count - 1; i >= 0; i--)
                {
                    var (stated, statedPaths, statedLater, _, _, _) = types[i];
                    if (!statedPaths.Any(paths.Contains))
                    {
                        continue;
                    }
                    held.Add(stated);
                    var wasWhole = statedLater.Count == statedPaths.Count;
                    statedLater.UnionWith(statedPaths.Where(paths.Contains));
                    if (!wasWhole && statedLater.Count == statedPaths.Count)
                    {
                        superseded++;
                    }
                }
                types.Add((definition, paths, new HashSet<string>(StringComparer.Ordinal), held, entry.Timestamp, line));
            }
            else if (entry.IsEdit)
            {
                if (entry.Address is not { } address)
                {
                    damaged++;
                    continue;
                }
                // A format 1 comment a correction settled stands as a line stating its slot, here at its own place.
                var settled = entry.Kind == MarkupEntry.CommentKind && corrections.SettledIn.ContainsKey(line);
                var slot = entry.Kind == MarkupEntry.CommentKind ? (settled ? corrections.SettledIn[line] : entry.Detail("slot")) : null;
                var type = entry.Kind == MarkupEntry.BookmarkKind ? entry.Detail("type") ?? nameof(GhidraSharp.BookmarkType.Note) : null;
                // A format 1 line recorded no category, which is not the empty one.
                var category = entry.Kind == MarkupEntry.BookmarkKind ? entry.Detail("category") ?? (entry.Version == 1 ? null : "") : null;
                var annotation = entry.Kind is MarkupEntry.CommentKind or MarkupEntry.BookmarkKind;
                var formatOne = (entry.Kind == MarkupEntry.CommentKind && slot is null) || (entry.Kind == MarkupEntry.BookmarkKind && category is null);
                var key = (entry.Kind!, address, slot, type, category, formatOne ? line : -1);

                var held = new List<string>();
                var stepped = inJournalOrder && entry.Kind == MarkupEntry.SetTypeKind;
                places.TryGetValue(key, out var earlier);
                if (earlier is not null)
                {
                    superseded += stepped ? 0 : 1;
                    held.AddRange(earlier.HeldEarlier);
                    Keep(held, earlier.Wanted);
                }
                Keep(held, entry.Old);

                // Only a line's old ties a format 1 bookmark or comment to a place: a later line here whose old holds its
                // words, where the line before it in its own category or slot did not hold them, replaced it. Its old
                // names the latest such line, as lines holding the same words come back the same. A line that does not
                // say so leaves it standing, since its words may be in another category or slot. Comments are read so
                // with the corrections, in the journal's order.
                var replacedKey = entry.Kind == MarkupEntry.CommentKind
                    ? corrections.Replacing.TryGetValue(line, out var replacedLine) ? FormatOneComment(address, replacedLine) : null
                    : annotation && !string.IsNullOrEmpty(entry.Old) && earlier?.Wanted != entry.Old
                        ? LatestFormatOne(entry.Kind!, address, type, edit => edit.Wanted == entry.Old)
                        : null;
                if (replacedKey is { } replacing && places.TryGetValue(replacing, out var replaced) && replaced is not null)
                {
                    superseded++;
                    replaced.HeldEarlier.ToList().ForEach(value => Keep(held, value));
                    places[replacing] = null;
                }
                // A bookmark line says it replaced nothing over a bookmark with no note too, so a format 1 one of its type
                // here may be the one it replaced or may stand in another category.
                if (entry.Kind == MarkupEntry.BookmarkKind && string.IsNullOrEmpty(entry.Old)
                    && formatOnes.TryGetValue((MarkupEntry.BookmarkKind, address, type), out var marked))
                {
                    foreach (var markKey in marked.Where(markKey => places[markKey] is { Wanted: null or "" }))
                    {
                        places[markKey] = places[markKey]! with { MayBeReplaced = true };
                    }
                }
                if (formatOne)
                {
                    var byPlace = (entry.Kind!, address, type);
                    if (!formatOnes.TryGetValue(byPlace, out var lines))
                    {
                        formatOnes[byPlace] = lines = [];
                    }
                    lines.Add(key);
                }

                // A rename says what the function is called now, and that function's own line no longer does.
                var functionKey = (MarkupEntry.DefineFunctionKind, address, (string?)null, (string?)null, (string?)null, -1);
                if (entry.Kind == MarkupEntry.RenameKind && places.TryGetValue(functionKey, out var function) && function is not null)
                {
                    places[functionKey] = function with { Wanted = null };
                }

                // A type that took a type starting elsewhere left nothing of that one, and its line names where, and its
                // length how far it reached past those names: the journal's line for that place no longer says what stands
                // there. Kept, it would come back on a rebuild once a later line here replaces this type with one that does
                // not reach that far, as a clear does (D186, D-A2-11). Where each line is a step, the step's own clear takes
                // it again instead.
                if (entry.Kind == MarkupEntry.SetTypeKind && !inJournalOrder)
                {
                    var typed = places.Where(place => place.Key.Kind == MarkupEntry.SetTypeKind && place.Value is not null).Select(place => place.Key.Address);
                    foreach (var taken in ClearedBy(address, LengthOf(line), entry.Old, typed))
                    {
                        var takenKey = (MarkupEntry.SetTypeKind, taken, (string?)null, (string?)null, (string?)null, -1);
                        if (places.TryGetValue(takenKey, out var there) && there is not null)
                        {
                            superseded++;
                            places[takenKey] = null;
                        }
                    }
                }

                var wanted = entry.Kind == MarkupEntry.DefineFunctionKind && entry.New is { } name && GhidraChoseIt(name, address)
                    ? null
                    : entry.New;
                places[key] = new FoldedEdit(
                    entry.Kind!, address, slot, type, category, wanted, entry.Detail("resolved"), held, importBase, entry.Timestamp,
                    InstructionSetBit: entry.Kind == MarkupEntry.DefineFunctionKind && entry.Flag("instruction_set_bit"),
                    Line: line,
                    TookCode: entry.Kind == MarkupEntry.SetTypeKind && entry.Detail("displaced") == "instruction",
                    Settled: settled);
                if (stepped)
                {
                    // The place keeps the step for the next line there, which takes its values as its past.
                    steps.Add((places[key]!, LengthOf(line), entry.Old, entry.Version == 1));
                }
            }
            else if (entry.Kind == MarkupEntry.RunScriptKind)
            {
                scripts.Add(new RecordedScript(entry.Timestamp, entry.Detail("source"), entry.New, Outcome: null));
            }
            else
            {
                records++;
                if (entry.Kind == MarkupEntry.ImportKind)
                {
                    importBase = entry.Detail("base");
                }
                else if (entry.Kind == MarkupEntry.AnalyzeKind)
                {
                    analyses++;
                }
                else if (entry.Kind == MarkupEntry.ScriptResultKind)
                {
                    var run = scripts.FindLastIndex(s => s.Outcome is null && s.Source == entry.Detail("source"));
                    if (run >= 0)
                    {
                        scripts[run] = scripts[run] with { Outcome = entry.Detail("outcome") };
                    }
                }
            }
        }

        // OrderBy is stable, so within a pass the places keep the order their first lines came in. Functions go highest
        // first because a body stops at the next function's entry, and that entry has to be there by then. A set_type goes
        // by its line, which is the journal's order where each line is a step.
        var typedPlaces = steps.Select(step => step.Edit.Address).ToHashSet(StringComparer.Ordinal);
        var edits = places.Values
            .OfType<FoldedEdit>()
            .Where(edit => !inJournalOrder || edit.Kind != MarkupEntry.SetTypeKind)
            .Concat(Stepped())
            .OrderBy(edit => Array.IndexOf(Passes, edit.Kind))
            .ThenByDescending(edit => edit.Kind == MarkupEntry.DefineFunctionKind ? Offset(edit.Address) : 0UL)
            .ThenBy(edit => edit.Kind == MarkupEntry.SetTypeKind ? edit.Line : 0)
            .ToList();
        // Never reordered: each line was taken live in the journal's order, so that order makes every type as it was made.
        // Every order computed from what lines name has met a journal it could not replay.
        var definitions = types.Select(type => new FoldedType(type.Definition, type.Paths, type.StatedLater, type.Held, type.At, type.Line)).ToList();
        return new JournalFold(edits, definitions, scripts, entries.Count, records, damaged, superseded, analyses, inJournalOrder, corrections.Unsettled);

        // The line's own length, or the one read for a line written before lines had one.
        int LengthOf(int line) =>
            entries[line].DetailCount("length") is > 0 and var stated ? stated : lengthsRead?.GetValueOrDefault(line) ?? 0;

        // A step's clear took what its old names elsewhere and the places its length covers. A format 1 line's old names
        // the data at its own place alone, so a unit that started before the place and reached it is read from the steps
        // before it, each reaching as far as its length while no later step took it.
        IEnumerable<FoldedEdit> Stepped()
        {
            var reach = new Dictionary<string, ulong>(StringComparer.Ordinal);
            foreach (var (edit, length, old, formatOne) in steps)
            {
                var start = Offset(edit.Address);
                var cleared = ClearedBy(edit.Address, length, old, typedPlaces).ToList();
                if (formatOne)
                {
                    cleared.AddRange(reach
                        .Where(held => held.Key != edit.Address && SpaceOf(held.Key) == SpaceOf(edit.Address) && Offset(held.Key) < start && held.Value > start)
                        .Select(held => held.Key));
                }
                cleared.ForEach(place => reach.Remove(place));
                reach.Remove(edit.Address);
                if (length > 0)
                {
                    reach[edit.Address] = start + (ulong)length;
                }
                yield return edit with
                {
                    ClearedAt = [.. cleared.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)],
                    Repeated = RepeatedAt(edit, old, entries[edit.Line].Detail("displaced")),
                };
            }
        }

        // The latest format 1 line standing of the kind at the address, and of the bookmark type, that matches.
        (string, string, string?, string?, string?, int)? LatestFormatOne(string kind, string address, string? type, Func<FoldedEdit, bool> matches)
        {
            if (formatOnes.TryGetValue((kind, address, type), out var keys))
            {
                for (var i = keys.Count - 1; i >= 0; i--)
                {
                    if (places[keys[i]] is { } edit && matches(edit))
                    {
                        return keys[i];
                    }
                }
            }
            return null;
        }

        static (string, string, string?, string?, string?, int)? FormatOneComment(string address, int line) =>
            (MarkupEntry.CommentKind, address, null, null, null, line);

        static void Keep(List<string> held, string? value)
        {
            if (!string.IsNullOrEmpty(value) && !held.Contains(value))
            {
                held.Add(value);
            }
        }
    }

    /// <summary>
    /// What the corrections of comments settle. <paramref name="SettledIn"/> gives each format 1 comment line a correction
    /// settled the slot the last of them names; <paramref name="Replacing"/> each comment line that replaced a format 1
    /// one the line it replaced; <paramref name="Unsettled"/> the corrections that settle none.
    /// </summary>
    private sealed record Corrections(
        IReadOnlyDictionary<int, string> SettledIn, IReadOnlyDictionary<int, int> Replacing, IReadOnlyList<UnsettledCorrection> Unsettled);

    // A comment line as the corrections read it: Place is the slot it states or a correction settled it in.
    private sealed class CommentLine(int line, string at, string? place, string words)
    {
        public int Line { get; } = line;
        public string At { get; } = at;
        public string? Place { get; set; } = place;
        public string Words { get; } = words;
        public int? SettledBy { get; set; }
        public bool Replaced { get; set; }
        public bool FormatOne => Place is null;
    }

    // A correction settles one format 1 comment at its address, read in the journal's order, so a line after it meets
    // the comment in the slot it names: with text, the latest whose words are that text exactly, the whole string, and
    // that no line before the correction replaced, one an earlier correction settled among them, which then goes where
    // the later one says; with no text, the latest with words, never a clear, that no correction settled and no line
    // replaced; with empty text none. Each settled comment then stands where the journal wrote it. Two in one slot are
    // neither's past, as only a person's guess put them there: both corrections settle nothing (D-A2-15).
    private static Corrections CorrectionsOf(IReadOnlyList<MarkupEntry> entries)
    {
        var comments = new List<CommentLine>();
        var replacing = new Dictionary<int, int>();
        var unsettled = new List<UnsettledCorrection>();
        for (var line = 0; line < entries.Count; line++)
        {
            var entry = entries[line];
            if (entry.Kind == MarkupEntry.CorrectionKind && entry.Detail("of") == MarkupEntry.CommentKind && entry.Address is { } corrected)
            {
                var text = entry.Detail("text");
                if (SlotName(entry.Detail("slot")) is not { } slot)
                {
                    unsettled.Add(new UnsettledCorrection(corrected, entry.Detail("slot"), text, ReplayReason.UnknownSlot, StandingAt(corrected), line));
                    continue;
                }
                bool Written(CommentLine comment) => comment.At == corrected && (comment.FormatOne || comment.SettledBy is not null) && !comment.Replaced;
                var settled = text switch
                {
                    null => comments.FindLast(comment => Written(comment) && comment.SettledBy is null && comment.Words.Length > 0),
                    "" => null,
                    _ => comments.FindLast(comment => Written(comment) && string.Equals(comment.Words, text, StringComparison.Ordinal)),
                };
                if (settled is null)
                {
                    unsettled.Add(new UnsettledCorrection(corrected, slot, text, ReplayReason.NothingToSettle, StandingAt(corrected), line));
                    continue;
                }
                settled.Place = slot;
                settled.SettledBy = line;
            }
            else if (entry.Actor == MarkupEntry.Agent && entry.Kind == MarkupEntry.CommentKind && entry.Address is { } address)
            {
                var place = entry.Detail("slot") is { } stated ? SlotName(stated) ?? stated : null;
                var before = place is null ? null : comments.FindLast(comment => comment.At == address && comment.Place == place);
                if (!string.IsNullOrEmpty(entry.Old) && before?.Words != entry.Old
                    && comments.FindLast(comment => comment.At == address && comment.FormatOne && !comment.Replaced && comment.Words == entry.Old) is { } replaced)
                {
                    replaced.Replaced = true;
                    replacing[line] = replaced.Line;
                }
                comments.Add(new CommentLine(line, address, place, entry.New ?? ""));
            }
        }
        foreach (var contested in comments.Where(comment => comment.SettledBy is not null).GroupBy(comment => (comment.At, comment.Place)).Where(slot => slot.Count() > 1).ToList())
        {
            foreach (var comment in contested)
            {
                var correction = entries[comment.SettledBy!.Value];
                unsettled.Add(new UnsettledCorrection(comment.At, comment.Place, correction.Detail("text"), ReplayReason.SlotContested, [], comment.SettledBy.Value));
                comment.Place = null;
                comment.SettledBy = null;
            }
        }
        var settledIn = comments.Where(comment => comment.SettledBy is not null).ToDictionary(comment => comment.Line, comment => comment.Place!);
        return new Corrections(
            settledIn,
            replacing,
            [.. unsettled.Select(correction => correction.Reason == ReplayReason.SlotContested ? correction with { Standing = StandingAt(correction.Address) } : correction).OrderBy(correction => correction.Line)]);

        // The words a correction's text can name here now.
        List<string> StandingAt(string address) =>
            [.. comments.Where(comment => comment.At == address && (comment.FormatOne || comment.SettledBy is not null) && !comment.Replaced && comment.Words.Length > 0)
                .Select(comment => comment.Words).Distinct(StringComparer.Ordinal)];
    }

    // A hand-written slot names the place in the server's spelling, since a replay reads "plate" as Plate and two keys
    // would be two edits of one slot. Names only, as the comment tool reads them: Enum.Parse would also take "1" and
    // "Eol,Pre". A slot that is no name settles nothing.
    private static string? SlotName(string? slot) =>
        Enum.GetNames<CommentType>().FirstOrDefault(name => string.Equals(name, slot, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// The set_type lines a version before <c>length</c> wrote whose length the program can tell: each lays a type no
    /// define_struct line states, so the type is as long now as it was then, under the import the program stands at. A
    /// clear lays nothing.
    /// </summary>
    internal static IEnumerable<(int Line, string Address, string Type, string? ImportBase)> LinesWithoutLength(IReadOnlyList<MarkupEntry> entries)
    {
        ArgumentNullException.ThrowIfNull(entries);
        var stated = entries
            .Where(entry => entry.Actor == MarkupEntry.Agent && entry.Kind == MarkupEntry.DefineStructKind)
            .SelectMany(entry => (TypeDefinition.Of(entry) is { } definition ? PathsOf(entry, definition) : []).Select(TypeDefinition.NameOf))
            .ToHashSet(StringComparer.Ordinal);
        string? importBase = null;
        for (var line = 0; line < entries.Count; line++)
        {
            var entry = entries[line];
            if (entry.Actor != MarkupEntry.Agent)
            {
                continue;
            }
            if (entry.Kind == MarkupEntry.ImportKind)
            {
                importBase = entry.Detail("base");
            }
            else if (entry.Kind == MarkupEntry.SetTypeKind && entry.Address is { } address && entry.New is { Length: > 0 } type
                && entry.DetailCount("length") <= 0 && TypeDefinition.NameOf(entry.Detail("resolved") ?? type) != "undefined"
                && !TypeDefinition.WordsOf(type).Overlaps(stated))
            {
                yield return (line, address, type, importBase);
            }
        }
    }

    // The paths a line says its types stand at. A line stating a struct by its fields names it, in the root category.
    private static IReadOnlyList<string> PathsOf(MarkupEntry entry, TypeDefinition? definition)
    {
        if (entry.Details is not null && entry.Details.TryGetValue("types", out var stated) && stated.ValueKind == JsonValueKind.Array)
        {
            return [.. stated.EnumerateArray().Where(path => path.ValueKind == JsonValueKind.String).Select(path => path.GetString()!).Distinct(StringComparer.Ordinal)];
        }
        return definition?.Name is { } name ? ["/" + name] : [];
    }

    /// <summary>
    /// The places other than its own whose data a set_type line's clear took: each <c>old</c> names with an address, the
    /// unit straddling the place among them, and each of the journal's typed places inside the bytes the data took.
    /// </summary>
    internal static IReadOnlyList<string> ClearedBy(string address, int length, string? old, IEnumerable<string> typedPlaces)
    {
        var cleared = TakenAt(old, address).Where(taken => taken.Address is not null).Select(taken => taken.Address!).ToList();
        var start = Offset(address);
        var space = SpaceOf(address);
        foreach (var place in typedPlaces)
        {
            var at = Offset(place);
            if (at > start && at - start < (ulong)Math.Max(length, 0) && SpaceOf(place) == space)
            {
                cleared.Add(place);
            }
        }
        return [.. cleared.Where(place => place != address).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)];
    }

    /// <summary>
    /// What the <c>old</c> of a set_type line at <paramref name="address"/> names: the data at its own place bare, the rest
    /// with the address it stood at, in the line's address space. It reads "word, word at 2054, byte at 2058 and 3 more".
    /// </summary>
    internal static IEnumerable<(string Name, string? Address)> TakenAt(string? old, string address)
    {
        if (string.IsNullOrEmpty(old))
        {
            yield break;
        }
        // At most eight are named, and a count of the rest closes the list.
        var more = old.LastIndexOf(" and ", StringComparison.Ordinal);
        var named = more >= 0 && old.EndsWith(" more", StringComparison.Ordinal) ? old[..more] : old;
        foreach (var taken in named.Split(", ", StringSplitOptions.RemoveEmptyEntries))
        {
            var at = taken.LastIndexOf(" at ", StringComparison.Ordinal);
            // The engine prints the place without its space, which is the line's own.
            yield return at < 0 ? (taken, null) : (taken[..at], SpaceOf(address) + AddressForm.Normalize(taken[(at + 4)..]));
        }
    }

    // The type the place held, laid again and taking nothing else: an older server wrote such a line where a read had
    // cached a length the type no longer had, and one now is a call that changed nothing.
    private static bool RepeatedAt(FoldedEdit edit, string? old, string? displaced) =>
        displaced == "data" && TakenAt(old, edit.Address).ToList() is [(var name, null)]
        && name == TypeDefinition.NameOf(edit.ResolvedType ?? edit.Wanted ?? "");

    private static string SpaceOf(string address) => address[..(address.LastIndexOf(':') + 1)];

    private static ulong Offset(string address)
    {
        var digits = address[(address.LastIndexOf(':') + 1)..];
        return ulong.TryParse(digits, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var offset) ? offset : 0;
    }

    // Ghidra's own name for a function is FUN_ and its address, with the address's space where it prints one. Only the
    // address tells that from a stated name: FUN_other_0020 is a legal name, and the engine refuses Ghidra's own as one.
    private static bool GhidraChoseIt(string name, string address)
    {
        var parts = DefaultFunctionName().Match(name);
        if (!parts.Success
            || !ulong.TryParse(parts.Groups["offset"].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var offset)
            || offset != Offset(address))
        {
            return false;
        }
        var space = parts.Groups["space"].Value;
        var colon = address.LastIndexOf(':');
        return space.Length == 0 || colon < 0 || string.Equals(space, address[..colon].Replace(':', '_'), StringComparison.OrdinalIgnoreCase);
    }

    [GeneratedRegex("^FUN_(?:(?<space>.+)_)?(?<offset>[0-9a-fA-F]+)$")]
    private static partial Regex DefaultFunctionName();
}

/// <summary>Where a place stands against what the journal wants there.</summary>
internal enum Standing
{
    /// <summary>It already holds that: nothing to write.</summary>
    Existing,

    /// <summary>It holds nothing anyone chose, or what the journal itself replaced: the write costs nothing.</summary>
    Apply,

    /// <summary>It holds something the journal never recorded, which a write would displace.</summary>
    Conflict,
}

/// <summary>The one rule a replay reads a place by, for every kind of edit.</summary>
internal static class ReplayRule
{
    public static Standing Of(string? current, string? wanted, IReadOnlyCollection<string> heldEarlier, bool currentIsPlaceholder = false)
    {
        if (string.Equals(current ?? "", wanted ?? "", StringComparison.Ordinal))
        {
            return Standing.Existing;
        }
        return string.IsNullOrEmpty(current) || currentIsPlaceholder || heldEarlier.Contains(current)
            ? Standing.Apply
            : Standing.Conflict;
    }
}

/// <summary>
/// The calls that change a program which a script's text names. A hint for whoever reads the row and never a
/// classification: a script can change a program through a call this list has not heard of, and an empty
/// answer does not make one read-only.
/// </summary>
internal static partial class ScriptMentions
{
    public static IReadOnlyList<string> Of(string? scriptText) =>
        string.IsNullOrEmpty(scriptText)
            ? []
            : [.. ChangingCall().Matches(scriptText).Select(m => m.Value).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)];

    [GeneratedRegex(
        @"\b(addEntryPoint|addExternalEntryPoint|analyzeAll|analyzeChanges|applyTo|clearListing|createBookmark|createData|createFunction|" +
        @"CreateFunctionCmd|createLabel|createMemoryBlock|createSymbol|disassemble|DisassembleCommand|removeBlock|removeData|removeFunction|" +
        @"removeSymbol|setBytes|setComment|setEOLComment|setExecute|setImageBase|setName|setPlateComment|setPostComment|setPreComment|" +
        @"setRepeatableComment|setReturnType|setThunkedFunction|setWrite|updateFunction)\b")]
    private static partial Regex ChangingCall();
}

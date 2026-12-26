using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Const24.GhidraSharp.Mcp.Markup;

/// <summary>The journal's last word on one place in a program: what a replay has to make true there.</summary>
/// <param name="Kind">rename, comment, bookmark, set_type or define_function.</param>
/// <param name="Address">Where, as the line gives it; in a replay, the program's own print of it in <see cref="AddressForm"/>'s form.</param>
/// <param name="Slot">A comment's type.</param>
/// <param name="BookmarkType">A bookmark's type.</param>
/// <param name="Category">A bookmark's category.</param>
/// <param name="Wanted">What the last line wrote. An empty comment means cleared. On a function, the name it was given; <c>null</c> when Ghidra chose that or a later rename took over.</param>
/// <param name="ResolvedType">A type's full path, where the line has one.</param>
/// <param name="HeldEarlier">What the journal says this place held before <paramref name="Wanted"/>. Finding one of these is the journal's own past, not a conflict.</param>
/// <param name="ImportBase">The image base of the import the last line was written under, where a line says.</param>
/// <param name="Timestamp">When the last line was written.</param>
/// <param name="InstructionSetBit">On a define_function: the function was decoded under the instruction set its address's low bit named, and is made again by giving the address with the bit.</param>
/// <param name="Line">Where the last line stands in the journal, counted from 0.</param>
/// <param name="ClearedAt">On a set_type that is a step: the other places whose data its clear took, from the names its <c>old</c> gives with an address and every place of the journal its <c>length</c> covers, but those a line taken without this one typed since.</param>
/// <param name="Repeated">On a set_type that is a step: it laid again the type its place held and took nothing else, so it changed nothing a replay writes.</param>
/// <param name="TookCode">On a type: the last line says its bytes held an instruction, which a line names by kind alone and not in <paramref name="HeldEarlier"/>.</param>
/// <param name="EarlierTookCode">On a set_type that is no step: an earlier line it stands for says so, of its own place or of another whose data a line of its place took.</param>
/// <param name="Length">On a set_type that is a step: how many bytes its data took, as the line says.</param>
/// <param name="Last">On a set_type: where the last of the bytes its data took lies, as the engine says; null where it was not asked or could not say.</param>
/// <param name="Overwritten">On a set_type that is a step: a completed pass named it as lacking, and a later line's own word had taken its data, so it is laid again only for that one to take.</param>
/// <param name="EarlierLast">On a set_type: <paramref name="Last"/> of the line of its place before it, whose bytes a clear opens.</param>
/// <param name="HeldByProgram">On a set_type: the program holds the line by the journal's own account, which nothing leaves in doubt (D276, D286).</param>
/// <param name="StubOf">On a define_function of a stub: the entry of the function it jumps to.</param>
/// <param name="MadeWithStub">On a define_function: the stub Ghidra made the function with, where nobody asked for it by its address.</param>
/// <param name="TakenWithout">On a define_function: the set_type lines the program lacked when the function was made, lost with their JVM or gone with a rebuilt project.</param>
/// <param name="ReadsAsAStub">On a define_function: its name is one Ghidra computes for a stub alone, so it was one when the line was written.</param>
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
    bool InstructionSetBit = false,
    int Line = 0,
    IReadOnlyList<string>? ClearedAt = null,
    bool Repeated = false,
    bool TookCode = false,
    bool EarlierTookCode = false,
    int Length = 0,
    string? Last = null,
    bool Overwritten = false,
    string? EarlierLast = null,
    bool HeldByProgram = false,
    string? StubOf = null,
    string? MadeWithStub = null,
    bool ReadsAsAStub = false,
    IReadOnlySet<int>? TakenWithout = null);

/// <summary>A line in a form this version does not write, which a replay names by a row and never applies (D219).</summary>
/// <param name="Kind">The line's kind; on a format 1 line, its tool.</param>
/// <param name="Address">Where it points, if it names a place; in a replay, the program's own print of it.</param>
/// <param name="Line">Where it stands in the journal, counted from 0: its offset in markup_history read unfiltered and oldest first.</param>
/// <param name="Reason">A reason of <see cref="OtherForm"/>.</param>
/// <param name="Field">On <see cref="OtherForm.MissingField"/>, the field it lacks.</param>
internal sealed record OtherFormLine(string Kind, string? Address, int Line, string Reason, string? Field = null);

/// <summary>Why a line is in another form than this version's own.</summary>
internal static class OtherForm
{
    /// <summary>A line with no <c>v</c>, as 0.7.0 wrote every line.</summary>
    public const string FormatOne = "format_1";

    /// <summary>A line whose <c>v</c> is neither 1 nor this version's 2.</summary>
    public const string OtherFormat = "other_format";

    /// <summary>A line of a kind no tool of this version writes, a correction among them.</summary>
    public const string OtherKind = "other_kind";

    /// <summary>An edit without a field this version writes on every edit of its kind, as a set_type line with no length.</summary>
    public const string MissingField = "missing_field";

    private const int ThisFormat = 2;

    // Every kind this version writes, and of the edits, the fields it writes on each line of the kind and a replay reads.
    private static readonly HashSet<string> Written = new(StringComparer.Ordinal)
    {
        MarkupEntry.RenameKind, MarkupEntry.CommentKind, MarkupEntry.BookmarkKind, MarkupEntry.SetTypeKind,
        MarkupEntry.DefineFunctionKind, MarkupEntry.DefineStructKind, MarkupEntry.AnalyzeKind, MarkupEntry.RunScriptKind,
        MarkupEntry.ScriptResultKind, MarkupEntry.ImportKind, MarkupEntry.WritableOpenKind, MarkupEntry.SaveAttemptKind,
        MarkupEntry.SaveKind, MarkupEntry.ReplayKind, MarkupEntry.QuarantineKind, MarkupEntry.JvmDeathKind,
    };

    private static readonly Dictionary<string, string[]> Fields = new(StringComparer.Ordinal)
    {
        [MarkupEntry.CommentKind] = ["slot"],
        [MarkupEntry.BookmarkKind] = ["type", "category"],
        [MarkupEntry.SetTypeKind] = ["length"],
    };

    /// <summary>Why <paramref name="entry"/> is in another form, with the field it lacks; <c>null</c> on a line in this version's own form.</summary>
    public static (string Reason, string? Field)? Of(MarkupEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        if (entry.Version != ThisFormat)
        {
            return (entry.Version == 1 ? FormatOne : OtherFormat, null);
        }
        if (!Written.Contains(entry.Kind ?? ""))
        {
            return (OtherKind, null);
        }
        if (entry.Actor != MarkupEntry.Agent || !Fields.TryGetValue(entry.Kind!, out var fields))
        {
            return null;
        }
        return fields.FirstOrDefault(field => entry.Details?.TryGetValue(field, out var value) != true || value.ValueKind == JsonValueKind.Null) is { } missing
            ? (MissingField, missing)
            : null;
    }
}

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

    /// <summary>The words of a type's spelling, a name being one word.</summary>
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
/// <param name="StatedWithoutIt">Those of its types that a line taken on a program without this one states again: this line is replayed after that one, and keeps them as they stand.</param>
internal sealed record FoldedType(
    TypeDefinition Definition,
    IReadOnlyList<string> Types,
    IReadOnlyCollection<string> StatedLater,
    IReadOnlyList<TypeDefinition> HeldEarlier,
    string? Timestamp,
    int Line = 0,
    IReadOnlyCollection<string>? StatedWithoutIt = null)
{
    /// <summary>
    /// Every type it states a later line states again, so it decides none of them. A replay still states it, to make those
    /// the program lacks as the line made them, for the lines after it that name them, and counts it nowhere else.
    /// </summary>
    public bool Superseded => StatedLater.Count == Types.Count;
}

/// <summary>A script run on record. Its text is never run again, so this is what a reader needs to judge it by.</summary>
/// <param name="Timestamp">When it ran.</param>
/// <param name="Source">Where the journal keeps its text; <c>null</c> where the text could not be read.</param>
/// <param name="Outcome">How it ended, from its <c>script_result</c> line; <c>null</c> when no such line says.</param>
internal sealed record RecordedScript(string? Timestamp, string? Source, string? Outcome);

/// <summary>A journal folded into intent, with every line accounted for.</summary>
/// <param name="Edits">One per place, where <paramref name="InJournalOrder"/> one per set_type line: the functions, then the types, names, comments and bookmarks. A replay writes them so, but for the functions a pass finds to go before another or behind a type (D285, D287).</param>
/// <param name="Types">Every type definition, in the journal's order, the superseded ones too.</param>
/// <param name="Scripts">Every script run, none of which a replay executes.</param>
/// <param name="Entries">Lines read: the edits, the type definitions not superseded, the scripts, the lines in <paramref name="InOtherForm"/>, and the three counts below.</param>
/// <param name="Records">Lines that are not intent: imports, saves, script results, and anything another actor wrote.</param>
/// <param name="Damaged">Lines that could not be read or placed.</param>
/// <param name="Superseded">Edits a later line at the same place replaced, set_type lines whose place a later type's data took where no line is a step or whose bytes a line taken without them was laid on where each is, and type definitions whose every type a later line states again.</param>
/// <param name="Analyses">Runs of analysis among the records, which a replay does not run again.</param>
/// <param name="InJournalOrder">The journal holds a type line, so its type lines and set_type lines replay as one journal of their own, line by line.</param>
/// <param name="InOtherForm">The lines in a form this version does not write, in the journal's order, which a replay names and never applies.</param>
/// <param name="Steps">Where <paramref name="InJournalOrder"/>, the lines of the type lines and set_type lines a replay takes, in the order the program took them (D276).</param>
/// <param name="HeldSteps">How many of <paramref name="Steps"/>, from the first, the program held when the journal ends. It lacks the others.</param>
/// <param name="Overtaken">The set_type lines superseded because a line taken without them was laid on their bytes. A program holding what one laid holds the journal's own past.</param>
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
    IReadOnlyList<OtherFormLine>? InOtherForm = null,
    IReadOnlyList<int>? Steps = null,
    int HeldSteps = 0,
    IReadOnlyList<FoldedEdit>? Overtaken = null);

/// <summary>The journal as intent. A function of its lines alone, so it holds without Ghidra.</summary>
internal static partial class MarkupFold
{
    // Behind the functions, which are made first.
    private static readonly string[] Passes = [MarkupEntry.SetTypeKind, MarkupEntry.RenameKind, MarkupEntry.CommentKind, MarkupEntry.BookmarkKind];

    /// <summary>Folds the journal.</summary>
    public static JournalFold Of(IReadOnlyList<MarkupEntry> entries)
    {
        ArgumentNullException.ThrowIfNull(entries);
        // A null value is a type a later type took: its entry stays so that the order below holds.
        var places = new Dictionary<(string Kind, string Address, string? Slot, string? Type, string? Category), FoldedEdit?>();
        // A type line changes lengths, and data it lays out again grows as far as what stands after it lets it then, so
        // what a set_type did depends on every type line before it, and what it cleared on every set_type: in a journal
        // holding a type line each set_type line is a step of its own, none folded into a later one (D214).
        var inJournalOrder = entries.Any(entry => OtherForm.Of(entry) is null && entry.Actor == MarkupEntry.Agent
            && entry.Kind == MarkupEntry.DefineStructKind && TypeDefinition.Of(entry) is { } stated && PathsOf(entry, stated).Count > 0);
        var steps = new List<(FoldedEdit Edit, string? Old)>();
        var order = new StepOrder();
        var scripts = new List<RecordedScript>();
        var types = new List<(TypeDefinition Definition, IReadOnlyList<string> Paths, HashSet<string> StatedLater, List<TypeDefinition> Held, string? At, int Line)>();
        var otherForm = new List<OtherFormLine>();
        int records = 0, damaged = 0, superseded = 0, analyses = 0;
        string? importBase = null;

        for (var line = 0; line < entries.Count; line++)
        {
            var entry = entries[line];
            if (entry.Kind == MarkupEntry.DamagedKind)
            {
                damaged++;
            }
            else if (OtherForm.Of(entry) is { } other)
            {
                // From any actor: a line this version does not write says nothing it reads (D219).
                otherForm.Add(new OtherFormLine(entry.Kind!, entry.Address, line, other.Reason, other.Field));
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
                order.Take(new Step(line, paths));
            }
            else if (entry.IsEdit)
            {
                if (entry.Address is not { } address)
                {
                    damaged++;
                    continue;
                }
                var slot = entry.Kind == MarkupEntry.CommentKind ? entry.Detail("slot") : null;
                var type = entry.Kind == MarkupEntry.BookmarkKind ? entry.Detail("type") : null;
                var category = entry.Kind == MarkupEntry.BookmarkKind ? entry.Detail("category") : null;
                var key = (entry.Kind!, address, slot, type, category);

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

                // A rename says what the function is called now, and that function's own line no longer does.
                var functionKey = (MarkupEntry.DefineFunctionKind, address, (string?)null, (string?)null, (string?)null);
                if (entry.Kind == MarkupEntry.RenameKind && places.TryGetValue(functionKey, out var function) && function is not null)
                {
                    places[functionKey] = function with { Wanted = null };
                }

                // A type that took a type starting elsewhere left nothing of that one, and its line names where, and its
                // length how far it reached past those names: the journal's line for that place no longer says what stands
                // there. Kept, it would come back on a rebuild once a later line here replaces this type with one that does
                // not reach that far, as a clear does (D186, D214). Where each line is a step, the step's own clear takes
                // it again instead.
                var tookWhatTookCode = false;
                if (entry.Kind == MarkupEntry.SetTypeKind && !inJournalOrder)
                {
                    var typed = places.Where(place => place.Key.Kind == MarkupEntry.SetTypeKind && place.Value is not null).Select(place => place.Key.Address);
                    foreach (var taken in ClearedBy(address, entry.LastAddress, entry.Old, typed))
                    {
                        var takenKey = (MarkupEntry.SetTypeKind, taken, (string?)null, (string?)null, (string?)null);
                        if (places.TryGetValue(takenKey, out var there) && there is not null)
                        {
                            superseded++;
                            places[takenKey] = null;
                            tookWhatTookCode |= there.TookCode || there.EarlierTookCode;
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
                    EarlierTookCode: tookWhatTookCode || (!stepped && earlier is { TookCode: true } or { EarlierTookCode: true }),
                    Length: stepped ? entry.DetailCount("length") : 0,
                    Last: entry.Kind == MarkupEntry.SetTypeKind ? entry.LastAddress : null,
                    EarlierLast: earlier?.Last,
                    StubOf: entry.Kind == MarkupEntry.DefineFunctionKind ? entry.Detail("stub_of") : null,
                    MadeWithStub: entry.Kind == MarkupEntry.DefineFunctionKind ? entry.Detail("made_with_stub") : null,
                    ReadsAsAStub: entry.Kind == MarkupEntry.DefineFunctionKind && DefaultThunkName().IsMatch(entry.New ?? ""),
                    TakenWithout: entry.Kind == MarkupEntry.DefineFunctionKind ? order.Lacking : null);
                if (stepped)
                {
                    // The place keeps the step for the next line there, which takes its values as its past.
                    steps.Add((places[key]!, entry.Old));
                }
                if (entry.Kind == MarkupEntry.SetTypeKind)
                {
                    order.Take(new Step(line, [], Extent.Of(address, entry.LastAddress), address, importBase)
                    {
                        TookAt = RepeatedAt(places[key]!, entry.Old, entry.Detail("displaced")) ? null : [.. TakenAt(entry.Old, address).Select(taken => taken.Address ?? address)],
                    });
                }
            }
            else if (entry.Kind == MarkupEntry.RunScriptKind)
            {
                scripts.Add(new RecordedScript(entry.Timestamp, entry.Detail("source"), Outcome: null));
            }
            else
            {
                records++;
                order.Read(entry);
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

        // OrderBy is stable, so within a pass the places keep the order their first lines came in. A set_type goes by its line,
        // which is the journal's order where each line is a step.
        var typedPlaces = steps.Select(step => step.Edit.Address).ToHashSet(StringComparer.Ordinal);
        var heldForSure = order.HeldForSure;
        var last = places.Values.OfType<FoldedEdit>().Select(edit => edit with { HeldByProgram = heldForSure.Contains(edit.Line) }).ToList();
        var others = last
            .Where(edit => edit.Kind != MarkupEntry.DefineFunctionKind && (!inJournalOrder || edit.Kind != MarkupEntry.SetTypeKind))
            .Concat(steps.Where(step => !order.At(step.Edit.Line).Overtaken).Select(step => step.Edit with
            {
                // A step's clear took what its old names elsewhere and the places its length covers.
                ClearedAt = [.. ClearedBy(step.Edit.Address, step.Edit.Last, step.Old, typedPlaces).Where(place => !order.At(step.Edit.Line).TypedWithoutIt.Contains(place))],
                Repeated = !order.At(step.Edit.Line).LaysAnew && RepeatedAt(step.Edit, step.Old, entries[step.Edit.Line].Detail("displaced")),
                Overwritten = order.At(step.Edit.Line).Overwritten,
                HeldByProgram = heldForSure.Contains(step.Edit.Line),
            }))
            .OrderBy(edit => Array.IndexOf(Passes, edit.Kind))
            .ThenBy(edit => edit.Kind == MarkupEntry.SetTypeKind ? edit.Line : 0)
            .ToList();
        List<FoldedEdit> edits = [.. InTheOrderMade(last.Where(edit => edit.Kind == MarkupEntry.DefineFunctionKind)), .. others];
        // Never ordered by what a line names, which has met a journal it could not replay each time: the steps' order is the one
        // the program took them in (D276).
        var definitions = types.Select(type => new FoldedType(
            type.Definition, type.Paths, type.StatedLater, type.Held, type.At, type.Line, order.At(type.Line).StatedWithoutIt)).ToList();
        var overtaken = steps.Where(step => order.At(step.Edit.Line).Overtaken).Select(step => step.Edit).ToList();
        return new JournalFold(
            edits, definitions, scripts, entries.Count, records, damaged, superseded + overtaken.Count, analyses, inJournalOrder, otherForm,
            inJournalOrder ? order.Lines : null, inJournalOrder ? order.Held : 0, overtaken);

        static void Keep(List<string> held, string? value)
        {
            if (!string.IsNullOrEmpty(value) && !held.Contains(value))
            {
                held.Add(value);
            }
        }
    }

    /// <summary>
    /// The functions in the order a replay makes them: highest first, because a body stops at the next function's entry, and that
    /// entry has to be there by then. But what a stub jumps to goes just before the stub, which Ghidra makes one only where that is
    /// decoded, and so on along a chain. A body is what Ghidra made of the functions that stood when its line was taken, so of those
    /// between a line moved so and the one it goes before, each the journal has above it goes ahead of both (D283).
    /// <paramref name="madeBefore"/> gives the lines a pass found made before what they jump to was decoded, each with the line of
    /// what it jumps to, which it goes just before (D285).
    /// </summary>
    internal static IReadOnlyList<FoldedEdit> InTheOrderMade(IEnumerable<FoldedEdit> functions, IReadOnlyDictionary<int, int>? madeBefore = null)
    {
        var highestFirst = functions.OrderByDescending(function => Offset(function.Address)).ToList();
        var turnOf = new Dictionary<string, int>(StringComparer.Ordinal);
        for (var i = 0; i < highestFirst.Count; i++)
        {
            turnOf[highestFirst[i].Address] = i;
        }
        var ahead = Enumerable.Range(0, madeBefore is null ? 0 : highestFirst.Count)
            .Where(turn => madeBefore!.ContainsKey(highestFirst[turn].Line)).ToLookup(turn => madeBefore![highestFirst[turn].Line]);
        var made = new List<FoldedEdit>(highestFirst.Count);
        // One met again is on its way already, as where two lines name each other.
        var met = new bool[highestFirst.Count];
        var waiting = new Stack<(int Turn, bool Ready)>();
        for (var next = 0; next < highestFirst.Count; next++)
        {
            waiting.Push((next, false));
            while (waiting.TryPop(out var step))
            {
                var function = highestFirst[step.Turn];
                if (step.Ready)
                {
                    made.Add(function);
                }
                else if (!met[step.Turn])
                {
                    met[step.Turn] = true;
                    waiting.Push((step.Turn, true));
                    if (function.StubOf is { } target && turnOf.TryGetValue(target, out var first) && !met[first])
                    {
                        GoesBefore(step.Turn, first);
                    }
                    foreach (var before in ahead[function.Line].Where(turn => !met[turn]).Reverse())
                    {
                        GoesBefore(step.Turn, before);
                    }
                }
            }
        }
        return made;

        // The last pushed is the first made.
        void GoesBefore(int turn, int first)
        {
            waiting.Push((first, false));
            for (var between = Math.Max(turn, first) - 1; between > Math.Min(turn, first); between--)
            {
                if (highestFirst[between].Line < highestFirst[first].Line && SpaceOf(highestFirst[between].Address) == SpaceOf(highestFirst[first].Address))
                {
                    waiting.Push((between, false));
                }
            }
        }
    }

    // A type line or a set_type line where each is a step, with what lines taken on a program without it have said since.
    private sealed class Step(int line, IReadOnlyList<string> types, Extent? bytes = null, string? address = null, string? importBase = null)
    {
        public int Line { get; } = line;

        public IReadOnlyList<string> Types { get; } = types;

        /// <summary>The place a set_type line types; null on a type line.</summary>
        public string? Address { get; } = address;

        /// <summary>A save reached it, or was sent after it and no line says how that ended.</summary>
        public bool Saved { get; set; }

        /// <summary>A save that a line says landed reached it, where the program held it for sure.</summary>
        public bool Landed { get; set; }

        /// <summary>Nobody knows whether the program holds the line: it was opened anew behind a save that no line says landed, or a pass's own line does not say what it left.</summary>
        public bool InDoubt { get; set; }

        /// <summary>A line taken without it was laid on its bytes, or such lines state every type it states: it is not replayed.</summary>
        public bool Overtaken { get; set; }

        /// <summary>It laid again what a step now overtaken had laid, so it is no repeat any more.</summary>
        public bool LaysAnew { get; set; }

        /// <summary>A completed pass named it as lacking, and a later line's word had taken its data.</summary>
        public bool Overwritten { get; set; }

        /// <summary>The places lines taken without it typed.</summary>
        public HashSet<string> TypedWithoutIt { get; } = new(StringComparer.Ordinal);

        /// <summary>Those of its types that lines taken without it state again.</summary>
        public HashSet<string> StatedWithoutIt { get; } = new(StringComparer.Ordinal);

        /// <summary>The places a set_type line's old names; null on a line that only repeats another, which took nothing.</summary>
        public IReadOnlyList<string>? TookAt { get; init; }

        private Extent? Bytes { get; } = bytes;

        private string? ImportBase { get; } = importBase;

        /// <summary>By its own word it took the data an earlier line had laid: at its place, at one its old names, or in its bytes.</summary>
        public bool Took(Step earlier) =>
            earlier.Line < Line && earlier.Address is { } place && TookAt is { } named && ImportBase == earlier.ImportBase
            && (place == Address || named.Contains(place) || Bytes?.Holds(place) == true);

        /// <summary>One address under two bases is two places of the image, so a line says nothing of another base's (D276).</summary>
        public bool SharesBytesWith(Step other) =>
            Bytes is { } mine && other.Bytes is { } others && ImportBase == other.ImportBase && mine.Meets(others);
    }

    /// <summary>
    /// The steps in the order the program took them: those it holds and, behind them, those it does not. A line no save
    /// reached went with its JVM, and what was taken after it was taken on a program without it (D276). Read of the set_type lines of
    /// a journal with no type line too, where no line is a step, for what a function was made without (D287).
    /// </summary>
    private sealed class StepOrder
    {
        private readonly Dictionary<int, Step> _byLine = [];
        private List<Step> _held = [];
        private List<Step> _missing = [];

        public Step At(int line) => _byLine[line];

        public IReadOnlyList<int> Lines => [.. _held.Concat(_missing).Where(step => !step.Overtaken).Select(step => step.Line)];

        public int Held => _held.Count(step => !step.Overtaken);

        /// <summary>The lines the program holds and nothing leaves in doubt.</summary>
        public HashSet<int> HeldForSure => [.. _held.Where(step => !step.InDoubt).Select(step => step.Line)];

        /// <summary>The lines the program does not hold as the journal stands, one set for every line that asks until that changes.</summary>
        public IReadOnlySet<int> Lacking => _lacking ??= [.. _missing.Select(step => step.Line)];

        private HashSet<int>? _lacking;

        public void Take(Step taken)
        {
            _byLine[taken.Line] = taken;
            TakenWithout(_missing, taken);
            _held.Add(taken);
        }

        // What a line says of the steps the program did not hold when it took that line.
        private static void TakenWithout(List<Step> missing, Step taken)
        {
            foreach (var step in missing.Where(step => !step.Overtaken))
            {
                if (taken.SharesBytesWith(step))
                {
                    Supersede(step, missing);
                    foreach (var again in missing.Where(other => other.Address == step.Address))
                    {
                        again.LaysAnew = true;
                    }
                }
                else if (taken.Address is { } place)
                {
                    step.TypedWithoutIt.Add(place);
                }
                else
                {
                    step.StatedWithoutIt.UnionWith(step.Types.Where(taken.Types.Contains));
                    step.Overtaken = step.Types.Count > 0 && step.StatedWithoutIt.Count == step.Types.Count;
                }
            }
        }

        // With a line that is replayed no more go those whose data its word had taken. The program lacks that data too, and no line
        // left says why: replayed, they would bring back what the journal had overwritten.
        private static void Supersede(Step step, List<Step> missing)
        {
            step.Overtaken = true;
            foreach (var earlier in missing.Where(other => !other.Overtaken && step.Took(other)))
            {
                Supersede(earlier, missing);
            }
        }

        /// <summary>Reads what a line that is no edit says of the steps before it.</summary>
        public void Read(MarkupEntry entry)
        {
            _lacking = null;
            if (entry.Kind is MarkupEntry.SaveKind or MarkupEntry.SaveAttemptKind)
            {
                // A save sent with no line of its end may have landed, and nobody knows: its steps count as held.
                _held.ForEach(step => step.Saved = true);
                // One that landed took what the program held, which says nothing of a step nobody knows it to hold.
                _held.ForEach(step => step.Landed |= entry.Kind == MarkupEntry.SaveKind && !step.InDoubt);
            }
            else if (entry.Kind == MarkupEntry.WritableOpenKind)
            {
                _missing = [.. _held.Where(step => !step.Saved), .. _missing];
                _held = [.. _held.Where(step => step.Saved)];
                _held.ForEach(step => step.InDoubt |= !step.Landed);
            }
            else if (entry.Kind == MarkupEntry.ImportKind)
            {
                _missing = [.. _held, .. _missing];
                _held = [];
            }
            else if (entry.Kind == MarkupEntry.ReplayKind && entry.DetailFlag("completed") != false)
            {
                // The program holds what the pass did not name: the lines it held, and those brought back, unsaved as any edit
                // is. It lacks those the pass did not lay, one it had held before among them, and the later lines stand without
                // them, as what is taken from here on does. A line of an earlier candidate can lack the field, whatever its pass left:
                // the steps above it count as held, and none for sure.
                var named = entry.DetailLines("left");
                List<Step> left = [.. _held.Concat(_missing).Where(step => !step.Overtaken && named.Contains(step.Line))];
                _missing.ForEach(step => step.Saved = step.Landed = false);
                _held = [.. _held.Concat(_missing).Where(step => !step.Overtaken && !named.Contains(step.Line))];
                foreach (var held in _held)
                {
                    held.InDoubt = entry.Details?.ContainsKey("left") != true;
                    TakenWithout([.. left.Where(step => step.Line < held.Line)], held);
                }
                // A line whose data a later one's word had taken is not to come back, whatever becomes of the later.
                left.ForEach(step => step.Overwritten = _held.Concat(left).Any(later => later.Took(step)));
                _missing = left;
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
    internal static IReadOnlyList<string> ClearedBy(string address, string? last, string? old, IEnumerable<string> typedPlaces)
    {
        var cleared = TakenAt(old, address).Where(taken => taken.Address is not null).Select(taken => taken.Address!).ToList();
        cleared.AddRange(typedPlaces.Where(Extent.Of(address, last).Holds));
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

    // The type the place held, laid again and taking nothing else: a repeated call, which changed nothing and still wrote
    // its line.
    private static bool RepeatedAt(FoldedEdit edit, string? old, string? displaced) =>
        displaced == "data" && TakenAt(old, edit.Address).ToList() is [(var name, null)]
        && name == TypeDefinition.NameOf(edit.ResolvedType ?? edit.Wanted ?? "");

    private static string SpaceOf(string address) => address[..(address.LastIndexOf(':') + 1)];

    // An address's offset in its space, or 0 where the text is none.
    internal static ulong Offset(string address) => AddressPosition.Of(address).Word;

    // Ghidra's own name for a function is FUN_ and its address, with the address's space where it prints one. Only the
    // address tells that from a stated name: FUN_other_0020 is a legal name, and the engine refuses Ghidra's own as one.
    // A thunk nobody named reads as its target does, an unnamed target behind thunk_, and that address is the target's,
    // which the line does not hold: there the name's form alone says whose it is (D261).
    private static bool GhidraChoseIt(string name, string address) => DefaultThunkName().IsMatch(name) || IsGhidrasNameFor(name, address);

    /// <summary>Whether a name is the one Ghidra gives a function nobody named at the address, which no stub has.</summary>
    internal static bool IsGhidrasNameFor(string name, string address)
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

    // Ghidra prints an address in four digits at least.
    [GeneratedRegex("^thunk_FUN_(?:.+_)?[0-9a-fA-F]{4,}$")]
    private static partial Regex DefaultThunkName();
}

/// <summary>The bytes a set_type line's data took, from its first address to its last.</summary>
internal readonly record struct Extent(AddressPosition First, AddressPosition Last)
{
    /// <summary>From an address to the last the engine gave; the address alone where it gave none.</summary>
    public static Extent Of(string address, string? last) =>
        new(AddressPosition.Of(address), AddressPosition.Of(last ?? address));

    public bool Holds(string address) => AddressPosition.Of(address) is var at && First.IsUpTo(at) && at.IsUpTo(Last);

    public bool Meets(Extent other) => First.IsUpTo(other.Last) && other.First.IsUpTo(Last);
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

using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Const24.GhidraSharp.Mcp.Markup;

/// <summary>The journal's last word on one place in a program: what a replay has to make true there.</summary>
/// <param name="Kind">rename, comment, bookmark, set_type or define_function.</param>
/// <param name="Address">Where, in the one spelling.</param>
/// <param name="Slot">A comment's type; <c>null</c> on a format 1 comment, which did not record one.</param>
/// <param name="BookmarkType">A bookmark's type.</param>
/// <param name="Category">A bookmark's category.</param>
/// <param name="Wanted">What the last line wrote. An empty comment means cleared. On a function, the name it was given; <c>null</c> when Ghidra chose that or a later rename took over.</param>
/// <param name="ResolvedType">A type's full path, where the line has one.</param>
/// <param name="HeldEarlier">What the journal says this place held before <paramref name="Wanted"/>. Finding one of these is the journal's own past, not a conflict.</param>
/// <param name="ImportBase">The image base of the import the last line was written under, where a line says.</param>
/// <param name="Timestamp">When the last line was written.</param>
/// <param name="InstructionSetBit">On a define_function: the function was decoded under the instruction set its address's low bit named, and is made again by giving the address with the bit.</param>
/// <param name="SlotContested">On a format 1 comment: a later comment here names a slot and does not say it replaced this text, so nothing says which slot this held or whether it still stands.</param>
/// <param name="Line">Where the last line stands in the journal, counted from 0.</param>
/// <param name="WantedLater">On a set_type a type line divides from the place's later lines: the types those later lines name. A place holding one of these is past this line.</param>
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
    bool SlotContested = false,
    bool InstructionSetBit = false,
    int Line = 0,
    IReadOnlyList<string>? WantedLater = null);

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
/// <param name="Edits">One per place, and for a set_type place one more for each type line between its lines, in the order a replay writes them.</param>
/// <param name="Types">Every type definition, in the journal's order, which a replay keeps: each was made live in that order, so each meets there what it met then. The superseded ones too.</param>
/// <param name="Scripts">Every script run, none of which a replay executes.</param>
/// <param name="Entries">Lines read: the edits, the type definitions not superseded, the scripts, and the three counts below.</param>
/// <param name="Records">Lines that are not intent: imports, saves, script results, corrections, and anything another actor wrote.</param>
/// <param name="Damaged">Lines that could not be read or placed.</param>
/// <param name="Superseded">Edits a later line at the same place replaced, with no type line between the two on a set_type, and type definitions whose every type a later line states again.</param>
/// <param name="Analyses">Runs of analysis among the records, which a replay does not run again.</param>
internal sealed record JournalFold(
    IReadOnlyList<FoldedEdit> Edits,
    IReadOnlyList<FoldedType> Types,
    IReadOnlyList<RecordedScript> Scripts,
    int Entries,
    int Records,
    int Damaged,
    int Superseded,
    int Analyses = 0);

/// <summary>The journal as intent. A function of its lines alone, so it holds without Ghidra.</summary>
internal static partial class MarkupFold
{
    private static readonly string[] Passes =
        [MarkupEntry.DefineFunctionKind, MarkupEntry.SetTypeKind, MarkupEntry.RenameKind, MarkupEntry.CommentKind, MarkupEntry.BookmarkKind];

    public static JournalFold Of(IReadOnlyList<MarkupEntry> entries)
    {
        ArgumentNullException.ThrowIfNull(entries);
        // A null value is a format 1 comment a later line replaced: its entry stays so that the order below holds.
        var places = new Dictionary<(string Kind, string Address, string? Slot, string? Type, string? Category), FoldedEdit?>();
        // A set_type place's line before a type line, kept for it, and every type a set_type line at each place names.
        var divided = new List<FoldedEdit>();
        var typedAt = new Dictionary<string, List<(int Line, string Type)>>(StringComparer.Ordinal);
        var scripts = new List<RecordedScript>();
        var types = new List<(TypeDefinition Definition, IReadOnlyList<string> Paths, HashSet<string> StatedLater, List<TypeDefinition> Held, string? At, int Line)>();
        int records = 0, damaged = 0, superseded = 0, analyses = 0;
        string? importBase = null;

        for (var line = 0; line < entries.Count; line++)
        {
            var entry = entries[line];
            if (entry.Kind == MarkupEntry.DamagedKind)
            {
                damaged++;
            }
            else if (entry.Kind == MarkupEntry.CorrectionKind)
            {
                // From any actor, as no tool writes one (D109).
                records++;
                if (entry.Detail("of") == MarkupEntry.CommentKind && entry.Address is { } address && SlotName(entry.Detail("slot")) is { } slot)
                {
                    SettleFormatOneSlot(address, slot);
                }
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
                var slot = entry.Kind == MarkupEntry.CommentKind ? entry.Detail("slot") : null;
                var type = entry.Kind == MarkupEntry.BookmarkKind ? entry.Detail("type") ?? nameof(GhidraSharp.BookmarkType.Note) : null;
                var category = entry.Kind == MarkupEntry.BookmarkKind ? entry.Detail("category") ?? "" : null;
                var key = (entry.Kind!, address, slot, type, category);

                var held = new List<string>();
                if (places.TryGetValue(key, out var earlier) && earlier is not null)
                {
                    // A type line can change a length, and data it lays out again grows as far as what stands after it
                    // lets it then: a set_type place's last line before a type line is kept, to replay before it (D-A2-11).
                    if (entry.Kind == MarkupEntry.SetTypeKind && types.Count > 0 && earlier.Line < types[^1].Line)
                    {
                        divided.Add(earlier);
                    }
                    else
                    {
                        superseded++;
                    }
                    held.AddRange(earlier.HeldEarlier);
                    Keep(held, earlier.Wanted);
                }
                Keep(held, entry.Old);
                if (entry.Kind == MarkupEntry.SetTypeKind && (entry.Detail("resolved") ?? entry.New) is { Length: > 0 } named)
                {
                    (typedAt.TryGetValue(address, out var lines) ? lines : typedAt[address] = []).Add((line, named));
                }

                // A format 1 comment named no slot, so only this line's old text can tie the two together. Holding that
                // text proves this slot was its place. Anything else may mean another slot, or a store rebuilt in between.
                var formatOneKey = (MarkupEntry.CommentKind, address, (string?)null, (string?)null, (string?)null);
                if (slot is not null && places.TryGetValue(formatOneKey, out var formatOne) && formatOne is not null)
                {
                    if (!string.IsNullOrEmpty(entry.Old) && entry.Old == formatOne.Wanted)
                    {
                        superseded++;
                        formatOne.HeldEarlier.ToList().ForEach(value => Keep(held, value));
                        places[formatOneKey] = null;
                    }
                    else
                    {
                        places[formatOneKey] = formatOne with { SlotContested = true };
                    }
                }

                // A rename says what the function is called now, and that function's own line no longer does.
                var functionKey = (MarkupEntry.DefineFunctionKind, address, (string?)null, (string?)null, (string?)null);
                if (entry.Kind == MarkupEntry.RenameKind && places.TryGetValue(functionKey, out var function) && function is not null)
                {
                    places[functionKey] = function with { Wanted = null };
                }

                var wanted = entry.Kind == MarkupEntry.DefineFunctionKind && entry.New is { } name && GhidraChoseIt(name, address)
                    ? null
                    : entry.New;
                places[key] = new FoldedEdit(
                    entry.Kind!, address, slot, type, category, wanted, entry.Detail("resolved"), held, importBase, entry.Timestamp,
                    InstructionSetBit: entry.Kind == MarkupEntry.DefineFunctionKind && entry.Flag("instruction_set_bit"),
                    Line: line);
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
        // by the line it replays: the replay states type lines among them by that line, so a place typed again after a
        // replace waits for the replace without pulling it ahead of the places typed before it. A kept line's place may
        // hold what a later line there names, as a program that carries its journal does.
        var edits = places.Values
            .OfType<FoldedEdit>()
            .Concat(divided.Select(edit => edit with
            {
                WantedLater = [.. (typedAt.GetValueOrDefault(edit.Address) ?? []).Where(later => later.Line > edit.Line).Select(later => later.Type).Distinct(StringComparer.Ordinal)],
            }))
            .OrderBy(edit => Array.IndexOf(Passes, edit.Kind))
            .ThenByDescending(edit => edit.Kind == MarkupEntry.DefineFunctionKind ? Offset(edit.Address) : 0UL)
            .ThenBy(edit => edit.Kind == MarkupEntry.SetTypeKind ? edit.Line : 0)
            .ToList();
        // Never reordered: each line was taken live in the journal's order, so that order makes every type as it was made.
        // Every order computed from what lines name has met a journal it could not replay.
        var definitions = types.Select(type => new FoldedType(type.Definition, type.Paths, type.StatedLater, type.Held, type.At, type.Line)).ToList();
        return new JournalFold(edits, definitions, scripts, entries.Count, records, damaged, superseded, analyses);

        // The paths a line says its types stand at. A line stating a struct by its fields names it, in the root category.
        static IReadOnlyList<string> PathsOf(MarkupEntry entry, TypeDefinition? definition)
        {
            if (entry.Details is not null && entry.Details.TryGetValue("types", out var stated) && stated.ValueKind == JsonValueKind.Array)
            {
                return [.. stated.EnumerateArray().Where(path => path.ValueKind == JsonValueKind.String).Select(path => path.GetString()!).Distinct(StringComparer.Ordinal)];
            }
            return definition?.Name is { } name ? ["/" + name] : [];
        }

        // The format 1 comment standing at the address goes to the slot the line names, where a replay takes it as stated.
        // A comment already in that slot is the earlier or the later of the two, and the earlier is the later one's past.
        void SettleFormatOneSlot(string address, string slot)
        {
            var formatOneKey = (MarkupEntry.CommentKind, address, (string?)null, (string?)null, (string?)null);
            if (!places.TryGetValue(formatOneKey, out var formatOne) || formatOne is null)
            {
                return;
            }
            places[formatOneKey] = null;
            var settled = formatOne with { Slot = slot, SlotContested = false };
            var key = (MarkupEntry.CommentKind, address, (string?)slot, (string?)null, (string?)null);
            if (places.TryGetValue(key, out var there) && there is not null)
            {
                superseded++;
                var (later, earlier) = WrittenAfter(settled, there) ? (settled, there) : (there, settled);
                var held = later.HeldEarlier.ToList();
                earlier.HeldEarlier.ToList().ForEach(value => Keep(held, value));
                Keep(held, earlier.Wanted);
                settled = later with { HeldEarlier = held };
            }
            places[key] = settled;
        }

        // A hand-written slot keys the place in the server's spelling, since a replay reads "plate" as Plate and two keys
        // would be two edits of one slot. Names only, as the comment tool reads them: Enum.Parse would also take "1" and
        // "Eol,Pre". A slot that is no name settles nothing, and the comment replays as a format 1 one.
        static string? SlotName(string? slot) =>
            Enum.GetNames<CommentType>().FirstOrDefault(name => string.Equals(name, slot, StringComparison.OrdinalIgnoreCase));

        // Only a time both lines state puts a format 1 line after the other, and the slot's own line wins any doubt.
        static bool WrittenAfter(FoldedEdit edit, FoldedEdit other) =>
            DateTimeOffset.TryParse(edit.Timestamp, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var at)
            && DateTimeOffset.TryParse(other.Timestamp, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var otherAt)
            && at > otherAt;

        static void Keep(List<string> held, string? value)
        {
            if (!string.IsNullOrEmpty(value) && !held.Contains(value))
            {
                held.Add(value);
            }
        }
    }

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

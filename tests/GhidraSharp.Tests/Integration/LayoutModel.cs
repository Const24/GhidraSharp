namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// What the replay sweep's calls do to the struct bench's data, as Ghidra lays it out: data whose type grows takes its new
/// length cut at the next defined unit, and set_type and clear_data refuse where their clear would let data held short
/// reach the place (D-A2-12); and to its bookmarks and comments, which no data call touches. The sweep picks by it the
/// sequences that hold data short or type a place twice around a replace, and checks it against every one it takes live.
/// </summary>
internal sealed class LayoutModel
{
    private sealed class Unit(int at, string type, int length)
    {
        public int At { get; } = at;

        public string Type { get; } = type;

        public int Length { get; set; } = length;
    }

    private const string Undefined = "undefined";

    private readonly List<Unit> _units = [];
    // A struct's stated length, 0 for C's incomplete type, which data holds one byte of.
    private readonly Dictionary<string, int> _lengths = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> _typedefs = new(StringComparer.Ordinal);
    // Each struct that holds another by value, with the type it holds: a replace of that type is refused while it stands.
    private readonly Dictionary<string, string> _holders = new(StringComparer.Ordinal);
    // The types a call stated by fields, which the sweep's next definition of the same name replaces.
    private readonly HashSet<string> _made = new(StringComparer.Ordinal);
    // The types each place took, each with the count of replaces that changed a length before it.
    private readonly Dictionary<int, List<(string Type, int Replaces)>> _typed = [];
    // Each bookmark and comment, keyed as the sweep reads them back: a bookmark by its address, type and category, a
    // comment by its address and slot.
    private readonly Dictionary<string, string> _annotations = new(StringComparer.Ordinal);
    private int _replaces;

    /// <summary>Whether some data stood shorter than its type at any point.</summary>
    public bool HeldShort { get; private set; }

    /// <summary>
    /// Whether a place took one type and, after a replace that changed a length, another: the journal's fold divides at
    /// the replace and keeps a line at that place on each side of it.
    /// </summary>
    public bool Retyped { get; private set; }

    /// <summary>The model as it stands, to take each next call from without taking the calls before again.</summary>
    public LayoutModel Clone()
    {
        var clone = new LayoutModel { HeldShort = HeldShort, Retyped = Retyped, _replaces = _replaces };
        clone._units.AddRange(_units.Select(unit => new Unit(unit.At, unit.Type, unit.Length)));
        foreach (var (type, length) in _lengths)
        {
            clone._lengths[type] = length;
        }
        foreach (var (name, tag) in _typedefs)
        {
            clone._typedefs[name] = tag;
        }
        foreach (var (holder, held) in _holders)
        {
            clone._holders[holder] = held;
        }
        clone._made.UnionWith(_made);
        foreach (var (at, typed) in _typed)
        {
            clone._typed[at] = [.. typed];
        }
        foreach (var (key, text) in _annotations)
        {
            clone._annotations[key] = text;
        }
        return clone;
    }

    /// <summary>A Note bookmark: Ghidra holds one per address, type and category, and a second call sets its note.</summary>
    public bool Bookmark(int at, string category, string note)
    {
        _annotations[BookmarkKey(at, "Note", category)] = note;
        return true;
    }

    /// <summary>A comment in a slot, which empty text clears.</summary>
    public bool Comment(int at, string slot, string text)
    {
        if (text.Length == 0)
        {
            _annotations.Remove(CommentKey(at, slot));
        }
        else
        {
            _annotations[CommentKey(at, slot)] = text;
        }
        return true;
    }

    /// <summary>Each bookmark and comment, as the sweep reads a program's back, in ordinal order.</summary>
    public string[] Annotations => [.. _annotations.Select(mark => $"{mark.Key}: {mark.Value}").Order(StringComparer.Ordinal)];

    /// <summary>How the sweep names a bookmark's place: its address, type and category.</summary>
    public static string BookmarkKey(long at, string type, string category) => $"bookmark 0x{at:x} {type}/{category}";

    /// <summary>How the sweep names a comment's place: its address and slot.</summary>
    public static string CommentKey(long at, string slot) => $"comment 0x{at:x} {slot}";

    /// <summary>A struct stated by fields, with replace where a call made it before, as the sweep's calls state one.</summary>
    public bool Define(string type, int length, string? holds = null, bool byValue = false)
    {
        if (holds is not null && !_lengths.ContainsKey(holds))
        {
            return false;
        }
        if (!_lengths.TryGetValue(type, out var stands))
        {
            _lengths[type] = length;
        }
        else if (!_made.Contains(type))
        {
            // Completing C's incomplete type lays out what holds it: data of it is refused, and so is a holder by value.
            if (_units.Any(unit => BaseOf(unit.Type) == type) || _holders.ContainsValue(type))
            {
                return false;
            }
            _lengths[type] = length;
        }
        else if (stands != length)
        {
            if (_holders.ContainsValue(type))
            {
                return false;
            }
            _lengths[type] = length;
            _replaces++;
            LayOutAgain(type);
        }
        if (holds is not null && byValue)
        {
            _holders[type] = holds;
        }
        _made.Add(type);
        return true;
    }

    /// <summary>A typedef of a struct by its tag, which makes the struct C's incomplete type where it is absent.</summary>
    public bool Typedef(string name, string tag)
    {
        if (!_typedefs.ContainsKey(name))
        {
            _lengths.TryAdd(tag, 0);
            _typedefs[name] = tag;
        }
        return true;
    }

    /// <summary>A type laid at a place; undefined lays none, which is a clear of the item the place is in.</summary>
    public bool SetType(int at, string type)
    {
        if (LengthOf(type) is not { } length || GrowsInto(at))
        {
            return false;
        }
        _units.RemoveAll(unit => unit.At <= at + length - 1 && unit.At + unit.Length - 1 >= at);
        if (type != Undefined)
        {
            _units.Add(new Unit(at, type, length));
        }
        Typed(at, type);
        Mark();
        return true;
    }

    /// <summary>
    /// clear_data of the item a place is in, which lays undefined at the item's start and is refused as such a set_type
    /// is; a clear where no item stands writes nothing.
    /// </summary>
    public bool Clear(int at)
    {
        if (Containing(at) is not { } item)
        {
            return true;
        }
        if (GrowsInto(item.At))
        {
            return false;
        }
        _units.Remove(item);
        Typed(item.At, Undefined);
        return true;
    }

    // The clear takes what stands from the unit the place is in; the unit just before that is held short, and its type
    // reaches the place (D-A2-12).
    private bool GrowsInto(int at)
    {
        var cleared = Containing(at)?.At ?? at;
        return Containing(cleared - 1) is { } before && LengthOf(before.Type) is { } full && full > before.Length && full > at - before.At;
    }

    private void Typed(int at, string type)
    {
        if (!_typed.TryGetValue(at, out var typed))
        {
            typed = _typed[at] = [];
        }
        Retyped |= typed.Any(earlier => earlier.Type != type && earlier.Replaces < _replaces);
        typed.Add((type, _replaces));
    }

    /// <summary>Each place as data_at gives it: the type that starts there, an empty type inside one, or a byte undefined.</summary>
    public string Standing(int at) =>
        Containing(at) is not { } unit ? $"0x{at:x}: undefined of 1"
        : unit.At != at ? $"0x{at:x}:  of 0"
        : $"0x{at:x}: {unit.Type} of {unit.Length}";

    private Unit? Containing(int at) => _units.FirstOrDefault(unit => unit.At <= at && at < unit.At + unit.Length);

    private string BaseOf(string type)
    {
        var element = type.EndsWith("[2]", StringComparison.Ordinal) ? type[..^3] : type;
        return _typedefs.GetValueOrDefault(element, element);
    }

    private int? LengthOf(string type) => type switch
    {
        "int" or "undefined4" => 4,
        "short" => 2,
        Undefined => 1,
        _ when type.EndsWith("[2]", StringComparison.Ordinal) => 2 * LengthOf(type[..^3]),
        _ when _typedefs.TryGetValue(type, out var tag) => LengthOf(tag),
        _ => _lengths.TryGetValue(type, out var length) ? Math.Max(length, 1) : null,
    };

    // Data of a type a replace changed takes its new length, cut at the next unit, and shrinks with it.
    private void LayOutAgain(string type)
    {
        var ordered = _units.OrderBy(unit => unit.At).ToList();
        foreach (var unit in ordered.Where(unit => BaseOf(unit.Type) == type))
        {
            var next = ordered.FirstOrDefault(other => other.At > unit.At);
            unit.Length = Math.Min(LengthOf(unit.Type)!.Value, next is null ? int.MaxValue : next.At - unit.At);
        }
        Mark();
    }

    private void Mark() => HeldShort |= _units.Any(unit => unit.Length < LengthOf(unit.Type));
}

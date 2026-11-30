using System.Globalization;
using System.Text;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Const24.GhidraSharp.Mcp.Markup;

/// <summary>One address of the source program that a carried comment's text cites.</summary>
internal sealed record CitedAddress
{
    /// <summary>The citation as the source comment has it: a default label, a number, or the name an address stands in.</summary>
    [JsonPropertyName("cited")] public required string Cited { get; init; }

    /// <summary>The address of the source program it names.</summary>
    [JsonPropertyName("source")] public required string Source { get; init; }

    /// <summary>The same place in the target program, where the pass holds it.</summary>
    [JsonPropertyName("target")] public string? Target { get; init; }

    /// <summary>The citation as the row's text has it, where the pass rewrote it.</summary>
    [JsonPropertyName("written")] public string? Written { get; init; }

    /// <summary>Why the citation stands as the source has it, from <see cref="CitationReason"/>.</summary>
    [JsonPropertyName("reason")] public string? Reason { get; init; }
}

/// <summary>Why a cited address was not rewritten.</summary>
internal static class CitationReason
{
    /// <summary>A number, which may be a constant: the pass holds its place and rewrites it only when asked to.</summary>
    public const string Number = "number";

    /// <summary>It stands inside a longer name that is no default label: the pass holds its place and does not rewrite a name.</summary>
    public const string InAName = "in_a_name";

    /// <summary>The pass holds its place, and the comment it stands in was not carried.</summary>
    public const string CommentNotCarried = "comment_not_carried";

    /// <summary>It lies in a source function that has no match.</summary>
    public const string InUnmatchedFunction = "in_unmatched_function";

    /// <summary>It lies in a matched function, at an address none of its instructions starts at.</summary>
    public const string NotAnInstruction = "not_an_instruction";

    /// <summary>It lies in no function: data, or code no function holds.</summary>
    public const string OutsideFunctions = "outside_functions";

    /// <summary>It names no address space, and functions of more than one space hold that offset.</summary>
    public const string InSeveralSpaces = "in_several_spaces";
}

/// <summary>What form a citation has in the text, which says how far the pass may go with it.</summary>
internal enum CitationKind
{
    /// <summary>A default label, which is an address by its form: rewritten wherever the pass holds its place.</summary>
    Label,

    /// <summary>A number, which may be a constant: rewritten only when the caller asks.</summary>
    Number,

    /// <summary>An address inside a longer name, such as a typed data label or a decompiler's variable: flagged, never rewritten.</summary>
    InName,
}

/// <summary>One citation found in a comment: where it and its hex digits are in the text, and what the pass knows of the address.</summary>
/// <param name="Cited">The citation as the text has it: the label, the number with its prefix and suffix, or the name the address stands in.</param>
/// <param name="CitedAt">Where it starts in the text.</param>
/// <param name="DigitsAt">Where its hex digits start in the text.</param>
/// <param name="DigitsLength">How many they are.</param>
/// <param name="Kind">A default label, a number, or an address inside a name.</param>
/// <param name="Source">The source address it names.</param>
/// <param name="Target">The same place in the target, where the pass holds it.</param>
/// <param name="Digits">The target's digits in the citation's own spelling, where there is a target.</param>
/// <param name="Unplaced">Why there is no target, where there is none.</param>
internal sealed record Citation(
    string Cited, int CitedAt, int DigitsAt, int DigitsLength, CitationKind Kind, string Source, string? Target, string? Digits, string? Unplaced)
{
    /// <summary>The citation with the target's digits in place of the source's.</summary>
    public string Rewritten => string.Concat(Cited.AsSpan(0, DigitsAt - CitedAt), Digits, Cited.AsSpan(DigitsAt - CitedAt + DigitsLength));
}

/// <summary>A comment's text as the source has it, and as the target would: with its labels placed, and with its numbers too.</summary>
/// <param name="Text">The source's text.</param>
/// <param name="LabelsPlaced">The text with every default label the pass holds a place for rewritten.</param>
/// <param name="NumbersPlaced">The same with every number the pass holds a place for rewritten too.</param>
/// <param name="Citations">The source addresses the text cites, in the order they stand in it.</param>
internal sealed record CitedComment(string Text, string LabelsPlaced, string NumbersPlaced, IReadOnlyList<Citation> Citations)
{
    /// <summary>Whether the text names a default label the pass cannot place in the target.</summary>
    public bool HasUnplacedLabel => Citations.Any(c => c.Kind == CitationKind.Label && c.Target is null);

    /// <summary>
    /// Whether <paramref name="held"/> is this comment with its addresses placed by somebody: the same text, with any
    /// address where a default label the pass cannot place stands, and each other address as the source has it or as
    /// the pass would place it.
    /// </summary>
    public bool IsPlacedByHand(string held)
    {
        var same = new StringBuilder(@"\A");
        var from = 0;
        foreach (var citation in Citations)
        {
            var digits = Regex.Escape(Text.Substring(citation.DigitsAt, citation.DigitsLength));
            _ = same.Append(Regex.Escape(Text[from..citation.DigitsAt]));
            _ = citation switch
            {
                { Kind: CitationKind.Label, Target: null } => same.Append("[0-9A-Fa-f]+"),
                { Digits: { } placed } => same.Append("(?:").Append(digits).Append('|').Append(Regex.Escape(placed)).Append(')'),
                _ => same.Append(digits),
            };
            from = citation.DigitsAt + citation.DigitsLength;
        }
        _ = same.Append(Regex.Escape(Text[from..])).Append(@"\z");
        return Regex.IsMatch(held, same.ToString(), RegexOptions.CultureInvariant);
    }
}

/// <summary>
/// Finds the source addresses a comment's text cites and places them in the target (D-B3-3). A citation is a default
/// label, a number, or an address inside a longer name, and only where its value lies in a memory block of the source.
/// The place is the entry of a matched function's match, or the nth instruction of the match for the nth of a matched
/// function.
/// </summary>
internal sealed class CommentCitations
{
    private static readonly string[] DigitForms = ["label", "inname", "prefixed", "dollar", "suffixed", "printed"];

    private readonly TransferSide _source;
    private readonly TransferMatching _matching;
    private readonly FunctionIndex _functions;
    private readonly List<(string Space, ulong Start, ulong End)> _blocks;
    private readonly List<string> _codeSpaces;
    private readonly HashSet<string> _spaces;

    // How many digits each address space prints an address with: a default label has exactly as many.
    private readonly Dictionary<string, int> _widthOf = new(StringComparer.Ordinal);
    private readonly Regex _pattern;
    private readonly Func<TransferFunction, TransferFunction, CancellationToken, Task<(List<string> Source, List<string> Target)>> _instructions;

    private CommentCitations(
        TransferSide source,
        TransferMatching matching,
        IReadOnlyList<GhidraMemoryBlock> blocks,
        Func<TransferFunction, TransferFunction, CancellationToken, Task<(List<string> Source, List<string> Target)>> instructions)
    {
        _source = source;
        _matching = matching;
        _instructions = instructions;
        _functions = FunctionIndex.Of([.. source.Functions.Select(f => f.Function)]);
        _blocks = [];
        foreach (var function in source.Functions)
        {
            _ = _widthOf.TryAdd(SpaceOf(function.Entry), DigitsOf(function.Entry).Length);
        }
        foreach (var block in blocks)
        {
            if (TryPlace(block.Start, out var space, out var start) && TryPlace(block.End, out _, out var end))
            {
                _blocks.Add((space, start, end));
                _ = _widthOf.TryAdd(space, DigitsOf(block.Start).Length);
            }
        }
        _codeSpaces = [.. source.Functions.Select(f => SpaceOf(f.Entry)).Distinct(StringComparer.Ordinal)];
        _spaces = new HashSet<string>(_codeSpaces.Concat(_blocks.Select(b => b.Space)), StringComparer.Ordinal);
        var widths = _widthOf.Values.Distinct().OrderDescending().DefaultIfEmpty(8);
        var printed = "(?:" + string.Join('|', widths.Select(width => "[0-9A-Fa-f]{" + width.ToString(CultureInfo.InvariantCulture) + "}")) + ")";
        // Three forms, tried in this order at each place in the text.
        // A default label: one of the engine's seven prefixes and an address as the program prints it, after its space or
        // not, and after thunk_ or not. With fewer or more digits it is a name somebody gave: DAT_2, SUB_add.
        // A number: 0x and digits with a C suffix or none, $ and four digits or more, digits and h, or as many digits as an
        // address is printed with, each after an address space or not. Digits with no prefix, no suffix and no decimal
        // digit among them are a word, "dead" or "face".
        // An address inside a name: as many digits as an address is printed with, where a letter or an underscore stands
        // against them, as in a typed data label or a decompiler's variable.
        _pattern = new Regex(
            @"(?<![0-9A-Za-z_])(?:thunk_)*(?:FUN|LAB|DAT|SUB|UNK|EXT|OFF)_(?:(?<lspace>[A-Za-z][0-9A-Za-z_]*?)_)?(?<label>" + printed + @")(?![0-9A-Za-z_])"
            + @"|(?<![0-9A-Za-z_])(?:(?<space>[A-Za-z][0-9A-Za-z_]*:?):)?(?:0[xX](?<prefixed>[0-9A-Fa-f]+)(?:[uU][lL]{0,2}|[lL]{1,2}[uU]?)?"
            + @"|\$(?<dollar>[0-9A-Fa-f]{4,})|(?<suffixed>[0-9][0-9A-Fa-f]*)[hH]|(?<printed>(?=[A-Fa-f]*[0-9])" + printed + @"))(?![0-9A-Za-z_])"
            + @"|(?<![0-9A-Fa-f])(?<inname>(?=[A-Fa-f]*[0-9])" + printed + @")(?![0-9A-Fa-f])",
            RegexOptions.CultureInvariant);
    }

    /// <summary>Read the source's memory blocks, which say what number is an address of the source.</summary>
    public static async Task<CommentCitations> ReadAsync(
        TransferSide source,
        TransferMatching matching,
        GhidraClient sourceClient,
        Func<TransferFunction, TransferFunction, CancellationToken, Task<(List<string> Source, List<string> Target)>> instructions,
        CancellationToken ct) =>
        new(source, matching, await sourceClient.ListMemoryBlocksAsync(ct).ConfigureAwait(false), instructions);

    /// <summary>The source addresses <paramref name="text"/> cites, and the text with them placed in the target.</summary>
    public async Task<CitedComment> ReadAsync(string text, CancellationToken ct)
    {
        var citations = new List<Citation>();
        foreach (Match found in _pattern.Matches(text))
        {
            if (await CitationAsync(text, found, ct).ConfigureAwait(false) is { } citation)
            {
                citations.Add(citation);
            }
        }
        return citations.Count == 0
            ? new CitedComment(text, text, text, citations)
            : new CitedComment(text, Placed(text, citations, numbers: false), Placed(text, citations, numbers: true), citations);
    }

    private static string Placed(string text, List<Citation> citations, bool numbers)
    {
        var placed = new StringBuilder(text);
        // From the last, so a rewrite of other length leaves the places before it where they were.
        foreach (var citation in citations.AsEnumerable().Reverse())
        {
            if (citation.Digits is { } digits && (citation.Kind == CitationKind.Label || (numbers && citation.Kind == CitationKind.Number)))
            {
                placed.Remove(citation.DigitsAt, citation.DigitsLength).Insert(citation.DigitsAt, digits);
            }
        }
        return placed.ToString();
    }

    private async Task<Citation?> CitationAsync(string text, Match found, CancellationToken ct)
    {
        var kind = found.Groups["label"].Success ? CitationKind.Label : found.Groups["inname"].Success ? CitationKind.InName : CitationKind.Number;
        var digits = DigitForms.Select(form => found.Groups[form]).First(form => form.Success);
        if (!ulong.TryParse(digits.Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var offset))
        {
            return null;
        }
        // Written as an address is printed, it is an address only of a space that prints as many digits.
        var asPrinted = !found.Groups["prefixed"].Success && !found.Groups["dollar"].Success && !found.Groups["suffixed"].Success;
        bool Prints(string inSpace) => !asPrinted || _widthOf.GetValueOrDefault(inSpace, digits.Length) == digits.Length;

        var (at, end) = (found.Index, found.Index + found.Length);
        string? space = null;
        if (kind == CitationKind.Label)
        {
            // The engine writes a label's space with its colons as underscores, and none for the space it prints bare:
            // a label with no space names that space and no other, and one whose space the program lacks is a name.
            var named = found.Groups["lspace"];
            space = named.Success ? _spaces.FirstOrDefault(known => string.Equals(known.Replace(':', '_'), named.Value, StringComparison.Ordinal))
                : _spaces.Contains("") ? "" : null;
            if (space is null || !Prints(space))
            {
                (kind, space) = (CitationKind.InName, null);
            }
        }
        else if (kind == CitationKind.Number && found.Groups["space"] is { Success: true } named)
        {
            // A space the program does not have is a word before a colon, and the number stands for itself.
            space = _spaces.FirstOrDefault(known => string.Equals(known, named.Value, StringComparison.OrdinalIgnoreCase));
            if (space is null)
            {
                at = named.Index + named.Length + 1;
            }
            else if (!Prints(space))
            {
                return null;
            }
        }
        else if (kind == CitationKind.InName)
        {
            // The row shows the name the address stands in.
            for (; at > 0 && IsNameCharacter(text[at - 1]); at--)
            {
            }
            for (; end < text.Length && IsNameCharacter(text[end]); end++)
            {
            }
        }
        var cited = text[at..end];
        var within = _blocks.FindIndex(b => (space is null ? Prints(b.Space) : b.Space == space) && b.Start <= offset && offset <= b.End);
        if (within < 0)
        {
            // Not an address of the source: a constant, or an address of another program.
            return null;
        }
        var blockSpace = _blocks[within].Space;

        Citation Unplaced(string inSpace, string why) => new(cited, at, digits.Index, digits.Length, kind, Text(inSpace, offset), null, null, why);

        var holders = (space is null ? _codeSpaces.Where(Prints) : [space])
            .Select(inSpace => _functions.Containing(Text(inSpace, offset)))
            .OfType<GhidraFunction>()
            .ToList();
        if (holders.Count == 0)
        {
            return Unplaced(space ?? blockSpace, CitationReason.OutsideFunctions);
        }
        if (holders.Count > 1)
        {
            return Unplaced(blockSpace, CitationReason.InSeveralSpaces);
        }
        var holder = _source.ByEntry[holders[0].EntryPoint];
        var inSpace = SpaceOf(holder.Entry);
        if (_matching.Of(holder) is not { IsMatch: true, To: { } match })
        {
            return Unplaced(inSpace, CitationReason.InUnmatchedFunction);
        }
        string? target = null;
        // An entry is the match's entry, and no listing is read for it.
        if (TryPlace(holder.Entry, out _, out var entry) && entry == offset)
        {
            target = match.Entry;
        }
        else
        {
            // Equal hashes are equal instruction texts in the same order, so the nth instruction of one is the nth of the other.
            var (from, to) = await _instructions(holder, match, ct).ConfigureAwait(false);
            for (var n = 0; n < from.Count && n < to.Count; n++)
            {
                if (TryPlace(from[n], out _, out var instruction) && instruction == offset)
                {
                    target = to[n];
                    break;
                }
            }
        }
        if (target is null || !TryPlace(target, out _, out var there))
        {
            return Unplaced(inSpace, CitationReason.NotAnInstruction);
        }
        return new Citation(cited, at, digits.Index, digits.Length, kind, Text(inSpace, offset), target, Spelled(digits.Value, there), null);
    }

    private static bool IsNameCharacter(char c) => char.IsAsciiLetterOrDigit(c) || c == '_';

    // The target's offset as the citation spells the source's: its case, and no fewer digits.
    private static string Spelled(string cited, ulong offset)
    {
        var digits = offset.ToString("x", CultureInfo.InvariantCulture);
        if (cited.Any(char.IsAsciiLetterUpper) && !cited.Any(char.IsAsciiLetterLower))
        {
            digits = digits.ToUpperInvariant();
        }
        return digits.PadLeft(cited.Length, '0');
    }

    private string Text(string space, ulong offset) =>
        (space.Length == 0 ? "" : space + ":") + offset.ToString("x", CultureInfo.InvariantCulture).PadLeft(_widthOf.GetValueOrDefault(space, 8), '0');

    private static string SpaceOf(string address) => address.LastIndexOf(':') is var colon and >= 0 ? address[..colon] : "";

    // The digits of an address as the program prints it, without its space and without the byte in a word some spaces add.
    private static string DigitsOf(string address)
    {
        var digits = address[(address.LastIndexOf(':') + 1)..];
        return digits.IndexOf('.', StringComparison.Ordinal) is var dot and >= 0 ? digits[..dot] : digits;
    }

    private static bool TryPlace(string address, out string space, out ulong offset)
    {
        space = SpaceOf(address);
        return ulong.TryParse(DigitsOf(address), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out offset);
    }
}

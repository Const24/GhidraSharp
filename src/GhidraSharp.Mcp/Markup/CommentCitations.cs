using System.Globalization;
using System.Text;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Const24.GhidraSharp.Mcp.Markup;

/// <summary>One address of the source program that a carried comment's text cites.</summary>
internal sealed record CitedAddress
{
    /// <summary>The citation as the source comment has it: a default label, or a number.</summary>
    [JsonPropertyName("cited")] public required string Cited { get; init; }

    /// <summary>The address of the source program it names.</summary>
    [JsonPropertyName("source")] public required string Source { get; init; }

    /// <summary>The same place in the target program, where the pass holds it.</summary>
    [JsonPropertyName("target")] public string? Target { get; init; }

    /// <summary>The citation as the written text has it, where the pass rewrote it.</summary>
    [JsonPropertyName("written")] public string? Written { get; init; }

    /// <summary>Why the citation stands as the source has it, from <see cref="CitationReason"/>.</summary>
    [JsonPropertyName("reason")] public string? Reason { get; init; }
}

/// <summary>Why a cited address was not rewritten.</summary>
internal static class CitationReason
{
    /// <summary>A number, which may be a constant: the pass holds its place and rewrites it only when asked to.</summary>
    public const string Number = "number";

    /// <summary>It lies in a source function that has no match.</summary>
    public const string InUnmatchedFunction = "in_unmatched_function";

    /// <summary>It lies in a matched function, at an address none of its instructions starts at.</summary>
    public const string NotAnInstruction = "not_an_instruction";

    /// <summary>It lies in no function: data, or code no function holds.</summary>
    public const string OutsideFunctions = "outside_functions";

    /// <summary>It names no address space, and functions of more than one space hold that offset.</summary>
    public const string InSeveralSpaces = "in_several_spaces";
}

/// <summary>One citation found in a comment: where its digits are in the text, and what the pass knows of the address.</summary>
/// <param name="Cited">The citation as the text has it.</param>
/// <param name="DigitsAt">Where its hex digits start in the text.</param>
/// <param name="DigitsLength">How many they are.</param>
/// <param name="IsLabel">A default label, which is an address by its form; a number may be a constant.</param>
/// <param name="Source">The source address it names.</param>
/// <param name="Target">The same place in the target, where the pass holds it.</param>
/// <param name="Digits">The target's digits in the citation's own spelling, where there is a target.</param>
/// <param name="Unplaced">Why there is no target, where there is none.</param>
internal sealed record Citation(
    string Cited, int DigitsAt, int DigitsLength, bool IsLabel, string Source, string? Target, string? Digits, string? Unplaced)
{
    /// <summary>The citation with the target's digits in place of the source's.</summary>
    public string Rewritten => string.Concat(Cited.AsSpan(0, Cited.Length - DigitsLength), Digits);
}

/// <summary>A comment's text as the source has it, and as the target would: with its labels placed, and with its numbers too.</summary>
/// <param name="Text">The source's text.</param>
/// <param name="LabelsPlaced">The text with every default label the pass holds a place for rewritten.</param>
/// <param name="NumbersPlaced">The same with every number the pass holds a place for rewritten too.</param>
/// <param name="Citations">The source addresses the text cites, in the order they stand in it.</param>
internal sealed record CitedComment(string Text, string LabelsPlaced, string NumbersPlaced, IReadOnlyList<Citation> Citations)
{
    /// <summary>Whether the text names a default label the pass cannot place in the target.</summary>
    public bool HasUnplacedLabel => Citations.Any(c => c.IsLabel && c.Target is null);
}

/// <summary>
/// Finds the source addresses a comment's text cites and places them in the target (D-B3-3): a default label
/// (<c>FUN_</c>, <c>LAB_</c>, <c>DAT_</c>, <c>SUB_</c> and an address) or a number (<c>0x</c> and digits, or as many digits
/// as the program prints an address with) whose value lies in a memory block of the source. The place is the entry of a
/// matched function's match, or the nth instruction of the match for the nth of a matched function.
/// </summary>
internal sealed class CommentCitations
{
    private readonly TransferSide _source;
    private readonly TransferMatching _matching;
    private readonly FunctionIndex _functions;
    private readonly List<(string Space, ulong Start, ulong End)> _blocks;
    private readonly List<string> _codeSpaces;
    private readonly HashSet<string> _spaces;
    private readonly int _width;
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
        foreach (var block in blocks)
        {
            if (TryPlace(block.Start, out var space, out var start) && TryPlace(block.End, out _, out var end))
            {
                _blocks.Add((space, start, end));
            }
        }
        _codeSpaces = [.. source.Functions.Select(f => SpaceOf(f.Entry)).Distinct(StringComparer.Ordinal)];
        _spaces = new HashSet<string>(_codeSpaces.Concat(_blocks.Select(b => b.Space)), StringComparer.Ordinal);
        _width = source.Functions.Count > 0 ? DigitsOf(source.Functions[0].Entry).Length : 8;
        // A label, then a number: 0x and digits, or as many digits as an address is printed with, after an address space or
        // not. Digits with no 0x and no decimal digit among them are a word, "dead" or "face", and not a number.
        _pattern = new Regex(
            @"(?<![0-9A-Za-z_])(?:(?:thunk_)*(?:FUN|LAB|DAT|SUB)_(?:(?<lspace>[A-Za-z][0-9A-Za-z]*)_)?(?<label>[0-9A-Fa-f]+)"
            + @"|(?:(?<space>[A-Za-z][0-9A-Za-z_]*):)?(?:0[xX](?<prefixed>[0-9A-Fa-f]+)|(?<printed>(?=[A-Fa-f]*[0-9])[0-9A-Fa-f]{" + _width.ToString(CultureInfo.InvariantCulture) + @"})))"
            + @"(?![0-9A-Za-z_])",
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
            if (await CitationAsync(found, ct).ConfigureAwait(false) is { } citation)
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
            if (citation.Digits is { } digits && (citation.IsLabel || numbers))
            {
                placed.Remove(citation.DigitsAt, citation.DigitsLength).Insert(citation.DigitsAt, digits);
            }
        }
        return placed.ToString();
    }

    private async Task<Citation?> CitationAsync(Match found, CancellationToken ct)
    {
        var isLabel = found.Groups["label"].Success;
        var digits = isLabel ? found.Groups["label"] : found.Groups["prefixed"].Success ? found.Groups["prefixed"] : found.Groups["printed"];
        if (!ulong.TryParse(digits.Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var offset))
        {
            return null;
        }
        // A space the program does not have is a word before a colon, and the number stands for itself.
        var named = found.Groups[isLabel ? "lspace" : "space"];
        string? space = null;
        if (named.Success)
        {
            space = _spaces.FirstOrDefault(known => string.Equals(isLabel ? known.Replace(':', '_') : known, named.Value, StringComparison.OrdinalIgnoreCase));
            if (space is null && isLabel)
            {
                return null;
            }
        }
        var at = space is null && named.Success ? digits.Index - (found.Groups["prefixed"].Success ? 2 : 0) : found.Index;
        var cited = found.Value[(at - found.Index)..];
        var within = _blocks.FindIndex(b => (space is null || b.Space == space) && b.Start <= offset && offset <= b.End);
        if (within < 0)
        {
            // Not an address of the source: a constant, or an address of another program.
            return null;
        }
        var blockSpace = _blocks[within].Space;

        Citation Unplaced(string inSpace, string why) => new(cited, digits.Index, digits.Length, isLabel, Text(inSpace, offset), null, null, why);

        var holders = (space is null ? _codeSpaces : [space])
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
        return new Citation(cited, digits.Index, digits.Length, isLabel, Text(inSpace, offset), target, Spelled(digits.Value, there), null);
    }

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
        (space.Length == 0 ? "" : space + ":") + offset.ToString("x", CultureInfo.InvariantCulture).PadLeft(_width, '0');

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

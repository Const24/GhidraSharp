using System.Globalization;

namespace Const24.GhidraSharp.Mcp.Tools;

/// <summary>
/// Answers "which function is this address inside" from one <c>ListFunctions</c>, so a result with
/// many addresses in it does not cost a round trip per address.
/// </summary>
internal sealed class FunctionIndex
{
    private readonly (ulong Entry, string Space, ulong Size, GhidraFunction Function)[] _ordered;

    private FunctionIndex((ulong Entry, string Space, ulong Size, GhidraFunction Function)[] ordered)
    {
        _ordered = ordered;
    }

    internal static FunctionIndex Of(IReadOnlyList<GhidraFunction> functions) =>
        new([.. functions
            .Select(f => (Offset: Offset(f.EntryPoint), Space: Space(f.EntryPoint), f.Size, Function: f))
            .Where(t => t.Offset.HasValue)
            .Select(t => (Entry: t.Offset!.Value, t.Space, t.Size, t.Function))
            .OrderBy(t => t.Entry)]);

    /// <summary>The function whose body covers <paramref name="address"/>, or <c>null</c> if none does.</summary>
    internal GhidraFunction? Containing(string? address)
    {
        var offset = Offset(address);
        if (offset is null || _ordered.Length == 0)
        {
            return null;
        }
        var space = Space(address);

        // Entries ascend and bodies do not overlap: the candidate is the greatest entry <= address,
        // and it either covers the address or nothing does.
        int lo = 0, hi = _ordered.Length - 1, candidate = -1;
        while (lo <= hi)
        {
            var mid = lo + ((hi - lo) >> 1);
            if (_ordered[mid].Entry <= offset.Value)
            {
                candidate = mid;
                lo = mid + 1;
            }
            else
            {
                hi = mid - 1;
            }
        }
        if (candidate < 0)
        {
            return null;
        }
        var (entry, entrySpace, size, function) = _ordered[candidate];
        // Offsets from different address spaces are not comparable: on a Harvard target a data-space
        // address can fall numerically inside a code-space function and name it wrongly.
        return string.Equals(entrySpace, space, StringComparison.Ordinal) && offset.Value < entry + size
            ? function
            : null;
    }

    // Ghidra writes addresses three ways — "00001000", "0x1000", and space-qualified "ram:00001000".
    private static ulong? Offset(string? address)
    {
        var digits = Digits(address);
        return digits.IsEmpty
            ? null
            : ulong.TryParse(digits, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var value)
                ? value
                : null;
    }

    private static string Space(string? address)
    {
        var text = address?.Trim();
        var colon = text?.LastIndexOf(':') ?? -1;
        return colon > 0 ? text![..colon] : "";
    }

    private static ReadOnlySpan<char> Digits(string? address)
    {
        if (string.IsNullOrWhiteSpace(address))
        {
            return default;
        }
        var text = address.AsSpan().Trim();
        var colon = text.LastIndexOf(':');
        if (colon >= 0)
        {
            text = text[(colon + 1)..];
        }
        return text.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? text[2..] : text;
    }
}

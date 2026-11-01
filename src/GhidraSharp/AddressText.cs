using System.Globalization;

namespace Const24.GhidraSharp;

/// <summary>
/// Reads Ghidra's textual addresses. They come in four shapes — <c>00001000</c>, <c>0x1000</c>,
/// space-qualified <c>ram:00001000</c> (Harvard and JVM targets), and <c>code:0002.1</c> where addresses count
/// words, which is byte 1 of word 2 — and code that handles only some silently drops the rest: it parses nothing
/// and reports no match.
/// </summary>
internal static class AddressText
{
    /// <summary>
    /// Where an address text falls in its space, ordered the way the addresses are, or <c>null</c> if it is not
    /// an address. It stays in two parts, because the text does not say how many bytes make a word (B16).
    /// </summary>
    internal static (ulong Offset, ulong ByteInWord)? Position(string? address)
    {
        if (!TrySplit(address, out _, out var digits))
        {
            return null;
        }
        var dot = digits.IndexOf('.');
        var offset = dot < 0 ? digits : digits[..dot];
        var byteInWord = dot < 0 ? "0" : digits[(dot + 1)..];
        return ulong.TryParse(offset, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var word) &&
               ulong.TryParse(byteInWord, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var inWord)
            ? (word, inWord)
            : null;
    }

    /// <summary>
    /// The address space an address text names (<c>ram</c> in <c>ram:00001000</c>), or the empty
    /// string when it names none. Offsets from different spaces are not comparable — the same number
    /// in code space and data space is two unrelated places.
    /// </summary>
    internal static string Space(string? address) =>
        TrySplit(address, out var space, out _) ? space.ToString() : "";

    /// <summary>
    /// The address <paramref name="delta"/> bytes past <paramref name="address"/>, keeping its address
    /// space and hex width. Returns <c>null</c> if the input is not an address.
    /// </summary>
    internal static string? Advance(string? address, long delta)
    {
        if (!TrySplit(address, out var space, out var digits) ||
            !ulong.TryParse(digits, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var value))
        {
            return null;
        }
        var advanced = value + (ulong)delta;
        // Past the top of a full-width 64-bit space the sum wraps to a small, perfectly valid-looking
        // address — a stitched read would then splice an unrelated low region onto the end and present
        // the two as contiguous. Narrower spaces self-report (the carry grows the digit count and the
        // server rejects it); this one has to be caught here.
        if (delta > 0 && advanced < value)
        {
            return null;
        }
        var moved = advanced.ToString("x", CultureInfo.InvariantCulture).PadLeft(digits.Length, '0');
        return space.IsEmpty ? moved : string.Concat(space, ":", moved);
    }

    // "ram:00001000" -> ("ram", "00001000"); "0x1000" -> ("", "1000").
    private static bool TrySplit(string? address, out ReadOnlySpan<char> space, out ReadOnlySpan<char> digits)
    {
        space = default;
        digits = default;
        if (string.IsNullOrWhiteSpace(address))
        {
            return false;
        }
        var text = address.AsSpan().Trim();
        var colon = text.LastIndexOf(':');
        if (colon >= 0)
        {
            space = text[..colon];
            text = text[(colon + 1)..];
        }
        if (text.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            text = text[2..];
        }
        digits = text;
        return !text.IsEmpty;
    }
}

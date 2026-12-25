using System.Globalization;
using System.Text.RegularExpressions;

namespace Const24.GhidraSharp.Mcp;

/// <summary>
/// One text per address as written: <c>0x00FF</c> and <c>ff</c> compare equal. Whether <c>ram:ff</c> is <c>ff</c> only
/// the program can say, so the journal's lines meet as one place by the program's own print of each (D218).
/// </summary>
internal static partial class AddressForm
{
    /// <summary>
    /// <see cref="Normalize"/> for text that reads as an address, and the text as it was for anything else. A journal
    /// line in format 1 could hold the caller's own spelling, a symbol's name among them, and lowercasing a name names
    /// another symbol.
    /// </summary>
    internal static string? NormalizeIfAddress(string? text) =>
        string.IsNullOrWhiteSpace(text) || ReadsAsAddress(text) ? Normalize(text) : text;

    /// <summary>Whether the text reads as an address, rather than as a symbol's name a format 1 line could hold.</summary>
    internal static bool ReadsAsAddress(string? text) => !string.IsNullOrWhiteSpace(text) && AddressShape().IsMatch(text.Trim());

    // An optional space, hex digits with or without 0x, and the word-address suffix some spaces print (code:0002.1).
    [GeneratedRegex(@"^(?:[^:\s]+::?)?(?:0[xX])?[0-9A-Fa-f]+(?:\.[0-9A-Fa-f]+)?$")]
    private static partial Regex AddressShape();

    /// <summary>The address with its low bit set, which under some languages names the instruction set of the code there.</summary>
    internal static string WithLowBit(string address)
    {
        var last = Convert.ToInt32(address[^1..], 16) | 1;
        return string.Concat(address.AsSpan(0, address.Length - 1), last.ToString("x", System.Globalization.CultureInfo.InvariantCulture));
    }

    /// <summary>
    /// Lowercase hex with no <c>0x</c> and no leading zeros, after any address space: <c>0x00FF</c> is
    /// <c>ff</c> and <c>ram:00401000</c> is <c>ram:401000</c>. The space keeps its case, because Ghidra
    /// looks a space up by its exact name. Nothing stays <c>null</c>, which is no address, not address 0.
    /// </summary>
    internal static string? Normalize(string? address)
    {
        var text = address?.Trim();
        if (string.IsNullOrEmpty(text))
        {
            return null;
        }
        var digitsAt = text.LastIndexOf(':') + 1;
        var digits = text[digitsAt..];
        if (digits.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            digits = digits[2..];
        }
        digits = digits.TrimStart('0').ToLowerInvariant();
        return string.Concat(text.AsSpan(0, digitsAt), digits.Length == 0 ? "0" : digits);
    }
}

/// <summary>
/// Where a printed address falls in its space, the word and then the byte in it. The text does not say how many bytes make a
/// word, so two are put in order here and nothing is added to one: where a run of bytes ends, the server says (B16, B17).
/// </summary>
internal readonly record struct AddressPosition(string Space, ulong Word, ulong Byte)
{
    /// <summary>The position of an address as the program prints it, or as <see cref="AddressForm.Normalize"/> leaves it; the first of its space for text that is none.</summary>
    public static AddressPosition Of(string address)
    {
        var digitsAt = address.LastIndexOf(':') + 1;
        var parts = address[digitsAt..].Split('.', 2);
        return new AddressPosition(address[..digitsAt], Hex(parts[0]), parts.Length > 1 ? Hex(parts[1]) : 0);

        static ulong Hex(string digits) =>
            ulong.TryParse(digits, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var number) ? number : 0;
    }

    /// <summary>At the other's place or ahead of it, in one space.</summary>
    public bool IsUpTo(AddressPosition other) => Space == other.Space && (Word, Byte).CompareTo((other.Word, other.Byte)) <= 0;
}

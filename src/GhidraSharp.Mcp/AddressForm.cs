namespace Const24.GhidraSharp.Mcp;

/// <summary>One spelling per address, so that two spellings of it compare equal.</summary>
internal static class AddressForm
{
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

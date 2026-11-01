using ModelContextProtocol;

namespace Const24.GhidraSharp.Mcp.Tools;

/// <summary>The text of a byte pattern, in hex with <c>?</c> for an unknown nibble: <c>DE AD ?? 4?</c>.</summary>
internal static class BytePattern
{
    public static (byte[] Pattern, byte[] Mask) Parse(string text)
    {
        var digits = string.Concat(text.Where(c => !char.IsWhiteSpace(c)));
        if (digits.Length == 0 || digits.Length % 2 != 0)
        {
            throw new McpException($"'{text}' is not whole bytes: give two hex digits or ? for each");
        }
        var pattern = new byte[digits.Length / 2];
        var mask = new byte[pattern.Length];
        for (var i = 0; i < pattern.Length; i++)
        {
            var (high, highMask) = Nibble(digits[2 * i], text);
            var (low, lowMask) = Nibble(digits[(2 * i) + 1], text);
            pattern[i] = (byte)((high << 4) | low);
            mask[i] = (byte)((highMask << 4) | lowMask);
        }
        return (pattern, mask);
    }

    private static (int Value, int Mask) Nibble(char digit, string text)
    {
        if (digit == '?')
        {
            return (0, 0);
        }
        if (!char.IsAsciiHexDigit(digit))
        {
            throw new McpException($"'{text}' holds '{digit}', which is neither a hex digit nor ?");
        }
        return (Convert.ToInt32(digit.ToString(), 16), 0xF);
    }
}

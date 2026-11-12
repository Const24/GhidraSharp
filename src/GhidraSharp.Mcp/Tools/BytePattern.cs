using System.Buffers;
using System.Text;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Mcp.Tools;

/// <summary>
/// What <c>find_bytes</c> looks for: hex with <c>?</c> for an unknown nibble, <c>DE AD ?? 4?</c>, or text in an encoding.
/// </summary>
internal static class BytePattern
{
    /// <summary>The encodings <see cref="FromText"/> writes, as a caller names them.</summary>
    public static readonly string[] TextEncodings = ["ascii", "utf-8", "utf-16le", "utf-16be"];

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

    /// <summary>
    /// The bytes <paramref name="text"/> is stored as in <paramref name="encoding"/>, with no terminator and no byte
    /// order mark. With <paramref name="ignoreCase"/> the mask leaves out the one bit that tells an ASCII letter's
    /// cases apart, which matches exactly those two letters and nothing else.
    /// </summary>
    public static (byte[] Pattern, byte[] Mask) FromText(string text, string encoding, bool ignoreCase)
    {
        if (string.IsNullOrEmpty(text))
        {
            throw new McpException("text is empty: give at least one character to find");
        }
        var name = encoding?.Trim().ToLowerInvariant();
        var writer = name switch
        {
            "ascii" or "utf-8" => Encoding.UTF8,
            "utf-16le" => Encoding.Unicode,
            "utf-16be" => Encoding.BigEndianUnicode,
            _ => throw new McpException($"unknown encoding '{encoding}'; use {string.Join(", ", TextEncodings)}"),
        };

        var pattern = new List<byte>();
        var mask = new List<byte>();
        var buffer = new byte[4];
        for (var i = 0; i < text.Length;)
        {
            // A lone surrogate would otherwise become U+FFFD, and the search would look for bytes nobody asked for.
            if (Rune.DecodeFromUtf16(text.AsSpan(i), out var rune, out var used) != OperationStatus.Done)
            {
                throw new McpException($"text has a lone surrogate at character {i}, which no encoding writes");
            }
            if (name == "ascii" && !rune.IsAscii)
            {
                throw new McpException($"text has '{rune}', which ascii cannot write; use utf-8 or utf-16le");
            }
            var count = writer.GetBytes(text.AsSpan(i, used), buffer);
            var letter = ignoreCase && rune.IsAscii && char.IsAsciiLetter((char)rune.Value);
            for (var b = 0; b < count; b++)
            {
                pattern.Add(buffer[b]);
                // In UTF-16 the letter's other byte is zero, and it stays compared.
                mask.Add(letter && buffer[b] == rune.Value ? (byte)0xDF : (byte)0xFF);
            }
            i += used;
        }
        return ([.. pattern], [.. mask]);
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

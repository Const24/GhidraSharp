namespace Const24.GhidraSharp.Mcp.Tools;

/// <summary>The encoding names <c>read_string</c> and <c>find_bytes</c> take, one set for both (D118).</summary>
internal static class TextEncodings
{
    public const string Ascii = "ascii";
    public const string Utf8 = "utf-8";
    public const string Utf16Le = "utf-16le";
    public const string Utf16Be = "utf-16be";

    /// <summary>How the names may be spelled, for a description and for the refusal of an unknown one.</summary>
    public const string Spellings =
        "ascii, utf-8, utf-16le or utf-16be, in any case and with or without the hyphen; utf-16 alone is utf-16le";

    /// <summary>
    /// The advertised name for a spelling of it: any case, the hyphen optional, and <c>utf16</c> little-endian, which
    /// is how <c>read_string</c> read it in 0.7.0; null for any other text.
    /// </summary>
    public static string? Canonical(string? spelled) =>
        spelled?.Trim().ToLowerInvariant() switch
        {
            "ascii" => Ascii,
            "utf-8" or "utf8" => Utf8,
            "utf-16le" or "utf16le" or "utf-16" or "utf16" => Utf16Le,
            "utf-16be" or "utf16be" => Utf16Be,
            _ => null,
        };
}

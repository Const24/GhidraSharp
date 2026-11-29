using System.ComponentModel.DataAnnotations;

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
        "ascii, utf-8, utf-16le or utf-16be, a utf name with or without its hyphen; utf-16 or utf16 alone is utf-16le";

    // Every spelling a schema lists, the advertised names first. A client that validates a call against the schema
    // sends no other, so a spelling the docs promise is a row here (D160).
    private static readonly (string Spelling, string Name)[] Listed =
    [
        (Ascii, Ascii), (Utf8, Utf8), (Utf16Le, Utf16Le), (Utf16Be, Utf16Be),
        ("utf8", Utf8), ("utf16le", Utf16Le), ("utf16be", Utf16Be), ("utf-16", Utf16Le), ("utf16", Utf16Le),
    ];

    /// <summary>
    /// The advertised name for a spelling of it: the hyphen optional, and <c>utf16</c> little-endian, which is how
    /// <c>read_string</c> read it in 0.7.0; null for any other text. Case is folded and the space around a name
    /// dropped, which no schema says.
    /// </summary>
    public static string? Canonical(string? spelled)
    {
        var folded = spelled?.Trim().ToLowerInvariant();
        foreach (var (spelling, name) in Listed)
        {
            if (spelling == folded)
            {
                return name;
            }
        }

        return null;
    }

    /// <summary>The <c>enum</c> of an <c>encoding</c> option: every listed spelling.</summary>
    [AttributeUsage(AttributeTargets.Parameter)]
    public sealed class ListedAttribute() : AllowedValuesAttribute([.. Listed.Select(row => row.Spelling)]);
}

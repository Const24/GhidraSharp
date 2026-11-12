using Const24.GhidraSharp.Mcp.Tools;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Tests.Unit;

public sealed class BytePatternTests
{
    // A garbled pattern read loosely would search for some other bytes, and finding nothing would then mislead.
    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("A")]
    [InlineData("GG")]
    [InlineData("0xDE")]
    public void Text_that_is_not_whole_bytes_is_refused(string text) =>
        Assert.Throws<McpException>(() => BytePattern.Parse(text));

    // The other byte order, or a terminator or byte order mark added, would search for bytes the text is not stored as.
    [Theory]
    [InlineData("Ab", "ascii", "41 62")]
    [InlineData("Ab", "utf-8", "41 62")]
    [InlineData("é", "utf-8", "C3 A9")]
    [InlineData("Ab", "utf-16le", "41 00 62 00")]
    [InlineData("Ab", "UTF-16BE", "00 41 00 62")]
    [InlineData("\U0001F600", "utf-16le", "3D D8 00 DE")]
    public void Text_is_the_bytes_its_encoding_writes(string text, string encoding, string bytes)
    {
        var (pattern, mask) = BytePattern.FromText(text, encoding, ignoreCase: false);

        Assert.Equal(bytes, Convert.ToHexString(pattern).Chunk(2).Select(c => new string(c)).Aggregate((a, b) => $"{a} {b}"));
        Assert.All(mask, m => Assert.Equal(0xFF, m));
    }

    // Masking more than the case bit would match bytes that are not the letter, and masking less would miss the other case.
    [Theory]
    [InlineData("utf-16le", 0)]
    [InlineData("utf-16be", 1)]
    [InlineData("ascii", 0)]
    public void Ignoring_case_matches_a_letter_in_its_two_cases_and_nothing_else(string encoding, int letterByte)
    {
        var (pattern, mask) = BytePattern.FromText("q", encoding, ignoreCase: true);

        for (var b = 0; b < pattern.Length; b++)
        {
            for (var value = 0; value < 256; value++)
            {
                var matches = (value & mask[b]) == (pattern[b] & mask[b]);
                Assert.Equal(b == letterByte ? value is 'q' or 'Q' : value == pattern[b], matches);
            }
        }
    }

    [Fact]
    public void Ignoring_case_compares_a_character_that_is_not_an_ascii_letter_exactly()
    {
        var (_, mask) = BytePattern.FromText("1_é", "utf-8", ignoreCase: true);

        Assert.All(mask, m => Assert.Equal(0xFF, m));
    }

    // Written anyway, each would become '?' or U+FFFD, and the search would look for bytes nobody asked for.
    [Theory]
    [InlineData("é", "ascii")]
    [InlineData("", "ascii")]
    [InlineData("text", "latin1")]
    public void Text_its_encoding_cannot_write_is_refused(string text, string encoding) =>
        Assert.Throws<McpException>(() => BytePattern.FromText(text, encoding, ignoreCase: false));

    // Built here: an attribute stores its strings as UTF-8, which has already turned a lone surrogate into U+FFFD.
    [Theory]
    [InlineData(0xD800, "utf-16le")]
    [InlineData(0xDC00, "utf-8")]
    public void Text_with_half_a_surrogate_pair_is_refused(int half, string encoding) =>
        Assert.Throws<McpException>(() => BytePattern.FromText("a" + (char)half, encoding, ignoreCase: false));

    // An encoding beside a hex pattern reads as if it changed the bytes, and one of two searches dropped is silent.
    [Theory]
    [InlineData(null, null, null, false)]
    [InlineData("41", "A", null, false)]
    [InlineData("41", null, "utf-16le", false)]
    [InlineData("41", null, null, true)]
    public void A_search_names_a_pattern_or_a_text_and_nothing_that_does_not_apply(
        string? pattern, string? text, string? encoding, bool ignoreCase) =>
        Assert.Throws<McpException>(() => NavigationTools.Searched(pattern, text, encoding, ignoreCase));

    // ascii, and not utf-8, which would take the second text and search for bytes the caller may not mean.
    [Fact]
    public void Text_with_no_encoding_named_is_ascii()
    {
        Assert.Equal("A"u8.ToArray(), NavigationTools.Searched(null, "A", null, false).Pattern);
        Assert.Throws<McpException>(() => NavigationTools.Searched(null, "é", null, false));
    }
}

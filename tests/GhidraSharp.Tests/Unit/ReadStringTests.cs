using System.Text;
using Const24.GhidraSharp.Mcp.Tools;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>
/// The decoding core of <c>read_string</c>. This verb exists because transcribing hex into characters
/// by eye silently drops bytes and everything built on the result is then wrong — so an off-by-one
/// here would betray the one job it has. Especially at the two-byte boundary, where a NUL must only
/// count as a terminator on an even offset.
/// </summary>
public sealed class ReadStringTests
{
    private static string Decode(byte[] bytes, string encoding)
    {
        var (text, unit) = NavigationTools.ResolveEncoding(encoding);
        return text.GetString(bytes, 0, NavigationTools.TerminatorIndex(bytes, unit));
    }

    [Fact]
    public void Ascii_stops_at_the_first_NUL_and_ignores_what_follows()
    {
        var bytes = "KEY"u8.ToArray().Concat([(byte)0]).Concat("TRAILING"u8.ToArray()).ToArray();
        Assert.Equal("KEY", Decode(bytes, "ascii"));
    }

    [Fact]
    public void An_unterminated_run_decodes_whole_rather_than_losing_its_last_character() =>
        Assert.Equal("NOEND", Decode("NOEND"u8.ToArray(), "ascii"));

    [Fact]
    public void Utf16_stops_at_a_two_byte_NUL()
    {
        var bytes = Encoding.Unicode.GetBytes("cfg").Concat([(byte)0, (byte)0]).Concat(Encoding.Unicode.GetBytes("x")).ToArray();
        Assert.Equal("cfg", Decode(bytes, "utf16le"));
    }

    // 'A' in UTF-16LE is 41 00 — a lone zero byte at an odd offset is data, not a terminator.
    [Fact]
    public void Utf16_does_not_treat_the_zero_half_of_a_character_as_a_terminator() =>
        Assert.Equal("ABC", Decode(Encoding.Unicode.GetBytes("ABC"), "utf16"));

    [Fact]
    public void Utf16be_decodes_big_endian_text() =>
        Assert.Equal("ROM", Decode(Encoding.BigEndianUnicode.GetBytes("ROM"), "utf16be"));

    // A read cut off at a memory-block boundary can end mid-character; decoding must not run past the end.
    [Fact]
    public void An_odd_trailing_byte_in_utf16_is_dropped_rather_than_over_read()
    {
        var bytes = Encoding.Unicode.GetBytes("AB").Concat([(byte)0x41]).ToArray();
        Assert.Equal("AB", Decode(bytes, "utf16le"));
    }

    [Fact]
    public void A_full_byte_count_is_reported_for_the_text_actually_returned()
    {
        var bytes = "abcd"u8.ToArray().Concat([(byte)0]).ToArray();
        Assert.Equal(4, NavigationTools.TerminatorIndex(bytes, 1));
    }

    [Fact]
    public void An_unknown_encoding_is_refused_rather_than_guessed() =>
        Assert.ThrowsAny<Exception>(() => NavigationTools.ResolveEncoding("ebcdic"));
}

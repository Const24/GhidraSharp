using System.Text;
using Const24.GhidraSharp.Mcp.Tools;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>
/// The decoding core of <c>read_string</c>. This verb exists because transcribing hex into characters
/// by eye silently drops bytes and everything built on the result is then wrong — so an off-by-one
/// here would betray the one job it has. Especially at the two-byte boundary, where a NUL must only
/// count as a terminator on an even offset.
/// </summary>
public sealed class ReadStringTests
{
    public static TheoryData<string, byte[], string> Runs => new()
    {
        { "ascii", [.. "KEY\0TRAILING"u8], "KEY" },
        { "ascii", [.. "NOEND"u8], "NOEND" },
        { "utf16le", Encoding.Unicode.GetBytes("cfg\0x"), "cfg" },
        // 'A' then U+0100 in UTF-16LE is 41 00 00 01: two zero bytes that straddle characters are data, not a terminator.
        { "utf16", Encoding.Unicode.GetBytes("AĀ"), "AĀ" },
        { "utf16be", Encoding.BigEndianUnicode.GetBytes("KEY"), "KEY" },
        // A read cut off at a memory-block boundary can end mid-character; decoding must not run past the end.
        { "utf16le", [.. Encoding.Unicode.GetBytes("AB"), 0x41], "AB" },
    };

    [Theory]
    [MemberData(nameof(Runs))]
    public void A_run_decodes_up_to_its_first_whole_terminator(string encoding, byte[] bytes, string expected)
    {
        var (text, unit) = NavigationTools.ResolveEncoding(encoding);

        Assert.Equal(expected, text.GetString(bytes, 0, NavigationTools.TerminatorIndex(bytes, unit)));
    }

    [Theory]
    [InlineData("ebcdic")]
    [InlineData(null)]
    public void An_unknown_encoding_is_refused_rather_than_guessed(string? encoding) =>
        Assert.Throws<McpException>(() => NavigationTools.ResolveEncoding(encoding!));
}

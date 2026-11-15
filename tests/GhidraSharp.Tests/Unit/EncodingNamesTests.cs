using Const24.GhidraSharp.Mcp.Tools;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>
/// <c>read_string</c> and <c>find_bytes</c> take one set of encoding names: a name carried from one tool to the other
/// is not refused, and means the same bytes in both (D118).
/// </summary>
public sealed class EncodingNamesTests
{
    [Theory]
    [InlineData("ascii")]
    [InlineData("utf-8")]
    [InlineData("utf8")]
    [InlineData("utf-16le")]
    [InlineData("utf16le")]
    [InlineData("utf-16")]
    [InlineData("utf16")]
    [InlineData("utf-16be")]
    [InlineData("utf16be")]
    [InlineData("UTF-16LE")]
    public void Both_tools_take_each_name_and_read_it_as_the_same_bytes(string name)
    {
        var (decoder, _) = NavigationTools.ResolveEncoding(name);
        var (pattern, _) = BytePattern.FromText("Ab", name, ignoreCase: false);

        Assert.Equal(decoder.GetBytes("Ab"), pattern);
    }
}

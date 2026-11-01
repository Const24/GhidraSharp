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
}

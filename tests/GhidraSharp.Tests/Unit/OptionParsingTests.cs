using Const24.GhidraSharp.Mcp.Tools;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Tests.Unit;

public sealed class OptionParsingTests
{
    [Theory]
    [InlineData("Eol", CommentType.Eol)]
    [InlineData("plate", CommentType.Plate)]
    [InlineData("REPEATABLE", CommentType.Repeatable)]
    [InlineData(null, CommentType.Eol)]
    public void A_comment_type_is_read_by_name_in_any_case(string? value, CommentType expected) =>
        Assert.Equal(expected, AnnotationTools.ParseCommentType(value));

    // Enum.TryParse takes all of these, and "1" and "Eol,Pre" even land on a real member, so a comment would
    // go into a slot nobody named.
    [Theory]
    [InlineData("nope")]
    [InlineData("1")]
    [InlineData("99")]
    [InlineData("Eol,Pre")]
    [InlineData("")]
    [InlineData(" ")]
    public void An_unknown_comment_type_is_refused(string value) =>
        Assert.Throws<McpException>(() => AnnotationTools.ParseCommentType(value));
}

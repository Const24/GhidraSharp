using Const24.GhidraSharp.Mcp;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>The option an unknown name's refusal offers in its place, by the first of its four ways that finds one (D229).</summary>
public sealed class ToolOptionsTests
{
    [Theory]
    // The same letters, in another case or with separators.
    [InlineData("Detail", "programId address detail offset", "detail")]
    [InlineData("name_filter", "programId nameFilter offset limit start end", "nameFilter")]
    // A word shared, or one the start of the other.
    [InlineData("nameContains", "programId nameFilter offset limit start end", "nameFilter")]
    [InlineData("details", "programId address detail offset", "detail")]
    [InlineData("nameOrAddress", "programId address direction depth target offset limit", "address")]
    // A word for what the parameter rule names one way on every tool (D228): a place, a range's end, a value a search bounds.
    [InlineData("start", "programId address count offset limit", "address")]
    [InlineData("location", "programId address count offset limit", "address")]
    [InlineData("to", "programId start end", "end")]
    [InlineData("value", "programId min max start end", "min max")]
    // A typo.
    [InlineData("limt", "programId address offset limit", "limit")]
    // Nothing near.
    [InlineData("verbose", "programId address", "")]
    public void The_nearest_option_is_found_by_the_first_way_that_finds_any(string asked, string known, string nearest) =>
        Assert.Equal(
            nearest.Split(' ', StringSplitOptions.RemoveEmptyEntries),
            ToolOptions.Nearest(asked, known.Split(' ')));
}

using Const24.GhidraSharp.Mcp.Tools;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>
/// "Which function is this address inside" — asked once per row of a result, so it is answered from a
/// single ListFunctions rather than a round trip each. The lookup is where an off-by-one silently
/// attributes a call site to the function next door.
/// </summary>
public sealed class FunctionIndexTests
{
    private static GhidraFunction Fn(string name, string entry, ulong size) => new()
    {
        Name = name,
        EntryPoint = entry,
        Size = size,
        ParameterCount = 0,
        IsThunk = false,
        Calls = null,
        CallEntries = null,
        ThunkTargetName = null,
        ThunkTargetEntry = null,
    };

    private static readonly FunctionIndex Index = FunctionIndex.Of(
    [
        Fn("first", "00001000", 0x20),    // 1000..101f
        Fn("second", "00002000", 0x10),   // 2000..200f
    ]);

    [Theory]
    [InlineData("00001000", "first")]     // the entry itself
    [InlineData("0000101f", "first")]     // the last byte of the body
    [InlineData("00001008", "first")]
    [InlineData("0x2000", "second")]      // 0x-prefixed reads the same
    [InlineData("00002000", "second")]
    public void An_address_inside_a_body_names_its_function(string address, string expected) =>
        Assert.Equal(expected, Index.Containing(address)?.Name);

    [Theory]
    [InlineData("00001020")]   // one past the end of first — the gap, not the next function
    [InlineData("00000fff")]   // before everything
    [InlineData("00009999")]   // past everything
    [InlineData("00002010")]
    [InlineData(null)]
    [InlineData("not-an-address")]
    public void An_address_in_no_body_names_nothing(string? address) =>
        Assert.Null(Index.Containing(address));

    [Fact]
    public void An_address_from_another_space_is_not_matched_by_its_number()
    {
        // On a Harvard target a data-space address can fall numerically inside a code-space function.
        // Naming that function would be a plausible wrong answer, which is worse than none.
        var index = FunctionIndex.Of([Fn("code", "ram:00001000", 0x20)]);
        Assert.Equal("code", index.Containing("ram:00001008")?.Name);
        Assert.Null(index.Containing("mem:00001008"));
    }

    [Fact]
    public void An_empty_program_answers_nothing_rather_than_throwing() =>
        Assert.Null(FunctionIndex.Of([]).Containing("00001000"));
}

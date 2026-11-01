namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>
/// Address text in the shapes Ghidra actually emits. The ones with a space or a word's later byte in them are
/// what naive parsers drop — silently, as "no match" rather than an error.
/// </summary>
public sealed class AddressTextTests
{
    [Theory]
    [InlineData("00001000", 0x1000UL, 0UL)]
    [InlineData("0x1000", 0x1000UL, 0UL)]
    [InlineData("0X1000", 0x1000UL, 0UL)]
    [InlineData("ram:00001000", 0x1000UL, 0UL)]
    [InlineData("  00001000  ", 0x1000UL, 0UL)]
    [InlineData("ffffffff80001000", 0xffffffff80001000UL, 0UL)]   // top-half 64-bit: overflows a signed parse
    [InlineData("code:0002.1", 0x2UL, 1UL)]
    public void Position_reads_every_shape(string address, ulong offset, ulong byteInWord) =>
        Assert.Equal((offset, byteInWord), AddressText.Position(address));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("ram:")]
    [InlineData("not-an-address")]
    [InlineData("0002.")]
    [InlineData(".1")]
    public void Position_is_null_for_what_is_not_an_address(string? address) =>
        Assert.Null(AddressText.Position(address));
}

using Const24.GhidraSharp.Mcp;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>Two spellings of one address have to meet: a journal keys on this, and refusals compare by it.</summary>
public sealed class AddressFormTests
{
    [Theory]
    [InlineData("ffff3000", "ffff3000")]
    [InlineData("0xFFFF3000", "ffff3000")]
    [InlineData("0X00001000", "1000")]
    [InlineData("00401000", "401000")]
    [InlineData(" 1000 ", "1000")]
    [InlineData("0", "0")]
    [InlineData("0x0", "0")]
    [InlineData("0000", "0")]
    // The space stays and keeps its case, because Ghidra looks a space up by its exact name: the same
    // number in two spaces is two places, and "external:a" would not parse back.
    [InlineData("ram:00401000", "ram:401000")]
    [InlineData("EXTERNAL:0000000A", "EXTERNAL:a")]
    [InlineData("ram:0x10", "ram:10")]
    [InlineData("ram:0000", "ram:0")]
    public void One_address_has_one_spelling(string spelled, string expected) =>
        Assert.Equal(expected, AddressForm.Normalize(spelled));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void Nothing_stays_nothing_rather_than_becoming_address_zero(string? spelled) =>
        Assert.Null(AddressForm.Normalize(spelled));
}

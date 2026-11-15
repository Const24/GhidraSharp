using Const24.GhidraSharp.Mcp.Session;

namespace Const24.GhidraSharp.Tests.Unit;

public sealed class SeedListTests
{
    [Fact]
    public void Comments_and_blank_lines_say_nothing_and_each_kind_keeps_its_own_list()
    {
        var seeds = SeedList.Parse(
            "# from the old project\n\n0x2040\tfunction\tmade_by_hand\r\n2050\tfunction\nram:2060\tcode\n0\tpointers\t256\n", "digest");

        Assert.Equal("digest", seeds.Sha256);
        Assert.Equal(["ram:2060"], seeds.Code);
        Assert.Equal(
            [new FunctionSeed { Address = "0x2040", Name = "made_by_hand" }, new FunctionSeed { Address = "2050" }],
            seeds.Functions);
        Assert.Equal([new PointerTable { Address = "0", Count = 256 }], seeds.Pointers);
    }

    [Theory]
    [InlineData("2040", "line 1")]
    [InlineData("not hex\tfunction", "line 1")]
    [InlineData("# fine\n2040\tlabel\tcalled_this", "line 2")]
    [InlineData("2040\tcode\tcode_takes_no_name", "line 1")]
    [InlineData("2040\tfunction\tname\tone_too_many", "line 1")]
    [InlineData("2040\tpointers", "line 1")]
    [InlineData("2040\tpointers\t0x10", "line 1")]
    [InlineData("2040\tpointers\t0", "line 1")]
    [InlineData("# fine\n2040\tpointers\t4097", "line 2")]
    public void A_line_that_says_anything_else_is_refused_by_number(string text, string where)
    {
        var refused = Assert.Throws<FormatException>(() => SeedList.Parse(text, "digest"));

        Assert.StartsWith(where, refused.Message, StringComparison.Ordinal);
    }
}

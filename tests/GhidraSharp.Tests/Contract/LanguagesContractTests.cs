namespace Const24.GhidraSharp.Tests.Contract;

public sealed class LanguagesContractTests(HappyServerFixture fixture) : IClassFixture<HappyServerFixture>
{
    private GhidraClient Client => fixture.Client;

    [Fact]
    public async Task ListLanguages_maps_each_descriptor_to_GhidraLanguage()
    {
        var langs = await Client.ListLanguagesAsync(ct: TestContext.Current.CancellationToken);

        var l = Assert.Single(langs);
        Assert.Equal("SuperH:BE:32:SH-2A", l.Id);
        Assert.Equal("SuperH", l.Processor);
        Assert.Equal("big", l.Endian);
        Assert.Equal(32, l.Size);
        Assert.Equal("SH-2A", l.Variant);
        Assert.Empty(l.NotDecoded);
    }

    [Fact]
    public async Task A_compared_list_asks_for_the_comparison_and_maps_each_gap()
    {
        var langs = await Client.ListLanguagesAsync("superh", compareVariants: true, TestContext.Current.CancellationToken);

        var gap = Assert.Single(Assert.Single(langs).NotDecoded);
        Assert.Equal("SuperH:BE:32:SH-2B", gap.LanguageId);
        Assert.Equal(6436, gap.Encodings);
        Assert.Equal(["fabs", "fadd"], gap.Mnemonics);
    }
}

namespace Const24.GhidraSharp.Tests.Contract;

public sealed class DecodeContractTests
{
    [Fact]
    public async Task A_decode_sends_its_count_and_language_and_maps_each_row_and_the_stop()
    {
        var fake = new HappyFake();
        await using var server = await FakeServer.StartAsync(fake);

        var decoded = await server.Client.DecodeInstructionsAsync("00001000", 2, "SuperH:BE:32:SH-2A", TestContext.Current.CancellationToken);

        Assert.Equal((2u, "SuperH:BE:32:SH-2A"), (fake.Decoded!.Count, fake.Decoded.LanguageId));
        Assert.Equal("SuperH:BE:32:SH-2A", decoded.LanguageId);
        Assert.Equal(["00001000", "00001002"], decoded.Instructions.Select(i => i.Address));
        var fadd = decoded.Instructions[1];
        Assert.Equal("fadd", fadd.Mnemonic);
        Assert.Equal("fadd fr2,fr1", fadd.Representation);
        Assert.Equal(new byte[] { 0xF1, 0x20 }, fadd.Bytes);
        Assert.Equal("FALL_THROUGH", fadd.Flow);
        Assert.Equal("undefined", fadd.InListing);
        Assert.Equal("same", decoded.Instructions[0].InListing);
        Assert.Equal("00001004", decoded.StoppedAt);
        Assert.Equal("undecodable", decoded.StopReason);
    }

    [Fact]
    public async Task A_decode_with_no_language_sends_none()
    {
        var fake = new HappyFake();
        await using var server = await FakeServer.StartAsync(fake);

        var decoded = await server.Client.DecodeInstructionsAsync("00001000", ct: TestContext.Current.CancellationToken);

        Assert.Equal((0u, ""), (fake.Decoded!.Count, fake.Decoded.LanguageId));
        Assert.Equal("SuperH:BE:32:SH-2", decoded.LanguageId);
    }

    [Fact]
    public async Task A_decompile_from_an_address_asks_for_it_and_says_no_function_holds_it()
    {
        await using var server = await FakeServer.StartAsync(new HappyFake());

        var plain = await server.Client.DecompileAtAsync("0x1000", ct: TestContext.Current.CancellationToken);
        var from = await server.Client.DecompileFromAddressAsync("00003000", ct: TestContext.Current.CancellationToken);

        Assert.False(plain.NoFunction);
        Assert.True(from.NoFunction);
        Assert.Equal("00003000", from.EntryPoint);
        Assert.Equal("int f(void)", from.Signature);
    }
}

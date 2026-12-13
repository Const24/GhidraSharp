namespace Const24.GhidraSharp.Tests.Contract;

public sealed class DecodeContractTests
{
    [Fact]
    public async Task A_decode_sends_its_count_and_language_and_maps_each_row_and_the_stop()
    {
        var fake = new HappyFake();
        await using var server = await FakeServer.StartAsync(fake);

        var decoded = await server.Client.DecodeInstructionsAsync("00001000", 2, "SuperH:BE:32:SH-2A", ct: TestContext.Current.CancellationToken);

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
        Assert.Empty(fake.Decoded.Context);
        Assert.Equal("SuperH:BE:32:SH-2", decoded.LanguageId);
    }

    [Fact]
    public async Task A_decode_sends_each_context_value_with_its_range_or_with_none()
    {
        var fake = new HappyFake();
        await using var server = await FakeServer.StartAsync(fake);

        await server.Client.DecodeInstructionsAsync(
            "00001000",
            context: [new ContextValue { Register = "vle", Value = 1 }, new ContextValue { Register = "mode", Value = ulong.MaxValue, Start = "1000", End = "1fff" }],
            ct: TestContext.Current.CancellationToken);

        Assert.Equal(
            [("vle", 1UL, "", ""), ("mode", ulong.MaxValue, "1000", "1fff")],
            fake.Decoded!.Context.Select(value => (value.Register, value.Value, value.Start, value.End)));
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

    [Fact]
    public async Task GetFlowBody_sends_the_address_and_the_limit_and_maps_the_body()
    {
        var fake = new HappyFake();
        await using var server = await FakeServer.StartAsync(fake);

        var body = await server.Client.GetFlowBodyAsync("0x2000", 40, TestContext.Current.CancellationToken);

        var asked = fake.FlowBodyAsked!;
        Assert.Equal(("0x2000", 40u), (asked.Address, asked.MaxInstructions));
        Assert.Null(body.HeldBy);
        Assert.Equal("00002000", body.Entry);
        Assert.Equal([("00002000", "00002005"), ("00002010", "00002011")], body.Body.Select(r => (r.Start, r.End)));
        Assert.Equal(8ul, body.Size);
        Assert.Equal(1, body.DecodedInstructions);
        Assert.Equal(["helper", "FUN_00004000"], body.Calls);
        Assert.Equal(["00003000", "00004000"], body.CallEntries);
        Assert.False(body.Truncated);
        Assert.Equal(("00002012", "Unable to resolve constructor"), Assert.Single(body.DecodingStopped.Select(s => (s.Address, s.Reason))));
        var first = body.Instructions[0];
        Assert.Equal(("00002000", "bsr ADDR"), (first.Address, first.MaskedRepresentation));
        Assert.Equal([0xB7, 0xFE], first.Bytes);
        Assert.True(Assert.Single(first.Operands).IsFlowTarget);

        // A function holds the address: its entry, and no body.
        var held = await server.Client.GetFlowBodyAsync("00001000", ct: TestContext.Current.CancellationToken);
        Assert.Equal("00001000", held.HeldBy);
        Assert.Empty(held.Instructions);
    }

    // What the two hashes are of, spelled out: a recorded hash has to stay comparable, so neither may move.
    [Fact]
    public async Task A_flow_bodys_fingerprint_hashes_its_masked_text_and_its_instruction_bytes_and_names_its_callees()
    {
        await using var server = await FakeServer.StartAsync<HappyFake>();
        var body = await server.Client.GetFlowBodyAsync("0x2000", ct: TestContext.Current.CancellationToken);

        var print = CodeFingerprint.Of(body);

        Assert.Equal(2, print.InstructionCount);
        Assert.Equal("v2:" + Hex("bsr ADDR\nrts"u8), print.CodeHash);
        Assert.Equal("b1:" + Hex([0xB7, 0xFE, 0x00, 0x0B]), print.InstructionBytesHash);
        Assert.Equal(1, print.MaskedOperands);
        Assert.Equal(2, print.CalleeCount);
        Assert.Equal(["helper"], print.NamedCallees);
    }

    // A hash of part of a body reads like any other and compares to nothing.
    [Fact]
    public async Task A_flow_body_cut_at_its_limit_or_held_by_a_function_has_no_fingerprint()
    {
        await using var server = await FakeServer.StartAsync<HappyFake>();

        var cut = await server.Client.GetFlowBodyAsync("0x2000", 2, TestContext.Current.CancellationToken);
        Assert.True(cut.Truncated);
        Assert.Throws<ArgumentException>(() => CodeFingerprint.Of(cut));

        var held = await server.Client.GetFlowBodyAsync("00001000", ct: TestContext.Current.CancellationToken);
        Assert.Throws<ArgumentException>(() => CodeFingerprint.Of(held));
    }

    private static string Hex(ReadOnlySpan<byte> hashed) =>
        Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(hashed))[..16];
}

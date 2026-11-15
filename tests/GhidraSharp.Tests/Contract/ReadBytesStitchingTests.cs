namespace Const24.GhidraSharp.Tests.Contract;

/// <summary>
/// The server answers one ReadBytes from at most a fixed chunk, so the client issues as many
/// requests as the caller asked bytes for. Stitching is easy to get subtly wrong — a cursor that
/// advances by the wrong amount silently skips or repeats bytes, and reading past the end of a block
/// must be a short result, not a thrown-away one.
/// </summary>
public sealed class ReadBytesStitchingTests
{
    [Fact]
    public async Task A_read_spanning_three_requests_is_stitched_in_order_with_no_gaps()
    {
        await using var fake = await FakeServer.StartAsync<BoundedMemoryFake>();
        // Three requests, not two: the advance a cumulative-offset bug corrupts is the one computed
        // after the second chunk, and a two-request read stops before ever using it.
        const int Length = BoundedMemoryFake.ChunkLimit * 3;
        var bytes = await fake.Client.ReadBytesAsync("0x1000", Length, TestContext.Current.CancellationToken);

        // Each byte is its own offset, so a mis-advanced cursor shows up as a gap or a repeat.
        Assert.Equal(Enumerable.Range(0, Length).Select(i => (byte)i), bytes);
    }

    [Fact]
    public async Task Reading_past_the_end_returns_what_was_there()
    {
        await using var fake = await FakeServer.StartAsync<BoundedMemoryFake>();
        var bytes = await fake.Client.ReadBytesAsync("0x1000", BoundedMemoryFake.Total * 4,
            TestContext.Current.CancellationToken);

        // The request runs off the end of readable memory; the bytes that existed still come back.
        Assert.Equal(BoundedMemoryFake.Total, bytes.Length);
        Assert.Equal(Enumerable.Range(0, BoundedMemoryFake.Total).Select(i => (byte)i), bytes);
    }

    [Fact]
    public async Task A_first_request_that_fails_still_throws()
    {
        await using var fake = await FakeServer.StartAsync<BoundedMemoryFake>();
        var ex = await Assert.ThrowsAsync<GhidraException>(
            () => fake.Client.ReadBytesAsync("0x9000", 4, TestContext.Current.CancellationToken));
        Assert.Contains("bad address", ex.Message, StringComparison.Ordinal);
    }

    // Going on would take adding a byte count to an address, and stopping reads as memory ending: a caller of a
    // read past that server's chunk would get a short result and be told that is all there is.
    [Fact]
    public async Task A_read_a_server_does_not_say_how_to_go_on_with_is_refused()
    {
        await using var fake = await FakeServer.StartAsync<NoNextAddressFake>();

        await Assert.ThrowsAsync<GhidraServerTooOldException>(
            () => fake.Client.ReadBytesAsync("0x1000", 8, TestContext.Current.CancellationToken));
    }
}

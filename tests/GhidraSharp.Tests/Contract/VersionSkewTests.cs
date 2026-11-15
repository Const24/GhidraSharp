namespace Const24.GhidraSharp.Tests.Contract;

public sealed class VersionSkewTests
{
    [Fact]
    public async Task Calling_an_RPC_an_older_server_lacks_throws_a_helpful_GhidraServerTooOldException()
    {
        // BareFake implements nothing, so every RPC comes back UNIMPLEMENTED — exactly what a
        // server older than the client does for a newer RPC.
        await using var fake = await FakeServer.StartAsync<BareFake>();

        var ex = await Assert.ThrowsAsync<GhidraServerTooOldException>(
            () => fake.Client.ListLanguagesAsync(ct: TestContext.Current.CancellationToken));

        Assert.Contains("does not implement", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    // Without the check every function of the graph would have callees and no way to tell them apart.
    [Fact]
    public async Task Callees_with_no_entries_from_an_older_server_are_refused()
    {
        await using var fake = await FakeServer.StartAsync<CalleesWithoutEntriesFake>();

        await Assert.ThrowsAsync<GhidraServerTooOldException>(
            () => fake.Client.ListFunctionsAsync(includeCalls: true, ct: TestContext.Current.CancellationToken));
    }

    private sealed class CalleesWithoutEntriesFake : Protocol.GhidraSharpService.GhidraSharpServiceBase
    {
        public override Task<Protocol.ListFunctionsReply> ListFunctions(Protocol.ListFunctionsRequest request, Grpc.Core.ServerCallContext context) =>
            Task.FromResult(new Protocol.ListFunctionsReply
            {
                Success = true,
                Functions = { new Protocol.FunctionInfo { Name = "old", EntryAddress = "00001000", Calls = { "callee" } } },
            });
    }
}

namespace Const24.GhidraSharp.Tests.Unit;

public sealed class UnreachableServerTests
{
    [Fact]
    public async Task A_call_to_an_unreachable_server_throws_a_helpful_GhidraException()
    {
        var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        listener.Start();
        var port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port; // nothing is listening on this port once stopped
        listener.Stop();
        await using var client = GhidraClient.Connect($"http://127.0.0.1:{port}");

        var ex = await Assert.ThrowsAsync<GhidraException>(
            () => client.PingAsync(TestContext.Current.CancellationToken));

        // The interceptor should point the user at the server download, not leak a raw RpcException.
        Assert.Contains("releases", ex.Message, StringComparison.OrdinalIgnoreCase);
    }
}

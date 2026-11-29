using System.Net;
using System.Net.Sockets;

namespace Const24.GhidraSharp.Tests.Unit;

public sealed class UnreachableServerTests
{
    [Fact]
    public async Task A_call_to_an_unreachable_server_throws_a_helpful_GhidraException()
    {
        // Bound and never listening, for the whole test: a port released first can be taken by a server another
        // test starts, and that server answers the ping. Windows lets a socket that asks to reuse an address take a
        // bound port unless the holder claims it exclusively.
        using var held = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        if (OperatingSystem.IsWindows())
        {
            held.ExclusiveAddressUse = true;
        }
        held.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var port = ((IPEndPoint)held.LocalEndPoint!).Port;
        Assert.Throws<SocketException>(() => new TcpListener(IPAddress.Loopback, port).Start());
        await using var client = GhidraClient.Connect($"http://127.0.0.1:{port}");

        var ex = await Assert.ThrowsAsync<GhidraException>(
            () => client.PingAsync(TestContext.Current.CancellationToken));

        // The interceptor should point the user at where a server comes from, not leak a raw RpcException.
        Assert.Contains("Const24.GhidraSharp.Server package", ex.Message, StringComparison.Ordinal);
    }
}

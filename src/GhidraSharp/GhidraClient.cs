using Grpc.Core.Interceptors;
using Grpc.Net.Client;
using Const24.GhidraSharp.Protocol;
using ProtoSvc = Const24.GhidraSharp.Protocol.GhidraSharpService;

namespace Const24.GhidraSharp;

/// <summary>
/// Typed C# entry point to a running <c>GhidraSharpServer</c> (Ghidra running as a
/// library) over gRPC. Methods are intent-named and return documented result
/// records; the gRPC wire types never surface.
/// </summary>
/// <remarks>
/// One <see cref="GhidraClient"/> owns one channel; create it once and reuse it.
/// The server holds a single "current program" — call
/// <see cref="OpenProgramAsync"/> before decompiling or querying references.
/// <para>
/// This client needs a running <c>GhidraSharpServer</c>: download
/// <c>ghidrasharp-server</c> from https://github.com/Const24/GhidraSharp/releases
/// and run it, then <see cref="Connect"/> to it — or let <see cref="GhidraServer"/>
/// spawn and own one for you.
/// </para>
/// </remarks>
public sealed partial class GhidraClient : IAsyncDisposable, IDisposable
{
    // List replies (functions/symbols/data types) put the whole result in one
    // message; the default 4 MB receive cap can be exceeded on a large program.
    private const int MaxMessageBytes = 256 * 1024 * 1024;

    private readonly GrpcChannel _channel;
    private readonly ProtoSvc.GhidraSharpServiceClient _client;

    private GhidraClient(GrpcChannel channel, ServerCallWatch? watch = null)
    {
        _channel = channel;
        // The first one named is the outermost, so the watch sees the transport's status first.
        var invoker = watch is null
            ? channel.Intercept(new MissingOrStaleServerInterceptor())
            : channel.Intercept(new MissingOrStaleServerInterceptor(), watch);
        _client = new ProtoSvc.GhidraSharpServiceClient(invoker);
    }

    /// <summary>Connect to a server listening at <paramref name="address"/> (e.g. <c>http://127.0.0.1:50080</c>).</summary>
    /// <param name="address">The server's HTTP/2 base address.</param>
    public static GhidraClient Connect(string address) => new(ChannelTo(address));

    /// <summary>Connect to a server this library started, which <paramref name="watch"/> can ask about itself.</summary>
    internal static GhidraClient ConnectWatched(string address, ServerCallWatch watch)
    {
        var client = new GhidraClient(ChannelTo(address), watch);
        watch.AskThrough(client);
        return client;
    }

    private static GrpcChannel ChannelTo(string address)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        var options = new GrpcChannelOptions
        {
            MaxReceiveMessageSize = MaxMessageBytes,
            // Without this, grpc-dotnet reports a fired token as RpcException(Cancelled) — so every
            // `catch (OperationCanceledException)` a .NET caller writes silently fails to match, and a
            // cancelled call is reported as a server failure instead of a cancellation.
            ThrowOperationCanceledOnCancellation = true,
        };
        return GrpcChannel.ForAddress(address, options);
    }

    /// <summary>Connect using an already-configured channel (custom credentials, handler, etc.).</summary>
    /// <remarks>The client takes ownership: disposing it disposes <paramref name="channel"/>. Unlike
    /// <see cref="Connect"/>, this applies none of its channel options — set
    /// <c>MaxReceiveMessageSize</c> (or large list replies fail with <c>ResourceExhausted</c>) and
    /// <c>ThrowOperationCanceledOnCancellation</c> (or cancellation arrives as an
    /// <c>RpcException</c>, not an <see cref="OperationCanceledException"/>) yourself.</remarks>
    /// <param name="channel">A configured gRPC channel pointing at the server.</param>
    public static GhidraClient FromChannel(GrpcChannel channel)
        => new(channel ?? throw new ArgumentNullException(nameof(channel)));

    /// <summary>Liveness check; returns the Ghidra version the server is running.</summary>
    /// <param name="ct">Cancellation token.</param>
    public async Task<ServerInfo> PingAsync(CancellationToken ct = default)
    {
        var reply = await _client.PingAsync(new PingRequest { Message = "ping" }, cancellationToken: ct);
        return new ServerInfo { GhidraVersion = reply.GhidraVersion, ServerVersion = reply.ServerVersion, ScriptRunning = reply.ScriptRunning };
    }

    /// <inheritdoc/>
    public void Dispose() => _channel.Dispose();

    /// <inheritdoc/>
    public ValueTask DisposeAsync()
    {
        _channel.Dispose();
        return ValueTask.CompletedTask;
    }
}

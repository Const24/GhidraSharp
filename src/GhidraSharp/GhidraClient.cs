using Grpc.Core;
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
/// This client needs a running <c>GhidraSharpServer</c>: let <see cref="GhidraServer"/>
/// spawn and own one for you, or run the launcher in the <c>ghidrasharp-server</c> folder the
/// <c>Const24.GhidraSharp.Server</c> package lays next to your app, then <see cref="Connect"/> to it.
/// </para>
/// </remarks>
public sealed partial class GhidraClient : IAsyncDisposable, IDisposable
{
    // List replies (functions/symbols/data types) put the whole result in one
    // message; the default 4 MB receive cap can be exceeded on a large program.
    private const int MaxMessageBytes = 256 * 1024 * 1024;

    private readonly GrpcChannel _channel;
    private readonly CallInvoker _invoker;
    private readonly ProtoSvc.GhidraSharpServiceClient _client;
    private readonly WireRevisionGate _wire;

    // A pass's client shares its owner's channel, which only the owner closes.
    private readonly bool _ownsChannel = true;

    // A server this library started runs in a folder of the launch's own, so a relative path sent as given would name
    // another file there than it names here. A server someone else started keeps its own folder, and its own reading (B55).
    private bool _sendsFullPaths;

    /// <summary>
    /// Which wire this client speaks: a whole number that goes up whenever a release changes what is sent. Before its
    /// first call other than <see cref="PingAsync"/> a client asks the server for its own number, and a server whose
    /// number is lower, or that gives none, as every server before 0.8.0, is refused with
    /// <see cref="GhidraServerTooOldException"/>. A server with a higher number is taken.
    /// </summary>
    /// <remarks>The ask waits two minutes for an answer and then fails the call as a <see cref="GhidraException"/>. A server
    /// someone else started loads Ghidra under its first Ping, so where that takes longer, await <see cref="PingAsync"/>
    /// first: it waits as long as its token allows, and its answer is the one the next call would have asked for.</remarks>
    public static int WireRevision => WireRevisionGate.Revision;

    private GhidraClient(GrpcChannel channel, ServerCallWatch? watch = null)
    {
        _channel = channel;
        _wire = new WireRevisionGate(channel.CreateCallInvoker());
        // The first one named is the outermost, so the watch sees the transport's status first, and a ping the gate
        // could not get answered fails the call that waited on it as that call's own failure would.
        _invoker = watch is null
            ? channel.Intercept(new MissingOrStaleServerInterceptor(), _wire)
            : channel.Intercept(new MissingOrStaleServerInterceptor(), watch, _wire);
        _client = new ProtoSvc.GhidraSharpServiceClient(_invoker);
    }

    // The client of a pass: its owner's in everything but the pass each of its calls names (B78).
    private GhidraClient(GhidraClient owner, string pass)
    {
        _channel = owner._channel;
        _ownsChannel = false;
        _wire = owner._wire;
        _sendsFullPaths = owner._sendsFullPaths;
        _invoker = owner._invoker.Intercept(headers =>
        {
            headers.Add(PassKey, pass);
            return headers;
        });
        _client = new ProtoSvc.GhidraSharpServiceClient(_invoker);
    }

    private const string PassKey = "ghidrasharp-pass";

    /// <summary>Connect to a server listening at <paramref name="address"/> (e.g. <c>http://127.0.0.1:50080</c>).</summary>
    /// <param name="address">The server's HTTP/2 base address.</param>
    public static GhidraClient Connect(string address) => new(ChannelTo(address));

    /// <summary>Connect to a server this library started, which <paramref name="watch"/> can ask about itself.</summary>
    internal static GhidraClient ConnectWatched(string address, ServerCallWatch watch)
    {
        var client = new GhidraClient(ChannelTo(address), watch) { _sendsFullPaths = true };
        watch.AskThrough(client);
        return client;
    }

    private string OnDisk(string path) => _sendsFullPaths && !string.IsNullOrWhiteSpace(path) ? Path.GetFullPath(path) : path;

    private static GrpcChannel ChannelTo(string address)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        var options = new GrpcChannelOptions
        {
            MaxReceiveMessageSize = MaxMessageBytes,
            // Without this, grpc-dotnet reports a fired token as RpcException(Cancelled) — so every
            // `catch (OperationCanceledException)` a .NET caller writes silently fails to match, and a
            // canceled call is reported as a server failure instead of a cancellation.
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

    /// <summary>What a start asks after its first Ping: that the server it started speaks this client's wire.</summary>
    internal Task EnsureWireRevisionAsync(CancellationToken ct) => _wire.EnsureAsync(ct);

    /// <summary>Liveness check; returns the Ghidra version the server is running. The one call a server of any age answers:
    /// it is not held back for a server older than this client, whose <see cref="ServerInfo.ServerVersion"/> says which it is.</summary>
    /// <param name="ct">Cancellation token.</param>
    public async Task<ServerInfo> PingAsync(CancellationToken ct = default)
    {
        var reply = await _client.PingAsync(new PingRequest { Message = "ping" }, cancellationToken: ct);
        return new ServerInfo { GhidraVersion = reply.GhidraVersion, ServerVersion = reply.ServerVersion, ScriptRunning = reply.ScriptRunning };
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        if (_ownsChannel)
        {
            _channel.Dispose();
        }
    }

    /// <inheritdoc/>
    public ValueTask DisposeAsync()
    {
        Dispose();
        return ValueTask.CompletedTask;
    }
}

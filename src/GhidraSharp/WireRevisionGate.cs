using Const24.GhidraSharp.Protocol;
using Grpc.Core;
using Grpc.Core.Interceptors;
using ProtoSvc = Const24.GhidraSharp.Protocol.GhidraSharpService;

namespace Const24.GhidraSharp;

/// <summary>
/// Lets no call but <c>Ping</c> reach a server until that server has said it speaks this client's wire or a later one.
/// An older server reads a message's new fields as nothing and answers as if they were not sent, so only a refusal
/// before the first call keeps a request from being half understood. Sits next to the transport, so a ping that fails
/// comes back through the other interceptors as the failure of the call that waited on it.
/// </summary>
internal sealed class WireRevisionGate(CallInvoker transport) : Interceptor
{
    /// <summary>
    /// Which wire this client speaks: the number in the server's <c>wire-revision</c> resource, and one more whenever
    /// <c>proto/ghidrasharp.proto</c> changes what is sent. <c>WireRevisionTests</c> holds the two numbers and the proto together.
    /// </summary>
    internal const int Revision = 1;

    // A server someone else started loads Ghidra under its first Ping, which is what a start's own timeout allows for.
    // No setting raises it: a caller's own PingAsync waits by the caller's token, and WatchAsync takes its answer.
    internal static readonly TimeSpan HandshakeLimit = TimeSpan.FromSeconds(120);

    private readonly ProtoSvc.GhidraSharpServiceClient _server = new(transport);
    private readonly Lock _gate = new();
    private Task? _handshake;
    private volatile bool _verified;

    /// <summary>Returns once the server is known to speak this wire. Only <paramref name="waiter"/>'s own wait ends with its token.</summary>
    /// <exception cref="GhidraServerTooOldException">The server speaks an older wire, or does not say which.</exception>
    public Task EnsureAsync(CancellationToken waiter)
    {
        if (_verified)
        {
            return Task.CompletedTask;
        }
        Task shared;
        lock (_gate)
        {
            // A handshake that failed, or one an Unavailable has since put in doubt, is not an answer: only "it speaks this wire" is kept.
            if (_handshake is null || _handshake.IsCompleted)
            {
                // On the pool, so nothing of it runs under this lock or on a caller's context.
                _handshake = Task.Run(HandshakeAsync, CancellationToken.None);
            }
            shared = _handshake;
        }
        return shared.WaitAsync(waiter);
    }

    // Under no caller's token: the callers waiting on it are several, and the one who leaves must not end it for the rest.
    private async Task HandshakeAsync()
    {
        using var limit = new CancellationTokenSource(HandshakeLimit);
        PingReply reply;
        try
        {
            reply = await _server.PingAsync(new PingRequest { Message = "wire" }, cancellationToken: limit.Token).ConfigureAwait(false);
        }
        catch (Exception e) when (limit.IsCancellationRequested && e is OperationCanceledException or RpcException { StatusCode: StatusCode.Cancelled })
        {
            throw new GhidraException(
                $"The GhidraSharpServer answered no Ping in {HandshakeLimit.TotalSeconds:0} seconds, so this client cannot tell which wire it speaks " +
                "and sent it nothing else. Ping is answered while the engine works, so the server is stuck or still loading Ghidra. " +
                "For one still loading, await PingAsync first: it waits as long as its caller does, and its answer lets the next call through.", e);
        }
        if (reply.WireRevision < Revision)
        {
            throw TooOld(reply);
        }
        _verified = true;
    }

    private static GhidraServerTooOldException TooOld(PingReply reply)
    {
        var speaks = reply.WireRevision == 0
            ? "does not say which wire it speaks, as every server before 0.8.0"
            : $"speaks wire revision {reply.WireRevision.ToString(System.Globalization.CultureInfo.InvariantCulture)}";
        var version = reply.ServerVersion.Length == 0 ? "" : $", version {reply.ServerVersion},";
        return new GhidraServerTooOldException(
            $"The GhidraSharpServer{version} {speaks}, and this client speaks revision {Revision.ToString(System.Globalization.CultureInfo.InvariantCulture)}. " +
            "An older server drops what it does not know without a word, so nothing was sent to it. Use the server of this client's " +
            "version: the Const24.GhidraSharp.Server package, or ghidrasharp-server from https://github.com/Const24/GhidraSharp/releases.");
    }

    public override AsyncUnaryCall<TResponse> AsyncUnaryCall<TRequest, TResponse>(
        TRequest request,
        ClientInterceptorContext<TRequest, TResponse> context,
        AsyncUnaryCallContinuation<TRequest, TResponse> continuation)
    {
        // Ping is how the server is asked at all, by this gate, by a start and by the call watch.
        if (_verified || context.Method.Name == "Ping")
        {
            var call = continuation(request, context);
            return new AsyncUnaryCall<TResponse>(WatchAsync(call.ResponseAsync), call.ResponseHeadersAsync, call.GetStatus, call.GetTrailers, call.Dispose);
        }
        var held = new Held<AsyncUnaryCall<TResponse>>(this, () => continuation(request, context), context.Options.CancellationToken);
        return new AsyncUnaryCall<TResponse>(
            ReplyAsync(held),
            Unwatched(HeadersAsync(held, static call => call.ResponseHeadersAsync)),
            () => held.Ask(static call => call.GetStatus()),
            () => held.Ask(static call => call.GetTrailers()),
            () => held.Dispose(static call => call.Dispose()));
    }

    public override AsyncServerStreamingCall<TResponse> AsyncServerStreamingCall<TRequest, TResponse>(
        TRequest request,
        ClientInterceptorContext<TRequest, TResponse> context,
        AsyncServerStreamingCallContinuation<TRequest, TResponse> continuation)
    {
        if (_verified)
        {
            var call = continuation(request, context);
            return new AsyncServerStreamingCall<TResponse>(
                new WatchedReader<TResponse>(this, Task.FromResult(call.ResponseStream)), call.ResponseHeadersAsync, call.GetStatus, call.GetTrailers, call.Dispose);
        }
        var held = new Held<AsyncServerStreamingCall<TResponse>>(this, () => continuation(request, context), context.Options.CancellationToken);
        return new AsyncServerStreamingCall<TResponse>(
            new WatchedReader<TResponse>(this, Unwatched(StreamAsync(held))),
            Unwatched(HeadersAsync(held, static call => call.ResponseHeadersAsync)),
            () => held.Ask(static call => call.GetStatus()),
            () => held.Ask(static call => call.GetTrailers()),
            () => held.Dispose(static call => call.Dispose()));
    }

    private async Task<TResponse> ReplyAsync<TResponse>(Held<AsyncUnaryCall<TResponse>> held) =>
        await WatchAsync((await held.Call.ConfigureAwait(false)).ResponseAsync).ConfigureAwait(false);

    private static async Task<IAsyncStreamReader<TResponse>> StreamAsync<TResponse>(Held<AsyncServerStreamingCall<TResponse>> held) =>
        (await held.Call.ConfigureAwait(false)).ResponseStream;

    private static async Task<Metadata> HeadersAsync<TCall>(Held<TCall> held, Func<TCall, Task<Metadata>> headers)
        where TCall : class =>
        await headers(await held.Call.ConfigureAwait(false)).ConfigureAwait(false);

    // A caller that reads only the reply never looks at these, and a refusal there would surface as an unobserved failure.
    private static Task<T> Unwatched<T>(Task<T> task)
    {
        _ = task.ContinueWith(static t => _ = t.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
        return task;
    }

    private async Task<TResponse> WatchAsync<TResponse>(Task<TResponse> reply)
    {
        try
        {
            var answer = await reply.ConfigureAwait(false);
            if (answer is PingReply ping)
            {
                // Any Ping says which server is there now, whoever asked.
                _verified = ping.WireRevision >= Revision;
            }
            return answer;
        }
        catch (RpcException e) when (e.StatusCode == StatusCode.Unavailable)
        {
            Doubt();
            throw;
        }
    }

    // What answers at this address next need not be the server that was asked before: it is asked again.
    private void Doubt() => _verified = false;

    /// <summary>A call that is sent once the server has passed, or never.</summary>
    private sealed class Held<TCall> where TCall : class
    {
        private readonly Lock _gate = new();
        private bool _disposed;
        private TCall? _sent;

        public Held(WireRevisionGate gate, Func<TCall> send, CancellationToken caller)
        {
            Call = SendAsync(gate, send, caller);
        }

        public Task<TCall> Call { get; }

        public T Ask<T>(Func<TCall, T> about) => Call.IsCompletedSuccessfully
            ? about(Call.Result)
            : throw new InvalidOperationException("This call has not been sent: it waits for the server to say which wire it speaks.");

        private async Task<TCall> SendAsync(WireRevisionGate gate, Func<TCall> send, CancellationToken caller)
        {
            await gate.EnsureAsync(caller).ConfigureAwait(false);
            lock (_gate)
            {
                ObjectDisposedException.ThrowIf(_disposed, typeof(TCall));
                return _sent = send();
            }
        }

        public void Dispose(Action<TCall> dispose)
        {
            lock (_gate)
            {
                _disposed = true;
                if (_sent is not null)
                {
                    dispose(_sent);
                }
            }
        }
    }

    private sealed class WatchedReader<TResponse>(WireRevisionGate gate, Task<IAsyncStreamReader<TResponse>> stream) : IAsyncStreamReader<TResponse>
    {
        public TResponse Current => stream.IsCompletedSuccessfully ? stream.Result.Current : default!;

        public async Task<bool> MoveNext(CancellationToken cancellationToken)
        {
            var inner = await stream.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                return await inner.MoveNext(cancellationToken).ConfigureAwait(false);
            }
            catch (RpcException e) when (e.StatusCode == StatusCode.Unavailable)
            {
                gate.Doubt();
                throw;
            }
        }
    }
}

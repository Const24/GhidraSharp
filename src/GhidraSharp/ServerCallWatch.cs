using Grpc.Core;
using Grpc.Core.Interceptors;

namespace Const24.GhidraSharp;

/// <summary>
/// What the client of a server this library started knows and any other client cannot: there is a process
/// behind the channel, and it can be asked. Sits next to the channel, so it sees the transport's own status
/// before <see cref="MissingOrStaleServerInterceptor"/> turns "unreachable" into advice to start a server.
/// </summary>
internal sealed class ServerCallWatch(GhidraServer server) : Interceptor
{
    public override AsyncUnaryCall<TResponse> AsyncUnaryCall<TRequest, TResponse>(
        TRequest request,
        ClientInterceptorContext<TRequest, TResponse> context,
        AsyncUnaryCallContinuation<TRequest, TResponse> continuation)
    {
        var call = continuation(request, context);
        return new AsyncUnaryCall<TResponse>(
            ReplyAsync(call.ResponseAsync, context.Method.Name),
            call.ResponseHeadersAsync,
            call.GetStatus,
            call.GetTrailers,
            call.Dispose);
    }

    public override AsyncServerStreamingCall<TResponse> AsyncServerStreamingCall<TRequest, TResponse>(
        TRequest request,
        ClientInterceptorContext<TRequest, TResponse> context,
        AsyncServerStreamingCallContinuation<TRequest, TResponse> continuation)
    {
        var call = continuation(request, context);
        return new AsyncServerStreamingCall<TResponse>(
            new WatchedReader<TResponse>(call.ResponseStream, context.Method.Name, server),
            call.ResponseHeadersAsync,
            call.GetStatus,
            call.GetTrailers,
            call.Dispose);
    }

    private async Task<TResponse> ReplyAsync<TResponse>(Task<TResponse> reply, string method)
    {
        try
        {
            return await reply.ConfigureAwait(false);
        }
        catch (RpcException ex) when (MayMeanItsGone(ex.StatusCode))
        {
            throw await server.ExplainAsync(ex, method).ConfigureAwait(false);
        }
    }

    // Unavailable is what a death measured on 2026-11-01 gives, a call in flight or a call after. The others
    // are what the transport has for a connection torn mid-reply, and the process is asked before any is believed.
    private static bool MayMeanItsGone(StatusCode status) =>
        status is StatusCode.Unavailable or StatusCode.Internal or StatusCode.Unknown;

    private sealed class WatchedReader<TResponse>(IAsyncStreamReader<TResponse> inner, string method, GhidraServer server)
        : IAsyncStreamReader<TResponse>
    {
        public TResponse Current => inner.Current;

        public async Task<bool> MoveNext(CancellationToken cancellationToken)
        {
            try
            {
                return await inner.MoveNext(cancellationToken).ConfigureAwait(false);
            }
            catch (RpcException ex) when (MayMeanItsGone(ex.StatusCode))
            {
                throw await server.ExplainAsync(ex, method).ConfigureAwait(false);
            }
        }
    }
}

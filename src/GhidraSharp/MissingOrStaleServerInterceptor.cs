using Grpc.Core;
using Grpc.Core.Interceptors;

namespace Const24.GhidraSharp;

/// <summary>
/// Turns the gRPC failures whose raw form misleads into a <see cref="GhidraException"/> that says
/// what to do: <see cref="StatusCode.Unavailable"/> (no server reachable),
/// <see cref="StatusCode.Unimplemented"/> (the server is older than the client and lacks the called
/// RPC), <see cref="StatusCode.ResourceExhausted"/> (a reply past the message cap), and
/// <see cref="StatusCode.FailedPrecondition"/> (a call a pass has no place for, in the server's words). Every other
/// status keeps its <see cref="RpcException"/> — flattening them all would throw away the status
/// code, which is the only machine-readable thing a transport failure carries.
/// Covers unary and server-streaming calls — the only shapes the client uses.
/// </summary>
internal sealed class MissingOrStaleServerInterceptor : Interceptor
{
    private static readonly StatusCode[] Translated =
        [StatusCode.Unavailable, StatusCode.Unimplemented, StatusCode.ResourceExhausted, StatusCode.FailedPrecondition];

    private const string Unreachable =
        "Could not reach a GhidraSharpServer. Start one — GhidraServer.StartAsync(...) spawns it, or run the launcher in " +
        "the ghidrasharp-server folder the Const24.GhidraSharp.Server package lays next to your app — then retry.";

    private static GhidraException Translate(RpcException ex, string method)
    {
        if (ex.StatusCode == StatusCode.Unavailable)
        {
            return new GhidraException(Unreachable, ex);
        }
        if (ex.StatusCode == StatusCode.FailedPrecondition)
        {
            return new GhidraException($"{method} failed: {ex.Status.Detail}", ex);
        }
        if (ex.StatusCode == StatusCode.ResourceExhausted)
        {
            // Hit by whole-program list replies on very large binaries. The raw gRPC text names a byte
            // limit and no remedy, which reads like a bug rather than "ask for less at a time".
            return new GhidraException(
                $"The reply to '{method}' exceeded the message size limit. Narrow the request (a filter, " +
                "a smaller range or limit), or raise MaxReceiveMessageSize on a channel passed to " +
                "GhidraClient.FromChannel.", ex);
        }
        return new GhidraServerTooOldException(
            $"The GhidraSharpServer does not implement '{method}'. It is most likely older than " +
            $"this client — {GhidraServerTooOldException.Remedy}.", ex);
    }

    public override AsyncUnaryCall<TResponse> AsyncUnaryCall<TRequest, TResponse>(
        TRequest request,
        ClientInterceptorContext<TRequest, TResponse> context,
        AsyncUnaryCallContinuation<TRequest, TResponse> continuation)
    {
        var call = continuation(request, context);
        return new AsyncUnaryCall<TResponse>(
            HandleAsync(call.ResponseAsync, context.Method.Name),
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
            new TranslatingReader<TResponse>(call.ResponseStream, context.Method.Name),
            call.ResponseHeadersAsync,
            call.GetStatus,
            call.GetTrailers,
            call.Dispose);
    }

    private static async Task<TResponse> HandleAsync<TResponse>(Task<TResponse> inner, string method)
    {
        try
        {
            return await inner.ConfigureAwait(false);
        }
        catch (RpcException ex) when (Array.IndexOf(Translated, ex.StatusCode) >= 0)
        {
            throw Translate(ex, method);
        }
    }

    private sealed class TranslatingReader<TResponse>(IAsyncStreamReader<TResponse> inner, string method)
        : IAsyncStreamReader<TResponse>
    {
        public TResponse Current => inner.Current;

        public async Task<bool> MoveNext(CancellationToken cancellationToken)
        {
            try
            {
                return await inner.MoveNext(cancellationToken).ConfigureAwait(false);
            }
            catch (RpcException ex) when (ex.StatusCode is StatusCode.Unavailable or StatusCode.Unimplemented or StatusCode.FailedPrecondition)
            {
                throw Translate(ex, method);
            }
        }
    }
}

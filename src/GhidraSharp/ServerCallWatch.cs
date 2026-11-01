using System.Globalization;
using Grpc.Core;
using Grpc.Core.Interceptors;

namespace Const24.GhidraSharp;

/// <summary>
/// What the client of a server this library started knows and any other client cannot: there is a process
/// behind the channel, and it can be asked, or ended. Sits next to the channel, so it sees the transport's own
/// status before <see cref="MissingOrStaleServerInterceptor"/> turns "unreachable" into advice to start a server.
/// </summary>
internal sealed class ServerCallWatch : Interceptor, IDisposable
{
    // How long these run says nothing about their health: a script is arbitrary code, an import is a whole analysis,
    // and the sweep is a stream over a whole program. An open and a language list come before there is anything to lose,
    // and one of them carries Ghidra's own start-up. A call behind any of these is only waiting on the engine lock.
    private static readonly HashSet<string> NoLimit = new(StringComparer.Ordinal)
    {
        "RunScript", "CreateProject", "DecompileFunctions", "OpenProgram", "ListLanguages",
    };

    private static readonly long ShortestTick = TimeSpan.FromMilliseconds(100).Ticks;
    private static readonly long LongestTick = TimeSpan.FromSeconds(5).Ticks;

    private readonly GhidraServer _server;
    private readonly Lock _gate = new();
    private readonly List<LimitedCall> _limited = [];
    private readonly string _limitText = "";
    private readonly int _ticksToLimit;
    private readonly Timer? _timer;
    private int _noLimitRunning;

    /// <param name="server">The server behind the channel.</param>
    /// <param name="callLimit">How long a call may go unanswered before the server is killed, or <c>null</c> for no limit.</param>
    public ServerCallWatch(GhidraServer server, TimeSpan? callLimit)
    {
        _server = server;
        if (callLimit is { } limit && limit > TimeSpan.Zero)
        {
            // Ticks of a timer rather than a clock read, so a machine asleep mid-call does not wake to a kill:
            // no tick fires while it sleeps, or while this process cannot run.
            var tick = TimeSpan.FromTicks(Math.Clamp(limit.Ticks / 20, ShortestTick, LongestTick));
            _ticksToLimit = (int)Math.Ceiling(limit / tick);
            _limitText = limit.TotalSeconds.ToString("0.#", CultureInfo.InvariantCulture);
            _timer = new Timer(OnTick, null, tick, tick);
        }
    }

    public void Dispose() => _timer?.Dispose();

    public override AsyncUnaryCall<TResponse> AsyncUnaryCall<TRequest, TResponse>(
        TRequest request,
        ClientInterceptorContext<TRequest, TResponse> context,
        AsyncUnaryCallContinuation<TRequest, TResponse> continuation)
    {
        var running = Begin(context.Method.Name);
        var call = continuation(request, context);
        return new AsyncUnaryCall<TResponse>(
            ReplyAsync(call.ResponseAsync, context.Method.Name, running),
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
        var running = Begin(context.Method.Name);
        var call = continuation(request, context);
        var ended = 0;
        return new AsyncServerStreamingCall<TResponse>(
            new WatchedReader<TResponse>(call.ResponseStream, context.Method.Name, _server),
            call.ResponseHeadersAsync,
            call.GetStatus,
            call.GetTrailers,
            () =>
            {
                call.Dispose();
                if (Interlocked.Exchange(ref ended, 1) == 0)
                {
                    End(running);
                }
            });
    }

    private async Task<TResponse> ReplyAsync<TResponse>(Task<TResponse> reply, string method, LimitedCall? running)
    {
        try
        {
            return await reply.ConfigureAwait(false);
        }
        catch (RpcException ex) when (MayMeanItsGone(ex.StatusCode))
        {
            throw await _server.ExplainAsync(ex, method).ConfigureAwait(false);
        }
        finally
        {
            End(running);
        }
    }

    // Unavailable is what a death measured on 2026-11-01 gives, a call in flight or a call after. The others
    // are what the transport has for a connection torn mid-reply, and the process is asked before any is believed.
    private static bool MayMeanItsGone(StatusCode status) =>
        status is StatusCode.Unavailable or StatusCode.Internal or StatusCode.Unknown;

    private LimitedCall? Begin(string method)
    {
        lock (_gate)
        {
            if (NoLimit.Contains(method))
            {
                _noLimitRunning++;
                return null;
            }
            var call = new LimitedCall(method);
            _limited.Add(call);
            return call;
        }
    }

    private void End(LimitedCall? call)
    {
        lock (_gate)
        {
            if (call is null)
            {
                _noLimitRunning--;
            }
            else
            {
                _limited.Remove(call);
            }
        }
    }

    private void OnTick(object? state)
    {
        LimitedCall? overrun = null;
        lock (_gate)
        {
            if (_noLimitRunning > 0)
            {
                return;
            }
            foreach (var call in _limited)
            {
                if (++call.Ticks >= _ticksToLimit)
                {
                    overrun ??= call;
                }
            }
        }
        if (overrun is not null)
        {
            _timer?.Dispose();
            _server.KillFor($"'{overrun.Method}' did not return within {_limitText} seconds");
        }
    }

    private sealed class LimitedCall(string method)
    {
        public string Method => method;

        public int Ticks { get; set; }
    }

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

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

    private readonly Action<string> _killFor;
    private readonly Func<RpcException, string, Task<Exception>> _explain;
    private readonly Lock _gate = new();
    private readonly List<LimitedCall> _limited = [];
    private readonly string _limitText = "";
    private readonly int _ticksToLimit;
    private readonly Timer? _timer;
    private int _noLimitRunning;
    private int _ticksSinceAnswer;

    /// <param name="killFor">Ends the server, given why.</param>
    /// <param name="explain">What a failure the transport reports should say, once the process has been asked, given the method.</param>
    /// <param name="callLimit">How long a call may go unanswered before the server is killed, or <c>null</c> for no limit.</param>
    public ServerCallWatch(Action<string> killFor, Func<RpcException, string, Task<Exception>> explain, TimeSpan? callLimit)
    {
        _killFor = killFor;
        _explain = explain;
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
            new WatchedReader<TResponse>(call.ResponseStream, context.Method.Name, _explain, () => Answered(context.Method.Name)),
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
            var answer = await reply.ConfigureAwait(false);
            Answered(method);
            return answer;
        }
        catch (RpcException ex) when (MayMeanItsGone(ex.StatusCode))
        {
            throw await _explain(ex, method).ConfigureAwait(false);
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
                if (_limited.Count == 0)
                {
                    _ticksSinceAnswer = 0;
                }
            }
        }
    }

    // Every engine call takes one lock, so a reply says the engine got as far as this call, and a call waiting
    // behind it is waiting on that engine and not on a stuck one. Ping alone is answered off the lock.
    private void Answered(string method)
    {
        if (method != "Ping")
        {
            lock (_gate)
            {
                _ticksSinceAnswer = 0;
            }
        }
    }

    private void OnTick(object? state)
    {
        LimitedCall? overrun = null;
        lock (_gate)
        {
            if (_noLimitRunning > 0 || _limited.Count == 0)
            {
                return;
            }
            if (++_ticksSinceAnswer >= _ticksToLimit)
            {
                overrun = _limited[0];
            }
        }
        if (overrun is not null)
        {
            _timer?.Dispose();
            _killFor($"nothing was answered for {_limitText} seconds, with '{overrun.Method}' waiting");
        }
    }

    private sealed class LimitedCall(string method)
    {
        public string Method => method;
    }

    private sealed class WatchedReader<TResponse>(IAsyncStreamReader<TResponse> inner, string method, Func<RpcException, string, Task<Exception>> explain, Action answered)
        : IAsyncStreamReader<TResponse>
    {
        public TResponse Current => inner.Current;

        public async Task<bool> MoveNext(CancellationToken cancellationToken)
        {
            try
            {
                var more = await inner.MoveNext(cancellationToken).ConfigureAwait(false);
                answered();
                return more;
            }
            catch (RpcException ex) when (MayMeanItsGone(ex.StatusCode))
            {
                throw await explain(ex, method).ConfigureAwait(false);
            }
        }
    }
}

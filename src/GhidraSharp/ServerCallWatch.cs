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
    // How long these run says nothing about their health: a script is arbitrary code, an import and an analysis run are a
    // whole analysis, and the sweep is a stream over a whole program. An open and a language list come before there is
    // anything to lose, and the first Ping carries Ghidra's own start-up, under the start's own deadline.
    private static readonly HashSet<string> NoLimit = new(StringComparer.Ordinal)
    {
        "RunScript", "CreateProject", "Analyze", "DecompileFunctions", "OpenProgram", "ListLanguages", "Ping",
    };

    private static readonly long ShortestTick = TimeSpan.FromMilliseconds(100).Ticks;
    private static readonly long LongestTick = TimeSpan.FromSeconds(5).Ticks;
    private static readonly TimeSpan PatienceWithAPing = TimeSpan.FromSeconds(5);

    private readonly Action<string> _killFor;
    private readonly Func<RpcException, string, Task<Exception>> _explain;
    private readonly Lock _gate = new();
    private readonly List<WaitingCall> _waiting = [];   // oldest first
    private readonly string _limitText = "";
    private readonly int _ticksToLimit;
    private readonly Timer? _timer;

    // One count for the engine and not one per call: a wait in a queue is no fault of the engine, and a retry is no
    // fresh start for it (B23).
    private int _ticksSinceAnswer;
    private GhidraClient? _client;
    private bool _asking;
    private bool _disposed;

    /// <param name="killFor">Ends the server, given why.</param>
    /// <param name="explain">What a failure the transport reports should say, once the process has been asked, given the method.</param>
    /// <param name="callLimit">How long the server may answer nothing while a call waits on it before it is killed, or <c>null</c> for no limit.</param>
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

    public void Dispose()
    {
        lock (_gate)
        {
            _disposed = true;
        }
        _timer?.Dispose();
    }

    /// <summary>The client this watch sits in, through which it asks the engine before a kill.</summary>
    public void AskThrough(GhidraClient client) => _client = client;

    /// <summary>The latest call its caller gave up on, if the engine has answered nothing since.</summary>
    public string? GivenUp
    {
        get => Volatile.Read(ref field);
        private set => Volatile.Write(ref field, value);
    }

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
        var method = context.Method.Name;
        var running = Begin(method);
        var call = continuation(request, context);
        var ended = 0;
        return new AsyncServerStreamingCall<TResponse>(
            new WatchedReader<TResponse>(call.ResponseStream, method, _explain, OnReply, () => GaveUp(method)),
            call.ResponseHeadersAsync,
            call.GetStatus,
            call.GetTrailers,
            () =>
            {
                call.Dispose();
                EndOnce();
            });

        // A pass's stream says one thing and is then held open for as long as the pass, and nobody waits on it (B78).
        void OnReply()
        {
            Answered(method);
            if (method == "BeginPass")
            {
                EndOnce();
            }
        }

        void EndOnce()
        {
            if (Interlocked.Exchange(ref ended, 1) == 0)
            {
                End(running);
            }
        }
    }

    private async Task<TResponse> ReplyAsync<TResponse>(Task<TResponse> reply, string method, WaitingCall running)
    {
        try
        {
            var answer = await reply.ConfigureAwait(false);
            Answered(method);
            return answer;
        }
        catch (Exception ex) when (IsCancel(ex))
        {
            GaveUp(method);
            throw;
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
    private static bool IsCancel(Exception ex) =>
        ex is OperationCanceledException or RpcException { StatusCode: StatusCode.Cancelled };

    // Canceling ends the wait and not the work: the engine holds its lock until the call is through, and a sweep,
    // which takes the lock a function at a time, until the function it is on is (B45).
    private void GaveUp(string method) => GivenUp = method;

    private static bool MayMeanItsGone(StatusCode status) =>
        status is StatusCode.Unavailable or StatusCode.Internal or StatusCode.Unknown;

    private WaitingCall Begin(string method)
    {
        lock (_gate)
        {
            var call = new WaitingCall(method);
            _waiting.Add(call);
            return call;
        }
    }

    private void End(WaitingCall call)
    {
        lock (_gate)
        {
            _waiting.Remove(call);
        }
    }

    // Every engine call takes one lock, a sweep once for each function it sends, so a reply says the engine got as
    // far as this call, and a call waiting behind it is waiting on that engine and not on a stuck one. Ping alone is
    // answered off the lock.
    private void Answered(string method)
    {
        if (method != "Ping")
        {
            lock (_gate)
            {
                _ticksSinceAnswer = 0;
                GivenUp = null;
            }
        }
    }

    private void OnTick(object? state)
    {
        WaitingCall? overrun = null;
        var askFirst = false;
        lock (_gate)
        {
            // Nobody asking is not silence. A long call first in line is rightly silent, and what is behind it only
            // waits for it, or behind a sweep for the function it is on (B45), but a long call behind anything else is
            // waiting too, and stops no count.
            if (_asking || _waiting.Count == 0 || NoLimit.Contains(_waiting[0].Method))
            {
                return;
            }
            if (++_ticksSinceAnswer >= _ticksToLimit)
            {
                overrun = _waiting[0];
                // Only with a script in line: the limit is the way out of a script whose caller has left, so one nobody waits on is not asked about (B25).
                askFirst = _asking = _waiting.Exists(call => call.Method == "RunScript");
            }
        }
        if (askFirst)
        {
            _ = AskThenKillAsync(overrun!);
        }
        else if (overrun is not null)
        {
            Kill(overrun);
        }
    }

    // A call sent just before a script can lose the race for the engine's lock, and it then stands first in line, is
    // no script, and only waits for the script (B27).
    private async Task AskThenKillAsync(WaitingCall overrun)
    {
        var scriptHoldsTheEngine = await AScriptHoldsTheEngineAsync().ConfigureAwait(false);
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }
            if (scriptHoldsTheEngine)
            {
                _ticksSinceAnswer = 0;
            }
            // Or a reply came while this asked, and restarted the count itself.
            if (_ticksSinceAnswer < _ticksToLimit)
            {
                _asking = false;
                return;
            }
        }
        Kill(overrun);
    }

    private async Task<bool> AScriptHoldsTheEngineAsync()
    {
        using var patience = new CancellationTokenSource(PatienceWithAPing);
        try
        {
            return (await _client!.PingAsync(patience.Token).ConfigureAwait(false)).ScriptRunning;
        }
        catch (Exception)
        {
            return false;   // frozen or gone, and neither can vouch for a script
        }
    }

    private void Kill(WaitingCall overrun)
    {
        _timer?.Dispose();
        _killFor($"nothing was answered for {_limitText} seconds, with '{overrun.Method}' waiting");
    }

    private sealed class WaitingCall(string method)
    {
        public string Method => method;
    }

    private sealed class WatchedReader<TResponse>(IAsyncStreamReader<TResponse> inner, string method, Func<RpcException, string, Task<Exception>> explain, Action answered, Action gaveUp)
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
            catch (Exception ex) when (IsCancel(ex))
            {
                gaveUp();
                throw;
            }
            catch (RpcException ex) when (MayMeanItsGone(ex.StatusCode))
            {
                throw await explain(ex, method).ConfigureAwait(false);
            }
        }
    }
}

using System.Threading.Channels;

namespace Const24.GhidraSharp;

/// <summary>Per-item outcome of a <see cref="GhidraServerPool.ForEachAsync{T}"/> batch.</summary>
public readonly record struct PoolResult<T>(T Item, bool IsSuccess, Exception? Error);

/// <summary>Progress snapshot for an in-flight pool batch (for <see cref="IProgress{T}"/>).</summary>
public readonly record struct PoolProgress(int Done, int Total, int Failed);

/// <summary>
/// Owns N independent <see cref="GhidraServer"/> instances (N JVMs) and distributes batch
/// work across them — process-level parallelism for whole-corpus operations.
/// </summary>
/// <remarks>
/// A single server is single-program and serialized by design (Ghidra analysis isn't safe for
/// concurrent multi-program work in one JVM). Parallelism therefore means N separate servers.
/// Each item is handled by exactly one server for its whole duration: a <see cref="Channel{T}"/>
/// feeds N workers, each owning its own server and pulling items — so two items never land on
/// the same server at once. A worker whose server process dies restarts it and retries the item
/// once, so the pool stays at N and the batch finishes.
/// </remarks>
public sealed class GhidraServerPool : IAsyncDisposable
{
    private const int MaxConsecutiveRestartFailures = 3;

    private readonly GhidraServer[] _servers;
    private readonly GhidraServerOptions _serverOptions;
    // Serializes slot replacement against disposal: a worker restarting a slot must never
    // publish a fresh server after DisposeAsync has swept the array (an orphaned JVM).
    private readonly SemaphoreSlim _lifecycle = new(1, 1);
    private bool _disposed;
    private int _batchRunning;
    private int _consecutiveRestartFailures;

    private GhidraServerPool(GhidraServer[] servers, GhidraServerOptions serverOptions)
    {
        _servers = servers;
        _serverOptions = serverOptions;
    }

    /// <summary>Number of servers in the pool.</summary>
    public int Size => _servers.Length;

    /// <summary>The pooled servers (slots; a slot's server is replaced if it is restarted).</summary>
    public IReadOnlyList<GhidraServer> Servers => _servers;

    /// <summary>Spawn <paramref name="size"/> servers in parallel (each its own JVM + free port);
    /// returns once all are listening. If any fails to start, the ones that came up are stopped.</summary>
    public static async Task<GhidraServerPool> StartAsync(
        int size, GhidraServerOptions serverOptions, CancellationToken ct = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(size);
        ArgumentNullException.ThrowIfNull(serverOptions);

        var tasks = new Task<GhidraServer>[size];
        for (var i = 0; i < size; i++)
        {
            tasks[i] = GhidraServer.StartAsync(serverOptions, ct);
        }
        try
        {
            var servers = await Task.WhenAll(tasks).ConfigureAwait(false);
            return new GhidraServerPool(servers, serverOptions);
        }
        catch
        {
            foreach (var t in tasks)
            {
                if (t.IsCompletedSuccessfully)
                {
                    try { await t.Result.DisposeAsync().ConfigureAwait(false); } catch { /* best effort */ }
                }
            }
            throw;
        }
    }

    /// <summary>Run <paramref name="body"/> for every item, one item per server at a time. Per-item
    /// exceptions are captured into the result (never crash the pool); progress is reported as items
    /// complete. Results are returned in the same order as <paramref name="items"/>. A cancel stops the batch before its
    /// next item, with <see cref="OperationCanceledException"/>. Once the last item has started it reaches only the bodies
    /// still running, through their token: a body that throws for it ends the batch so, and if none does the batch returns
    /// its results.</summary>
    /// <remarks>One batch at a time per pool. Overlapping batches would put two items on one server,
    /// and a server holds ONE program — the second open silently swaps the program under the first
    /// item, so its output is written from the wrong binary with no error anywhere.</remarks>
    /// <exception cref="InvalidOperationException">Another batch is already running on this pool, or
    /// the environment stopped allowing servers to start (see <see cref="MaxConsecutiveRestartFailures"/>).</exception>
    public async Task<IReadOnlyList<PoolResult<T>>> ForEachAsync<T>(
        IEnumerable<T> items,
        Func<GhidraClient, T, CancellationToken, Task> body,
        IProgress<PoolProgress>? progress = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(items);
        ArgumentNullException.ThrowIfNull(body);
        if (Interlocked.CompareExchange(ref _batchRunning, 1, 0) != 0)
        {
            throw new InvalidOperationException(
                "a batch is already running on this pool; run batches one at a time, or use a second pool.");
        }
        try
        {
            return await RunBatchAsync(items, body, progress, ct).ConfigureAwait(false);
        }
        finally
        {
            Volatile.Write(ref _batchRunning, 0);
        }
    }

    private async Task<IReadOnlyList<PoolResult<T>>> RunBatchAsync<T>(
        IEnumerable<T> items,
        Func<GhidraClient, T, CancellationToken, Task> body,
        IProgress<PoolProgress>? progress,
        CancellationToken ct)
    {
        var work = items as IReadOnlyList<T> ?? [.. items];
        var total = work.Count;
        var results = new PoolResult<T>[total];
        if (total == 0)
        {
            return results;
        }

        var channel = Channel.CreateUnbounded<int>(new UnboundedChannelOptions { SingleWriter = true });
        for (var i = 0; i < total; i++)
        {
            channel.Writer.TryWrite(i);
        }
        channel.Writer.Complete();

        var done = 0;
        var failed = 0;
        // Stops the other workers when one of them decides the environment is broken. Without it a
        // batch that "ends on three failed restarts" ends only once every remaining item has been
        // pulled by the healthy workers — hours later, and then the results are thrown away anyway.
        using var abort = CancellationTokenSource.CreateLinkedTokenSource(ct);
        RestartFailedException? environmentFailure = null;

        async Task Worker(int slot)
        {
            // The queue is filled and completed up front, so there is nothing to wait for. The token is checked before each
            // item and nowhere else: a cancellation mid-drain would otherwise chew through every remaining item, each failing
            // against a canceled token, and one checked again after the last item threw away the results of a finished batch.
            while (channel.Reader.TryRead(out var idx))
            {
                abort.Token.ThrowIfCancellationRequested();
                PoolResult<T> result;
                try
                {
                    result = await RunItemAsync(slot, work[idx], body, ct).ConfigureAwait(false);
                }
                catch (RestartFailedException ex)
                {
                    Interlocked.CompareExchange(ref environmentFailure, ex, null);
                    await abort.CancelAsync().ConfigureAwait(false);
                    throw;
                }
                results[idx] = result;

                var d = Interlocked.Increment(ref done);
                var f = result.IsSuccess ? Volatile.Read(ref failed) : Interlocked.Increment(ref failed);
                progress?.Report(new PoolProgress(d, total, f));
            }
        }

        var workers = new Task[_servers.Length];
        for (var s = 0; s < _servers.Length; s++)
        {
            workers[s] = Worker(s);
        }
        try
        {
            await Task.WhenAll(workers).ConfigureAwait(false);
        }
        catch when (environmentFailure is not null)
        {
            // The worker that met it rethrew it, so the wait faults with that failure, not with the cancellation the
            // others stopped on: either way the wrapper below is what the caller gets.
        }
        if (environmentFailure is not null)
        {
            // Say how far it got: the per-item artifacts a body already wrote are on disk, and the
            // number is what tells the caller whether to re-run the batch or investigate the host.
            throw new RestartFailedException(
                $"{environmentFailure.Message} {Volatile.Read(ref done)} of {total} items had completed.",
                environmentFailure);
        }
        return results;
    }

    private async Task<PoolResult<T>> RunItemAsync<T>(
        int slot, T item, Func<GhidraClient, T, CancellationToken, Task> body, CancellationToken ct)
    {
        try
        {
            await body(_servers[slot].Client, item, ct).ConfigureAwait(false);
            return new PoolResult<T>(item, true, null);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            var server = _servers[slot];
            // Server still alive => an item-level failure: record and move on.
            if (!server.HasExited)
            {
                return new PoolResult<T>(item, false, ex);
            }

            // Server process died => restart this slot and retry the item once. Carry its last words:
            // the transport only ever says "unreachable", while the JVM's own fatal error is the
            // answer, and the restart is about to throw the dead server away.
            var epitaph = new GhidraException(
                $"the GhidraSharpServer running this item died. Its last output:{Environment.NewLine}{server.LogTail}", ex);
            try
            {
                await RestartSlotAsync(slot, ct).ConfigureAwait(false);
                await body(_servers[slot].Client, item, ct).ConfigureAwait(false);
                return new PoolResult<T>(item, true, null);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (RestartFailedException)
            {
                throw;
            }
            catch (Exception retryEx)
            {
                return new PoolResult<T>(item, false, new AggregateException(epitaph, retryEx));
            }
        }
    }

    /// <summary>A slot could not be restarted enough times running that the environment, not the work, is broken.</summary>
    private sealed class RestartFailedException(string message, Exception? inner) : InvalidOperationException(message, inner);

    private async Task RestartSlotAsync(int slot, CancellationToken ct)
    {
        var dead = _servers[slot];
        GhidraServer fresh;
        try
        {
            fresh = await GhidraServer.StartAsync(_serverOptions, ct).ConfigureAwait(false);
            Interlocked.Exchange(ref _consecutiveRestartFailures, 0);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // A failed restart is not a failed item. Left to itself, every remaining item fails
            // instantly on the dead client and triggers another launch, so a broken environment
            // (host RAM gone, install unmounted) grinds for hours at one startup timeout per item
            // while blaming the inputs. A few in a row is the environment saying so.
            if (Interlocked.Increment(ref _consecutiveRestartFailures) >= MaxConsecutiveRestartFailures)
            {
                throw new RestartFailedException(
                    $"could not start a GhidraSharpServer {MaxConsecutiveRestartFailures} times in a row — " +
                    "the environment, not the batch, is broken. Fix it and re-run.", ex);
            }
            throw;
        }
        await _lifecycle.WaitAsync(CancellationToken.None).ConfigureAwait(false);
        try
        {
            if (_disposed)
            {
                try { await fresh.DisposeAsync().ConfigureAwait(false); } catch { /* best effort */ }
                throw new ObjectDisposedException(nameof(GhidraServerPool));
            }
            _servers[slot] = fresh;
        }
        finally
        {
            _lifecycle.Release();
        }
        try { await dead.DisposeAsync().ConfigureAwait(false); } catch { /* best effort */ }
    }

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        await _lifecycle.WaitAsync(CancellationToken.None).ConfigureAwait(false);
        try
        {
            if (_disposed)
            {
                return;
            }
            _disposed = true;
        }
        finally
        {
            _lifecycle.Release();
        }
        foreach (var server in _servers)
        {
            try { await server.DisposeAsync().ConfigureAwait(false); } catch { /* best effort */ }
        }
        _lifecycle.Dispose();
    }
}

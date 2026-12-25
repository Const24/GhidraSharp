using Const24.GhidraSharp.Protocol;
using Grpc.Core;

namespace Const24.GhidraSharp;

/// <summary>
/// A pass open on the server's program, from <see cref="GhidraClient.BeginPassAsync"/>: the writes made through
/// <see cref="Client"/> are kept together by <see cref="KeepAsync"/>, or rolled back together where the pass is disposed
/// without it. Use it in an <c>await using</c>.
/// </summary>
/// <remarks>
/// While it is open every call made through another client, the one it was opened from among them, waits on the server until
/// it ends, <see cref="GhidraClient.PingAsync"/> alone excepted. So a call awaited inside the pass goes through
/// <see cref="Client"/>: through another client it waits for a pass that waits for it. The pass goes with its client: a
/// process that ends, or a channel that closes, has the server roll it back. Dispose it before a <see cref="GhidraServer"/> it
/// is open on: that one's own dispose asks for a close, which waits for the pass, and kills the process after ten seconds.
/// </remarks>
public sealed class GhidraPass : IAsyncDisposable
{
    private readonly AsyncServerStreamingCall<BeginPassReply> _held;
    private readonly string _id;
    private int _ended;

    internal GhidraPass(GhidraClient client, AsyncServerStreamingCall<BeginPassReply> held, string id)
    {
        Client = client;
        _held = held;
        _id = id;
    }

    /// <summary>
    /// A client whose calls belong to this pass, on the channel of the client that opened it. A save, an open, an import, a
    /// close, an analysis, a script and a second pass throw a <see cref="GhidraException"/> through it, and once the pass has
    /// ended so does every call but <see cref="GhidraClient.PingAsync"/>. Disposing it closes nothing.
    /// </summary>
    public GhidraClient Client { get; }

    /// <summary>
    /// Ends the pass and keeps what was written in it, in memory as any write is until
    /// <see cref="GhidraClient.SaveProgramAsync"/>, which only a project's program opened writable takes.
    /// </summary>
    /// <param name="ct">Ends the wait. Whether the server kept the pass is then not known; disposing rolls back a pass it had not ended.</param>
    /// <exception cref="GhidraException">The pass has ended already, or the server could not end it.</exception>
    public async Task KeepAsync(CancellationToken ct = default)
    {
        await Client.EndPassAsync(_id, keep: true, ct).ConfigureAwait(false);
        Volatile.Write(ref _ended, 1);
        _held.Dispose();
    }

    /// <summary>
    /// Rolls the pass back unless it was kept, and returns once the server has. A server that is gone took the program with
    /// it, so that throws nothing.
    /// </summary>
    /// <exception cref="GhidraException">The server answered that it could not roll the pass back.</exception>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _ended, 1) != 0)
        {
            return;
        }
        try
        {
            await Client.EndPassAsync(_id, keep: false, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception e) when (e is RpcException or ObjectDisposedException or OperationCanceledException || e.InnerException is RpcException)
        {
            // The server or the channel is gone and the pass with it, or it had ended: only a reply that says the engine
            // could not roll back leaves the program with what was written.
        }
        finally
        {
            _held.Dispose();
        }
    }
}

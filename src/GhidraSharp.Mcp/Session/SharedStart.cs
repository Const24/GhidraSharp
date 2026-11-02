namespace Const24.GhidraSharp.Mcp.Session;

/// <summary>
/// An import or a resume that every call wanting the program waits on, and that none of them owns. A host's tool timeout
/// reaches this server as a cancel, so the work stops only when the last caller has left (D82).
/// </summary>
internal sealed class SharedStart
{
    private readonly Lock _gate = new();
    private readonly CancellationTokenSource _stop;
    private readonly Task<ProgramSession> _work;
    private int _waiting;
    private bool _toldToStop;
    private bool _finished;

    /// <param name="work">The work, which must yield before it does anything, so that its starter can publish this first.</param>
    /// <param name="shutdown">Stops the work whoever is waiting.</param>
    public SharedStart(Func<CancellationToken, Task<ProgramSession>> work, CancellationToken shutdown)
    {
        _stop = CancellationTokenSource.CreateLinkedTokenSource(shutdown);
        _work = RunAsync(work);
    }

    /// <summary>Completes when the work has ended and let go of what it held, however it ended, and never faults.</summary>
    public Task Ended => Task.WhenAny(_work);

    /// <summary>
    /// Wait as one more caller, who counts from the moment this returns, so a caller holding the lock under which this
    /// start was found has joined before anyone can leave. <paramref name="ct"/> ends only this caller's wait.
    /// </summary>
    /// <returns>
    /// The program, or <c>null</c> if the work was already told to stop: it has ended by then, and its cancel is no answer
    /// to a caller who came after it, who should start again.
    /// </returns>
    public Task<ProgramSession?> WaitAsync(CancellationToken ct)
    {
        lock (_gate)
        {
            if (_toldToStop)
            {
                return WaitOutAsync(ct);
            }
            _waiting++;
        }
        return StayAsync(ct);
    }

    private async Task<ProgramSession> RunAsync(Func<CancellationToken, Task<ProgramSession>> work)
    {
        try
        {
            return await work(_stop.Token).ConfigureAwait(false);
        }
        finally
        {
            lock (_gate)
            {
                _finished = true;
                _stop.Dispose();
            }
        }
    }

    private async Task<ProgramSession?> StayAsync(CancellationToken ct)
    {
        try
        {
            return await _work.WaitAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            Leave();
        }
    }

    private async Task<ProgramSession?> WaitOutAsync(CancellationToken ct)
    {
        await Ended.WaitAsync(ct).ConfigureAwait(false);
        return null;
    }

    private void Leave()
    {
        lock (_gate)
        {
            if (--_waiting == 0 && !_finished)
            {
                _toldToStop = true;
                // Not Cancel: that would run whatever the work registered right here, under this lock and whichever the caller holds.
                _ = _stop.CancelAsync();
            }
        }
    }
}

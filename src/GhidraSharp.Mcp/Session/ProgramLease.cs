namespace Const24.GhidraSharp.Mcp.Session;

/// <summary>
/// A borrowed session, held for the duration of one tool call. While a lease is outstanding the
/// session cannot be evicted, reopened or disposed — the gRPC call runs outside the manager's lock,
/// so tearing its server down mid-call would kill the request and silently void the caller's handle.
/// </summary>
public sealed class ProgramLease : IDisposable
{
    private int _released;
    private int _givingWay;

    internal ProgramLease(ProgramSession session)
    {
        Session = session;
    }

    /// <summary>The leased session.</summary>
    public ProgramSession Session { get; }

    /// <summary>
    /// Wait for the session's one turn at writing. From here this call also gives way to a forced close:
    /// what it waits on is the JVM that close is about to end, and a line for an edit that went with it
    /// would add nothing to what the next <c>writable_open</c> already says.
    /// </summary>
    internal Task<WriteTurn> TakeWriteTurnAsync(CancellationToken ct)
    {
        GiveWay();
        return Session.TakeWriteTurnAsync(ct);
    }

    /// <summary>A forced close may end this call.</summary>
    internal void GiveWay()
    {
        if (Interlocked.Exchange(ref _givingWay, 1) == 0)
        {
            Interlocked.Increment(ref Session.CallsGivingWayToForce);
        }
    }

    /// <summary>This call has what a caller is waiting on running in the engine, and it counts as busy again.</summary>
    internal void StopGivingWay()
    {
        if (Interlocked.Exchange(ref _givingWay, 0) == 1)
        {
            Interlocked.Decrement(ref Session.CallsGivingWayToForce);
        }
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _released, 1) == 0)
        {
            StopGivingWay();
            Interlocked.Decrement(ref Session.BusyCount);
        }
    }
}

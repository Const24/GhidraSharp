namespace Const24.GhidraSharp.Mcp.Session;

/// <summary>
/// One open program, pinned to one server JVM for the life of the session. Ghidra is
/// single-program-per-JVM, so a session owns its server outright; the manager routes every
/// tool call for this <see cref="ProgramId"/> here.
/// </summary>
public sealed class ProgramSession
{
    /// <summary>Opaque, stable handle the agent passes on every call.</summary>
    public required string ProgramId { get; init; }

    /// <summary>The content sha256 this program was imported from.</summary>
    public required string Sha256 { get; init; }

    /// <summary>The source binary path (may be empty for a cached-only open).</summary>
    public required string SourcePath { get; init; }

    /// <summary>The persisted project this session opens.</summary>
    public required string GprPath { get; init; }

    /// <summary>The domain-file name inside the project — needed to reopen the program.</summary>
    public required string ProgramName { get; init; }

    /// <summary>The server JVM holding this program. Replaced by a transparent re-open if it dies.</summary>
    public required GhidraServer Server { get; set; }

    /// <summary>Whether the program is open for modification.</summary>
    public required bool Writable { get; set; }

    /// <summary>True once a mutation (rename/comment/type) has been made but not yet saved.</summary>
    public bool IsDirty { get; set; }

    /// <summary>
    /// How many tool calls are using this session right now. A session is only safe to evict, reopen
    /// or dispose at zero: the client call runs outside the manager's lock, so disposing a busy
    /// session kills the JVM out from under an in-flight request.
    /// </summary>
    internal int BusyCount;

    /// <summary>When this session was last touched, for LRU eviction.</summary>
    public DateTime LastUsedUtc { get; set; }

    /// <summary>The typed client for this session's server.</summary>
    public GhidraClient Client => Server.Client;
}

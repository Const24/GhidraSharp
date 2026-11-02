using Grpc.Core.Interceptors;
using Grpc.Net.Client;
using Const24.GhidraSharp.Protocol;
using ProtoSvc = Const24.GhidraSharp.Protocol.GhidraSharpService;

namespace Const24.GhidraSharp;

/// <summary>
/// Typed C# entry point to a running <c>GhidraSharpServer</c> (Ghidra running as a
/// library) over gRPC. Methods are intent-named and return documented result
/// records; the gRPC wire types never surface.
/// </summary>
/// <remarks>
/// One <see cref="GhidraClient"/> owns one channel; create it once and reuse it.
/// The server holds a single "current program" — call
/// <see cref="OpenProgramAsync"/> before decompiling or querying references.
/// <para>
/// This client needs a running <c>GhidraSharpServer</c>: download
/// <c>ghidrasharp-server</c> from https://github.com/Const24/GhidraSharp/releases
/// and run it, then <see cref="Connect"/> to it — or let <see cref="GhidraServer"/>
/// spawn and own one for you.
/// </para>
/// </remarks>
public sealed partial class GhidraClient : IAsyncDisposable, IDisposable
{
    // List replies (functions/symbols/data types) put the whole result in one
    // message; the default 4 MB receive cap can be exceeded on a large program.
    private const int MaxMessageBytes = 256 * 1024 * 1024;

    private readonly GrpcChannel _channel;
    private readonly ProtoSvc.GhidraSharpServiceClient _client;

    private GhidraClient(GrpcChannel channel, ServerCallWatch? watch = null)
    {
        _channel = channel;
        // The first one named is the outermost, so the watch sees the transport's status first.
        var invoker = watch is null
            ? channel.Intercept(new MissingOrStaleServerInterceptor())
            : channel.Intercept(new MissingOrStaleServerInterceptor(), watch);
        _client = new ProtoSvc.GhidraSharpServiceClient(invoker);
    }

    /// <summary>Connect to a server listening at <paramref name="address"/> (e.g. <c>http://127.0.0.1:50080</c>).</summary>
    /// <param name="address">The server's HTTP/2 base address.</param>
    public static GhidraClient Connect(string address) => new(ChannelTo(address));

    /// <summary>Connect to a server this library started, which <paramref name="watch"/> can ask about itself.</summary>
    internal static GhidraClient ConnectWatched(string address, ServerCallWatch watch)
    {
        var client = new GhidraClient(ChannelTo(address), watch);
        watch.AskThrough(client);
        return client;
    }

    private static GrpcChannel ChannelTo(string address)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        var options = new GrpcChannelOptions
        {
            MaxReceiveMessageSize = MaxMessageBytes,
            // Without this, grpc-dotnet reports a fired token as RpcException(Cancelled) — so every
            // `catch (OperationCanceledException)` a .NET caller writes silently fails to match, and a
            // cancelled call is reported as a server failure instead of a cancellation.
            ThrowOperationCanceledOnCancellation = true,
        };
        return GrpcChannel.ForAddress(address, options);
    }

    /// <summary>Connect using an already-configured channel (custom credentials, handler, etc.).</summary>
    /// <remarks>The client takes ownership: disposing it disposes <paramref name="channel"/>. Unlike
    /// <see cref="Connect"/>, this applies none of its channel options — set
    /// <c>MaxReceiveMessageSize</c> (or large list replies fail with <c>ResourceExhausted</c>) and
    /// <c>ThrowOperationCanceledOnCancellation</c> (or cancellation arrives as an
    /// <c>RpcException</c>, not an <see cref="OperationCanceledException"/>) yourself.</remarks>
    /// <param name="channel">A configured gRPC channel pointing at the server.</param>
    public static GhidraClient FromChannel(GrpcChannel channel)
        => new(channel ?? throw new ArgumentNullException(nameof(channel)));

    /// <summary>Liveness check; returns the Ghidra version the server is running.</summary>
    /// <param name="ct">Cancellation token.</param>
    public async Task<ServerInfo> PingAsync(CancellationToken ct = default)
    {
        var reply = await _client.PingAsync(new PingRequest { Message = "ping" }, cancellationToken: ct);
        return new ServerInfo { GhidraVersion = reply.GhidraVersion, ServerVersion = reply.ServerVersion, ScriptRunning = reply.ScriptRunning };
    }

    /// <summary>
    /// Rename the primary symbol at <paramref name="address"/>. The program must
    /// have been opened with <c>writable: true</c>; the change is in-memory and is
    /// not persisted unless the program is later saved.
    /// </summary>
    /// <param name="address">Address of the symbol to rename (hex).</param>
    /// <param name="newName">The new name.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No symbol at the address, the program is read-only, or the name is invalid.</exception>
    /// <returns>The name the symbol had before, or <c>null</c> if it had none.</returns>
    public Task<string?> RenameSymbolAtAsync(string address, string newName, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        ArgumentException.ThrowIfNullOrWhiteSpace(newName);
        return RenameAsync(new RenameSymbolRequest { Address = address, NewName = newName }, ct);
    }

    /// <summary>
    /// Rename the symbol currently named <paramref name="oldName"/>. The program
    /// must have been opened with <c>writable: true</c>; the change is in-memory.
    /// </summary>
    /// <param name="oldName">Current name of the symbol.</param>
    /// <param name="newName">The new name.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No such symbol, the program is read-only, or the name is invalid.</exception>
    /// <returns>The name the symbol had before (the one you passed).</returns>
    public Task<string?> RenameSymbolByNameAsync(string oldName, string newName, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(oldName);
        ArgumentException.ThrowIfNullOrWhiteSpace(newName);
        return RenameAsync(new RenameSymbolRequest { OldName = oldName, NewName = newName }, ct);
    }

    /// <summary>
    /// Put a label on <paramref name="address"/>, which may have no symbol: <see cref="RenameSymbolAtAsync"/>
    /// refuses one that has none. The program must have been opened with <c>writable: true</c>; the change is in-memory.
    /// </summary>
    /// <param name="address">Where (hex).</param>
    /// <param name="name">The label.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">The program is read-only, or the address or the name is invalid.</exception>
    public async Task CreateLabelAsync(string address, string name, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        var reply = await _client.CreateLabelAsync(new CreateLabelRequest { Address = address, Name = name }, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"CreateLabel failed: {reply.Error}");
        }
    }

    private async Task<string?> RenameAsync(RenameSymbolRequest request, CancellationToken ct)
    {
        var reply = await _client.RenameSymbolAsync(request, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"RenameSymbol failed: {reply.Error}");
        }
        return Replaced(reply.Replaced);
    }

    /// <summary>
    /// Decode at <paramref name="address"/> and make a function there, with no re-analysis, so what it calls is
    /// decoded but not made a function. The program must have been opened with <c>writable: true</c>; the change
    /// is in-memory until saved.
    /// </summary>
    /// <param name="address">Where the function starts.</param>
    /// <param name="name">Its name; <c>null</c> takes Ghidra's default.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">The call itself failed. An address that cannot take a function is not
    /// an exception: <see cref="DefineFunctionOutcome.Refusal"/> says why.</exception>
    /// <returns>The function, or the refusal.</returns>
    public async Task<DefineFunctionOutcome> DefineFunctionAsync(string address, string? name = null, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        var reply = await _client.DefineFunctionAsync(
            new DefineFunctionRequest { Address = address, Name = name ?? "" }, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"DefineFunction failed: {reply.Error}");
        }
        return new DefineFunctionOutcome
        {
            Refusal = reply.Refusal.Length == 0 ? null : reply.Refusal,
            Reason = reply.Reason.Length == 0 ? null : reply.Reason,
            Entry = reply.Entry.Length == 0 ? null : reply.Entry,
            Name = reply.Name.Length == 0 ? null : reply.Name,
            Body = [.. reply.Body.Select(r => new AddressRange { Start = r.Start, End = r.End })],
            InstructionCount = reply.InstructionCount,
            CarvedFrom = reply.CarvedFrom.Length == 0 ? null : reply.CarvedFrom,
        };
    }

    /// <summary>
    /// Escape hatch: run a GhidraScript file against the current program and capture its output.
    /// For the long tail the typed API does not cover — untyped by design.
    /// </summary>
    /// <param name="scriptPath">Path to a GhidraScript file (<c>.java</c>, <c>.py</c>, …).</param>
    /// <param name="args">Arguments passed to the script (available via its <c>getScriptArgs()</c>).</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, the script is missing, or it threw.</exception>
    public async Task<ScriptOutput> RunScriptAsync(string scriptPath, IEnumerable<string>? args = null, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(scriptPath);
        var request = new RunScriptRequest { ScriptPath = scriptPath };
        if (args is not null)
        {
            request.Args.AddRange(args);
        }
        var reply = await _client.RunScriptAsync(request, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraScriptFailedException($"RunScript failed: {reply.Error}", ToScriptEffects(reply.Effects));
        }
        return new ScriptOutput { Stdout = reply.Stdout, Stderr = reply.Stderr, Effects = ToScriptEffects(reply.Effects) };
    }

    private static ScriptEffects? ToScriptEffects(Protocol.ScriptEffects? wire) => wire is null ? null : new ScriptEffects
    {
        Counts = wire.Counts.ToDictionary(c => c.Key, c => checked((int)c.Value), StringComparer.Ordinal),
        Rows = [.. wire.Rows.Select(r => new ScriptEffectRow
        {
            Kind = r.Kind,
            Address = r.Address,
            OldValue = r.OldValue,
            NewValue = r.NewValue,
            CommentSlot = r.CommentSlot,
        })],
        Complete = wire.Complete,
        RowsDropped = checked((int)wire.RowsDropped),
    };

    /// <summary>
    /// Count what the program's call and flow records cannot show: over the functions holding <paramref name="addresses"/>,
    /// or over the whole program when there are none.
    /// </summary>
    /// <param name="addresses">Any address in each function to count over; an import counts for nothing.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, or an address cannot be read.</exception>
    public async Task<FlowGaps> GetFlowGapsAsync(IReadOnlyList<string>? addresses = null, CancellationToken ct = default)
    {
        var request = new FlowGapsRequest();
        if (addresses is not null)
        {
            request.Addresses.AddRange(addresses);
        }
        var reply = await _client.GetFlowGapsAsync(request, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"GetFlowGaps failed: {reply.Error}");
        }
        return new FlowGaps
        {
            UnresolvedComputedJumps = checked((int)reply.UnresolvedComputedJumps),
            UnresolvedCallSites = checked((int)reply.UnresolvedCallSites),
            UnattributedCallRefs = checked((int)reply.UnattributedCallRefs),
        };
    }

    /// <summary>All comment types at <paramref name="address"/> (hex). Empty strings where there's no comment.</summary>
    /// <param name="address">The address to read.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, or the address is invalid.</exception>
    public async Task<GhidraComments> GetCommentsAsync(string address, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        var reply = await _client.GetCommentsAsync(new CommentsRequest { Address = address }, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"GetComments failed: {reply.Error}");
        }
        return new GhidraComments
        {
            Eol = reply.Eol,
            Pre = reply.Pre,
            Post = reply.Post,
            Plate = reply.Plate,
            Repeatable = reply.Repeatable,
        };
    }

    /// <summary>Set (or, with an empty string, clear) a comment of <paramref name="type"/> at <paramref name="address"/>. Needs a writable program.</summary>
    /// <param name="address">The address (hex).</param>
    /// <param name="type">Which comment to set.</param>
    /// <param name="comment">The text; empty clears it.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">Read-only program or invalid address.</exception>
    /// <returns>The comment of that type that was there before, or <c>null</c> if there was none.</returns>
    public async Task<string?> SetCommentAsync(string address, CommentType type, string comment, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        var reply = await _client.SetCommentAsync(
            new SetCommentRequest { Address = address, Type = type.ToString(), Comment = comment ?? "" },
            cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"SetComment failed: {reply.Error}");
        }
        return Replaced(reply.Replaced);
    }

    // The mutation is the only moment the prior value exists: reading it back afterwards finds the new
    // one, and reading it before opens a window. Empty on the wire means "there was nothing", which is
    // a different answer from "there was an empty comment" only in theory — Ghidra stores neither.
    private static string? Replaced(string value) => value.Length == 0 ? null : value;

    /// <summary>Bookmarks at <paramref name="address"/> (hex).</summary>
    /// <param name="address">The address to read.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, or the address is invalid.</exception>
    public async Task<IReadOnlyList<GhidraBookmark>> GetBookmarksAsync(string address, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        var reply = await _client.GetBookmarksAsync(new BookmarksRequest { Address = address }, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"GetBookmarks failed: {reply.Error}");
        }
        return [.. reply.Bookmarks.Select(b => new GhidraBookmark
        {
            Address = b.Address,
            Type = b.Type,
            Category = b.Category,
            Comment = b.Comment,
        })];
    }

    /// <summary>Add a bookmark at <paramref name="address"/>. Needs a writable program.</summary>
    /// <param name="address">The address (hex).</param>
    /// <param name="comment">The bookmark's text — what you want to read when you come back.</param>
    /// <param name="category">Optional category, for grouping bookmarks.</param>
    /// <param name="type">Bookmark type; <see cref="BookmarkType.Note"/> is the analyst's one.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">Read-only program or invalid address.</exception>
    /// <returns>The note the bookmark of that type and category carried before, or <c>null</c> if it is new.</returns>
    public async Task<string?> SetBookmarkAsync(
        string address,
        string comment,
        string category = "",
        BookmarkType type = BookmarkType.Note,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        var reply = await _client.SetBookmarkAsync(
            new SetBookmarkRequest { Address = address, Type = type.ToString(), Category = category ?? "", Comment = comment ?? "" },
            cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"SetBookmark failed: {reply.Error}");
        }
        return Replaced(reply.Replaced);
    }

    /// <inheritdoc/>
    public void Dispose() => _channel.Dispose();

    /// <inheritdoc/>
    public ValueTask DisposeAsync()
    {
        _channel.Dispose();
        return ValueTask.CompletedTask;
    }
}

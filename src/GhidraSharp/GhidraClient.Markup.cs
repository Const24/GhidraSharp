using Const24.GhidraSharp.Protocol;

namespace Const24.GhidraSharp;

public sealed partial class GhidraClient
{
    /// <summary>
    /// Rename the primary symbol at <paramref name="address"/>. The change is made in memory, on any open program,
    /// whether or not that program can be saved: <see cref="SaveProgramAsync"/> says which can.
    /// </summary>
    /// <param name="address">Address of the symbol to rename (hex).</param>
    /// <param name="newName">The new name.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No symbol at the address, or the name is invalid.</exception>
    /// <returns>The name the symbol had before, or <c>null</c> if it had none.</returns>
    public Task<string?> RenameSymbolAtAsync(string address, string newName, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        ArgumentException.ThrowIfNullOrWhiteSpace(newName);
        return RenameAsync(new RenameSymbolRequest { Address = address, NewName = newName }, ct);
    }

    /// <summary>
    /// Rename the symbol currently named <paramref name="oldName"/>. The change is made in memory, on any open program,
    /// whether or not that program can be saved: <see cref="SaveProgramAsync"/> says which can.
    /// </summary>
    /// <param name="oldName">Current name of the symbol.</param>
    /// <param name="newName">The new name.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No such symbol, or the name is invalid.</exception>
    /// <returns>The name the symbol had before (the one you passed).</returns>
    public Task<string?> RenameSymbolByNameAsync(string oldName, string newName, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(oldName);
        ArgumentException.ThrowIfNullOrWhiteSpace(newName);
        return RenameAsync(new RenameSymbolRequest { OldName = oldName, NewName = newName }, ct);
    }

    /// <summary>
    /// Put a label on <paramref name="address"/>, which may have no symbol: <see cref="RenameSymbolAtAsync"/>
    /// refuses one that has none. The change is made in memory, on any open program,
    /// whether or not that program can be saved: <see cref="SaveProgramAsync"/> says which can.
    /// </summary>
    /// <param name="address">Where (hex).</param>
    /// <param name="name">The label.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">The address or the name is invalid.</exception>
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
    /// Read <paramref name="count"/> code pointers at <paramref name="address"/>, a vector or handler table, and make a
    /// function where each leads, by the rule an import's pointer table is read by: a 0 is an unused slot, and under a
    /// language that keeps its instruction set in an address's low bit the bit sets it for the code the pointer leads
    /// to. Code that already stands is not decoded again. The change is made in memory, as
    /// <see cref="DefineFunctionAsync"/>'s is.
    /// </summary>
    /// <param name="address">Where the first pointer is.</param>
    /// <param name="count">How many pointers, each of the program's pointer size, one after another: 1 to 4096.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">The call itself failed. A pointer that leads to no function is not an
    /// exception: its row says why.</exception>
    /// <returns>A row for each pointer, in the order they stand.</returns>
    public async Task<PointedFunctions> DefinePointedFunctionsAsync(string address, int count, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        ArgumentOutOfRangeException.ThrowIfLessThan(count, 1);
        var reply = await _client.DefinePointedFunctionsAsync(
            new DefinePointedFunctionsRequest { Address = address, Count = (uint)count }, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"DefinePointedFunctions failed: {reply.Error}");
        }
        return new PointedFunctions { Pointers = [.. reply.Pointers.Select(ToSeed)], Changed = reply.Changed };
    }

    /// <summary>
    /// Decode at <paramref name="address"/> and make a function there, with no re-analysis, so what it calls is
    /// decoded but not made a function. The change is made in memory, on any open program,
    /// whether or not that program can be saved: <see cref="SaveProgramAsync"/> says which can.
    /// </summary>
    /// <param name="address">
    /// Where the function starts. Under a language that keeps its instruction set in an address's low bit (ARM's Thumb),
    /// an odd address is the even one decoded under the set the bit names.
    /// </param>
    /// <param name="name">
    /// Its name; <c>null</c> takes Ghidra's default. Code that only jumps away does not take it here: Ghidra makes a stub of it
    /// without the name, <see cref="DefineFunctionOutcome.Name"/> says what the stub is called, and
    /// <see cref="RenameSymbolAtAsync"/> at its entry gives it the name.
    /// </param>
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
            DecodingStopped = [.. reply.DecodingStopped.Select(s => new DecodingStop { Address = s.Address, Reason = s.Reason })],
            InstructionSetBit = reply.InstructionSetBit,
            AlsoMade = [.. reply.AlsoMade.Select(ToMade)],
        };
    }

    private static MadeFunction ToMade(Protocol.MadeFunction f) =>
        new() { Entry = f.Entry, Name = f.Name, InstructionSetBit = f.InstructionSetBit };

    /// <summary>
    /// Every address in memory that holds a comment, with its comments of all five types, in address order and one
    /// page at a time: over the whole program, or from <paramref name="start"/> to <paramref name="end"/>. The next
    /// page starts at <see cref="CommentPage.NextStart"/>.
    /// </summary>
    /// <param name="start">The first address to look at (hex), or <c>null</c> for the lowest in memory.</param>
    /// <param name="end">The last address to look at (hex), or <c>null</c> for the highest in memory.</param>
    /// <param name="limit">Addresses per page; 0 or less takes the server's default.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, an address is invalid, or the range runs backwards.</exception>
    /// <returns>One page, with where the next starts.</returns>
    public async Task<CommentPage> ListCommentsAsync(
        string? start = null, string? end = null, int limit = 0, CancellationToken ct = default)
    {
        var reply = await _client.ListCommentsAsync(
            new ListCommentsRequest { Start = start ?? "", End = end ?? "", Limit = limit }, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"ListComments failed: {reply.Error}");
        }
        return new CommentPage
        {
            Addresses = [.. reply.Comments.Select(c => new CommentedAddress
            {
                Address = c.Address,
                Comments = new GhidraComments { Eol = c.Eol, Pre = c.Pre, Post = c.Post, Plate = c.Plate, Repeatable = c.Repeatable },
            })],
            NextStart = reply.NextStart.Length == 0 ? null : reply.NextStart,
        };
    }

    /// <summary>
    /// Every page of <see cref="ListCommentsAsync(string?, string?, int, CancellationToken)"/> over the whole
    /// program, read to the end.
    /// </summary>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, or a page went on from where it started.</exception>
    public async Task<IReadOnlyList<CommentedAddress>> ListAllCommentsAsync(CancellationToken ct = default)
    {
        var all = new List<CommentedAddress>();
        string? start = null;
        while (true)
        {
            var page = await ListCommentsAsync(start, null, 0, ct).ConfigureAwait(false);
            all.AddRange(page.Addresses);
            if (page.NextStart is null)
            {
                return all;
            }
            // A page that starts where the last one did would be asked for again without end.
            if (page.NextStart == start)
            {
                throw new GhidraException($"ListComments failed: the page that starts at {start} says the next one starts there too");
            }
            start = page.NextStart;
        }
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

    /// <summary>
    /// Set (or, with an empty string, clear) a comment of <paramref name="type"/> at <paramref name="address"/>.
    /// The change is made in memory, on any open program,
    /// whether or not that program can be saved: <see cref="SaveProgramAsync"/> says which can.
    /// </summary>
    /// <param name="address">The address (hex).</param>
    /// <param name="type">Which comment to set.</param>
    /// <param name="comment">The text; empty clears it.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, or the address is invalid.</exception>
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

    /// <summary>
    /// Add a bookmark at <paramref name="address"/>. The change is made in memory, on any open program,
    /// whether or not that program can be saved: <see cref="SaveProgramAsync"/> says which can.
    /// </summary>
    /// <param name="address">The address (hex).</param>
    /// <param name="comment">The bookmark's text — what you want to read when you come back.</param>
    /// <param name="category">Optional category, for grouping bookmarks.</param>
    /// <param name="type">Bookmark type; <see cref="BookmarkType.Note"/> is the analyst's one.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, or the address is invalid.</exception>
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

    /// <summary>
    /// Run auto-analysis again on the current program, as an import's analysis runs: over the whole program, or over
    /// <paramref name="start"/>..<paramref name="end"/>, which analysis is told to look at again and may follow code out
    /// of. What it makes stays in memory until <see cref="SaveProgramAsync"/>, as any edit does, and it runs on any open
    /// program, whether or not that program can be saved. Work a program's earlier
    /// changes had queued for analysis is dropped first, so what runs is what this call names. The call may take as long
    /// as an import's analysis, and canceling it ends the wait, not the run.
    /// </summary>
    /// <param name="analyzerOptions">
    /// Analyzer name to true or false, for this run alone: each is put back as it was once the run ends. A name no analyzer
    /// is registered under fails the call, which names those that are.
    /// </param>
    /// <param name="start">Where the range starts, hex; give both ends or neither.</param>
    /// <param name="end">Where it ends, included.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">
    /// No program is open, the range is malformed or holds no memory, an analyzer name is unknown, or the run failed.
    /// </exception>
    public async Task<AnalysisRun> AnalyzeAsync(
        IReadOnlyDictionary<string, bool>? analyzerOptions = null,
        string? start = null,
        string? end = null,
        CancellationToken ct = default)
    {
        var request = new AnalyzeRequest { Start = start ?? "", End = end ?? "" };
        foreach (var (name, enabled) in analyzerOptions ?? new Dictionary<string, bool>())
        {
            request.AnalyzerOptions.Add(name, enabled);
        }
        var reply = await _client.AnalyzeAsync(request, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"Analyze failed: {reply.Error}");
        }
        return new AnalysisRun
        {
            Analyzers = [.. reply.Analyzers.Select(a => new AnalyzerOutcome { Name = a.Name, Enabled = a.Enabled, Status = a.Status })],
            FunctionsBefore = (int)reply.FunctionsBefore,
            FunctionsAfter = (int)reply.FunctionsAfter,
            InstructionsBefore = (long)reply.InstructionsBefore,
            InstructionsAfter = (long)reply.InstructionsAfter,
            Elapsed = TimeSpan.FromMilliseconds(reply.ElapsedMs),
        };
    }
}

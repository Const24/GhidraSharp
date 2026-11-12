using Const24.GhidraSharp.Protocol;

namespace Const24.GhidraSharp;

public sealed partial class GhidraClient
{
    /// <summary>
    /// List symbols (names) in the program. By default only "real" symbols are
    /// returned; pass <paramref name="includeDynamic"/> to include Ghidra's
    /// auto-generated ones (<c>FUN_*</c>, <c>DAT_*</c>, <c>LAB_*</c>).
    /// </summary>
    /// <param name="includeDynamic">Include auto-generated (dynamic) symbols.</param>
    /// <param name="exactName">If given, return only symbols with this exact name (not a substring match).</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open.</exception>
    public async Task<IReadOnlyList<GhidraSymbol>> ListSymbolsAsync(
        bool includeDynamic = false, string? exactName = null, CancellationToken ct = default)
    {
        var reply = await _client.ListSymbolsAsync(
            new ListSymbolsRequest { IncludeDynamic = includeDynamic, Name = exactName ?? "" }, cancellationToken: ct);
        return ToSymbols(reply, "ListSymbols");
    }

    /// <summary>Symbols defined at <paramref name="address"/> (hex).</summary>
    /// <param name="address">The address to look up.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, or the address is invalid.</exception>
    public async Task<IReadOnlyList<GhidraSymbol>> GetSymbolsAtAsync(string address, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        var reply = await _client.GetSymbolsAtAsync(new SymbolsAtRequest { Address = address }, cancellationToken: ct);
        return ToSymbols(reply, "GetSymbolsAt");
    }

    private static List<GhidraSymbol> ToSymbols(ListSymbolsReply reply, string operation)
    {
        if (!reply.Success)
        {
            throw new GhidraException($"{operation} failed: {reply.Error}");
        }
        return [.. reply.Symbols.Select(s => new GhidraSymbol
        {
            Name = s.Name,
            Address = s.Address,
            SymbolType = s.SymbolType,
            Source = s.Source,
            IsPrimary = s.IsPrimary,
            IsGlobal = s.IsGlobal,
        })];
    }

    /// <summary>
    /// References (xrefs) whose target is <paramref name="address"/> — "who points
    /// here" (callers, jumps into, data reads of that address). For an imported function's
    /// <see cref="GhidraImport.ExternalAddress"/> that includes references to its thunks, such as a
    /// PLT stub, each with the thunk as <see cref="GhidraReference.ToAddress"/>.
    /// </summary>
    /// <param name="address">The target address (hex).</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, or the address is invalid.</exception>
    public async Task<IReadOnlyList<GhidraReference>> GetReferencesToAsync(string address, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        var reply = await _client.GetReferencesToAsync(new ReferencesRequest { Address = address }, cancellationToken: ct);
        return ToReferences(reply, "GetReferencesTo");
    }

    /// <summary>
    /// References (xrefs) originating from <paramref name="address"/> — "what this
    /// points to" (the calls, jumps and data accesses made at that address).
    /// </summary>
    /// <param name="address">The source address (hex).</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, or the address is invalid.</exception>
    public async Task<IReadOnlyList<GhidraReference>> GetReferencesFromAsync(string address, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        var reply = await _client.GetReferencesFromAsync(new ReferencesRequest { Address = address }, cancellationToken: ct);
        return ToReferences(reply, "GetReferencesFrom");
    }

    /// <summary>
    /// Every reference originating in the body of the function at <paramref name="address"/> (entry or
    /// any address inside it), ordered by from-address — e.g. a function's ordered table data-references.
    /// </summary>
    /// <param name="address">A function entry or any address inside it (hex).</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, or the address is not inside a function.</exception>
    public async Task<IReadOnlyList<GhidraReference>> GetFunctionReferencesAsync(string address, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        var reply = await _client.GetFunctionReferencesAsync(new ReferencesRequest { Address = address }, cancellationToken: ct);
        return ToReferences(reply, "GetFunctionReferences");
    }

    private static List<GhidraReference> ToReferences(ReferencesReply reply, string operation)
    {
        if (!reply.Success)
        {
            throw new GhidraException($"{operation} failed: {reply.Error}");
        }
        return [.. reply.References.Select(r => new GhidraReference
        {
            FromAddress = r.FromAddress,
            ToAddress = r.ToAddress,
            ReferenceType = r.ReferenceType,
            IsCall = r.IsCall,
            IsJump = r.IsJump,
            IsData = r.IsData,
            OperandIndex = r.OperandIndex,
            IsPrimary = r.IsPrimary,
        })];
    }

    /// <summary>
    /// List the program's imported functions/symbols, each carrying the library/module it comes
    /// from — the "which crypto/format API does this binary call, and where" view. Each import's
    /// <see cref="GhidraImport.ExternalAddress"/> feeds <see cref="GetReferencesToAsync"/> to reach
    /// the call sites. This is the only typed way to get library attribution;
    /// <see cref="ListSymbolsAsync"/> does not group by library.
    /// </summary>
    /// <param name="library">Optional case-insensitive substring filter over the library/module name; null returns all.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open.</exception>
    public async Task<IReadOnlyList<GhidraImport>> ListImportsAsync(string? library = null, CancellationToken ct = default)
    {
        var reply = await _client.ListImportsAsync(
            new ListImportsRequest { Library = library ?? "" }, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"ListImports failed: {reply.Error}");
        }
        return [.. reply.Imports.Select(i => new GhidraImport
        {
            Name = i.Name,
            Library = i.Library,
            ExternalAddress = i.ExternalAddress,
            ResolvedAddress = i.ResolvedAddress,
            IsFunction = i.IsFunction,
            OriginalName = i.OriginalName,
            Ordinal = i.Ordinal,
        })];
    }

    /// <summary>List the program's exported / entry-point symbols (address + name).</summary>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open.</exception>
    public async Task<IReadOnlyList<GhidraExport>> ListExportsAsync(CancellationToken ct = default)
    {
        var reply = await _client.ListExportsAsync(new ListExportsRequest(), cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"ListExports failed: {reply.Error}");
        }
        return [.. reply.Exports.Select(e => new GhidraExport { Address = e.Address, Name = e.Name })];
    }

    /// <summary>
    /// Find defined strings whose text contains <paramref name="substring"/> (case-insensitive;
    /// null or empty = every defined string), and for each the addresses that reference it — the
    /// "concept → code" loop. You know a filename / key / message; this hands you the sites that
    /// consume it, no address needed. The match is on the string's actual decoded text (not the
    /// Ghidra label), so multi-word and punctuated queries work and imported/renamed strings are
    /// not missed.
    /// </summary>
    /// <param name="substring">Case-insensitive substring of the decoded text; null/empty returns all.</param>
    /// <param name="limit">Maximum number of strings to return (&lt;= 0 = server default).</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The matches, and <see cref="StringSearch.Truncated"/> when the limit cut them short.</returns>
    /// <exception cref="GhidraException">No program is open.</exception>
    public async Task<StringSearch> FindStringsAsync(
        string? substring = null, int limit = 40, CancellationToken ct = default)
    {
        var reply = await _client.FindStringsAsync(
            new FindStringsRequest { Substring = substring ?? "", Limit = limit }, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"FindStrings failed: {reply.Error}");
        }

        return new StringSearch
        {
            Truncated = reply.Truncated,
            Matches = [.. reply.Strings.Select(s => new FoundString
            {
                Address = s.Address,
                Text = s.Text,
                IsUnicode = s.IsUnicode,
                XrefFrom = [.. s.XrefFrom],
            })],
            SearchedStrings = (long)reply.SearchedStrings,
            BlocksWithoutStrings = Extents(reply.BlocksWithoutStrings),
        };
    }

    /// <summary>
    /// Search initialized, loaded memory for a byte pattern, and say what was searched and what could not be.
    /// </summary>
    /// <param name="pattern">The bytes to find.</param>
    /// <param name="mask">One byte per pattern byte, whose 0 bits are not compared; <c>null</c> compares every bit.</param>
    /// <param name="start">Where to start; <c>null</c> is the lowest address.</param>
    /// <param name="end">The last address a match may start at; <c>null</c> is the highest address.</param>
    /// <param name="limit">Maximum matches; 0 or less takes the server's default.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">The pattern is empty or all wildcard, or the mask's length is wrong.</exception>
    /// <returns>The matches in address order, and the coverage.</returns>
    public async Task<ByteSearchResult> FindBytesAsync(
        byte[] pattern, byte[]? mask = null, string? start = null, string? end = null, int limit = 0, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(pattern);
        var reply = await _client.FindBytesAsync(
            new FindBytesRequest
            {
                Pattern = Google.Protobuf.ByteString.CopyFrom(pattern),
                Mask = mask is null ? Google.Protobuf.ByteString.Empty : Google.Protobuf.ByteString.CopyFrom(mask),
                Start = start ?? "",
                End = end ?? "",
                Limit = limit,
            },
            cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"FindBytes failed: {reply.Error}");
        }
        return new ByteSearchResult
        {
            Matches = [.. reply.Matches.Select(m => new FoundBytes
            {
                Address = m.Address,
                Block = m.Block,
                FunctionName = m.FunctionName.Length == 0 ? null : m.FunctionName,
                FunctionEntry = m.FunctionEntry.Length == 0 ? null : m.FunctionEntry,
            })],
            NextStart = reply.NextStart.Length == 0 ? null : reply.NextStart,
            SearchedBlocks = Extents(reply.SearchedBlocks),
            SearchedBytes = reply.SearchedBytes,
            SkippedUninitialized = Extents(reply.SkippedUninitialized),
            SkippedNotLoaded = Extents(reply.SkippedNotLoaded),
            SkippedMapped = Extents(reply.SkippedMapped),
        };
    }

    private static List<MemoryBlockExtent> Extents(IEnumerable<BlockExtent> blocks) =>
        [.. blocks.Select(b => new MemoryBlockExtent { Name = b.Name, Start = b.Start, Size = b.Size })];
}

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

    /// <summary>
    /// The references into or out of an address range, in address order, one page at a time:
    /// <see cref="ReferenceDirection.To"/> gives every reference whose target lies in the range, ordered by target, and
    /// <see cref="ReferenceDirection.From"/> every reference made from an address in it, ordered by source. A page holds
    /// at most <paramref name="limit"/>, and can end inside one address's references; the next page starts at
    /// <see cref="ReferencePage.NextStart"/> with <see cref="ReferencePage.NextSkip"/> as <paramref name="skip"/>.
    /// </summary>
    /// <param name="start">The first address of the range (hex).</param>
    /// <param name="end">The last address of the range (hex), in the same address space.</param>
    /// <param name="direction">Whether the range holds the references' targets or their sources.</param>
    /// <param name="limit">References per page; 0 or less takes the server's default.</param>
    /// <param name="skip">How many of <paramref name="start"/>'s own references to pass over, the
    /// <see cref="ReferencePage.NextSkip"/> of the page before.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, an address is invalid, the range runs backwards or
    /// across address spaces, or <paramref name="skip"/> is negative.</exception>
    /// <returns>One page, with where the next starts.</returns>
    public async Task<ReferencePage> ListReferencesAsync(
        string start, string end, ReferenceDirection direction, int limit = 0, int skip = 0, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(start);
        ArgumentException.ThrowIfNullOrWhiteSpace(end);
        var reply = await _client.ListReferencesAsync(
            new ListReferencesRequest
            {
                Start = start,
                End = end,
                Direction = direction == ReferenceDirection.To ? "to" : "from",
                Limit = limit,
                Skip = skip,
            },
            cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"ListReferences failed: {reply.Error}");
        }
        return new ReferencePage
        {
            References = [.. reply.References.Select(ToReference)],
            NextStart = reply.NextStart.Length == 0 ? null : reply.NextStart,
            NextSkip = reply.NextSkip,
        };
    }

    private static List<GhidraReference> ToReferences(ReferencesReply reply, string operation)
    {
        if (!reply.Success)
        {
            throw new GhidraException($"{operation} failed: {reply.Error}");
        }
        return [.. reply.References.Select(ToReference)];
    }

    private static GhidraReference ToReference(Reference r) => new()
    {
        FromAddress = r.FromAddress,
        ToAddress = r.ToAddress,
        ReferenceType = r.ReferenceType,
        IsCall = r.IsCall,
        IsJump = r.IsJump,
        IsData = r.IsData,
        OperandIndex = r.OperandIndex,
        IsPrimary = r.IsPrimary,
        IsTailCall = r.TailCall,
    };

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
    /// List a PE image's resources, read from the resource directory in program memory rather than from what the
    /// loader marked up, with each string table's strings and the version resource's fields decoded. Any other
    /// format has none, and the result names the format.
    /// </summary>
    /// <param name="type">
    /// The type: a number, a predefined name with or without its <c>RT_</c>, <c>"STRINGTABLE"</c> or
    /// <c>"VERSIONINFO"</c>, or a type's own name; case-insensitive; <c>null</c> for every type.
    /// </param>
    /// <param name="id">
    /// The resource's number or name; <c>null</c> for every one. A string table's number is its block: string
    /// <c>n</c> is in block <c>n / 16 + 1</c>.
    /// </param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">
    /// No program is open, the resource directory's root is not in program memory, or the resources that match take
    /// more than 32 MB to read and reply with: ask for one type, or one type and id.
    /// </exception>
    public async Task<ProgramResources> ListResourcesAsync(string? type = null, string? id = null, CancellationToken ct = default)
    {
        var reply = await _client.ListResourcesAsync(
            new ListResourcesRequest { Type = type ?? "", Id = id ?? "" }, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"ListResources failed: {reply.Error}");
        }
        return new ProgramResources
        {
            ExecutableFormat = reply.ExecutableFormat,
            IsPortableExecutable = reply.PortableExecutable,
            DirectoryAddress = NullIfEmpty(reply.DirectoryAddress),
            Resources = [.. reply.Resources.Select(r => new PeResource
            {
                TypeId = (int)r.TypeId,
                TypeName = r.TypeName,
                Id = (int)r.Id,
                Name = NullIfEmpty(r.Name),
                Language = (int)r.Language,
                Address = NullIfEmpty(r.Address),
                Size = r.Size,
                CodePage = (int)r.CodePage,
                Error = NullIfEmpty(r.Error),
                Strings = [.. r.Strings.Select(s => new ResourceString { Id = (int)s.Id, Text = s.Text, Address = s.Address })],
                Version = r.Version is { } v ? new VersionResource
                {
                    Fixed = v.Fixed is { } f ? new FixedFileInfo
                    {
                        FileVersion = f.FileVersion,
                        ProductVersion = f.ProductVersion,
                        FileFlagsMask = f.FileFlagsMask,
                        FileFlags = f.FileFlags,
                        FileOs = f.FileOs,
                        FileType = f.FileType,
                        FileSubtype = f.FileSubtype,
                        FileDate = f.FileDate,
                    } : null,
                    Strings = [.. v.Strings.Select(s => new VersionString { Table = s.Table, Key = s.Key, Value = s.Value })],
                    Translations = [.. v.Translations],
                } : null,
            })],
        };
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
                Charset = s.Charset,
                Length = (int)s.Length,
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
    /// <param name="limit">Maximum matches; 0 or less takes the server's default. A page also ends before its matches
    /// hold more than 16 MiB of bytes, with <see cref="ByteSearchResult.NextStart"/> at the match it left.</param>
    /// <param name="alignment">A match starts only at a byte offset in its address space that is a multiple of this;
    /// 0 is the natural alignment of what is searched for, which for bytes is 1, any address. A page that <paramref name="limit"/> cuts short names the next aligned match.</param>
    /// <param name="runs">Match starts that follow one another, each one alignment after the last, come back as one
    /// match with <see cref="FoundBytes.RunCount"/> and <see cref="FoundBytes.RunLast"/>, and <paramref name="limit"/>
    /// counts those: a fill the pattern matches at every address is one match.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">The pattern is empty or all wildcard, or the mask's length is wrong.</exception>
    /// <exception cref="GhidraServerTooOldException">A match came without its bytes, as from a server older than this
    /// client, which ignores <paramref name="alignment"/> too.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="alignment"/> is negative.</exception>
    /// <returns>The matches in address order, each with the bytes it covers, and the coverage.</returns>
    public async Task<ByteSearchResult> FindBytesAsync(
        byte[] pattern, byte[]? mask = null, string? start = null, string? end = null, int limit = 0, int alignment = 0,
        bool runs = false, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(pattern);
        ArgumentOutOfRangeException.ThrowIfNegative(alignment);
        var reply = await _client.FindBytesAsync(
            new FindBytesRequest
            {
                Pattern = Google.Protobuf.ByteString.CopyFrom(pattern),
                Mask = mask is null ? Google.Protobuf.ByteString.Empty : Google.Protobuf.ByteString.CopyFrom(mask),
                Start = start ?? "",
                End = end ?? "",
                Limit = limit,
                Alignment = (uint)alignment,
                Runs = runs,
            },
            cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"FindBytes failed: {reply.Error}");
        }
        // A server older than the field sends no bytes, and ignores alignment too, so a match it sends is refused
        // rather than read as one that holds nothing; with no match the alignment changed nothing (B41).
        if (reply.Matches.FirstOrDefault(m => m.Bytes.Length != pattern.Length) is { } bare)
        {
            throw new GhidraServerTooOldException(
                $"FindBytes: the match at {bare.Address} came with {bare.Bytes.Length} bytes for a pattern of {pattern.Length}: " +
                "the server is older than this client, sends no bytes of a match and ignores alignment; " + GhidraServerTooOldException.Remedy);
        }
        return new ByteSearchResult
        {
            Matches = [.. reply.Matches.Select(m => new FoundBytes
            {
                Address = m.Address,
                Block = m.Block,
                FunctionName = m.FunctionName.Length == 0 ? null : m.FunctionName,
                FunctionEntry = m.FunctionEntry.Length == 0 ? null : m.FunctionEntry,
                Bytes = m.Bytes.ToByteArray(),
                RunCount = runs ? checked((long)m.RunCount) : 1,
                RunLast = runs ? m.RunLast : m.Address,
            })],
            NextStart = reply.NextStart.Length == 0 ? null : reply.NextStart,
            SearchedBlocks = Extents(reply.SearchedBlocks),
            SearchedBytes = reply.SearchedBytes,
            SkippedUninitialized = Extents(reply.SkippedUninitialized),
            SkippedNotLoaded = Extents(reply.SkippedNotLoaded),
            SkippedMapped = Extents(reply.SkippedMapped),
        };
    }

    /// <summary>
    /// Search the memory <see cref="FindBytesAsync"/> walks for numbers in a range: each place whose
    /// <paramref name="valueSize"/> bytes, read as an unsigned integer in the program's byte order, lie between
    /// <paramref name="minValue"/> and <paramref name="maxValue"/>. The bytes are read whatever the listing holds on
    /// them, so a literal in code no analysis decoded is found too, and each match says what holds it.
    /// </summary>
    /// <param name="minValue">The lowest value to match.</param>
    /// <param name="maxValue">The highest value to match, which must fit in <paramref name="valueSize"/> bytes.</param>
    /// <param name="valueSize">Bytes in a value: 1, 2, 4 or 8.</param>
    /// <param name="alignment">A match starts at an address whose offset is a multiple of this; 0 is
    /// the natural alignment of what is searched for, which for a value is <paramref name="valueSize"/>, and 1 finds a
    /// value at any address.</param>
    /// <param name="start">Where to start; <c>null</c> is the lowest address.</param>
    /// <param name="end">The last address a match may start at; <c>null</c> is the highest address.</param>
    /// <param name="limit">Maximum matches; 0 or less takes the server's default.</param>
    /// <param name="runs">Matches that follow one another, each one alignment after the last, come back as one match
    /// with <see cref="FoundValue.RunCount"/> and <see cref="FoundValue.RunLast"/>, and <paramref name="limit"/> counts
    /// those: a table of pointers into the range is one match, as a fill of one value is.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">The size is not 1, 2, 4 or 8, <paramref name="minValue"/> is above
    /// <paramref name="maxValue"/>, or <paramref name="maxValue"/> does not fit in the size.</exception>
    /// <returns>The matches in address order, and the coverage.</returns>
    public async Task<ValueSearchResult> FindValuesAsync(
        ulong minValue, ulong maxValue, int valueSize = 4, int alignment = 0, string? start = null, string? end = null,
        int limit = 0, bool runs = false, CancellationToken ct = default)
    {
        var reply = await _client.FindValuesAsync(
            new FindValuesRequest
            {
                MinValue = minValue,
                MaxValue = maxValue,
                ValueSize = valueSize,
                Alignment = alignment,
                Start = start ?? "",
                End = end ?? "",
                Limit = limit,
                Runs = runs,
            },
            cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"FindValues failed: {reply.Error}");
        }
        return new ValueSearchResult
        {
            Matches = [.. reply.Matches.Select(m => new FoundValue
            {
                Address = m.Address,
                Value = m.Value,
                Block = m.Block,
                FunctionName = m.FunctionName.Length == 0 ? null : m.FunctionName,
                FunctionEntry = m.FunctionEntry.Length == 0 ? null : m.FunctionEntry,
                CodeUnit = m.CodeUnit,
                CodeUnitStart = m.CodeUnitStart.Length == 0 ? null : m.CodeUnitStart,
                RunCount = runs ? checked((long)m.RunCount) : 1,
                RunLast = runs ? m.RunLast : m.Address,
                Referrers = [.. m.Referrers.Select(r => new ValueReferrer
                {
                    FromAddress = r.FromAddress,
                    ReferenceType = r.ReferenceType,
                    FunctionName = r.FunctionName.Length == 0 ? null : r.FunctionName,
                    FunctionEntry = r.FunctionEntry.Length == 0 ? null : r.FunctionEntry,
                })],
                ReferrerCount = checked((int)m.ReferrerCount),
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

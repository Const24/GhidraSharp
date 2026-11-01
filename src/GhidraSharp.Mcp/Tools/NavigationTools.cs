using System.ComponentModel;
using System.ComponentModel.DataAnnotations;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

/// <summary>Read-only navigation: functions, symbols, imports/exports, strings, xrefs, bytes, types.</summary>
[McpServerToolType]
public sealed class NavigationTools
{
    private const int MaxStringScan = 16384;
    private const int MaxReadBytes = 16384;

    // Dump and hex together stay under Truncate.SoftCapChars up to about 5,600 bytes, and this is the size a caller
    // copying bytes exactly is likely to ask for (D63).
    private const int MaxHexBytes = 4096;

    private const string StringsScope =
        "only what Ghidra defined as a string: bytes it did not define as one were not searched, so this does not prove the text is absent.";

    private const string ReferencesScope =
        "only references analysis recorded: an indirect call or jump it did not resolve leaves none, so this does not prove nothing does.";

    [McpServerTool(Name = "read_string", ReadOnly = true)]
    [Description(
        "Read text at an address and return it DECODED. Use this — not read_bytes — whenever what you " +
        "want is a string (an embedded key, a path, a format marker): reading hex back into characters " +
        "by eye drops bytes silently, and everything built on the result is then wrong.")]
    public static async Task<object> ReadString(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("Address of the first byte (hex).")] string address,
        [Description("Text encoding: ascii, utf8, utf16le (or utf16), utf16be."), AllowedValues("ascii", "utf8", "utf16", "utf16le", "utf16be")] string encoding = "ascii",
        [Description("How many bytes to scan for a terminator, at most 16384.")] int maxBytes = 1024,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        return await ReadStringOf(lease.Session.Client, address, encoding, maxBytes, ct).ConfigureAwait(false);
    }

    internal static async Task<object> ReadStringOf(
        GhidraClient client, string address, string encoding, int maxBytes, CancellationToken ct)
    {
        var (text, unitSize) = ResolveEncoding(encoding);
        var scan = Math.Clamp(maxBytes, 1, MaxStringScan);

        var bytes = await client.ReadBytesAsync(address, scan, ct).ConfigureAwait(false);
        var end = TerminatorIndex(bytes, unitSize);
        // Not end < bytes.Length: a read stopping mid-character leaves end short of the bytes with no
        // terminator among them.
        var terminated = end + unitSize <= bytes.Length;
        var stoppedBy = terminated ? null : bytes.Length < scan ? "end_of_memory" : "scan_limit";
        if (stoppedBy == "scan_limit")
        {
            end = WholeCharacterEnd(bytes, end, text);
        }

        // Asked again for just what it keeps, which can be short of what it read. Only at the ceiling, as below it
        // a larger maxBytes is the way on.
        var nextAddress = stoppedBy == "scan_limit" && scan == MaxStringScan
            ? (await client.ReadMemoryAsync(address, end, ct).ConfigureAwait(false)).NextAddress
            : null;

        return new
        {
            address,
            encoding = text.WebName,
            text = text.GetString(bytes, 0, end),
            byte_length = end,
            terminated,
            stopped_by = stoppedBy,
            next_address = nextAddress,
            notice = stoppedBy switch
            {
                null => null,
                "end_of_memory" => $"readable memory ended after {bytes.Length} bytes with no terminator",
                _ when scan < MaxStringScan =>
                    $"no terminator within {scan} bytes; the value may go on, so re-read with a larger maxBytes, up to {MaxStringScan}",
                _ => $"no terminator within {scan} bytes, the most one read scans; the value may go on, so read on from next_address",
            },
        };
    }

    // Encodings whose code unit is two bytes need a two-byte terminator on an even boundary.
    internal static (System.Text.Encoding Encoding, int UnitSize) ResolveEncoding(string encoding) =>
        encoding.ToLowerInvariant() switch
        {
            "ascii" => (System.Text.Encoding.ASCII, 1),
            "utf8" => (System.Text.Encoding.UTF8, 1),
            "utf16" or "utf16le" => (System.Text.Encoding.Unicode, 2),
            "utf16be" => (System.Text.Encoding.BigEndianUnicode, 2),
            _ => throw new McpException($"unknown encoding '{encoding}'; use ascii, utf8, utf16le or utf16be"),
        };

    internal static int TerminatorIndex(byte[] bytes, int unitSize)
    {
        for (var i = 0; i + unitSize <= bytes.Length; i += unitSize)
        {
            var zero = true;
            for (var b = 0; b < unitSize; b++)
            {
                if (bytes[i + b] != 0)
                {
                    zero = false;
                    break;
                }
            }
            if (zero)
            {
                return i;
            }
        }
        return bytes.Length - (bytes.Length % unitSize);
    }

    // Where the last whole character before end stops. A scan cut inside one decodes to U+FFFD, here and
    // again at the start of the next read, and neither reply says so. Bytes that are not text stay as they are.
    private static int WholeCharacterEnd(byte[] bytes, int end, System.Text.Encoding encoding)
    {
        if (encoding.CodePage == System.Text.Encoding.UTF8.CodePage)
        {
            for (var back = 1; back <= Math.Min(3, end); back++)
            {
                var b = bytes[end - back];
                if (b is >= 0x80 and < 0xC0)
                {
                    continue;
                }
                var length = b switch { >= 0xC2 and < 0xE0 => 2, >= 0xE0 and < 0xF0 => 3, >= 0xF0 and <= 0xF4 => 4, _ => 1 };
                return length > back ? end - back : end;
            }
            return end;
        }

        var bigEndian = encoding.CodePage == System.Text.Encoding.BigEndianUnicode.CodePage;
        if ((bigEndian || encoding.CodePage == System.Text.Encoding.Unicode.CodePage) && end >= 2)
        {
            var highByte = bigEndian ? bytes[end - 2] : bytes[end - 1];
            return highByte is >= 0xD8 and <= 0xDB ? end - 2 : end;
        }
        return end;
    }

    [McpServerTool(Name = "data_at", ReadOnly = true)]
    [Description("The defined data item at an address: its type, length, value, and pointer target if it is a pointer.")]
    public static async Task<object> DataAt(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("The address to read (hex).")] string address,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var s = lease.Session;
        var d = await s.Client.GetDataAtAsync(address, ct).ConfigureAwait(false);
        return new
        {
            address = d.Address,
            data_type = d.DataType,
            length = d.Length,
            value = d.Value,
            is_pointer = d.IsPointer,
            pointer_target = d.PointerTarget,
            defined = d.Defined,
        };
    }

    [McpServerTool(Name = "instruction_detail", ReadOnly = true)]
    [Description("One instruction in full: structured operands and raw PCode — reach for it when the decompiler hides what an instruction really does (e.g. register arguments it drops).")]
    public static async Task<object> InstructionDetail(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("The instruction address (hex).")] string address,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var s = lease.Session;
        var i = await s.Client.GetInstructionDetailAsync(address, ct).ConfigureAwait(false);
        return new
        {
            address = i.Address,
            mnemonic = i.Mnemonic,
            text = i.Representation,
            bytes_hex = Convert.ToHexString(i.Bytes),
            length = i.Length,
            operands = i.Operands.Select(o => new
            {
                index = o.Index,
                text = o.Representation,
                type = o.Type,
                register = o.Register,
                scalar = o.HasScalar ? o.Scalar : (long?)null,
            }).ToList(),
            pcode = i.Pcode.Select(p => new { p.Mnemonic, output = p.Output, inputs = p.Inputs }).ToList(),
        };
    }

    [McpServerTool(Name = "list_functions", ReadOnly = true)]
    [Description(
        "List the functions this program defines, optionally filtered by a case-insensitive name substring; " +
        "paginated. With no filter, total is the count open_program calls functions and survey_program calls " +
        "function_count. An imported function is defined elsewhere, and imports lists those; a stub with code " +
        "here that jumps to one, such as a PLT entry, is listed, with thunk true.")]
    public static async Task<object> ListFunctions(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("Case-insensitive substring the function name must contain; null lists all.")] string? nameFilter = null,
        [Description("Row offset to start the page at.")] int offset = 0,
        [Description(Paginate.LimitDescription)] int limit = 100,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        return await ListFunctionsOf(lease.Session.Client, nameFilter, offset, limit, ct).ConfigureAwait(false);
    }

    internal static async Task<object> ListFunctionsOf(
        GhidraClient client, string? nameFilter, int offset, int limit, CancellationToken ct)
    {
        var all = await client.ListFunctionsAsync(false, ct).ConfigureAwait(false);
        var rows = all
            .Where(f => string.IsNullOrEmpty(nameFilter) || f.Name.Contains(nameFilter, StringComparison.OrdinalIgnoreCase))
            .Select(f => new { name = f.Name, entry = f.EntryPoint, size = f.Size, @params = f.ParameterCount, thunk = f.IsThunk })
            .ToList();
        var page = Paginate.Of(rows, offset, limit);
        // Only on an empty reply, where it prevents the wrong conclusion (D31): an import called from
        // everywhere, looked for here by name, otherwise reads as absent.
        return page.Total == 0
            ? page with { Notice = "no function matched. Only functions this program defines are listed, and an imported one is not: imports lists those." }
            : page;
    }

    [McpServerTool(Name = "list_symbols", ReadOnly = true)]
    [Description("List named (non-dynamic) symbols, optionally filtered by a case-insensitive name substring; paginated.")]
    public static async Task<object> ListSymbols(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("Case-insensitive substring the symbol name must contain; null lists all.")] string? nameFilter = null,
        [Description("Row offset to start the page at.")] int offset = 0,
        [Description(Paginate.LimitDescription)] int limit = 100,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var s = lease.Session;
        var all = await s.Client.ListSymbolsAsync(false, null, ct).ConfigureAwait(false);
        var rows = all
            .Where(sym => string.IsNullOrEmpty(nameFilter) || sym.Name.Contains(nameFilter, StringComparison.OrdinalIgnoreCase))
            .Select(sym => new { name = sym.Name, address = sym.Address, type = sym.SymbolType, source = sym.Source })
            .ToList();
        return Paginate.Of(rows, offset, limit);
    }

    [McpServerTool(Name = "imports", ReadOnly = true)]
    [Description(
        "List imported functions/symbols with their library attribution; optionally filtered by library. " +
        "Paginated. To reach an import's CALL SITES give xrefs its xref_address, which also finds calls " +
        "that go through a stub such as a PLT entry; xrefs on the IAT slot returns nothing. For 'who calls " +
        "this API' in one step, anchors takes the name and returns the call sites with their functions.")]
    public static async Task<object> Imports(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("Case-insensitive substring of the library/module name; null lists all.")] string? library = null,
        [Description("Row offset to start the page at.")] int offset = 0,
        [Description(Paginate.LimitDescription)] int limit = 100,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var s = lease.Session;
        var all = await s.Client.ListImportsAsync(library, ct).ConfigureAwait(false);
        var rows = all
            .Select(i => new
            {
                name = i.Name,
                library = i.Library,
                // Named for what it is FOR. The old pair — external_address / resolved_address — read
                // as "internal detail" and "the real one", so a caller reasonably fed the second to
                // xrefs, got nothing, and concluded an import had no reachable call sites.
                xref_address = i.ExternalAddress,
                iat_slot = i.ResolvedAddress,
                is_function = i.IsFunction,
            })
            .ToList();
        return Paginate.Of(rows, offset, limit);
    }

    [McpServerTool(Name = "exports", ReadOnly = true)]
    [Description("List the program's exported / entry-point symbols (address + name); paginated.")]
    public static async Task<object> Exports(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("Row offset to start the page at.")] int offset = 0,
        [Description(Paginate.LimitDescription)] int limit = 100,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var s = lease.Session;
        var all = await s.Client.ListExportsAsync(ct).ConfigureAwait(false);
        var rows = all.Select(e => new { address = e.Address, name = e.Name }).ToList();
        return Paginate.Of(rows, offset, limit);
    }

    [McpServerTool(Name = "find_strings", ReadOnly = true)]
    [Description(
        "Find defined strings whose text contains a substring (null = all), each with the addresses that " +
        "reference it. Paginated by has_more and next_offset, with no total, because the search stops once it " +
        "knows there is more. Only what Ghidra defined as a string is searched, so finding nothing does not " +
        "mean the text is not in the program.")]
    public static async Task<object> FindStrings(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("Case-insensitive substring of the decoded text; null returns all.")] string? substring = null,
        [Description("Row offset to start the page at.")] int offset = 0,
        [Description(Paginate.LimitDescription)] int limit = Paginate.DefaultLimit,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        offset = Math.Max(0, offset);
        // Every row carries its text and its full xref list, so an unclamped limit is the one call
        // that can put a whole program's string table into a context window.
        limit = limit <= 0 ? Paginate.DefaultLimit : Math.Min(limit, Paginate.MaxLimit);
        var end = (int)Math.Min((long)offset + limit, int.MaxValue);
        var found = await lease.Session.Client.FindStringsAsync(substring, end, ct).ConfigureAwait(false);
        var rows = found.Matches.Skip(offset).Select(f => new
        {
            address = f.Address,
            text = f.Text,
            is_unicode = f.IsUnicode,
            xref_from = f.XrefFrom,
        }).ToList();
        return new
        {
            strings = rows,
            offset,
            limit,
            // Say when the list was cut short: an agent that reads a capped result as the whole
            // answer concludes a string is absent from the binary.
            has_more = found.Truncated,
            next_offset = found.Truncated ? end : (int?)null,
            notice = rows.Count == 0 && found.Matches.Count > 0 ? "offset is past the end" : null,
            absence = found.Matches.Count == 0 ? new { scope = StringsScope } : null,
        };
    }

    [McpServerTool(Name = "find_bytes", ReadOnly = true)]
    [Description(
        "Search the program's memory for a byte pattern: hex, with ?? for any byte and ? for any nibble, as in " +
        "'DE AD ?? 4?'. Each match says its block and the function holding it, in address order. searched says " +
        "which blocks were walked and how many bytes, and which were not: an uninitialized block holds no bytes, a " +
        "block that is not loaded lies outside the running program's address space, and a mapped block is a view " +
        "of bytes another block holds, so an address in one is never a match. Finding nothing " +
        "means only that the pattern is not in what searched covers. A match can run across two adjacent blocks. " +
        "Paginated by next_start: pass it as start, and it is null when no match is left.")]
    public static async Task<object> FindBytes(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("The bytes to find, hex, with ?? for any byte and ? for any nibble.")] string pattern,
        [Description("Where to start, hex; omit for the lowest address.")] string? start = null,
        [Description("The last address a match may start at, hex; omit for the highest address.")] string? end = null,
        [Description(Paginate.LimitDescription)] int limit = Paginate.DefaultLimit,
        CancellationToken ct = default)
    {
        var (bytes, mask) = BytePattern.Parse(pattern);
        limit = limit <= 0 ? Paginate.DefaultLimit : Math.Min(limit, Paginate.MaxLimit);
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var found = await lease.Session.Client.FindBytesAsync(bytes, mask, start, end, limit, ct).ConfigureAwait(false);
        return new
        {
            matches = found.Matches.Select(m => new
            {
                address = m.Address,
                block = m.Block,
                function = m.FunctionName,
                function_entry = m.FunctionEntry,
            }).ToList(),
            limit,
            next_start = found.NextStart,
            searched = new
            {
                bytes = found.SearchedBytes,
                blocks = found.SearchedBlocks.Select(Extent).ToList(),
                skipped_uninitialized = found.SkippedUninitialized.Select(Extent).ToList(),
                skipped_not_loaded = found.SkippedNotLoaded.Select(Extent).ToList(),
                skipped_mapped = found.SkippedMapped.Select(Extent).ToList(),
            },
            absence = found.Matches.Count == 0 ? new { scope = BytesScope } : null,
        };

        static object Extent(MemoryBlockExtent b) => new { name = b.Name, start = b.Start, size = b.Size };
    }

    private const string BytesScope =
        "the blocks under searched and nothing else: a skipped block can still hold these bytes on the device or in the file";

    [McpServerTool(Name = "xrefs", ReadOnly = true)]
    [Description(
        "Cross-references for an address: direction 'to' (who points here), 'from' (what this points to), " +
        "or 'function' (all refs in the containing function). Paginated. For an IMPORT, pass the " +
        "xref_address from imports — its IAT slot has no incoming references; a call through a stub such " +
        "as a PLT entry comes back with the stub in 'to' — or use anchors, which does the lookup by name " +
        "and names the calling function. An empty reply carries absence, saying what the address is: " +
        "address as the server read it, address_in_memory, which is false off the map and also for an import's xref_address, the " +
        "containing_function with its function_entry, where a reference to a function names that entry, and scope.")]
    public static async Task<object> Xrefs(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("The address (hex) to look up references for.")] string address,
        [Description("'to', 'from', or 'function'."), AllowedValues("to", "from", "function")] string direction = "to",
        [Description("Row offset to start the page at.")] int offset = 0,
        [Description(Paginate.LimitDescription)] int limit = 100,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var client = lease.Session.Client;
        var refs = direction.ToLowerInvariant() switch
        {
            "to" => await client.GetReferencesToAsync(address, ct).ConfigureAwait(false),
            "from" => await client.GetReferencesFromAsync(address, ct).ConfigureAwait(false),
            "function" => await client.GetFunctionReferencesAsync(address, ct).ConfigureAwait(false),
            _ => throw new McpException($"unknown direction '{direction}'; use to, from, or function"),
        };
        var rows = refs.Select(r => new
        {
            from = r.FromAddress,
            to = r.ToAddress,
            type = r.ReferenceType,
            is_call = r.IsCall,
            is_jump = r.IsJump,
            is_data = r.IsData,
        }).ToList();
        var page = Paginate.Of(rows, offset, limit);
        if (rows.Count > 0)
        {
            return page;
        }

        // Only an empty reply pays this call: total 0 is one answer for an address off the map, an address
        // inside a function where references name the entry, and an address nothing refers to.
        var at = await client.DescribeAddressAsync(address, ct).ConfigureAwait(false);
        return page with
        {
            Absence = new
            {
                address = at.Address,
                address_in_memory = at.MemoryBlock is not null,
                containing_function = at.FunctionName,
                function_entry = at.FunctionEntry,
                scope = ReferencesScope,
            },
        };
    }

    [McpServerTool(Name = "read_bytes", ReadOnly = true)]
    [Description(
        "Read raw program memory as a classic hexdump: offset, hex, and the decoded-text column. " +
        "Read text out of the text column — never transcribe it from the hex yourself. hex gives the same " +
        "bytes as one unbroken string, for copying them exactly, and is left out above 4096 bytes, with " +
        "hex_omitted true. A read gives at most 16384 bytes, and stopped_by says why it came back short of " +
        "requested_length: length_ceiling, or end_of_memory at a block boundary. next_address is where the bytes " +
        "after these start: read on from there, as adding length to address is wrong where addresses count words.")]
    public static async Task<object> ReadBytes(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("Start address (hex).")] string address,
        [Description("Number of bytes to read, at most 16384.")] int length = 256,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        return await ReadBytesOf(lease.Session.Client, address, length, ct).ConfigureAwait(false);
    }

    internal static async Task<object> ReadBytesOf(GhidraClient client, string address, int length, CancellationToken ct)
    {
        var asked = Math.Clamp(length, 1, MaxReadBytes);
        var read = await client.ReadMemoryAsync(address, asked, ct).ConfigureAwait(false);
        var bytes = read.Bytes;
        var stoppedBy = bytes.Length < asked ? "end_of_memory" : asked < length ? "length_ceiling" : null;
        var hexFits = bytes.Length <= MaxHexBytes;
        var stopNotice = stoppedBy switch
        {
            "end_of_memory" => $"readable memory ended after {bytes.Length} bytes.",
            "length_ceiling" => $"one read gives at most {MaxReadBytes} bytes; read on from next_address.",
            _ => null,
        };
        var hexNotice = hexFits
            ? null
            : $"hex is left out above {MaxHexBytes} bytes, since dump holds the same bytes; read at most {MaxHexBytes} at a time to copy them as one unbroken string.";
        return new
        {
            address,
            length = bytes.Length,
            requested_length = length,
            stopped_by = stoppedBy,
            next_address = read.NextAddress,
            dump = HexDump(bytes),
            hex = hexFits ? Convert.ToHexString(bytes) : null,
            hex_omitted = hexFits ? (bool?)null : true,
            notice = stopNotice is null || hexNotice is null ? stopNotice ?? hexNotice : stopNotice + " " + hexNotice,
        };
    }

    /// <summary>
    /// The canonical 16-bytes-per-line dump, hex beside decoded text. The text column is the point:
    /// without it the only way to get characters out of a byte range is to transcribe hex by eye,
    /// which silently drops bytes — and a key read one byte short looks exactly like a real key.
    /// </summary>
    internal static string HexDump(byte[] bytes)
    {
        var sb = new System.Text.StringBuilder();
        for (var offset = 0; offset < bytes.Length; offset += 16)
        {
            var run = Math.Min(16, bytes.Length - offset);
            sb.Append(offset.ToString("x8", System.Globalization.CultureInfo.InvariantCulture)).Append("  ");
            for (var i = 0; i < 16; i++)
            {
                sb.Append(i < run ? bytes[offset + i].ToString("x2", System.Globalization.CultureInfo.InvariantCulture) : "  ");
                sb.Append(i == 7 ? "  " : " ");
            }
            sb.Append(' ').Append('|');
            for (var i = 0; i < run; i++)
            {
                var b = bytes[offset + i];
                sb.Append(b is >= 0x20 and < 0x7f ? (char)b : '.');
            }
            sb.Append('|').Append('\n');
        }
        return sb.ToString();
    }

    [McpServerTool(Name = "data_type", ReadOnly = true)]
    [Description("Get the full member layout of a named data type — struct/union fields with offsets, or enum constants.")]
    public static async Task<object> DataType(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("Type name, simple (e.g. IMAGE_DOS_HEADER) or a full path.")] string name,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var s = lease.Session;
        var t = await s.Client.GetDataTypeAsync(name, ct).ConfigureAwait(false);
        return new
        {
            kind = t.Kind,
            name = t.Name,
            total_length = t.TotalLength,
            is_signed = t.IsSigned,
            members = t.Members.Select(m => new
            {
                ordinal = m.Ordinal,
                offset = m.Offset,
                length = m.Length,
                field = m.FieldName,
                type = m.DataType,
                comment = m.Comment,
                is_bitfield = m.IsBitfield,
            }).ToList(),
            enum_constants = t.EnumConstants.Select(ec => new
            {
                name = ec.Name,
                value = ec.Value,
                comment = ec.Comment,
            }).ToList(),
        };
    }
}

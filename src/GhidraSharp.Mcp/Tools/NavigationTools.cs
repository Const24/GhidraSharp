using System.ComponentModel;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

/// <summary>Read-only navigation: functions, symbols, imports/exports, strings, xrefs, bytes, types.</summary>
[McpServerToolType]
public sealed class NavigationTools
{
    [McpServerTool(Name = "read_string", ReadOnly = true)]
    [Description(
        "Read text at an address and return it DECODED. Use this — not read_bytes — whenever what you " +
        "want is a string (an embedded key, a path, a format marker): reading hex back into characters " +
        "by eye drops bytes silently, and everything built on the result is then wrong.")]
    public static async Task<object> ReadString(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("Address of the first byte (hex).")] string address,
        [Description("Text encoding: ascii, utf8, utf16le (or utf16), utf16be.")] string encoding = "ascii",
        [Description("How many bytes to scan for a terminator.")] int maxBytes = 1024,
        CancellationToken ct = default)
    {
        var s = await sessions.GetAsync(programId, ct).ConfigureAwait(false);
        var (text, unitSize) = ResolveEncoding(encoding);
        var scan = Math.Clamp(maxBytes, 1, 16384);

        var bytes = await s.Client.ReadBytesAsync(address, scan, ct).ConfigureAwait(false);
        var end = TerminatorIndex(bytes, unitSize);
        var terminated = end < bytes.Length;

        return new
        {
            address,
            encoding = text.WebName,
            text = text.GetString(bytes, 0, end),
            byte_length = end,
            terminated,
            // Unterminated means the string may continue past what was scanned — re-read with a larger maxBytes.
            notice = terminated ? null : $"no terminator within {scan} bytes; value may be truncated",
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

    [McpServerTool(Name = "data_at", ReadOnly = true)]
    [Description("The defined data item at an address: its type, length, value, and pointer target if it is a pointer.")]
    public static async Task<object> DataAt(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("The address to read (hex).")] string address,
        CancellationToken ct = default)
    {
        var s = await sessions.GetAsync(programId, ct).ConfigureAwait(false);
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
        var s = await sessions.GetAsync(programId, ct).ConfigureAwait(false);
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
    [Description("List the program's functions, optionally filtered by a case-insensitive name substring; paginated.")]
    public static async Task<object> ListFunctions(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("Case-insensitive substring the function name must contain; null lists all.")] string? nameFilter = null,
        [Description("Row offset to start the page at.")] int offset = 0,
        [Description("Maximum rows to return.")] int limit = 100,
        CancellationToken ct = default)
    {
        var s = await sessions.GetAsync(programId, ct).ConfigureAwait(false);
        var all = await s.Client.ListFunctionsAsync(false, ct).ConfigureAwait(false);
        var rows = all
            .Where(f => string.IsNullOrEmpty(nameFilter) || f.Name.Contains(nameFilter, StringComparison.OrdinalIgnoreCase))
            .Select(f => new { name = f.Name, entry = f.EntryPoint, size = f.Size, @params = f.ParameterCount, thunk = f.IsThunk })
            .ToList();
        return Paginate.Of(rows, offset, limit);
    }

    [McpServerTool(Name = "list_symbols", ReadOnly = true)]
    [Description("List named (non-dynamic) symbols, optionally filtered by a case-insensitive name substring; paginated.")]
    public static async Task<object> ListSymbols(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("Case-insensitive substring the symbol name must contain; null lists all.")] string? nameFilter = null,
        [Description("Row offset to start the page at.")] int offset = 0,
        [Description("Maximum rows to return.")] int limit = 100,
        CancellationToken ct = default)
    {
        var s = await sessions.GetAsync(programId, ct).ConfigureAwait(false);
        var all = await s.Client.ListSymbolsAsync(false, null, ct).ConfigureAwait(false);
        var rows = all
            .Where(sym => string.IsNullOrEmpty(nameFilter) || sym.Name.Contains(nameFilter, StringComparison.OrdinalIgnoreCase))
            .Select(sym => new { name = sym.Name, address = sym.Address, type = sym.SymbolType, source = sym.Source })
            .ToList();
        return Paginate.Of(rows, offset, limit);
    }

    [McpServerTool(Name = "imports", ReadOnly = true)]
    [Description("List imported functions/symbols with their library attribution; optionally filtered by library. Paginated.")]
    public static async Task<object> Imports(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("Case-insensitive substring of the library/module name; null lists all.")] string? library = null,
        [Description("Row offset to start the page at.")] int offset = 0,
        [Description("Maximum rows to return.")] int limit = 100,
        CancellationToken ct = default)
    {
        var s = await sessions.GetAsync(programId, ct).ConfigureAwait(false);
        var all = await s.Client.ListImportsAsync(library, ct).ConfigureAwait(false);
        var rows = all
            .Select(i => new
            {
                name = i.Name,
                library = i.Library,
                external_address = i.ExternalAddress,
                resolved_address = i.ResolvedAddress,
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
        [Description("Maximum rows to return.")] int limit = 100,
        CancellationToken ct = default)
    {
        var s = await sessions.GetAsync(programId, ct).ConfigureAwait(false);
        var all = await s.Client.ListExportsAsync(ct).ConfigureAwait(false);
        var rows = all.Select(e => new { address = e.Address, name = e.Name }).ToList();
        return Paginate.Of(rows, offset, limit);
    }

    [McpServerTool(Name = "find_strings", ReadOnly = true)]
    [Description("Find defined strings whose text contains a substring (null = all), each with the addresses that reference it.")]
    public static async Task<object> FindStrings(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("Case-insensitive substring of the decoded text; null returns all.")] string? substring = null,
        [Description("Maximum strings to return.")] int limit = 100,
        CancellationToken ct = default)
    {
        var s = await sessions.GetAsync(programId, ct).ConfigureAwait(false);
        var found = await s.Client.FindStringsAsync(substring, limit, ct).ConfigureAwait(false);
        return found.Select(f => new
        {
            address = f.Address,
            text = f.Text,
            is_unicode = f.IsUnicode,
            xref_from = f.XrefFrom,
        }).ToList();
    }

    [McpServerTool(Name = "xrefs", ReadOnly = true)]
    [Description("Cross-references for an address: direction 'to' (who points here), 'from' (what this points to), or 'function' (all refs in the containing function). Paginated.")]
    public static async Task<object> Xrefs(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("The address (hex) to look up references for.")] string address,
        [Description("'to', 'from', or 'function'.")] string direction = "to",
        [Description("Row offset to start the page at.")] int offset = 0,
        [Description("Maximum rows to return.")] int limit = 100,
        CancellationToken ct = default)
    {
        var s = await sessions.GetAsync(programId, ct).ConfigureAwait(false);
        var refs = direction.ToLowerInvariant() switch
        {
            "to" => await s.Client.GetReferencesToAsync(address, ct).ConfigureAwait(false),
            "from" => await s.Client.GetReferencesFromAsync(address, ct).ConfigureAwait(false),
            "function" => await s.Client.GetFunctionReferencesAsync(address, ct).ConfigureAwait(false),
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
        return Paginate.Of(rows, offset, limit);
    }

    [McpServerTool(Name = "read_bytes", ReadOnly = true)]
    [Description("Read raw program memory as a hex string; length is clamped to 16384 bytes and may be short at a block boundary.")]
    public static async Task<object> ReadBytes(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("Start address (hex).")] string address,
        [Description("Number of bytes to read (clamped to 1..16384).")] int length = 256,
        CancellationToken ct = default)
    {
        var s = await sessions.GetAsync(programId, ct).ConfigureAwait(false);
        length = Math.Clamp(length, 1, 16384);
        var bytes = await s.Client.ReadBytesAsync(address, length, ct).ConfigureAwait(false);
        return new { address, length = bytes.Length, hex = Convert.ToHexString(bytes) };
    }

    [McpServerTool(Name = "data_type", ReadOnly = true)]
    [Description("Get the full member layout of a named data type — struct/union fields with offsets, or enum constants.")]
    public static async Task<object> DataType(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("Type name, simple (e.g. IMAGE_DOS_HEADER) or a full path.")] string name,
        CancellationToken ct = default)
    {
        var s = await sessions.GetAsync(programId, ct).ConfigureAwait(false);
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

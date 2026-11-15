using System.ComponentModel;
using System.ComponentModel.DataAnnotations;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

/// <summary>Read-only navigation: functions, symbols, imports/exports, strings, xrefs, bytes, types.</summary>
[McpServerToolType]
public sealed partial class NavigationTools
{
    private const string ReferencesScope =
        "only references analysis recorded: an indirect call or jump it did not resolve leaves none, so this does not prove nothing does.";

    [McpServerTool(Name = "data_at", ReadOnly = true)]
    [Description("The defined data item at an address: its type, length, value, and pointer target if it is a pointer. " +
        "Undefined bytes come back as one byte of type undefined with defined false, and asType reads them as a type.")]
    public static async Task<object> DataAt(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("The address to read (hex).")] string address,
        [Description("A type to read the bytes there as, by name or path: dword, float, char[16], int *. Nothing is " +
            "written, so defined is false, and the notice says what the program holds on those bytes, wherever it " +
            "starts.")] string? asType = null,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var s = lease.Session;
        var reading = !string.IsNullOrWhiteSpace(asType);
        var d = reading
            ? await s.Client.ReadDataAsAsync(address, asType!, ct).ConfigureAwait(false)
            : await s.Client.GetDataAtAsync(address, ct).ConfigureAwait(false);
        string? notice = null;
        if (reading)
        {
            // A typed value reads as what the program holds unless the reply says it is not. GetDataAt answers only
            // for an item that starts at the address, so the preview, which walks every byte the type would cover,
            // says what is there: an item starting below it, one further in, or an instruction.
            var held = await s.Client.PreviewDataTypeAsync(address, asType!, ct).ConfigureAwait(false);
            notice = ReadingNotice(d, held);
        }
        else if (!d.Defined)
        {
            notice = d.DataType.Length == 0
                ? NoItemNotice(d.Address, await s.Client.DescribeAddressAsync(address, ct).ConfigureAwait(false))
                : $"the bytes at {d.Address} are undefined. asType reads them as a type without defining it.";
        }
        return new
        {
            address = d.Address,
            data_type = d.DataType,
            length = d.Length,
            value = d.Value,
            is_pointer = d.IsPointer,
            pointer_target = d.PointerTarget,
            defined = d.Defined,
            notice,
        };
    }

    // Replaced names an item bare where it starts at the address and with " at <address>" elsewhere, so a lone
    // bare name is the item at the address, and anything else is passed on as the server wrote it.
    private static string ReadingNotice(DataItem read, DataTypePreview held)
    {
        var holds = new List<string>();
        if (held.FirstInstruction is { } code)
        {
            holds.Add($"these {read.Length} bytes hold code, from the instruction at {code}");
        }
        if (held.Replaced is { } data)
        {
            holds.Add(data.Contains(" at ", StringComparison.Ordinal) || data.Contains(", ", StringComparison.Ordinal)
                ? $"the program defines {data} on these {read.Length} bytes"
                : $"the program defines {data} at {read.Address}");
        }
        return $"read as {read.DataType}, writing nothing: "
            + (holds.Count == 0 ? $"the program defines nothing on these {read.Length} bytes" : string.Join("; ", holds))
            + ".";
    }

    // GetDataAt answers only for an item that starts at the address, so where none does it says nothing of
    // what is there instead.
    private static string NoItemNotice(string address, AddressDescription at) => at.CodeUnit switch
    {
        "instruction" when at.CodeUnitStart == at.Address =>
            $"an instruction starts at {address}, not data. asType reads its bytes as a type.",
        "instruction" =>
            $"{address} is inside the instruction at {at.CodeUnitStart}, not data. asType reads the bytes there as a type.",
        "data" =>
            $"{address} is inside the data item at {at.CodeUnitStart}, which data_at gives from there. asType reads " +
            $"the bytes from {address} as a type.",
        _ when at.MemoryBlock is null => $"no memory block holds {address}, so there are no bytes to read.",
        _ => $"no data item starts at {address}. asType reads the bytes there as a type.",
    };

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
        "here that jumps to one, such as a PLT entry, is listed, with thunk true. start and end keep the functions " +
        "whose body holds an address between them, both included, so one that starts below start and runs into the " +
        "range is listed too. A bound reads as an address does in any tool, bare hex in the default space; one left " +
        "out is the lowest or highest address in the other's space, and two in different spaces are refused.")]
    public static async Task<object> ListFunctions(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("Case-insensitive substring the function name must contain; null lists all.")] string? nameFilter = null,
        [Description("Row offset to start the page at.")] int offset = 0,
        [Description(Paginate.LimitDescription)] int limit = 100,
        [Description("The lowest address a listed body may hold, hex; omit for no lower bound.")] string? start = null,
        [Description("The highest address a listed body may hold, hex; omit for no upper bound.")] string? end = null,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        return await ListFunctionsOf(lease.Session.Client, nameFilter, start, end, offset, limit, ct).ConfigureAwait(false);
    }

    internal static Task<object> ListFunctionsOf(GhidraClient client, string? nameFilter, int offset, int limit, CancellationToken ct) =>
        ListFunctionsOf(client, nameFilter, null, null, offset, limit, ct);

    internal static async Task<object> ListFunctionsOf(
        GhidraClient client, string? nameFilter, string? start, string? end, int offset, int limit, CancellationToken ct)
    {
        start = await AsPrinted(client, start, ct).ConfigureAwait(false);
        end = await AsPrinted(client, end, ct).ConfigureAwait(false);
        var all = await client.ListFunctionsAsync(false, ct).ConfigureAwait(false);
        var ranged = start is null && end is null ? null : InRange(all, start, end);
        var rows = all
            .Where(f => ranged is null || ranged.Contains(f))
            .Where(f => string.IsNullOrEmpty(nameFilter) || f.Name.Contains(nameFilter, StringComparison.OrdinalIgnoreCase))
            .Select(f => new { name = f.Name, entry = f.EntryPoint, size = f.Size, @params = f.ParameterCount, thunk = f.IsThunk })
            .ToList();
        var page = Paginate.Of(rows, offset, limit);
        if (page.Total > 0)
        {
            return page;
        }
        // Only on an empty reply, where it prevents the wrong conclusion (D31): an import called from
        // everywhere, looked for here by name, otherwise reads as absent.
        const string Imports = "Only functions this program defines are listed, and an imported one is not: imports lists those.";
        return page with
        {
            Notice = ranged is { Count: 0 }
                ? $"no function this program defines holds an address from {start ?? "the lowest"} to {end ?? "the highest"}. {Imports}"
                : $"no function matched. {Imports}",
        };
    }

    // In the order of the list, which is by entry, rather than by the lowest address each holds in the range.
    private static HashSet<GhidraFunction> InRange(IReadOnlyList<GhidraFunction> all, string? start, string? end)
    {
        try
        {
            return new HashSet<GhidraFunction>(FunctionIndex.Of(all).Holding(start, end), ReferenceEqualityComparer.Instance);
        }
        catch (ArgumentException e)
        {
            throw new McpException($"the range is refused: {e.Message}");
        }
    }

    // The index matches a bound's space by the name the bodies print, and Ghidra spells one address two ways: it names the
    // space on a program with several memory spaces (CODE:1000), leaves it off on one with one (00401000), and reads
    // either. Matched as typed, a bound in the other spelling found nothing, and the reply said no function was there.
    private static async Task<string?> AsPrinted(GhidraClient client, string? bound, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(bound))
        {
            return null;
        }
        try
        {
            return (await client.DescribeAddressAsync(bound.Trim(), ct).ConfigureAwait(false)).Address;
        }
        catch (GhidraException e) when (e is not GhidraServerDiedException)
        {
            throw new McpException($"the range is refused: '{bound}' is not an address in this program: {e.Message}");
        }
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
        "through a stub analysis made a thunk of the import, as it does most PLT entries. A call through any " +
        "other stub stops at the stub, and xrefs on the stub's address goes on from there. xrefs on the IAT " +
        "slot returns nothing. For 'who calls " +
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
                // Named for what each is for: xrefs on the slot finds nothing, and reads as an import no code calls.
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

    [McpServerTool(Name = "xrefs", ReadOnly = true)]
    [Description(
        "Cross-references for an address: direction 'to' (who points here), 'from' (what this points to), " +
        "or 'function' (all refs in the containing function). Paginated. For an IMPORT, pass the " +
        "xref_address from imports — its IAT slot has no incoming references; a call through a stub analysis " +
        "made a thunk of the import comes back with the stub in 'to' — or use anchors, which does the lookup by name. " +
        "A row names from_function with its from_function_entry, the function whose body holds from; a row without " +
        "them comes from outside every function, as a pointer in data does. An empty reply carries absence, saying what the address is: " +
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
        var kind = direction?.ToLowerInvariant();
        if (kind is not ("to" or "from" or "function"))
        {
            throw new McpException($"unknown direction '{direction}'; use to, from, or function");
        }
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        return await XrefsOf(lease.Session.Client, address, kind, offset, limit, ct).ConfigureAwait(false);
    }

    internal static async Task<object> XrefsOf(GhidraClient client, string address, string kind, int offset, int limit, CancellationToken ct)
    {
        var refs = kind switch
        {
            "to" => await client.GetReferencesToAsync(address, ct).ConfigureAwait(false),
            "from" => await client.GetReferencesFromAsync(address, ct).ConfigureAwait(false),
            _ => await client.GetFunctionReferencesAsync(address, ct).ConfigureAwait(false),
        };
        // Each from resolved to its function here rather than leaving it to a call per row; the list is paid for only
        // when the page will have a row to name it in (D101).
        var functions = refs.Count > Math.Max(0, offset)
            ? FunctionIndex.Of(await client.ListFunctionsAsync(false, ct).ConfigureAwait(false))
            : null;
        var rows = refs.Select(r =>
        {
            var holder = functions?.Containing(r.FromAddress);
            return new
            {
                from = r.FromAddress,
                from_function = holder?.Name,
                from_function_entry = holder?.EntryPoint,
                to = r.ToAddress,
                type = r.ReferenceType,
                is_call = r.IsCall,
                is_jump = r.IsJump,
                is_data = r.IsData,
            };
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
}

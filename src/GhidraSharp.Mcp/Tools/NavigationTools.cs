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

    private const string RangeReferencesScope =
        ReferencesScope + " The range is read as given, so one off the memory map is empty too; memory_map says what is mapped.";

    [McpServerTool(Name = "data_at", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("The defined data item at an address: its type, length, value, and pointer target if it is a pointer, " +
        "with pointer_target_function and its pointer_target_function_entry, the function whose body holds the target: " +
        "a slot of a method table read with asType 'pointer' names its method. " +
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
        var target = d.IsPointer && d.PointerTarget.Length > 0
            ? await PointerTargetAsync(s.Client, d.PointerTarget, ct).ConfigureAwait(false)
            : null;
        return new
        {
            address = d.Address,
            data_type = d.DataType,
            length = d.Length,
            value = d.Value,
            is_pointer = d.IsPointer,
            pointer_target = d.PointerTarget,
            pointer_target_function = target?.FunctionName,
            pointer_target_function_entry = target?.FunctionEntry,
            defined = d.Defined,
            notice,
        };
    }

    // One describe for the one target rather than the whole function list, which list_data pays for its many. A target
    // the server cannot read as an address names no function, and the item the caller asked for still comes back.
    private static async Task<AddressDescription?> PointerTargetAsync(GhidraClient client, string target, CancellationToken ct)
    {
        try
        {
            return await client.DescribeAddressAsync(target, ct).ConfigureAwait(false);
        }
        catch (GhidraException)
        {
            return null;
        }
    }

    [McpServerTool(Name = "list_data", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("The data items from start to end, in address order, each row as data_at gives it. With no asType, the " +
        "items the program defines that start in the range, leaving out code and the bytes nothing defines. With asType, " +
        "the bytes read one after another as that type, writing nothing, so defined is false and a table reads in one " +
        "call whatever the program holds on it; an item that would run past end is not read. A pointer's row names " +
        "pointer_target_function with its pointer_target_function_entry, the function whose body holds the target: for " +
        "a table of method pointers read as 'pointer', the method in each slot. Paginated by next_start: pass it as " +
        "start, and it is null when the range is done. A reading that stops short names in next_start the place it " +
        "could not read, and a call from there says why.")]
    public static async Task<object> ListData(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("The first address of the range (hex).")] string start,
        [Description("The last address of the range (hex).")] string end,
        [Description("A type to read the bytes as, by name or path: pointer, dword, float, char[16]. Omit to list the " +
            "data the program defines.")] string? asType = null,
        [Description(Paginate.LimitDescription)] int limit = Paginate.DefaultLimit,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        return await ListDataOf(lease.Session.Client, start, end, asType, limit, ct).ConfigureAwait(false);
    }

    internal static async Task<object> ListDataOf(
        GhidraClient client, string start, string end, string? asType, int limit, CancellationToken ct)
    {
        limit = limit <= 0 ? Paginate.DefaultLimit : Math.Min(limit, Paginate.MaxLimit);
        var type = string.IsNullOrWhiteSpace(asType) ? null : asType;
        var page = await client.ListDataItemsAsync(start, end, type, limit, ct).ConfigureAwait(false);
        // Only a page holding a pointer pays for the function list (D101).
        var functions = page.Items.Any(i => i.IsPointer && i.PointerTarget.Length > 0)
            ? FunctionIndex.Of(await client.ListFunctionsAsync(false, ct).ConfigureAwait(false))
            : null;
        return new
        {
            items = page.Items.Select(d =>
            {
                var holder = d.IsPointer && d.PointerTarget.Length > 0 ? functions?.Containing(d.PointerTarget) : null;
                return new
                {
                    address = d.Address,
                    data_type = d.DataType,
                    length = d.Length,
                    value = d.Value,
                    is_pointer = d.IsPointer,
                    pointer_target = d.PointerTarget,
                    pointer_target_function = holder?.Name,
                    pointer_target_function_entry = holder?.EntryPoint,
                    defined = d.Defined,
                };
            }).ToList(),
            limit,
            next_start = page.NextStart,
            absence = page.Items.Count > 0 ? null : new
            {
                scope = type is null
                    ? "only data the program defines that starts in the range: code and bytes nothing defines are not " +
                        "listed, and asType reads them as a type"
                    : $"the range ends before one {type} fits in it",
            },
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

    [McpServerTool(Name = "data_type", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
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

    [McpServerTool(Name = "instruction_detail", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "One instruction in full: structured operands and raw PCode — reach for it when the decompiler hides what an " +
        "instruction really does (e.g. register arguments it drops). An instruction in a branch's delay slot has a " +
        "leading underscore on its mnemonic, _nop for nop, and the branch's own pcode holds the slot's operations too, " +
        "so a count over both counts the slot twice. A nop's pcode can be a COPY of a register onto itself, as " +
        "(register, 0x0, 4), r0, is on SuperH: it changes nothing.")]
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

    [McpServerTool(Name = "list_functions", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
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

    [McpServerTool(Name = "list_symbols", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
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

    [McpServerTool(Name = "imports", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "List imported functions/symbols with their library attribution; optionally filtered by library. " +
        "Paginated. To reach an import's CALL SITES give xrefs its xref_address, which also finds calls " +
        "through a stub analysis made a thunk of the import, as it does most PLT entries. A call through any " +
        "other stub stops at the stub, and xrefs on the stub's address goes on from there. " +
        "iat_slot is the address of the pointer the program reaches the import through, where it has one, as a PE's " +
        "import table gives, the lowest of several; xrefs on it gives the instructions that read it, and not the calls through a stub. " +
        "is_function is false for imported data and for an import Ghidra made no function of, so total can be more than " +
        "external_functions in open_program. " +
        "For 'who calls this API' in one step, anchors takes the name and returns the call sites with their functions.")]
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
                // Named for what each is for: xrefs on the first gives the call sites, on the second what reads the slot (D271).
                xref_address = i.ExternalAddress,
                iat_slot = i.SlotAddress,
                is_function = i.IsFunction,
            })
            .ToList();
        return Paginate.Of(rows, offset, limit);
    }

    [McpServerTool(Name = "exports", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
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

    [McpServerTool(Name = "xrefs", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "Cross-references for an address: direction 'to' (who points here), 'from' (what this points to), " +
        "or 'function' (all refs in the containing function). Paginated. For an IMPORT, pass the " +
        "xref_address from imports — a call through a stub analysis " +
        "made a thunk of the import comes back with the stub in 'to' — or use anchors, which does the lookup by name. " +
        "Its iat_slot is the address of the pointer the program reaches it through: xrefs on it gives the instructions that " +
        "read it, and not the calls through a stub. " +
        "A row names from_function with its from_function_entry, the function whose body holds from; a row without " +
        "them comes from outside every function, as a pointer in data does. to_function and to_function_entry name the " +
        "function whose body holds to in the same way. tail_call true marks a call made by a jump: " +
        "a jmp or bra to another function, which Ghidra types as a call, or a jump to a PE's import through its slot, " +
        "which it types as a jump, is_call false; control does not come back after either. " +
        "An empty reply carries absence, saying what the address is: " +
        "address as the server read it, address_in_memory, which is false off the map and also for an import's xref_address, the " +
        "containing_function with its function_entry, where a reference to a function names that entry, and scope. " +
        "Instead of address, start and end bound a range, end included: 'to' gives every reference into it, in target order, and 'from' every " +
        "reference made from it, in source order, the graph of a region in one call. That page holds at most limit rows " +
        "and goes on from next_start and next_offset, passed as start and offset: it can end inside one address's " +
        "references, as on a function's entry with many callers, and next_offset is how many of them came before. " +
        "With a range and byFunction the range's references come as one row per function that holds a from, in the order the " +
        "walk meets them: function, function_entry, references, with calls, tail_calls among the calls, jumps, data and other " +
        "counted apart, and the first 5 sites, each with to_function. outside_functions is that row for the sources no " +
        "function holds. total counts the functions, offset and limit page them, and references counts what was read. One " +
        "call reads at most 50000 references: a range with more answers partial true, counting every address before " +
        "next_start, and a call with next_start as start counts the rest. One address with more than 50000 is counted " +
        "whole or not at all, so it is refused, with the flat call that pages its references.")]
    public static async Task<object> Xrefs(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("The address (hex) to look up references for.")] string? address = null,
        [Description("'to', 'from', or 'function'; a range takes 'to' or 'from'."), AllowedValues("to", "from", "function")]
        string direction = "to",
        [Description("Row offset to start the page at; with a range, how many of start's own references to pass over, " +
            "the next_offset of the page before; with byFunction, the row offset among the functions.")] int offset = 0,
        [Description(Paginate.LimitDescription)] int limit = 100,
        [Description("The first address of a range, hex, instead of address; with end.")] string? start = null,
        [Description("The last address of a range, hex, included; with start.")] string? end = null,
        [Description("With a range, group the range's references by the function that holds each from: one row per function, " +
            "with counts by kind and its first sites, instead of one row per reference.")] bool byFunction = false,
        CancellationToken ct = default)
    {
        var kind = direction?.ToLowerInvariant();
        if (kind is not ("to" or "from" or "function"))
        {
            throw new McpException($"unknown direction '{direction}'; use to, from, or function");
        }
        // One place and a range in one call ask two questions, and a half range no one (D228).
        if (address is not null && (start is not null || end is not null))
        {
            throw new McpException("address names one place, and start and end a range: give address alone, or start and end");
        }
        if ((start is null) != (end is null))
        {
            throw new McpException(start is null
                ? "end closes a range that start opens: give start too, the first address of it"
                : "start opens a range that end closes: give end too, the last address of it");
        }
        if (address is null && start is null)
        {
            throw new McpException("give address, the one place to look up, or start and end, a range");
        }
        var range = start is not null;
        // Refused rather than read as the one address: a range of 'function' has no one answer.
        if (range && kind == "function")
        {
            throw new McpException("a range takes direction 'to' or 'from'; 'function' lists one function's references");
        }
        // Refused rather than ignored: one address's rows would read as the grouping that was asked for.
        if (byFunction && !range)
        {
            throw new McpException("byFunction groups the references of a range: give start and end instead of address");
        }
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        return !range
            ? await XrefsOf(lease.Session.Client, address!, kind, offset, limit, ct).ConfigureAwait(false)
            : byFunction
                ? await XrefsByFunction(lease.Session.Client, start!, end!, kind, offset, limit, GroupedReferencesAtMost, ct).ConfigureAwait(false)
                : await XrefsInRange(lease.Session.Client, start!, end!, kind, offset, limit, ct).ConfigureAwait(false);
    }

    internal static async Task<object> XrefsInRange(
        GhidraClient client, string start, string end, string kind, int offset, int limit, CancellationToken ct)
    {
        limit = limit <= 0 ? Paginate.DefaultLimit : Math.Min(limit, Paginate.MaxLimit);
        var direction = kind == "to" ? ReferenceDirection.To : ReferenceDirection.From;
        var page = await client.ListReferencesAsync(start, end, direction, limit, Math.Max(0, offset), ct)
            .ConfigureAwait(false);
        var functions = page.References.Count > 0
            ? FunctionIndex.Of(await client.ListFunctionsAsync(false, ct).ConfigureAwait(false))
            : null;
        return new
        {
            items = page.References.Select(r => XrefRow(r, functions)).ToList(),
            limit,
            next_start = page.NextStart,
            next_offset = page.NextStart is null ? (int?)null : page.NextSkip,
            absence = page.References.Count == 0 ? new { scope = RangeReferencesScope } : null,
        };
    }

    private static object XrefRow(GhidraReference r, FunctionIndex? functions)
    {
        var holder = functions?.Containing(r.FromAddress);
        var target = functions?.Containing(r.ToAddress);
        return new
        {
            from = r.FromAddress,
            from_function = holder?.Name,
            from_function_entry = holder?.EntryPoint,
            to = r.ToAddress,
            to_function = target?.Name,
            to_function_entry = target?.EntryPoint,
            type = r.ReferenceType,
            is_call = r.IsCall,
            is_jump = r.IsJump,
            is_data = r.IsData,
            tail_call = r.IsTailCall,
        };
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
        var rows = refs.Select(r => XrefRow(r, functions)).ToList();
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

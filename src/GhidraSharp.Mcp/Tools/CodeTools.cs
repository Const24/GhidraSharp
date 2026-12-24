using System.ComponentModel;
using System.ComponentModel.DataAnnotations;
using System.Runtime.ExceptionServices;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

/// <summary>Read-only code views: decompilation, function detail, disassembly listing.</summary>
[McpServerToolType]
public sealed class CodeTools
{
    // How far a read with no count goes where no function bounds it. It has to end somewhere, and the reply says so.
    private const int DefaultWindow = 64;

    /// <summary>
    /// The one way every tool that acts on a function reads the place it is given (D228): <see cref="ResolveFunctionAsync"/>.
    /// </summary>
    internal const string FunctionPlace =
        "A function's name, or its entry or any address in it (e.g. 0x401000). A value that starts with 0x is an address; " +
        "any other is looked up as a name first, then read as an address. A name several functions have is refused with " +
        "their entries, because it does not say which.";

    internal const string CallersScope =
        "no function has a recorded call to this one. An indirect call analysis did not resolve is not " +
        "counted, nor is code outside any function: xrefs with direction 'to' lists every recorded reference.";

    [McpServerTool(Name = "decompile", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("Decompile a function to C by name or entry address; large output is truncated at a line boundary with an offset to continue. An imported function is refused, as its code is not in this program, and an address no function holds with what is there instead. With asEntry, an address no function holds is decompiled from as if a function started there, writing nothing, so on a program opened read-only too; no_function says so. The reply names the language and compiler spec it was decompiled under, and inputs lists what the function reads before it writes, each register and stack location as ECX:4 or Stack[0x4]:4, leaving out the stack pointer, a register only saved and restored, and globals.")]
    public static async Task<object> Decompile(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description(FunctionPlace)] string address,
        [Description("Character offset to resume a previously truncated decompilation.")] int offset = 0,
        [Description("Where no function holds the address, decompile from it as an entry instead of refusing; takes an address, not a name.")] bool asEntry = false,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var stamp = new ProgramStamp(lease.Session.Language, lease.Session.CompilerSpec);
        return asEntry
            ? await DecompileFromAddressOf(lease.Session.Client, stamp, address, offset, ct).ConfigureAwait(false)
            : await DecompileOf(lease.Session.Client, stamp, address, offset, ct).ConfigureAwait(false);
    }

    internal const string NoFunctionNote =
        "No function holds this address: the code was decompiled from it as if one started there, and nothing was " +
        "written. define_function makes the function, on a program opened writable.";

    // D127: what the decompiler makes of the code from an address, where D104 refuses for want of a function.
    internal static async Task<object> DecompileFromAddressOf(GhidraClient client, ProgramStamp stamp, string address, int offset, CancellationToken ct)
    {
        var d = await client.DecompileFromAddressAsync(address, ct: ct).ConfigureAwait(false);
        return new
        {
            signature = d.Signature,
            entry = d.EntryPoint,
            is_success = d.IsSuccess,
            error = d.Error,
            no_function = d.NoFunction ? true : (bool?)null,
            note = d.NoFunction ? NoFunctionNote : null,
            language = stamp.Language,
            compiler_spec = stamp.CompilerSpec,
            code = Truncate.Text(d.CCode, offset),
            inputs = d.IsSuccess ? d.Inputs : null,
        };
    }

    internal static async Task<object> DecompileOf(GhidraClient client, ProgramStamp stamp, string address, int offset, CancellationToken ct)
    {
        var function = await ResolveOrSayWhatIsThereAsync(client, address, includeCallers: false, ct, ownAsEntry: true).ConfigureAwait(false);
        if ((function.ThunkTargetEntry is not null || function.EntryPoint.StartsWith("EXTERNAL:", StringComparison.Ordinal))
            && await WhyNoCodeAsync(client, function.EntryPoint, ct).ConfigureAwait(false) == "imported")
        {
            throw new McpException(
                $"'{function.Name}' at {function.EntryPoint} is an imported function: it has no code in this program to decompile");
        }
        var d = await client.DecompileAtAsync(function.EntryPoint, ct: ct).ConfigureAwait(false);
        return new
        {
            signature = d.Signature,
            entry = d.EntryPoint,
            is_success = d.IsSuccess,
            error = d.Error,
            language = stamp.Language,
            compiler_spec = stamp.CompilerSpec,
            code = Truncate.Text(d.CCode, offset),
            inputs = d.IsSuccess ? d.Inputs : null,
        };
    }

    [McpServerTool(Name = "decompile_all", ReadOnly = false, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "Decompile every function this program defines into one C file under the server's export folder, and reply with its " +
        "path and counts rather than the text. Each function is headed by a line '// -- fn @<entry>  <signature> --'. Those " +
        "the decompiler failed on are rows of a tab-separated file beside it, with the reason; the reply names the first " +
        "few. Each call writes files of its own, named by written_at, and replaces none; the exports of any program older " +
        "than 7 days are deleted then. A large program takes minutes to hours. Other calls on it are answered " +
        "meanwhile, each after the function then being decompiled, and an edit made meanwhile shows only in the functions " +
        "decompiled after it.")]
    public static async Task<object> DecompileAll(
        SessionManager sessions,
        McpOptions options,
        [Description("The program_id to query.")] string programId,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var session = lease.Session;
        return await DecompileAllOf(
            session.Client,
            new ProgramStamp(session.Language, session.CompilerSpec),
            ExportFiles.FolderFor(options, programId),
            ct).ConfigureAwait(false);
    }

    // The reply names this many failures; the file beside the C holds them all.
    internal const int FailuresShown = 20;

    internal static async Task<object> DecompileAllOf(
        GhidraClient client, ProgramStamp stamp, ExportFiles.Folder folder, CancellationToken ct)
    {
        var functions = await client.ListFunctionsAsync(false, ct).ConfigureAwait(false);
        var code = new System.Text.StringBuilder()
            .Append("// ").Append(functions.Count).Append(" functions, decompiled under ")
            .Append(stamp.Language).Append(' ').Append(stamp.CompilerSpec).Append('\n').Append('\n');
        var decompiled = new HashSet<string>(StringComparer.Ordinal);
        var refused = new Dictionary<string, string>(StringComparer.Ordinal);
        var unattributed = new List<string>();
        await foreach (var d in client.DecompileManyAsync(all: true, ct: ct).ConfigureAwait(false))
        {
            if (d.IsSuccess)
            {
                code.Append("// -- fn @").Append(d.EntryPoint).Append("  ").Append(d.Signature).Append(" --\n")
                    .Append(d.CCode.TrimEnd()).Append('\n').Append('\n');
                decompiled.Add(d.EntryPoint);
            }
            else if (d.EntryPoint.Length > 0)
            {
                refused[d.EntryPoint] = d.Error;
            }
            else
            {
                unattributed.Add(d.Error);
            }
        }

        // A sweep the server ends early, when its decompiler cannot be brought back, answers once with no address, so a
        // function can be missing with nothing said about it: the list names every one it did not decompile.
        var unanswered = unattributed.Count > 0
            ? string.Join("; ", unattributed.Distinct(StringComparer.Ordinal))
            : "the decompile stream ended without answering for this function";
        var failures = functions
            .Where(f => !decompiled.Contains(f.EntryPoint))
            .Select(f => (Entry: f.EntryPoint, f.Name, Reason: refused.GetValueOrDefault(f.EntryPoint, unanswered)))
            .ToList();
        var rows = new System.Text.StringBuilder("entry\tname\treason\n");
        foreach (var (entry, name, reason) in failures)
        {
            rows.AppendJoin('\t', entry, ExportFiles.Field(name), ExportFiles.Field(reason)).Append('\n');
        }
        // The failures first: a call killed between the two leaves a list that names no C, not a C that reads whole without one.
        var written = await folder
            .WriteAsync("decompiled", [(".failures.tsv", rows.ToString()), (".c", code.ToString())], ct).ConfigureAwait(false);
        return new
        {
            path = written.Paths[1],
            failures_path = written.Paths[0],
            written_at = written.AtUtc,
            older_exports_removed = written.OlderRemoved,
            functions = functions.Count,
            decompiled = decompiled.Count,
            failed = failures.Count,
            failures = failures.Take(FailuresShown).Select(f => new { entry = f.Entry, name = f.Name, reason = f.Reason }).ToList(),
            language = stamp.Language,
            compiler_spec = stamp.CompilerSpec,
        };
    }

    [McpServerTool(Name = "function", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "Function detail by name or address: 'summary' for the prototype and size, 'full' to also include parameters, " +
        "locals, callers and decompiled C (decompile false leaves the C out, and the decompiler is not run), 'calls' " +
        "for what its code calls, the data it refers to, with names, types " +
        "and values, and the constants in its operands, without decompiling. code_unit on a callee says that no " +
        "instruction starts there: data or undefined bytes, a target read out of a table and not code. size counts the addresses its body " +
        "holds, which can lie in several runs. " +
        "An address no function holds is refused with what is there: an instruction, defined data, undefined bytes " +
        "or no memory. When the decompiler fails, 'full' still returns the rest, with " +
        "decompile_error in place of decompilation, and inputs as decompile gives them. unattributed_call_refs counts calls into it from code in no " +
        "function, which no callers list can show, unresolved_call_sites its calls with no known target, and " +
        "calls_into_no_function, with the lowest call sites, its calls to a known address where no function starts: " +
        "counts of what is known to be missing, and zero does not mean complete.")]
    public static async Task<object> Function(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description(FunctionPlace)] string address,
        [Description("'summary' (default), 'full' or 'calls'."), AllowedValues("summary", "full", "calls")] string detail = "summary",
        [Description("Character offset to resume a truncated decompilation (detail='full' only).")] int offset = 0,
        [Description("With detail 'full', false gives parameters, locals and callers without the decompiled C, whose text can run to tens of thousands of characters.")] bool decompile = true,
        CancellationToken ct = default)
    {
        var level = ParseDetail(detail);
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var client = lease.Session.Client;
        return level == Detail.Calls
            ? await CallsOf(client, address, ct).ConfigureAwait(false)
            : await FunctionOf(client, new ProgramStamp(lease.Session.Language, lease.Session.CompilerSpec), address, level == Detail.Full, offset, decompile, ct).ConfigureAwait(false);
    }

    internal enum Detail { Summary, Full, Calls }

    // Refused before the lease, so a typo does not pay to bring a suspended program back.
    internal static Detail ParseDetail(string detail) =>
        detail?.ToLowerInvariant() switch
        {
            "full" => Detail.Full,
            "summary" => Detail.Summary,
            "calls" => Detail.Calls,
            _ => throw new McpException($"unknown detail '{detail}'; use summary, full or calls"),
        };

    // Past this many places, naming each would cost a large function two calls a place; the rest are listed unnamed.
    internal const int NamedPlacesAtMost = 100;

    private const int ValueAtMost = 200;

    internal const string CallsScope =
        "calls and data hold the references analysis recorded from the body, so an indirect call it did not resolve " +
        "is in neither: unresolved_call_sites counts those. calls_into_no_function counts the calls here to an address in " +
        "memory where no function starts, which call_graph has no edge for. An import Ghidra made no function of, as one only " +
        "jumped to through its slot, is in calls with no edge there either, and in no count.";

    // What the code calls, reads and compares against, without the decompile (D108).
    internal static async Task<object> CallsOf(GhidraClient client, string address, CancellationToken ct)
    {
        var fd = await ResolveOrSayWhatIsThereAsync(client, address, includeCallers: false, ct).ConfigureAwait(false);
        if (fd.EntryPoint.StartsWith("EXTERNAL:", StringComparison.Ordinal))
        {
            throw new McpException(
                $"'{fd.Name}' at {fd.EntryPoint} is an imported function: it has no code in this program to call or refer to anything");
        }
        var gaps = await client.GetFlowGapsAsync([fd.EntryPoint], ct).ConfigureAwait(false);
        var refs = await client.GetFunctionReferencesAsync(fd.EntryPoint, ct).ConfigureAwait(false);
        var rows = await client.GetInstructionsAsync(fd.EntryPoint, 0, ct).ConfigureAwait(false);

        // A stack reference is a local, which function 'full' and listing's stack_variables name already.
        var calls = ByTarget(refs.Where(r => r.IsCall || r.IsTailCall));
        var reads = ByTarget(refs.Where(r => r.IsData && !r.IsCall && !r.ToAddress.StartsWith("Stack[", StringComparison.Ordinal)));
        var places = calls.Concat(reads).Select(t => t.To).Distinct(StringComparer.Ordinal).ToList();

        var names = new Dictionary<string, string?>(StringComparer.Ordinal);
        foreach (var to in places.Take(NamedPlacesAtMost))
        {
            names[to] = await PrimaryNameAsync(client, to, ct).ConfigureAwait(false);
        }
        var units = new Dictionary<string, string?>(StringComparer.Ordinal);
        foreach (var to in calls.Select(t => t.To).Where(names.ContainsKey))
        {
            units[to] = await CodeUnitOfCalleeAsync(client, to, ct).ConfigureAwait(false);
        }
        var items = new Dictionary<string, DataItem?>(StringComparer.Ordinal);
        foreach (var to in reads.Select(t => t.To).Where(names.ContainsKey))
        {
            items[to] = await DefinedDataAtAsync(client, to, ct).ConfigureAwait(false);
        }

        return new
        {
            name = fd.Name,
            entry = fd.EntryPoint,
            signature = fd.Signature,
            size = fd.Size,
            calls = calls.Select(t => new
            {
                to = t.To,
                name = names.GetValueOrDefault(t.To),
                code_unit = units.GetValueOrDefault(t.To),
                from = t.From,
            }).ToList(),
            data = reads.Select(t =>
            {
                var item = items.GetValueOrDefault(t.To);
                return new
                {
                    to = t.To,
                    name = names.GetValueOrDefault(t.To),
                    data_type = item?.DataType,
                    value = item is null ? null : Cut(item.Value),
                    from = t.From,
                };
            }).ToList(),
            constants = rows
                .SelectMany(i => i.Constants.Select(c => (Value: c, At: i.Address)))
                .GroupBy(c => c.Value, StringComparer.Ordinal)
                .Select(g => new { value = g.Key, at = g.Select(c => c.At).Distinct(StringComparer.Ordinal).ToList() })
                .ToList(),
            unattributed_call_refs = gaps.UnattributedCallRefs,
            unresolved_call_sites = gaps.UnresolvedCallSites,
            calls_into_no_function = gaps.CallsIntoNoFunction,
            calls_into_no_function_samples = GraphTools.Samples(gaps.CallsIntoNoFunctionSamples),
            notice = places.Count > NamedPlacesAtMost
                ? $"it calls or refers to {places.Count} places, and the first {NamedPlacesAtMost} are named: the rest " +
                  "have no name, code_unit, data_type or value here, which function and data_at give for each."
                : null,
            scope = CallsScope,
        };
    }

    // In order of first use, as the body is walked in address order.
    private static List<(string To, List<string> From)> ByTarget(IEnumerable<GhidraReference> refs) =>
        [.. refs.GroupBy(r => r.ToAddress, StringComparer.Ordinal)
            .Select(g => (g.Key, g.Select(r => r.FromAddress).Distinct(StringComparer.Ordinal).ToList()))];

    private static async Task<string?> PrimaryNameAsync(GhidraClient client, string address, CancellationToken ct)
    {
        try
        {
            var symbols = await client.GetSymbolsAtAsync(address, ct).ConfigureAwait(false);
            return (symbols.FirstOrDefault(s => s.IsPrimary) ?? (symbols.Count > 0 ? symbols[0] : null))?.Name;
        }
        catch (GhidraException)
        {
            // A place the server cannot read as an address, such as a register: unnamed, not the whole reply lost.
            return null;
        }
    }

    // Ghidra keeps the name EXTERNAL for the block its loaders make for imports, and what a call reaches there is one.
    private const string ImportsBlock = "EXTERNAL";

    /// <summary>
    /// What a callee holds where no instruction is, <c>data</c> or <c>undefined</c>. Null for code, an import and an address
    /// off the map, and for a place the server cannot describe, which loses this one field and not the reply (D274).
    /// </summary>
    internal static async Task<string?> CodeUnitOfCalleeAsync(GhidraClient client, string address, CancellationToken ct)
    {
        if (address.StartsWith("EXTERNAL:", StringComparison.Ordinal))
        {
            return null;
        }
        try
        {
            var at = await client.DescribeAddressAsync(address, ct).ConfigureAwait(false);
            return at is { MemoryBlock: not (null or ImportsBlock), CodeUnit: "data" or "undefined" } ? at.CodeUnit : null;
        }
        catch (GhidraException)
        {
            return null;
        }
    }

    private static async Task<DataItem?> DefinedDataAtAsync(GhidraClient client, string address, CancellationToken ct)
    {
        try
        {
            var item = await client.GetDataAtAsync(address, ct).ConfigureAwait(false);
            return item.Defined ? item : null;
        }
        catch (GhidraException)
        {
            return null;
        }
    }

    private static string? Cut(string value) =>
        value.Length == 0 ? null : value.Length <= ValueAtMost ? value : value[..ValueAtMost] + "...";

    internal static Task<object> FunctionOf(
        GhidraClient client, ProgramStamp stamp, string address, bool full, int offset, CancellationToken ct) =>
        FunctionOf(client, stamp, address, full, offset, decompile: true, ct);

    internal static async Task<object> FunctionOf(
        GhidraClient client, ProgramStamp stamp, string address, bool full, int offset, bool decompile, CancellationToken ct)
    {
        var fd = await ResolveOrSayWhatIsThereAsync(client, address, full, ct).ConfigureAwait(false);
        var gaps = await client.GetFlowGapsAsync([fd.EntryPoint], ct).ConfigureAwait(false);

        if (!full)
        {
            return new
            {
                name = fd.Name,
                entry = fd.EntryPoint,
                signature = fd.Signature,
                return_type = fd.ReturnType,
                calling_convention = fd.CallingConvention,
                size = fd.Size,
                unattributed_call_refs = gaps.UnattributedCallRefs,
                unresolved_call_sites = gaps.UnresolvedCallSites,
                calls_into_no_function = gaps.CallsIntoNoFunction,
                calls_into_no_function_samples = GraphTools.Samples(gaps.CallsIntoNoFunctionSamples),
            };
        }

        // By entry, so nothing can put one function's code beside another's signature.
        var dc = decompile ? await client.DecompileAtAsync(fd.EntryPoint, ct: ct).ConfigureAwait(false) : null;
        return new
        {
            language = stamp.Language,
            compiler_spec = stamp.CompilerSpec,
            name = fd.Name,
            entry = fd.EntryPoint,
            signature = fd.Signature,
            return_type = fd.ReturnType,
            calling_convention = fd.CallingConvention,
            size = fd.Size,
            parameters = fd.Parameters.Select(p => new { name = p.Name, type = p.DataType, storage = p.Storage }).ToList(),
            locals = fd.Locals.Select(p => new { name = p.Name, type = p.DataType, storage = p.Storage }).ToList(),
            callers = fd.Callers,
            callers_scope = fd.Callers is { Count: 0 } ? CallersScope : null,
            unattributed_call_refs = gaps.UnattributedCallRefs,
            unresolved_call_sites = gaps.UnresolvedCallSites,
            calls_into_no_function = gaps.CallsIntoNoFunction,
            calls_into_no_function_samples = GraphTools.Samples(gaps.CallsIntoNoFunctionSamples),
            decompilation = dc is { IsSuccess: true } ? Truncate.Text(dc.CCode, offset) : null,
            decompile_error = dc is { IsSuccess: false } ? dc.Error : null,
            inputs = dc is { IsSuccess: true } ? dc.Inputs : null,
        };
    }

    [McpServerTool(Name = "listing", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "Disassembly listing at an address, in address order. With no count it reads the whole function holding " +
        "the address, or, where no function holds it, the 64 instructions from there. With a count it reads that " +
        "many from the address, on across functions and over whatever lies between them. Paginated. stopped_by " +
        "says why the read ended: function_end, count, end_of_listing, default_window, not_disassembled for a " +
        "function with no instructions, or imported for one whose code is not in this program. Read each row's " +
        "address: the first can be below the address, as a function's body can start there, and with a count or " +
        "a window it is the next instruction at or after it in its address space, however far on. When that is not " +
        "the address, first_row_at and skipped_bytes say how far on, and the notice says what is at the address: " +
        "undefined bytes nothing disassembled, data, the inside of an instruction, or no memory. A row whose operands " +
        "analysis tied to the stack has stack_variables, one entry for each place: frame_offset, the reference's own " +
        "offset from the stack pointer at the function's entry where the text gives a register and an offset, so in " +
        "the middle of a buffer not its start; and the name and storage of the local or parameter function gives that holds " +
        "it, left out where none does. An instruction in the delay slot of the " +
        "branch before it prints with a leading underscore, _mov.l for mov.l, so a count by mnemonic strips it.")]
    public static async Task<object> Listing(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("With a count, where to start (hex); with none, any address in the function. An address only: a name that does not read as hex is refused here, and one that does is read as an address.")] string address,
        [Description("Maximum instructions to read; 0 or less reads the containing function.")] int count = 0,
        [Description("Row offset to start the page at.")] int offset = 0,
        [Description(Paginate.LimitDescription)] int limit = 200,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var client = lease.Session.Client;
        var holding = count > 0 ? null : await AtAnAddress(address, () => client.DescribeAddressAsync(address, ct)).ConfigureAwait(false);
        var holdingFunction = holding?.FunctionName;
        var bound = count > 0 ? count : DefaultWindow;
        // One past the bound, which is the only way to tell stopping at it from running out exactly there.
        var asked = holdingFunction is not null ? 0 : bound == int.MaxValue ? bound : bound + 1;
        var listing = await AtAnAddress(address, () => client.ReadListingAsync(address, asked, ct)).ConfigureAwait(false);
        var read = listing.Instructions;
        var rows = (holdingFunction is not null ? read : read.Take(bound)).Select(i => new ListingRow
        {
            Address = i.Address,
            Mnemonic = i.Mnemonic,
            Text = i.Representation,
            BytesHex = Convert.ToHexString(i.Bytes),
            Length = i.Length,
            StackVariables = i.StackVariables.Count > 0
                ? [.. i.StackVariables.Select(s => new ListingRowStackVariable
                {
                    FrameOffset = s.FrameOffset < 0 ? $"-0x{unchecked((ulong)-s.FrameOffset):x}" : $"0x{s.FrameOffset:x}",
                    Name = s.Name,
                    Storage = s.Storage,
                })]
                : null,
        }).ToList();

        var stoppedBy = holdingFunction is not null
            ? rows.Count > 0 ? "function_end" : await WhyNoCodeAsync(client, holding?.FunctionEntry, ct).ConfigureAwait(false)
            : read.Count <= bound ? "end_of_listing" : count > 0 ? "count" : "default_window";
        var notice = stoppedBy switch
        {
            "default_window" => $"no function holds this address, so this read the {DefaultWindow} instructions from it. A count reads further.",
            "not_disassembled" => $"nothing in the body of '{holdingFunction}' is disassembled.",
            "imported" => $"'{holdingFunction}' is imported: its code is not in this program, so there is nothing to list. call_graph with direction 'up' walks its callers.",
            "end_of_listing" when rows.Count == 0 => "nothing is disassembled at or after this address.",
            _ => null,
        };
        // A read in address order starts at the next instruction however far on, and a first row that moved
        // reads as code at the address unless the reply says otherwise (D105).
        var skipped = holdingFunction is null && rows.Count > 0 && listing.SkippedBytes is > 0 ? listing.SkippedBytes : null;
        if (skipped is not null)
        {
            var at = holding ?? await client.DescribeAddressAsync(address, ct).ConfigureAwait(false);
            var skip = $"no instruction at {at.Address}{WhatIsAt(at)}. The first row is {skipped} bytes on, at {rows[0].Address}.";
            notice = notice is null ? skip : $"{skip} {notice}";
        }
        // count<=0 means "the whole containing function", and the survey tool deliberately points at
        // the biggest ones — so this default is exactly where an unpaged dump would hurt.
        var page = Paginate.Of(rows, offset, limit);
        return page with
        {
            StoppedBy = stoppedBy,
            Notice = page.Notice ?? notice,
            FirstRowAt = skipped is null ? null : rows[0].Address,
            SkippedBytes = skipped,
        };
    }

    private static string WhatIsAt(AddressDescription at)
    {
        var start = at.CodeUnitStart is not null && at.CodeUnitStart != at.Address ? at.CodeUnitStart : null;
        return at.MemoryBlock is null ? ": no memory is there" : at.CodeUnit switch
        {
            "instruction" => $": it is inside the instruction at {start}",
            "data" => start is null ? ": defined data is there" : $": it is inside the data item at {start}",
            "undefined" => ": the bytes there are undefined, not disassembled",
            _ => "",
        };
    }

    // The lookup by address also finds an imported function or its placeholder, and the list of what this
    // program defines holds neither. Callers pay for the list only where an import is possible.
    private static async Task<string> WhyNoCodeAsync(GhidraClient client, string? entry, CancellationToken ct)
    {
        var functions = await client.ListFunctionsAsync(false, ct).ConfigureAwait(false);
        return functions.Any(f => f.EntryPoint == entry) ? "not_disassembled" : "imported";
    }

    // Resolve an argument that may be either a name or an address. A name of pure hex characters is
    // legal and real (dead, beef, cafe are applied names an analyst writes), so a syntactic guess
    // would silently read address 0xdead instead of the function called "dead". Try the name first
    // and fall back to the address: one extra round trip, only on input that could be either. A name
    // several functions have is an answer, and not a reason to try it as an address.
    internal static async Task<FunctionDetail> ResolveFunctionAsync(
        GhidraClient client, string address, bool includeCallers, CancellationToken ct)
    {
        if (address.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            return await client.GetFunctionAtAsync(address, includeCallers, ct).ConfigureAwait(false);
        }
        try
        {
            return await client.GetFunctionByNameAsync(address, includeCallers, ct).ConfigureAwait(false);
        }
        catch (GhidraException e) when (e is not AmbiguousFunctionNameException && CouldBeAnAddress(address))
        {
            return await client.GetFunctionAtAsync(address, includeCallers, ct).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// <see cref="ResolveFunctionAsync"/>, which says what is at an address no function holds. With <c>ownAsEntry</c> the
    /// calling tool takes <c>asEntry</c>, and the refusal names that way on (D178).
    /// </summary>
    internal static Task<FunctionDetail> ResolveOrSayWhatIsThereAsync(
        GhidraClient client, string address, bool includeCallers, CancellationToken ct, bool ownAsEntry = false) =>
        OrWhatIsThereAsync(
            client, address, !address.StartsWith("0x", StringComparison.OrdinalIgnoreCase),
            () => ResolveFunctionAsync(client, address, includeCallers, ct), ownAsEntry, ct);

    /// <summary>The function holding an address, or a refusal that says what is there instead.</summary>
    internal static Task<FunctionDetail> FunctionAtOrSayWhatIsThereAsync(
        GhidraClient client, string address, bool includeCallers, CancellationToken ct) =>
        OrWhatIsThereAsync(client, address, triedAsName: false, () => client.GetFunctionAtAsync(address, includeCallers, ct), ownAsEntry: false, ct);

    // GetFunction fails alike for no function, no program and a bad address (D60), and "no function found"
    // reads as a dead end where code no function covers is the usual find on a raw image. So the failure
    // is asked about, and only an answer that no function holds the address replaces it (D104).
    private static async Task<FunctionDetail> OrWhatIsThereAsync(
        GhidraClient client, string asked, bool triedAsName, Func<Task<FunctionDetail>> lookup, bool ownAsEntry, CancellationToken ct)
    {
        ExceptionDispatchInfo failed;
        try
        {
            return await lookup().ConfigureAwait(false);
        }
        catch (GhidraException e) when (e is not (AmbiguousFunctionNameException or GhidraServerDiedException) && (triedAsName || IsAddressShaped(asked)))
        {
            failed = ExceptionDispatchInfo.Capture(e);
        }

        // Only imports knows that a name, or the address it gives beside one, is an import's, and only a refusal pays for
        // the list (D273).
        var imports = triedAsName ? await ImportsOrNoneAsync(client, ct).ConfigureAwait(false) : [];
        var named = imports.Where(i => i.Name == asked).ToList();
        if (named.Count > 0)
        {
            throw new McpException(NamedByAnImport(asked, named));
        }

        AddressDescription? at = null;
        if (IsAddressShaped(asked))
        {
            try
            {
                at = await client.DescribeAddressAsync(asked, ct).ConfigureAwait(false);
            }
            catch (GhidraException e) when (e is not GhidraServerDiedException)
            {
                // Not an address the server can read, which the first failure says better.
            }
        }
        if (at is null || at.FunctionName is not null)
        {
            failed.Throw();
        }
        throw new McpException(NoFunctionHolds(at, triedAsName ? asked : null, ownAsEntry, imports.FirstOrDefault(i => i.ExternalAddress == at.Address)));
    }

    private static async Task<IReadOnlyList<GhidraImport>> ImportsOrNoneAsync(GhidraClient client, CancellationToken ct)
    {
        try
        {
            return await client.ListImportsAsync(null, ct).ConfigureAwait(false);
        }
        catch (GhidraException e) when (e is not GhidraServerDiedException)
        {
            // The first failure is the answer then.
            return [];
        }
    }

    // An import that is no function gets words of its own: call_graph and call_arguments refuse its address too.
    private static string NamedByAnImport(string name, List<GhidraImport> named)
    {
        var none = $"no function of this program is named '{name}', and ";
        if (named is [var one])
        {
            return $"{none}an import is: from {one.Library}, at {one.ExternalAddress}. " + (one.IsFunction
                ? "Its code is not in this program: give that address, its xref_address, to call_graph or call_arguments for its callers, or the name to anchors."
                : NoFunctionMadeOfIt);
        }
        // Each way on is for an import the refusal names, so the ones past the cut open neither.
        var shown = named.Take(GraphTools.TargetsShown).ToList();
        var each = shown.Select(i => $"from {i.Library}, at {i.ExternalAddress}{(i.IsFunction ? "" : ", no function")}");
        var more = named.Count > shown.Count ? $" and {named.Count - shown.Count} more, which imports shows" : "";
        return $"{none}{named.Count} imports are: {string.Join("; ", each)}{more}." +
            (shown.Exists(i => i.IsFunction)
                ? " Their code is not in this program: give the address of one, its xref_address, to call_graph or call_arguments for its callers, or the name to anchors."
                : "") +
            (shown.Exists(i => !i.IsFunction)
                ? " Ghidra made no function of one marked so, so no call edge reaches it: xrefs on its address, or anchors on the name, lists what refers to it."
                : "");
    }

    private const string NoFunctionMadeOfIt =
        "Ghidra made no function of it, so no call edge reaches it: xrefs on that address, or anchors on the name, lists what refers to it.";

    // A name tried first is named too: "dead" meant as a name reads the refusal of address 0xdead otherwise.
    // Where the refusing tool takes asEntry, that comes first: it reads the code on a read-only program too, and
    // define_function, the only way on these refusals named before, needs a writable one (D178).
    internal static string NoFunctionHolds(AddressDescription at, string? triedName, bool ownAsEntry = false, GhidraImport? import = null)
    {
        var name = triedName is null ? "" : $"no function is named '{triedName}', and ";
        var where = $"{name}no function holds {at.Address}";
        if (import is not null)
        {
            return $"{where}, the import '{import.Name}' from {import.Library}. {NoFunctionMadeOfIt}";
        }
        if (at.MemoryBlock is null)
        {
            return $"{where}, and nothing is there: no memory block holds that address. memory_map lists the blocks.";
        }
        var start = at.CodeUnitStart is not null && at.CodeUnitStart != at.Address ? at.CodeUnitStart : null;
        return at.CodeUnit switch
        {
            "instruction" when start is null =>
                $"{where}: an instruction is there, in block {at.MemoryBlock}, code no function covers. " + (ownAsEntry
                    ? $"asEntry: true at {at.Address} reads it as if a function started there, writing nothing; define_function makes one from it, on a program opened writable."
                    : "define_function makes one from it."),
            "instruction" =>
                $"{where}: it is inside the instruction at {start}, in block {at.MemoryBlock}, code no function covers. " + (ownAsEntry
                    ? $"asEntry: true at {start} reads it as if a function started at that instruction, writing nothing; define_function makes one from where that code starts, on a program opened writable."
                    : "define_function makes one from where that code starts."),
            "data" =>
                $"{where}: defined data is there{(start is null ? "" : $", in the item at {start}")}, in block {at.MemoryBlock}, and not code. data_at says what it is.",
            "undefined" =>
                $"{where}: the bytes there, in block {at.MemoryBlock}, are undefined, neither code nor data. " + (ownAsEntry
                    ? $"Where they hold code, asEntry: true at {at.Address} reads them as if a function started there, writing nothing; define_function disassembles from there and makes a function, on a program opened writable."
                    : "define_function disassembles from there and makes a function, where they hold code."),
            _ => $"{where}, in block {at.MemoryBlock}.",
        };
    }

    // listing reads from a place, and a function's name is none (D228): the server's "bad address" alone does not say
    // the value was a name, read as an address.
    private static async Task<T> AtAnAddress<T>(string address, Func<Task<T>> read)
    {
        try
        {
            return await read().ConfigureAwait(false);
        }
        catch (GhidraException e) when (e is not GhidraServerDiedException && !AddressForm.ReadsAsAddress(address))
        {
            throw new McpException(
                $"listing takes an address, not a name, and '{address}' does not read as one. function, decompile and " +
                "call_graph take a function's name; list_functions and list_symbols give its address.", e);
        }
    }

    private static bool IsAddressShaped(string value) =>
        value.StartsWith("0x", StringComparison.OrdinalIgnoreCase) || CouldBeAnAddress(value);

    // Bare hex, or as a tool prints one in a space of its own: ram:00401000, EXTERNAL:00000001. A qualified
    // name has two colons together, so Foo::bad is not one.
    private static bool CouldBeAnAddress(string value)
    {
        var colon = value.IndexOf(':', StringComparison.Ordinal);
        var digits = colon >= 0 && colon == value.LastIndexOf(':') ? value[(colon + 1)..] : value;
        return digits.Length > 0 && digits.All(Uri.IsHexDigit);
    }
}

/// <summary>What a piece of decompiled C was produced under, which the code itself does not say.</summary>
internal readonly record struct ProgramStamp(string? Language, string? CompilerSpec);

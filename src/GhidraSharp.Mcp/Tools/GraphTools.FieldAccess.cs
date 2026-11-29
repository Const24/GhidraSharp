using System.ComponentModel;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

public sealed partial class GraphTools
{
    // Each function is decompiled, at 9 to 23 ms a function on the four programs D150 measured.
    internal const int FunctionsByDefault = 500;

    // A page ends after the function that takes it this far, so a reply stays one a host shows whole (D131).
    internal const int AccessesAPage = 500;

    internal const string FixedAddressIsNoBase =
        "is a fixed address, and memory at a fixed address is no row here: xrefs with direction 'to' lists the instructions " +
        "that read and write an address the program has memory at. A pointer kept at one is a base, written *(0x404300).";

    [McpServerTool(Name = "field_access", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "Which instructions read and write a field: the memory each function reaches through an address it computes, as " +
        "the decompiler keeps it, each access as a base and an offset from it. base is what the address is made from: a " +
        "register or stack location as the function has it at entry (ECX, Stack[0x4], the names decompile gives in " +
        "inputs), what memory holds at another base or at a fixed address (*(ECX+0x4), *(0x404300)), or a call's result " +
        "(call(00401020), by the calling instruction). base is absent where the decompiler makes the address another way, " +
        "as a pointer that moves in a loop, and variable is then its name for it; it is absent too where the pointer " +
        "started as a constant or a number a call or a store between may have replaced, as a local that starts null and " +
        "a call sets through its address, or is what memory holds past such a pointer, and the row then has " +
        "base_may_have_changed set and as its offset the field's, plus the start where that is a constant. From a start " +
        "that is no null that offset is an address as it is written, 0xffff8010 on a 32-bit target and not a negative; " +
        "from a null it is the field's own, -0x4 for one before it. kind is read, write, or address: the field's address " +
        "itself goes into a call, into " +
        "memory or out as the result, so the access is made elsewhere. address is the instruction that makes the access, " +
        "the one in a branch's delay slot where it sits there, and offset and size are the bytes that instruction itself " +
        "reads or writes: where the decompiler makes one value of what two instructions read or write, as the halves of " +
        "a 64-bit field on a 32-bit target, each instruction is a row and merged_with names the others; " +
        "wider_than_instruction marks a row whose offset and size " +
        "are the decompiler's, wider than the instruction's, where its own bytes could not be told. Give " +
        "fieldOffset, base or both to keep the accesses that match, in the functions named or, with none named, over " +
        "every function the program defines, a page of functions at a time, each decompiled. A base matches as a row " +
        "prints it, as the decompiler's name for it (param_1), or as a register by any of its names. The match is on the " +
        "text: ECX in two functions is one object only if their callers pass one. indexed says a term that is no constant " +
        "was added too, as an array index is, and base_may_have_changed that the base came through a value a call or a " +
        "store between may have changed, or with no base that a value the address is made from did, on a way into a " +
        "join; a pointer the function itself stored in memory and reads back is under what " +
        "it stored, not under *(0x...). With neither a base nor a fieldOffset, an address row is given only where the " +
        "decompiler types the value a pointer. Not here: memory at a fixed address, alone or as a table under an index, " +
        "which xrefs lists where the program has memory at the address and nothing lists where it has none; a local, " +
        "which function 'full' lists, though a local array under an index is a row on the stack pointer; and an access " +
        "the decompiler dropped as unused. On a 64-bit target a table at a fixed address under a 32-bit index is a row, " +
        "with no base and the table's address as its offset.")]
    public static async Task<object> FieldAccess(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("The field's offset from the base, hex, such as 0x1c or -0x8; omit to keep every offset.")] string? fieldOffset = null,
        [Description("The base to keep: ECX, Stack[0x4], param_1, *(ECX+0x4), call(00401020); omit to keep every base.")]
        string? @base = null,
        [Description("Function names, or entries or any addresses in them; omit to read every function the program defines.")]
        string[]? functions = null,
        [Description("Bytes in the field: an access that touches any of them is kept.")] int fieldSize = 1,
        [Description("Functions to skip, in entry order.")] int offset = 0,
        [Description("Functions to read, at most 1000. A page also ends after the function that takes it to 500 accesses, or when the server's time for a page runs out, and says where the next starts.")]
        int limit = FunctionsByDefault,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        return await FieldAccessOf(
            lease.Session.Client, new ProgramStamp(lease.Session.Language, lease.Session.CompilerSpec),
            fieldOffset, @base, functions, fieldSize, offset, limit, ct).ConfigureAwait(false);
    }

    internal static async Task<object> FieldAccessOf(
        GhidraClient client, ProgramStamp stamp, string? fieldOffset, string? onBase, string[]? functions, int fieldSize,
        int offset, int limit, CancellationToken ct)
    {
        long? wanted = string.IsNullOrWhiteSpace(fieldOffset) ? null : SignedHex(fieldOffset, "fieldOffset");
        if (fieldSize < 1)
        {
            throw new McpException($"fieldSize {fieldSize} is not a count of bytes: give 1 or more");
        }
        onBase = string.IsNullOrWhiteSpace(onBase) ? null : onBase.Trim();
        if (onBase is not null && onBase.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            throw new McpException($"base '{onBase}' {FixedAddressIsNoBase}");
        }
        var entries = new List<string>();
        foreach (var named in functions ?? [])
        {
            var function = await CodeTools.ResolveOrSayWhatIsThereAsync(client, named, includeCallers: false, ct).ConfigureAwait(false);
            entries.Add(function.EntryPoint);
        }
        offset = Math.Max(0, offset);
        limit = limit <= 0 ? FunctionsByDefault : Math.Min(limit, Paginate.MaxLimit);
        var read = await client.GetFieldAccessesAsync(entries, onBase, wanted, fieldSize, offset, limit, AccessesAPage, ct: ct)
            .ConfigureAwait(false);
        var end = offset + read.FunctionsRead;
        var hasMore = end < read.Total;
        return new
        {
            language = stamp.Language,
            compiler_spec = stamp.CompilerSpec,
            items = read.Accesses.Select(a => new
            {
                address = a.Address,
                function = a.FunctionName,
                function_entry = a.FunctionEntry,
                kind = a.Kind switch
                {
                    FieldAccessKind.Read => "read",
                    FieldAccessKind.Write => "write",
                    FieldAccessKind.Address => "address",
                    _ => throw new InvalidOperationException($"no name for {a.Kind}"),
                },
                @base = a.Base,
                variable = a.Variable,
                offset = a.Offset < 0 ? $"-0x{unchecked((ulong)-a.Offset):x}" : $"0x{a.Offset:x}",
                size = a.Kind == FieldAccessKind.Address ? (int?)null : a.Size,
                indexed = a.IsIndexed ? true : (bool?)null,
                base_may_have_changed = a.BaseMayHaveChanged ? true : (bool?)null,
                merged_with = a.MergedWith.Count == 0 ? null : a.MergedWith,
                wider_than_instruction = a.IsWiderThanInstruction ? true : (bool?)null,
            }).ToList(),
            failures = read.Failures.Count == 0
                ? null
                : read.Failures.Select(f => new { function = f.FunctionName, function_entry = f.FunctionEntry, error = f.Error }).ToList(),
            offset,
            limit,
            total = read.Total,
            functions_read = read.FunctionsRead,
            has_more = hasMore,
            next_offset = hasMore ? end : (int?)null,
            stopped_by = read.StoppedBy,
            notice = FieldAccessNotice(read, offset, onBase is not null || wanted is not null),
        };
    }

    private static string? FieldAccessNotice(FieldAccesses read, int offset, bool asked)
    {
        if (read.Total == 0)
        {
            return "the program defines no function to read";
        }
        if (offset >= read.Total)
        {
            return "offset is past the end";
        }
        if (read.StoppedBy is { } why)
        {
            var reason = why switch
            {
                "rows" => $"it reached {AccessesAPage} accesses",
                "time" => "the server's time for a page ran out",
                _ => "the server's decompiler could not be brought back",
            };
            return $"this page stopped after {read.FunctionsRead} functions, as {reason}; next_offset goes on from there.";
        }
        // A negative says what it covers and what it does not.
        return asked && read.Accesses.Count == 0
            ? $"no access the decompiler keeps in the {read.FunctionsRead} functions read matches. An access whose address it " +
              "makes another way has no base to match. One through a copy of the pointer kept in memory has that memory " +
              "as its base, *(0x...), in a function that only reads the copy, and what was stored as its base in the " +
              "function that stored it: read a function with neither base nor fieldOffset to see how it reaches its memory."
            : null;
    }

    // Hex as the rest of the tools write it, with or without 0x, and a minus before it: a field can lie below its base.
    internal static long SignedHex(string text, string name)
    {
        var digits = text.Trim();
        var negative = digits.StartsWith('-');
        var magnitude = NavigationTools.HexValue(negative ? digits[1..] : digits, name);
        if (magnitude > long.MaxValue)
        {
            throw new McpException($"{name} '{text}' is further than an offset goes");
        }
        return negative ? -(long)magnitude : (long)magnitude;
    }
}

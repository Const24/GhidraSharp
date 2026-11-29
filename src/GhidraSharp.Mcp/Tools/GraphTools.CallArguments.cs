using System.ComponentModel;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

public sealed partial class GraphTools
{
    // Each caller is decompiled, so a page is a decompile per caller: a short default keeps one call in seconds.
    internal const int CallSitesByDefault = 25;

    internal const string NoRecordedParameters =
        "the program records no parameters for this function, so the decompiler guessed each call's arguments from what " +
        "its caller pushes or loads before it, and a call can show fewer than the function reads: decompile gives the " +
        "function's own inputs.";

    [McpServerTool(Name = "call_arguments", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "What each recorded call to a function passes, as the decompiler reads the caller: for each call site, its " +
        "caller and each argument's data_type, its decompiler name, and its constant where the decompiler's " +
        "expression for it folds to a number from constants alone, through copies, casts, extensions, arithmetic " +
        "and bit operations. A value read from a register, memory, a call's result or the stack pointer is no " +
        "constant, so a pointer to a local never is one. For a constant, target_name and target_value say what is " +
        "at that number read as an address: a small number in a program loaded at zero lands somewhere too, and " +
        "data_type says whether the decompiler takes it for a pointer. The arguments follow the signature the program " +
        "records for the function, and where it records no parameters the decompiler guesses them at each call, which " +
        "signature_note says. A page of call sites at a time, in address order, each caller decompiled once a page; " +
        "calls no analysis resolved are not recorded, so not here.")]
    public static async Task<object> CallArguments(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("A function name, or its entry or any address in it (e.g. 0x401000).")] string nameOrAddress,
        [Description("Call sites to skip, in address order.")] int offset = 0,
        [Description("Call sites to read, at most 1000. Each caller is decompiled, and a page the server's time ran out on is shorter and says where the next starts.")] int limit = CallSitesByDefault,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        return await CallArgumentsOf(
            lease.Session.Client, new ProgramStamp(lease.Session.Language, lease.Session.CompilerSpec), nameOrAddress, offset, limit, ct)
            .ConfigureAwait(false);
    }

    internal static async Task<object> CallArgumentsOf(
        GhidraClient client, ProgramStamp stamp, string nameOrAddress, int offset, int limit, CancellationToken ct)
    {
        var function = await CodeTools.ResolveOrSayWhatIsThereAsync(client, nameOrAddress, includeCallers: false, ct).ConfigureAwait(false);
        offset = Math.Max(0, offset);
        limit = limit <= 0 ? CallSitesByDefault : Math.Min(limit, Paginate.MaxLimit);
        var read = await client.GetCallArgumentsAsync(function.EntryPoint, offset, limit, ct: ct).ConfigureAwait(false);
        var end = offset + read.Sites.Count;
        var hasMore = end < read.Total;
        return new
        {
            function = function.Name,
            entry = read.FunctionEntry,
            signature = function.Signature,
            signature_note = function.Parameters.Count == 0 ? NoRecordedParameters : null,
            language = stamp.Language,
            compiler_spec = stamp.CompilerSpec,
            items = read.Sites.Select(s => new
            {
                address = s.Address,
                caller_entry = s.CallerEntry,
                caller_name = s.CallerName,
                error = s.Error,
                arguments = s.Arguments.Select(a => new
                {
                    index = a.Index,
                    data_type = a.DataType,
                    constant = a.Constant is { } value ? $"0x{value:x}" : null,
                    variable = a.Variable,
                    target_name = a.TargetName,
                    target_value = a.TargetValue,
                }).ToList(),
            }).ToList(),
            offset,
            limit,
            total = read.Total,
            has_more = hasMore,
            next_offset = hasMore ? end : (int?)null,
            other_references = read.OtherReferences,
            notice = CallArgumentsNotice(read, offset, limit, end),
        };
    }

    private static string? CallArgumentsNotice(CallArguments read, int offset, int limit, int end)
    {
        if (read.Total == 0)
        {
            return read.OtherReferences > 0
                ? $"no recorded call reaches it, and {read.OtherReferences} other references do, such as a pointer to it in data, " +
                  "which is how an import is called through its slot: anchors gives an import's call sites, and xrefs " +
                  "with direction 'to' lists the references."
                : "no recorded call or reference reaches it. A call through a register or a pointer that analysis did not " +
                  "resolve is not recorded: unresolved_call_sites in function counts those in each caller.";
        }
        if (offset >= read.Total)
        {
            return "offset is past the end";
        }
        // Shorter than asked with more to come: the server stopped starting decompiles.
        return end < read.Total && end - offset < limit
            ? $"the server stopped this page after {end - offset} call sites, as its time for a page ran out or its decompiler " +
              "could not be brought back; next_offset goes on from there."
            : null;
    }
}

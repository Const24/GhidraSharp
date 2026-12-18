using System.ComponentModel;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol;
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

    internal const string NoFunctionCalled =
        "the decompiled call goes through a computed address, or to an address where no function starts, so the decompiler " +
        "guessed its arguments from what the caller pushes or loads before it, and each storage is the place the program's " +
        "default calling convention gives that argument.";

    [McpServerTool(Name = "call_arguments", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "What each recorded call to a function passes, or what one call instruction passes, as the decompiler reads the " +
        "caller: for each call site, its caller and each argument's data_type, its decompiler name, and its constant where " +
        "the decompiler's expression for it folds to a number from constants alone, through copies, casts, extensions, " +
        "arithmetic and bit operations. A value read from a register, memory, a call's result or the stack pointer is no " +
        "constant, so a pointer to a local never is one: frame_offset gives where in the caller's frame such a pointer " +
        "points, from the stack pointer the caller had at its entry. For a constant, target_name and target_value say " +
        "what is at that number read as an address: a small number in a program loaded at zero lands somewhere too, and " +
        "data_type says whether the decompiler takes it for a pointer. storage is where the call passes the argument, " +
        "as function full writes a parameter's: ECX:4, Stack[0x4]:4 from the called function's stack pointer at its " +
        "entry, ECX:4 (auto) for one the convention adds, as this. storage_source says what gives it: recorded, the " +
        "parameter the program records for the called function there; or convention, the place the site's convention " +
        "gives an argument at that position and of that type, which is the convention's rule and not a place the " +
        "decompiler read. The arguments follow the signature the program records for the function, and where " +
        "it records no parameters the decompiler guesses them at each call, which signature_note says. A page of call " +
        "sites at a time, in address order, each caller decompiled once a page; calls no analysis resolved are not " +
        "recorded, so not here: callSite reads one of those, as flow_gaps lists them, or any call instruction, alone.")]
    public static async Task<object> CallArguments(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description(CodeTools.FunctionPlace + " Give it or callSite.")] string? address = null,
        [Description(
            "The address of one call instruction to read alone, a call through a register or memory among them, e.g. " +
            "0x401023; give it or address. An instruction that is no call is refused.")]
        string? callSite = null,
        [Description("Call sites to skip, in address order, with address.")] int offset = 0,
        [Description("Call sites to read, at most 1000. Each caller is decompiled, and a page the server's time ran out on is shorter and says where the next starts.")] int limit = CallSitesByDefault,
        CancellationToken ct = default)
    {
        var bySite = !string.IsNullOrWhiteSpace(callSite);
        if (bySite == !string.IsNullOrWhiteSpace(address))
        {
            throw new McpException(bySite
                ? "address and callSite were both given: address reads the recorded calls to a function, callSite one call instruction, so give one"
                : "give address, the function whose recorded calls to read, or callSite, one call instruction to read");
        }
        if (bySite && offset != 0)
        {
            throw new McpException("offset pages the recorded calls to a function, and callSite reads one call instruction: leave it out");
        }
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var stamp = new ProgramStamp(lease.Session.Language, lease.Session.CompilerSpec);
        return bySite
            ? await CallSiteArgumentsOf(lease.Session.Client, stamp, callSite!, ct).ConfigureAwait(false)
            : await CallArgumentsOf(lease.Session.Client, stamp, address!, offset, limit, ct).ConfigureAwait(false);
    }

    internal static async Task<object> CallArgumentsOf(
        GhidraClient client, ProgramStamp stamp, string address, int offset, int limit, CancellationToken ct)
    {
        var function = await CodeTools.ResolveOrSayWhatIsThereAsync(client, address, includeCallers: false, ct).ConfigureAwait(false);
        offset = Math.Max(0, offset);
        limit = limit <= 0 ? CallSitesByDefault : Math.Min(limit, Paginate.MaxLimit);
        var read = await client.GetCallArgumentsAsync(function.EntryPoint, offset, limit, ct: ct).ConfigureAwait(false);
        var end = offset + read.Sites.Count;
        var hasMore = end < read.Total;
        return CallArgumentsReply(
            stamp, function, read, offset, limit, hasMore, CallArgumentsNotice(read, offset, limit, end),
            function.Parameters.Count == 0 ? NoRecordedParameters : null);
    }

    internal static async Task<object> CallSiteArgumentsOf(GhidraClient client, ProgramStamp stamp, string callSite, CancellationToken ct)
    {
        var read = await client.GetCallSiteArgumentsAsync(callSite, ct: ct).ConfigureAwait(false);
        var function = read.FunctionEntry.Length == 0
            ? null
            : await client.GetFunctionAtAsync(read.FunctionEntry, includeCallers: false, ct).ConfigureAwait(false);
        // A site with an error had no decompiled call, so nothing was guessed and no function was resolved: its error says why.
        var note = read.Sites is [{ Error: not null }] ? null
            : function is null ? NoFunctionCalled
            : function.Parameters.Count == 0 ? NoRecordedParameters : null;
        return CallArgumentsReply(stamp, function, read, 0, 1, hasMore: false, notice: null, note);
    }

    private static object CallArgumentsReply(
        ProgramStamp stamp, FunctionDetail? function, CallArguments read, int offset, int limit, bool hasMore, string? notice,
        string? signatureNote) =>
        new
        {
            function = function?.Name,
            entry = read.FunctionEntry.Length == 0 ? null : read.FunctionEntry,
            signature = function?.Signature,
            signature_note = signatureNote,
            language = stamp.Language,
            compiler_spec = stamp.CompilerSpec,
            items = read.Sites.Select(s => new
            {
                address = s.Address,
                caller_entry = s.CallerEntry,
                caller_name = s.CallerName,
                error = s.Error,
                convention = s.Convention,
                arguments = s.Arguments.Select(a => new
                {
                    index = a.Index,
                    data_type = a.DataType,
                    constant = a.Constant is { } value ? $"0x{value:x}" : null,
                    variable = a.Variable,
                    target_name = a.TargetName,
                    target_value = a.TargetValue,
                    storage = a.Storage,
                    storage_source = a.StorageSource switch
                    {
                        null => null,
                        ArgumentStorageSource.Recorded => "recorded",
                        ArgumentStorageSource.Convention => "convention",
                        _ => throw new InvalidOperationException($"no name for {a.StorageSource}"),
                    },
                    frame_offset = a.FrameOffset is { } frame ? (frame < 0 ? $"-0x{unchecked((ulong)-frame):x}" : $"0x{frame:x}") : null,
                }).ToList(),
            }).ToList(),
            offset,
            limit,
            total = read.Total,
            has_more = hasMore,
            next_offset = hasMore ? offset + read.Sites.Count : (int?)null,
            other_references = read.OtherReferences,
            notice,
        };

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

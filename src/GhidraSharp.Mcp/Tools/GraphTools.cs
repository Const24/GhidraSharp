using System.ComponentModel;
using System.ComponentModel.DataAnnotations;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

/// <summary>Composed, read-only orientation tools: call graph, API anchors, and a one-call program survey.</summary>
[McpServerToolType]
public sealed partial class GraphTools
{
    // MaxDepth is clamped and echoed, and a row says what lies past it.
    private const int MaxDepth = 50;

    // One error can otherwise fill a context window (B14).
    private const int TargetsShown = 20;

    private const string CalleesScope =
        "no call is recorded out of this function. An indirect call analysis did not resolve is not counted: " +
        "xrefs with direction 'function' lists every recorded reference out of it.";

    [McpServerTool(Name = "call_graph", ReadOnly = true)]
    [Description(
        "Call edges around a function, keyed on entry addresses, so two functions sharing a name stay two. " +
        "'down' and 'up' walk breadth-first and return each edge they reach once, as a paged row reading from " +
        "caller to callee, with level, its distance from the start. stopped_by says why the walk ended: " +
        "'exhausted' when it ran out of edges, 'depth' when the limit stopped it. A row with edges_past_depth " +
        "says that many edges lead on from its far end; any other far end with no row of its own has no " +
        "recorded edge. 'path' searches callees for target and returns the shortest route, with goal_status " +
        "reached, not_reached when the search ran out of edges, or unknown when it could not finish: stopped_by " +
        "says depth, or that the start is imported or not disassembled, so there is no code to follow. Edges " +
        "are the direct calls analysis recorded and a thunk's forward to its target, marked thunk. An indirect " +
        "call it did not resolve is no edge, so neither an empty reply nor not_reached proves there is no call: " +
        "over the functions this walk touched, unattributed_call_refs counts calls into them from code in no " +
        "function, which have no caller to show, and unresolved_call_sites counts their calls with no known target. " +
        "They are counts of what is known to be missing, and zero does not mean the graph is complete.")]
    public static async Task<object> CallGraph(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("A function entry address, or any address inside it. For an import, xref_address from imports.")] string address,
        [Description("'up' for callers, 'down' for callees, or 'path' to search for target."), AllowedValues("up", "down", "path")] string direction = "up",
        [Description("How many edges to walk, at most 50. Omitted, 1 for 'up' and 'down', and 50 for 'path'.")] int? depth = null,
        [Description(
            "For direction=path only, the function to reach: a name as list_functions or imports give it, or an " +
            "address, which means that one function. A name a stub of an import has means the import, reached " +
            "through the stub or not. A name that still stands for several is refused with their entries.")] string? target = null,
        [Description("Row offset to start the page at, for 'up' and 'down'.")] int offset = 0,
        [Description(Paginate.LimitDescription)] int limit = Paginate.DefaultLimit,
        CancellationToken ct = default)
    {
        var normalized = ParseDirection(direction, target);
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        return await CallGraphOf(lease.Session.Client, address, normalized, depth, target, offset, limit, ct).ConfigureAwait(false);
    }

    // Refused before the lease, so a typo does not pay to bring a suspended program back. A target on a walk
    // would be dropped, and the rows read as an answer to the question it asked.
    internal static string ParseDirection(string direction, string? target)
    {
        var normalized = direction?.ToLowerInvariant();
        if (normalized is not ("up" or "down" or "path"))
        {
            throw new McpException($"unknown direction '{direction}'; use up, down, or path");
        }
        if (normalized == "path" && string.IsNullOrWhiteSpace(target))
        {
            throw new McpException("direction=path requires a target function name or address");
        }
        if (normalized != "path" && target is not null)
        {
            throw new McpException($"target only applies to direction=path, and this asked for direction={normalized}");
        }
        return normalized;
    }

    internal static async Task<object> CallGraphOf(
        GhidraClient client, string address, string direction, int? depth, string? target, int offset, int limit, CancellationToken ct)
    {
        var limitDepth = Math.Clamp(depth ?? (direction == "path" ? MaxDepth : 1), 0, MaxDepth);
        var detail = await client.GetFunctionAtAsync(address, includeCallers: false, ct).ConfigureAwait(false);

        // One RPC gives every call edge, so the walk costs one ListFunctions whichever way it goes.
        var functions = await client.ListFunctionsAsync(includeCalls: true, ct).ConfigureAwait(false);
        var edges = CallEdges.Of(functions);
        var defined = IsDefined(functions, detail);
        var root = NodeOf(functions, detail);

        if (direction == "path")
        {
            var goal = await ResolveTargetAsync(client, functions, target!, ct).ConfigureAwait(false);
            var search = edges.PathTo(root, goal, limitDepth);
            var why = await WhyTheWalkEndedAsync(client, search, root, defined, ct).ConfigureAwait(false);
            var searched = await GapsAroundAsync(client, search, root, ct).ConfigureAwait(false);
            return new
            {
                direction,
                depth = limitDepth,
                root = Row(root),
                target = Row(goal),
                goal_status = why switch
                {
                    "target" => "reached",
                    "exhausted" => "not_reached",
                    _ => "unknown",
                },
                stopped_by = why,
                path = (search.Route ?? []).Select(Row).ToList(),
                explored = new
                {
                    nodes = search.NodesSeen,
                    edges = search.Edges.Count,
                    depth_reached = search.DepthReached,
                },
                unexpanded_at_depth = search.UnexpandedAtDepth > 0 ? search.UnexpandedAtDepth : (int?)null,
                unattributed_call_refs = searched.UnattributedCallRefs,
                unresolved_call_sites = searched.UnresolvedCallSites,
                notice = PathNotice(root, goal, why, limitDepth, search),
            };
        }

        var walk = direction == "down" ? edges.Callees(root, limitDepth) : edges.Callers(root, limitDepth);
        var stoppedBy = direction == "down"
            ? await WhyTheWalkEndedAsync(client, walk, root, defined, ct).ConfigureAwait(false)
            : walk.StoppedBy;
        var page = Paginate.Of(walk.Edges.Select(EdgeRow).ToList(), offset, limit);
        var gaps = await GapsAroundAsync(client, walk, root, ct).ConfigureAwait(false);
        return new
        {
            direction,
            depth = limitDepth,
            root = Row(root),
            items = page.Items,
            offset = page.Offset,
            limit = page.Limit,
            total = page.Total,
            has_more = page.HasMore,
            next_offset = page.NextOffset,
            stopped_by = stoppedBy,
            unexpanded_at_depth = walk.UnexpandedAtDepth > 0 ? walk.UnexpandedAtDepth : (int?)null,
            unattributed_call_refs = gaps.UnattributedCallRefs,
            unresolved_call_sites = gaps.UnresolvedCallSites,
            notice = page.Notice ?? (page.Total == 0 ? EmptyWalkNotice(direction, root, stoppedBy) : null),
        };
    }

    private static Task<FlowGaps> GapsAroundAsync(GhidraClient client, CallWalk walk, CallNode root, CancellationToken ct) =>
        client.GetFlowGapsAsync(
            [.. walk.Edges.SelectMany(e => new[] { e.Edge.From.Entry, e.Edge.To.Entry }).Append(root.Entry).Distinct(StringComparer.Ordinal)],
            ct);

    private static object Row(CallNode node) => new { name = node.Name, entry = node.Entry };

    // Null, which the transport drops, wherever there is nothing to say: most rows are plain calls.
    private static object EdgeRow(WalkedEdge row) => new
    {
        from = row.Edge.From.Name,
        from_entry = row.Edge.From.Entry,
        to = row.Edge.To.Name,
        to_entry = row.Edge.To.Entry,
        level = row.Level,
        thunk = row.Edge.IsThunk ? true : (bool?)null,
        edges_past_depth = row.EdgesPastDepth > 0 ? row.EdgesPastDepth : (int?)null,
    };

    private static bool IsDefined(IReadOnlyList<GhidraFunction> functions, FunctionDetail detail) =>
        functions.Any(f => f.EntryPoint == detail.EntryPoint);

    // A loader's placeholder is an import over again, and the edges name the import.
    private static CallNode NodeOf(IReadOnlyList<GhidraFunction> functions, FunctionDetail detail) =>
        !IsDefined(functions, detail) && detail.ThunkTargetEntry is { } import
            ? new CallNode(detail.Name, import)
            : new CallNode(detail.Name, detail.EntryPoint);

    // Only an empty walk pays this one call: without it, a start with no code to follow reads as a function
    // that calls nothing.
    private static async Task<string> WhyTheWalkEndedAsync(
        GhidraClient client, CallWalk walk, CallNode root, bool defined, CancellationToken ct)
    {
        if (walk.StoppedBy != "exhausted" || walk.Edges.Count > 0)
        {
            return walk.StoppedBy;
        }
        if (!defined)
        {
            return "imported";
        }
        var instructions = await client.GetInstructionsAsync(root.Entry, 0, ct).ConfigureAwait(false);
        return instructions.Count == 0 ? "not_disassembled" : walk.StoppedBy;
    }

    private static string? EmptyWalkNotice(string direction, CallNode root, string stoppedBy) => stoppedBy switch
    {
        "depth" => "depth 0 walks nothing, and this function has edges to walk.",
        "imported" => $"'{root.Name}' is imported: its code is not in this program, so nothing is recorded out of it. direction 'up' walks its callers.",
        "not_disassembled" => $"nothing in the body of '{root.Name}' is disassembled, so no call out of it can be recorded. It is not a leaf.",
        _ => direction == "up" ? CodeTools.CallersScope : CalleesScope,
    };

    private static string? PathNotice(CallNode root, CallNode goal, string stoppedBy, int depth, CallWalk search) => stoppedBy switch
    {
        "target" => null,
        "depth" => $"depth {depth} stopped the search with {search.UnexpandedAtDepth} functions still to expand, so this is no answer. Raise depth, to at most {MaxDepth}.",
        "imported" => $"'{root.Name}' is imported: its code is not in this program, so there is nothing to search from.",
        "not_disassembled" => $"nothing in the body of '{root.Name}' is disassembled, so there is nothing to search from.",
        _ => $"no chain of recorded calls leads from '{root.Name}' to '{goal.Name}'. An indirect call analysis did not resolve is no edge, so this does not prove there is no call.",
    };

    // Both lists, because each answers only for itself and a name can be in both: asking one first chooses
    // silently, and the search then answers for the wrong address (D58).
    private static async Task<CallNode> ResolveTargetAsync(
        GhidraClient client, IReadOnlyList<GhidraFunction> functions, string target, CancellationToken ct)
    {
        var imports = (await client.ListImportsAsync(null, ct).ConfigureAwait(false)).Where(i => i.IsFunction).ToList();
        var byEntry = functions.ToDictionary(f => f.EntryPoint, StringComparer.Ordinal);
        IEnumerable<CallNode> named = [];
        AmbiguousFunctionNameException? shared = null;
        try
        {
            var detail = await CodeTools.ResolveFunctionAsync(client, target, includeCallers: false, ct).ConfigureAwait(false);
            var node = NodeOf(functions, detail);
            // An address says which one, so only a name stands for what a stub stands for.
            named = [detail.Name == target ? ImportBehindStub(byEntry, node) : node];
        }
        catch (AmbiguousFunctionNameException e)
        {
            shared = e;
            named = e.Entries.Select(entry => ImportBehindStub(byEntry, new CallNode(target, entry)));
        }
        catch (GhidraException)
        {
            // Not a function this program defines, nor an address in one. It can still be the name imports
            // gives, where a namespace is part of the name and no function has it.
        }

        // Imports first, so a list cut short never loses one to the hundreds of methods a name can have.
        List<CallNode> goals =
        [
            .. imports.Where(i => i.Name == target).Select(i => new CallNode(i.Name, i.ExternalAddress))
                .Concat(named)
                .DistinctBy(g => g.Entry),
        ];
        if (shared is not null && goals.Select(g => g.Entry).SequenceEqual(shared.Entries))
        {
            throw shared;
        }
        return goals.Count switch
        {
            0 => throw new McpException($"'{target}' names no function or import of this program, and no function holds that address"),
            1 => goals[0],
            _ => throw new AmbiguousFunctionNameException(target, [.. goals.Select(g => g.Entry)], SeveralGoalsMessage(target, goals, imports)),
        };
    }

    // A thunk's forward is an edge, so a search for the import finds all a search for its stub would, and also
    // the calls that go straight to the import. Anything else comes back as it went in.
    private static CallNode ImportBehindStub(Dictionary<string, GhidraFunction> byEntry, CallNode node)
    {
        var (name, entry) = (node.Name, node.Entry);
        while (byEntry.TryGetValue(entry, out var function))
        {
            if (function.ThunkTargetEntry is not { } forward)
            {
                return node;
            }
            (name, entry) = (function.ThunkTargetName ?? name, forward);
        }
        return new CallNode(name, entry);
    }

    private static string SeveralGoalsMessage(string target, List<CallNode> goals, List<GhidraImport> imports)
    {
        var shown = goals.Take(TargetsShown).Select(goal =>
            imports.Find(i => i.ExternalAddress == goal.Entry) is { } import
                ? $"{import.Name} from {import.Library} at {goal.Entry}"
                : $"{goal.Name} at {goal.Entry}");
        var more = goals.Count > TargetsShown ? $" and {goals.Count - TargetsShown} more, which list_functions shows" : "";
        return $"{goals.Count} functions and imports answer to '{target}': {string.Join(", ", shown)}{more}, so ask for one by its address";
    }

    [McpServerTool(Name = "survey_program", ReadOnly = true)]
    [Description(
        "One-call orientation — initialized and executable bytes, the size of .text and .data where a block " +
        "has that name, function and symbol counts, unresolved computed jumps, import libraries and the largest " +
        "functions; call this first for triage instead of chaining list_functions and imports.")]
    public static async Task<object> SurveyProgram(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        return await SurveyOf(lease.Session.Client, ct).ConfigureAwait(false);
    }

    internal static async Task<object> SurveyOf(GhidraClient client, CancellationToken ct)
    {
        var blocks = await client.ListMemoryBlocksAsync(ct).ConfigureAwait(false);
        var funcs = await client.ListFunctionsAsync(false, ct).ConfigureAwait(false);
        var symbols = await client.ListSymbolsAsync(false, null, ct).ConfigureAwait(false);
        var imports = await client.ListImportsAsync(null, ct).ConfigureAwait(false);
        var gaps = await client.GetFlowGapsAsync(null, ct).ConfigureAwait(false);

        return new
        {
            memory = new
            {
                block_count = blocks.Count,
                initialized_bytes = TotalSize(blocks.Where(b => b.Initialized)),
                // Not on the flag alone: a language's default blocks are mapped, empty and flagged execute.
                executable_bytes = TotalSize(blocks.Where(b => b.Initialized && b.Execute)),
                // Null, which the transport drops, when no block has the name. A raw image's one block is
                // "ram", and 0 here would say it holds no code.
                text_bytes = SizeOfNamed(blocks, ".text"),
                data_bytes = SizeOfNamed(blocks, ".data"),
            },
            function_count = funcs.Count,
            external_function_count = imports.Count(i => i.IsFunction),
            symbol_count = symbols.Count,
            unresolved_computed_jumps = gaps.UnresolvedComputedJumps,
            unresolved_computed_jumps_note = gaps.UnresolvedComputedJumps == 0
                ? null
                : "Code behind each of these may be missing. On a raw image a writable block is the first suspect: the " +
                  "decompiler will not read a jump table in bytes that could change, and a memoryPlan at import can say they do not.",
            import_libraries = imports
                .Select(i => i.Library)
                .Where(l => !string.IsNullOrEmpty(l))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderBy(l => l, StringComparer.OrdinalIgnoreCase)
                .ToList(),
            top_functions_by_size = funcs
                .OrderByDescending(f => f.Size)
                .Take(15)
                .Select(f => new { name = f.Name, entry = f.EntryPoint, size = f.Size })
                .ToList(),
            note = "top_functions_by_size is a cheap size proxy; ranking by incoming xrefs would cost one query per function and is deliberately skipped",
        };
    }

    private static ulong? SizeOfNamed(IReadOnlyList<GhidraMemoryBlock> blocks, string name)
    {
        var named = blocks.Where(b => b.Name.Equals(name, StringComparison.OrdinalIgnoreCase)).ToList();
        return named.Count == 0 ? null : TotalSize(named);
    }

    private static ulong TotalSize(IEnumerable<GhidraMemoryBlock> blocks) =>
        blocks.Aggregate(0UL, (acc, b) => acc + b.Size);
}

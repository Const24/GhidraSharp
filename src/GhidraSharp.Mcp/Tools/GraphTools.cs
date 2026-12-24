using System.ComponentModel;
using System.ComponentModel.DataAnnotations;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

/// <summary>Composed, read-only orientation tools: call graph, function fingerprint, API anchors, and a one-call program survey.</summary>
[McpServerToolType]
public sealed partial class GraphTools
{
    // MaxDepth is clamped and echoed, and a row says what lies past it.
    private const int MaxDepth = 50;

    // One error can otherwise fill a context window (B14).
    internal const int TargetsShown = 20;

    // "No call is recorded out of this function" was false wherever it called an address where no function starts:
    // the call is on record, and only the edge is missing (D200).
    private const string CalleesScope =
        "no call into a function is recorded out of this function. A call to an address where no function starts is no " +
        "edge, and calls_into_no_function counts those: function with detail 'calls' lists every call on record from the " +
        "body. Neither an " +
        "indirect call analysis did not resolve nor a jump into another function is counted: " +
        "xrefs with direction 'function' lists every recorded reference out of it.";

    [McpServerTool(Name = "call_graph", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "Call edges around a function, keyed on entry addresses, so two functions sharing a name stay two. " +
        "'down' and 'up' walk breadth-first and return each edge they reach once, as a paged row reading from " +
        "caller to callee, with level, its distance from the start. stopped_by says why the walk ended: " +
        "'exhausted' when it ran out of edges, 'depth' when the limit stopped it. A row with edges_past_depth " +
        "says that many edges lead on from its far end; any other far end with no row of its own has no " +
        "recorded edge. 'path' searches callees for target and returns the shortest route, with goal_status " +
        "reached, not_reached when the search ran out of edges, or unknown when it could not finish: stopped_by " +
        "says depth, or that the start is imported, so there is no code to follow, or not_disassembled, when the " +
        "start or a function the search reached with no call out of it has no code decoded, and " +
        "functions_not_disassembled lists them: what they call is not known. Edges " +
        "are the direct calls analysis recorded and a thunk's forward to its target, marked thunk. An indirect " +
        "call it did not resolve is no edge, so neither an empty reply nor not_reached proves there is no call: " +
        "over the functions this walk touched, unattributed_call_refs counts calls into them from code in no " +
        "function, which have no caller to show, unresolved_call_sites counts their calls with no known target, and " +
        "calls_into_no_function counts their calls to a known address where no function starts, with the lowest call " +
        "sites: such a call is no edge until define_function makes its target one, and flow_gaps lists every one. " +
        "code_unit on a callee, to_code_unit on an edge's row, says that no instruction starts there: data or undefined bytes, a target " +
        "read out of a table and not code. " +
        "They are counts of what is known to be missing, and zero does not mean the graph is complete.")]
    public static async Task<object> CallGraph(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description(CodeTools.FunctionPlace + " For an import, xref_address from imports.")] string address,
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
        var detail = await CodeTools.ResolveOrSayWhatIsThereAsync(client, address, includeCallers: false, ct).ConfigureAwait(false);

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
            var undecoded = why switch
            {
                "not_disassembled" => [root],
                "exhausted" => await UndecodedEndsAsync(client, functions, search, root, ct).ConfigureAwait(false),
                _ => [],
            };
            if (undecoded.Count > 0)
            {
                why = "not_disassembled";
            }
            var searched = await GapsAroundAsync(client, search, root, ct).ConfigureAwait(false);
            var route = search.Route ?? [];
            var held = await UnitsOfCalleesAsync(client, edges, route, ct).ConfigureAwait(false);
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
                path = route.Select(node => new { name = node.Name, entry = node.Entry, code_unit = held.GetValueOrDefault(node.Entry) }).ToList(),
                explored = new
                {
                    nodes = search.NodesSeen,
                    edges = search.Edges.Count,
                    depth_reached = search.DepthReached,
                },
                unexpanded_at_depth = search.UnexpandedAtDepth > 0 ? search.UnexpandedAtDepth : (int?)null,
                functions_not_disassembled = undecoded.Count > 0 ? undecoded.Select(Row).ToList() : null,
                unattributed_call_refs = searched.UnattributedCallRefs,
                unresolved_call_sites = searched.UnresolvedCallSites,
                calls_into_no_function = searched.CallsIntoNoFunction,
                calls_into_no_function_samples = Samples(searched.CallsIntoNoFunctionSamples),
                notice = PathNotice(root, goal, why, limitDepth, search, undecoded, searched),
            };
        }

        var walk = direction == "down" ? edges.Callees(root, limitDepth) : edges.Callers(root, limitDepth);
        var stoppedBy = direction == "down"
            ? await WhyTheWalkEndedAsync(client, walk, root, defined, ct).ConfigureAwait(false)
            : walk.StoppedBy;
        var page = Paginate.Of(walk.Edges, offset, limit);
        var units = await UnitsOfCalleesAsync(client, edges, page.Items.Select(row => row.Edge.To), ct).ConfigureAwait(false);
        var gaps = await GapsAroundAsync(client, walk, root, ct).ConfigureAwait(false);
        return new
        {
            direction,
            depth = limitDepth,
            root = Row(root),
            items = page.Items.Select(row => EdgeRow(row, units)).ToList(),
            offset = page.Offset,
            limit = page.Limit,
            total = page.Total,
            has_more = page.HasMore,
            next_offset = page.NextOffset,
            stopped_by = stoppedBy,
            unexpanded_at_depth = walk.UnexpandedAtDepth > 0 ? walk.UnexpandedAtDepth : (int?)null,
            unattributed_call_refs = gaps.UnattributedCallRefs,
            unresolved_call_sites = gaps.UnresolvedCallSites,
            calls_into_no_function = gaps.CallsIntoNoFunction,
            calls_into_no_function_samples = Samples(gaps.CallsIntoNoFunctionSamples),
            notice = page.Notice ?? (page.Total == 0 ? EmptyWalkNotice(direction, root, stoppedBy, gaps) : null),
        };
    }

    private static Task<FlowGaps> GapsAroundAsync(GhidraClient client, CallWalk walk, CallNode root, CancellationToken ct) =>
        client.GetFlowGapsAsync(
            [.. walk.Edges.SelectMany(e => new[] { e.Edge.From.Entry, e.Edge.To.Entry }).Append(root.Entry).Distinct(StringComparer.Ordinal)],
            ct);

    private static object Row(CallNode node) => new { name = node.Name, entry = node.Entry };

    // A call a function that no edge leads on from: one with a call out of it has code (D274).
    private static async Task<Dictionary<string, string?>> UnitsOfCalleesAsync(
        GhidraClient client, CallEdges edges, IEnumerable<CallNode> callees, CancellationToken ct)
    {
        var units = new Dictionary<string, string?>(StringComparer.Ordinal);
        foreach (var entry in callees.Select(c => c.Entry).Where(e => !edges.LeadOnFrom(e)).Distinct(StringComparer.Ordinal))
        {
            units[entry] = await CodeTools.CodeUnitOfCalleeAsync(client, entry, ct).ConfigureAwait(false);
        }
        return units;
    }

    // Null, which the transport drops, wherever there is nothing to say: most rows are plain calls.
    private static object EdgeRow(WalkedEdge row, Dictionary<string, string?> units) => new
    {
        from = row.Edge.From.Name,
        from_entry = row.Edge.From.Entry,
        to = row.Edge.To.Name,
        to_entry = row.Edge.To.Entry,
        to_code_unit = units.GetValueOrDefault(row.Edge.To.Entry),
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

    // A function the search reached with no call out of it reads as a leaf, and so does one with no code decoded,
    // whose calls nobody knows. Only a search that ran out of edges pays, a call for each such function, because
    // only there would not_reached claim them (D112).
    private static async Task<List<CallNode>> UndecodedEndsAsync(
        GhidraClient client, IReadOnlyList<GhidraFunction> functions, CallWalk search, CallNode root, CancellationToken ct)
    {
        var defined = functions.Select(f => f.EntryPoint).ToHashSet(StringComparer.Ordinal);
        var undecoded = new List<CallNode>();
        foreach (var end in search.Ends.Where(e => e.Entry != root.Entry && defined.Contains(e.Entry)))
        {
            // Asked for one, the server reads the listing on from the address, so an entry with no instruction
            // gives the next one past it, or none.
            var first = await client.GetInstructionsAsync(end.Entry, 1, ct).ConfigureAwait(false);
            if (first.Count == 0 || first[0].Address != end.Entry)
            {
                undecoded.Add(end);
            }
        }
        return undecoded;
    }

    private static string? EmptyWalkNotice(string direction, CallNode root, string stoppedBy, FlowGaps gaps) => stoppedBy switch
    {
        "depth" => "depth 0 walks nothing, and this function has edges to walk.",
        "imported" => $"'{root.Name}' is imported: its code is not in this program, so nothing is recorded out of it. direction 'up' walks its callers.",
        "not_disassembled" => $"nothing in the body of '{root.Name}' is disassembled, so no call out of it can be recorded. It is not a leaf.",
        _ when direction == "up" => CodeTools.CallersScope,
        _ when gaps.CallsIntoNoFunction > 0 =>
            $"no call into a function is recorded out of this function, and {gaps.CallsIntoNoFunction} of its calls go to an address " +
            $"where no function starts, the first from {gaps.CallsIntoNoFunctionSamples[0]}: each is on record and no edge. function " +
            "with detail 'calls' lists them, and flow_gaps names the function whose body holds a target, when one does: " +
            "define_function at a target makes its edge, and splits that function where the target lies inside one; a target that holds " +
            "data makes no function.",
        _ => CalleesScope,
    };

    private static string? PathNotice(CallNode root, CallNode goal, string stoppedBy, int depth, CallWalk search, List<CallNode> undecoded, FlowGaps searched) => stoppedBy switch
    {
        "not_disassembled" when undecoded.Count > 0 && undecoded[0] != root =>
            $"the search ran out of edges, but nothing is disassembled at the entry of '{undecoded[0].Name}' at {undecoded[0].Entry}" +
            (undecoded.Count > 1 ? $" and of {undecoded.Count - 1} more in functions_not_disassembled, so what they call" : ", so what it calls") +
            $" is not known, and this does not say '{goal.Name}' is out of reach.",
        "target" => null,
        "depth" => $"depth {depth} stopped the search with {search.UnexpandedAtDepth} functions still to expand, so this is no answer. " +
            (depth < MaxDepth
                ? $"Raise depth, to at most {MaxDepth}."
                : $"No search goes deeper: a 'down' walk from '{root.Name}' marks with edges_past_depth each function a new search can start from."),
        "imported" => $"'{root.Name}' is imported: its code is not in this program, so there is nothing to search from.",
        "not_disassembled" => $"nothing in the body of '{root.Name}' is disassembled, so there is nothing to search from.",
        _ => $"no chain of recorded calls leads from '{root.Name}' to '{goal.Name}' at {goal.Entry}. Neither an indirect call analysis did not resolve nor a jump into another function is an edge, " +
            (searched.CallsIntoNoFunction > 0
                ? $"and {searched.CallsIntoNoFunction} calls of the functions searched go to an address where no function starts, the first from {searched.CallsIntoNoFunctionSamples[0]}, which is no edge either, "
                : "nor is a call to an address where no function starts, ") +
            "so this does not prove there is no call.",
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
        }
        catch (GhidraException)
        {
            // Not a function this program defines, nor an address in one. It can still be the name imports
            // gives, where a namespace is part of the name and no function has it.
        }
        if (shared is not null)
        {
            named = await SharedNameAsync(client, functions, byEntry, target, shared.Entries, ct).ConfigureAwait(false);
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
            0 => throw new McpException($"'{target}' names no function of this program nor an import that is one, and no function holds that address"),
            1 => goals[0],
            _ => throw new AmbiguousFunctionNameException(target, [.. goals.Select(g => g.Entry)], SeveralGoalsMessage(target, goals, imports)),
        };
    }

    // The server gives a loader's placeholders only when no defined function has the name, and list_functions
    // leaves them out, so only asking for one says which import it stands for. Without that each import of the name
    // would be listed twice, as itself and as its placeholder.
    private static async Task<List<CallNode>> SharedNameAsync(
        GhidraClient client,
        IReadOnlyList<GhidraFunction> functions,
        Dictionary<string, GhidraFunction> byEntry,
        string target,
        IReadOnlyList<string> entries,
        CancellationToken ct)
    {
        var nodes = new List<CallNode>();
        foreach (var entry in entries)
        {
            var node = new CallNode(target, entry);
            if (!byEntry.ContainsKey(entry))
            {
                node = NodeOf(functions, await client.GetFunctionAtAsync(entry, includeCallers: false, ct).ConfigureAwait(false));
            }
            nodes.Add(ImportBehindStub(byEntry, node));
        }
        return nodes;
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
        var more = goals.Count > TargetsShown ? $" and {goals.Count - TargetsShown} more, which list_functions and imports show" : "";
        return $"{goals.Count} functions and imports answer to '{target}': {string.Join(", ", shown)}{more}, so ask for one by its address";
    }
}

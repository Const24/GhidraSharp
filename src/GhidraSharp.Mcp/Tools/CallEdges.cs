namespace Const24.GhidraSharp.Mcp.Tools;

/// <summary>One end of a call edge. The entry is what identifies it; a name is often shared (B13, D56).</summary>
internal readonly record struct CallNode(string Name, string Entry);

/// <summary>A recorded call, or a thunk's forward to what it stands for.</summary>
internal sealed record CallEdge(CallNode From, CallNode To, bool IsThunk);

/// <summary>An edge as a walk met it: how far from the root, and how many edges lead on past the depth limit.</summary>
internal sealed record WalkedEdge(CallEdge Edge, int Level, int EdgesPastDepth);

/// <summary>
/// What a walk or a search found, and why it ended. <see cref="Ends"/> are the functions it reached with no edge
/// on, nearest first: a leaf, an import, or a function nothing of which is disassembled, which the edges cannot tell apart.
/// </summary>
internal sealed record CallWalk(
    IReadOnlyList<WalkedEdge> Edges,
    IReadOnlyList<CallNode>? Route,
    string StoppedBy,
    int NodesSeen,
    int DepthReached,
    int UnexpandedAtDepth,
    IReadOnlyList<CallNode> Ends);

/// <summary>
/// Every call edge of a program, from one <c>ListFunctions</c>. Breadth-first, so a function is expanded from
/// its nearest route, and each expansion lists all its edges, so one reached twice loses neither.
/// </summary>
internal sealed class CallEdges
{
    private readonly Dictionary<string, List<CallEdge>> _callees;
    private readonly Dictionary<string, List<CallEdge>> _callers;

    private CallEdges(Dictionary<string, List<CallEdge>> callees, Dictionary<string, List<CallEdge>> callers)
    {
        _callees = callees;
        _callers = callers;
    }

    internal static CallEdges Of(IReadOnlyList<GhidraFunction> functions)
    {
        var callees = new Dictionary<string, List<CallEdge>>(StringComparer.Ordinal);
        var callers = new Dictionary<string, List<CallEdge>>(StringComparer.Ordinal);
        foreach (var function in functions)
        {
            foreach (var edge in EdgesOf(function))
            {
                Add(callees, edge.From.Entry, edge);
                Add(callers, edge.To.Entry, edge);
            }
        }

        // A later page has to continue this list, and the server's callees come out of a set.
        foreach (var edges in callees.Values)
        {
            edges.Sort((x, y) => string.CompareOrdinal(x.To.Entry, y.To.Entry));
        }
        foreach (var edges in callers.Values)
        {
            edges.Sort((x, y) => string.CompareOrdinal(x.From.Entry, y.From.Entry));
        }
        return new CallEdges(callees, callers);
    }

    /// <summary>Whether any edge leads on from this function, which says that it has code.</summary>
    internal bool LeadOnFrom(string entry) => _callees.ContainsKey(entry);

    internal CallWalk Callees(CallNode root, int depth) => Run(root, depth, _callees, e => e.To, target: null);

    internal CallWalk Callers(CallNode root, int depth) => Run(root, depth, _callers, e => e.From, target: null);

    internal CallWalk PathTo(CallNode root, CallNode target, int depth) => Run(root, depth, _callees, e => e.To, target.Entry);

    private static IEnumerable<CallEdge> EdgesOf(GhidraFunction function)
    {
        var self = new CallNode(function.Name, function.EntryPoint);
        var calls = function.Calls ?? throw new InvalidOperationException(
            $"the call graph needs callees: '{function.Name}' was listed without them.");
        var entries = function.CallEntries ?? throw new InvalidOperationException(
            $"the call graph needs callees: '{function.Name}' was listed without them.");

        // A stub on an ELF records its target as a call and a thunk on a PE does not, so one row either way.
        var thunkEntry = function.ThunkTargetEntry;
        if (thunkEntry is not null)
        {
            yield return new CallEdge(self, new CallNode(function.ThunkTargetName ?? "", thunkEntry), IsThunk: true);
        }
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 0; i < calls.Count; i++)
        {
            if (entries[i] != thunkEntry && seen.Add(entries[i]))
            {
                yield return new CallEdge(self, new CallNode(calls[i], entries[i]), IsThunk: false);
            }
        }
    }

    private static void Add(Dictionary<string, List<CallEdge>> map, string key, CallEdge edge)
    {
        if (!map.TryGetValue(key, out var edges))
        {
            edges = [];
            map[key] = edges;
        }
        edges.Add(edge);
    }

    private static CallWalk Run(
        CallNode root,
        int depth,
        Dictionary<string, List<CallEdge>> neighbors,
        Func<CallEdge, CallNode> farEnd,
        string? target)
    {
        var cameFrom = new Dictionary<string, CallNode?>(StringComparer.Ordinal) { [root.Entry] = null };
        var nodes = new Dictionary<string, CallNode>(StringComparer.Ordinal) { [root.Entry] = root };
        var reachedInOrder = new List<CallNode> { root };
        var expanded = new HashSet<string>(StringComparer.Ordinal);
        var walked = new List<(CallEdge Edge, int Level)>();
        var frontier = new List<CallNode> { root };
        var level = 0;
        var depthReached = 0;
        var reached = root.Entry == target;

        while (!reached && frontier.Count > 0 && level < depth)
        {
            level++;
            var next = new List<CallNode>();
            foreach (var node in frontier)
            {
                expanded.Add(node.Entry);
                foreach (var edge in neighbors.GetValueOrDefault(node.Entry) ?? [])
                {
                    walked.Add((edge, level));
                    var far = farEnd(edge);
                    if (cameFrom.TryAdd(far.Entry, node))
                    {
                        nodes[far.Entry] = far;
                        reachedInOrder.Add(far);
                        next.Add(far);
                        depthReached = level;
                        reached |= far.Entry == target;
                    }
                }
            }
            frontier = next;
        }

        var unexpanded = reached ? 0 : frontier.Count(n => neighbors.ContainsKey(n.Entry));
        var stoppedBy = reached ? "target" : unexpanded > 0 ? "depth" : "exhausted";
        var edges = walked.ConvertAll(w =>
        {
            var far = farEnd(w.Edge).Entry;
            var past = expanded.Contains(far) ? 0 : neighbors.GetValueOrDefault(far)?.Count ?? 0;
            return new WalkedEdge(w.Edge, w.Level, past);
        });
        return new CallWalk(
            edges,
            reached ? RouteTo(target!, cameFrom, nodes) : null,
            stoppedBy,
            cameFrom.Count,
            depthReached,
            unexpanded,
            [.. reachedInOrder.Where(n => !neighbors.ContainsKey(n.Entry))]);
    }

    private static List<CallNode> RouteTo(
        string target, Dictionary<string, CallNode?> cameFrom, Dictionary<string, CallNode> nodes)
    {
        var route = new List<CallNode> { nodes[target] };
        for (var step = cameFrom[target]; step is { } node; step = cameFrom[node.Entry])
        {
            route.Add(node);
        }
        route.Reverse();
        return route;
    }
}

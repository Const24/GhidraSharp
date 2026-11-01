using Const24.GhidraSharp.Mcp.Tools;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>
/// The walk behind <c>call_graph</c>, over graphs written here. What a caller must be able to trust: every
/// edge the walk reached is in the reply, a function is told apart from another of its name, and nothing
/// left out reads as absent.
/// </summary>
public sealed class CallEdgesTests
{
    private static readonly CallNode A = new("A", "00001000");
    private static readonly CallNode B = new("B", "00002000");
    private static readonly CallNode C = new("C", "00003000");
    private static readonly CallNode D = new("D", "00004000");
    private static readonly CallNode E = new("E", "00005000");

    private static GhidraFunction Fn(CallNode self, params CallNode[] calls) => new()
    {
        Name = self.Name,
        EntryPoint = self.Entry,
        Size = 16,
        Body = [],
        ParameterCount = 0,
        IsThunk = false,
        Calls = [.. calls.Select(c => c.Name)],
        CallEntries = [.. calls.Select(c => c.Entry)],
        ThunkTargetName = null,
        ThunkTargetEntry = null,
    };

    private static GhidraFunction Thunk(CallNode self, CallNode target, params CallNode[] calls) =>
        Fn(self, calls) with { IsThunk = true, ThunkTargetName = target.Name, ThunkTargetEntry = target.Entry };

    private static CallEdges Graph(params GhidraFunction[] functions) => CallEdges.Of(functions);

    private static List<(string From, string To, int Level, int Past)> Rows(CallWalk walk) =>
        [.. walk.Edges.Select(e => (e.Edge.From.Name, e.Edge.To.Name, e.Level, e.EdgesPastDepth))];

    // The first walk was a depth-first tree with one visited set, so this graph at depth 2 lost A->C and
    // C->D, and C read as a leaf under B.
    [Fact]
    public void A_callee_reached_two_ways_keeps_both_edges_and_is_expanded_from_its_nearest_route()
    {
        var graph = Graph(Fn(A, B, C), Fn(B, C), Fn(C, D), Fn(D, E), Fn(E));

        var walk = graph.Callees(A, depth: 2);

        Assert.Equal([("A", "B", 1, 0), ("A", "C", 1, 0), ("B", "C", 2, 0), ("C", "D", 2, 1)], Rows(walk));
        Assert.Equal("depth", walk.StoppedBy);
        Assert.Equal(1, walk.UnexpandedAtDepth);
    }

    [Fact]
    public void A_function_sharing_a_name_keeps_its_own_edges()
    {
        var first = new CallNode("dup", "00002000");
        var second = new CallNode("dup", "00003000");
        var graph = Graph(Fn(A, first, second), Fn(first, D), Fn(second, E), Fn(D), Fn(E));

        Assert.Equal("E", Assert.Single(graph.Callees(second, depth: 1).Edges).Edge.To.Name);
        Assert.Equal(first, Assert.Single(graph.Callers(D, depth: 1).Edges).Edge.From);
        Assert.Equal([first.Entry, second.Entry], graph.Callees(A, depth: 1).Edges.Select(e => e.Edge.To.Entry));
    }

    [Fact]
    public void A_leaf_reads_differently_from_a_function_the_depth_stopped_at()
    {
        var graph = Graph(Fn(A, B, C), Fn(B), Fn(C, D), Fn(D));

        var cut = graph.Callees(A, depth: 1);
        Assert.Equal([("A", "B", 1, 0), ("A", "C", 1, 1)], Rows(cut));
        Assert.Equal("depth", cut.StoppedBy);

        var whole = graph.Callees(A, depth: 2);
        Assert.Equal("exhausted", whole.StoppedBy);
        Assert.Equal(0, whole.UnexpandedAtDepth);
    }

    [Fact]
    public void A_walk_of_callers_still_reads_each_row_from_caller_to_callee()
    {
        var graph = Graph(Fn(A, B, C), Fn(B, C), Fn(C));

        var walk = graph.Callers(C, depth: 2);

        Assert.Equal([("A", "C", 1, 0), ("B", "C", 1, 0), ("A", "B", 2, 0)], Rows(walk));
        Assert.Equal("exhausted", walk.StoppedBy);
    }

    [Fact]
    public void A_cycle_ends_and_keeps_the_edge_that_closes_it()
    {
        var graph = Graph(Fn(A, B), Fn(B, A));

        Assert.Equal([("A", "B", 1, 0), ("B", "A", 2, 0)], Rows(graph.Callees(A, depth: 10)));
    }

    // 35 of the 36 thunks in decompile.exe record no call, so without this every one reads as a leaf and a
    // search ends there. An ELF stub records its target as a call too, which must not make a second row.
    [Fact]
    public void A_thunk_forwards_along_an_edge_marked_as_one()
    {
        var graph = Graph(Fn(A, B), Thunk(B, C), Thunk(C, D, D), Fn(D));

        var edges = graph.Callees(A, depth: 3).Edges;

        Assert.Equal([("A", "B", false), ("B", "C", true), ("C", "D", true)], edges.Select(e => (e.Edge.From.Name, e.Edge.To.Name, e.Edge.IsThunk)));
    }

    // The server's callees come out of a HashSet, and a page asked for later must continue the same list.
    [Fact]
    public void The_row_order_does_not_depend_on_the_order_the_server_listed_things()
    {
        var one = Graph(Fn(A, C, B), Fn(B), Fn(C, B));
        var other = Graph(Fn(C, B), Fn(B), Fn(A, B, C));

        Assert.Equal(Rows(one.Callees(A, depth: 2)), Rows(other.Callees(A, depth: 2)));
        Assert.Equal(Rows(one.Callers(B, depth: 2)), Rows(other.Callers(B, depth: 2)));
    }

    [Fact]
    public void A_path_is_the_shortest_route_and_stops_at_the_target()
    {
        var graph = Graph(Fn(A, B, D), Fn(B, D), Fn(D, E), Fn(E));

        var search = graph.PathTo(A, D, depth: 10);

        Assert.Equal([A, D], search.Route);
        Assert.Equal("target", search.StoppedBy);
    }

    [Fact]
    public void A_search_that_ran_out_of_edges_differs_from_one_the_depth_stopped()
    {
        var graph = Graph(Fn(A, B), Fn(B, C), Fn(C));

        var stopped = graph.PathTo(A, C, depth: 1);
        Assert.Null(stopped.Route);
        Assert.Equal("depth", stopped.StoppedBy);
        Assert.Equal(1, stopped.UnexpandedAtDepth);

        var exhausted = graph.PathTo(A, E, depth: 10);
        Assert.Null(exhausted.Route);
        Assert.Equal("exhausted", exhausted.StoppedBy);
        Assert.Equal(3, exhausted.NodesSeen);
        Assert.Equal(2, exhausted.Edges.Count);
        Assert.Equal(2, exhausted.DepthReached);
    }

    [Fact]
    public void A_target_is_not_reached_through_another_function_of_its_name()
    {
        var reachable = new CallNode("dup", "00002000");
        var target = new CallNode("dup", "00003000");
        var graph = Graph(Fn(A, reachable), Fn(reachable), Fn(target));

        Assert.Null(graph.PathTo(A, target, depth: 10).Route);
    }

    [Fact]
    public void A_function_is_its_own_path() =>
        Assert.Equal([A], Graph(Fn(A, B), Fn(B)).PathTo(A, A, depth: 0).Route);
}

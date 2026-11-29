using System.ComponentModel;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

public sealed partial class GraphTools
{
    [McpServerTool(Name = "flow_gaps", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "The instructions behind the flow counts of survey_program, function and call_graph, in address order, each with " +
        "the function holding it. A kind is unresolved_computed_jump (a jump through a value analysis did not resolve: code " +
        "behind it may be missing), unresolved_call_site (a call through one), undecodable_flow_target (its flow goes on to " +
        "target, whose bytes the language decodes to nothing), call_into_no_function (it calls target, where no function " +
        "starts, so no call edge shows it: define_function there makes the edge), flow_into_instruction (its flow lands at " +
        "target, inside another instruction: one of the two readings is wrong) or misaligned_instruction (it starts off the " +
        "alignment the program's instructions keep). The counts count places for the two kinds with a target a flow goes on " +
        "to, and several instructions can flow to one place. Paginated by next_start: pass it as start, and it is null when " +
        "the walk reached the end of the range.")]
    public static async Task<object> FlowGapSites(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("The kinds to list, as named above. Omitted, every kind.")] string[]? kinds = null,
        [Description("The first address walked. Omitted, the program's lowest.")] string? start = null,
        [Description("The last address walked. Omitted, the program's highest.")] string? end = null,
        [Description(Paginate.LimitDescription)] int limit = Paginate.DefaultLimit,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        return await FlowGapSitesOf(lease.Session.Client, kinds, start, end, limit, ct).ConfigureAwait(false);
    }

    internal static async Task<object> FlowGapSitesOf(
        GhidraClient client, string[]? kinds, string? start, string? end, int limit, CancellationToken ct)
    {
        var page = await client.ListFlowGapSitesAsync(
            kinds, start, end, limit <= 0 ? Paginate.DefaultLimit : Math.Min(limit, Paginate.MaxLimit), ct).ConfigureAwait(false);
        return new
        {
            sites = page.Sites.Select(site => new
            {
                kind = site.Kind,
                address = site.Address,
                function = site.FunctionName,
                function_entry = site.FunctionEntry,
                target = site.Target,
            }).ToList(),
            next_start = page.NextStart,
            notice = page.Sites.Count == 0
                ? "no instruction in this range has a gap of " + (kinds is { Length: > 0 } ? "these kinds" : "any kind") +
                  ". These are what is known to be missing, and none of them says the rest is complete."
                : null,
        };
    }

    // Null, which the transport drops, when there is nothing to sample.
    internal static IReadOnlyList<string>? Samples(IReadOnlyList<string> samples) => samples.Count == 0 ? null : samples;
}

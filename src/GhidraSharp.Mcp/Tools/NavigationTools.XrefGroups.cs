using Const24.GhidraSharp.Mcp.Payload;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Mcp.Tools;

// xrefs over a range with byFunction: the references of a region as one row per function (D183).
public sealed partial class NavigationTools
{
    /// <summary>The most references one grouped walk reads, five of the server's largest pages.</summary>
    internal const int GroupedReferencesAtMost = 50_000;

    /// <summary>The sites a group names. Its counts hold every reference.</summary>
    internal const int GroupSitesNamed = 5;

    private const int LargestReferencePage = 10_000;

    internal static async Task<object> XrefsByFunction(
        GhidraClient client, string start, string end, string kind, int offset, int limit, int ceiling, CancellationToken ct)
    {
        var direction = kind == "to" ? ReferenceDirection.To : ReferenceDirection.From;
        var read = new List<GhidraReference>();
        var next = start;
        var passed = 0;
        while (next is not null && read.Count < ceiling)
        {
            var page = await client
                .ListReferencesAsync(next, end, direction, Math.Min(LargestReferencePage, ceiling - read.Count), passed, ct)
                .ConfigureAwait(false);
            read.AddRange(page.References);
            (next, passed) = (page.NextStart, page.NextStart is null ? 0 : page.NextSkip);
        }

        // The walk stopped at its ceiling, passed references into the address the next page starts at. Those are the last
        // ones read, and they go back: the reply then holds whole addresses, and a call from that address counts none twice.
        if (next is not null)
        {
            if (passed >= read.Count)
            {
                throw new McpException(
                    $"{next} alone has more than {ceiling} references {(kind == "to" ? "to it" : "made from it")}, and byFunction counts " +
                    $"an address whole or not at all. xrefs with address {next} and no end pages them, each with its function.");
            }
            read.RemoveRange(read.Count - passed, passed);
        }

        var functions = read.Count > 0 ? FunctionIndex.Of(await client.ListFunctionsAsync(false, ct).ConfigureAwait(false)) : null;
        var byEntry = new Dictionary<string, ReferenceGroup>(StringComparer.Ordinal);
        var outside = new ReferenceGroup(null);
        foreach (var reference in read)
        {
            var holder = functions!.Containing(reference.FromAddress);
            var group = outside;
            if (holder is not null && !byEntry.TryGetValue(holder.EntryPoint, out group))
            {
                byEntry.Add(holder.EntryPoint, group = new ReferenceGroup(holder));
            }
            group!.Add(reference, functions);
        }

        // In the order the walk first met each function, which a Dictionary nothing is removed from keeps.
        var rows = Paginate.Of([.. byEntry.Values.Select(g => g.Row())], offset, limit);
        return new
        {
            items = rows.Items,
            offset = rows.Offset,
            limit = rows.Limit,
            total = rows.Total,
            has_more = rows.HasMore,
            next_offset = rows.NextOffset,
            references = read.Count,
            outside_functions = outside.References > 0 ? outside.Row() : null,
            partial = next is null ? (bool?)null : true,
            next_start = next,
            notice = next is null
                ? rows.Notice
                : $"The walk stops at {ceiling} references a call: this reply counts the references of every address of the range " +
                  $"before {next}, and a call with address {next} counts the rest, unless {next} alone has more than {ceiling}: " +
                  "that call is refused, with the flat call that pages them. A function with references on both sides is in " +
                  "both replies.",
            absence = read.Count == 0 && next is null ? new { scope = RangeReferencesScope } : null,
        };
    }

    private sealed class ReferenceGroup(GhidraFunction? function)
    {
        private readonly List<object> _sites = [];
        private int _calls;
        private int _tailCalls;
        private int _jumps;
        private int _data;

        public int References { get; private set; }

        public void Add(GhidraReference reference, FunctionIndex functions)
        {
            References++;
            // One count per reference, a call first: the four then sum to references. A jump to an import is a call (D272).
            if (reference.IsCall || reference.IsTailCall)
            {
                _calls++;
                _tailCalls += reference.IsTailCall ? 1 : 0;
            }
            else if (reference.IsJump)
            {
                _jumps++;
            }
            else if (reference.IsData)
            {
                _data++;
            }
            if (_sites.Count < GroupSitesNamed)
            {
                var target = functions.Containing(reference.ToAddress);
                _sites.Add(new
                {
                    from = reference.FromAddress,
                    to = reference.ToAddress,
                    to_function = target?.Name,
                    to_function_entry = target?.EntryPoint,
                    type = reference.ReferenceType,
                });
            }
        }

        public object Row() => new
        {
            function = function?.Name,
            function_entry = function?.EntryPoint,
            references = References,
            calls = _calls,
            tail_calls = _tailCalls,
            jumps = _jumps,
            data = _data,
            other = References - _calls - _jumps - _data,
            sites = _sites,
            more_sites = References > _sites.Count ? true : (bool?)null,
        };
    }
}

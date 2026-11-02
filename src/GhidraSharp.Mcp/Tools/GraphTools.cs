using System.ComponentModel;
using System.ComponentModel.DataAnnotations;
using System.Text.RegularExpressions;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

/// <summary>Composed, read-only orientation tools: call graph, API anchors, and a one-call program survey.</summary>
[McpServerToolType]
public sealed partial class GraphTools
{
    // MaxDepth is clamped and echoed, and a row says what lies past it. The two anchor caps are how much one
    // reply holds, and the reply says what lies past them.
    private const int MaxDepth = 50;
    private const int AnchorTargetCap = 200;
    private const int AnchorRowCap = 1000;

    // One error can otherwise fill a context window (B14).
    private const int TargetsShown = 20;

    // Carried in the value itself so a fingerprint recorded beside a finding stays self-describing:
    // a rename or a change of masking rules produces different hashes for identical code, and without
    // this the two look like an ordinary mismatch instead of two incomparable measurements.
    // Bump whenever the masking or the hashed text changes.
    private const string CodeHashVersion = "v2:";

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

    [McpServerTool(Name = "function_fingerprint", ReadOnly = true)]
    [Description(
        "Two signatures of a function, for different questions. code_hash hashes the instructions of its " +
        "whole body, in address order, as Ghidra prints them by default: mnemonics and operands as " +
        "numbers, never as names, with what moves with the code masked: an operand Ghidra prints as an " +
        "address, which takes in branch and call targets, a value read relative to the program counter, " +
        "and an absolute address in square brackets (masked_operands counts those). So the same code at " +
        "another address hashes equal. Equal means that text is the same; where a masked operand points " +
        "is not compared, so two functions reading different globals or branching differently can hash " +
        "equal. UNEQUAL MEANS NOTHING about whether it is the same function: a compiler can fold an address " +
        "into an immediate, and a processor can print a relative value as a plain number, which is not " +
        "masked. To carry an analysis to the same function in another release, compare the shape too: " +
        "instruction_count, callee_count, named_callees and size. Record both beside a finding.")]
    public static async Task<object> FunctionFingerprint(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("A function entry address, or any address inside it.")] string address,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        return await FingerprintOf(lease.Session.Client, address, ct).ConfigureAwait(false);
    }

    internal static async Task<object> FingerprintOf(GhidraClient client, string address, CancellationToken ct)
    {
        var detail = await client.GetFunctionAtAsync(address, includeCallers: false, ct).ConfigureAwait(false);
        var functions = await client.ListFunctionsAsync(includeCalls: true, ct).ConfigureAwait(false);
        // The lookup by address also finds an imported function or its placeholder, and the list holds
        // neither. Without this, callees of 0 read as a leaf.
        var self = functions.FirstOrDefault(f => f.EntryPoint == detail.EntryPoint)
            ?? throw new McpException(
                $"'{detail.Name}' at {detail.EntryPoint} is an imported function: it has no code in this program to fingerprint");
        var instructions = await client.GetInstructionsAsync(detail.EntryPoint, 0, ct).ConfigureAwait(false);
        if (instructions.Count == 0)
        {
            // A hash of no text looks like any other hash, and every such function would share it.
            throw new McpException(
                $"'{detail.Name}' at {detail.EntryPoint} has no instructions: nothing in its body is disassembled, so there is no code to fingerprint");
        }

        // An older server sends no masked text, and every function of one length would hash alike.
        if (instructions.Any(i => string.IsNullOrEmpty(i.MaskedRepresentation)))
        {
            throw new McpException("the server gave instructions with no masked text: it is older than this client; update your server");
        }

        // Operands are masked, NOT dropped: on mnemonics alone, two functions differing only in a constant
        // (a key, an S-box pointer) hash the same. The engine masks what its operand pieces call an address
        // (D57), and this pattern the rest: LEA prints a bracketed plain number.
        var texts = instructions.Select(i => AbsoluteReferencePattern().Replace(i.MaskedRepresentation, "[ADDR]")).ToList();
        var hash = CodeHashVersion + Convert.ToHexStringLower(
            System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(string.Join('\n', texts))))[..16];

        // Only real names survive across versions: an auto-generated one embeds an address.
        var callees = self.Calls ?? [];
        var namedCallees = callees
            .Where(IsRealName)
            .OrderBy(n => n, StringComparer.Ordinal)
            .ToList();

        return new
        {
            name = detail.Name,
            entry = detail.EntryPoint,
            size = detail.Size,
            instruction_count = instructions.Count,
            code_hash = hash,
            masked_operands = texts.Sum(t => AddressMaskPattern().Count(t)),
            callee_count = callees.Count,
            named_callees = namedCallees,
            note = "equal code_hash = the same instruction text, after masking what moves with the code: branch "
                 + "and call targets, other operands printed as addresses, and values relative to the program "
                 + "counter. Where a masked operand points is not compared. UNEQUAL code_hash does not mean a "
                 + "different function: a compiler can fold an address into an immediate, and a relative value "
                 + "a processor prints as a plain number is not masked. Across releases compare "
                 + "instruction_count + callee_count + named_callees too. The hash's version prefix "
                 + "marks how it was computed — prefixes that differ were produced by different algorithms and "
                 + "are not comparable at all.",
        };
    }

    [GeneratedRegex(@"\[\s*(?:0x)?[0-9a-fA-F]{5,}\s*\]")]
    private static partial Regex AbsoluteReferencePattern();

    [GeneratedRegex(@"\bADDR\b")]
    private static partial Regex AddressMaskPattern();

    private static bool IsRealName(string name) =>
        !name.StartsWith("FUN_", StringComparison.Ordinal)
        && !name.StartsWith("LAB_", StringComparison.Ordinal)
        && !name.StartsWith("DAT_", StringComparison.Ordinal)
        && !name.StartsWith("SUB_", StringComparison.Ordinal);

    [McpServerTool(Name = "anchors", ReadOnly = true)]
    [Description(
        "Who calls these APIs. Matches imports and symbols by name substring and returns every incoming " +
        "reference with the function it sits in — the one-step answer for 'which code uses CryptHashData', " +
        "where xrefs needs the address and leaves naming the caller to you. A row's symbol_address is what " +
        "the reference points at, which for a call through a stub such as a PLT entry is the stub. " +
        "A row with no containing_function comes from outside every function, and reference_type says what it is: " +
        "a call or jump from code no function covers, or a pointer in data, which can be the only sign of how its " +
        "target is reached. A call_site of 'Entry Point' is no address: it is Ghidra's mark that the target is an " +
        "entry point of the program. targets accounts for each address " +
        "this reply looked at, under the first name that matched it, including those with no references: references " +
        "is how many it has, references_returned how many are in matches, and references_listed_earlier how many came " +
        "under another target here, as an import's do under its stub's. Any it is still short of did not fit in the 1000 rows a " +
        "reply holds, and xrefs on its xref_address pages them. A reply covers at most 200 of matched_targets, and " +
        "next_target_offset goes on from there.")]
    public static async Task<object> Anchors(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("Case-insensitive name fragments to match against imports and symbols, e.g. ['Crypt','Decrypt'].")] string[] apiFragments,
        [Description("Which of the matched targets to start from; next_target_offset gives the next.")] int targetOffset = 0,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        return await AnchorsOf(lease.Session.Client, apiFragments, targetOffset, ct).ConfigureAwait(false);
    }

    internal static async Task<object> AnchorsOf(GhidraClient client, string[] apiFragments, int targetOffset, CancellationToken ct)
    {
        var frags = (apiFragments ?? []).Where(f => !string.IsNullOrWhiteSpace(f)).ToArray();
        if (frags.Length == 0)
        {
            throw new McpException("anchors needs at least one non-empty api fragment");
        }

        var imports = await client.ListImportsAsync(null, ct).ConfigureAwait(false);
        var symbols = await client.ListSymbolsAsync(false, null, ct).ConfigureAwait(false);
        // The question behind this verb is "who calls it", and a bare address does not answer it: a
        // reader still has to resolve every call site to the function it sits in. Fetched once and
        // searched locally rather than a round trip per row.
        var functions = await client.ListFunctionsAsync(ct: ct).ConfigureAwait(false);
        var index = FunctionIndex.Of(functions);

        // Every name that matches is known before any reference is asked for, so the total costs nothing.
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var targets = imports
            .Where(i => !string.IsNullOrEmpty(i.ExternalAddress))
            .Select(i => (i.Name, Address: i.ExternalAddress))
            .Concat(symbols.Where(sym => !string.IsNullOrEmpty(sym.Address)).Select(sym => (sym.Name, sym.Address)))
            .Select(t => (t.Name, t.Address, Fragment: frags.FirstOrDefault(f => t.Name.Contains(f, StringComparison.OrdinalIgnoreCase))))
            .Where(t => t.Fragment is not null && seen.Add(t.Address))
            .ToList();

        targetOffset = Math.Max(0, targetOffset);
        var ledger = new List<object>();
        var rows = new List<object>();
        // An import's references include its stub's, and the stub has a symbol of its own, so two targets
        // can find one reference.
        var reported = new HashSet<(string From, string To)>();
        var next = targetOffset;
        string? cut = null;

        foreach (var (name, address, fragment) in targets.Skip(targetOffset).Take(AnchorTargetCap))
        {
            var refs = await client.GetReferencesToAsync(address, ct).ConfigureAwait(false);
            var returned = 0;
            var listedEarlier = 0;
            foreach (var r in refs)
            {
                if (!reported.Add((r.FromAddress, r.ToAddress)))
                {
                    listedEarlier++;
                    continue;
                }
                // A popular API has thousands of call sites; the target cap alone does not bound the rows.
                if (rows.Count >= AnchorRowCap)
                {
                    break;
                }
                rows.Add(new
                {
                    fragment_matched = fragment,
                    symbol = name,
                    // What the reference points at: a stub, for a call that reaches an import through one.
                    symbol_address = r.ToAddress,
                    call_site = r.FromAddress,
                    containing_function = index.Containing(r.FromAddress)?.Name,
                    reference_type = r.ReferenceType,
                    is_call = r.IsCall,
                });
                returned++;
            }
            ledger.Add(new
            {
                symbol = name,
                xref_address = address,
                fragment_matched = fragment,
                references = refs.Count,
                references_returned = returned,
                references_listed_earlier = listedEarlier > 0 ? listedEarlier : (int?)null,
            });
            next++;
            if (returned + listedEarlier < refs.Count)
            {
                cut = name;
                break;
            }
        }

        var nextTarget = next < targets.Count ? next : (int?)null;
        return new
        {
            matched_targets = targets.Count,
            target_offset = targetOffset,
            next_target_offset = nextTarget,
            targets = ledger,
            matches = rows,
            notice = AnchorsNotice(targets.Count, targetOffset, nextTarget, cut),
        };
    }

    private static string? AnchorsNotice(int matched, int targetOffset, int? nextTarget, string? cut)
    {
        if (targetOffset >= matched && matched > 0)
        {
            return "targetOffset is past the end";
        }
        var cutShort = cut is null
            ? null
            : $"one reply holds {AnchorRowCap} rows, so '{cut}' is short of its references: xrefs on its xref_address pages them.";
        var goOn = nextTarget is null ? null : $"targetOffset {nextTarget} goes on with the next target.";
        return cutShort is null || goOn is null ? cutShort ?? goOn : cutShort + " " + goOn;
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

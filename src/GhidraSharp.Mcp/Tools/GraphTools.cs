using System.ComponentModel;
using System.ComponentModel.DataAnnotations;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

/// <summary>Composed, read-only orientation tools: call graph, API anchors, and a one-call program survey.</summary>
[McpServerToolType]
public sealed partial class GraphTools
{
    // NodeCap and the two anchor caps lose data and offer no continuation, which D31 does not allow; they
    // go when those replies are reworked. MaxDepth is clamped and echoed, so it loses nothing.
    private const int NodeCap = 500;
    private const int MaxDepth = 50;
    private const int AnchorTargetCap = 200;
    private const int AnchorRowCap = 1000;

    // Carried in the value itself so a fingerprint recorded beside a finding stays self-describing:
    // a rename or a change of masking rules produces different hashes for identical code, and without
    // this the two look like an ordinary mismatch instead of two incomparable measurements.
    // Bump whenever the masking or the hashed text changes.
    private const string CodeHashVersion = "v2:";

    private sealed record CallNode(
        [property: JsonPropertyName("name")] string Name,
        [property: JsonPropertyName("entry")] string Entry,
        [property: JsonPropertyName("children")] IReadOnlyList<CallNode> Children);

    [McpServerTool(Name = "call_graph", ReadOnly = true)]
    [Description("Bounded call graph around a function: 'up' (callers), 'down' (callees), or 'path' (find a route to target); capped at 500 nodes.")]
    public static async Task<object> CallGraph(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("A function entry address, or any address inside it.")] string address,
        [Description("'up' for callers, 'down' for callees, or 'path' to search for target."), AllowedValues("up", "down", "path")] string direction = "up",
        [Description("How many call edges to traverse.")] int depth = 1,
        [Description("For direction=path, the function name (or entry address) to reach.")] string? target = null,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var s = lease.Session;
        var dir = direction.ToLowerInvariant();
        if (dir is not ("up" or "down" or "path"))
        {
            throw new McpException($"unknown direction '{direction}'; use up, down, or path");
        }
        depth = Math.Clamp(depth, 0, MaxDepth);

        // One RPC gives every call edge; forward and reverse adjacency are derived from it in memory,
        // so the whole traversal costs a single ListFunctions call regardless of direction.
        var root = await s.Client.GetFunctionAtAsync(address, includeCallers: false, ct).ConfigureAwait(false);
        var funcs = await s.Client.ListFunctionsAsync(includeCalls: true, ct).ConfigureAwait(false);

        var entryByName = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var f in funcs)
        {
            entryByName[f.Name] = f.EntryPoint;
        }

        if (dir == "path")
        {
            return BuildPath(root.Name, target, depth, funcs, entryByName);
        }

        var adjacency = dir == "down" ? BuildForward(funcs) : BuildReverse(funcs);
        var visited = new HashSet<string>(StringComparer.Ordinal) { root.Name };
        var capped = false;

        CallNode Expand(string name, int remaining)
        {
            var children = new List<CallNode>();
            if (remaining > 0 && adjacency.TryGetValue(name, out var neighbors))
            {
                foreach (var n in neighbors)
                {
                    if (visited.Count >= NodeCap)
                    {
                        capped = true;
                        break;
                    }
                    if (!visited.Add(n))
                    {
                        continue;
                    }
                    children.Add(Expand(n, remaining - 1));
                }
            }
            return new CallNode(name, entryByName.GetValueOrDefault(name, ""), children);
        }

        var tree = Expand(root.Name, depth);
        return new
        {
            direction = dir,
            depth,
            root = tree,
            notice = capped ? $"node cap ({NodeCap}) reached; graph truncated" : null,
        };
    }

    [McpServerTool(Name = "function_fingerprint", ReadOnly = true)]
    [Description(
        "Two signatures of a function, for different questions. code_hash hashes the instructions of its " +
        "whole body, in address order, as Ghidra prints them by default: mnemonics and operands as " +
        "numbers, never as names, with only an " +
        "absolute address in square brackets masked (masked_operands counts those). Equal means that text " +
        "is the same; what a masked operand points at is not compared, so two functions reading different " +
        "globals can hash equal. UNEQUAL MEANS NOTHING about whether it is the same function: a direct " +
        "branch or call prints its target as a bare address, which is not masked, so the same code at " +
        "another address hashes differently, and a compiler can fold an address into an immediate. To " +
        "carry an analysis to the same function in another release, compare the shape instead: " +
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

        // Operands are masked, NOT dropped: on mnemonics alone, two functions differing only in a constant
        // (a key, an S-box pointer) hash the same. A bare target stays because it reads like a constant (D34).
        var normalized = string.Join('\n', instructions.Select(i => AbsoluteReferencePattern().Replace(i.Representation, "[ADDR]")));
        var hash = CodeHashVersion + Convert.ToHexStringLower(
            System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(normalized)))[..16];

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
            masked_operands = instructions.Sum(i => AbsoluteReferencePattern().Count(i.Representation)),
            callee_count = callees.Count,
            named_callees = namedCallees,
            note = "equal code_hash = the same instruction text, after masking bracketed absolute addresses; "
                 + "what a masked operand points at is not compared. UNEQUAL code_hash does not mean a different "
                 + "function: branch and call targets print as bare addresses and are not masked, so code that "
                 + "moved hashes differently, and a compiler can fold an address into an immediate. Across "
                 + "releases compare instruction_count + callee_count + named_callees. The hash's version prefix "
                 + "marks how it was computed — prefixes that differ were produced by different algorithms and "
                 + "are not comparable at all.",
        };
    }

    [GeneratedRegex(@"\[\s*(?:0x)?[0-9a-fA-F]{5,}\s*\]")]
    private static partial Regex AbsoluteReferencePattern();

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
        "A row with no containing_function is the import's own table entry, not a caller.")]
    public static async Task<object> Anchors(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("Case-insensitive name fragments to match against imports and symbols, e.g. ['Crypt','Decrypt'].")] string[] apiFragments,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var s = lease.Session;
        var frags = (apiFragments ?? []).Where(f => !string.IsNullOrWhiteSpace(f)).ToArray();
        if (frags.Length == 0)
        {
            throw new McpException("anchors needs at least one non-empty api fragment");
        }

        var imports = await s.Client.ListImportsAsync(null, ct).ConfigureAwait(false);
        var symbols = await s.Client.ListSymbolsAsync(false, null, ct).ConfigureAwait(false);
        // The question behind this verb is "who calls it", and a bare address does not answer it: a
        // reader still has to resolve every call site to the function it sits in. Fetched once and
        // searched locally rather than a round trip per row.
        var functions = await s.Client.ListFunctionsAsync(ct: ct).ConfigureAwait(false);
        var byEntry = FunctionIndex.Of(functions);

        var targets = new List<(string Name, string Address)>();
        targets.AddRange(imports
            .Where(i => !string.IsNullOrEmpty(i.ExternalAddress))
            .Select(i => (i.Name, i.ExternalAddress)));
        targets.AddRange(symbols
            .Where(sym => !string.IsNullOrEmpty(sym.Address))
            .Select(sym => (sym.Name, sym.Address)));

        var rows = new List<object>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        // An import's references include its stub's, and the stub has a symbol of its own, so two targets
        // can find one reference.
        var reported = new HashSet<(string From, string To)>();
        var queried = 0;
        var capped = false;

        foreach (var (name, addr) in targets)
        {
            var frag = frags.FirstOrDefault(f => name.Contains(f, StringComparison.OrdinalIgnoreCase));
            if (frag is null || !seen.Add(addr))
            {
                continue;
            }
            if (queried >= AnchorTargetCap)
            {
                capped = true;
                break;
            }
            queried++;
            var refs = await s.Client.GetReferencesToAsync(addr, ct).ConfigureAwait(false);
            foreach (var r in refs)
            {
                if (!reported.Add((r.FromAddress, r.ToAddress)))
                {
                    continue;
                }
                // A popular API has thousands of call sites; the target cap alone does not bound the rows.
                if (rows.Count >= AnchorRowCap)
                {
                    capped = true;
                    break;
                }
                rows.Add(new
                {
                    fragment_matched = frag,
                    symbol = name,
                    // What the reference points at: a stub, for a call that reaches an import through one.
                    symbol_address = r.ToAddress,
                    call_site = r.FromAddress,
                    // Null means the reference is not inside any function — typically the import's own
                    // IAT slot referring to itself. Those rows are the table, not a caller.
                    containing_function = byEntry.Containing(r.FromAddress)?.Name,
                    reference_type = r.ReferenceType,
                });
            }
            if (capped)
            {
                break;
            }
        }

        return new
        {
            matched_targets = queried,
            matches = rows,
            notice = capped
                ? $"capped at {AnchorTargetCap} targets / {AnchorRowCap} call sites; narrow the fragments"
                : null,
        };
    }

    [McpServerTool(Name = "survey_program", ReadOnly = true)]
    [Description(
        "One-call orientation — initialized and executable bytes, the size of .text and .data where a block " +
        "has that name, function and symbol counts, import libraries and the largest functions; call this " +
        "first for triage instead of chaining list_functions and imports.")]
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

    private static Dictionary<string, List<string>> BuildForward(IReadOnlyList<GhidraFunction> funcs)
    {
        var map = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (var f in funcs)
        {
            // Callers of this pass ListFunctions(includeCalls: true), so Calls is populated; an empty
            // list for a null would quietly turn every function into a leaf and the graph into dust.
            map[f.Name] = [.. f.Calls ?? throw new InvalidOperationException(
                $"the call graph needs callees: '{f.Name}' was listed without them.")];
        }
        return map;
    }

    private static Dictionary<string, List<string>> BuildReverse(IReadOnlyList<GhidraFunction> funcs)
    {
        var map = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (var f in funcs)
        {
            foreach (var callee in f.Calls ?? throw new InvalidOperationException(
                $"the call graph needs callees: '{f.Name}' was listed without them."))
            {
                if (!map.TryGetValue(callee, out var callers))
                {
                    callers = [];
                    map[callee] = callers;
                }
                callers.Add(f.Name);
            }
        }
        return map;
    }

    private static object BuildPath(
        string rootName,
        string? target,
        int depth,
        IReadOnlyList<GhidraFunction> funcs,
        Dictionary<string, string> entryByName)
    {
        if (string.IsNullOrWhiteSpace(target))
        {
            throw new McpException("direction=path requires a target function name or address");
        }
        var forward = BuildForward(funcs);
        var normalizedTarget = AddressForm.Normalize(target);

        bool Matches(string name) =>
            name.Equals(target, StringComparison.OrdinalIgnoreCase)
            || (entryByName.TryGetValue(name, out var e) && AddressForm.Normalize(e) == normalizedTarget);

        var parent = new Dictionary<string, string?>(StringComparer.Ordinal) { [rootName] = null };
        var depthOf = new Dictionary<string, int>(StringComparer.Ordinal) { [rootName] = 0 };
        var queue = new Queue<string>();
        queue.Enqueue(rootName);
        string? found = null;
        var capped = false;

        while (queue.Count > 0)
        {
            var cur = queue.Dequeue();
            if (Matches(cur))
            {
                found = cur;
                break;
            }
            if (depthOf[cur] >= depth || !forward.TryGetValue(cur, out var callees))
            {
                continue;
            }
            foreach (var c in callees)
            {
                if (parent.ContainsKey(c))
                {
                    continue;
                }
                if (parent.Count >= NodeCap)
                {
                    capped = true;
                    break;
                }
                parent[c] = cur;
                depthOf[c] = depthOf[cur] + 1;
                queue.Enqueue(c);
            }
            if (capped)
            {
                break;
            }
        }

        if (found is null)
        {
            return new
            {
                direction = "path",
                found = false,
                path = Array.Empty<object>(),
                notice = capped
                    ? $"node cap ({NodeCap}) reached before target; no path found within the search"
                    : $"no path from {rootName} to {target} within depth {depth}",
            };
        }

        var chain = new List<string>();
        for (var n = found; n is not null; n = parent[n])
        {
            chain.Add(n);
        }
        chain.Reverse();
        return new
        {
            direction = "path",
            found = true,
            path = chain.Select(n => new { name = n, entry = entryByName.GetValueOrDefault(n, "") }).ToList(),
            notice = (string?)null,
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

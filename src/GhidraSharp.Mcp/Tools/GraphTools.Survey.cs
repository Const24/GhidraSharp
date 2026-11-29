using System.ComponentModel;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

public sealed partial class GraphTools
{
    [McpServerTool(Name = "survey_program", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "One-call orientation — initialized and executable bytes, the size of .text and .data where a block " +
        "has that name, function and symbol counts, unresolved computed jumps, places code flows to whose bytes the " +
        "language decodes to nothing, import libraries and the largest functions; call this first for triage instead " +
        "of chaining list_functions and imports. A program with no function adds decode_sample, as its import did: " +
        "places spread over the image's bytes, how many were fill, and how many start eight instructions in a row " +
        "under its language. Runs point at the entry, none at the language, and either is a lead.")]
    public static async Task<object> SurveyProgram(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        return await SurveyOf(lease.Session.Client, ct, lease.Session.Language).ConfigureAwait(false);
    }

    internal static async Task<object> SurveyOf(GhidraClient client, CancellationToken ct, string? language = null)
    {
        var blocks = await client.ListMemoryBlocksAsync(ct).ConfigureAwait(false);
        var funcs = await client.ListFunctionsAsync(false, ct).ConfigureAwait(false);
        var symbols = await client.ListSymbolsAsync(false, null, ct).ConfigureAwait(false);
        var imports = await client.ListImportsAsync(null, ct).ConfigureAwait(false);
        var gaps = await client.GetFlowGapsAsync(null, ct).ConfigureAwait(false);
        // No function reads the same for a wrong language and for a wrong entry, here as in the import's reply (D-B1-5).
        var sample = funcs.Count == 0 ? await ImportLeads.DecodeSampleAsync(client, ct).ConfigureAwait(false) : null;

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
            undecodable_flow_targets = gaps.UndecodableFlowTargets,
            undecodable = Undecodable(gaps),
            decode_sample = sample is null ? null : ImportLeads.Reply(sample, language),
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

    // Null, which the transport drops, when nothing went undecoded, so that the one that matters is not read past.
    internal static object? Undecodable(FlowGaps gaps) => gaps.UndecodableFlowTargets == 0 ? null : new
    {
        samples = gaps.UndecodableFlowSamples,
        decoded_by_variants = gaps.DecodedByVariants.Count == 0
            ? null
            : gaps.DecodedByVariants.ToDictionary(v => v.LanguageId, v => v.FlowTargets, StringComparer.Ordinal),
        note = gaps.DecodedByVariants.Count == 0 ? UndecodableNote : UndecodableNote + UndecodableByVariantNote,
    };

    internal const string UndecodableNote =
        "Code flows on to each of these places and stops: its bytes decode to no instruction of this language, so the " +
        "code from there on is missing and a function ends short of it, reading as whole. Data or a table reached by a " +
        "wrong flow does this too.";

    internal const string UndecodableByVariantNote =
        " decoded_by_variants counts the places each other variant of this processor decodes: when one decodes most " +
        "of them, the image is likely for that variant, and an import under it would keep the code.";

    private static ulong? SizeOfNamed(IReadOnlyList<GhidraMemoryBlock> blocks, string name)
    {
        var named = blocks.Where(b => b.Name.Equals(name, StringComparison.OrdinalIgnoreCase)).ToList();
        return named.Count == 0 ? null : TotalSize(named);
    }

    private static ulong TotalSize(IEnumerable<GhidraMemoryBlock> blocks) =>
        blocks.Aggregate(0UL, (acc, b) => acc + b.Size);
}

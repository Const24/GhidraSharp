using System.ComponentModel;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

public sealed partial class GraphTools
{
    [McpServerTool(Name = "survey_program", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "One-call orientation — initialized and executable bytes, the size of .text and .data where a block " +
        "has that name, function and symbol counts, import libraries and the largest functions, and what the flow " +
        "records cannot show, each a count with its lowest addresses: unresolved computed jumps, calls to an address " +
        "where no function starts, places code flows to whose bytes the language decodes to nothing, with the languages and the " +
        "context settings that decode them, flows that land inside an instruction, and instructions off the alignment " +
        "the program's instructions keep. flow_gaps lists every one by kind. undefined_code_runs counts runs of undefined " +
        "bytes that decode as code no flow reached, a lead that find_undefined_code lists. instructions_outside_functions counts " +
        "the instructions the listing holds in no function's body, a lead too, and code_outside_functions gives their runs and " +
        "where the ten longest start. Call this first for triage instead of chaining list_functions and imports. A program with no function adds decode_sample, as its import did: " +
        "places spread over the image's bytes, how many were fill, and how many start eight instructions in a row " +
        "under its language. Runs point at the entry, none at the language, and either is a lead.")]
    public static async Task<object> SurveyProgram(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description(
            "Language ids, as list_languages gives them, to decode the undecodable places under, beside the other variants " +
            "of the program's processor: any processor, byte order or size. Each gets a count in decoded_by_variants, 0 included.")]
        string[]? languageIds = null,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        return await SurveyOf(lease.Session.Client, languageIds, ct, lease.Session.Language).ConfigureAwait(false);
    }

    internal static async Task<object> SurveyOf(GhidraClient client, string[]? languageIds, CancellationToken ct, string? language = null)
    {
        var blocks = await client.ListMemoryBlocksAsync(ct).ConfigureAwait(false);
        var funcs = await client.ListFunctionsAsync(false, ct).ConfigureAwait(false);
        var symbols = await client.ListSymbolsAsync(false, null, ct).ConfigureAwait(false);
        var imports = await client.ListImportsAsync(null, ct).ConfigureAwait(false);
        var gaps = await client.GetFlowGapsAsync(null, languageIds, ct).ConfigureAwait(false);
        var undefinedCode = await client.FindUndefinedCodeAsync(limit: UndefinedCodeSamples, countAll: true, ct: ct).ConfigureAwait(false);
        // No function reads the same for a wrong language and for a wrong entry, here as in the import's reply (D170).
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
            unresolved_computed_jump_samples = Samples(gaps.UnresolvedComputedJumpSamples),
            unresolved_computed_jumps_note = gaps.UnresolvedComputedJumps == 0
                ? null
                : "Code behind each of these may be missing. On a raw image a writable block is the first suspect: the " +
                  "decompiler will not read a jump table in bytes that could change, and a memoryPlan at import can say they do not.",
            calls_into_no_function = gaps.CallsIntoNoFunction,
            calls_into_no_function_samples = Samples(gaps.CallsIntoNoFunctionSamples),
            undecodable_flow_targets = gaps.UndecodableFlowTargets,
            undecodable = Undecodable(gaps),
            flows_into_instructions = gaps.FlowsIntoInstructions,
            flows_into_instruction_samples = Samples(gaps.FlowsIntoInstructionSamples),
            misaligned_instructions = gaps.MisalignedInstructions,
            misaligned = Misaligned(gaps),
            instructions_outside_functions = gaps.InstructionsOutsideFunctions,
            code_outside_functions = CodeOutsideFunctions(gaps),
            undefined_code_runs = undefinedCode.Total,
            undefined_code = UndefinedCode(undefinedCode),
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
        constant_fill = gaps.UndecodableFillTargets == 0 ? (int?)null : gaps.UndecodableFillTargets,
        decoded_by_variants = gaps.DecodedByVariants.Count == 0
            ? null
            : gaps.DecodedByVariants.ToDictionary(v => v.LanguageId, v => v.FlowTargets, StringComparer.Ordinal),
        decoded_under_context = gaps.DecodedUnderContext.Count == 0
            ? null
            : gaps.DecodedUnderContext.ToDictionary(
                c => $"{c.Field}={c.Value.ToString(System.Globalization.CultureInfo.InvariantCulture)}", c => c.FlowTargets, StringComparer.Ordinal),
        context_tried_targets = ContextTriedShort(gaps) ? gaps.ContextTriedTargets : (int?)null,
        note = UndecodableNote
            + (gaps.UndecodableFillTargets == 0 ? "" : UndecodableFillNote)
            + (gaps.DecodedByVariants.Count == 0 ? "" : UndecodableByVariantNote)
            + (gaps.DecodedUnderContext.Count == 0 ? "" : UndecodableUnderContextNote)
            + (ContextTriedShort(gaps) ? UndecodableContextTriedNote : ""),
    };

    // The context settings are tried at the lowest places, up to a bound, and a count out of fewer places than there
    // are reads as a count out of all of them unless the reply says so.
    private static bool ContextTriedShort(FlowGaps gaps) =>
        gaps.ContextTriedTargets > 0 && gaps.ContextTriedTargets < gaps.UndecodableFlowTargets - gaps.UndecodableFillTargets;

    // As many as the other counts sample.
    private const int UndefinedCodeSamples = 10;

    // Null, which the transport drops, when every instruction starts where the rest do.
    internal static object? Misaligned(FlowGaps gaps) => gaps.MisalignedInstructions == 0 ? null : new
    {
        alignment = gaps.InstructionAlignment,
        samples = gaps.MisalignedInstructionSamples,
        note = $"Every instruction of this program is a multiple of {gaps.InstructionAlignment} bytes long, and these start " +
               "where most do not: a flow sent decoding to an address no instruction of this processor starts at, whatever " +
               "alignment the language declares. What was decoded there is likely not code as read.",
    };

    // Null, which the transport drops, when functions hold every instruction.
    internal static object? CodeOutsideFunctions(FlowGaps gaps) => gaps.InstructionsOutsideFunctions is null or 0 ? null : new
    {
        runs = gaps.RunsOutsideFunctions,
        samples = gaps.RunsOutsideFunctionsSamples,
        note = CodeOutsideFunctionsNote,
    };

    internal const string CodeOutsideFunctionsNote =
        "A lead, not a verdict: each run is instructions the listing holds one after another in no function's body. A routine " +
        "nothing calls at a known address looks like this, and so do data something decoded as code, padding between functions " +
        "that was decoded, and code a function jumps to that its body leaves out. samples gives the starts of the longest runs, " +
        "longest first. listing reads a run from its start, define_function there makes it a function, and until then " +
        "decompile_all, function_fingerprints and list_functions leave it out.";

    internal const string UndecodableNote =
        "Code flows on to each of these places and stops: its bytes decode to no instruction of this language, so the " +
        "code from there on is missing and a function ends short of it, reading as whole. Data or a table reached by a " +
        "wrong flow does this too.";

    internal const string UndecodableFillNote =
        " constant_fill counts the places whose 16 bytes are one value repeated: fill decodes under a wider language as " +
        "readily as code does, so those places are credited to no language and no context.";

    internal const string UndecodableByVariantNote =
        " decoded_by_variants counts the places each other variant of this processor, and each language that " +
        "survey_program's languageIds names, decodes under its own default context: when one decodes most of them, the image is likely for " +
        "that language, and an import under it would keep the code. It is a lead, not a verdict: data decodes under " +
        "a wider language too.";

    internal const string UndecodableUnderContextNote =
        " decoded_under_context counts the places the program's own language decodes once one field of its context " +
        "register holds the value named: when one setting decodes most of them, the refusal likely comes from the " +
        "context the import decoded under and not from the instruction set, and no other variant is needed. It is a " +
        "lead, not a verdict: data decodes under another mode too, a dense one such as Thumb most of all.";

    internal const string UndecodableContextTriedNote =
        " context_tried_targets says the context settings were tried at that many of the places, the lowest, and " +
        "decoded_under_context counts among those.";

    private static ulong? SizeOfNamed(IReadOnlyList<GhidraMemoryBlock> blocks, string name)
    {
        var named = blocks.Where(b => b.Name.Equals(name, StringComparison.OrdinalIgnoreCase)).ToList();
        return named.Count == 0 ? null : TotalSize(named);
    }

    private static ulong TotalSize(IEnumerable<GhidraMemoryBlock> blocks) =>
        blocks.Aggregate(0UL, (acc, b) => acc + b.Size);
}

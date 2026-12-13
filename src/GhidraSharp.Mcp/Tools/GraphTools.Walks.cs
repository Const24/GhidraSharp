using System.ComponentModel;
using System.ComponentModel.DataAnnotations;
using System.Globalization;
using System.Text.Json;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

public sealed partial class GraphTools
{
    internal const string UndefinedCodeNote =
        "A lead, not a verdict: each run is bytes the listing holds as nothing that read as instructions from address to " +
        "one that ends a flow. Code reached only through a table or a computed call looks like this, and so does data on " +
        "a processor whose every word is an instruction; a run can start in data that decodes ahead of the code. decode " +
        "reads a run, and define_function makes it a function.";

    [McpServerTool(Name = "find_undefined_code", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "Find code no flow reached: runs of bytes in initialized executable blocks that hold no instruction and no defined " +
        "data, and that decode from their start for at least minInstructions instructions to one that ends a flow, without " +
        "meeting a word that does not decode. Each run gives its address, length in bytes, instructions and ends_with: " +
        "return, jump, computed_jump, or call for a call that does not return. It is a lead, not a verdict: on a " +
        "processor whose every word is an instruction, data decodes this way too, so raise minInstructions there. Fill, one " +
        "value repeated over 16 bytes or more, is never a run. Paginated by next_start: pass it as start, and it is null " +
        "on the last page. A full page ends the sweep at the first run past it, which is next_start; a sweep that reads " +
        "as much as one call reads before it meets one stops there, and next_start is that place, which need not start a " +
        "run. So total, the runs from start to the end of the range, comes only with complete true, when the sweep " +
        "reached that end. countAll sweeps on past the page: total then counts the runs from start up to stopped_at, " +
        "where the sweep stopped having read as much as one call reads. stopped_at lies at or past next_start, past it " +
        "when the sweep met a run past the page: take the pages from next_start, and a count goes on from stopped_at. " +
        "survey_program carries that count for the whole program as undefined_code_runs.")]
    public static async Task<object> FindUndefinedCode(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("The first address swept. Omitted, the program's lowest.")] string? start = null,
        [Description("The last address swept. Omitted, the program's highest.")] string? end = null,
        [Description("The fewest instructions a run holds, the one that ends it and its delay slots counted; at most 4096.")]
        int minInstructions = 3,
        [Description(Paginate.LimitDescription)] int limit = Paginate.DefaultLimit,
        [Description(
            "True to sweep on past a full page and count the runs beyond it, to the end of the range or as much as one " +
            "call reads, which takes seconds on megabytes of undefined bytes. Leave it false to page.")]
        bool countAll = false,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        return await UndefinedCodeOf(lease.Session.Client, start, end, minInstructions, limit, countAll, ct).ConfigureAwait(false);
    }

    internal static async Task<object> UndefinedCodeOf(
        GhidraClient client, string? start, string? end, int minInstructions, int limit, bool countAll, CancellationToken ct)
    {
        var page = await client.FindUndefinedCodeAsync(
            start, end, minInstructions, limit <= 0 ? Paginate.DefaultLimit : Math.Min(limit, Paginate.MaxLimit), countAll, ct).ConfigureAwait(false);
        var rows = page.Runs.Select(run => new
        {
            address = run.Address,
            length = run.Length,
            instructions = run.Instructions,
            ends_with = run.EndsWith,
        }).ToList();
        // A thousand runs are past what a host shows whole (D131), so the page ends where its size does.
        var budget = SizeCut.RowsChars;
        var kept = SizeCut.Fitting(rows, ref budget);
        // Without countAll, where the sweep stopped is next_start: the first run off the page, or where its budget ran out.
        var stoppedAt = countAll && !page.Complete ? page.StoppedAt : null;
        return new
        {
            runs = rows.Take(kept).ToList(),
            // A total that ends at the page is the page's own length; the range's comes with complete, or with countAll.
            total = page.Complete || countAll ? page.Total : (int?)null,
            next_start = kept < rows.Count ? page.Runs[kept].Address : page.NextStart,
            complete = page.Complete,
            stopped_at = stoppedAt,
            notice = rows.Count == 0
                ? (page.Complete
                    ? "no undefined bytes in the executable blocks of this range decode as a run of that many instructions. " +
                      "That does not say every instruction is in the listing: a shorter run, or one behind a word that does not decode, is not reported."
                    : $"no run so far: the sweep read as much as one call reads and stopped at {page.StoppedAt}. Pass next_start as start to go on.")
                : UndefinedCodeNote + (stoppedAt is null
                    ? ""
                    : $" The sweep read as much as one call reads and stopped at {stoppedAt}: total counts the runs from start " +
                      "up to there, and a count goes on from there, while the next page starts at next_start."),
        };
    }

    // Null, which the transport drops, when a sweep of the whole program found no run. One that stopped short with none
    // so far is not that: a bare 0 read as no such code anywhere.
    internal static object? UndefinedCode(UndefinedCodePage page) => page.Total == 0 && page.Complete ? null : new
    {
        samples = Samples([.. page.Runs.Select(run => run.Address)]),
        complete = page.Complete,
        stopped_at = page.Complete ? null : page.StoppedAt,
        note = (page.Total == 0 ? "No run so far, and the sweep is not whole." : UndefinedCodeNote + " find_undefined_code lists every run.") +
               (page.Complete
                   ? ""
                   : $" The sweep read as much as one call reads and stopped at {page.StoppedAt}: the count is of the runs below it, " +
                     "and find_undefined_code with that as start lists the runs from there, and with countAll counts them."),
    };

    // A hundred rows in each list, sampled, come to about what a host shows whole (D131); the wire takes a thousand.
    internal const int CensusRowsAtMost = 100;

    // What the three lists may take together, which leaves the counts and the notice their room under the ceiling.
    private const int CensusRowsChars = Truncate.HostCeilingChars - 6_000;

    [McpServerTool(Name = "instruction_census", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "Count the instructions of an address range, or of the whole program, on the server. Three answers: mnemonics, " +
        "instructions by mnemonic, most first (an instruction in a delay slot counts under the name it has outside one); " +
        "variant_only, under a languageId that is not the program's, the instructions that language reads where the " +
        "program's language reads none, by mnemonic with the lowest addresses; and loads, reads from an address the " +
        "instruction itself fixes, as a load relative to the program counter is, counted by the range the loaded value " +
        "lies in, each range with sample loads: the instruction, the address read and the value there. walked says what " +
        "was counted. walk 'listing' counts the instructions the listing holds, and leaves out the ones that start off " +
        "the alignment the rest keep, which misaligned_instructions counts apart. walk 'bytes' reads every initialized " +
        "executable byte the listing does not hold as data, as instructions from the start of each run: fill_bytes is " +
        "fill passed over, undecodable_bytes the places that read as nothing, and data in code reads as instructions " +
        "there, so its counts are a lead. Under another language a walk of bytes is the only one, read under that " +
        "language's default context, at the alignment its instructions keep, which alignment gives. next_start, when " +
        "present, says one call read as much as it reads: pass it as start and add the counts.")]
    public static async Task<object> InstructionCensus(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("The first address counted. Omitted, the program's lowest.")] string? start = null,
        [Description("The last address counted. Omitted, the program's highest.")] string? end = null,
        [Description("A language id, as list_languages gives them, to read the bytes under. Omitted, the program's own.")]
        string? languageId = null,
        [Description("'listing' or 'bytes'. Omitted, listing with no languageId and bytes with one."), AllowedValues("listing", "bytes")]
        string? walk = null,
        [Description("How many low bits one range of loaded values spans, 1 to 64: 16 gives ranges of 64 KiB, 24 of 16 MiB.")]
        int valueBits = 16,
        [Description(
            "Maximum rows in each of mnemonics, variant_only and value_ranges, at most 100; the totals say how many there " +
            "are, and left_out_for_size how many rows the size of the reply kept out.")]
        int limit = CensusRowsAtMost,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        return await CensusOf(lease.Session.Client, start, end, languageId, walk, valueBits, limit, ct).ConfigureAwait(false);
    }

    internal static async Task<object> CensusOf(
        GhidraClient client, string? start, string? end, string? languageId, string? walk, int valueBits, int limit, CancellationToken ct)
    {
        if (valueBits is < 1 or > 64)
        {
            throw new ArgumentException($"valueBits is {valueBits}; it takes 1 to 64.", nameof(valueBits));
        }
        var census = await client.GetInstructionCensusAsync(
            start, end, languageId, walk, valueBits,
            limit <= 0 ? CensusRowsAtMost : Math.Min(limit, CensusRowsAtMost), ct).ConfigureAwait(false);
        var bytes = census.Walk == "bytes";
        var mnemonics = census.Mnemonics.ToDictionary(row => row.Mnemonic, row => row.Count, StringComparer.Ordinal);
        var variantOnly = census.VariantOnly.Select(row => new { mnemonic = row.Mnemonic, count = row.Count, samples = row.Samples }).ToList();
        var valueRanges = census.ValueRanges.Select(range => new
        {
            start = Hex(range.Start),
            end = Hex(range.End),
            loads = range.Loads,
            samples = range.Samples.Select(load => new
            {
                address = load.Address,
                read_address = load.ReadAddress,
                value = Hex(load.Value),
                size = load.Size,
            }).ToList(),
        }).ToList();
        // One budget for the three lists, the shortest rows first: each list is most first, so what is cut counts least.
        var budget = CensusRowsChars - JsonSerializer.Serialize(mnemonics, McpJsonUtilities.DefaultOptions).Length;
        var variantOnlyKept = SizeCut.Fitting(variantOnly, ref budget);
        var valueRangesKept = SizeCut.Fitting(valueRanges, ref budget);
        var leftOut = variantOnly.Count - variantOnlyKept + (valueRanges.Count - valueRangesKept);
        string?[] notices =
        [
            census.NextStart is not null
                ? $"one call reads so much, and this one stopped at {census.NextStart}: pass it as start and add the counts."
                : census.Instructions == 0
                    ? (bytes
                        ? "no instruction was read: the range holds no initialized executable bytes that decode under this language."
                        : "the listing holds no instruction in this range. walk 'bytes' reads the bytes themselves.")
                    : null,
            leftOut == 0
                ? null
                : $"The size of the reply kept out {leftOut} of the rows asked for, the ones that count least: left_out_for_size " +
                  "says of which list. A lower limit, a narrower range or a higher valueBits brings a list whole.",
        ];
        return new
        {
            language = census.LanguageId,
            walked = bytes
                ? "bytes: every initialized executable byte in the range that the listing does not hold as data, read as " +
                  "instructions from the start of each run"
                : "listing: the instructions the listing holds in the range",
            alignment = census.Alignment,
            instructions = census.Instructions,
            instruction_bytes = census.InstructionBytes,
            undecodable_bytes = bytes ? census.UndecodableBytes : (long?)null,
            fill_bytes = bytes ? census.FillBytes : (long?)null,
            data_bytes = bytes ? census.DataBytes : (long?)null,
            misaligned_instructions = bytes ? (long?)null : census.MisalignedInstructions,
            mnemonics_total = census.MnemonicsTotal,
            mnemonics,
            variant_only = census.VariantOnlyInstructions == 0 && !bytes ? null : new
            {
                instructions = census.VariantOnlyInstructions,
                mnemonics_total = census.VariantOnlyMnemonics,
                mnemonics = variantOnly.Take(variantOnlyKept).ToList(),
            },
            loads = new
            {
                total = census.Loads,
                without_value = census.LoadsWithoutValue,
                value_ranges_total = census.ValueRangesTotal,
                value_ranges = valueRanges.Take(valueRangesKept).ToList(),
            },
            left_out_for_size = leftOut == 0
                ? null
                : new { variant_only = variantOnly.Count - variantOnlyKept, value_ranges = valueRanges.Count - valueRangesKept },
            next_start = census.NextStart,
            notice = notices.Any(said => said is not null) ? string.Join(' ', notices.Where(said => said is not null)) : null,
        };
    }

    private static string Hex(ulong value) => "0x" + value.ToString("x", CultureInfo.InvariantCulture);
}

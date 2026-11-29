using System.ComponentModel;
using System.Globalization;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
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
        "value repeated over 16 bytes or more, is never a run. total counts the runs from start on, and survey_program " +
        "carries it for the whole program as undefined_code_runs. Paginated by next_start: pass it as start. complete " +
        "false says the sweep stopped at next_start, having read as much as one call reads, and total counts up to there.")]
    public static async Task<object> FindUndefinedCode(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("The first address swept. Omitted, the program's lowest.")] string? start = null,
        [Description("The last address swept. Omitted, the program's highest.")] string? end = null,
        [Description("The fewest instructions a run holds, the one that ends it and its delay slots counted; at most 4096.")]
        int minInstructions = 3,
        [Description(Paginate.LimitDescription)] int limit = Paginate.DefaultLimit,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        return await UndefinedCodeOf(lease.Session.Client, start, end, minInstructions, limit, ct).ConfigureAwait(false);
    }

    internal static async Task<object> UndefinedCodeOf(
        GhidraClient client, string? start, string? end, int minInstructions, int limit, CancellationToken ct)
    {
        var page = await client.FindUndefinedCodeAsync(
            start, end, minInstructions, limit <= 0 ? Paginate.DefaultLimit : Math.Min(limit, Paginate.MaxLimit), ct).ConfigureAwait(false);
        return new
        {
            runs = page.Runs.Select(run => new
            {
                address = run.Address,
                length = run.Length,
                instructions = run.Instructions,
                ends_with = run.EndsWith,
            }).ToList(),
            total = page.Total,
            next_start = page.NextStart,
            complete = page.Complete,
            notice = page.Total == 0
                ? (page.Complete
                    ? "no undefined bytes in the executable blocks of this range decode as a run of that many instructions. " +
                      "That does not say every instruction is in the listing: a shorter run, or one behind a word that does not decode, is not reported."
                    : $"no run so far: the sweep stopped at {page.NextStart}, having read as much as one call reads. Pass next_start as start to go on.")
                : UndefinedCodeNote + (page.Complete ? "" : $" The sweep stopped at {page.NextStart}, and total counts the runs up to there."),
        };
    }

    // Null, which the transport drops, when the sweep found no run.
    internal static object? UndefinedCode(UndefinedCodePage page) => page.Total == 0 ? null : new
    {
        samples = page.Runs.Select(run => run.Address).ToList(),
        complete = page.Complete,
        note = UndefinedCodeNote + " find_undefined_code lists every run." +
               (page.Complete ? "" : $" The sweep stopped at {page.NextStart}, and the count is of the runs up to there."),
    };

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
        "language's default context. next_start, when present, says one call read as much as it reads: pass it as start " +
        "and add the counts.")]
    public static async Task<object> InstructionCensus(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("The first address counted. Omitted, the program's lowest.")] string? start = null,
        [Description("The last address counted. Omitted, the program's highest.")] string? end = null,
        [Description("A language id, as list_languages gives them, to read the bytes under. Omitted, the program's own.")]
        string? languageId = null,
        [Description("'listing' or 'bytes'. Omitted, listing with no languageId and bytes with one.")] string? walk = null,
        [Description("How many low bits one range of loaded values spans, 1 to 64: 16 gives ranges of 64 KiB, 24 of 16 MiB.")]
        int valueBits = 16,
        [Description("Maximum rows in each of mnemonics, variant_only and value_ranges, at most 1000; the totals say how many there are.")]
        int limit = Paginate.DefaultLimit,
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
            limit <= 0 ? Paginate.DefaultLimit : Math.Min(limit, Paginate.MaxLimit), ct).ConfigureAwait(false);
        var bytes = census.Walk == "bytes";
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
            mnemonics = census.Mnemonics.ToDictionary(row => row.Mnemonic, row => row.Count, StringComparer.Ordinal),
            variant_only = census.VariantOnlyInstructions == 0 && !bytes ? null : new
            {
                instructions = census.VariantOnlyInstructions,
                mnemonics_total = census.VariantOnlyMnemonics,
                mnemonics = census.VariantOnly.Select(row => new { mnemonic = row.Mnemonic, count = row.Count, samples = row.Samples }).ToList(),
            },
            loads = new
            {
                total = census.Loads,
                without_value = census.LoadsWithoutValue,
                value_ranges_total = census.ValueRangesTotal,
                value_ranges = census.ValueRanges.Select(range => new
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
                }).ToList(),
            },
            next_start = census.NextStart,
            notice = census.NextStart is not null
                ? $"one call reads so much, and this one stopped at {census.NextStart}: pass it as start and add the counts."
                : census.Instructions == 0
                    ? (bytes
                        ? "no instruction was read: the range holds no initialized executable bytes that decode under this language."
                        : "the listing holds no instruction in this range. walk 'bytes' reads the bytes themselves.")
                    : null,
        };
    }

    private static string Hex(ulong value) => "0x" + value.ToString("x", CultureInfo.InvariantCulture);
}

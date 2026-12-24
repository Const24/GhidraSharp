using System.ComponentModel;
using System.ComponentModel.DataAnnotations;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

public sealed partial class AnnotationTools
{
    internal const int DefaultMinInstructions = 5;

    // The processor is the first field of a language id, and it is Ghidra's name for a language module, not an
    // instruction family: SuperH and SuperH4 are two names and print the words they share alike (D147).
    internal static bool SameProcessor(string language, string other) =>
        string.Equals(language.Split(':')[0], other.Split(':')[0], StringComparison.OrdinalIgnoreCase);

    [McpServerTool(Name = "transfer_markup", ReadOnly = false, Destructive = true, Idempotent = true, OpenWorld = false)]
    [Description(
        "Carry function names and the comments on functions' instructions from one open program to another build of it, " +
        "and with dryRun false write them. Functions are matched by function_fingerprints' code_hash, where " +
        "exactly one function on each side has the hash, both call the same number of functions, and the function has at " +
        "least minInstructions instructions. Functions that share a hash, and one on each side shorter than that, are " +
        "matched only on a second evidence: the matches of what they call (matched_by callees on their rows), or a " +
        "matched caller that calls one from the instruction its match calls the other from, where no call of a matched " +
        "caller places either of the two elsewhere and what the two call, where the pass has matched it, agrees " +
        "(matched_by call_sites), each counted apart under source_functions. A match is strong evidence, not proof, since " +
        "where a masked operand points is not compared. Nothing else is written. A source function that carries a real " +
        "name or a comment and is not matched has a not_carried row saying why, one of unmatched, ambiguous, " +
        "shape_differs, too_short, no_code_hash, with the candidates still unpaired on each side where there are any, to " +
        "carry by hand with rename and comment; unmatched is also a function whose text the target has, each such " +
        "function matched to another. " +
        "A comment goes from the nth instruction of a function to the nth of its match, and its text is written with the " +
        "addresses of the source it cites placed in the target where the pass holds the place, the entry or an " +
        "instruction of a matched function. An address is cited where its value lies inside the source's memory and it " +
        "is written as a default label (FUN_, LAB_, DAT_, SUB_, UNK_, EXT_ or OFF_ and an address as the program prints " +
        "it), as a number, or inside a longer name: a default label is always placed, a number only with " +
        "translateNumbers, an address inside a name never. The row lists " +
        "them as cited_addresses, each with its target or the reason it has none, and keeps the source's text as " +
        "source_value; a comment that cites a default label with no place in the target is not written and has a " +
        "not_carried row with reason cites_unplaced_label, until the target holds its text with an address where each " +
        "such label stood. A name goes over a name analysis gave; where the " +
        "target holds another real name or another comment, that is a conflict and onConflict says whose stands. A " +
        "comment the target's journal says a transfer wrote, unchanged since, in which this pass places more addresses, " +
        "is no conflict and is written over as applied; the same text put there by hand is a conflict. A name " +
        "another function of the target holds at the end of the pass is not written, whatever onConflict says: it has a " +
        "not_carried row with reason name_taken and name_held_by, the entries that hold it. Each " +
        "name and comment is counted under applied, existing, conflict, failed, unmapped or not_carried, and every one " +
        "but existing has a row. With includeMatched each matched function no other row is of has one too, with nothing to " +
        "carry or with all of it in the target already: kind function, outcome matched, after all the others in the " +
        "source's order, counted under source_functions and under no outcome. Labels, data, types, bookmarks and comments outside functions are not carried. " +
        "Both programs hold a program slot for the whole pass, so it needs --max-open 2 or more. Two programs in any two " +
        "languages are compared, and functions match only where both print the same instructions the same way: source " +
        "and target carry their language, and the note names the two where Ghidra calls them two processors. " +
        "Run it dry first and read the rows, a page at a time, which ends at limit or where its size would pass what a host " +
        "shows whole, with next_offset the first row left off: every page is a whole pass, and after a pass that wrote, a " +
        "later page finds its writes as existing, which has no row, so the rows of what it wrote past the first page " +
        "(applied, and conflict under keep_source) are read as the target's journal lines in markup_history. Both programs are fingerprinted, one listing read per function, so large " +
        "programs take minutes. Each write is journaled in the target as a rename or a comment that names the source " +
        "program and address, so replay_markup puts it back after a rebuild; writing needs the target writable, and " +
        "save_program keeps it. A journal that refuses a line stops the pass, with completed false and notice saying " +
        "what the journal lacks: what the pass did not reach is not counted, and a name that waited for the end of the " +
        "pass has reason pass_stopped, or name_taken where it is still held and no write the pass did not make could " +
        "have freed it.")]
    public static async Task<object> TransferMarkup(
        SessionManager sessions,
        MarkupJournal journal,
        [Description("The program_id whose names and comments to carry; it is only read.")] string sourceProgramId,
        [Description("The program_id to carry them to.")] string targetProgramId,
        [Description("Read and report, writing nothing. Defaults to true.")] bool dryRun = true,
        [Description("Who wins where the target holds another real name or another comment: keep_target (default), or keep_source, which writes the source's over it. A comment an earlier transfer wrote, in which this pass places more addresses, is no conflict and is written over under either."), AllowedValues("keep_target", "keep_source")] string onConflict = "keep_target",
        [Description("The fewest instructions a function matched by its text alone may have; a shorter one is matched only on a second evidence, its callees or its call sites. A function of a few instructions is mostly masked operands, and one hash can stand for unrelated ones.")] int minInstructions = DefaultMinInstructions,
        [Description("Rewrite the numbers in a carried comment that are addresses of the source program with a known place in the target, as default labels are rewritten. Off, such a number is flagged in the row and written as the source has it, since a number may be a constant. A number is 0x and digits, digits and h, $ and four digits or more, or as many digits as the program prints an address with, and it is read as hex whatever its digits are: a decimal number of that length whose value lies inside the source's memory is flagged too, and rewritten with this on. Defaults to false.")] bool translateNumbers = false,
        [Description("List every matched function that no other row is of, as a row of kind function and outcome matched with source, target and function, and matched_by and matched_through where a second evidence made the match. Read its pages with dryRun true: what a pass wrote is a matched row in the next, and the offsets move. Defaults to false.")] bool includeMatched = false,
        [Description("Row offset to start the page at.")] int offset = 0,
        [Description(Paginate.LimitDescription)] int limit = 100,
        CancellationToken ct = default)
    {
        if (onConflict is not ("keep_target" or "keep_source"))
        {
            throw new McpException($"unknown onConflict '{onConflict}'; use keep_target or keep_source");
        }
        if (minInstructions < 1)
        {
            throw new McpException($"minInstructions is {minInstructions}; a function has at least 1 instruction");
        }
        if (sourceProgramId == targetProgramId)
        {
            throw new McpException("sourceProgramId and targetProgramId name one program; a transfer goes from one program to another");
        }
        if (sessions.MaxOpen < 2)
        {
            // Said here, since the refusal a full pool gives advises freeing a slot, and no save or close makes a second one.
            throw new McpException(
                $"transfer_markup needs two program slots, one for each program for the whole pass, and --max-open is {sessions.MaxOpen}; " +
                "start the server with --max-open 2 or more");
        }
        using var targetLease = await sessions.LeaseAsync(targetProgramId, ct).ConfigureAwait(false);
        var to = targetLease.Session;
        if (!dryRun)
        {
            RequireWritable(to);
        }
        using var sourceLease = await sessions.LeaseAsync(sourceProgramId, ct).ConfigureAwait(false);
        var from = sourceLease.Session;
        // Not refused: two processor names can be one instruction family, and a pass that matches nothing says the rest.
        var twoProcessors = from.Language is { Length: > 0 } spoken && to.Language is { Length: > 0 } heard && !SameProcessor(spoken, heard)
            ? $"The source is {spoken} and the target is {heard}, which Ghidra names two processors: code_hash compares " +
              "instruction text, so functions match only where the two print the same instructions the same way, as two names " +
              "for one instruction family do, and two unrelated processors match nothing. "
            : null;
        // The one turn for the whole pass: compare-then-write holds only if no other edit lands in between (D42).
        using var turn = dryRun ? null : await targetLease.TakeWriteTurnAsync(ct).ConfigureAwait(false);
        var transfer = new MarkupTransfer(
            from.Client,
            to.Client,
            dryRun,
            onConflict == "keep_source",
            minInstructions,
            translateNumbers,
            write =>
            {
                to.NoteEdit();
                return RecordAsync(() => journal.AppendTransferredAsync(to.StoreKey, write, from.StoreKey), EditUnrecorded);
            },
            turn?.Closing ?? ct)
        {
            TwoProcessors = twoProcessors,
            IncludeMatched = includeMatched,
            TargetJournal = read => journal.ReadAsync(to.StoreKey, read),
        };
        await transfer.RunAsync(ct).ConfigureAwait(false);
        // Answered as a failure, the writes would read as not made, and a caller would act on a program that holds them.
        return transfer.Report(
            new { program_id = from.ProgramId, sha256 = from.Sha256, language = from.Language },
            new { program_id = to.ProgramId, sha256 = to.Sha256, language = to.Language },
            onConflict,
            offset,
            limit,
            transfer.Unrecorded);
    }
}

using System.ComponentModel;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

public sealed partial class AnnotationTools
{
    /// <summary>The most data items one call clears, and the most instructions: each is a write and a journal line.</summary>
    internal const int ClearedAtMost = 1000;

    /// <summary>The most cleared items a reply names. The journal holds every one.</summary>
    internal const int ClearedNamedAtMost = 100;

    // The type whose placing clears and defines nothing, which is how a clear is journaled and replayed (D181).
    private const string Undefined = "undefined";

    // How many instructions past the last one cleared are looked at afterwards. Every language Ghidra ships gives a branch
    // one delay slot; its clear follows a chain of them.
    private const int SlotsWatched = 4;

    [McpServerTool(Name = "clear_data", ReadOnly = false, Destructive = true, Idempotent = true, OpenWorld = false)]
    [Description(
        "Clear defined data back to undefined bytes: the item at or around address, or with start and end every item that " +
        "starts from start through end and the one that holds start. Each goes whole, an array or a structure from inside it " +
        "too, and the reply names each with its type and length. For a type that analysis or an earlier set_type put on bytes " +
        "that are not that. It clears data only: an instruction at address, or anywhere from start through end, refuses the " +
        "call with nothing cleared, unless includeInstructions is true, which clears those instructions too and takes them " +
        "out of their function's listing. A branch and the instruction in its delay slot go together: the slot goes with " +
        "its branch, past end too, counted in instructions_cleared and named in delay_slots_cleared, and a clear that would " +
        "start in a slot is refused, to start at the branch. At most 1000 items and 1000 instructions a call; a range that " +
        "holds more is refused with where to split it. Journaled as one set_type line to undefined for each, which " +
        "replay_markup clears again; needs a writable program.")]
    public static async Task<object> ClearData(
        SessionManager sessions,
        MarkupJournal journal,
        [Description("The program_id to edit.")] string programId,
        [Description("The one item to clear, by its start or any address inside it (hex). Not with start or end.")] string? address = null,
        [Description("The first address of a range (hex), given with end. The item that holds it goes too.")] string? start = null,
        [Description("The last address of the range (hex), included. An item that starts in the range goes whole, past end too.")] string? end = null,
        [Description("Clear the instructions found there as well, instead of refusing the call.")] bool includeInstructions = false,
        CancellationToken ct = default)
    {
        // Before any session is touched: a call that names no scope must not pay for bringing a suspended program back.
        var (from, through) = ClearScope(address, start, end);
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var s = lease.Session;
        RequireWritable(s);
        using var turn = await lease.TakeWriteTurnAsync(ct).ConfigureAwait(false);
        using var either = CancellationTokenSource.CreateLinkedTokenSource(ct, turn.Closing);
        var found = await FindClearableAsync(s.Client, from, through, includeInstructions, either.Token).ConfigureAwait(false);

        // Data first, then code, each in address order: a line per unit, at the address the unit starts at, so that a
        // later line for that place replaces this one when the journal is folded.
        var cleared = new List<DataItem>();
        var instructionsCleared = 0;
        string? notice = null;
        foreach (var (at, item) in found.Data.Select(d => (d.Address, (DataItem?)d)).Concat(found.Instructions.Select(i => (i, (DataItem?)null))))
        {
            ct.ThrowIfCancellationRequested();
            var applied = await s.Client.ApplyDataTypeAsync(at, Undefined, turn.Closing).ConfigureAwait(false);
            if (item is null && applied.Displaced == "none")
            {
                // It sat in the delay slot of a branch this call cleared before it, and went with the branch: Ghidra clears
                // the two together. Nothing was written here, and the branch's line replays both.
                instructionsCleared++;
                continue;
            }
            s.NoteEdit();
            if (item is null)
            {
                instructionsCleared++;
            }
            else
            {
                cleared.Add(item);
            }
            notice = await RecordAsync(
                () => journal.AppendSetTypeAsync(s.StoreKey, at, applied.ResolvedPath, applied.Displaced, applied.Replaced, Undefined, applied.Data.Length), EditUnrecorded)
                .ConfigureAwait(false);
            if (notice is not null)
            {
                // What a clear took is in no other record, so nothing more is cleared without its line (D22).
                var left = found.Data.Count + found.Instructions.Count - cleared.Count - instructionsCleared;
                notice += left == 0 ? "" : $" Nothing more was cleared: {left} found from {from} stand as they were.";
                break;
            }
        }

        // The slot of the last branch cleared lies past what the call named, and goes all the same. Read after the
        // clear, since only what the program holds now says what went.
        var slots = new List<string>();
        if (instructionsCleared > 0 && instructionsCleared == found.Instructions.Count)
        {
            foreach (var next in found.Following)
            {
                if ((await s.Client.DescribeAddressAsync(next, turn.Closing).ConfigureAwait(false)).CodeUnit == "instruction")
                {
                    break;
                }
                slots.Add(next);
            }
        }
        var slotNotice = slots.Count == 0
            ? null
            : $"Cleared too, outside what the call named: {string.Join(", ", slots)}, in the delay slot of a branch that was " +
              "cleared. Ghidra clears a branch and its slot together, and the branch's line replays both.";

        return new
        {
            cleared = cleared.Count,
            items = cleared.Take(ClearedNamedAtMost).Select(d => new { address = d.Address, type = d.DataType, length = d.Length }).ToList(),
            more_items = cleared.Count > ClearedNamedAtMost ? true : (bool?)null,
            instructions_cleared = includeInstructions ? instructionsCleared + slots.Count : (int?)null,
            delay_slots_cleared = slots.Count > 0 ? slots : null,
            first_instruction = instructionsCleared > 0 ? found.Instructions[0] : null,
            notice = notice is null && slotNotice is null
                ? cleared.Count + instructionsCleared == 0 ? NothingToClear(found.At, through) : null
                : string.Join(' ', new[] { notice, slotNotice }.OfType<string>()),
        };
    }

    /// <summary>
    /// What a call named: one address, or a range from start through end. A new verb names a range as the plan for the
    /// surface does, and as <c>list_comments</c> does; refused here, no session was touched.
    /// </summary>
    internal static (string From, string? Through) ClearScope(string? address, string? start, string? end)
    {
        var one = !string.IsNullOrWhiteSpace(address);
        var hasStart = !string.IsNullOrWhiteSpace(start);
        var hasEnd = !string.IsNullOrWhiteSpace(end);
        if (one && (hasStart || hasEnd))
        {
            // Refused rather than one of them winning: a caller who gave both meant something by each.
            throw new McpException("address names one item, and start and end a range: give address alone, or start and end");
        }
        if (one)
        {
            return (address!, null);
        }
        if (hasStart && hasEnd)
        {
            return (start!, end);
        }
        throw new McpException(hasStart || hasEnd
            ? $"a range to clear is start and end, both, and {(hasStart ? "end" : "start")} is left out: give it, or address alone for one item"
            : "nothing names what to clear: give address for the item at or around it, or start and end for a range");
    }

    private static string NothingToClear(AddressDescription at, string? end) =>
        string.IsNullOrWhiteSpace(end)
            ? $"Nothing is defined at {at.Address}: the bytes there are undefined already, and nothing was written."
            : $"No defined data starts from {at.Address} through {end}, and none holds {at.Address}: nothing was written.";

    /// <param name="At">The address the scope starts at, as the server read it.</param>
    /// <param name="Data">The data items to clear, each at its start.</param>
    /// <param name="Instructions">The instructions to clear, each at its start.</param>
    /// <param name="Following">
    /// The instructions the listing holds next after the last of <paramref name="Instructions"/>: one that sits in that
    /// one's delay slot goes with it.
    /// </param>
    internal sealed record Clearable(
        AddressDescription At, IReadOnlyList<DataItem> Data, IReadOnlyList<string> Instructions, IReadOnlyList<string> Following);

    /// <summary>
    /// What a clear from <paramref name="start"/> would take, with nothing written, and every refusal a clear has:
    /// refused here, the program is as it was.
    /// </summary>
    internal static async Task<Clearable> FindClearableAsync(
        GhidraClient client, string start, string? end, bool includeInstructions, CancellationToken ct)
    {
        var at = await client.DescribeAddressAsync(start, ct).ConfigureAwait(false);
        if (at.MemoryBlock is null)
        {
            throw new McpException($"{at.Address} is in no memory block, so nothing is defined there: memory_map lists the blocks.");
        }

        var data = new List<DataItem>();
        var instructions = new List<string>();
        IReadOnlyList<string> following = [];
        var startsBelow = at.CodeUnitStart is { } unitStart && unitStart != at.Address;
        // A range lists what starts in it, which leaves out the one unit that starts below its first address and holds it.
        if (at.CodeUnit == "data" && (end is null || startsBelow))
        {
            data.Add(await client.GetDataAtAsync(at.CodeUnitStart ?? at.Address, ct).ConfigureAwait(false));
        }
        else if (at.CodeUnit == "instruction" && (end is null || startsBelow))
        {
            instructions.Add(at.CodeUnitStart ?? at.Address);
        }

        if (end is not null)
        {
            for (var from = start; from is not null;)
            {
                var page = await client.ListDataItemsAsync(from, end, limit: ClearedAtMost + 1 - data.Count, ct: ct).ConfigureAwait(false);
                data.AddRange(page.Items);
                from = page.NextStart;
                if (data.Count > ClearedAtMost)
                {
                    throw TooMany("defined data items", start, end, data[ClearedAtMost].Address);
                }
            }
            // One instruction answers whether the range holds any; all of them are read only to be cleared.
            var listed = await client.ReadListingAsync(start, includeInstructions ? ClearedAtMost + 1 + SlotsWatched : 1, ct).ConfigureAwait(false);
            var inRange = await CountThroughAsync(client, listed.Instructions, end, ct).ConfigureAwait(false);
            instructions.AddRange(listed.Instructions.Take(inRange).Select(i => i.Address).Where(i => !instructions.Contains(i)));
            following = [.. listed.Instructions.Skip(inRange).Take(SlotsWatched).Select(i => i.Address)];
            if (instructions.Count > ClearedAtMost)
            {
                throw TooMany("instructions", start, end, instructions[ClearedAtMost]);
            }
        }

        if (instructions.Count > 0 && !includeInstructions)
        {
            var where = end is null ? $"{at.Address} is" : $"{start} through {end} holds";
            // The range's first address is in that instruction, so no end before it leaves a range.
            var narrower = end is null ? "" : at.CodeUnit == "instruction" ? "start the range past that code, or " : $"end the range before {instructions[0]}, or ";
            throw new McpException(
                $"{where} an instruction, at {instructions[0]}, and clear_data clears defined data only: nothing was cleared. To clear " +
                $"data alone, {narrower}name a data item's own address. includeInstructions: true clears the code too, which takes " +
                "it out of its function's listing; define_function or analyze decodes it again.");
        }
        if (instructions.Count > 0)
        {
            var lead = (await client.ReadListingAsync(instructions[0], end is null ? 1 + SlotsWatched : 1, ct).ConfigureAwait(false)).Instructions;
            // Ghidra's clear of a slot's instruction starts at the branch before it, which is below what the call named.
            if (lead.Count > 0 && InDelaySlot(lead[0]))
            {
                throw new McpException(
                    $"{instructions[0]} is in the delay slot of the branch before it, and Ghidra clears a branch and its slot " +
                    "together, so a clear from there would take the branch below it too: nothing was cleared. Start at the " +
                    "branch, which listing shows, and its slot goes with it.");
            }
            if (end is null)
            {
                following = [.. lead.Skip(1).Select(i => i.Address)];
            }
        }
        return new Clearable(at, data, instructions, following);
    }

    // The listing writes an instruction that sits in a delay slot with an underscore before its mnemonic, _nop for nop,
    // and that mark is all a listing row says of it.
    private static bool InDelaySlot(GhidraInstruction instruction) => instruction.Mnemonic.StartsWith('_');

    private static McpException TooMany(string what, string start, string end, string next) =>
        new(
            $"{start} through {end} holds more than {ClearedAtMost} {what}, and each is a write and a journal line: nothing was " +
            $"cleared. The one past the first {ClearedAtMost} starts at {next}: clear up to the address before it, then from {next}.");

    // How many of these instructions, in address order, start no later than end. Only the server orders two addresses,
    // a segment or a word offset among them, and a range it takes is one whose start is not past its end.
    private static async Task<int> CountThroughAsync(GhidraClient client, IReadOnlyList<GhidraInstruction> ordered, string end, CancellationToken ct)
    {
        int low = 0, high = ordered.Count;
        while (low < high)
        {
            var middle = (low + high) / 2;
            bool through;
            try
            {
                await client.ListDataItemsAsync(ordered[middle].Address, end, limit: 1, ct: ct).ConfigureAwait(false);
                through = true;
            }
            catch (GhidraException e) when (e is not GhidraServerDiedException)
            {
                through = false;
            }
            if (through)
            {
                low = middle + 1;
            }
            else
            {
                high = middle;
            }
        }
        return low;
    }
}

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

    // The type whose placing clears and defines nothing, which is how a clear is journaled and replayed (D-B2-4).
    private const string Undefined = "undefined";

    [McpServerTool(Name = "clear_data", ReadOnly = false, Destructive = true, Idempotent = true, OpenWorld = false)]
    [Description(
        "Clear defined data back to undefined bytes: the item at or around address, or with end every item that starts from " +
        "address through end and the one that holds address. Each goes whole, an array or a structure from inside it too, and " +
        "the reply names each with its type and length. For a type that analysis or an earlier set_type put on bytes that " +
        "are not that. It clears data only: an instruction at address, or anywhere from address through end, refuses the call " +
        "with nothing cleared, unless includeInstructions is true, which clears those instructions too and takes them out of " +
        "their function's listing. At most 1000 items and 1000 instructions a call; a range that holds more is refused with " +
        "where to split it. Journaled as one set_type line to undefined for each, which replay_markup clears again; needs a " +
        "writable program.")]
    public static async Task<object> ClearData(
        SessionManager sessions,
        MarkupJournal journal,
        [Description("The program_id to edit.")] string programId,
        [Description("The item to clear, by its start or any address inside it (hex); with end, where the range starts.")] string address,
        [Description("Where the range ends (hex), included. An item that starts in the range goes whole, past end too.")] string? end = null,
        [Description("Clear the instructions found there as well, instead of refusing the call.")] bool includeInstructions = false,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var s = lease.Session;
        RequireWritable(s);
        using var turn = await lease.TakeWriteTurnAsync(ct).ConfigureAwait(false);
        using var either = CancellationTokenSource.CreateLinkedTokenSource(ct, turn.Closing);
        var found = await FindClearableAsync(s.Client, address, string.IsNullOrWhiteSpace(end) ? null : end, includeInstructions, either.Token)
            .ConfigureAwait(false);

        // Data first, then code, each in address order: a line per unit, at the address the unit starts at, so that a
        // later line for that place replaces this one when the journal is folded.
        var cleared = new List<DataItem>();
        var instructionsCleared = 0;
        string? notice = null;
        foreach (var (start, item) in found.Data.Select(d => (d.Address, (DataItem?)d)).Concat(found.Instructions.Select(i => (i, (DataItem?)null))))
        {
            ct.ThrowIfCancellationRequested();
            var applied = await s.Client.ApplyDataTypeAsync(start, Undefined, turn.Closing).ConfigureAwait(false);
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
                () => journal.AppendSetTypeAsync(s.StoreKey, start, applied.ResolvedPath, applied.Displaced, applied.Replaced, Undefined), EditUnrecorded)
                .ConfigureAwait(false);
            if (notice is not null)
            {
                // What a clear took is in no other record, so nothing more is cleared without its line (D22).
                var left = found.Data.Count + found.Instructions.Count - cleared.Count - instructionsCleared;
                notice += left == 0 ? "" : $" Nothing more was cleared: {left} found from {address} stand as they were.";
                break;
            }
        }

        return new
        {
            cleared = cleared.Count,
            items = cleared.Take(ClearedNamedAtMost).Select(d => new { address = d.Address, type = d.DataType, length = d.Length }).ToList(),
            more_items = cleared.Count > ClearedNamedAtMost ? true : (bool?)null,
            instructions_cleared = includeInstructions ? instructionsCleared : (int?)null,
            first_instruction = instructionsCleared > 0 ? found.Instructions[0] : null,
            notice = notice ?? (cleared.Count + instructionsCleared == 0 ? NothingToClear(found.At, end) : null),
        };
    }

    private static string NothingToClear(AddressDescription at, string? end) =>
        string.IsNullOrWhiteSpace(end)
            ? $"Nothing is defined at {at.Address}: the bytes there are undefined already, and nothing was written."
            : $"No defined data starts from {at.Address} through {end}, and none holds {at.Address}: nothing was written.";

    internal sealed record Clearable(AddressDescription At, IReadOnlyList<DataItem> Data, IReadOnlyList<string> Instructions);

    /// <summary>
    /// What a clear from <paramref name="address"/> would take, with nothing written, and every refusal a clear has:
    /// refused here, the program is as it was.
    /// </summary>
    internal static async Task<Clearable> FindClearableAsync(
        GhidraClient client, string address, string? end, bool includeInstructions, CancellationToken ct)
    {
        var at = await client.DescribeAddressAsync(address, ct).ConfigureAwait(false);
        if (at.MemoryBlock is null)
        {
            throw new McpException($"{at.Address} is in no memory block, so nothing is defined there: memory_map lists the blocks.");
        }

        var data = new List<DataItem>();
        var instructions = new List<string>();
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
            for (var from = address; from is not null;)
            {
                var page = await client.ListDataItemsAsync(from, end, limit: ClearedAtMost + 1 - data.Count, ct: ct).ConfigureAwait(false);
                data.AddRange(page.Items);
                from = page.NextStart;
                if (data.Count > ClearedAtMost)
                {
                    throw TooMany("defined data items", address, end, data[ClearedAtMost].Address);
                }
            }
            // One instruction answers whether the range holds any; all of them are read only to be cleared.
            var listed = await client.ReadListingAsync(address, includeInstructions ? ClearedAtMost + 1 : 1, ct).ConfigureAwait(false);
            var inRange = await CountThroughAsync(client, listed.Instructions, end, ct).ConfigureAwait(false);
            instructions.AddRange(listed.Instructions.Take(inRange).Select(i => i.Address).Where(i => !instructions.Contains(i)));
            if (instructions.Count > ClearedAtMost)
            {
                throw TooMany("instructions", address, end, instructions[ClearedAtMost]);
            }
        }

        if (instructions.Count > 0 && !includeInstructions)
        {
            var where = end is null ? $"{at.Address} is" : $"{address} through {end} holds";
            var narrower = end is null ? "" : $"end the range before {instructions[0]}, or ";
            throw new McpException(
                $"{where} an instruction, at {instructions[0]}, and clear_data clears defined data only: nothing was cleared. To clear " +
                $"data alone, {narrower}name a data item's own address. includeInstructions: true clears the code too, which takes " +
                "it out of its function's listing; define_function or analyze decodes it again.");
        }
        return new Clearable(at, data, instructions);
    }

    private static McpException TooMany(string what, string address, string end, string next) =>
        new(
            $"{address} through {end} holds more than {ClearedAtMost} {what}, and each is a write and a journal line: nothing was " +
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

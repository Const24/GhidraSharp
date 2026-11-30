using System.ComponentModel;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

public sealed partial class NavigationTools
{
    private const int MostDecoded = 256;

    [McpServerTool(Name = "decode", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "Decode the bytes at an address into instructions, in address order, writing nothing to the program: code " +
        "analysis never reached, on a program opened read-only too, or the same bytes under another language. Each " +
        "row says in in_listing what the listing holds there: same, other_instruction, inside_instruction, data or " +
        "undefined. text reads as the listing writes it: an instruction in a branch's delay slot has a leading " +
        "underscore, _nop for nop, where the walk passed the branch or, under the program's language, where the " +
        "listing holds it in a slot; a slot whose branch the walk did not read is unmarked otherwise, under a " +
        "languageId other than the program's or where the listing holds no instruction there. Decoding goes on past a return or a jump, as bytes do, and stops after count instructions, at " +
        "bytes that encode no instruction (stop_reason undecodable), or where initialized memory or the bytes run " +
        "out (no_bytes); stopped_at is where, and is the address that reads on, a delay slot when count ended the walk " +
        "on its branch. Where the low bit of an address names " +
        "the instruction set (ARM Thumb), rows carry the even address and stopped_at keeps the bit, under languageId too. languageId " +
        "decodes under another language, with the bytes at the same offsets and the context a program imported under that language starts with; survey_program's " +
        "decoded_by_variants names the ones to try. context states values for fields of the context register that stand, for " +
        "this call, over the ones the program records or the language starts with: what the bytes read as in an instruction " +
        "set a context bit names, such as vle 1 under a PowerPC VLE language, before an import is made with that context.")]
    public static async Task<object> Decode(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("Where the first instruction starts (hex).")] string address,
        [Description("How many instructions at most, 1 to 256.")] int count = 16,
        [Description("A language id from list_languages to decode under instead of the program's own.")] string? languageId = null,
        [Description(
            "Context register values to decode under, as open_program's context states them: each a register, a value, and " +
            "start and end or neither for every address. A register the language has no field of fails the call and lists " +
            "the fields, and a value past the field's width fails it naming the width.")]
        IReadOnlyList<ContextEntry>? context = null,
        CancellationToken ct = default)
    {
        if (count is < 1 or > MostDecoded)
        {
            throw new McpException($"count is {count}; it takes 1 to {MostDecoded}");
        }
        var stated = ContextEntry.ToValues(context);
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var decoded = await lease.Session.Client.DecodeInstructionsAsync(
            address, count, string.IsNullOrWhiteSpace(languageId) ? null : languageId, stated, ct).ConfigureAwait(false);
        return new
        {
            language = decoded.LanguageId,
            instructions = decoded.Instructions.Select(i => new
            {
                address = i.Address,
                text = i.Representation,
                bytes_hex = Convert.ToHexString(i.Bytes),
                flow = i.Flow,
                in_listing = i.InListing,
            }).ToList(),
            stopped_at = decoded.StoppedAt.Length == 0 ? null : decoded.StoppedAt,
            stop_reason = decoded.StopReason,
        };
    }
}

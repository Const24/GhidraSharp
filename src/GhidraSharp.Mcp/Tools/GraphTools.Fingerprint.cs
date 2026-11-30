using System.ComponentModel;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

public sealed partial class GraphTools
{
    [McpServerTool(Name = "function_fingerprint", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "Two signatures of a function, for different questions. code_hash hashes the instructions of its " +
        "whole body, in address order, as Ghidra prints them by default: mnemonics and operands as " +
        "numbers, never as names, with what moves with the code masked: an operand Ghidra prints as an " +
        "address, which takes in branch and call targets, a value read relative to the program counter, " +
        "and a number of five or more hex digits alone in square brackets, which is how x86 prints an " +
        "absolute address (masked_operands counts those). A shorter number or a register beside it stays. " +
        "So the same code at " +
        "another address hashes equal. Equal means that text is the same; where a masked operand points " +
        "is not compared, so two functions reading different globals or branching differently can hash " +
        "equal. UNEQUAL MEANS NOTHING about whether it is the same function: a compiler can fold an address " +
        "into an immediate, and a processor can print a relative value as a plain number, which is not " +
        "masked. To carry an analysis to the same function in another release, compare the shape too: " +
        "instruction_count, callee_count, named_callees and size. Record both beside a finding.")]
    public static async Task<object> FunctionFingerprint(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("A function entry address, or any address inside it. One no function holds is refused with what is there.")] string address,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        return await FingerprintOf(lease.Session.Client, address, ct).ConfigureAwait(false);
    }

    internal static async Task<object> FingerprintOf(GhidraClient client, string address, CancellationToken ct)
    {
        var detail = await CodeTools.FunctionAtOrSayWhatIsThereAsync(client, address, includeCallers: false, ct).ConfigureAwait(false);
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

        var print = Fingerprint(self, instructions);
        return new
        {
            name = detail.Name,
            entry = detail.EntryPoint,
            size = detail.Size,
            instruction_count = print.InstructionCount,
            code_hash = print.CodeHash,
            masked_operands = print.MaskedOperands,
            callee_count = print.CalleeCount,
            named_callees = print.NamedCallees,
            note = FingerprintNote,
        };
    }

    [McpServerTool(Name = "function_fingerprints", ReadOnly = false, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "function_fingerprint for every function this program defines, in the order list_functions gives: a paged row " +
        "each, or with toFile all of them in one tab-separated file, whose path the reply gives with written_at, the time " +
        "in its name. For matching the " +
        "functions of two releases, which is left to the caller: compare code_hash first, and the shape where it " +
        "differs, as function_fingerprint says. A function with no instructions disassembled has no code_hash. One " +
        "listing read per function, so a whole large program takes minutes.")]
    public static async Task<object> FunctionFingerprints(
        SessionManager sessions,
        McpOptions options,
        [Description("The program_id to query.")] string programId,
        [Description("Row offset to start the page at.")] int offset = 0,
        [Description(Paginate.LimitDescription)] int limit = 100,
        [Description("Write every function's row to a file under the server's export folder and reply with its path, instead of a page. Each call writes a file of its own and replaces none; the exports of any program older than 7 days are deleted then.")] bool toFile = false,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var client = lease.Session.Client;
        return toFile
            ? await FingerprintsToFileAsync(client, ExportFiles.FolderFor(options, programId), ct).ConfigureAwait(false)
            : await FingerprintsOf(client, offset, limit, ct).ConfigureAwait(false);
    }

    internal static async Task<object> FingerprintsOf(GhidraClient client, int offset, int limit, CancellationToken ct)
    {
        var functions = await client.ListFunctionsAsync(includeCalls: true, ct).ConfigureAwait(false);
        var page = Paginate.Of(functions, offset, limit);
        var rows = new List<object>(page.Items.Count);
        foreach (var function in page.Items)
        {
            var print = Fingerprint(function, await client.GetInstructionsAsync(function.EntryPoint, 0, ct).ConfigureAwait(false));
            rows.Add(new
            {
                name = function.Name,
                entry = function.EntryPoint,
                size = function.Size,
                instruction_count = print.InstructionCount,
                code_hash = print.CodeHash,
                masked_operands = print.MaskedOperands,
                callee_count = print.CalleeCount,
                named_callees = print.NamedCallees,
            });
        }
        return new Page<object>(rows, page.Offset, page.Limit, page.Total, page.HasMore, page.NextOffset,
            page.Notice is null ? FingerprintNote : page.Notice + " " + FingerprintNote);
    }

    // The library's, which the batch extractor writes as <stem>.functions.tsv: one file format from either (D155).
    internal const string FingerprintsHeader = CodeFingerprint.TsvHeader;

    internal static async Task<object> FingerprintsToFileAsync(GhidraClient client, ExportFiles.Folder folder, CancellationToken ct)
    {
        var functions = await client.ListFunctionsAsync(includeCalls: true, ct).ConfigureAwait(false);
        var text = new System.Text.StringBuilder(FingerprintsHeader).Append('\n');
        var unhashed = 0;
        foreach (var function in functions)
        {
            var print = Fingerprint(function, await client.GetInstructionsAsync(function.EntryPoint, 0, ct).ConfigureAwait(false));
            unhashed += print.CodeHash is null ? 1 : 0;
            text.Append(print.TsvRow(function)).Append('\n');
        }
        var written = await folder.WriteAsync("fingerprints", [(".tsv", text.ToString())], ct).ConfigureAwait(false);
        return new
        {
            path = written.Paths[0],
            written_at = written.AtUtc,
            older_exports_removed = written.OlderRemoved,
            functions = functions.Count,
            without_code_hash = unhashed,
            columns = FingerprintsHeader.Split('\t'),
            // A space, which no Ghidra name holds: a C++ name has commas of its own.
            note = FingerprintNote + " named_callees is one field, the names joined by spaces, and empty for none.",
        };
    }

    private const string FingerprintNote =
        "equal code_hash = the same instruction text, after masking what moves with the code: branch "
        + "and call targets, other operands printed as addresses, and values relative to the program "
        + "counter. Where a masked operand points is not compared. UNEQUAL code_hash does not mean a "
        + "different function: a compiler can fold an address into an immediate, and a relative value "
        + "a processor prints as a plain number is not masked. Across releases compare "
        + "instruction_count + callee_count + named_callees too. The hash's version prefix "
        + "marks how it was computed — prefixes that differ were produced by different algorithms and "
        + "are not comparable at all.";

    // One function's two signatures, from its row of the list with calls and its instructions: the library's, which the
    // batch extractor writes too, so a hash from either is one measurement (D155).
    internal static CodeFingerprint Fingerprint(GhidraFunction self, IReadOnlyList<GhidraInstruction> instructions)
    {
        try
        {
            return CodeFingerprint.Of(self, instructions);
        }
        catch (GhidraServerTooOldException old)
        {
            throw new McpException(old.Message, old);
        }
    }

    internal static bool IsRealName(string name) => CodeFingerprint.IsRealName(name);
}

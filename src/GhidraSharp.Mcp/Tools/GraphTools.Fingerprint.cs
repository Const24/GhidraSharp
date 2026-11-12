using System.ComponentModel;
using System.Text.RegularExpressions;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

public sealed partial class GraphTools
{
    // Carried in the value itself so a fingerprint recorded beside a finding stays self-describing:
    // a rename or a change of masking rules produces different hashes for identical code, and without
    // this the two look like an ordinary mismatch instead of two incomparable measurements.
    // Bump whenever the masking or the hashed text changes.
    private const string CodeHashVersion = "v2:";

    [McpServerTool(Name = "function_fingerprint", ReadOnly = true)]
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

        // An older server sends no masked text, and every function of one length would hash alike.
        if (instructions.Any(i => string.IsNullOrEmpty(i.MaskedRepresentation)))
        {
            throw new McpException("the server gave instructions with no masked text: it is older than this client; update your server");
        }

        // Operands are masked, NOT dropped: on mnemonics alone, two functions differing only in a constant
        // (a key, an S-box pointer) hash the same. The engine masks what its operand pieces call an address
        // (D57), and this pattern the rest: LEA prints a bracketed plain number.
        var texts = instructions.Select(i => AbsoluteReferencePattern().Replace(i.MaskedRepresentation, "[ADDR]")).ToList();
        var hash = CodeHashVersion + Convert.ToHexStringLower(
            System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(string.Join('\n', texts))))[..16];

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
            masked_operands = texts.Sum(t => AddressMaskPattern().Count(t)),
            callee_count = callees.Count,
            named_callees = namedCallees,
            note = "equal code_hash = the same instruction text, after masking what moves with the code: branch "
                 + "and call targets, other operands printed as addresses, and values relative to the program "
                 + "counter. Where a masked operand points is not compared. UNEQUAL code_hash does not mean a "
                 + "different function: a compiler can fold an address into an immediate, and a relative value "
                 + "a processor prints as a plain number is not masked. Across releases compare "
                 + "instruction_count + callee_count + named_callees too. The hash's version prefix "
                 + "marks how it was computed — prefixes that differ were produced by different algorithms and "
                 + "are not comparable at all.",
        };
    }

    [GeneratedRegex(@"\[\s*(?:0x)?[0-9a-fA-F]{5,}\s*\]")]
    private static partial Regex AbsoluteReferencePattern();

    [GeneratedRegex(@"\bADDR\b")]
    private static partial Regex AddressMaskPattern();

    private static bool IsRealName(string name)
    {
        while (name.StartsWith("thunk_", StringComparison.Ordinal))
        {
            name = name["thunk_".Length..];
        }
        return !name.StartsWith("FUN_", StringComparison.Ordinal)
            && !name.StartsWith("LAB_", StringComparison.Ordinal)
            && !name.StartsWith("DAT_", StringComparison.Ordinal)
            && !name.StartsWith("SUB_", StringComparison.Ordinal);
    }
}

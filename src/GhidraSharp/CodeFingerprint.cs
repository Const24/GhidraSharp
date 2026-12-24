using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Const24.GhidraSharp;

/// <summary>
/// Two signatures of a function, for matching it in another release of its program. <see cref="CodeHash"/> says its
/// instruction text is the same once what moves with the code is masked; the shape (the two counts and the named
/// callees) is what to compare where the hash differs, since unequal hashes do not mean a different function: a
/// compiler can fold an address into an immediate, and a relative value printed as a plain number is not masked.
/// <see cref="InstructionBytesHash"/> is the stricter question, whether the bytes of those instructions are the same.
/// </summary>
/// <param name="InstructionCount">Instructions in the function's body.</param>
/// <param name="CodeHash">
/// The hash of the body's masked instruction text, behind the version of the algorithm that made it; hashes whose
/// versions differ are not comparable. <c>null</c> for a function with no instructions, which would share one hash.
/// </param>
/// <param name="InstructionBytesHash">
/// The hash of the bytes of the body's instructions, in address order, with nothing masked, behind
/// <see cref="InstructionBytesHashVersion"/>. Equal means the same instruction bytes: code that moved hashes equal
/// only where none of them encodes a distance that changed or an absolute address. Bytes of the body that are no
/// instruction, a literal pool among them, are not hashed. <c>null</c> for a function with no instructions.
/// </param>
/// <param name="MaskedOperands">How many operands <see cref="CodeHash"/> masks: where they point is not compared.</param>
/// <param name="CalleeCount">Functions it calls.</param>
/// <param name="NamedCallees">The callees whose names are not generated from an address, sorted.</param>
public sealed partial record CodeFingerprint(
    int InstructionCount, string? CodeHash, string? InstructionBytesHash, int MaskedOperands, int CalleeCount, IReadOnlyList<string> NamedCallees)
{
    /// <summary>
    /// What <see cref="CodeHash"/> starts with. Carried in the value so a fingerprint recorded beside a finding stays
    /// self-describing: a change of masking rules gives different hashes for identical code, and without this the two
    /// look like an ordinary mismatch. It changes whenever the masking or the hashed text does.
    /// </summary>
    public const string CodeHashVersion = "v2:";

    /// <summary>
    /// What <see cref="InstructionBytesHash"/> starts with, for the reason <see cref="CodeHashVersion"/> gives, and
    /// so that the two hashes of one function are not taken for each other. It changes whenever the hashed bytes do.
    /// </summary>
    public const string InstructionBytesHashVersion = "b1:";

    /// <summary>
    /// The fingerprint of one function, from its row of <see cref="GhidraClient.ListFunctionsAsync"/> with calls and
    /// its whole body as <see cref="GhidraClient.GetInstructionsAsync"/> gives it.
    /// </summary>
    /// <param name="function">The function, with <see cref="GhidraFunction.Calls"/> populated.</param>
    /// <param name="instructions">Every instruction of its body, in address order.</param>
    /// <exception cref="GhidraServerTooOldException">The instructions carry no masked text, so every function of one length would hash alike.</exception>
    public static CodeFingerprint Of(GhidraFunction function, IReadOnlyList<GhidraInstruction> instructions)
    {
        ArgumentNullException.ThrowIfNull(function);
        return Of(function.Calls ?? [], instructions);
    }

    /// <summary>
    /// The fingerprint of code no function holds, from the body <see cref="GhidraClient.GetFlowBodyAsync"/> follows
    /// from an address: the one a function made there by <see cref="GhidraClient.DefineFunctionAsync"/> has, but for
    /// code that only jumps away and that Ghidra takes for a stub, which the body follows through its jump where that call
    /// makes a thunk of it.
    /// </summary>
    /// <param name="body">The body, whole and not a function's.</param>
    /// <exception cref="ArgumentException">A function holds the address, so there is no body here, or the walk was cut: a hash of part of a body compares to nothing.</exception>
    /// <exception cref="GhidraServerTooOldException">The instructions carry no masked text.</exception>
    public static CodeFingerprint Of(FlowBody body)
    {
        ArgumentNullException.ThrowIfNull(body);
        if (body.HeldBy is not null)
        {
            throw new ArgumentException($"the function at {body.HeldBy} holds the address: fingerprint it from its row and its instructions", nameof(body));
        }
        if (body.Truncated)
        {
            throw new ArgumentException(
                $"the body from {body.Entry} was cut at {body.Instructions.Count} instructions with flow still to follow: a hash of part of a body compares to nothing",
                nameof(body));
        }
        return Of(body.Calls, body.Instructions);
    }

    private static CodeFingerprint Of(IReadOnlyList<string> callees, IReadOnlyList<GhidraInstruction> instructions)
    {
        ArgumentNullException.ThrowIfNull(instructions);
        if (instructions.Any(i => string.IsNullOrEmpty(i.MaskedRepresentation)))
        {
            throw new GhidraServerTooOldException(
                "the server gave instructions with no masked text: it is older than this client; " + GhidraServerTooOldException.Remedy);
        }

        // Operands are masked, NOT dropped: on mnemonics alone, two functions differing only in a constant
        // (a key, an S-box pointer) hash the same. The engine masks what its operand pieces call an address,
        // and this pattern the rest: x86 prints an absolute address as a bracketed plain number.
        var texts = instructions.Select(MaskedText).ToList();
        var hash = texts.Count == 0
            ? null
            : CodeHashVersion + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join('\n', texts))))[..16];

        // Each instruction's own bytes one after another: where one starts and another ends is not hashed, and
        // neither is what lies between two of them.
        string? bytesHash = null;
        if (texts.Count > 0)
        {
            using var bytes = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            foreach (var instruction in instructions)
            {
                bytes.AppendData(instruction.Bytes);
            }
            bytesHash = InstructionBytesHashVersion + Convert.ToHexStringLower(bytes.GetHashAndReset())[..16];
        }

        return new CodeFingerprint(
            texts.Count,
            hash,
            bytesHash,
            texts.Sum(t => AddressMaskPattern().Count(t)),
            callees.Count,
            [.. callees.Where(IsRealName).OrderBy(n => n, StringComparer.Ordinal)]);
    }

    /// <summary>
    /// The text of one instruction as <see cref="CodeHash"/> hashes it: a function's hash is the first 16 hex digits
    /// of the SHA-256 of these lines, joined by a line feed, in address order.
    /// </summary>
    /// <param name="instruction">An instruction of the listing.</param>
    public static string MaskedText(GhidraInstruction instruction)
    {
        ArgumentNullException.ThrowIfNull(instruction);
        return AbsoluteReferencePattern().Replace(instruction.MaskedRepresentation, "[ADDR]");
    }

    /// <summary>
    /// For each operand, whether <see cref="MaskedText"/> changes its text: the engine masked it, or a bracketed number
    /// the pattern takes lies in it or around it. The brackets can be what Ghidra prints between operands, as in
    /// <c>PC[0x80001234]</c>, so the match is placed by where each operand prints, not by its text alone.
    /// </summary>
    /// <exception cref="GhidraServerTooOldException">The operands and what prints before them do not make the instruction's text.</exception>
    internal static bool[] OperandsMasked(GhidraInstruction instruction)
    {
        var operands = instruction.Operands;
        var masked = new bool[operands.Count];
        if (operands.Count == 0)
        {
            return masked;
        }
        var text = new StringBuilder(instruction.Mnemonic).Append(' ');
        var maskedText = new StringBuilder(instruction.Mnemonic).Append(' ');
        var spans = new (int Start, int End)[operands.Count];
        for (var i = 0; i < operands.Count; i++)
        {
            var operand = operands[i];
            text.Append(operand.SeparatorBefore).Append(operand.Text);
            maskedText.Append(operand.SeparatorBefore);
            spans[i] = (maskedText.Length, maskedText.Length + operand.MaskedText.Length);
            maskedText.Append(operand.MaskedText);
            masked[i] = operand.MaskedText != operand.Text;
        }
        // What follows the last operand prints alike in both texts.
        var head = text.ToString();
        if (!instruction.Representation.StartsWith(head, StringComparison.Ordinal)
            || instruction.MaskedRepresentation != maskedText.Append(instruction.Representation, head.Length, instruction.Representation.Length - head.Length).ToString())
        {
            throw new GhidraServerTooOldException(
                $"the server's operands at {instruction.Address} do not make its text: it is older than this client; {GhidraServerTooOldException.Remedy}");
        }
        foreach (Match match in AbsoluteReferencePattern().Matches(instruction.MaskedRepresentation))
        {
            for (var i = 0; i < spans.Length; i++)
            {
                masked[i] |= spans[i].Start < match.Index + match.Length && match.Index < spans[i].End;
            }
        }
        return masked;
    }

    /// <summary>The columns of <see cref="TsvRow"/>, tab-separated.</summary>
    public const string TsvHeader =
        "entry\tname\tsize\tinstruction_count\tcode_hash\tinstruction_bytes_hash\tmasked_operands\tcallee_count\tnamed_callees";

    /// <summary>
    /// This fingerprint as a tab-separated row under <see cref="TsvHeader"/>. <c>code_hash</c> and
    /// <c>instruction_bytes_hash</c> are empty for a function with no instructions, and <c>named_callees</c> is one field, the names joined by spaces, which no Ghidra name
    /// holds: a C++ name has commas of its own.
    /// </summary>
    /// <param name="function">The function this is the fingerprint of.</param>
    public string TsvRow(GhidraFunction function)
    {
        ArgumentNullException.ThrowIfNull(function);
        return string.Join('\t',
            function.EntryPoint, Field(function.Name), function.Size, InstructionCount, CodeHash ?? "",
            InstructionBytesHash ?? "", MaskedOperands, CalleeCount, string.Join(' ', NamedCallees.Select(Field)));
    }

    // A tab or a line break in a name would split the row.
    private static string Field(string text) => string.Join(' ', text.Split(['\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries));

    /// <summary>
    /// Whether a name was given rather than generated from an address (<c>FUN_</c>, <c>LAB_</c>, <c>DAT_</c>,
    /// <c>SUB_</c>, behind any <c>thunk_</c>): only a given name survives into another release.
    /// </summary>
    /// <param name="name">A function's or a label's name.</param>
    public static bool IsRealName(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        while (name.StartsWith("thunk_", StringComparison.Ordinal))
        {
            name = name["thunk_".Length..];
        }
        return !name.StartsWith("FUN_", StringComparison.Ordinal)
            && !name.StartsWith("LAB_", StringComparison.Ordinal)
            && !name.StartsWith("DAT_", StringComparison.Ordinal)
            && !name.StartsWith("SUB_", StringComparison.Ordinal);
    }

    [GeneratedRegex(@"\[\s*(?:0x)?[0-9a-fA-F]{5,}\s*\]")]
    private static partial Regex AbsoluteReferencePattern();

    [GeneratedRegex(@"\bADDR\b")]
    private static partial Regex AddressMaskPattern();
}

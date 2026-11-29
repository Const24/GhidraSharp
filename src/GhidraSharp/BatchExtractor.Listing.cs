using System.Buffers;
using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace Const24.GhidraSharp;

public static partial class BatchExtractor
{
    /// <summary>
    /// The columns of <c>&lt;stem&gt;.listing.tsv</c>, a row for each instruction of each function, in the order
    /// <c>&lt;stem&gt;.functions.tsv</c> lists the functions and in address order within one. <c>function</c> is the
    /// function's entry, so an instruction two functions share has a row under each. <c>bytes</c> is lowercase hex.
    /// <c>operands</c> is the instruction's text after its mnemonic. <c>masked</c> is the whole text as a function's
    /// <c>code_hash</c> hashes it (<see cref="CodeFingerprint.MaskedText"/>). <c>operand_kinds</c> has one word for
    /// each operand, separated by spaces: <c>plain</c>, or these joined by <c>+</c>. <c>address</c> and
    /// <c>pc_relative</c> are the mask, on an operand exactly when <c>masked</c> changes its text: <c>pc_relative</c>
    /// where it names the program counter beside a number, and <c>address</c> where it prints an address or names no
    /// program counter, as a bracketed number of five or more hex digits does, so one that prints an address beside the
    /// program counter has both. <c>target</c> says analysis
    /// recorded a jump or a call from the operand, and is no mask: a register a call goes through has it.
    /// <c>operand_texts</c> is the text of each operand, a JSON array of strings in the order of the words. Both
    /// are empty for an instruction with no operands.
    /// </summary>
    public const string ListingHeader = "function\taddress\tbytes\tmnemonic\toperands\tmasked\toperand_kinds\toperand_texts";

    /// <summary>
    /// The columns of <c>&lt;stem&gt;.strings.tsv</c>, a row for each defined string, in address order. <c>charset</c> is
    /// Ghidra's name for it, and <c>length</c> the bytes the string takes in memory, with any terminator. In <c>text</c>
    /// a backslash is <c>\\</c>, a tab <c>\t</c>, a line feed <c>\n</c>, a carriage return <c>\r</c>, any other control
    /// character <c>\xNN</c>, and the two Unicode line separators <c>\u2028</c> and <c>\u2029</c>, so a row is one line
    /// to any reader. <c>xrefs</c> is the addresses that refer to the string, separated by spaces.
    /// </summary>
    public const string StringsHeader = "address\tcharset\tlength\ttext\txrefs";

    // One read of a function's instructions serves both files: the fingerprint is of the rows the listing has.
    private static async Task<(int Functions, int Instructions)> WriteFunctionsAndListingAsync(
        GhidraClient client,
        IReadOnlyList<GhidraFunction> funcs,
        string outDir,
        string stem,
        BatchExtractorOptions options,
        List<ExtractFailure> failures,
        CancellationToken ct)
    {
        await using var functions = options.Functions ? new ArtifactFile(Path.Combine(outDir, stem + ".functions.tsv")) : null;
        await using var listing = options.Listing ? new ArtifactFile(Path.Combine(outDir, stem + ".listing.tsv")) : null;
        functions?.WriteLine(CodeFingerprint.TsvHeader);
        listing?.WriteLine(ListingHeader);
        var instructionRows = 0;
        var operandsPrinted = false;
        var operandsDescribed = false;
        var line = new StringBuilder();
        foreach (var function in funcs)
        {
            IReadOnlyList<GhidraInstruction> instructions;
            // A function the server refuses to list fails alone; a transport failure (inner RpcException) is the
            // server's, and escapes to the pool, as does a server too old to mask, which would fail every function.
            try { instructions = await client.GetInstructionsAsync(function.EntryPoint, 0, ct).ConfigureAwait(false); }
            catch (GhidraException ex) when (ex is not GhidraServerTooOldException && ex.InnerException is not Grpc.Core.RpcException)
            {
                failures.Add(new ExtractFailure(ExtractFailureKind.Listing, function.EntryPoint, function.Name, ex.Message));
                instructions = [];
            }

            // Also with only the listing asked for: instructions with no masked text are an older server's.
            var print = CodeFingerprint.Of(function, instructions);
            functions?.WriteLine(print.TsvRow(function));
            if (listing is null)
            {
                continue;
            }
            foreach (var instruction in instructions)
            {
                var operands = OperandsOf(instruction);
                operandsPrinted |= operands.Length > 0;
                operandsDescribed |= instruction.Operands.Count > 0;
                var masked = CodeFingerprint.OperandsMasked(instruction);
                line.Clear()
                    .Append(function.EntryPoint).Append('\t')
                    .Append(instruction.Address).Append('\t')
                    .Append(Convert.ToHexStringLower(instruction.Bytes)).Append('\t')
                    .Append(instruction.Mnemonic).Append('\t')
                    .Append(OneLine(operands)).Append('\t')
                    .Append(OneLine(CodeFingerprint.MaskedText(instruction))).Append('\t')
                    .AppendJoin(' ', instruction.Operands.Select((operand, i) => KindOf(operand, masked[i]))).Append('\t')
                    .Append(OperandTexts(instruction.Operands));
                listing.WriteLine(line.ToString());
                instructionRows++;
            }
        }
        // An older server describes no operand, and each row would read as an instruction that has none.
        if (operandsPrinted && !operandsDescribed)
        {
            throw new GhidraServerTooOldException(
                "the server gave instructions and said nothing of their operands: it is older than this client; " + GhidraServerTooOldException.Remedy);
        }
        if (functions is not null)
        {
            await functions.CompleteAsync(ct).ConfigureAwait(false);
        }
        if (listing is not null)
        {
            await listing.CompleteAsync(ct).ConfigureAwait(false);
        }
        return (options.Functions ? funcs.Count : 0, instructionRows);
    }

    private static string OperandsOf(GhidraInstruction instruction) =>
        instruction.Mnemonic.Length > 0 && instruction.Representation.StartsWith(instruction.Mnemonic, StringComparison.Ordinal)
            ? instruction.Representation[instruction.Mnemonic.Length..].TrimStart()
            : instruction.Representation;

    // The mask words follow the mask, not the server's flags alone: the pattern of CodeFingerprint.MaskedText takes a
    // bracketed number the server leaves, and a reader masking by the words would otherwise hash apart.
    internal static string KindOf(ListedOperand operand, bool masked)
    {
        var kinds = new List<string>(3);
        if (masked && (operand.IsAddress || !operand.IsPcRelative))
        {
            kinds.Add("address");
        }
        if (masked && operand.IsPcRelative)
        {
            kinds.Add("pc_relative");
        }
        if (operand.IsFlowTarget)
        {
            kinds.Add("target");
        }
        return kinds.Count == 0 ? "plain" : string.Join('+', kinds);
    }

    // JSON, so the split is the reader's parser's: an operand's text holds commas and spaces, `sp!,{r4,lr}` is one.
    internal static string OperandTexts(IReadOnlyList<ListedOperand> operands)
    {
        if (operands.Count == 0)
        {
            return "";
        }
        var buffer = new ArrayBufferWriter<byte>();
        using (var json = new Utf8JsonWriter(buffer, new JsonWriterOptions { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
        {
            json.WriteStartArray();
            foreach (var operand in operands)
            {
                json.WriteStringValue(operand.Text);
            }
            json.WriteEndArray();
        }
        return Encoding.UTF8.GetString(buffer.WrittenSpan);
    }

    // Every defined string: the limit is the server's cap on one reply, and a cut file would read as a whole one.
    private static async Task<StringSearch> FindAllStringsAsync(GhidraClient client, CancellationToken ct)
    {
        var found = await client.FindStringsAsync(null, int.MaxValue, ct).ConfigureAwait(false);
        // Ghidra gives every defined datum a byte at least, so a length of 0 is a server that sends none.
        if (found.Matches.Any(s => s.Length == 0))
        {
            throw new GhidraServerTooOldException(
                "the server gave strings and said nothing of their charset or length: it is older than this client; " + GhidraServerTooOldException.Remedy);
        }
        return found;
    }

    private static async Task<int> WriteStringsAsync(StringSearch found, string outDir, string stem, CancellationToken ct)
    {
        await using var file = new ArtifactFile(Path.Combine(outDir, stem + ".strings.tsv"));
        file.WriteLine(StringsHeader);
        var line = new StringBuilder();
        foreach (var s in found.Matches)
        {
            line.Clear()
                .Append(s.Address).Append('\t')
                .Append(s.Charset).Append('\t')
                .Append(s.Length.ToString(CultureInfo.InvariantCulture)).Append('\t');
            AppendEscaped(line, s.Text);
            line.Append('\t').AppendJoin(' ', s.XrefFrom);
            file.WriteLine(line.ToString());
        }
        await file.CompleteAsync(ct).ConfigureAwait(false);
        return found.Matches.Count;
    }

    internal static void AppendEscaped(StringBuilder to, string text)
    {
        foreach (var c in text)
        {
            switch (c)
            {
                case '\\': to.Append(@"\\"); break;
                case '\t': to.Append(@"\t"); break;
                case '\n': to.Append(@"\n"); break;
                case '\r': to.Append(@"\r"); break;
                case '\u2028' or '\u2029': to.Append(CultureInfo.InvariantCulture, $@"\u{(int)c:x4}"); break;
                default:
                    if (char.IsControl(c))
                    {
                        to.Append(CultureInfo.InvariantCulture, $@"\x{(int)c:x2}");
                    }
                    else
                    {
                        to.Append(c);
                    }
                    break;
            }
        }
    }

    // A file written a row at a time, under a temporary name until it is whole, for the reason WriteArtifactAsync
    // gives: a listing can be too large to build in memory first.
    private sealed class ArtifactFile(string path) : IAsyncDisposable
    {
        private readonly StreamWriter _writer = new(path + ".partial", append: false, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false)) { NewLine = "\n" };
        private bool _complete;

        public void WriteLine(string line) => _writer.WriteLine(line);

        public async Task CompleteAsync(CancellationToken ct)
        {
            await _writer.FlushAsync(ct).ConfigureAwait(false);
            await _writer.DisposeAsync().ConfigureAwait(false);
            File.Move(path + ".partial", path, overwrite: true);
            _complete = true;
        }

        public async ValueTask DisposeAsync()
        {
            if (_complete)
            {
                return;
            }
            await _writer.DisposeAsync().ConfigureAwait(false);
            try { File.Delete(path + ".partial"); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* best effort */ }
        }
    }
}

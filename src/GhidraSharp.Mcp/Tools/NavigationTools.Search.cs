using System.ComponentModel;
using System.ComponentModel.DataAnnotations;
using System.Globalization;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

public sealed partial class NavigationTools
{
    private const string StringsScope =
        "only the searched_strings Ghidra defined as strings, so this does not prove the text is absent. Text it never " +
        "defined as one was not searched, in any block: blocks_without_strings names the loaded blocks holding no defined " +
        "string at all, and a block it leaves out can still hold such text beside its strings. find_bytes with text " +
        "searches the raw bytes of the loaded blocks. A block that is not loaded is not listed, because find_bytes " +
        "skips it. " + FormatTablesOutOfScope;

    private const string NoStringsScope =
        "nothing: Ghidra defined no string in this program, so this says nothing about the text. find_bytes with text " +
        "searches the raw bytes of the loaded blocks. " + FormatTablesOutOfScope;

    private const string FormatTablesOutOfScope =
        "Strings a file format keeps in tables of its own, as a PE image's resource strings, are outside this search " +
        "where Ghidra defined none over them; find_bytes with text and encoding utf-16le finds them in the raw bytes.";

    private const string BytesScope =
        "the blocks under searched and nothing else: a skipped block can still hold these bytes on the device or in the file";

    [McpServerTool(Name = "find_strings", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "Find defined strings whose text contains a substring (null = all), each with the addresses that " +
        "reference it in xref_from, and in xref_functions each function those addresses sit in, once, with its entry. " +
        "xrefs_outside_functions counts the addresses no function holds, and is left out when there are none. " +
        "Paginated by has_more and next_offset, with no total, because the search stops once it " +
        "knows there is more. Only what Ghidra defined as a string is searched, so finding nothing does not " +
        "mean the text is not in the program: text no loader or analysis defined as a string is not searched, in any " +
        "block, including one that holds defined strings, and find_bytes with text reaches it in the loaded blocks. " +
        "A PE image's resource strings are outside it where Ghidra defined none over them; find_bytes with text and " +
        "encoding utf-16le finds them. " +
        "An empty reply's absence says how many defined strings were read and which loaded blocks hold none, the first " +
        "that fit where a program has more, with blocks_without_strings_total then saying how many.")]
    public static async Task<object> FindStrings(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("Case-insensitive substring of the decoded text; null returns all.")] string? substring = null,
        [Description("Row offset to start the page at.")] int offset = 0,
        [Description(Paginate.LimitDescription)] int limit = Paginate.DefaultLimit,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        return await FindStringsOf(lease.Session.Client, substring, offset, limit, ct).ConfigureAwait(false);
    }

    internal static async Task<object> FindStringsOf(GhidraClient client, string? substring, int offset, int limit, CancellationToken ct)
    {
        offset = Math.Max(0, offset);
        // Every row carries its text and its full xref list, so an unclamped limit is the one call
        // that can put a whole program's string table into a context window.
        limit = limit <= 0 ? Paginate.DefaultLimit : Math.Min(limit, Paginate.MaxLimit);
        var end = (int)Math.Min((long)offset + limit, int.MaxValue);
        var found = await client.FindStringsAsync(substring, end, ct).ConfigureAwait(false);
        var page = found.Matches.Skip(offset).ToList();
        // Only a page with a reference pays for the function list (D101).
        var functions = page.Any(f => f.XrefFrom.Count > 0)
            ? FunctionIndex.Of(await client.ListFunctionsAsync(false, ct).ConfigureAwait(false))
            : null;
        var rows = page.Select(f =>
        {
            var holders = f.XrefFrom.Select(from => functions?.Containing(from)).ToList();
            var outside = holders.Count(h => h is null);
            return new
            {
                address = f.Address,
                text = f.Text,
                is_unicode = f.IsUnicode,
                xref_from = f.XrefFrom,
                // Beside xref_from rather than in it, so a reader of the address list finds it as it was. Each
                // function once: a string read twice in one function is one function to read.
                xref_functions = holders.OfType<GhidraFunction>()
                    .DistinctBy(h => h.EntryPoint)
                    .Select(h => new { name = h.Name, entry = h.EntryPoint })
                    .ToList(),
                xrefs_outside_functions = outside > 0 ? outside : (int?)null,
            };
        }).ToList();
        object Reply(object? absence) => new
        {
            strings = rows,
            offset,
            limit,
            // Say when the list was cut short: an agent that reads a capped result as the whole
            // answer concludes a string is absent from the binary.
            has_more = found.Truncated,
            next_offset = found.Truncated ? end : (int?)null,
            notice = rows.Count == 0 && found.Matches.Count > 0 ? "offset is past the end" : null,
            absence,
        };
        return Reply(found.Matches.Count == 0 ? StringsAbsence(found, Reply) : null);
    }

    // With no match the search read every defined string, so the count and the blocks are the whole program's (D102). A
    // program's blocks are as many as it has, so the list takes what the rest of the reply leaves under the ceiling (D252).
    private static object StringsAbsence(StringSearch found, Func<object, object> reply)
    {
        var blocks = Extents(found.BlocksWithoutStrings);
        object Absence(int kept) => new
        {
            scope = found.SearchedStrings == 0 ? NoStringsScope : StringsScope,
            searched_strings = found.SearchedStrings,
            blocks_without_strings = Listed(blocks, kept),
            blocks_without_strings_total = Total(blocks, kept),
        };
        return Absence(SizeCut.ListsFitting([blocks], SizeCut.ListsBeside(reply(Absence(0))))[0]);
    }

    private static object Extent(MemoryBlockExtent b) => new { name = b.Name, start = b.Start, size = b.Size };

    private static List<object> Extents(IReadOnlyList<MemoryBlockExtent> blocks) => [.. blocks.Select(Extent)];

    private static List<object> Listed(List<object> list, int kept) => kept < list.Count ? list.GetRange(0, kept) : list;

    // Beside a list the size cut, how many it holds, as pointers_total is beside define_pointed_functions' rows (D220).
    private static int? Total(List<object> list, int kept) => kept < list.Count ? list.Count : null;

    [McpServerTool(Name = "find_bytes", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "Search the program's memory for a byte pattern: hex, with ?? for any byte and ? for any nibble, as in " +
        "'DE AD ?? 4?'; or for text, written in an encoding with no terminator, which finds it whether or not " +
        "Ghidra defined it as a string. Give pattern or text. " +
        "Each match says its block and the function holding it, in address order; in_function false means no " +
        "function's body holds it, so it has no function or function_entry. bytes_hex is what memory holds there, " +
        "given where the pattern leaves a bit open, a wildcard or a letter in either case, so its value is read off the match. alignment keeps the matches that start at a multiple of it; 0, the default, is the natural alignment of " +
        "what is searched for, which for bytes is any address. searched says " +
        "which blocks were walked and how many bytes, and which were not: an uninitialized block holds no bytes, a " +
        "block that is not loaded lies outside the running program's address space, and a mapped block is a view " +
        "of bytes another block holds, so an address in one is never a match. Finding nothing " +
        "means only that the pattern is not in what searched covers. A match can run across two adjacent blocks. " +
        "Starts that overlap are each a match: a fill of one byte matches a pattern of that byte at every address, a row " +
        "each, and limit counts them. runs gives match starts that follow one another, each one alignment after the last, " +
        "as one match: address is the first, run_count how many, run_last the last, bytes_hex the first's, and limit " +
        "counts runs, so a fill is one row however long it is. " +
        "Paginated by next_start: pass it as start, and it is null when no match is left. " + PageCut)]
    public static async Task<object> FindBytes(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("The bytes to find, hex, with ?? for any byte and ? for any nibble.")] string? pattern = null,
        [Description("Text to find as the bytes encoding writes for it, instead of pattern.")] string? text = null,
        [Description("How text is written, named as read_string takes it: " + TextEncodings.Spellings + "; ascii when " +
            "omitted. ascii refuses a character outside it."),
            TextEncodings.Listed]
        string? encoding = null,
        [Description("Match the ASCII letters of text in either case; other characters match exactly.")] bool ignoreCase = false,
        [Description("Where to start, hex; omit for the lowest address.")] string? start = null,
        [Description("The last address a match may start at, hex; omit for the highest address.")] string? end = null,
        [Description("A match starts only at an address whose byte offset is a multiple of this, so 4 finds a 32-bit " +
            "word only where one starts; 0, the default, is the natural alignment of what is searched for: for bytes, " +
            "any address.")] int alignment = 0,
        [Description(Paginate.LimitDescription)] int limit = Paginate.DefaultLimit,
        [Description(RunsDescription)] bool runs = false,
        CancellationToken ct = default)
    {
        var (bytes, mask) = Searched(pattern, text, encoding, ignoreCase);
        if (alignment < 0)
        {
            throw new McpException($"alignment is 0 or more, and for bytes 0 and 1 are any address; got {alignment}");
        }
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        return await FindBytesOf(lease.Session.Client, bytes, mask, start, end, limit, alignment, runs, ct).ConfigureAwait(false);
    }

    private const string PageCut =
        "A page also ends where its size would pass what a host shows whole, before limit: next_start is then the " +
        "first match left off, and searched says what the walk read, which reaches past it. searched lists each list's " +
        "first blocks as far as the reply's size allows, the skipped lists before blocks, with <list>_total beside a list " +
        "cut short; bytes counts every block walked.";

    private const string RunsDescription =
        "true gives matches that follow one another, each one alignment after the last, as one match with run_count and " +
        "run_last, and limit then counts runs.";

    internal static async Task<object> FindBytesOf(
        GhidraClient client, byte[] bytes, byte[] mask, string? start, string? end, int limit, int alignment, bool runs,
        CancellationToken ct)
    {
        limit = limit <= 0 ? Paginate.DefaultLimit : Math.Min(limit, Paginate.MaxLimit);
        var found = await client.FindBytesAsync(bytes, mask, start, end, limit, alignment, runs, ct).ConfigureAwait(false);
        var open = mask.Any(b => b != 0xFF);
        var rows = found.Matches.Select(m => new
        {
            address = m.Address,
            block = m.Block,
            // Said, because the transport drops a null: a match outside every function would otherwise read like
            // one whose function was left out.
            in_function = m.FunctionEntry is not null,
            function = m.FunctionName,
            function_entry = m.FunctionEntry,
            // Only where the pattern left something open: elsewhere it repeats the pattern, a thousand times a page.
            bytes_hex = open ? Convert.ToHexString(m.Bytes) : null,
            run_count = runs ? m.RunCount : (long?)null,
            run_last = runs ? m.RunLast : null,
        }).ToList();
        var kept = MatchesFitting(rows);
        object Reply(object searched) => new
        {
            matches = rows.Take(kept).ToList(),
            limit,
            next_start = kept < rows.Count ? found.Matches[kept].Address : found.NextStart,
            searched,
            absence = found.Matches.Count == 0 ? new { scope = BytesScope } : null,
        };
        return Reply(SearchedLists(found.SearchedBytes, found.SearchedBlocks, found.SkippedUninitialized, found.SkippedNotLoaded, found.SkippedMapped, Reply));
    }

    // A page of a thousand matches is past what a host shows whole (D131), so it ends where its size does, as a walk's
    // page does. A row is one start, or one run, so the first left off is where the next page starts, and the walk the
    // server made, which searched counts, reaches past it (D242).
    private static int MatchesFitting<T>(List<T> rows)
    {
        var budget = SizeCut.RowsChars;
        return SizeCut.Fitting(rows, ref budget);
    }

    // The blocks a search walked and skipped, each list in the server's order, which is address order. A program's blocks
    // are as many as it has, so beside the rows, which keep their room, the lists take what the rows leave under the
    // ceiling (D252): the skipped lists first, since finding nothing says nothing of them, and the walked list last, whose
    // bytes stays counted whole.
    private static object SearchedLists(
        ulong bytes, IReadOnlyList<MemoryBlockExtent> walked, IReadOnlyList<MemoryBlockExtent> uninitialized,
        IReadOnlyList<MemoryBlockExtent> notLoaded, IReadOnlyList<MemoryBlockExtent> mapped, Func<object, object> reply)
    {
        List<object>[] lists = [Extents(uninitialized), Extents(notLoaded), Extents(mapped), Extents(walked)];
        object Lists(int[] kept) => new
        {
            bytes,
            blocks = Listed(lists[3], kept[3]),
            blocks_total = Total(lists[3], kept[3]),
            skipped_uninitialized = Listed(lists[0], kept[0]),
            skipped_uninitialized_total = Total(lists[0], kept[0]),
            skipped_not_loaded = Listed(lists[1], kept[1]),
            skipped_not_loaded_total = Total(lists[1], kept[1]),
            skipped_mapped = Listed(lists[2], kept[2]),
            skipped_mapped_total = Total(lists[2], kept[2]),
        };
        return Lists(SizeCut.ListsFitting(lists, SizeCut.ListsBeside(reply(Lists([0, 0, 0, 0])))));
    }

    [McpServerTool(Name = "find_values", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "Search the program's memory for numbers in a range: each place whose size bytes, read as an unsigned integer " +
        "in the program's byte order, lie from min to max, as one constant does or every pointer into a region. The " +
        "bytes are read whatever the listing holds on them, so a value in a literal pool, in data, or in code no analysis " +
        "decoded is found alike, and code_unit says what holds each match: instruction, data or undefined, with " +
        "code_unit_start where that unit starts. A value is found as the bytes store it. An immediate an instruction " +
        "packs into some of its bits is no value in bytes and is not found; one the code sign-extends from a shorter word " +
        "is stored at that size, so ffff8000 loaded from a 16-bit word is found as 0x8000 with size 2; and one the code " +
        "computes from a base and a displacement is in no bytes. A match starts at a multiple of alignment; 0, the " +
        "default, is the natural alignment of what is searched " +
        "for, which for a value is size, and 1 finds a value at any address. Each match says its block, and in_function " +
        "says whether a function's body holds it. A body is the function's instructions: a literal pool lies between or " +
        "after them, in no body, so a pool word is in_function false, and it is found through its references. On a " +
        "match that data or an undefined byte holds, xref_from lists the addresses that refer to it, up to 32, and " +
        "xref_functions each function those sit in, once, with its entry; xrefs_outside_functions counts the ones no " +
        "function holds and xrefs_total says how many there are when more than are listed. Both lists are empty until " +
        "analyze has made the references, which decoding alone (define_function) does not on every processor, SuperH " +
        "among them, and a match inside an instruction has neither. runs gives matches that follow one another, each one alignment after the last, as one match: address, " +
        "value and the rest are the first's, run_count is how many and run_last the last, and limit counts runs, so a " +
        "table of pointers into the range is one row. searched says what was walked, as " +
        "find_bytes does. Paginated by next_start: pass it as start, and it is null when no match is left. " + PageCut + " For one value, " +
        "shorter_forms names each shorter word a load would widen to it, as the min and size to search with; this search " +
        "did not read them, and one can also match inside a match listed here.")]
    public static async Task<object> FindValues(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("The lowest value to find, hex, such as 0x2000; digits without 0x are read as hex too.")] string min,
        [Description("The highest value to find, hex; omit to find min alone.")] string? max = null,
        [Description("Bytes in a value: 1, 2, 4 or 8."), AllowedValues(1, 2, 4, 8)] int size = 4,
        [Description("A match starts only at an address whose byte offset is a multiple of this; 0, the default, is the " +
            "natural alignment of what is searched for: for a value, size. 1 is any address.")]
        int alignment = 0,
        [Description("Where to start, hex; omit for the lowest address.")] string? start = null,
        [Description("The last address a match may start at, hex; omit for the highest address.")] string? end = null,
        [Description(Paginate.LimitDescription)] int limit = Paginate.DefaultLimit,
        [Description(RunsDescription)] bool runs = false,
        CancellationToken ct = default)
    {
        var low = HexValue(min, nameof(min));
        var high = max is null ? low : HexValue(max, nameof(max));
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        return await FindValuesOf(lease.Session.Client, low, high, size, alignment, start, end, limit, runs, ct).ConfigureAwait(false);
    }

    private const string StoredForm =
        "a value is found only as the bytes store it: one the code sign-extends or zero-extends from a shorter word is " +
        "stored at that size, and one it computes from a base and a displacement is in no bytes";

    // The shorter words a load would widen to the value: its low bytes, where the bytes above them are the sign's.
    internal static IReadOnlyList<object> ShorterForms(ulong value, int size)
    {
        var forms = new List<object>();
        for (var shorter = size / 2; shorter >= 1; shorter /= 2)
        {
            var bits = 8 * shorter;
            var low = value & ((1UL << bits) - 1);
            var above = size == 8 ? value >> bits : (value & ((1UL << (8 * size)) - 1)) >> bits;
            var allOnes = (1UL << (8 * (size - shorter))) - 1;
            var negative = (low >> (bits - 1)) == 1;
            // Zero-extended, the word reads back as the value whatever its top bit; sign-extended, only with the sign's bytes above.
            if (above == 0 || (negative && above == allOnes))
            {
                forms.Add(new { min = "0x" + low.ToString("x" + (2 * shorter).ToString(CultureInfo.InvariantCulture), CultureInfo.InvariantCulture), size = shorter });
            }
        }
        return forms;
    }

    internal static async Task<object> FindValuesOf(
        GhidraClient client, ulong min, ulong max, int size, int alignment, string? start, string? end, int limit, bool runs,
        CancellationToken ct)
    {
        limit = limit <= 0 ? Paginate.DefaultLimit : Math.Min(limit, Paginate.MaxLimit);
        var found = await client.FindValuesAsync(min, max, size, alignment, start, end, limit, runs, ct).ConfigureAwait(false);
        var digits = "x" + (size * 2).ToString(CultureInfo.InvariantCulture);
        var rows = found.Matches.Select(m => new
        {
            address = m.Address,
            value = "0x" + m.Value.ToString(digits, CultureInfo.InvariantCulture),
            block = m.Block,
            in_function = m.FunctionEntry is not null,
            function = m.FunctionName,
            function_entry = m.FunctionEntry,
            code_unit = m.CodeUnit,
            code_unit_start = m.CodeUnitStart,
            run_count = runs ? m.RunCount : (long?)null,
            run_last = runs ? m.RunLast : null,
            // Said as empty on what a pool can be, so "nothing refers to it yet" does not read like a field left out.
            xref_from = m.CodeUnit == "instruction" ? null : m.Referrers.Select(r => r.FromAddress).ToList(),
            xref_functions = m.CodeUnit == "instruction"
                ? null
                : m.Referrers.Where(r => r.FunctionEntry is not null)
                    .DistinctBy(r => r.FunctionEntry)
                    .Select(r => new { name = r.FunctionName, entry = r.FunctionEntry })
                    .ToList(),
            xrefs_outside_functions = m.Referrers.Count(r => r.FunctionEntry is null) is > 0 and var outside ? outside : (int?)null,
            xrefs_total = m.ReferrerCount > m.Referrers.Count ? m.ReferrerCount : (int?)null,
        }).ToList();
        var kept = MatchesFitting(rows);
        object Reply(object searched) => new
        {
            matches = rows.Take(kept).ToList(),
            limit,
            next_start = kept < rows.Count ? found.Matches[kept].Address : found.NextStart,
            searched,
            // With matches too: a value stored whole here can be a shorter word elsewhere. A range gets none, one whose two
            // ends share their upper bytes included, though a shorter range widens to that one (D268).
            shorter_forms = min == max && ShorterForms(min, size) is { Count: > 0 } forms ? forms : null,
            absence = found.Matches.Count == 0 ? new { scope = BytesScope, stored_form = StoredForm } : null,
        };
        return Reply(SearchedLists(found.SearchedBytes, found.SearchedBlocks, found.SkippedUninitialized, found.SkippedNotLoaded, found.SkippedMapped, Reply));
    }

    // Hex as the rest of the tools write it, with or without 0x; a decimal spelling would read as hex and find another number.
    internal static ulong HexValue(string text, string name)
    {
        var digits = text.Trim();
        if (digits.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            digits = digits[2..];
        }
        return digits.Length > 0
            && ulong.TryParse(digits, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var value)
            ? value
            : throw new McpException($"{name} '{text}' is not a hex number of at most 16 digits");
    }

    // Refused rather than one of them quietly ignored: an encoding beside a hex pattern reads as if it changed the bytes (D103).
    internal static (byte[] Pattern, byte[] Mask) Searched(string? pattern, string? text, string? encoding, bool ignoreCase)
    {
        if (text is null)
        {
            if (pattern is null)
            {
                throw new McpException("give pattern, as hex, or text");
            }
            if (encoding is not null || ignoreCase)
            {
                throw new McpException("encoding and ignoreCase apply to text; a hex pattern is the bytes themselves");
            }
            return BytePattern.Parse(pattern);
        }
        if (pattern is not null)
        {
            throw new McpException("give pattern or text, not both");
        }
        return BytePattern.FromText(text, encoding ?? TextEncodings.Ascii, ignoreCase);
    }
}

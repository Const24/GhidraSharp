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
        "skips it. " + ResourcesWayOn;

    private const string NoStringsScope =
        "nothing: Ghidra defined no string in this program, so this says nothing about the text. find_bytes with text " +
        "searches the raw bytes of the loaded blocks. " + ResourcesWayOn;

    private const string ResourcesWayOn =
        "On a PE image, resources gives the strings of its string tables by id, read from the resource directory.";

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
        "On a PE image, resources gives the strings of its string tables by id. " +
        "An empty reply's absence says how many defined strings were read and which loaded blocks hold none.")]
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
        return new
        {
            strings = rows,
            offset,
            limit,
            // Say when the list was cut short: an agent that reads a capped result as the whole
            // answer concludes a string is absent from the binary.
            has_more = found.Truncated,
            next_offset = found.Truncated ? end : (int?)null,
            notice = rows.Count == 0 && found.Matches.Count > 0 ? "offset is past the end" : null,
            absence = found.Matches.Count == 0 ? StringsAbsence(found) : null,
        };
    }

    // With no match the search read every defined string, so the count and the blocks are the whole program's (D102).
    private static object StringsAbsence(StringSearch found) => new
    {
        scope = found.SearchedStrings == 0 ? NoStringsScope : StringsScope,
        searched_strings = found.SearchedStrings,
        blocks_without_strings = found.BlocksWithoutStrings.Select(Extent).ToList(),
    };

    private static object Extent(MemoryBlockExtent b) => new { name = b.Name, start = b.Start, size = b.Size };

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
        "Paginated by next_start: pass it as start, and it is null when no match is left.")]
    public static async Task<object> FindBytes(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("The bytes to find, hex, with ?? for any byte and ? for any nibble.")] string? pattern = null,
        [Description("Text to find as the bytes encoding writes for it, instead of pattern.")] string? text = null,
        [Description("How text is written, named as read_string takes it: " + TextEncodings.Spellings + "; ascii when " +
            "omitted. ascii refuses a character outside it."),
            AllowedValues(TextEncodings.Ascii, TextEncodings.Utf8, TextEncodings.Utf16Le, TextEncodings.Utf16Be)]
        string? encoding = null,
        [Description("Match the ASCII letters of text in either case; other characters match exactly.")] bool ignoreCase = false,
        [Description("Where to start, hex; omit for the lowest address.")] string? start = null,
        [Description("The last address a match may start at, hex; omit for the highest address.")] string? end = null,
        [Description("A match starts only at an address whose byte offset is a multiple of this, so 4 finds a 32-bit " +
            "word only where one starts; 0, the default, is the natural alignment of what is searched for: for bytes, " +
            "any address.")] int alignment = 0,
        [Description(Paginate.LimitDescription)] int limit = Paginate.DefaultLimit,
        CancellationToken ct = default)
    {
        var (bytes, mask) = Searched(pattern, text, encoding, ignoreCase);
        if (alignment < 0)
        {
            throw new McpException($"alignment is 0 or more, and for bytes 0 and 1 are any address; got {alignment}");
        }
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        return await FindBytesOf(lease.Session.Client, bytes, mask, start, end, limit, alignment, ct).ConfigureAwait(false);
    }

    internal static async Task<object> FindBytesOf(
        GhidraClient client, byte[] bytes, byte[] mask, string? start, string? end, int limit, int alignment, CancellationToken ct)
    {
        limit = limit <= 0 ? Paginate.DefaultLimit : Math.Min(limit, Paginate.MaxLimit);
        var found = await client.FindBytesAsync(bytes, mask, start, end, limit, alignment, ct).ConfigureAwait(false);
        var open = mask.Any(b => b != 0xFF);
        return new
        {
            matches = found.Matches.Select(m => new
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
            }).ToList(),
            limit,
            next_start = found.NextStart,
            searched = new
            {
                bytes = found.SearchedBytes,
                blocks = found.SearchedBlocks.Select(Extent).ToList(),
                skipped_uninitialized = found.SkippedUninitialized.Select(Extent).ToList(),
                skipped_not_loaded = found.SkippedNotLoaded.Select(Extent).ToList(),
                skipped_mapped = found.SkippedMapped.Select(Extent).ToList(),
            },
            absence = found.Matches.Count == 0 ? new { scope = BytesScope } : null,
        };
    }

    [McpServerTool(Name = "find_values", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "Search the program's memory for numbers in a range: each place whose size bytes, read as an unsigned integer " +
        "in the program's byte order, lie from min to max, as one constant does or every pointer into a region. The " +
        "bytes are read whatever the listing holds on them, so a value in a literal pool, in data, or in code no analysis " +
        "decoded is found alike, and code_unit says what holds each match: instruction, data or undefined, with " +
        "code_unit_start where that unit starts. An immediate an instruction packs into some of its bits is no value in " +
        "bytes and is not found. A match starts at a multiple of alignment; 0, the default, is the natural alignment of what is searched " +
        "for, which for a value is size, and 1 finds a value at any address. Each match says its block and the function holding it, and searched says what was walked, as " +
        "find_bytes does. Paginated by next_start: pass it as start, and it is null when no match is left.")]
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
        CancellationToken ct = default)
    {
        var low = HexValue(min, nameof(min));
        var high = max is null ? low : HexValue(max, nameof(max));
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        return await FindValuesOf(lease.Session.Client, low, high, size, alignment, start, end, limit, ct).ConfigureAwait(false);
    }

    internal static async Task<object> FindValuesOf(
        GhidraClient client, ulong min, ulong max, int size, int alignment, string? start, string? end, int limit,
        CancellationToken ct)
    {
        limit = limit <= 0 ? Paginate.DefaultLimit : Math.Min(limit, Paginate.MaxLimit);
        var found = await client.FindValuesAsync(min, max, size, alignment, start, end, limit, ct).ConfigureAwait(false);
        var digits = "x" + (size * 2).ToString(CultureInfo.InvariantCulture);
        return new
        {
            matches = found.Matches.Select(m => new
            {
                address = m.Address,
                value = "0x" + m.Value.ToString(digits, CultureInfo.InvariantCulture),
                block = m.Block,
                in_function = m.FunctionEntry is not null,
                function = m.FunctionName,
                function_entry = m.FunctionEntry,
                code_unit = m.CodeUnit,
                code_unit_start = m.CodeUnitStart,
            }).ToList(),
            limit,
            next_start = found.NextStart,
            searched = new
            {
                bytes = found.SearchedBytes,
                blocks = found.SearchedBlocks.Select(Extent).ToList(),
                skipped_uninitialized = found.SkippedUninitialized.Select(Extent).ToList(),
                skipped_not_loaded = found.SkippedNotLoaded.Select(Extent).ToList(),
                skipped_mapped = found.SkippedMapped.Select(Extent).ToList(),
            },
            absence = found.Matches.Count == 0 ? new { scope = BytesScope } : null,
        };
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

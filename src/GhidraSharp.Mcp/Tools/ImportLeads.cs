using System.Globalization;

namespace Const24.GhidraSharp.Mcp.Tools;

/// <summary>
/// What an import's reply adds where the listing alone reads two ways: what the head of a defaulted entry holds, and, for
/// an import that decoded nothing, whether its language decodes anything elsewhere in the image (D-B1-5). Both are leads,
/// read off bytes with no listing behind them.
/// </summary>
internal static class ImportLeads
{
    /// <summary>How many address-size words at a defaulted entry are read as addresses.</summary>
    internal const int HeadWords = 8;

    /// <summary>How many places an import that decoded nothing is sampled at.</summary>
    internal const int SamplePlaces = 16;

    /// <summary>How many instructions in a row a sampled place has to start to count.</summary>
    internal const int RunLength = 8;

    // A place is fill when this many bytes there are one value.
    private const int FillWindow = 16;

    // Every place is a multiple of this from its block's start: where a fixed-width instruction of two or four bytes can begin.
    private const ulong PlaceAlignment = 4;

    /// <summary>
    /// Of the words read at a defaulted entry, how many hold an address inside the image outside those words, and how many
    /// values those are.
    /// </summary>
    internal sealed record HeadPointers(int Words, int IntoImage, int Values);

    /// <summary>The sample of an import that decoded nothing: the places tried, those that were fill, and those that start a run.</summary>
    internal sealed record DecodeSample(int Places, int UniformFill, int StartingARun, string? First);

    private readonly record struct Range(ulong Start, ulong End)
    {
        public ulong Length => End - Start + 1;
    }

    /// <summary>
    /// How many of the first <see cref="HeadWords"/> address-size words at <paramref name="entry"/> point into the image's
    /// own bytes outside those words, in the byte order and address size <paramref name="language"/> names. A word that points
    /// among the words read is not counted: a table's targets lie outside it, and zeros or small numbers at an image placed
    /// at 0 point there. <c>null</c> where the language id gives no whole number of bytes, or the image or the entry has no
    /// plain address to compare.
    /// </summary>
    internal static async Task<HeadPointers?> HeadPointersAsync(GhidraClient client, string? language, string entry, CancellationToken ct)
    {
        var parts = (language ?? "").Split(':');
        if (parts.Length < 3
            || parts[1] is not ("LE" or "BE")
            || !int.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out var bits)
            || bits is < 16 or > 64
            || bits % 8 != 0
            || !ulong.TryParse(
                entry.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? entry[2..] : entry,
                NumberStyles.HexNumber,
                CultureInfo.InvariantCulture,
                out var at))
        {
            return null;
        }
        var image = await ImageAsync(client, ct).ConfigureAwait(false);
        if (image.Count == 0)
        {
            return null;
        }
        var size = bits / 8;
        var head = await client.ReadBytesAsync(entry, HeadWords * size, ct).ConfigureAwait(false);
        var words = head.Length / size;
        var past = at + (ulong)(words * size);
        var into = new List<ulong>(words);
        for (var w = 0; w < words; w++)
        {
            ulong value = 0;
            for (var b = 0; b < size; b++)
            {
                value = (value << 8) | head[(w * size) + (parts[1] == "BE" ? b : size - 1 - b)];
            }
            if ((value < at || value >= past) && image.Any(r => value >= r.Start && value <= r.End))
            {
                into.Add(value);
            }
        }
        return new HeadPointers(words, into.Count, into.Distinct().Count());
    }

    /// <summary>
    /// Decodes at up to <see cref="SamplePlaces"/> places spread evenly over the image's own bytes, under the program's
    /// language, and counts those that start <see cref="RunLength"/> instructions in a row. A place whose bytes are one
    /// value is fill and is not decoded: a dense encoding decodes fill too. Nothing is written to the listing.
    /// </summary>
    internal static async Task<DecodeSample?> DecodeSampleAsync(GhidraClient client, CancellationToken ct)
    {
        var image = await ImageAsync(client, ct).ConfigureAwait(false);
        var total = image.Aggregate(0UL, (sum, r) => sum + r.Length);
        if (total == 0)
        {
            return null;
        }
        var places = new SortedSet<ulong>();
        for (var i = 0; i < SamplePlaces; i++)
        {
            // The middle of each of the equal parts, so the head, which the entry already tried, is not one of them.
            var offset = (ulong)(((2 * (UInt128)i) + 1) * total / (2 * SamplePlaces));
            foreach (var range in image)
            {
                if (offset < range.Length)
                {
                    places.Add(range.Start + (offset - (offset % PlaceAlignment)));
                    break;
                }
                offset -= range.Length;
            }
        }
        var (fill, runs, first) = (0, 0, (string?)null);
        foreach (var place in places)
        {
            var address = "0x" + place.ToString("x", CultureInfo.InvariantCulture);
            var bytes = await client.ReadBytesAsync(address, FillWindow, ct).ConfigureAwait(false);
            if (bytes.Length == 0 || bytes.All(b => b == bytes[0]))
            {
                fill++;
                continue;
            }
            var decoding = await client.DecodeInstructionsAsync(address, RunLength, null, ct).ConfigureAwait(false);
            if (decoding.Instructions.Count >= RunLength)
            {
                runs++;
                first ??= decoding.Instructions[0].Address;
            }
        }
        return new DecodeSample(places.Count, fill, runs, first);
    }

    /// <summary>The sample as a reply gives it, with what its counts point at.</summary>
    internal static object Reply(DecodeSample sample, string? language) => new
    {
        places = sample.Places,
        uniform_fill = sample.UniformFill,
        starting_a_run = sample.StartingARun,
        run_length = RunLength,
        first = sample.First,
        note = Note(sample, language),
    };

    // What the sample points at. Never more than a lead: data decodes under a dense encoding, and code can sit between places.
    private static string Note(DecodeSample sample, string? language)
    {
        language ??= "the program's language";
        var tried = sample.Places - sample.UniformFill;
        return tried == 0
            ? "every place sampled was fill, one byte value repeated, so the sample says nothing of the language or the entry"
            : sample.StartingARun > 0
                ? $"{sample.StartingARun} of the {tried} places tried start {RunLength} instructions in a row under " +
                  $"{language}, the first at {sample.First}: code of this language is likely elsewhere in the image, so the " +
                  "entry is what to change (entryPoint, or seedFile). A lead and no more: data decodes too, and decode " +
                  "shows what stands at a place."
                : $"none of the {tried} places tried starts {RunLength} instructions in a row under {language}: " +
                  "doubt the language first, and list_languages names the others. A base does not cause this: bytes decode " +
                  "the same at any base. A lead and no more: code can sit between the places sampled.";
    }

    // The bytes the file brought, by address: no overlay, no block the processor's definition added, nothing unloaded. An
    // address with a space's name or a byte within a word has no plain number to compare or add to, and such a block is left out.
    private static async Task<IReadOnlyList<Range>> ImageAsync(GhidraClient client, CancellationToken ct)
    {
        var ranges = new List<Range>();
        foreach (var block in await client.ListMemoryBlocksAsync(ct).ConfigureAwait(false))
        {
            if (block is { FileBacked: true, Loaded: true, Initialized: true, Overlay: false }
                && ulong.TryParse(block.Start, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var start)
                && ulong.TryParse(block.End, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var end)
                && end >= start
                && end - start < ulong.MaxValue)
            {
                ranges.Add(new Range(start, end));
            }
        }
        return ranges;
    }
}

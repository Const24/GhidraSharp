using System.Text.Json.Serialization;

namespace Const24.GhidraSharp.Mcp.Payload;

/// <summary>A page of a larger list, carrying the cursor to fetch the next.</summary>
/// <typeparam name="T">The row type.</typeparam>
public sealed record Page<T>(
    [property: JsonPropertyName("items")] IReadOnlyList<T> Items,
    [property: JsonPropertyName("offset")] int Offset,
    [property: JsonPropertyName("limit")] int Limit,
    [property: JsonPropertyName("total")] int Total,
    [property: JsonPropertyName("has_more")] bool HasMore,
    [property: JsonPropertyName("next_offset")] int? NextOffset,
    [property: JsonPropertyName("notice")] string? Notice)
{
    /// <summary>Why the read behind this page ended, on a tool whose read can end more than one way.</summary>
    [JsonPropertyName("stopped_by")]
    public string? StoppedBy { get; init; }

    /// <summary>What an empty page can and cannot say, on a tool where empty alone misleads.</summary>
    [JsonPropertyName("absence")]
    public object? Absence { get; init; }

    /// <summary>On a page of rows a filter kept, how many rows there are with no filter; <see cref="Total"/> counts the kept ones.</summary>
    [JsonPropertyName("unfiltered_total")]
    public int? UnfilteredTotal { get; init; }

    /// <summary>On a read from an address no row starts at, where the first row is.</summary>
    [JsonPropertyName("first_row_at")]
    public string? FirstRowAt { get; init; }

    /// <summary>How many bytes lie between the address the read was asked for and <see cref="FirstRowAt"/>.</summary>
    [JsonPropertyName("skipped_bytes")]
    public ulong? SkippedBytes { get; init; }
}

/// <summary>In-band pagination for list results — MCP has no <c>tools/call</c> pagination of its own.</summary>
public static class Paginate
{
    /// <summary>Default page size when the caller gives none.</summary>
    public const int DefaultLimit = 100;

    /// <summary>Ceiling on one page. It loses nothing: a shorter page carries the offset of the next (D31).</summary>
    public const int MaxLimit = 1000;

    /// <summary>What a <c>limit</c> parameter tells the caller. A const, because an attribute carries it.</summary>
    public const string LimitDescription =
        "Maximum rows to return, at most 1000; a page cut short says where the next one starts.";

    /// <summary>Slice <paramref name="all"/> at <paramref name="offset"/>/<paramref name="limit"/> (both clamped).</summary>
    public static Page<T> Of<T>(IReadOnlyList<T> all, int offset, int limit)
    {
        ArgumentNullException.ThrowIfNull(all);
        offset = Math.Max(0, offset);
        limit = limit <= 0 ? DefaultLimit : Math.Min(limit, MaxLimit);

        var total = all.Count;
        if (offset >= total)
        {
            return new Page<T>([], offset, limit, total, false, null, total > 0 ? "offset is past the end" : null);
        }

        var end = Math.Min(offset + limit, total);
        var items = new List<T>(end - offset);
        for (var i = offset; i < end; i++)
        {
            items.Add(all[i]);
        }
        var hasMore = end < total;
        return new Page<T>(items, offset, limit, total, hasMore, hasMore ? end : null, null);
    }
}

/// <summary>A capped slice of a large text (a decompiled function, a listing), cut at a line boundary.</summary>
public sealed record TextBlock(
    [property: JsonPropertyName("text")] string Text,
    [property: JsonPropertyName("truncated")] bool Truncated,
    [property: JsonPropertyName("returned_chars")] int ReturnedChars,
    [property: JsonPropertyName("total_chars")] int TotalChars,
    [property: JsonPropertyName("next_offset")] int? NextOffset);

/// <summary>
/// Caps large text results. Counts CHARACTERS (tokens aren't computable server-side) and truncates
/// only at a line boundary from the end — never mid-statement, which is what destroys a decompiled
/// function. A truncated block carries the offset to continue from.
/// </summary>
public static class Truncate
{
    /// <summary>Soft budget per text result, about 10k tokens, which leaves room under <see cref="HostCeilingChars"/> (D131).</summary>
    public const int SoftCapChars = 40_000;

    /// <summary>
    /// The longest tool result Claude Code shows whole, measured on 2.1.314 (D131): past it the host keeps the result in a
    /// file and shows its first 2 KB, and further on refuses it as too many tokens.
    /// </summary>
    public const int HostCeilingChars = 50_000;

    /// <summary>Return the text from <paramref name="offset"/>, capped at <paramref name="softCap"/> chars, cut at the last newline.</summary>
    public static TextBlock Text(string? text, int offset = 0, int softCap = SoftCapChars)
    {
        text ??= "";
        offset = Math.Max(0, offset);
        var total = text.Length;
        if (offset >= total)
        {
            return new TextBlock("", false, 0, total, null);
        }

        var remaining = total - offset;
        if (remaining <= softCap)
        {
            var tail = text[offset..];
            return new TextBlock(tail, false, tail.Length, total, null);
        }

        var window = text.Substring(offset, softCap);
        var lastNewline = window.LastIndexOf('\n');
        var cut = lastNewline > 0 ? lastNewline + 1 : window.Length; // include the newline; hard-cut if none
        // The wire writes each half of a split surrogate pair as U+FFFD, so the character would be lost to the walk.
        if (cut == window.Length && cut > 1 && char.IsHighSurrogate(window[cut - 1]))
        {
            cut--;
        }
        var chunk = window[..cut];
        return new TextBlock(chunk, true, chunk.Length, total, offset + chunk.Length);
    }
}

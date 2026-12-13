using System.ComponentModel;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Mcp.Session;

/// <summary>One range of an import's memory plan, as a caller states it and as the store keeps it.</summary>
/// <param name="Name">What the range is called in the memory map.</param>
/// <param name="Start">Where it starts, hex.</param>
/// <param name="Size">How many bytes it has, hex.</param>
/// <param name="Permissions">Some of r, w and x, in that order. Stated every time, since read-only changes what decompiled code says.</param>
/// <param name="FileOffset">Where its bytes are in the file, hex: a check on a range the image already covers, the source on an unmapped one.</param>
/// <param name="Volatile">Whether the bytes change without the program writing them, as a peripheral register's do.</param>
public sealed record MemoryPlanEntry(
    [property: JsonPropertyName("name"), Description("What the range is called in the memory map.")] string Name,
    [property: JsonPropertyName("start"), Description("Where it starts, hex.")] string Start,
    [property: JsonPropertyName("size"), Description("How many bytes it has, hex.")] string Size,
    [property: JsonPropertyName("permissions"), Description("Some of r, w and x, in that order.")] string Permissions,
    [property: JsonPropertyName("fileOffset"), Description("Where its bytes are in the file, hex; omit for a window with no bytes.")] string? FileOffset = null,
    [property: JsonPropertyName("volatile"), Description("true where the bytes change without the program writing them, as a peripheral register's do; omit otherwise.")] bool? Volatile = null)
{
    private static readonly JsonSerializerOptions Line = new()
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    internal MemoryRange ToRange() => new()
    {
        Name = Name,
        Start = Start,
        Size = Hex(Size, "size"),
        Permissions = Permissions.Trim(),
        FileOffset = FileOffset is null ? null : Hex(FileOffset, "fileOffset"),
        Volatile = Volatile == true,
    };

    private ulong Hex(string text, string field)
    {
        var digits = AddressForm.Normalize(text);
        return digits is not null && ulong.TryParse(digits, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var number)
            ? number
            : throw new McpException($"memoryPlan entry '{Name}': {field} '{text}' is not a hex number");
    }

    // One text per plan, whatever order and spelling it was stated in, so that the same plan compares equal.
    internal static string? Canonical(IReadOnlyList<MemoryPlanEntry>? plan)
    {
        if (plan is null or { Count: 0 })
        {
            return null;
        }
        var ordered = plan
            .Select(e => e with
            {
                Name = e.Name.Trim(),
                Start = AddressForm.Normalize(e.Start) ?? "",
                Size = AddressForm.Normalize(e.Size) ?? "",
                Permissions = e.Permissions.Trim().ToLowerInvariant(),
                FileOffset = AddressForm.Normalize(e.FileOffset),
                // Absent when unset or false, so a plan stated before the field existed keeps its text and its key.
                Volatile = e.Volatile == true ? true : null,
            })
            .OrderBy(e => e.Start.Length)
            .ThenBy(e => e.Start, StringComparer.Ordinal);
        return JsonSerializer.Serialize(ordered, Line);
    }

    // A plan given back in a reply. The record's names are the ones open_program takes, and a reply spells fileOffset as
    // file_offset (D55).
    internal static IReadOnlyList<object>? Reply(IReadOnlyList<MemoryPlanEntry>? plan) =>
        plan?.Select(e => e.Reply()).ToList();

    private object Reply() => new
    {
        name = Name,
        start = Start,
        size = Size,
        permissions = Permissions,
        file_offset = FileOffset,
        @volatile = Volatile == true ? (bool?)true : null,
    };

    internal static IReadOnlyList<MemoryPlanEntry>? ParseCanonical(string? text) =>
        string.IsNullOrWhiteSpace(text) ? null : JsonSerializer.Deserialize<List<MemoryPlanEntry>>(text, Line);

    // Sorted by name for the same reason as the plan.
    internal static string? CanonicalAnalyzers(IReadOnlyDictionary<string, bool>? options) =>
        options is null or { Count: 0 }
            ? null
            : JsonSerializer.Serialize(new SortedDictionary<string, bool>(options.ToDictionary(), StringComparer.Ordinal), Line);

    internal static IReadOnlyDictionary<string, bool>? ParseCanonicalAnalyzers(string? text) =>
        string.IsNullOrWhiteSpace(text) ? null : JsonSerializer.Deserialize<Dictionary<string, bool>>(text, Line);
}

using System.Text.Json.Serialization;

namespace Const24.GhidraSharp.Mcp.Payload;

/// <summary>One instruction of a <c>listing</c> page.</summary>
public sealed record ListingRow
{
    [JsonPropertyName("address")]
    public required string Address { get; init; }

    [JsonPropertyName("mnemonic")]
    public required string Mnemonic { get; init; }

    [JsonPropertyName("text")]
    public required string Text { get; init; }

    [JsonPropertyName("bytes_hex")]
    public required string BytesHex { get; init; }

    [JsonPropertyName("length")]
    public required int Length { get; init; }

    /// <summary>
    /// Each place in the stack frame its operands refer to, with the local or parameter <c>function</c> gives that holds it.
    /// Left out of a row that refers to none, as most do, so a long listing does not carry it on every row.
    /// </summary>
    [JsonPropertyName("stack_variables")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<ListingRowStackVariable>? StackVariables { get; init; }
}

/// <summary>A place in the stack frame a <c>listing</c> row refers to.</summary>
public sealed record ListingRowStackVariable
{
    /// <summary>The reference's own offset from the stack pointer at entry, as signed hex: <c>-0x44</c>.</summary>
    [JsonPropertyName("frame_offset")]
    public required string FrameOffset { get; init; }

    /// <summary>The variable holding the place, left out with <see cref="Storage"/> where none does.</summary>
    [JsonPropertyName("name")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Name { get; init; }

    [JsonPropertyName("storage")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Storage { get; init; }
}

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
    /// The stack variables its operands refer to, by the names <c>function</c> gives its locals and parameters.
    /// Left out of a row that refers to none, as most do, so a long listing does not carry it on every row.
    /// </summary>
    [JsonPropertyName("stack_variables")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<string>? StackVariables { get; init; }
}

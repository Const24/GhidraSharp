using System.ComponentModel;
using System.Text.Json;
using System.Text.Json.Serialization;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Mcp.Session;

/// <summary>One value of the context an import or a decode is told, as a caller states it and as the store keeps it.</summary>
/// <param name="Register">The field of the language's context register, spelled as the language spells it.</param>
/// <param name="Value">
/// The field's value. Wider than the wire's unsigned 64 bits, so that a value below zero or past them reaches the refusal
/// that names the entry, where a narrower type fails in the deserializer before any code here runs. The deserializer
/// still refuses, naming the JSON path and no entry, a number written with a fraction or an exponent, <c>1.0</c> or
/// <c>1e3</c>, and one past a signed 128-bit value, 2^127 and above.
/// </param>
/// <param name="Start">Where the value starts to hold, hex, or <c>null</c> with <paramref name="End"/> for everywhere.</param>
/// <param name="End">The last address it holds at, hex.</param>
public sealed record ContextEntry(
    [property: JsonPropertyName("register"), Description("A field of the language's context register, in the language's own spelling and case, such as vle or TMode.")] string Register,
    [property: JsonPropertyName("value"), Description("The field's value, a whole number from 0 that fits the field's width, written in digits: 1000, not 1e3 or 1000.0.")] Int128 Value,
    [property: JsonPropertyName("start"), Description("Where the value starts to hold, hex; omit with end for everywhere the program has memory.")] string? Start = null,
    [property: JsonPropertyName("end"), Description("The last address the value holds at, hex.")] string? End = null)
{
    private static readonly JsonSerializerOptions Line = new()
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    internal ContextValue ToValue()
    {
        if (string.IsNullOrWhiteSpace(Register))
        {
            throw new McpException("a context entry needs a register");
        }
        // The wire's value is unsigned, and a negative one sent as it is would be refused as a huge one.
        if (Value < 0)
        {
            throw new McpException($"context entry '{Register.Trim()}': value {Value} is below zero; a field's value is unsigned");
        }
        if (Value > ulong.MaxValue)
        {
            throw new McpException($"context entry '{Register.Trim()}': value {Value} is past 64 bits, and no field of a context register is that wide");
        }
        return new ContextValue
        {
            Register = Register.Trim(),
            Value = (ulong)Value,
            Start = AddressForm.Normalize(Start),
            End = AddressForm.Normalize(End),
        };
    }

    internal static IReadOnlyList<ContextValue> ToValues(IReadOnlyList<ContextEntry>? context) =>
        context?.Select(entry => entry.ToValue()).ToList() ?? [];

    // One text per context, whatever order and spelling it was stated in, so that the same context compares equal. The
    // register keeps its case: an import takes a field in the language's own spelling only, and refuses another case.
    internal static string? Canonical(IReadOnlyList<ContextEntry>? context)
    {
        if (context is null or { Count: 0 })
        {
            return null;
        }
        var ordered = context
            .Select(e => e with { Register = e.Register.Trim(), Start = AddressForm.Normalize(e.Start), End = AddressForm.Normalize(e.End) })
            .OrderBy(e => e.Register, StringComparer.Ordinal)
            .ThenBy(e => e.Start?.Length ?? 0)
            .ThenBy(e => e.Start, StringComparer.Ordinal);
        return JsonSerializer.Serialize(ordered, Line);
    }

    internal static IReadOnlyList<ContextEntry>? ParseCanonical(string? text) =>
        string.IsNullOrWhiteSpace(text) ? null : JsonSerializer.Deserialize<List<ContextEntry>>(text, Line);

    // A context given back in a reply, in the names a call takes it in, each value as the import took it.
    internal static IReadOnlyList<object>? Reply(IReadOnlyList<ContextEntry>? context) =>
        context is null or { Count: 0 }
            ? null
            : [.. context.Select(e => (object)new { register = e.Register, value = (ulong)e.Value, start = e.Start, end = e.End })];
}

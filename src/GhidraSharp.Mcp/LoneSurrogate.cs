using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp;

/// <summary>
/// Finds the text of a tool call that holds half of a surrogate pair. JSON's grammar takes such an escape and no string
/// holds it, so the SDK's reading of the call throws ahead of every call filter, and the host answers "An error occurred."
/// (D269).
/// </summary>
internal static class LoneSurrogate
{
    /// <summary>
    /// Where the first half stands: the option or the entry's field, as <c>text</c> or <c>args[1]</c>, or null where its own
    /// name is what holds it; the entry it is in, as <c>fields[1]</c>, or null; the character of the text; and the half.
    /// </summary>
    internal sealed record Place(string? Option, string? Entry, int At, char Half);

    private const string Key = "Const24.GhidraSharp.Mcp.LoneSurrogate";

    /// <summary>The place <see cref="LeaveReadable"/> found in this call, for the call filter that refuses it.</summary>
    public static Place? FoundIn(MessageContext context) => context.Items.TryGetValue(Key, out var found) ? (Place)found! : null;

    /// <summary>
    /// Leaves an empty text for each at fault, so that the call can be read and refused as any other, and the first place
    /// among the message's items. A call that can be written out is not looked into and goes on as it came: a look indexes
    /// the names, and an option given twice, which binds its last value, cannot be indexed.
    /// </summary>
    public static McpMessageHandler LeaveReadable(McpMessageHandler next) =>
        (context, ct) =>
        {
            if (context.JsonRpcMessage is JsonRpcRequest { Method: RequestMethods.ToolsCall, Params: JsonObject call }
                && !CanBeWritten(call) && ArgumentsOf(call) is { } arguments)
            {
                Place? first = null;
                if (!Cleared(arguments, null, ref first))
                {
                    call["arguments"] = new JsonObject();
                }
                if (first is not null)
                {
                    context.Items[Key] = first;
                }
            }
            return next(context, ct);
        };

    private static bool CanBeWritten(JsonNode node)
    {
        try
        {
            using var nowhere = new Utf8JsonWriter(Stream.Null);
            node.WriteTo(nowhere);
            return true;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    // None where the call's own fields cannot be listed, as below: such a call goes on to fail as it came.
    private static JsonObject? ArgumentsOf(JsonObject call)
    {
        try
        {
            return call["arguments"] as JsonObject;
        }
        catch (Exception unlisted) when (unlisted is InvalidOperationException or ArgumentException)
        {
            return null;
        }
    }

    // False where a name in the entry holds the half: the node lists no field of it then, so the whole entry has to go.
    private static bool Cleared(JsonObject entry, string? path, ref Place? first)
    {
        List<KeyValuePair<string, JsonNode?>> fields;
        try
        {
            fields = [.. entry];
        }
        catch (InvalidOperationException)
        {
            first ??= new Place(null, path, 0, default);
            return false;
        }
        catch (ArgumentException)
        {
            // A name given twice, which the node lists no better: the entry stays as it came.
            return true;
        }
        foreach (var (name, value) in fields)
        {
            if (Replacement(value, name, path, ref first) is { } instead)
            {
                entry[name] = instead;
            }
        }
        return true;
    }

    // What stands in for the value where it is itself at fault; what is at fault inside it is replaced there.
    private static JsonNode? Replacement(JsonNode? value, string option, string? entry, ref Place? first)
    {
        switch (value)
        {
            case JsonValue text when text.TryGetValue<JsonElement>(out var read) && read.ValueKind == JsonValueKind.String:
                if (HalfIn(read.GetRawText()) is not var (at, half))
                {
                    return null;
                }
                first ??= new Place(option, entry, at, half);
                return JsonValue.Create("");
            case JsonArray list:
                for (var i = 0; i < list.Count; i++)
                {
                    if (Replacement(list[i], string.Create(CultureInfo.InvariantCulture, $"{option}[{i}]"), entry, ref first) is { } instead)
                    {
                        list[i] = instead;
                    }
                }
                return null;
            case JsonObject inner:
                return Cleared(inner, entry is null ? option : $"{entry}.{option}", ref first) ? null : new JsonObject();
            default:
                return null;
        }
    }

    // The text as its JSON spells it, quotes included, read an escape at a time: each is one UTF-16 unit, and only a
    // \u escape can be half of a pair.
    private static (int At, char Half)? HalfIn(string json)
    {
        char? open = null;
        var at = 0;
        for (var i = 1; i < json.Length - 1; at++)
        {
            var unit = json[i];
            if (unit != '\\')
            {
                i++;
            }
            else if (json[i + 1] == 'u')
            {
                unit = (char)ushort.Parse(json.AsSpan(i + 2, 4), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
                i += 6;
            }
            else
            {
                i += 2;
            }

            if (open is { } high)
            {
                if (!char.IsLowSurrogate(unit))
                {
                    return (at - 1, high);
                }
                open = null;
            }
            else if (char.IsLowSurrogate(unit))
            {
                return (at, unit);
            }
            else if (char.IsHighSurrogate(unit))
            {
                open = unit;
            }
        }
        return open is { } last ? (at - 1, last) : null;
    }
}

using System.Text.Json;
using System.Text.Json.Nodes;
using ModelContextProtocol;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp;

/// <summary>Holds a call to the options its tool advertises, and says so in the schema (D38).</summary>
internal static class ToolOptions
{
    // The SDK binds an argument by its exact name and drops the rest, so `details: "full"` looked like a
    // success and answered a question nobody asked.
    public static McpRequestHandler<CallToolRequestParams, CallToolResult> RefuseUnknownNames(
        McpRequestHandler<CallToolRequestParams, CallToolResult> next) =>
        (context, ct) =>
        {
            if (context.MatchedPrimitive is McpServerTool { ProtocolTool: var tool }
                && context.Params?.Arguments is { Count: > 0 } given)
            {
                var arguments = TakeOlderSpellings(tool.Name, given);
                context.Params.Arguments = arguments;
                var known = KnownNames(tool);
                var unknown = arguments.Keys.Where(name => !known.Contains(name, StringComparer.Ordinal)).ToList();
                if (unknown.Count > 0)
                {
                    var takes = known.Count > 0 ? $"it takes {string.Join(", ", known)}" : "it takes none";
                    throw new McpException(
                        $"'{tool.Name}' has no option {string.Join(", ", unknown.Select(name => $"'{name}'"))}; {takes}");
                }
                var properties = tool.InputSchema.GetProperty("properties");
                foreach (var (name, value) in arguments)
                {
                    if (UnknownField(value, properties.GetProperty(name), name) is { } field)
                    {
                        throw new McpException(
                            $"'{tool.Name}' has no option '{field.Name}' in {field.Path}; it takes {string.Join(", ", field.Known)} there");
                    }
                }
            }
            return next(context, ct);
        };

    // 0.7.0 published these names, and a published spelling keeps binding on the tool that had it (D223). Each is taken
    // as the option the parameter rule names that place by, which the schema lists alone (D228).
    private static readonly Dictionary<(string Tool, string Option), string> OlderSpellings = new()
    {
        [("decompile", "nameOrAddress")] = "address",
        [("function", "nameOrAddress")] = "address",
        [("rename", "addressOrCurrentName")] = "address",
    };

    private static Dictionary<string, JsonElement> TakeOlderSpellings(string tool, IDictionary<string, JsonElement> given)
    {
        var arguments = new Dictionary<string, JsonElement>(given, StringComparer.Ordinal);
        foreach (var (name, value) in given)
        {
            if (OlderSpellings.TryGetValue((tool, name), out var takenAs))
            {
                // Refused rather than one of them winning: a caller who gave both meant something by each.
                if (given.ContainsKey(takenAs))
                {
                    throw new McpException($"'{tool}' takes '{takenAs}', and '{name}' is 0.7.0's name for it: give one of them");
                }
                arguments.Remove(name);
                arguments[takenAs] = value;
            }
        }
        return arguments;
    }

    // An entry of an option drops a field it does not have, as the tool drops an option: an entry of memoryPlan stated with
    // file_offset, as a reply spells the field (D55), left an unmapped range with no bytes. Unlike an option, an entry binds its
    // fields in any case (the SDK's web defaults), so the check in front of it matches in any case too (D38's reason, one down).
    private static (string Path, string Name, List<string> Known)? UnknownField(JsonElement value, JsonElement schema, string path)
    {
        if (value.ValueKind == JsonValueKind.Array && schema.TryGetProperty("items", out var items))
        {
            return value.EnumerateArray()
                .Select((entry, i) => UnknownField(entry, items, $"{path}[{i}]"))
                .FirstOrDefault(field => field is not null);
        }
        if (value.ValueKind != JsonValueKind.Object || !schema.TryGetProperty("properties", out var properties))
        {
            return null;
        }
        foreach (var field in value.EnumerateObject())
        {
            var match = properties.EnumerateObject()
                .Where(property => string.Equals(property.Name, field.Name, StringComparison.OrdinalIgnoreCase))
                .Select(property => (JsonElement?)property.Value)
                .FirstOrDefault();
            if (match is not { } fieldSchema)
            {
                return (path, field.Name, [.. properties.EnumerateObject().Select(p => p.Name)]);
            }
            if (UnknownField(field.Value, fieldSchema, $"{path}.{field.Name}") is { } inside)
            {
                return inside;
            }
        }
        return null;
    }

    // A filter on the list, because no WithTools overload takes schema options.
    public static McpRequestHandler<ListToolsRequestParams, ListToolsResult> AdvertiseClosedSchemas(
        McpRequestHandler<ListToolsRequestParams, ListToolsResult> next) =>
        async (context, ct) =>
        {
            var result = await next(context, ct).ConfigureAwait(false);
            foreach (var tool in result.Tools)
            {
                var schema = JsonNode.Parse(tool.InputSchema.GetRawText())!.AsObject();
                schema["additionalProperties"] = false;
                foreach (var option in schema["properties"]?.AsObject().Select(p => p.Value).OfType<JsonObject>() ?? [])
                {
                    CloseEntries(option);
                    ListOnEntries(option);
                    ListNull(option);
                }
                tool.InputSchema = JsonElement.Parse(schema.ToJsonString());
            }
            return result;
        };

    // An entry with fields of its own, such as one of memoryPlan, is held to them as the tool is held to its options.
    private static void CloseEntries(JsonObject schema)
    {
        if (schema["items"] is JsonObject items)
        {
            CloseEntries(items);
        }
        if (schema["properties"] is JsonObject properties)
        {
            schema["additionalProperties"] = false;
            foreach (var field in properties.Select(p => p.Value).OfType<JsonObject>())
            {
                CloseEntries(field);
            }
        }
    }

    // The SDK writes an option's allowed values on the option, and for one that takes several that is the array: an
    // enum there lists no array, so a client that validates a call would refuse every one. They are its entries' values.
    private static void ListOnEntries(JsonObject option)
    {
        if (option["enum"] is JsonArray values && option["items"] is JsonObject entries)
        {
            option.Remove("enum");
            entries["enum"] = values;
            // An entry is one of the values, so never null, which the SDK allows wherever the element type does.
            if (entries["type"] is JsonArray types && types.Where(type => type?.GetValue<string>() != "null").ToList() is [var only])
            {
                entries["type"] = only!.GetValue<string>();
            }
        }
    }

    // The SDK writes no null into an enum, so an option that may be null would list an enum that refuses its own
    // default, and a client that validates a call would refuse the null the tool takes (D160).
    private static void ListNull(JsonObject option)
    {
        if (option["enum"] is JsonArray values
            && option["type"] is JsonArray types
            && types.Any(type => type?.GetValue<string>() == "null")
            && !values.Any(value => value is null))
        {
            values.Add(null);
        }
    }

    private static List<string> KnownNames(Tool tool) =>
        tool.InputSchema.TryGetProperty("properties", out var properties)
            ? [.. properties.EnumerateObject().Select(p => p.Name)]
            : [];
}

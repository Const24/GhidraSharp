using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ModelContextProtocol;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp;

/// <summary>Holds a call to the options its tool advertises, and says so in the schema (D38).</summary>
internal static partial class ToolOptions
{
    // The SDK binds an argument by its exact name and drops the rest, so `details: "full"` looked like a
    // success and answered a question nobody asked. What a call left out, the SDK answered in its own words at the top level,
    // and bound as the field's default inside an entry: a plan's range with no start (D241).
    public static McpRequestHandler<CallToolRequestParams, CallToolResult> HoldToSchema(
        McpRequestHandler<CallToolRequestParams, CallToolResult> next) =>
        (context, ct) =>
        {
            // A call with no arguments is held too: what it leaves out may be what the tool needs.
            if (context.MatchedPrimitive is McpServerTool { ProtocolTool: var tool } && context.Params is { } call)
            {
                // Ahead of the rest, which would read the empty text left in its place.
                if (LoneSurrogate.FoundIn(context) is { } half)
                {
                    throw new McpException(HalfAPairRefusal(tool, half));
                }
                var arguments = TakeOlderSpellings(tool.Name, call.Arguments ?? new Dictionary<string, JsonElement>());
                if (call.Arguments is not null)
                {
                    call.Arguments = arguments;
                }
                var known = KnownNames(tool);
                var unknown = arguments.Keys.Where(name => !known.Contains(name, StringComparer.Ordinal)).ToList();
                if (unknown.Count > 0)
                {
                    throw new McpException(Refusal(tool.Name, unknown, known, path: null));
                }
                // Looked into only for a name the schema lists, so a schema without it is never read.
                tool.InputSchema.TryGetProperty("properties", out var properties);
                foreach (var (name, value) in arguments)
                {
                    if (UnknownField(value, properties.GetProperty(name), name) is { } field)
                    {
                        throw new McpException(Refusal(tool.Name, [field.Name], field.Known, field.Path));
                    }
                }
                // An option binds by its exact name, so it is looked for by it.
                var missing = Missing(tool.InputSchema, name => arguments.TryGetValue(name, out var value) ? value : null);
                if (missing.Count > 0)
                {
                    throw new McpException(MissingRefusal(tool.Name, missing, known, path: null));
                }
                foreach (var (name, value) in arguments)
                {
                    if (MissingField(value, properties.GetProperty(name), name) is { } field)
                    {
                        throw new McpException(MissingRefusal(tool.Name, field.Names, field.Known, field.Path));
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

    // One shape for an unknown name wherever it stands, each with the options it may have meant (D229).
    private static string Refusal(string tool, List<string> unknown, List<string> known, string? path)
    {
        var names = unknown.Select(name => Nearest(name, known) is { Count: > 0 } nearest
            ? $"'{name}'{(path is null ? "" : $" in {path}")} (nearest: {string.Join(" and ", nearest.Select(n => $"'{n}'"))})"
            : $"'{name}'{(path is null ? "" : $" in {path}")}");
        return $"'{tool}' has no option {string.Join(" or ", names)}; {Takes(known, path)}";
    }

    // The same shape for what a call left out, naming all of it (D241).
    private static string MissingRefusal(string tool, List<string> missing, List<string> known, string? path)
    {
        var names = missing.Select(name => $"'{name}'").ToList();
        var listed = names.Count == 1 ? names[0] : $"{string.Join(", ", names[..^1])} and {names[^1]}";
        return $"'{tool}' needs option{(names.Count == 1 ? "" : "s")} {listed}{(path is null ? "" : $" in {path}")}; {Takes(known, path)}";
    }

    // A text no string holds, refused naming where it stands (D269).
    private static string HalfAPairRefusal(Tool tool, LoneSurrogate.Place place)
    {
        var within = place.Entry is null ? "" : $" in {place.Entry}";
        return place.Option is null
            ? $"'{tool.Name}' was given an option{within} whose name holds half of a surrogate pair; {Takes(KnownNames(tool, place.Entry), place.Entry)}"
            : $"'{tool.Name}' cannot read option '{place.Option}'{within}: character {place.At} of it is " +
              $@"\u{(int)place.Half:x4}, half of a surrogate pair with no other half";
    }

    private static string Takes(List<string> known, string? path) =>
        $"{(known.Count > 0 ? $"it takes {string.Join(", ", known)}" : "it takes none")}{(path is null ? "" : " there")}";

    // What a schema lists as required and the call left out, or gave as null, which binds no value either.
    private static List<string> Missing(JsonElement schema, Func<string, JsonElement?> given) =>
        schema.TryGetProperty("required", out var required)
            ? [.. required.EnumerateArray()
                .Select(name => name.GetString()!)
                .Where(name => given(name) is null or { ValueKind: JsonValueKind.Null })]
            : [];

    // As UnknownField walks an entry, matching its fields in any case as the entry binds them.
    private static (string Path, List<string> Names, List<string> Known)? MissingField(JsonElement value, JsonElement schema, string path)
    {
        if (value.ValueKind == JsonValueKind.Array && schema.TryGetProperty("items", out var items))
        {
            return value.EnumerateArray()
                .Select((entry, i) => MissingField(entry, items, $"{path}[{i}]"))
                .FirstOrDefault(field => field is not null);
        }
        if (value.ValueKind != JsonValueKind.Object || !schema.TryGetProperty("properties", out var properties))
        {
            return null;
        }
        var missing = Missing(schema, name => FieldOf(value, name));
        if (missing.Count > 0)
        {
            return (path, missing, [.. properties.EnumerateObject().Select(p => p.Name)]);
        }
        foreach (var field in value.EnumerateObject())
        {
            if (FieldOf(properties, field.Name) is { } fieldSchema && MissingField(field.Value, fieldSchema, $"{path}.{field.Name}") is { } inside)
            {
                return inside;
            }
        }
        return null;
    }

    private static JsonElement? FieldOf(JsonElement entry, string name) =>
        entry.EnumerateObject()
            .Where(field => string.Equals(field.Name, name, StringComparison.OrdinalIgnoreCase))
            .Select(field => (JsonElement?)field.Value)
            .FirstOrDefault();

    /// <summary>
    /// The options of <paramref name="known"/> a caller who sent <paramref name="asked"/> most likely meant, in the first of
    /// four ways that finds any: the same letters in another case or with separators; a word of the name shared, or one
    /// the start of the other; a word for what the parameter rule names one way, a place, a range's end or a value bound;
    /// a name a typo away.
    /// </summary>
    internal static IReadOnlyList<string> Nearest(string asked, IReadOnlyList<string> known)
    {
        var folded = Fold(asked);
        if (known.FirstOrDefault(option => Fold(option) == folded) is { } same)
        {
            return [same];
        }

        var words = Words(asked);
        var shared = known
            .Select(option => (Option: option, Score: Words(option).Count(word => words.Any(w => SameWord(w, word)))))
            .Where(o => o.Score > 0)
            .ToList();
        if (shared.Count > 0)
        {
            var best = shared.Max(o => o.Score);
            return [.. shared.Where(o => o.Score == best).Select(o => o.Option)];
        }

        foreach (var (said, options) in RoleWords)
        {
            if (said.Contains(folded))
            {
                // A place is the one option where the tool takes one, and a range's start where it takes a range instead.
                var taken = options.Where(known.Contains).ToList();
                if (taken.Count > 0)
                {
                    return options[0] is "address" or "start" ? [taken[0]] : taken;
                }
            }
        }

        var near = known
            .Select(option => (Option: option, Distance: EditDistance(folded, Fold(option))))
            .Where(o => o.Distance <= Math.Max(1, folded.Length / 3))
            .ToList();
        return near.Count == 0 ? [] : [.. near.Where(o => o.Distance == near.Min(n => n.Distance)).Select(o => o.Option)];
    }

    // The words callers have used for what the parameter rule names one way on every tool (D228): a place, which is
    // address; a range's two ends, start and end; and the value a search for numbers bounds by min and max.
    private static readonly (HashSet<string> Said, string[] Options)[] RoleWords =
    [
        (["address", "addr", "location", "loc", "at", "ea", "place", "entry", "name", "function", "func", "functionname", "symbol", "nameoraddress", "addressorcurrentname", "addressorname"], ["address", "start"]),
        (["start", "from", "begin", "first", "low", "startaddress", "fromaddress"], ["start", "address"]),
        (["end", "to", "stop", "until", "last", "high", "endaddress", "toaddress"], ["end"]),
        (["value", "val", "constant", "number", "needle"], ["min", "max"]),
    ];

    private static readonly HashSet<string> Joiners = ["or", "and", "of", "the", "id"];

    private static string Fold(string name) => name.Replace("_", "", StringComparison.Ordinal).Replace("-", "", StringComparison.Ordinal).ToLowerInvariant();

    // programId is program and id, comment_type comment and type, and the joining words say nothing of what is meant.
    private static List<string> Words(string name) =>
        [.. WordBreak().Split(name)
            .Select(word => word.ToLowerInvariant())
            .Where(word => word.Length > 0 && !Joiners.Contains(word))];

    [GeneratedRegex("(?<=[a-z0-9])(?=[A-Z])|[_-]")]
    private static partial Regex WordBreak();

    private static bool SameWord(string a, string b) =>
        a == b || (Math.Min(a.Length, b.Length) >= 3 && (a.StartsWith(b, StringComparison.Ordinal) || b.StartsWith(a, StringComparison.Ordinal)));

    private static int EditDistance(string a, string b)
    {
        var row = Enumerable.Range(0, b.Length + 1).ToArray();
        for (var i = 1; i <= a.Length; i++)
        {
            var diagonal = row[0];
            row[0] = i;
            for (var j = 1; j <= b.Length; j++)
            {
                var above = row[j];
                row[j] = Math.Min(Math.Min(row[j] + 1, row[j - 1] + 1), diagonal + (a[i - 1] == b[j - 1] ? 0 : 1));
                diagonal = above;
            }
        }
        return row[b.Length];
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
            if (FieldOf(properties, field.Name) is not { } fieldSchema)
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

    private static List<string> KnownNames(Tool tool, string? entry = null)
    {
        var schema = tool.InputSchema;
        // An entry is named by the way to it, as memoryPlan[0]: each step an option or a field, and each index its items.
        foreach (var step in entry?.Split('.') ?? [])
        {
            var names = step.Split('[');
            if (!schema.TryGetProperty("properties", out var options) || FieldOf(options, names[0]) is not { } option)
            {
                return [];
            }
            schema = option;
            foreach (var _ in names.Skip(1))
            {
                if (!schema.TryGetProperty("items", out schema))
                {
                    return [];
                }
            }
        }
        return schema.TryGetProperty("properties", out var properties)
            ? [.. properties.EnumerateObject().Select(p => p.Name)]
            : [];
    }
}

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
                && context.Params?.Arguments is { Count: > 0 } arguments)
            {
                var known = KnownNames(tool);
                var unknown = arguments.Keys.Where(name => !known.Contains(name, StringComparer.Ordinal)).ToList();
                if (unknown.Count > 0)
                {
                    var takes = known.Count > 0 ? $"it takes {string.Join(", ", known)}" : "it takes none";
                    throw new McpException(
                        $"'{tool.Name}' has no option {string.Join(", ", unknown.Select(name => $"'{name}'"))}; {takes}");
                }
            }
            return next(context, ct);
        };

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
                tool.InputSchema = JsonElement.Parse(schema.ToJsonString());
            }
            return result;
        };

    private static List<string> KnownNames(Tool tool) =>
        tool.InputSchema.TryGetProperty("properties", out var properties)
            ? [.. properties.EnumerateObject().Select(p => p.Name)]
            : [];
}

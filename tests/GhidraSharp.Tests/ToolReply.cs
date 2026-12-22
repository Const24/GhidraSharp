using System.Security.Cryptography;
using System.Text;
using Const24.GhidraSharp.Mcp.Markup;

namespace Const24.GhidraSharp.Tests;

internal static class ToolReply
{
    // On the anonymous reply, not its JSON: whether a null is dropped on the wire is the SDK serializer's
    // business. A field the reply does not declare fails here, so Assert.Null cannot pass on a misspelling.
    public static object? Field(object reply, string name)
    {
        var property = reply.GetType().GetProperty(name);
        Assert.True(property is not null, $"{reply.GetType().Name} has no field '{name}'");
        return property.GetValue(reply);
    }

    public static List<object> Items(object reply) => [.. (IEnumerable<object>)ToolReply.Field(reply, "items")!];

    /// <summary>The rows of a paged reply, whose record names its list <c>Items</c> and serializes it as <c>items</c>.</summary>
    public static List<object> Rows(object page) => [.. (IEnumerable<object>)ToolReply.Field(page, "Items")!];

    public static IEnumerable<string> Entries(object reply) =>
        ((System.Collections.IEnumerable)ToolReply.Field(reply, "path")!).Cast<object>().Select(step => (string)ToolReply.Field(step, "entry")!);

    public static string CodeHash(object fingerprint) => (string)ToolReply.Field(fingerprint, "code_hash")!;

    private static readonly string[] ReplayBuckets = ["applied", "existing", "conflict", "failed", "unmapped", "refused", "other_form"];

    /// <summary>What a replay_markup report counts, each bucket that counted anything by kind, and then its rows: "applied comment 1; existing rename 2".</summary>
    public static string Replayed(object report)
    {
        var counted = ReplayBuckets
            .Select(bucket => (Name: bucket, Kinds: (IReadOnlyDictionary<string, int>)Field(report, bucket)!))
            .Where(bucket => bucket.Kinds.Count > 0)
            .Select(bucket => $"{bucket.Name} {string.Join(", ", bucket.Kinds.Select(kind => $"{kind.Key} {kind.Value}"))}");
        var rows = Rows(Field(report, "rows")!).Cast<ReplayRow>().Select(row => $"row {row.Outcome} {row.Kind} at {row.Address}: {row.Reason}");
        return string.Join("; ", counted.Concat(rows));
    }

    public static string HashOf(string text) =>
        "v2:" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)))[..16];
}

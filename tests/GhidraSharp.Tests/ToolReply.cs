using System.Security.Cryptography;
using System.Text;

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

    public static string HashOf(string text) =>
        "v2:" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)))[..16];
}

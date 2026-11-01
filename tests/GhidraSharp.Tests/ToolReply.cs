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
}

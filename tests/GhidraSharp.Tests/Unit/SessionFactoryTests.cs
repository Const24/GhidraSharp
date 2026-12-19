using System.Buffers.Binary;
using System.Reflection;
using System.Reflection.Emit;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Tests.Integration;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>The one factory of the session managers the tests make (D255, D257).</summary>
public sealed class SessionFactoryTests
{
    private static readonly Dictionary<short, OpCode> CodesByValue = typeof(OpCodes)
        .GetFields(BindingFlags.Public | BindingFlags.Static)
        .Select(field => (OpCode)field.GetValue(null)!)
        .GroupBy(code => code.Value)
        .ToDictionary(group => group.Key, group => group.First());

    // Read from the compiled tests, where a target-typed new, a lambda and an async method construct alike, so that no
    // spelling in a source escapes it: a run routed through the factory then reaches the servers of every session.
    [Fact]
    public void Only_ToolBench_NewSessions_makes_a_session_manager()
    {
        var factory = $"{typeof(ToolBench).FullName}.{nameof(ToolBench.NewSessions)}";

        var makers = Makers(typeof(SessionManager)).Distinct().Order(StringComparer.Ordinal).ToList();

        Assert.Contains(factory, makers);
        var others = makers.Where(maker => maker != factory).ToList();
        Assert.True(others.Count == 0, $"Made elsewhere than {factory}:\n{string.Join('\n', others)}");
    }

    // Each method of this assembly whose body constructs a made type, by its type's full name and its own.
    private static IEnumerable<string> Makers(Type made)
    {
        const BindingFlags Declared = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly;
        foreach (var type in typeof(SessionFactoryTests).Assembly.GetTypes())
        {
            foreach (var method in type.GetMethods(Declared).Concat<MethodBase>(type.GetConstructors(Declared)))
            {
                var il = method.GetMethodBody()?.GetILAsByteArray() ?? [];
                for (var at = 0; at < il.Length;)
                {
                    var code = il[at] == 0xFE ? CodesByValue[unchecked((short)(0xFE00 | il[at + 1]))] : CodesByValue[il[at]];
                    at += code.Size;
                    if (code == OpCodes.Newobj && Constructed(type, method, BinaryPrimitives.ReadInt32LittleEndian(il.AsSpan(at))) == made)
                    {
                        yield return $"{type.FullName}.{method.Name}";
                    }
                    at += OperandSize(code.OperandType, il, at);
                }
            }
        }
    }

    private static Type? Constructed(Type type, MethodBase method, int token)
    {
        try
        {
            return type.Module.ResolveMethod(
                token,
                type.IsGenericType ? type.GetGenericArguments() : null,
                method.IsGenericMethod ? method.GetGenericArguments() : null)?.DeclaringType;
        }
        catch (ArgumentException)
        {
            // A member of a generic type this method does not instantiate, which constructs no session manager.
            return null;
        }
    }

    // Every other operand, a token, a 32-bit number or a branch, takes four bytes.
    private static int OperandSize(OperandType operand, byte[] il, int at) =>
        operand is OperandType.InlineNone ? 0
        : operand is OperandType.ShortInlineBrTarget or OperandType.ShortInlineI or OperandType.ShortInlineVar ? 1
        : operand is OperandType.InlineVar ? 2
        : operand is OperandType.InlineI8 or OperandType.InlineR ? 8
        : operand is OperandType.InlineSwitch ? 4 + (4 * BinaryPrimitives.ReadInt32LittleEndian(il.AsSpan(at)))
        : 4;
}

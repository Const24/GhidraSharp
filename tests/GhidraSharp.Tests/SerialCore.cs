namespace Const24.GhidraSharp.Tests;

/// <summary>
/// The classes that change what the whole process sees, its environment or its folder, or that kill processes, hold locks
/// or time what they start, or launch packages: one collection, which xUnit runs alone once every other has ended, so none
/// of its tests meets another test. Every other class runs in parallel, and starts engines only through the
/// <see cref="EngineGate"/> (D256). <c>SerialCoreTests</c> refuses a class outside it that changes the environment.
/// </summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class SerialCore
{
    public const string Name = "Serial core";

    /// <summary>Whether <paramref name="testClass"/> runs in the core, by its <c>[Collection]</c>.</summary>
    internal static bool Holds(Type testClass) =>
        testClass.GetCustomAttributesData().Any(attribute =>
            attribute.AttributeType == typeof(CollectionAttribute)
            && attribute.ConstructorArguments is [{ Value: Name }]);
}

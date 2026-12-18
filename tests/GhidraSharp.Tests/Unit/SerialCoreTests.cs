using System.Text.RegularExpressions;
using Const24.GhidraSharp.Tests.Integration;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>The suite's split (D256): the serial core, and the engine gate every class outside it passes.</summary>
public sealed partial class SerialCoreTests
{
    // A class outside the core runs beside others, which would read what it set: the environment, the process's folder, or
    // the launch folder a start that names none takes. Only the suite's own fixture sets them, before any test runs.
    [Fact]
    public void Only_the_serial_core_changes_what_the_whole_process_sees()
    {
        var tests = Path.Combine(RepoLayout.Root!, "tests", "GhidraSharp.Tests");

        var changes = Changes(tests);

        Assert.Contains(changes, change => change.Class == typeof(ServerPoolTests));
        Assert.Empty(changes
            .Where(change => change.Class is null || !(change.Class == typeof(SuiteTemp) || change.Class == typeof(EnvVarScope) || InTheCore(change.Class)))
            .Select(change => $"{change.Site} in {change.Class?.Name ?? "no class this assembly declares"}"));
    }

    // A class of the core, or the fixture of one, which xUnit makes and ends within that class's run.
    private static bool InTheCore(Type type) =>
        SerialCore.Holds(type)
        || typeof(SerialCoreTests).Assembly.GetTypes().Any(core =>
            SerialCore.Holds(core) && core.GetInterfaces().Contains(typeof(IClassFixture<>).MakeGenericType(type)));

    [Fact]
    public async Task The_gate_lets_three_classes_hold_engines_and_a_class_one_slot_however_often_it_enters()
    {
        using var gate = new EngineGate(3);
        await gate.EnterAsync(typeof(int), TestContext.Current.CancellationToken);
        await gate.EnterAsync(typeof(long), TestContext.Current.CancellationToken);
        await gate.EnterAsync(typeof(short), TestContext.Current.CancellationToken);

        var fourth = gate.EnterAsync(typeof(byte), TestContext.Current.CancellationToken).AsTask();
        var again = gate.EnterAsync(typeof(int), TestContext.Current.CancellationToken);

        Assert.True(again.IsCompletedSuccessfully);
        Assert.False(fourth.IsCompleted);
        gate.Leave(typeof(int));
        Assert.True(gate.Holds(typeof(int)));
        Assert.False(fourth.IsCompleted);
        gate.Leave(typeof(int));
        await fourth.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        Assert.False(gate.Holds(typeof(int)));
        Assert.True(gate.Holds(typeof(byte)));
    }

    // This class is outside the core and does not take the gate, as a class written the usual way would not.
    [Fact]
    public void A_test_outside_the_core_that_does_not_hold_the_gate_is_refused_an_engine()
    {
        var refused = Assert.Throws<InvalidOperationException>(EngineGate.RequireHeld);

        Assert.StartsWith($"{nameof(SerialCoreTests)} starts an engine outside the serial core without the engine gate", refused.Message, StringComparison.Ordinal);
    }

    // Each change with the class whose source holds it, the outermost class this assembly declares under the nearest
    // declaration above it; a declaration it does not declare, as a Java class in a script's text, is passed over.
    private static List<(string Site, Type? Class)> Changes(string tests)
    {
        var byName = typeof(SerialCoreTests).Assembly.GetTypes().ToLookup(type => type.Name.Split('`')[0], StringComparer.Ordinal);
        var changes = new List<(string, Type?)>();
        foreach (var path in Directory.EnumerateFiles(tests, "*.cs", SearchOption.AllDirectories))
        {
            var relative = Path.GetRelativePath(tests, path);
            // This file names what it looks for.
            if (relative.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) is ["bin" or "obj", ..]
                || Path.GetFileName(path) == nameof(SerialCoreTests) + ".cs")
            {
                continue;
            }
            Type? current = null;
            var number = 0;
            foreach (var line in File.ReadLines(path))
            {
                number++;
                if (Declaration().Match(line) is { Success: true } declared)
                {
                    var outermost = byName[declared.Groups["name"].Value].Select(Outermost).Distinct().ToList();
                    current = current is not null && outermost.Contains(current) ? current : outermost is [var only] ? only : outermost.Count > 1 ? null : current;
                }
                if (Change().IsMatch(line))
                {
                    changes.Add(($"{relative}:{number}", current));
                }
            }
        }
        return changes;
    }

    private static Type Outermost(Type type) => type.DeclaringType is { } outer ? Outermost(outer) : type;

    [GeneratedRegex(@"^\s*(?:(?:public|internal|private|protected|file|sealed|static|abstract|partial|readonly|ref)\s+)*(?:class|struct|record|interface)\s+(?<name>\w+)")]
    private static partial Regex Declaration();

    [GeneratedRegex(@"Environment\.SetEnvironmentVariable\(|\bEnvVarScope\b|Directory\.SetCurrentDirectory\(|Environment\.CurrentDirectory\s*=(?!=)|DefaultFolderOverride\s*=(?!=)")]
    private static partial Regex Change();
}

using System.Text.RegularExpressions;
using Xunit.Sdk;

namespace Const24.GhidraSharp.Tests.Unit;

// Flipping the variable while another test reads it would turn that test's skip into a failure, or its
// failure into a skip. A collection with parallelization off runs alone.
[CollectionDefinition("GHIDRASHARP_REQUIRE_INTEGRATION", DisableParallelization = true)]
public sealed class StrictVariableSerialization { }

[Collection("GHIDRASHARP_REQUIRE_INTEGRATION")]
public sealed partial class PrerequisiteTests
{
    // Spelled out here, because a comparison with the constant cannot catch a misspelt constant, and
    // this name is what the guide and the release checklist tell a person to set.
    private const string DocumentedVariable = "GHIDRASHARP_REQUIRE_INTEGRATION";

    [Fact]
    public void The_variable_has_the_name_the_guide_gives_it() =>
        Assert.Equal(DocumentedVariable, Prerequisite.StrictVariable);

    [Theory]
    [InlineData(null)]
    [InlineData("0")]
    public void The_overload_every_gate_calls_skips_when_the_variable_is_off(string? value)
    {
        using var scope = new EnvVarScope(DocumentedVariable, value);

        Assert.IsType<SkipException>(Thrown(() => Prerequisite.Require(false, "no engine here")));
    }

    [Fact]
    public void The_overload_every_gate_calls_fails_when_the_variable_is_on()
    {
        using var scope = new EnvVarScope(DocumentedVariable, "1");

        Assert.IsType<FailException>(Thrown(() => Prerequisite.Require(false, "no engine here")));
    }

    [Fact]
    public void A_missing_prerequisite_skips_by_default()
    {
        var skip = Assert.IsType<SkipException>(Thrown(() => Prerequisite.Require(false, "no engine here", strict: false)));
        Assert.Contains("no engine here", skip.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void A_missing_prerequisite_fails_in_strict_mode_and_says_what_is_missing()
    {
        var failure = Assert.IsType<FailException>(Thrown(() => Prerequisite.Require(false, "no engine here", strict: true)));
        Assert.Contains("no engine here", failure.Message, StringComparison.Ordinal);
        Assert.Contains(Prerequisite.StrictVariable, failure.Message, StringComparison.Ordinal);
    }

    // Not Assert.Throws: xUnit's recorder rethrows a dynamic skip, so these tests would report as
    // skipped whatever the helper did, the failing case included.
    private static Exception? Thrown(Action action)
    {
        try
        {
            action();
            return null;
        }
        catch (Exception ex)
        {
            return ex;
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_present_prerequisite_does_nothing_in_either_mode(bool strict) =>
        Prerequisite.Require(true, "unused", strict);

    // Off means unset or an explicit 0. Every other spelling counts as on, because reading `true` or
    // `yes` as off would quietly bring back the skip this mode exists to refuse.
    [Theory]
    [InlineData(null, false)]
    [InlineData("", false)]
    [InlineData("0", false)]
    [InlineData("1", true)]
    [InlineData("true", true)]
    [InlineData("yes", true)]
    public void Strict_mode_is_on_for_anything_but_unset_empty_or_zero(string? value, bool expected) =>
        Assert.Equal(expected, Prerequisite.IsStrict(value));

    // A new test with its own Assert.SkipUnless would stay green under strict mode without running,
    // and nothing else would ever point at it.
    [Fact]
    public void Only_a_platform_limit_skips_outside_the_helper()
    {
        Prerequisite.Require(RepoLayout.Root is not null, "not run from the repo");
        var tests = Path.Combine(RepoLayout.Root!, "tests");

        var offenders = Directory
            .EnumerateFiles(tests, "*.cs", SearchOption.AllDirectories)
            .Where(path => Path.GetFileName(path) is not (nameof(Prerequisite) + ".cs" or nameof(PrerequisiteTests) + ".cs"))
            .Where(path => !IsBuildOutput(path))
            .SelectMany(path => File.ReadLines(path).Select((line, i) => (path, number: i + 1, line)))
            .Where(l => SkipCall().IsMatch(l.line) && !l.line.Contains("OperatingSystem.", StringComparison.Ordinal))
            .Select(l => $"{Path.GetRelativePath(tests, l.path)}:{l.number}")
            .ToList();

        Assert.True(offenders.Count == 0, "route these through Prerequisite.Require: " + string.Join(", ", offenders));
    }

    private static bool IsBuildOutput(string path)
    {
        var parts = path.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        return parts.Contains("bin", StringComparer.Ordinal) || parts.Contains("obj", StringComparer.Ordinal);
    }

    [GeneratedRegex(@"Assert\.Skip|\bSkip(When|Unless)?\s*=")]
    private static partial Regex SkipCall();
}

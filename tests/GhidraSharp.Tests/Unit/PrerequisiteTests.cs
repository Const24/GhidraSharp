using System.Text.RegularExpressions;
using Const24.GhidraSharp.Tests.Integration;
using Xunit.Sdk;

namespace Const24.GhidraSharp.Tests.Unit;

// Flipping the variable while another test reads it would turn that test's skip into a failure, or its
// failure into a skip. A collection with parallelization off runs alone.
[CollectionDefinition("GHIDRASHARP_REQUIRE_INTEGRATION", DisableParallelization = true)]
public sealed class StrictVariableSerialization { }

[Collection("GHIDRASHARP_REQUIRE_INTEGRATION")]
public sealed partial class PrerequisiteTests
{
    // Spelled out here, because a comparison with the constant cannot catch a misspelled constant, and
    // this name is what the guide and the release checklist tell a person to set.
    private const string DocumentedVariable = "GHIDRASHARP_REQUIRE_INTEGRATION";

    [Fact]
    public void The_variable_has_the_name_the_guide_gives_it() =>
        Assert.Equal(DocumentedVariable, Prerequisite.StrictVariable);

    [Theory]
    [InlineData(null, typeof(SkipException))]
    [InlineData("0", typeof(SkipException))]
    [InlineData("1", typeof(FailException))]
    public void The_overload_every_gate_calls_reads_the_variable(string? value, Type thrown)
    {
        using var scope = new EnvVarScope(DocumentedVariable, value);

        Assert.IsType(thrown, Thrown(() => Prerequisite.Require(false, "no engine here")));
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

    private static async Task<Exception?> ThrownAsync(Func<Task> action)
    {
        try
        {
            await action();
            return null;
        }
        catch (Exception ex)
        {
            return ex;
        }
    }

    // An opt-in that failed in strict mode would turn every strict run of the suite red without the sweep it guards.
    [Theory]
    [InlineData(null, typeof(SkipException))]
    [InlineData("0", typeof(SkipException))]
    [InlineData("1", null)]
    public void An_opt_in_skips_in_strict_mode_too_until_its_own_variable_is_on(string? value, Type? thrown)
    {
        using var strict = new EnvVarScope(DocumentedVariable, "1");
        using var scope = new EnvVarScope("GHIDRASHARP_TEST_OPT_IN", value);

        Assert.Equal(thrown, Thrown(() => Prerequisite.OptIn("GHIDRASHARP_TEST_OPT_IN", "a sweep"))?.GetType());
    }

    // A variable that names a file or a row: a skip that said "=1" would have a person set it to a value it does not take.
    [Theory]
    [InlineData("GHIDRASHARP_REPLAY_SWEEP_COMPARE", ReplaySweepIntegrationTests.CompareNames)]
    [InlineData("GHIDRASHARP_REPLAY_SWEEP_RETAKE", ReplaySweepIntegrationTests.RetakeNames)]
    public async Task A_check_a_variable_naming_its_input_opts_into_says_in_its_skip_what_the_variable_names(string variable, string names)
    {
        using var scope = new EnvVarScope(variable, null);
        var sweep = new ReplaySweepIntegrationTests();
        Func<Task> check = variable == "GHIDRASHARP_REPLAY_SWEEP_COMPARE" ? sweep.Two_runs_records_agree_under_the_rules : sweep.A_row_of_a_kept_run_is_taken_again_on_demand;

        var skip = Assert.IsType<SkipException>(await ThrownAsync(check));

        Assert.EndsWith($" runs only with {variable} naming {names}", skip.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("=1", skip.Message, StringComparison.Ordinal);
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

        var (offenders, platformSkips) = ScanForSkips(Path.Combine(RepoLayout.Root!, "tests"));

        Assert.True(offenders.Count == 0, "route these through Prerequisite.Require: " + string.Join(", ", offenders));
        // A scan that saw nothing would pass the line above for ever, so it has to find the two it knows.
        Assert.Contains(platformSkips, skip => skip.Contains("ProcessJobTests.cs", StringComparison.Ordinal));
        Assert.Contains(platformSkips, skip => skip.Contains("PersistStoreHealTests.cs", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("""Assert.SkipUnless(File.Exists("x"), "x");""")]
    [InlineData("""Assert.SkipUnless(OperatingSystem.IsWindows() && File.Exists("x"), "x");""")]
    [InlineData("""throw SkipException.ForSkip("x");""")]
    [InlineData("""[Fact(Skip = "x")]""")]
    public void The_scan_reports_a_skip_of_its_own_even_under_a_folder_named_bin(string line)
    {
        // A checkout anywhere under a folder named bin must not have its whole tree taken for build output.
        var root = Directory.CreateTempSubdirectory("ghs_scan_").FullName;
        try
        {
            var tests = Path.Combine(root, "bin", "repo", "tests");
            Directory.CreateDirectory(tests);
            File.WriteAllText(Path.Combine(tests, "Zzz.cs"), line + "\n");

            Assert.Equal(["Zzz.cs:1"], ScanForSkips(tests).Offenders);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void The_scan_passes_a_platform_limit_and_ignores_build_output_under_the_folder()
    {
        var root = Directory.CreateTempSubdirectory("ghs_scan_").FullName;
        try
        {
            Directory.CreateDirectory(Path.Combine(root, "Some", "obj"));
            File.WriteAllText(Path.Combine(root, "Some", "obj", "Generated.cs"), """Assert.Skip("x");""" + "\n");
            File.WriteAllText(Path.Combine(root, "Zzz.cs"), """    Assert.SkipWhen(OperatingSystem.IsMacOS(), "x");""" + "\n");

            var (offenders, platformSkips) = ScanForSkips(root);

            Assert.Empty(offenders);
            Assert.Equal(["Zzz.cs:1"], platformSkips);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    private static (List<string> Offenders, List<string> PlatformSkips) ScanForSkips(string tests)
    {
        var skips = Directory
            .EnumerateFiles(tests, "*.cs", SearchOption.AllDirectories)
            .Where(path => Path.GetFileName(path) is not (nameof(Prerequisite) + ".cs" or nameof(PrerequisiteTests) + ".cs"))
            .Select(path => (path, relative: Path.GetRelativePath(tests, path)))
            .Where(file => !IsBuildOutput(file.relative))
            .SelectMany(file => File.ReadLines(file.path).Select((line, i) => (file.relative, number: i + 1, line)))
            .Where(l => SkipCall().IsMatch(l.line))
            .ToLookup(l => PlatformSkip().IsMatch(l.line), l => $"{l.relative}:{l.number}");

        return ([.. skips[false]], [.. skips[true]]);
    }

    private static bool IsBuildOutput(string relativePath)
    {
        var parts = relativePath.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        return parts.Contains("bin", StringComparer.Ordinal) || parts.Contains("obj", StringComparer.Ordinal);
    }

    [GeneratedRegex(@"Assert\.Skip|SkipException|\bSkip(When|Unless)?\s*=")]
    private static partial Regex SkipCall();

    // The whole condition and nothing else: joined to any other check, a platform test would let a
    // missing prerequisite skip under the exemption.
    [GeneratedRegex(@"Assert\.Skip(When|Unless)\(!?OperatingSystem\.Is\w+\(\),")]
    private static partial Regex PlatformSkip();
}

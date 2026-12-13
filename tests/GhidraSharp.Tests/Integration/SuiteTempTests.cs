namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>The suite's temp folder: what its tests and the servers they start put there goes with it (D230).</summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class SuiteTempTests
{
    [Fact]
    public void A_temp_folder_a_test_makes_is_in_the_suites_home_and_a_process_it_starts_inherits_the_home()
    {
        var folder = Directory.CreateTempSubdirectory("ghs_suite_check_").FullName;
        Directory.Delete(folder);

        Assert.Equal(SuiteTemp.Home, Path.GetDirectoryName(folder));
        Assert.Equal(SuiteTemp.Home, Environment.GetEnvironmentVariable(OperatingSystem.IsWindows() ? "TMP" : "TMPDIR"));
    }

    [Fact]
    public void The_home_goes_with_everything_in_it_when_the_suite_ends()
    {
        var home = Directory.CreateTempSubdirectory("ghs_suite_home_").FullName;
        var file = Path.Combine(Directory.CreateDirectory(Path.Combine(home, "store", "project")).FullName, "marked.db");
        File.WriteAllText(file, "a file a server marked read-only");
        File.SetAttributes(file, FileAttributes.ReadOnly);

        new SuiteTemp(home).Dispose();

        Assert.False(Directory.Exists(home), home);
    }

    [Fact]
    public async Task A_run_of_the_suite_leaves_nothing_in_the_temp_folder_it_was_started_with()
    {
        // Its stores, and with Ghidra configured two servers on one store, with their JVMs' own folders.
        string[] tests = ["*.PersistStoreKeptTests.*", "*.HeldProjectTests.A_project_another_server_holds_is_refused_with_the_jvm_that_holds_it_named"];
        var temp = Directory.CreateTempSubdirectory("ghs_suite_run_").FullName;

        var (exit, output) = await CommandLine.RunAsync(
            "dotnet",
            [typeof(SuiteTemp).Assembly.Location, .. tests.SelectMany(test => new[] { "-method", test })],
            AppContext.BaseDirectory,
            withVariables: new Dictionary<string, string> { ["TMP"] = temp, ["TEMP"] = temp, ["TMPDIR"] = temp });

        Assert.True(exit == 0, output);
        var left = Directory.EnumerateFileSystemEntries(temp)
            .SelectMany(entry => (string[])[entry, .. Directory.Exists(entry) ? Directory.EnumerateFileSystemEntries(entry) : []])
            .Select(entry => Path.GetRelativePath(temp, entry))
            .ToList();
        Assert.True(left.Count == 0, $"the run left {string.Join(", ", left)}");
        Directory.Delete(temp);
    }
}

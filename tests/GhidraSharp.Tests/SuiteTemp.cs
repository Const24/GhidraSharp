[assembly: AssemblyFixture(typeof(Const24.GhidraSharp.Tests.SuiteTemp))]

namespace Const24.GhidraSharp.Tests;

/// <summary>
/// The suite's temp folder: one home made before the first test runs, which the temp variables then name, so what a test, the
/// code under test or a server it starts puts in the temp folder lands in it, and the home goes when the suite ends (D230).
/// The launch folder of a start that names none is in the home too, in place of the user's own, and Ghidra's cache (D253),
/// none of whose folders the home is given: each server makes the ones JVMs starting at once race to make (D265).
/// </summary>
public sealed class SuiteTemp : IDisposable
{
    // LOCALAPPDATA for the JVMs: Ghidra reads its cache folder from it on Windows, where .NET reads the user's folder through
    // the shell and is not moved by it, so the launch folder takes the override below (D253).
    private static readonly string[] Variables = ["TMP", "TEMP", "TMPDIR", "LOCALAPPDATA"];

    private readonly string _home;
    private readonly Dictionary<string, string?>? _variablesBefore;

    public SuiteTemp()
    {
        _variablesBefore = Variables.ToDictionary(variable => variable, Environment.GetEnvironmentVariable);
        Machine = Path.GetTempPath();
        _home = Home = Directory.CreateTempSubdirectory("ghs_suite_").FullName;
        foreach (var variable in Variables)
        {
            Environment.SetEnvironmentVariable(variable, Home);
        }
        LaunchJar.DefaultFolderOverride = LaunchFolder;
    }

    /// <summary>Takes a folder to remove as the suite's home is, leaving the temp variables as they are.</summary>
    internal SuiteTemp(string home)
    {
        _home = home;
    }

    /// <summary>The temp folder the suite was started with, for what has to outlive it.</summary>
    internal static string Machine { get; private set; } = Path.GetTempPath();

    internal static string Home { get; private set; } = "";

    /// <summary>
    /// Where a start that names no launch folder keeps its jar and runs its JVMs in this suite, in place of the user's own,
    /// and the launch folder an MCP server a test starts is given (<see cref="McpServerArguments"/>).
    /// </summary>
    internal static string LaunchFolder => Path.Combine(Home, "launch");

    /// <summary>
    /// The command line of an MCP server a test starts, after <c>dotnet</c>: the dll, the suite's launch folder as
    /// <c>--launch-dir</c>, since the override does not reach another process, and <paramref name="rest"/>.
    /// </summary>
    internal static string[] McpServerArguments(string dll, params IEnumerable<string> rest) => [dll, "--launch-dir", LaunchFolder, .. rest];

    public void Dispose()
    {
        foreach (var (variable, value) in _variablesBefore ?? [])
        {
            Environment.SetEnvironmentVariable(variable, value);
        }
        if (_variablesBefore is not null)
        {
            LaunchJar.DefaultFolderOverride = null;
        }

        // A server stopped as the suite ends lets go of its files a moment later on Windows.
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                if (Directory.Exists(_home))
                {
                    Directory.Delete(_home, recursive: true);
                }
                return;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException && attempt < 60)
            {
                ClearReadOnly();
                Thread.Sleep(500);
            }
        }
    }

    // A read-only file refuses a delete on Windows. What this cannot clear the next attempt reports.
    private void ClearReadOnly()
    {
        try
        {
            foreach (var file in Directory.EnumerateFiles(_home, "*", SearchOption.AllDirectories))
            {
                if (File.GetAttributes(file).HasFlag(FileAttributes.ReadOnly))
                {
                    File.SetAttributes(file, FileAttributes.Normal);
                }
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
        }
    }
}

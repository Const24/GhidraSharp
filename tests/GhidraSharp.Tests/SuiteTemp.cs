[assembly: AssemblyFixture(typeof(Const24.GhidraSharp.Tests.SuiteTemp))]

namespace Const24.GhidraSharp.Tests;

/// <summary>
/// The suite's temp folder: one home made before the first test runs, which the temp variables then name, so what a test, the
/// code under test or a server it starts puts in the temp folder lands in it, and the home goes when the suite ends (D230).
/// The launch folder of a start that names none is in the home too, in place of the user's own, and Ghidra's cache (D253),
/// whose two folders that JVMs starting at once race to make are in the home from its start (D259).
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
        PreparedCacheFolders = PrepareGhidraCache(Home);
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

    /// <summary>
    /// The folders of Ghidra's cache, relative to <c>LOCALAPPDATA</c>, where Ghidra keeps it on Windows by default, that a JVM
    /// makes on its first import by a check and then a make, which throws where another JVM made the folder in between (D259).
    /// </summary>
    internal static readonly string[] GhidraCacheFolders = [Path.Combine("ghidra", "fscache2"), Path.Combine("ghidra", "fscache2", "new")];

    /// <summary>The folders of Ghidra's cache the fixture made in the home at its start, by full path: none off Windows (D259).</summary>
    internal static IReadOnlyList<string> PreparedCacheFolders { get; private set; } = [];

    /// <summary>
    /// Makes <see cref="GhidraCacheFolders"/> in <paramref name="home"/> on Windows and returns them by full path; Ghidra reads
    /// them, empty, as an empty cache. Ghidra takes its cache folder from its <c>application.cachedir</c> property first, then
    /// from <c>XDG_CACHE_HOME</c>, and only then from the platform: <c>LOCALAPPDATA</c>, which names the home, on Windows, and
    /// <c>/var/tmp</c> elsewhere, outside the home, where nothing is made. With either of the first two set, the cache is not
    /// in the home, and the guards of D259 fail on its cache map missing there.
    /// </summary>
    internal static IReadOnlyList<string> PrepareGhidraCache(string home)
    {
        if (!OperatingSystem.IsWindows())
        {
            return [];
        }
        var made = GhidraCacheFolders.Select(folder => Path.Combine(home, folder)).ToList();
        foreach (var folder in made)
        {
            Directory.CreateDirectory(folder);
        }
        return made;
    }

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

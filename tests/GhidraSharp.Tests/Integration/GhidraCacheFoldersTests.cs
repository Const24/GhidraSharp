namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// The folders of Ghidra's cache on a machine where Ghidra has never run. Ghidra makes two of them on a JVM's first import by a
/// check and then a make, which throws where another JVM made the folder in between, so a server makes both as Ghidra loads
/// (B72). Each test runs its servers on a home of its own that no JVM has used, and that is given nothing (D265).
/// </summary>
[Trait("Category", "Integration")]
[Collection(SerialCore.Name)]
public sealed class GhidraCacheFoldersTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // Ghidra chooses its cache folder by a rule of its own, a variable first and the platform's place after it, and names it
    // after the user where the variable leads out of the user's home. The server asks Ghidra for the answer, so the folders
    // are where Ghidra looks for them by either row, in the one folder Ghidra made in the home.
    [Theory]
    [InlineData("LOCALAPPDATA")]
    [InlineData("XDG_CACHE_HOME")]
    public async Task A_start_makes_the_folders_of_Ghidra_s_file_cache_before_any_import(string variable)
    {
        if (variable == "LOCALAPPDATA")
        {
            Assert.SkipUnless(OperatingSystem.IsWindows(), "Ghidra reads its cache folder from LOCALAPPDATA on Windows alone");
        }
        var options = TestEngine.Real();
        var home = FreshHome();
        // Unset for the first row, as Ghidra asks it before the platform's place; the second row sets it to the home.
        using var before = new EnvVarScope("XDG_CACHE_HOME", null);
        using var scope = new EnvVarScope(variable, home);

        await using (await GhidraServer.StartAsync(options, Ct))
        {
            Assert.Contains(FoldersIn(home), folder => folder.EndsWith(Path.Combine("ghidra", "fscache2", "new"), StringComparison.Ordinal));
        }
    }

    // What the server made is read from the home between the start and the import, so no list here can hide a folder: one that
    // a first import makes beside them, as a newer Ghidra could under another name, is a folder JVMs can race to make, and
    // fails here by its name. packed-db-cache Ghidra makes race-safely, and what is in it is content. The cache map is the
    // control: a JVM whose cache went elsewhere writes none in this home.
    [Fact]
    public async Task A_first_project_creation_makes_no_cache_folder_but_the_server_s_and_Ghidra_s_race_safe_one()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Ghidra reads its cache folder from LOCALAPPDATA on Windows alone");
        var options = TestEngine.Real();
        var home = FreshHome();
        var work = Directory.CreateTempSubdirectory("ghs_cache_project_").FullName;
        var image = Path.Combine(work, "image.bin");
        await File.WriteAllBytesAsync(image, X86Image.FiveFunctions(), Ct);
        using var scope = new EnvVarScope("LOCALAPPDATA", home);

        List<string> atTheStart, afterTheImport;
        await using (var server = await GhidraServer.StartAsync(options, Ct))
        {
            atTheStart = FoldersIn(home);
            await server.Client.CreateProjectAsync(image, work, "prog", X86Image.Language, baseAddress: X86Image.Base, ct: Ct);
            afterTheImport = FoldersIn(home);
        }

        var made = afterTheImport.Except(atTheStart).Where(folder => folder != Path.Combine("ghidra", RaceSafeCache)).ToList();
        Assert.True(made.Count == 0, $"the import made {string.Join(", ", made)} in Ghidra's cache, which the server had not made");
        Assert.True(File.Exists(CacheMap(home)), $"no {Path.GetRelativePath(home, CacheMap(home))} in {home}: the JVM kept its cache elsewhere");
    }

    // Six benches of the replay sweep started at once on a fresh home, and their first creations met the race (D259). A smoke
    // and no proof: without the server's folders it fails only by chance, 91 such rounds having passed, so it cannot be seen
    // red on demand. The tests above and FileCacheFoldersTest in the server do not leave it to chance.
    [Fact]
    public async Task Six_first_project_creations_at_once_on_a_fresh_home_all_succeed()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Ghidra reads its cache folder from LOCALAPPDATA on Windows alone");
        using var scope = new EnvVarScope("LOCALAPPDATA", FreshHome());

        var failures = await Task.WhenAll(Enumerable.Range(0, 6).Select(_ => Record.ExceptionAsync(async () =>
        {
            await using (await ToolBench.OpenAsync(X86Image.FiveFunctions(), writable: false))
            {
            }
        }).AsTask()));

        var failed = failures.OfType<Exception>().Select(failure => $"{failure.GetType().Name}: {failure.Message}").ToList();
        Assert.True(failed.Count == 0, $"{failed.Count} of 6 first creations at once failed: {string.Join(" | ", failed)}");
    }

    /// <summary>
    /// The map of Ghidra's cache in <paramref name="home"/>, which a JVM writes when its analysis opens a packed data type
    /// archive, as it does on every creation here.
    /// </summary>
    internal static string CacheMap(string home) => Path.Combine(home, "ghidra", RaceSafeCache, "cache.map");

    // Ghidra's own cache of unpacked archives, which it makes by a make that a folder another JVM made passes.
    private const string RaceSafeCache = "packed-db-cache";

    private static string FreshHome() => Directory.CreateTempSubdirectory("ghs_cache_home_").FullName;

    // Every folder under the home but those in the race-safe cache, relative to it.
    private static List<string> FoldersIn(string home) =>
        [.. Directory.EnumerateDirectories(home, "*", SearchOption.AllDirectories)
            .Select(folder => Path.GetRelativePath(home, folder))
            .Where(folder => !folder.StartsWith(Path.Combine("ghidra", RaceSafeCache) + Path.DirectorySeparatorChar, StringComparison.Ordinal))];
}

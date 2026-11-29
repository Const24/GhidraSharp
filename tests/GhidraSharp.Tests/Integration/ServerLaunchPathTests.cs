using System.Text;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// A start whose server, Ghidra and files are where java's command line could not name them: under a folder no ANSI
/// code page writes, under a root too long for the line Windows takes, and by paths relative to this process's folder,
/// which java no longer runs in (B-D-1). Each runs the real engine on a hand-built image.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class ServerLaunchPathTests
{
    // A Latin-1 letter, two CJK characters and a space: no ANSI code page writes them all.
    private const string Odd = "t\u00f6\u00f6l \u5de5\u5177";

    private const string SaysWhereItIs = """
        import ghidra.app.script.GhidraScript;

        public class SaysWhereItIs extends GhidraScript {
            @Override protected void run() throws Exception {
                println("script at " + getSourceFile().getAbsolutePath());
            }
        }
        """;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_server_and_a_Ghidra_under_a_folder_no_code_page_writes_start_and_decompile(bool byArgFile)
    {
        using var scene = new Scene();
        var odd = Directory.CreateDirectory(Path.Combine(scene.Root, Odd)).FullName;
        var server = scene.Link(Path.Combine(odd, "ghidrasharp-server"), scene.Dist);
        var ghidra = scene.Link(Path.Combine(odd, "ghidra"), scene.Ghidra);
        var options = new GhidraServerOptions { ServerDirectory = server, GhidraInstallDir = ghidra };
        if (byArgFile)
        {
            // As 'dotnet publish' writes the one beside a published copy: the classpath by whole paths, in UTF-8.
            var argFile = Path.Combine(odd, "java.args");
            var classPath = string.Join(Path.PathSeparator, GhidraServer.ServerClassPath(server, options)).Replace('\\', '/');
            await File.WriteAllTextAsync(argFile, $"-cp\n\"{classPath}\"\n{GhidraServer.MainClass}\n", new UTF8Encoding(false), Ct);
            options = new GhidraServerOptions { ArgFile = argFile, GhidraInstallDir = ghidra };
        }

        await scene.AssertARunAsync(options, odd, odd);
    }

    // Windows takes a command line of 32,767 characters, and the jars of a Ghidra by their whole paths filled it from a
    // root of 104 characters on (B53).
    [Fact]
    public async Task A_Ghidra_under_a_root_too_long_for_the_command_line_of_Windows_starts_and_decompiles()
    {
        using var scene = new Scene();
        const int rootLength = 150;
        var padding = new string('g', Math.Max(1, rootLength - scene.Root.Length - "//ghidra".Length));
        var ghidra = scene.Link(Path.Combine(Directory.CreateDirectory(Path.Combine(scene.Root, padding)).FullName, "ghidra"), scene.Ghidra);
        var options = new GhidraServerOptions { ServerDirectory = scene.Dist, GhidraInstallDir = ghidra };

        var jarsByWholePath = string.Join(Path.PathSeparator, GhidraServer.ServerClassPath(scene.Dist, options));
        Assert.True(ghidra.Length >= rootLength, ghidra);
        Assert.True(jarsByWholePath.Length > 32766, $"the jars by whole path are {jarsByWholePath.Length} characters: this root is no test of the limit");
        var line = GhidraServer.MeasureCommandLine(options);
        Assert.True(line.Fits);
        Assert.InRange(line.Length, 1, 2000);

        await scene.AssertARunAsync(options, scene.Root, scene.Root);
    }

    // Java runs in a folder of the start's own, so a path it resolved against this process's folder has to reach it whole.
    [Fact]
    public async Task A_path_relative_to_this_process_s_folder_names_the_same_file_to_the_server()
    {
        using var scene = new Scene(underTheTests: true);
        var here = Path.GetRelativePath(Environment.CurrentDirectory, scene.Root);
        Prerequisite.Require(!Path.IsPathRooted(here), $"the tests' folder {scene.Root} is on another drive than the folder they run in, {Environment.CurrentDirectory}");
        var options = new GhidraServerOptions
        {
            ServerDirectory = Path.GetRelativePath(Environment.CurrentDirectory, scene.Dist),
            GhidraInstallDir = Path.GetRelativePath(Environment.CurrentDirectory, scene.Ghidra),
        };

        await scene.AssertARunAsync(options, here, scene.Root);
    }

    private sealed class Scene : IDisposable
    {
        private readonly List<string> _links = [];
        private readonly List<string> _launchJars = [];
        private string? _spare;

        public Scene(bool underTheTests = false)
        {
            var dist = RepoLayout.Root is { } repo ? Path.Combine(repo, "server", "build", "install", "ghidrasharp-server") : null;
            var ghidra = Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR");
            Prerequisite.Require(
                !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("JAVA_HOME"))
                    && !string.IsNullOrEmpty(ghidra)
                    && dist is not null
                    && Directory.Exists(Path.Combine(dist, "lib")),
                "set GHIDRA_INSTALL_DIR + JAVA_HOME and run `server/gradlew installDist`");
            Dist = dist!;
            Ghidra = Path.GetFullPath(ghidra!);
            Root = underTheTests
                ? Directory.CreateDirectory(Path.Combine(AppContext.BaseDirectory, $"ghs_launch_{Guid.NewGuid():N}")).FullName
                : Directory.CreateTempSubdirectory("ghs_launch_").FullName;
        }

        public string Root { get; }

        public string Dist { get; }

        public string Ghidra { get; }

        public string Link(string link, string target)
        {
            _links.Add(link);
            return FolderLink.Create(link, target);
        }

        // Starts a server, imports the image into a project, decompiles it, runs a script and opens the project
        // again, each file named under 'named', which is 'folder' as the test spells it.
        public async Task AssertARunAsync(GhidraServerOptions options, string named, string folder)
        {
            if (GhidraServer.PlanLaunch(options).Jar is { } jar)
            {
                _launchJars.Add(Path.Combine(LaunchJar.DefaultFolder(), jar.FileName));
            }
            await File.WriteAllBytesAsync(Path.Combine(folder, "image.bin"), X86Image.FiveFunctions(), Ct);
            var scripts = Directory.CreateDirectory(Path.Combine(folder, "script-SaysWhereItIs")).FullName;
            await File.WriteAllTextAsync(Path.Combine(scripts, "SaysWhereItIs.java"), SaysWhereItIs, Ct);
            var project = Path.Combine(named, "project");
            var projectFolder = Directory.CreateDirectory(Path.Combine(folder, "project")).FullName;
            if (projectFolder.Split(Path.DirectorySeparatorChar).Any(part => part.StartsWith('.')))
            {
                // Ghidra takes no project under a folder whose name starts with a dot, and a checkout can be under one.
                _spare = Directory.CreateTempSubdirectory("ghs_launch_").FullName;
                project = projectFolder = _spare;
            }

            await using var server = await GhidraServer.StartAsync(options, Ct);
            var client = server.Client;

            var created = await client.CreateProjectAsync(
                Path.Combine(named, "image.bin"), project, "p", X86Image.Language, baseAddress: X86Image.Base, ct: Ct);
            Assert.Equal(5, created.FunctionCount);
            Assert.True(File.Exists(Path.Combine(projectFolder, "p.gpr")), "the project is not where the request named it");
            var entry = await client.DecompileAtAsync(X86Image.Entry, ct: Ct);
            Assert.True(entry.IsSuccess, entry.CCode);
            Assert.Contains("FUN_00401020", entry.CCode, StringComparison.Ordinal);

            // A script is compiled against the classpath Ghidra reads from java.class.path, which holds only the
            // start's jar until the server writes the jar's own classpath back there.
            var script = await client.RunScriptAsync(Path.Combine(named, "script-SaysWhereItIs", "SaysWhereItIs.java"), ct: Ct);
            Assert.Contains("script at " + Path.Combine(Path.GetFullPath(scripts), "SaysWhereItIs.java"), script.Stdout, StringComparison.OrdinalIgnoreCase);

            await client.CloseProgramAsync(Ct);
            var gpr = Path.Combine(project, "p.gpr");
            Assert.Equal(["/image.bin"], (await client.ListProjectProgramsAsync(gpr, Ct)).Select(p => p.Path));
            Assert.Equal(5, (await client.OpenProgramAsync("/image.bin", projectPath: gpr, ct: Ct)).FunctionCount);
        }

        public void Dispose()
        {
            _links.ForEach(FolderLink.Remove);
            PublishedCopyTests.TryDelete(Root);
            if (_spare is not null)
            {
                PublishedCopyTests.TryDelete(_spare);
            }
            foreach (var jar in _launchJars)
            {
                try { File.Delete(jar); }
                catch (IOException) { /* a java still leaving holds it: it is a few kilobytes in the temp folder */ }
            }
        }
    }
}

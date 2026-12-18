using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// The MCP tool's package carries its own Java server (D162): the jars of the dist <c>installDist</c> makes, beside the
/// dll, where a start finds them with no flag. Packs this checkout's build, reads the package, and runs the tool
/// installed from it.
/// </summary>
/// <remarks>One collection with <see cref="PublishedCopyTests"/>: both publish and pack the one MCP project.</remarks>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class ToolPackageTests
{
    private const string Configuration = PublishedCopyTests.Configuration;
    private const string PackageId = "Const24.GhidraSharp.Mcp";
    private const string BesideTheDll = "tools/net10.0/any/";

    // A Latin-1 letter and two CJK characters, and no space: the MCP client these tests drive a tool with starts it
    // through cmd, which parts an unquoted command at one.
    private const string OutsideEveryAnsiCodePage = "t\u00f6\u00f6l-\u5de5\u5177";

    [Fact]
    public async Task The_tool_package_carries_the_dist_servers_jars_and_nothing_a_publish_folder_was_left_holding()
    {
        // Packing a tool runs the Publish target and then packs every file under PublishDir, so whatever was in that
        // folder before would ride into the package: the server an earlier publish left in the default one, whose
        // argfile names this machine's Ghidra, or a file of an older build.
        var (repo, project, ghidra) = PublishedCopyTests.RequireBuiltCheckout();
        var dist = RequireDist();
        string[] thisMachine = [repo, ghidra, Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)];
        const string leftBehind = "left-by-an-older-build.txt";
        var defaultFolder = Path.Combine(project, "bin", Configuration, "net10.0", "publish");
        var packsOwnFolder = Path.Combine(project, "obj", Configuration, "tool-package");

        var feed = Directory.CreateTempSubdirectory("ghs_pack_").FullName;
        try
        {
            var (publishExit, publishOutput) = await CommandLine.RunAsync(
                "dotnet", ["publish", project, "-c", Configuration, "--no-build", "-nr:false"], repo);
            Assert.True(publishExit == 0, publishOutput);
            // The control: the publish left an argfile where a pack looked, and the search below finds this machine in it.
            var published = Path.Combine(defaultFolder, "ghidrasharp-server", "ghidrasharp-java.args");
            Assert.NotEmpty(NamedIn(File.ReadAllText(published), thisMachine));
            File.WriteAllText(Path.Combine(defaultFolder, leftBehind), "");
            File.WriteAllText(Path.Combine(Directory.CreateDirectory(packsOwnFolder).FullName, leftBehind), "");

            using var package = ZipFile.OpenRead(await PackAsync(repo, project, feed));
            var entries = package.Entries.Select(e => e.FullName).ToList();
            Assert.Contains(BesideTheDll + PublishedCopyTests.Dll, entries);
            Assert.DoesNotContain(entries, e => e.EndsWith(leftBehind, StringComparison.Ordinal));

            // The jars alone: the launchers and their README are for a server run by hand, which the tool never does,
            // and the server package has them.
            const string server = BesideTheDll + "ghidrasharp-server/";
            var packed = package.Entries.Where(e => e.FullName.StartsWith(server, StringComparison.Ordinal))
                .Select(e => $"{e.FullName[server.Length..]} {Sha256Of(e.Open())}").Order(StringComparer.Ordinal).ToList();
            var built = Directory.EnumerateFiles(dist, "*", SearchOption.AllDirectories)
                .Select(f => $"{Path.GetRelativePath(dist, f).Replace('\\', '/')} {Sha256Of(File.OpenRead(f))}").Order(StringComparer.Ordinal).ToList();
            Assert.Contains(built, f => f.StartsWith("lib/GhidraSharpServer-", StringComparison.Ordinal));
            Assert.Contains(built, f => !f.StartsWith("lib/", StringComparison.Ordinal));
            Assert.Equal(built.Where(f => f.StartsWith("lib/", StringComparison.Ordinal)), packed);

            Assert.DoesNotContain(entries, e => e.EndsWith(".args", StringComparison.OrdinalIgnoreCase));
            // An assembly and its symbols name their sources, which MappedSourcePathsTests reads in a Release build, and a
            // jar is compressed: everything else in the package is text this reads whole.
            string[] notRead = [".dll", ".pdb", ".jar"];
            var naming = package.Entries
                .Where(e => !notRead.Contains(Path.GetExtension(e.FullName), StringComparer.OrdinalIgnoreCase))
                .SelectMany(e => NamedIn(TextOf(e), thisMachine).Select(path => $"{e.FullName} names {path}"))
                .ToList();
            Assert.True(naming.Count == 0, "the tool package names this machine: " + string.Join("; ", naming));
        }
        finally
        {
            File.Delete(Path.Combine(defaultFolder, leftBehind));
            PublishedCopyTests.TryDelete(feed);
        }
    }

    // What a dist has to be is the server package's test, ServerPackageTests: one target refuses for both. This holds
    // the tool to that target.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_tool_package_with_no_server_jar_under_it_is_refused_and_the_refusal_names_installDist(bool withJar)
    {
        var (repo, project, _) = PublishedCopyTests.RequireBuiltCheckout();

        var work = Directory.CreateTempSubdirectory("ghs_toolpack_").FullName;
        try
        {
            // The control: this version's jar from these sources lets the pack through, and an empty lib/ does not.
            var dist = Directory.CreateDirectory(Path.Combine(work, "dist", "lib")).Parent!.FullName;
            var jar = withJar ? await PackableDist.LayForAsync(repo, dist) : null;
            var feed = Path.Combine(work, "feed");

            var (exit, output) = await CommandLine.RunAsync(
                "dotnet",
                ["pack", project, "-c", Configuration, "--no-build", "-o", feed, "-nr:false", $"-p:GhidraServerDistDir={dist}", DatedChangelogHeadingTests.RehearsalSwitch],
                repo);

            if (withJar)
            {
                Assert.True(exit == 0, output);
                using var package = ZipFile.OpenRead(Assert.Single(Directory.GetFiles(feed, "*.nupkg")));
                Assert.Contains(package.Entries, e => e.FullName == $"{BesideTheDll}ghidrasharp-server/lib/{jar}");
            }
            else
            {
                Assert.True(exit != 0, output);
                Assert.Contains("installDist", output, StringComparison.Ordinal);
                Assert.False(Directory.Exists(feed) && Directory.GetFiles(feed, "*.nupkg").Length > 0, "a package was written: " + output);
            }
        }
        finally
        {
            PublishedCopyTests.TryDelete(work);
        }
    }

    // A pack with no build takes the last build as it is. Under a suffix that build did not have, the package would be
    // named a candidate around an assembly that reports the release, and the other way round.
    [Theory]
    [InlineData("GhidraSharp.Mcp")]
    [InlineData("GhidraSharp")]
    public async Task A_pack_with_no_build_under_a_version_the_build_was_not_of_is_refused(string projectFolder)
    {
        var (repo, _, _) = PublishedCopyTests.RequireBuiltCheckout();
        RequireDist();

        var feed = Directory.CreateTempSubdirectory("ghs_pack_").FullName;
        try
        {
            // The control is every other pack of this class: the same line with no suffix packs.
            var (exit, output) = await CommandLine.RunAsync(
                "dotnet",
                ["pack", Path.Combine(repo, "src", projectFolder), "-c", Configuration, "--no-build", "-o", feed, "-nr:false", "-p:VersionSuffix=rc.2",
                    DatedChangelogHeadingTests.RehearsalSwitch],
                repo);

            Assert.True(exit != 0, output);
            Assert.Contains("--no-build", output, StringComparison.Ordinal);
            Assert.True(Directory.GetFiles(feed, "*.nupkg").Length == 0, "a package was written: " + output);
        }
        finally
        {
            PublishedCopyTests.TryDelete(feed);
        }
    }

    // `dotnet pack` publishes into a folder of its own through a property only the CLI sets. A pack through msbuild
    // publishes a server, argfile and all, into the default folder and makes the package from it.
    [Fact]
    public async Task A_pack_through_msbuild_is_refused_rather_than_carry_the_server_its_own_publish_lays_down()
    {
        var (repo, project, _) = PublishedCopyTests.RequireBuiltCheckout();
        RequireDist();

        var feed = Directory.CreateTempSubdirectory("ghs_pack_").FullName;
        try
        {
            var (exit, output) = await CommandLine.RunAsync(
                "dotnet",
                ["msbuild", project, "-t:Pack", $"-p:Configuration={Configuration}", "-p:NoBuild=true", $"-p:PackageOutputPath={feed}", "-nr:false",
                    DatedChangelogHeadingTests.RehearsalSwitch],
                repo);

            Assert.True(exit != 0, output);
            Assert.Contains("`dotnet pack`", output, StringComparison.Ordinal);
            Assert.True(Directory.GetFiles(feed, "*.nupkg").Length == 0, "a package was written: " + output);
        }
        finally
        {
            PublishedCopyTests.TryDelete(feed);
        }
    }

    [Fact]
    public async Task A_tool_installed_from_its_package_runs_a_program_on_the_server_beside_its_dll_unless_another_is_named()
    {
        var (repo, project, ghidra) = PublishedCopyTests.RequireBuiltCheckout();
        RequireDist();

        var work = Directory.CreateTempSubdirectory("ghs_tool_").FullName;
        // The tool, its Ghidra and the run's files under a folder no ANSI code page writes, as all of them are under a
        // profile named so: the classpath of a start is not on java's command line, which that code page reads (B55).
        var odd = Directory.CreateDirectory(Path.Combine(work, OutsideEveryAnsiCodePage)).FullName;
        var ghidraThere = Path.Combine(odd, "ghidra");
        try
        {
            FolderLink.Create(ghidraThere, ghidra);
            var feed = Path.Combine(work, "feed");
            var (tool, toolFolder) = await InstallAsync(work, feed, VersionOf(await PackAsync(repo, project, feed)), OutsideEveryAnsiCodePage);

            // No flag names a server: the start finds the one the package laid beside the dll.
            var (info, _) = await PublishedCopyTests.ServerInfoAsync(work, [tool], ["--ghidra", ghidraThere]);
            var found = info.GetProperty("server");
            Assert.Equal(nameof(ServerSource.BesideApp), found.GetProperty("source").GetString());
            var beside = found.GetProperty("path").GetString()!;
            var spelled = beside.Replace('\\', '/').TrimEnd('/');
            var inTheTool = spelled.IndexOf($"/{toolFolder}/", StringComparison.OrdinalIgnoreCase);
            Assert.True(inTheTool >= 0, $"{beside} is not in the installed tool's folder {toolFolder}");
            Assert.Empty(found.GetProperty("passed_over").EnumerateArray());
            // The command line of a start from there is one java on this machine takes.
            Assert.Equal("ok", CheckOf(info, "command_line").GetProperty("status").GetString());

            // The server is named from the tool's folder down: the temp path above it can be spelled shorter than the
            // JVM logs it.
            PublishedCopyTests.AssertRanOnlyFrom(
                spelled[(inTheTool + 1)..], repo, await PublishedCopyTests.ClassSourcesOfARunAsync(odd, [tool], ["--ghidra", ghidraThere]));

            // A server a flag or the environment names still wins over it (D30), and the reply says which one lost. This
            // one holds no jar, as a host entry kept from 0.7.x names a server of no wire revision: the way out the
            // check gives is the server beside the dll, which is there to take.
            var other = Directory.CreateDirectory(Path.Combine(work, "other", "lib")).Parent!.FullName;
            var argFile = Path.Combine(work, "elsewhere", "other.args");
            Directory.CreateDirectory(Path.GetDirectoryName(argFile)!);
            File.WriteAllText(argFile, "");
            (string Source, string[] Locator, string? Variable)[] named =
            [
                (nameof(ServerSource.ServerDirectoryOption), ["--server-dir", other], null),
                (nameof(ServerSource.ArgFileOption), ["--argfile", argFile], null),
                (nameof(ServerSource.EnvironmentVariable), [], other),
            ];
            foreach (var (source, locator, variable) in named)
            {
                var (reply, _) = await PublishedCopyTests.ServerInfoAsync(work, [tool], [.. locator, "--ghidra", ghidra], variable);
                Assert.Equal(source, reply.GetProperty("server").GetProperty("source").GetString());
                Assert.Equal([beside], reply.GetProperty("server").GetProperty("passed_over").EnumerateArray().Select(p => p.GetString()));
                var wire = CheckOf(reply, "server_wire");
                Assert.Equal("failed", wire.GetProperty("status").GetString());
                Assert.Contains("beside this dll", wire.GetProperty("remedy").GetString(), StringComparison.Ordinal);
            }

            // A flag kept from 0.7.x can also name a server that is gone, and the way out is the same.
            var gone = Path.Combine(work, "gone");
            foreach (var locator in (string[][])[["--server-dir", gone], ["--argfile", Path.Combine(gone, "java.args")]])
            {
                var (reply, _) = await PublishedCopyTests.ServerInfoAsync(work, [tool], [.. locator, "--ghidra", ghidra]);
                var server = CheckOf(reply, "server");
                Assert.Equal("failed", server.GetProperty("status").GetString());
                Assert.Contains("leave it out for the server beside this dll", server.GetProperty("remedy").GetString(), StringComparison.Ordinal);
            }
        }
        finally
        {
            FolderLink.Remove(ghidraThere);
            PublishedCopyTests.TryDelete(work);
        }
    }

    // A candidate is this tree packed under another version, so what answers a host has to say which of the two it is.
    // The suffix goes into the assembly, so this pack builds, under an artifacts path of its own: the tree's build is
    // what the rest of the suite runs from.
    [Fact]
    public async Task A_candidate_packed_with_a_version_suffix_installs_and_reports_itself_under_the_suffixed_version_and_its_commit()
    {
        var (repo, project, ghidra) = PublishedCopyTests.RequireBuiltCheckout();
        RequireDist();
        Prerequisite.Require(CommandLine.IsAvailable("git"), "git is not on PATH: the test reads the commit the candidate is packed from");

        var work = Directory.CreateTempSubdirectory("ghs_candidate_").FullName;
        try
        {
            var feed = Path.Combine(work, "feed");
            var (headExit, head) = await CommandLine.RunAsync("git", ["rev-parse", "HEAD"], repo);
            Assert.True(headExit == 0, head);
            var (exit, output) = await CommandLine.RunAsync(
                "dotnet",
                ["pack", project, "-c", Configuration, "--artifacts-path", Path.Combine(work, "artifacts"), "-o", feed, "-nr:false",
                    "-p:VersionSuffix=rc.7", DatedChangelogHeadingTests.RehearsalSwitch],
                repo);
            Assert.True(exit == 0, output);
            var candidate = VersionOf(Assert.Single(Directory.GetFiles(feed, "*.nupkg")));
            Assert.Matches(@"^[0-9]+\.[0-9]+\.[0-9]+-rc\.7$", candidate);

            var (tool, _) = await InstallAsync(work, feed, candidate);
            var (info, handshake) = await PublishedCopyTests.ServerInfoAsync(work, [tool], ["--ghidra", ghidra]);

            Assert.Equal(candidate, info.GetProperty("version").GetString());
            Assert.Equal(candidate, handshake);
            // A suffix does not say which commit a candidate is of, and a host can be handed an earlier pack of the
            // same one from its packages folder: the commit is what the reply is read for.
            Assert.Equal(head.Trim(), info.GetProperty("source_revision").GetString());
            Assert.Equal(nameof(ServerSource.BesideApp), info.GetProperty("server").GetProperty("source").GetString());
        }
        finally
        {
            PublishedCopyTests.TryDelete(work);
        }
    }

    // The installed dist, refused where it is not of the sources the tree holds (D248), as the pack refuses one of another
    // commit (D165).
    private static string RequireDist()
    {
        var dist = RepoLayout.Dist;
        Prerequisite.Require(dist is not null && Directory.Exists(Path.Combine(dist, "lib")), "run `./gradlew installDist` in server/: the tool packs that dist");
        return dist!;
    }

    // --no-build: the pack reuses the build this suite already ran from.
    private static async Task<string> PackAsync(string repo, string project, string feed)
    {
        var (exit, output) = await CommandLine.RunAsync(
            "dotnet", ["pack", project, "-c", Configuration, "--no-build", "-o", feed, "-nr:false", DatedChangelogHeadingTests.RehearsalSwitch], repo);
        Assert.True(exit == 0, output);
        return Assert.Single(Directory.GetFiles(feed, "*.nupkg"));
    }

    private static JsonElement CheckOf(JsonElement serverInfo, string name) =>
        serverInfo.GetProperty("checks").EnumerateArray().Single(c => c.GetProperty("name").GetString() == name);

    private static string VersionOf(string package) => Path.GetFileNameWithoutExtension(package)[(PackageId.Length + 1)..];

    // Into a tool path of this test's own, from a config that names only the feed, with a packages folder of its own:
    // the user's holds what a release installs, and a package of this version left there would pass for the published one.
    private static async Task<(string Command, string Folder)> InstallAsync(string work, string feed, string version, string under = "")
    {
        var config = Path.Combine(work, "nuget.config");
        new XElement("configuration", new XElement("packageSources", new XElement("clear"), new XElement("add", new XAttribute("key", "feed"), new XAttribute("value", feed))))
            .Save(config);
        var folder = $"tool-{Guid.NewGuid():N}";
        var toolPath = Path.Combine(work, under, folder);

        var (exit, output) = await CommandLine.RunAsync(
            "dotnet",
            ["tool", "install", PackageId, "--tool-path", toolPath, "--version", version, "--configfile", config],
            work,
            withVariables: new Dictionary<string, string> { ["NUGET_PACKAGES"] = Path.Combine(work, "packages") });
        Assert.True(exit == 0, output);

        var command = Path.Combine(toolPath, OperatingSystem.IsWindows() ? "ghidrasharp-mcp.exe" : "ghidrasharp-mcp");
        Assert.True(File.Exists(command), $"the install left no {command}:\n{output}");
        return (command, folder);
    }

    // Which of the paths the text names, however it writes its slashes and its case.
    private static List<string> NamedIn(string text, string[] paths)
    {
        var read = text.Replace('\\', '/');
        return [.. paths.Where(p => read.Contains(p.Replace('\\', '/').TrimEnd('/'), StringComparison.OrdinalIgnoreCase))];
    }

    private static string TextOf(ZipArchiveEntry entry)
    {
        using var reader = new StreamReader(entry.Open(), Encoding.UTF8);
        return reader.ReadToEnd();
    }

    private static string Sha256Of(Stream stream)
    {
        using (stream)
        {
            return Convert.ToHexStringLower(SHA256.HashData(stream));
        }
    }
}

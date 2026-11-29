using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// The MCP tool's package carries its own Java server (D162): the dist <c>installDist</c> makes, beside the dll, where a
/// start finds it with no flag. Packs this checkout's build, reads the package, and runs the tool installed from it.
/// </summary>
/// <remarks>One collection with <see cref="PublishedCopyTests"/>: both publish and pack the one MCP project.</remarks>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class ToolPackageTests
{
    private const string Configuration = PublishedCopyTests.Configuration;
    private const string PackageId = "Const24.GhidraSharp.Mcp";
    private const string BesideTheDll = "tools/net10.0/any/";

    [Fact]
    public async Task The_tool_package_carries_the_dist_server_and_no_argfile_even_after_a_publish_to_the_default_folder()
    {
        // Packing a tool runs the Publish target and then packs all of PublishDir, so the server an earlier publish
        // left there, whose argfile names this machine's Ghidra, would ride into the package beside the dist's.
        var (repo, project, ghidra) = PublishedCopyTests.RequireBuiltCheckout();
        var dist = RequireDist(repo);
        string[] thisMachine = [repo, ghidra, Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)];

        var feed = Directory.CreateTempSubdirectory("ghs_pack_").FullName;
        try
        {
            var (publishExit, publishOutput) = await CommandLine.RunAsync(
                "dotnet", ["publish", project, "-c", Configuration, "--no-build", "-nr:false"], repo);
            Assert.True(publishExit == 0, publishOutput);
            // The control: the publish left an argfile where a pack looks, and the search below finds this machine in it.
            var published = Path.Combine(project, "bin", Configuration, "net10.0", "publish", "ghidrasharp-server", "ghidrasharp-java.args");
            Assert.NotEmpty(NamedIn(File.ReadAllText(published), thisMachine));

            using var package = ZipFile.OpenRead(await PackAsync(repo, project, feed));
            var entries = package.Entries.Select(e => e.FullName).ToList();
            Assert.Contains(BesideTheDll + PublishedCopyTests.Dll, entries);

            const string server = BesideTheDll + "ghidrasharp-server/";
            var packed = package.Entries.Where(e => e.FullName.StartsWith(server, StringComparison.Ordinal))
                .Select(e => $"{e.FullName[server.Length..]} {Sha256Of(e.Open())}").Order(StringComparer.Ordinal).ToList();
            var built = Directory.EnumerateFiles(dist, "*", SearchOption.AllDirectories)
                .Select(f => $"{Path.GetRelativePath(dist, f).Replace('\\', '/')} {Sha256Of(File.OpenRead(f))}").Order(StringComparer.Ordinal).ToList();
            Assert.Contains(built, f => f.StartsWith("lib/GhidraSharpServer-", StringComparison.Ordinal));
            Assert.Equal(built, packed);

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
            PublishedCopyTests.TryDelete(feed);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_tool_package_with_no_dist_under_it_is_refused_and_the_refusal_names_installDist(bool withLib)
    {
        var (repo, project, _) = PublishedCopyTests.RequireBuiltCheckout();

        var work = Directory.CreateTempSubdirectory("ghs_toolpack_").FullName;
        try
        {
            // The control: a dist is a folder with lib/ in it, and that alone lets the pack through.
            var dist = Directory.CreateDirectory(Path.Combine(work, "dist")).FullName;
            if (withLib)
            {
                File.WriteAllText(Path.Combine(Directory.CreateDirectory(Path.Combine(dist, "lib")).FullName, "server.jar"), "");
            }
            var feed = Path.Combine(work, "feed");

            var (exit, output) = await CommandLine.RunAsync(
                "dotnet",
                ["pack", project, "-c", Configuration, "--no-build", "-o", feed, "-nr:false", $"-p:GhidraServerDistDir={dist}", DatedChangelogHeadingTests.RehearsalSwitch],
                repo);

            if (withLib)
            {
                Assert.True(exit == 0, output);
                using var package = ZipFile.OpenRead(Assert.Single(Directory.GetFiles(feed, "*.nupkg")));
                Assert.Contains(package.Entries, e => e.FullName == BesideTheDll + "ghidrasharp-server/lib/server.jar");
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

    // `dotnet pack` keeps a published server out through a property only the CLI sets. A pack through msbuild publishes
    // one, argfile and all, into the folder the package is made from.
    [Fact]
    public async Task A_pack_through_msbuild_is_refused_rather_than_carry_the_server_its_own_publish_lays_down()
    {
        var (repo, project, _) = PublishedCopyTests.RequireBuiltCheckout();
        RequireDist(repo);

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
        RequireDist(repo);

        var work = Directory.CreateTempSubdirectory("ghs_tool_").FullName;
        try
        {
            var feed = Path.Combine(work, "feed");
            var (tool, toolFolder) = await InstallAsync(work, feed, VersionOf(await PackAsync(repo, project, feed)));

            // No flag names a server: the start finds the one the package laid beside the dll.
            var (info, _) = await PublishedCopyTests.ServerInfoAsync(work, [tool], ["--ghidra", ghidra]);
            var found = info.GetProperty("server");
            Assert.Equal(nameof(ServerSource.BesideApp), found.GetProperty("source").GetString());
            var beside = found.GetProperty("path").GetString()!;
            var spelled = beside.Replace('\\', '/').TrimEnd('/');
            var inTheTool = spelled.IndexOf($"/{toolFolder}/", StringComparison.OrdinalIgnoreCase);
            Assert.True(inTheTool >= 0, $"{beside} is not in the installed tool's folder {toolFolder}");
            Assert.Empty(found.GetProperty("passed_over").EnumerateArray());

            // The server is named from the tool's folder down: the temp path above it can be spelled shorter than the
            // JVM logs it.
            PublishedCopyTests.AssertRanOnlyFrom(
                spelled[(inTheTool + 1)..], repo, await PublishedCopyTests.ClassSourcesOfARunAsync(work, [tool], ["--ghidra", ghidra]));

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
                var wire = reply.GetProperty("checks").EnumerateArray().Single(c => c.GetProperty("name").GetString() == "server_wire");
                Assert.Equal("failed", wire.GetProperty("status").GetString());
                Assert.Contains("beside this dll", wire.GetProperty("remedy").GetString(), StringComparison.Ordinal);
            }
        }
        finally
        {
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
        RequireDist(repo);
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
            // Two candidates can be packed under one suffix, and the commit is what tells them apart.
            Assert.Equal(head.Trim(), info.GetProperty("source_revision").GetString());
            Assert.Equal(nameof(ServerSource.BesideApp), info.GetProperty("server").GetProperty("source").GetString());
        }
        finally
        {
            PublishedCopyTests.TryDelete(work);
        }
    }

    private static string RequireDist(string repo)
    {
        var dist = Path.Combine(repo, "server", "build", "install", "ghidrasharp-server");
        Prerequisite.Require(Directory.Exists(Path.Combine(dist, "lib")), "run `./gradlew installDist` in server/: the tool packs that dist");
        return dist;
    }

    // --no-build: the pack reuses the build this suite already ran from.
    private static async Task<string> PackAsync(string repo, string project, string feed)
    {
        var (exit, output) = await CommandLine.RunAsync(
            "dotnet", ["pack", project, "-c", Configuration, "--no-build", "-o", feed, "-nr:false", DatedChangelogHeadingTests.RehearsalSwitch], repo);
        Assert.True(exit == 0, output);
        return Assert.Single(Directory.GetFiles(feed, "*.nupkg"));
    }

    private static string VersionOf(string package) => Path.GetFileNameWithoutExtension(package)[(PackageId.Length + 1)..];

    // Into a tool path of this test's own, from a config that names only the feed, with a packages folder of its own:
    // the user's holds what a release installs, and a package of this version left there would pass for the published one.
    private static async Task<(string Command, string Folder)> InstallAsync(string work, string feed, string version)
    {
        var config = Path.Combine(work, "nuget.config");
        new XElement("configuration", new XElement("packageSources", new XElement("clear"), new XElement("add", new XAttribute("key", "feed"), new XAttribute("value", feed))))
            .Save(config);
        var folder = $"tool-{Guid.NewGuid():N}";
        var toolPath = Path.Combine(work, folder);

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

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// The records <c>writeServerArgs</c> and <c>installDist</c> keep of what the argfile's build and the dist are made from,
/// each read as the integration tests read it before they start that build. On a copy of the sources and of that build's
/// record alone, so no test edits the tree or rebuilds it, and a check that read the other build's record finds none.
/// </summary>
[Trait("Category", "Integration")]
public sealed class ServerBuildTests
{
    private const string Server = "server/src/main/java/io/github/const24/ghidrasharp/server/GhidraSharpServer.java";

    // The copy's every file is written now, as a checkout writes it, and the record agrees with it all the same: the
    // record Gradle wrote and this side's reading of the files hash alike, and no file time enters.
    [Theory]
    [InlineData(false, "the server in server/build was built from other sources")]
    [InlineData(true, "the dist in server/build/install was built from other sources")]
    public void A_build_is_refused_once_a_source_differs_from_what_it_was_built_from_and_not_once_the_content_is_back(bool dist, string named)
    {
        var built = dist ? ServerBuild.Built.Dist : ServerBuild.Built.ArgFile;
        var root = CopyOfTheSourcesAndTheRecord(dist);
        try
        {
            Assert.Null(ServerBuild.Stale(root, built));

            var server = Path.Combine(root, Server);
            var content = File.ReadAllBytes(server);
            File.AppendAllText(server, "// edited after the build\n");
            var stale = ServerBuild.Stale(root, built);
            Assert.NotNull(stale);
            Assert.StartsWith(named, stale, StringComparison.Ordinal);
            Assert.Contains(Server, stale, StringComparison.Ordinal);
            Assert.Contains("run `cd server && ./gradlew writeServerArgs installDist`", stale, StringComparison.Ordinal);

            File.WriteAllBytes(server, content);
            Assert.Null(ServerBuild.Stale(root, built));

            File.WriteAllText(Path.Combine(root, "proto", "added.proto"), "syntax = \"proto3\";\n");
            Assert.Contains("proto/added.proto", ServerBuild.Stale(root, built), StringComparison.Ordinal);
            File.Delete(Path.Combine(root, "proto", "added.proto"));
            File.Delete(Path.Combine(root, "server", "src", "main", "resources", "wire-revision"));
            Assert.Contains("server/src/main/resources/wire-revision", ServerBuild.Stale(root, built), StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    // A build from before the record, or one whose record went, says nothing of its sources.
    [Theory]
    [InlineData(false, "server/build holds no ghidrasharp-sources.sha256, so nothing says what sources its server")]
    [InlineData(true, "server/build/install holds no ghidrasharp-sources.sha256, so nothing says what sources its dist")]
    public void A_build_with_no_record_of_its_sources_is_refused(bool dist, string named)
    {
        var built = dist ? ServerBuild.Built.Dist : ServerBuild.Built.ArgFile;
        var root = CopyOfTheSourcesAndTheRecord(dist);
        try
        {
            File.Delete(RecordOf(root, dist));

            Assert.Equal(
                named + " was built from; run `cd server && ./gradlew writeServerArgs installDist`",
                ServerBuild.Stale(root, built));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    // Where each build's task writes its record, spelled here as build.gradle spells it, apart from the check that reads it.
    private static string RecordOf(string root, bool dist) =>
        dist ? Path.Combine(root, "server", "build", "install", ServerBuild.RecordName) : Path.Combine(root, "server", "build", ServerBuild.RecordName);

    private static string CopyOfTheSourcesAndTheRecord(bool dist)
    {
        var tree = RepoLayout.Root;
        Prerequisite.Require(
            tree is not null && File.Exists(RecordOf(tree, dist)),
            "set GHIDRA_INSTALL_DIR + JAVA_HOME and run `cd server && ./gradlew writeServerArgs installDist`");
        var root = Directory.CreateTempSubdirectory("ghs_server_build_").FullName;
        Copy(Path.Combine(tree!, "server", "src", "main"), Path.Combine(root, "server", "src", "main"));
        Copy(Path.Combine(tree!, "proto"), Path.Combine(root, "proto"));
        Directory.CreateDirectory(Path.GetDirectoryName(RecordOf(root, dist))!);
        File.WriteAllBytes(Path.Combine(root, "server", "build.gradle"), File.ReadAllBytes(Path.Combine(tree!, "server", "build.gradle")));
        File.Copy(RecordOf(tree!, dist), RecordOf(root, dist));
        return root;
    }

    // Each file written anew rather than copied, so none keeps the time it has in the tree.
    private static void Copy(string from, string to)
    {
        foreach (var file in Directory.EnumerateFiles(from, "*", SearchOption.AllDirectories))
        {
            var target = Path.Combine(to, Path.GetRelativePath(from, file));
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            File.WriteAllBytes(target, File.ReadAllBytes(file));
        }
    }
}

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// The record <c>writeServerArgs</c> keeps of what the server build is made from, read as the integration tests read it
/// before they start that build. On a copy of the sources and of the record, so no test edits the tree or rebuilds it.
/// </summary>
[Trait("Category", "Integration")]
public sealed class ServerBuildTests
{
    private const string Server = "server/src/main/java/io/github/const24/ghidrasharp/server/GhidraSharpServer.java";

    // The copy's every file is written now, as a checkout writes it, and the record agrees with it all the same: the
    // record Gradle wrote and this side's reading of the files hash alike, and no file time enters.
    [Fact]
    public void A_build_is_refused_once_a_source_differs_from_what_it_was_built_from_and_not_once_the_content_is_back()
    {
        var root = CopyOfTheSourcesAndTheRecord();
        try
        {
            Assert.Null(ServerBuild.Stale(root));

            var server = Path.Combine(root, Server);
            var content = File.ReadAllBytes(server);
            File.AppendAllText(server, "// edited after the build\n");
            var stale = ServerBuild.Stale(root);
            Assert.NotNull(stale);
            Assert.Contains(Server, stale, StringComparison.Ordinal);
            Assert.Contains("run `cd server && ./gradlew writeServerArgs installDist`", stale, StringComparison.Ordinal);

            File.WriteAllBytes(server, content);
            Assert.Null(ServerBuild.Stale(root));

            File.WriteAllText(Path.Combine(root, "proto", "added.proto"), "syntax = \"proto3\";\n");
            Assert.Contains("proto/added.proto", ServerBuild.Stale(root), StringComparison.Ordinal);
            File.Delete(Path.Combine(root, "proto", "added.proto"));
            File.Delete(Path.Combine(root, "server", "src", "main", "resources", "wire-revision"));
            Assert.Contains("server/src/main/resources/wire-revision", ServerBuild.Stale(root), StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    // A build from before the record, or one whose record went, says nothing of its sources.
    [Fact]
    public void A_build_with_no_record_of_its_sources_is_refused()
    {
        var root = CopyOfTheSourcesAndTheRecord();
        try
        {
            File.Delete(ServerBuild.RecordPath(root));

            Assert.Contains(
                "holds no ghidrasharp-sources.sha256, so nothing says what sources its server was built from; run " +
                "`cd server && ./gradlew writeServerArgs installDist`",
                ServerBuild.Stale(root),
                StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    private static string CopyOfTheSourcesAndTheRecord()
    {
        var tree = RepoLayout.Root;
        Prerequisite.Require(
            tree is not null && File.Exists(ServerBuild.RecordPath(tree)),
            "set GHIDRA_INSTALL_DIR + JAVA_HOME and run `cd server && ./gradlew writeServerArgs`");
        var root = Directory.CreateTempSubdirectory("ghs_server_build_").FullName;
        Copy(Path.Combine(tree!, "server", "src", "main"), Path.Combine(root, "server", "src", "main"));
        Copy(Path.Combine(tree!, "proto"), Path.Combine(root, "proto"));
        Directory.CreateDirectory(Path.Combine(root, "server", "build"));
        File.WriteAllBytes(Path.Combine(root, "server", "build.gradle"), File.ReadAllBytes(Path.Combine(tree!, "server", "build.gradle")));
        File.Copy(ServerBuild.RecordPath(tree!), ServerBuild.RecordPath(root));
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

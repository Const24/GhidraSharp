namespace Const24.GhidraSharp.Tests.Unit;

// GHIDRASHARP_SERVER_DIR is process-global; xUnit runs test classes in parallel. Every
// test that sets or reads it must sit in this collection so they serialize.
[CollectionDefinition("GHIDRASHARP_SERVER_DIR")]
public sealed class ServerDirEnvVarSerialization { }

[Collection("GHIDRASHARP_SERVER_DIR")]
public sealed class ServerResolutionTests
{
    [Fact]
    public void Locate_says_which_server_won_and_which_it_passed_over()
    {
        // D30's trap: the environment beat the folder beside the app without a word, and a stale one ran.
        var tmp = Directory.CreateTempSubdirectory("ghs_srv_").FullName;
        Directory.CreateDirectory(Path.Combine(tmp, "lib"));
        try
        {
            using var env = new EnvVarScope("GHIDRASHARP_SERVER_DIR", tmp);

            var byEnvironment = GhidraServer.Locate(new GhidraServerOptions());
            var byArgFile = GhidraServer.Locate(new GhidraServerOptions { ArgFile = "some.args" });

            Assert.Equal(ServerSource.EnvironmentVariable, byEnvironment.Source);
            Assert.Equal(Path.GetFullPath(tmp), byEnvironment.Path);
            Assert.Equal(ServerSource.ArgFileOption, byArgFile.Source);
            Assert.Equal(Path.GetFullPath("some.args"), byArgFile.Path);
            Assert.Contains(Path.GetFullPath(tmp), byArgFile.PassedOver);
        }
        finally
        {
            Directory.Delete(tmp, recursive: true);
        }
    }

    [Fact]
    public void One_server_reached_two_ways_is_not_passed_over()
    {
        // A flag naming the folder the launch would find anyway: the report said a server had lost when none had.
        var tmp = Directory.CreateTempSubdirectory("ghs_srv_").FullName;
        Directory.CreateDirectory(Path.Combine(tmp, "lib"));
        try
        {
            using var env = new EnvVarScope("GHIDRASHARP_SERVER_DIR", tmp);
            var spelledOtherwise = (OperatingSystem.IsWindows() ? tmp.ToUpperInvariant() : tmp) + Path.DirectorySeparatorChar;

            Assert.Empty(GhidraServer.Locate(new GhidraServerOptions { ServerDirectory = spelledOtherwise }).PassedOver);
            Assert.Empty(GhidraServer.Locate(new GhidraServerOptions { ArgFile = Path.Combine(tmp, "ghidrasharp-java.args") }).PassedOver);
        }
        finally
        {
            Directory.Delete(tmp, recursive: true);
        }
    }

    [Fact]
    public void A_Ghidra_folder_with_no_Ghidra_in_it_fails_the_launch()
    {
        // It passed, gave an empty list of jars, and the JVM then failed on a class it could not name a reason for.
        var server = Directory.CreateTempSubdirectory("ghs_srv_").FullName;
        Directory.CreateDirectory(Path.Combine(server, "lib"));
        var notGhidra = Directory.CreateTempSubdirectory("ghs_not_ghidra_").FullName;

        Assert.Throws<DirectoryNotFoundException>(
            () => GhidraServer.BuildLaunchArgs(new GhidraServerOptions { ServerDirectory = server, GhidraInstallDir = notGhidra }));
    }

    [Fact]
    public void Explicit_ServerDirectory_is_returned_as_a_full_path()
    {
        var dir = GhidraServer.ResolveServerDirectory(new GhidraServerOptions { ServerDirectory = "some/dir" });
        Assert.Equal(Path.GetFullPath("some/dir"), dir);
    }

    [Fact]
    public void GHIDRASHARP_SERVER_DIR_is_used_when_it_has_a_lib_folder()
    {
        var tmp = Directory.CreateTempSubdirectory("ghs_srv_").FullName;
        Directory.CreateDirectory(Path.Combine(tmp, "lib"));
        try
        {
            using var env = new EnvVarScope("GHIDRASHARP_SERVER_DIR", tmp);
            Assert.Equal(Path.GetFullPath(tmp), GhidraServer.ResolveServerDirectory(new GhidraServerOptions()));
        }
        finally
        {
            Directory.Delete(tmp, recursive: true);
        }
    }

    [Fact]
    public void A_GHIDRASHARP_SERVER_DIR_without_a_lib_folder_is_ignored()
    {
        var tmp = Directory.CreateTempSubdirectory("ghs_srv_").FullName; // no lib/
        try
        {
            using var env = new EnvVarScope("GHIDRASHARP_SERVER_DIR", tmp);
            // no lib/ in the env dir, and the test host has no server folder beside it
            Assert.Null(GhidraServer.ResolveServerDirectory(new GhidraServerOptions()));
        }
        finally
        {
            Directory.Delete(tmp, recursive: true);
        }
    }

    [Fact]
    public void The_README_quickstart_call_shape_still_exists()
    {
        // README's first snippet — the first thing a new user copies — is `await GhidraServer.StartAsync()`
        // with no arguments. It once required options and therefore did not compile; nothing caught that,
        // because the repo's own code always passes them. Held as a delegate: this pins the signature at
        // compile time without launching a JVM.
        Func<Task<GhidraServer>> quickstart = () => GhidraServer.StartAsync();
        Assert.NotNull(quickstart);

        // And the batteries-included path it relies on: nothing configured, nothing found, one clear error.
        using var env = new EnvVarScope("GHIDRASHARP_SERVER_DIR", null);
        var ex = Assert.Throws<InvalidOperationException>(() => GhidraServer.BuildLaunchArgs(new GhidraServerOptions()));
        Assert.Contains("Const24.GhidraSharp.Server", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void An_explicit_ArgFile_beats_a_set_GHIDRASHARP_SERVER_DIR()
    {
        // The env dir is valid (has lib/), so it would win as an ambient fallback —
        // but an explicit ArgFile is a configured launch and must take precedence.
        var envDir = Directory.CreateTempSubdirectory("ghs_srv_").FullName;
        Directory.CreateDirectory(Path.Combine(envDir, "lib"));
        var argFile = Path.GetTempFileName();
        try
        {
            using var env = new EnvVarScope("GHIDRASHARP_SERVER_DIR", envDir);
            var args = GhidraServer.BuildLaunchArgs(new GhidraServerOptions { ArgFile = argFile });
            Assert.Equal("@" + Path.GetFullPath(argFile), args[^1]);
            Assert.DoesNotContain("-cp", args);
        }
        finally
        {
            File.Delete(argFile);
            Directory.Delete(envDir, recursive: true);
        }
    }
}

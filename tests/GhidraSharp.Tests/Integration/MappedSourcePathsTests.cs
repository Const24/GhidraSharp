namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// A Release build of a packable project maps its source paths to /_/ through the git checkout's root, and a tree that
/// is no checkout, such as an archive's extract, built and packed with this machine's paths in the assembly and said
/// nothing. Builds a one-file project under this repository's build files, in a folder of its own.
/// </summary>
[Trait("Category", "Integration")]
public sealed class MappedSourcePathsTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_deterministic_build_outside_a_git_checkout_is_refused(bool checkout)
    {
        var repo = RepoLayout.Root;
        Prerequisite.Require(repo is not null, "run from the repo");
        Prerequisite.Require(CommandLine.IsAvailable("dotnet") && CommandLine.IsAvailable("git"), "dotnet and git must be on PATH");

        var work = Directory.CreateTempSubdirectory("ghs_mapped_").FullName;
        try
        {
            foreach (var file in new[] { "Directory.Build.props", "Directory.Packages.props", "global.json", "nuget.config" })
            {
                File.Copy(Path.Combine(repo!, file), Path.Combine(work, file));
            }
            File.WriteAllText(
                Path.Combine(work, "Probe.csproj"),
                "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup></Project>");
            File.WriteAllText(Path.Combine(work, "Probe.cs"), "namespace Probe;\n\ninternal static class Empty;\n");
            if (checkout)
            {
                // The control: the same tree as a checkout with one commit builds.
                foreach (var step in new[] { new[] { "init", "-q" }, ["add", "."], ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "t"] })
                {
                    var (gitExit, gitOutput) = await CommandLine.RunAsync("git", step, work);
                    Assert.True(gitExit == 0, gitOutput);
                }
            }

            var (exit, output) = await CommandLine.RunAsync(
                "dotnet", ["build", "Probe.csproj", "-c", "Release", "-p:ContinuousIntegrationBuild=true", "-nr:false"], work);

            if (checkout)
            {
                Assert.True(exit == 0, output);
            }
            else
            {
                Assert.True(exit != 0, output);
                Assert.Contains("Build and pack from a git clone", output, StringComparison.Ordinal);
            }
        }
        finally
        {
            foreach (var file in Directory.EnumerateFiles(work, "*", SearchOption.AllDirectories))
            {
                File.SetAttributes(file, FileAttributes.Normal);
            }
            Directory.Delete(work, recursive: true);
        }
    }
}

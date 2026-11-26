namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>
/// A NUL byte makes git take a source file for binary: the file is kept outside the line-ending rule, and whatever
/// skips binary files, a diff, a grep or a scan of outgoing text, can pass over it. An editor does not show the byte,
/// so only a read of the bytes finds it.
/// </summary>
public sealed class TrackedFilesTests
{
    private const string WrapperJar = "server/gradle/wrapper/gradle-wrapper.jar";

    [Fact]
    public async Task No_tracked_file_but_the_Gradle_wrapper_jar_holds_a_NUL()
    {
        var repo = RepoLayout.Root;
        Prerequisite.Require(repo is not null, "run from the repo");
        Prerequisite.Require(CommandLine.IsAvailable("git"), "git must be on PATH");
        // -z: the names come unquoted, whatever their characters.
        var (exit, listed) = await CommandLine.RunAsync("git", ["ls-files", "-z"], repo!);
        Prerequisite.Require(exit == 0, "the tracked files come from a git checkout: " + listed.Trim());

        var holders = listed
            .Split('\0', StringSplitOptions.RemoveEmptyEntries)
            // A tracked file deleted in the working tree has no bytes to read, and git status already shows it.
            .Where(file => File.Exists(Path.Combine(repo!, file)) && File.ReadAllBytes(Path.Combine(repo!, file)).Contains((byte)0))
            .ToList();

        // The jar is the positive control: a scan that read nothing would report nothing for ever.
        Assert.Contains(WrapperJar, holders);
        holders.Remove(WrapperJar);
        Assert.True(holders.Count == 0, "write the NUL as an escape in: " + string.Join(", ", holders));
    }
}

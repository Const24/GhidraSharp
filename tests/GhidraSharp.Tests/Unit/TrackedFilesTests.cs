namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>
/// A NUL byte makes git take a source file for binary. Wherever the byte sits, the file is kept outside the
/// line-ending rule; in the first 8000 bytes it also takes the file out of a diff and a grep. An editor does not show
/// the byte, so only a read of the bytes finds it.
/// </summary>
public sealed class TrackedFilesTests
{
    private const string WrapperJar = "server/gradle/wrapper/gradle-wrapper.jar";

    [Fact]
    public async Task No_tracked_file_but_the_Gradle_wrapper_jar_holds_a_NUL()
    {
        var repo = RepoLayout.Root;
        var holders = (await TrackedAsync(repo))
            // A tracked file deleted in the working tree has no bytes to read, and git status already shows it.
            .Where(file => File.Exists(Path.Combine(repo!, file.Path)))
            .Where(file => File.ReadAllBytes(Path.Combine(repo!, file.Path)).Contains((byte)0))
            .Select(file => file.Path)
            .ToList();

        // The jar is the positive control: a scan that read nothing would report nothing for ever.
        Assert.Contains(WrapperJar, holders);
        holders.Remove(WrapperJar);
        Assert.True(holders.Count == 0, "write the NUL as an escape in: " + string.Join(", ", holders));
    }

    /// <summary>
    /// A commit takes the staged copy, which the file on disk no longer shows once it is edited again. Git's own
    /// verdict on that copy is the check: a NUL anywhere in it gives <c>i/-text</c>, and so do a CR with no LF and more
    /// than one control byte in 128 printable ones.
    /// </summary>
    [Fact]
    public async Task Git_takes_no_staged_file_but_the_Gradle_wrapper_jar_for_binary()
    {
        var binary = (await TrackedAsync(RepoLayout.Root))
            .Where(file => file.Stats.StartsWith("i/-text ", StringComparison.Ordinal))
            .Select(file => file.Path)
            .ToList();

        Assert.Contains(WrapperJar, binary);
        binary.Remove(WrapperJar);
        Assert.True(binary.Count == 0, "git takes the staged copy for binary (a NUL, a lone CR or too many control bytes) of: " + string.Join(", ", binary));
    }

    /// <summary>Every tracked file, with what <c>git ls-files --eol</c> says of its bytes in the index and on disk.</summary>
    private static async Task<List<(string Stats, string Path)>> TrackedAsync(string? repo)
    {
        Prerequisite.Require(repo is not null, "run from the repo");
        Prerequisite.Require(CommandLine.IsAvailable("git"), "git must be on PATH");
        // -z: the names come unquoted, whatever their characters.
        var (exit, listed) = await CommandLine.RunAsync("git", ["ls-files", "--eol", "-z"], repo!);
        Prerequisite.Require(exit == 0, "the tracked files come from a git checkout: " + listed.Trim());

        return
        [
            .. listed
                .Split('\0', StringSplitOptions.RemoveEmptyEntries)
                .Select(record => record.Split('\t', 2))
                // What git says on stderr lands after the last record, and is not one.
                .Where(parts => parts.Length == 2)
                .Select(parts => (parts[0], parts[1])),
        ];
    }
}

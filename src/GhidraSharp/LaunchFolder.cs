namespace Const24.GhidraSharp;

/// <summary>
/// What starts leave in the launch folder, and how long it stays there: the jars (<see cref="LaunchJar"/>), the draft of one
/// a start ended in the middle of writing, and the folder of each JVM's own (<see cref="JvmFolder"/>).
/// </summary>
internal static class LaunchFolder
{
    /// <summary>How long what no start has used stays, as the MCP server's exports do (D196): a start touches its jar.</summary>
    public static readonly TimeSpan KeptFor = TimeSpan.FromDays(7);

    /// <summary>
    /// Removes the jars, drafts and JVM folders in <paramref name="folder"/> last written more than <see cref="KeptFor"/>
    /// before <paramref name="now"/>, but a JVM folder a process still holds, and leaves every other name, a crash report
    /// an earlier build left loose there among them. Best effort: what cannot go stays for the next start to try.
    /// </summary>
    public static void RemoveAged(string folder, DateTime now)
    {
        var before = now - KeptFor;
        IEnumerable<FileSystemInfo> entries;
        try
        {
            entries = [.. new DirectoryInfo(folder).EnumerateFileSystemInfos()];
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return;
        }
        foreach (var entry in entries)
        {
            try
            {
                if (!(entry is FileInfo ? LaunchJar.IsOwnFileName(entry.Name) : JvmFolder.IsOwnName(entry.Name)))
                {
                    continue;
                }
                // Read again just before: another start may have touched its jar since the folder was listed.
                entry.Refresh();
                if (!entry.Exists || entry.LastWriteTimeUtc >= before)
                {
                    continue;
                }
                if (entry is DirectoryInfo jvm)
                {
                    if (!JvmFolder.IsHeld(jvm.FullName))
                    {
                        jvm.Delete(recursive: true);
                    }
                }
                else
                {
                    entry.Delete();
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                // Held, or gone already.
            }
        }
    }
}

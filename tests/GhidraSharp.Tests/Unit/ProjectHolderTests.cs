using System.Diagnostics;
using Const24.GhidraSharp.Mcp.Session;
using static System.FormattableString;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>What a caller refused a project another process holds is told, from the holder's marker and Ghidra's lock file.</summary>
public sealed class ProjectHolderTests
{
    private static readonly int Self = Environment.ProcessId;

    private static DateTime SelfStarted()
    {
        using var self = Process.GetCurrentProcess();
        return self.StartTime.ToUniversalTime();
    }

    // As java.util.Properties writes it, escapes and all.
    private const string GhidraLockFile = """
        #Ghidra Lock File
        #Thu Nov 12 10:05:00 UTC 2026
        OS\ Architecture=amd64
        Hostname=bench-host
        <META>\ Supports\ File\ Channel\ Locking=Channel Lock
        Username=analyst
        Timestamp=11/12/26, 10\:05 AM
        """;

    private static string ProjectWith(ProjectHolder holder)
    {
        var dir = Directory.CreateTempSubdirectory("ghs_holder_").FullName;
        File.WriteAllLines(Path.Combine(dir, ProjectHolder.FileName), holder.Lines());
        File.WriteAllText(Path.Combine(dir, "prog.lock"), GhidraLockFile);
        return Path.Combine(dir, "prog.gpr");
    }

    [Fact]
    public void A_refusal_names_the_server_and_the_jvm_that_hold_the_project_and_what_ghidras_lock_file_says()
    {
        // Ghidra's words were "Unable to lock project", which say neither who holds it nor whether it is still there.
        var gpr = ProjectWith(new ProjectHolder(
            Self, SelfStarted(), Self, SelfStarted(), Environment.MachineName, DateTime.UtcNow.AddMinutes(-65), Writable: true));

        var told = ProjectHolder.Refusal(gpr);

        Assert.Contains(Invariant($"GhidraSharp server process {Self} opened it writable 1 h 5 min ago"), told, StringComparison.Ordinal);
        Assert.Contains(Invariant($"through JVM process {Self}, and both are running"), told, StringComparison.Ordinal);
        Assert.Contains("names user 'analyst' on host 'bench-host', locked at '11/12/26, 10:05 AM'", told, StringComparison.Ordinal);
    }

    [Fact]
    public void A_marker_whose_jvm_has_gone_is_not_taken_for_the_holder()
    {
        // The pid is a running process's, and its start time is not the one recorded: a later process took the number.
        var gpr = ProjectWith(new ProjectHolder(
            Self, SelfStarted(), Self, SelfStarted().AddDays(-1), Environment.MachineName, DateTime.UtcNow, Writable: false));

        var told = ProjectHolder.Refusal(gpr);

        Assert.Contains("which is no longer running, so something else holds it now", told, StringComparison.Ordinal);
        Assert.DoesNotContain("both are running", told, StringComparison.Ordinal);
    }

    [Fact]
    public void A_jvm_its_server_left_behind_is_named_as_the_process_to_end()
    {
        // Off Windows a JVM outlives a server killed hard, and holds the project with nothing left to close it.
        var gpr = ProjectWith(new ProjectHolder(
            Self, SelfStarted().AddDays(-1), Self, SelfStarted(), Environment.MachineName, DateTime.UtcNow, Writable: false));

        var told = ProjectHolder.Refusal(gpr);

        Assert.Contains(Invariant($"has exited, but its JVM, process {Self}, still runs and holds the project"), told, StringComparison.Ordinal);
    }

    // A project on a share can be held from another machine, where a pid says nothing: this one's running process with
    // that number is not the holder, and one that is not running does not mean the holder has gone.
    [Fact]
    public void A_holder_on_another_machine_is_named_with_its_machine_and_its_processes_are_not_looked_for_here()
    {
        var gpr = ProjectWith(new ProjectHolder(
            Self, SelfStarted(), Self, SelfStarted(), "other-" + Environment.MachineName, DateTime.UtcNow, Writable: true));

        var told = ProjectHolder.Refusal(gpr);

        Assert.Contains(
            Invariant($"GhidraSharp server process {Self} on machine other-{Environment.MachineName} opened it writable"),
            told,
            StringComparison.Ordinal);
        Assert.Contains("this server cannot see that machine's processes", told, StringComparison.Ordinal);
        Assert.DoesNotContain("both are running", told, StringComparison.Ordinal);
    }

    // A killed holder leaves Ghidra's lock file with no lock on it, and a snapshot taken then told its reader that a
    // process held the project, and an edit lived in it, when none did.
    [Fact]
    public void A_lock_file_nobody_locks_is_no_holder()
    {
        Assert.SkipWhen(OperatingSystem.IsMacOS(), "macOS takes no byte-range lock, so a lock file there tells nothing");
        var dir = Directory.CreateTempSubdirectory("ghs_holder_").FullName;
        try
        {
            Assert.False(ProjectHolder.HeldNow(dir));
            File.WriteAllText(Path.Combine(dir, PersistStore.ProjectName + ".lock~"), "");

            Assert.False(ProjectHolder.HeldNow(dir));
            Assert.True(File.Exists(Path.Combine(dir, PersistStore.ProjectName + ".lock~")));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public void A_lock_another_handle_holds_is_a_holder()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "a byte-range lock bars another handle of the same process only on Windows");
        var dir = Directory.CreateTempSubdirectory("ghs_holder_").FullName;
        try
        {
            var channelLock = Path.Combine(dir, PersistStore.ProjectName + ".lock~");
            using (var holder = new FileStream(channelLock, FileMode.Create, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete))
            {
                holder.Lock(0, long.MaxValue);

                Assert.True(ProjectHolder.HeldNow(dir));
            }
            Assert.False(ProjectHolder.HeldNow(dir));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    // D197 said a lock file that cannot be opened tells nothing, where the look reads an open the system refuses as in use
    // as a holder: a handle that shares nothing is a process that has the file.
    [Fact]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public void A_lock_file_another_handle_will_not_share_is_a_holder()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "a share mode bars another handle of the same process only on Windows");
        var dir = Directory.CreateTempSubdirectory("ghs_holder_").FullName;
        try
        {
            using (new FileStream(Path.Combine(dir, PersistStore.ProjectName + ".lock~"), FileMode.Create, FileAccess.ReadWrite, FileShare.None))
            {
                Assert.True(ProjectHolder.HeldNow(dir));
            }
            Assert.False(ProjectHolder.HeldNow(dir));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    // A file the user may not write says nothing of whether a process has it: the look cannot take the lock to find out.
    [Fact]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public void A_lock_file_the_user_may_not_write_tells_nothing()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "a read-only attribute refuses an open for writing to its owner only on Windows");
        var dir = Directory.CreateTempSubdirectory("ghs_holder_").FullName;
        var channelLock = Path.Combine(dir, PersistStore.ProjectName + ".lock~");
        try
        {
            File.WriteAllText(channelLock, "");
            File.SetAttributes(channelLock, FileAttributes.ReadOnly);

            Assert.Null(ProjectHolder.HeldNow(dir));
        }
        finally
        {
            File.SetAttributes(channelLock, FileAttributes.Normal);
            Directory.Delete(dir, recursive: true);
        }
    }
}

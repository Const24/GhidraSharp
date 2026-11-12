using Const24.GhidraSharp.Mcp.Session;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>The import lock as a second opener meets it while the first lets go.</summary>
public sealed class ImportLockTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // A read-only lock file refuses an open as access denied, as one its holder has just deleted does until its last handle
    // closes, which no test can time.
    private static (PersistStore Store, string Sha, string LockPath) DeniedLock(string prefix)
    {
        var store = new PersistStore(Directory.CreateTempSubdirectory(prefix).FullName);
        var sha = new string('a', 64);
        Directory.CreateDirectory(store.DirectoryFor(sha));
        var lockPath = Path.Combine(store.DirectoryFor(sha), ".import.lock");
        File.WriteAllText(lockPath, "");
        File.SetAttributes(lockPath, FileAttributes.ReadOnly);
        return (store, sha, lockPath);
    }

    [Fact]
    public async Task A_lock_file_refused_as_access_denied_for_a_moment_is_waited_for()
    {
        // The open racing a release failed with UnauthorizedAccessException rather than take the lock a moment later.
        Assert.SkipUnless(OperatingSystem.IsWindows(), "only Windows refuses a file being deleted, and root opens a read-only one");
        var (store, sha, lockPath) = DeniedLock("ghs_lock_denied_");

        var acquiring = store.AcquireImportLockAsync(sha, Ct);
        await Task.Delay(300, Ct);
        File.SetAttributes(lockPath, FileAttributes.Normal);

        using var held = await acquiring.WaitAsync(TimeSpan.FromSeconds(10), Ct);
    }

    [Fact]
    public async Task A_second_release_race_after_a_long_hold_is_waited_for_as_the_first_was()
    {
        // The wait was counted from the first refusal of the whole acquire, so an opener that met one release race, then
        // waited out another opener's import and met that release's race, failed at once as access denied.
        Assert.SkipUnless(OperatingSystem.IsWindows(), "only Windows refuses a file being deleted, and root opens a read-only one");
        var (store, sha, lockPath) = DeniedLock("ghs_lock_two_races_");
        var holder = new FileStream(lockPath, FileMode.Open, FileAccess.Read, FileShare.None);
        try
        {
            var acquiring = store.AcquireImportLockAsync(sha, Ct);
            await Task.Delay(300, Ct);
            File.SetAttributes(lockPath, FileAttributes.Normal);   // now plainly held by another opener
            await Task.Delay(TimeSpan.FromSeconds(5.5), Ct);
            File.SetAttributes(lockPath, FileAttributes.ReadOnly); // that opener lets go, and is raced again
            await Task.Delay(300, Ct);
            await holder.DisposeAsync();
            File.SetAttributes(lockPath, FileAttributes.Normal);

            using var held = await acquiring.WaitAsync(TimeSpan.FromSeconds(10), Ct);
        }
        finally
        {
            await holder.DisposeAsync();
            if (File.Exists(lockPath))   // the acquired lock deletes it on release
            {
                File.SetAttributes(lockPath, FileAttributes.Normal);
            }
        }
    }

    [Fact]
    public async Task A_lock_file_that_stays_refused_fails_the_open_rather_than_wait_for_ever()
    {
        // A store this process cannot write is no lock held by someone else, and waiting on it would never end.
        Assert.SkipUnless(OperatingSystem.IsWindows(), "only Windows refuses a file being deleted, and root opens a read-only one");
        var (store, sha, lockPath) = DeniedLock("ghs_lock_refused_");
        try
        {
            await Assert.ThrowsAsync<UnauthorizedAccessException>(
                () => store.AcquireImportLockAsync(sha, Ct).WaitAsync(TimeSpan.FromSeconds(30), Ct));
        }
        finally
        {
            File.SetAttributes(lockPath, FileAttributes.Normal);
        }
    }
}

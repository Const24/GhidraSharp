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

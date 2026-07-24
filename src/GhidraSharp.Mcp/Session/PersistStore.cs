namespace Const24.GhidraSharp.Mcp.Session;

/// <summary>
/// Content-addressed cache of analyzed Ghidra projects: one <c>.gpr</c> per input sha256,
/// at <c>&lt;base&gt;/&lt;aa&gt;/&lt;sha&gt;/prog.gpr</c>. Treated as a REGENERABLE cache — safe to delete
/// and rebuild; the irreplaceable analyst markup lives in the journal, never only here.
/// </summary>
public sealed class PersistStore(string baseDir)
{
    /// <summary>The directory a program's project lives in (<c>&lt;base&gt;/&lt;aa&gt;/&lt;sha&gt;</c>).</summary>
    public string DirectoryFor(string sha256) => Path.Combine(baseDir, sha256[..2], sha256);

    /// <summary>The project location passed to the Ghidra client for this sha.</summary>
    public string GprPathFor(string sha256) => Path.Combine(DirectoryFor(sha256), "prog.gpr");

    /// <summary>The project name (the <c>&lt;name&gt;.gpr</c> stem) for this sha.</summary>
    public static string ProjectName => "prog";

    /// <summary>True when this sha has already been imported and analyzed.</summary>
    public bool IsAnalyzed(string sha256) => File.Exists(GprPathFor(sha256));

    /// <summary>Record the domain-file name Ghidra gave the imported program, so a later cold
    /// session can reopen it without having imported it this run.</summary>
    public void SaveProgramName(string sha256, string name) =>
        File.WriteAllText(Path.Combine(DirectoryFor(sha256), ".program"), name);

    /// <summary>The recorded program name for a cached sha, or <c>null</c> if not recorded.</summary>
    public string? ReadProgramName(string sha256)
    {
        var path = Path.Combine(DirectoryFor(sha256), ".program");
        return File.Exists(path) ? File.ReadAllText(path).Trim() : null;
    }

    /// <summary>
    /// Acquire an exclusive, cross-process lock over the import+analyze+save of one sha, so two
    /// concurrent opens of the same not-yet-cached binary can't both write the same project and
    /// corrupt it (first writer wins; the loser waits and then opens the finished project).
    /// The returned handle releases the lock on dispose.
    /// </summary>
    public async Task<IDisposable> AcquireImportLockAsync(string sha256, CancellationToken ct)
    {
        var dir = DirectoryFor(sha256);
        Directory.CreateDirectory(dir);
        var lockPath = Path.Combine(dir, ".import.lock");
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                var stream = new FileStream(
                    lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
                return new LockHandle(stream, lockPath);
            }
            catch (IOException)
            {
                // Held by another opener (this process or another) — back off and retry.
                await Task.Delay(100, ct).ConfigureAwait(false);
            }
        }
    }

    private sealed class LockHandle(FileStream stream, string path) : IDisposable
    {
        public void Dispose()
        {
            stream.Dispose();
            try { File.Delete(path); } catch (IOException) { /* another waiter re-created it */ }
        }
    }
}

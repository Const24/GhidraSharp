using System.Security.Cryptography;

namespace Const24.GhidraSharp;

/// <summary>
/// A folder of one started JVM's own in the launch folder: its temp folder, through <c>TMP</c> and <c>TEMP</c>, so that what
/// Ghidra keeps there is no other JVM's; and where it writes a crash report and a compiler's replay file (B69). The process
/// that started the JVM holds a file in it open while the JVM may run, which is how a start that removes aged folders
/// (<see cref="LaunchFolder.RemoveAged"/>) tells this one from a folder nothing ends any more.
/// </summary>
internal sealed class JvmFolder
{
    private const string Prefix = "jvm-";
    private const int HexDigits = 16;
    private const string HeldFileName = "host.lock";
    private const string CrashReportPattern = "hs_err_pid*.log";
    private const string ReplayPattern = "replay_pid*.log";

    // Java on Windows reads java.io.tmpdir from TMP whole up to 259 characters: measured with JDK 25, one of 260 came back
    // a character short and a longer one fell back to the user's profile.
    private const int WindowsTempPathLimit = 259;

    private readonly FileStream _held;
    private int _ended;

    private JvmFolder(string path, FileStream held)
    {
        Path = path;
        _held = held;
    }

    /// <summary>The folder by its full path.</summary>
    public string Path { get; }

    /// <summary>The folder where java can take it as its temp folder, else <c>null</c>: the JVM then takes the one it inherits.</summary>
    public string? TempPath => !OperatingSystem.IsWindows() || Path.Length <= WindowsTempPathLimit ? Path : null;

    /// <summary>The crash report the JVM wrote here, by its full path, or <c>null</c>.</summary>
    public string? CrashReport => Find(CrashReportPattern);

    /// <summary>A name no other start takes, plain ASCII.</summary>
    public static string NewName() => Prefix + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(HexDigits / 2));

    /// <summary>Whether <paramref name="name"/> is one <see cref="NewName"/> gives.</summary>
    public static bool IsOwnName(string name) =>
        name.Length == Prefix.Length + HexDigits && name.StartsWith(Prefix, StringComparison.Ordinal) && LaunchJar.IsLowerHex(name.AsSpan(Prefix.Length));

    /// <summary>
    /// The JVM options that put a crash report and a replay file in the folder <paramref name="name"/> names, by a path
    /// relative to the launch folder, where java runs: nothing absolute reaches the command line (B55).
    /// </summary>
    public static string[] CrashOptions(string name) =>
    [
        "-XX:ErrorFile=" + System.IO.Path.Combine(name, "hs_err_pid%p.log"),
        "-XX:ReplayDataFile=" + System.IO.Path.Combine(name, "replay_pid%p.log"),
    ];

    /// <summary>
    /// Makes the folder <paramref name="name"/> in <paramref name="launchFolder"/> and holds it, or returns <c>null</c> where
    /// the launch folder cannot be written: one that holds the jar already need not be (B55), and the JVM then takes the temp
    /// folder it inherits, and java writes a crash report where it runs.
    /// </summary>
    public static JvmFolder? TryCreate(string launchFolder, string name)
    {
        var path = System.IO.Path.Combine(launchFolder, name);
        try
        {
            Directory.CreateDirectory(path);
            return new JvmFolder(path, new FileStream(System.IO.Path.Combine(path, HeldFileName), FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>
    /// Whether a process holds the folder at <paramref name="path"/> for a JVM that may run. A file opened with nothing shared
    /// is a sharing violation on Windows and an advisory lock elsewhere, and either goes with the process that held it.
    /// </summary>
    public static bool IsHeld(string path)
    {
        try
        {
            using var held = new FileStream(System.IO.Path.Combine(path, HeldFileName), FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            return false;
        }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException)
        {
            return false;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return true;
        }
    }

    /// <summary>
    /// Lets the folder go, and removes it where its JVM has exited and left no crash report or replay file: one that did is
    /// kept for its reader, with the rest of the folder, and so is the folder of a JVM that has not gone, whose files it may
    /// still hold. What is kept goes by the age a start removes folders at. Only the first call does anything.
    /// </summary>
    public void End(bool jvmExited)
    {
        if (Interlocked.Exchange(ref _ended, 1) != 0)
        {
            return;
        }
        _held.Dispose();
        if (!jvmExited || CrashReport is not null || Find(ReplayPattern) is not null)
        {
            return;
        }
        // A file is let go a moment after its process has gone, by the system or a scanner.
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                Directory.Delete(Path, recursive: true);
                return;
            }
            catch (DirectoryNotFoundException)
            {
                return;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                if (attempt == 10)
                {
                    return;
                }
                Thread.Sleep(100);
            }
        }
    }

    private string? Find(string pattern)
    {
        try
        {
            return Directory.EnumerateFiles(Path, pattern).Order(StringComparer.Ordinal).FirstOrDefault();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}

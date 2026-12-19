using System.Security.Cryptography;

namespace Const24.GhidraSharp;

/// <summary>
/// A folder of one started JVM's own in the launch folder: where java runs, so that what a JVM writes where it runs, a crash
/// report, a dump, a file an option names relatively, is no other JVM's; and its temp folder, <c>tmp</c> in it where java reads
/// that path whole (<see cref="TempPath"/>), through <c>TMP</c> and <c>TEMP</c>, so that what Ghidra keeps there is no other
/// JVM's (B69, B70). The process that started the JVM holds a file in it open while the JVM may run, which is how a start that
/// removes aged folders (<see cref="LaunchFolder.RemoveAged"/>) tells this one from a folder nothing ends any more.
/// </summary>
internal sealed class JvmFolder
{
    private const string Prefix = "jvm-";
    private const int HexDigits = 16;
    private const string HeldFileName = "host.lock";
    private const string TempFolderName = "tmp";
    private const string CrashReportPattern = "hs_err_pid*.log";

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

    /// <summary>The JVM's temp folder in it where java can take it as one, else <c>null</c>: the JVM then takes the one it inherits.</summary>
    public string? TempPath => TempPathIn(Path);

    /// <summary>The crash report the JVM wrote here, by its full path, or <c>null</c>.</summary>
    public string? CrashReport
    {
        get
        {
            try
            {
                return Directory.EnumerateFiles(Path, CrashReportPattern).Order(StringComparer.Ordinal).FirstOrDefault();
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                return null;
            }
        }
    }

    /// <summary>A name no other start takes, plain ASCII.</summary>
    public static string NewName() => Prefix + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(HexDigits / 2));

    /// <summary>Whether <paramref name="name"/> is one <see cref="NewName"/> gives.</summary>
    public static bool IsOwnName(string name) =>
        name.Length == Prefix.Length + HexDigits && name.StartsWith(Prefix, StringComparison.Ordinal) && LaunchJar.IsLowerHex(name.AsSpan(Prefix.Length));

    /// <summary>
    /// The JVM options that put a crash report and a replay file in the folder <paramref name="name"/> names, by a path
    /// relative to the launch folder, for a JVM that runs there and not in its own: nothing absolute reaches the command line (B55).
    /// </summary>
    public static string[] CrashOptions(string name) =>
    [
        "-XX:ErrorFile=" + System.IO.Path.Combine(name, "hs_err_pid%p.log"),
        "-XX:ReplayDataFile=" + System.IO.Path.Combine(name, "replay_pid%p.log"),
    ];

    /// <summary>
    /// Makes the folder <paramref name="name"/> in <paramref name="launchFolder"/>, with its temp folder, and holds it, or
    /// returns <c>null</c> where the launch folder takes no new folder: one that holds the jar already need not be writable
    /// (B55), and java then runs there with the temp folder it inherits.
    /// </summary>
    public static JvmFolder? TryCreate(string launchFolder, string name)
    {
        var path = System.IO.Path.Combine(launchFolder, name);
        try
        {
            Directory.CreateDirectory(path);
            var held = new FileStream(System.IO.Path.Combine(path, HeldFileName), FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
            if (TempPathIn(path) is { } temp)
            {
                Directory.CreateDirectory(temp);
            }
            return new JvmFolder(path, held);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static string? TempPathIn(string path)
    {
        var temp = System.IO.Path.Combine(path, TempFolderName);
        return !OperatingSystem.IsWindows() || temp.Length <= WindowsTempPathLimit ? temp : null;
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
    /// Lets the folder go and, where its JVM has exited, removes its temp folder, then the folder itself where nothing else
    /// is in it. What the JVM wrote where it runs, a crash report, a dump or a file an option named, is kept for its reader with
    /// the folder, which goes by the age a start removes folders at; so is the whole folder of a JVM that has not gone, whose
    /// files it may still hold. Only the first call does anything.
    /// </summary>
    public void End(bool jvmExited)
    {
        if (Interlocked.Exchange(ref _ended, 1) != 0)
        {
            return;
        }
        _held.Dispose();
        if (!jvmExited)
        {
            return;
        }
        var temp = System.IO.Path.Combine(Path, TempFolderName);
        Settle(() =>
        {
            if (Directory.Exists(temp))
            {
                Directory.Delete(temp, recursive: true);
            }
            File.Delete(System.IO.Path.Combine(Path, HeldFileName));
        });
        Settle(() =>
        {
            if (!Directory.EnumerateFileSystemEntries(Path).Any())
            {
                Directory.Delete(Path);
            }
        });
    }

    // A file is let go a moment after its process has gone, by the system or a scanner. What still fails stays, for a start
    // to remove once it has aged.
    private static void Settle(Action remove)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                remove();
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
}

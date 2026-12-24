using System.Security.Cryptography;

namespace Const24.GhidraSharp;

/// <summary>
/// A folder of one started JVM's own in the launch folder: where java runs, so that what a JVM writes where it runs, a crash
/// report, a dump, a file an option names relatively, is no other JVM's; and <c>tmp</c> in it, handed to java as <c>TMP</c> and
/// <c>TEMP</c>, which on Windows is its temp folder, so that what Ghidra keeps there is no other JVM's (B69, B70, B71). The
/// process that started the JVM holds a file in it open while the JVM may run, which is how a start that removes aged folders
/// (<see cref="LaunchFolder.RemoveAged"/>) tells this one from a folder nothing ends any more.
/// </summary>
internal sealed class JvmFolder
{
    private const string Prefix = "jvm-";
    private const int HexDigits = 16;
    private const string HeldFileName = "host.lock";
    private const string TempFolderName = "tmp";
    private const string CrashReportPattern = "hs_err_pid*.log";

    // Java on Windows reads java.io.tmpdir from TMP whole up to 259 characters: measured with JDK 25, one of 260 came back
    // a character short, without the separator the property ends in, and a longer one fell back to the user's profile.
    internal const int WindowsTempPathLimit = 259;

    // What a JVM's temp folder adds to the launch folder's path: a separator before each of the two names.
    internal static readonly int TempPathBelowLaunchFolder = 1 + Prefix.Length + HexDigits + 1 + TempFolderName.Length;

    /// <summary>
    /// The longest path a launch folder can have, or <c>null</c> off Windows: under a longer one java would not read the path of
    /// a JVM's temp folder there whole (B71).
    /// </summary>
    public static int? LongestLaunchFolder => OperatingSystem.IsWindows() ? WindowsTempPathLimit - TempPathBelowLaunchFolder : null;

    private readonly FileStream _held;
    private int _ended;

    private JvmFolder(string path, FileStream held)
    {
        Path = path;
        _held = held;
    }

    /// <summary>The folder by its full path.</summary>
    public string Path { get; }

    /// <summary>The folder in it that java is handed as its temp folder, by its full path.</summary>
    public string TempPath => System.IO.Path.Combine(Path, TempFolderName);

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
    /// Makes the folder <paramref name="name"/> in <paramref name="launchFolder"/>, with its temp folder, and holds it. Where any
    /// of the three cannot be made, nothing of it is left and what the system refused it with is thrown.
    /// </summary>
    /// <exception cref="IOException">The launch folder takes no new folder.</exception>
    /// <exception cref="UnauthorizedAccessException">The launch folder takes none from this user.</exception>
    public static JvmFolder Create(string launchFolder, string name)
    {
        var path = System.IO.Path.Combine(launchFolder, name);
        Directory.CreateDirectory(path);
        FileStream? held = null;
        try
        {
            held = new FileStream(System.IO.Path.Combine(path, HeldFileName), FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
            var own = new JvmFolder(path, held);
            Directory.CreateDirectory(own.TempPath);
            return own;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            held?.Dispose();
            Settle(() => Directory.Delete(path, recursive: true));
            throw;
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
        Settle(() =>
        {
            if (Directory.Exists(TempPath))
            {
                Directory.Delete(TempPath, recursive: true);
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

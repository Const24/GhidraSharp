using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

namespace Const24.GhidraSharp;

/// <summary>
/// A jar that holds a manifest and nothing else, whose <c>Class-Path</c> is a launch's whole classpath. Java reads a
/// manifest as UTF-8 and its entries as URLs, so a path written there keeps every character and no length counts
/// against the command line, which names only this jar (B55).
/// </summary>
internal sealed class LaunchJar
{
    private const string FolderName = "ghidrasharp-launch";
    private const string ManifestName = "META-INF/MANIFEST.MF";

    private readonly byte[] _manifest;

    private LaunchJar(byte[] manifest, IReadOnlyList<string> classPath)
    {
        _manifest = manifest;
        ClassPath = classPath;
        // Named by what it holds, so every start of one classpath shares one file and a start writes none it finds.
        FileName = Convert.ToHexStringLower(SHA256.HashData(manifest).AsSpan(0, 8)) + ".jar";
    }

    /// <summary>The jar's name in the launch folder, plain ASCII: the command line names it from the folder java runs in.</summary>
    public string FileName { get; }

    /// <summary>The manifest's text, as the jar holds it.</summary>
    public string Manifest => Encoding.ASCII.GetString(_manifest);

    /// <summary>The entries the manifest names, each by its full path, in classpath order.</summary>
    public IReadOnlyList<string> ClassPath { get; }

    /// <param name="classPath">
    /// The entries in classpath order. One that is relative is read against the folder this process runs in, as java
    /// read it when it ran there.
    /// </param>
    public static LaunchJar For(IEnumerable<string> classPath)
    {
        string[] entries = [.. classPath.Select(Path.GetFullPath)];
        var text = new StringBuilder("Manifest-Version: 1.0\r\n");
        AppendFolded(text, "Class-Path: " + string.Join(' ', entries.Select(FileUrl)));
        text.Append("\r\n");
        return new LaunchJar(Encoding.ASCII.GetBytes(text.ToString()), entries);
    }

    /// <summary>
    /// Where a start keeps its jars when no option names a folder, and so the folders its JVMs run in:
    /// <see cref="DefaultFolderOverride"/> where it is set, else <see cref="UserFolder"/>.
    /// </summary>
    public static string? DefaultFolder() => DefaultFolderOverride ?? UserFolder();

    /// <summary>
    /// The user's own folder for launch jars, on every system. A temp folder can be everyone's, on Windows too where TMP
    /// names a shared one, and a jar another user could put there under this name would be this user's classpath.
    /// <c>null</c> where the user has none.
    /// </summary>
    public static string? UserFolder()
    {
        // Not verified: a home that has no such folder yet gets one when the jar is written.
        var own = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolderOption.DoNotVerify);
        return own.Length != 0 ? Path.Combine(own, FolderName) : null;
    }

    /// <summary>
    /// The folder <see cref="DefaultFolder"/> gives in place of the user's own, or <c>null</c> for the user's own. The
    /// test suite sets it to a folder in its own temp home, so a start that names no folder neither writes nor removes
    /// anything in the user's (D253). No option or variable sets it: a caller names a folder in
    /// <see cref="GhidraServerOptions.LaunchDirectory"/>.
    /// </summary>
    internal static string? DefaultFolderOverride { get; set; }

    // A handle that lets no one read lasts a rename or a scanner's look, not seconds.
    private static readonly TimeSpan BusyPatience = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan BusyRetry = TimeSpan.FromMilliseconds(25);

    /// <summary>
    /// Whether <paramref name="name"/> is one a start gives a file in the launch folder: a jar, or the draft of one, which
    /// stays where a start ended in the middle of writing it.
    /// </summary>
    internal static bool IsOwnFileName(string name)
    {
        const int Hex = 16;
        const string Jar = ".jar";
        if (name.Length < Hex + Jar.Length || !IsLowerHex(name.AsSpan(0, Hex)) || !name.AsSpan(Hex).StartsWith(Jar, StringComparison.Ordinal))
        {
            return false;
        }
        var rest = name.AsSpan(Hex + Jar.Length);
        // A draft is the jar's name, a dot, a Guid in 32 digits and .tmp.
        return rest.IsEmpty
            || (rest.Length == 1 + 32 + 4 && rest[0] == '.' && IsLowerHex(rest.Slice(1, 32)) && rest.EndsWith(".tmp", StringComparison.Ordinal));
    }

    private static readonly System.Buffers.SearchValues<char> LowerHex = System.Buffers.SearchValues.Create("0123456789abcdef");

    internal static bool IsLowerHex(ReadOnlySpan<char> text) => !text.IsEmpty && !text.ContainsAnyExcept(LowerHex);

    /// <summary>
    /// Makes sure the jar is in <paramref name="folder"/>, and returns the folder. A jar found is touched, as one in use,
    /// so that no start removes it as aged (<see cref="LaunchFolder.RemoveAged"/>).
    /// </summary>
    public string WriteTo(string folder) => WriteTo(folder, BusyPatience);

    /// <param name="folder">The launch folder.</param>
    /// <param name="patience">How long a file another process holds is waited for before the last failure is thrown.</param>
    internal string WriteTo(string folder, TimeSpan patience)
    {
        var path = Path.Combine(folder, FileName);
        var clock = System.Diagnostics.Stopwatch.StartNew();
        while (true)
        {
            // The name says what the jar holds, and a file found under it is this start's classpath: so it is read first,
            // and one that holds anything else, cut short or put there, is written again.
            var (found, busy) = Read(path);
            if (found)
            {
                Touch(path);
                return folder;
            }
            if (busy is null)
            {
                try
                {
                    Write(folder, path);
                    return folder;
                }
                catch (Exception e) when (IsBusy(e))
                {
                    // Another start's rename, or its java, holds the file: read it again, as that start may have won.
                    busy = e;
                }
            }
            if (clock.Elapsed >= patience)
            {
                throw busy;
            }
            Thread.Sleep(BusyRetry);
        }
    }

    // Its time alone, which no handle's sharing keeps from being set. A folder that cannot be written keeps the old time.
    private static void Touch(string path)
    {
        try
        {
            File.SetLastWriteTimeUtc(path, DateTime.UtcNow);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
        }
    }

    private void Write(string folder, string path)
    {
        Directory.CreateDirectory(folder);
        // Under a name of its own first: another start of this classpath may be writing the same jar, and java must
        // never open half of one.
        var draft = Path.Combine(folder, $"{FileName}.{Guid.NewGuid():N}.tmp");
        try
        {
            using (var zip = new ZipArchive(File.Create(draft), ZipArchiveMode.Create))
            {
                using var manifest = zip.CreateEntry(ManifestName).Open();
                manifest.Write(_manifest);
            }
            File.Move(draft, path, overwrite: true);
        }
        finally
        {
            File.Delete(draft);
        }
    }

    // Whether the file holds this jar, or what kept it from being read where another process holds it. It is read beside
    // any handle that lets it be: java's, and another start's that writes or renames it.
    private (bool Found, Exception? Busy) Read(string path)
    {
        try
        {
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var zip = new ZipArchive(file, ZipArchiveMode.Read);
            if (zip.Entries is not [{ FullName: ManifestName } entry])
            {
                return (false, null);
            }
            using var held = new MemoryStream();
            using (var manifest = entry.Open())
            {
                manifest.CopyTo(held);
            }
            return (held.ToArray().AsSpan().SequenceEqual(_manifest), null);
        }
        catch (Exception e) when (IsBusy(e))
        {
            return (false, e);
        }
        catch (Exception e) when (e is IOException or InvalidDataException)
        {
            // No such file, or no jar.
            return (false, null);
        }
    }

    // A file another handle keeps from this one, by its sharing or because it is being deleted, which Windows answers as a
    // denied access. A file the user may not read reads the same, and is refused once the wait is out.
    private static bool IsBusy(Exception e) => e switch
    {
        UnauthorizedAccessException => true,
        FileNotFoundException or DirectoryNotFoundException => false,
        IOException => (e.HResult & 0xFFFF) is SharingViolation or LockViolation,
        _ => false,
    };

    private const int SharingViolation = 32;
    private const int LockViolation = 33;

    /// <summary>
    /// A full path as the file URL <c>java.io.File.toURI</c> gives it, every byte outside the unreserved set
    /// percent-encoded from UTF-8. A folder ends in a slash, which is how java tells one from a jar.
    /// </summary>
    internal static string FileUrl(string fullPath)
    {
        var path = fullPath;
        if (OperatingSystem.IsWindows())
        {
            // \\?\C:\x and \\?\UNC\server\share\x are C:\x and \\server\share\x to a URL.
            if (path.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
            {
                path = @"\\" + path[8..];
            }
            else if (path.StartsWith(@"\\?\", StringComparison.Ordinal))
            {
                path = path[4..];
            }
            path = path.Replace('\\', '/');
        }
        var isFolder = Path.EndsInDirectorySeparator(fullPath) || Directory.Exists(fullPath);
        path = path.TrimEnd('/');
        // C:/x is /C:/x in a URL, and a share keeps both its slashes there: file:////server/share/x.
        var url = new StringBuilder("file://", path.Length + 16);
        if (!path.StartsWith('/'))
        {
            url.Append('/');
        }
        foreach (var b in Encoding.UTF8.GetBytes(path))
        {
            var c = (char)b;
            if (char.IsAsciiLetterOrDigit(c) || c is '/' or '-' or '.' or '_' or '~' or ':')
            {
                url.Append(c);
            }
            else
            {
                url.Append('%').Append(b.ToString("X2", System.Globalization.CultureInfo.InvariantCulture));
            }
        }
        if (isFolder && url[^1] != '/')
        {
            url.Append('/');
        }
        return url.ToString();
    }

    // A manifest line holds 72 bytes, and one that goes on starts with a space.
    private static void AppendFolded(StringBuilder text, string header)
    {
        const int width = 72;
        text.Append(header, 0, Math.Min(width, header.Length)).Append("\r\n");
        for (var i = width; i < header.Length; i += width - 1)
        {
            text.Append(' ').Append(header, i, Math.Min(width - 1, header.Length - i)).Append("\r\n");
        }
    }
}

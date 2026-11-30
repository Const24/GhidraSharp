using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

namespace Const24.GhidraSharp;

/// <summary>
/// A jar that holds a manifest and nothing else, whose <c>Class-Path</c> is a launch's whole classpath. Java reads a
/// manifest as UTF-8 and its entries as URLs, so a path written there keeps every character and no length counts
/// against the command line, which names only this jar (B-D-1).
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

    /// <summary>The jar's name, plain ASCII: what the command line carries, read against the folder java runs in.</summary>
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
    /// Where a start keeps its jars when no option names a folder, and so the folder java runs in: the user's own on
    /// every system. A temp folder can be everyone's, on Windows too where TMP names a shared one, and a jar another
    /// user could put there under this name would be this user's classpath. <c>null</c> where the user has none.
    /// </summary>
    public static string? DefaultFolder()
    {
        // Not verified: a home that has no such folder yet gets one when the jar is written.
        var own = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolderOption.DoNotVerify);
        return own.Length != 0 ? Path.Combine(own, FolderName) : null;
    }

    /// <summary>Makes sure the jar is in <paramref name="folder"/>, and returns the folder.</summary>
    public string WriteTo(string folder)
    {
        var path = Path.Combine(folder, FileName);
        // The name says what the jar holds, and a file found under it is this start's classpath: so it is read first,
        // and one that holds anything else, cut short or put there, is written again.
        if (Holds(path))
        {
            return folder;
        }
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
            try
            {
                File.Move(draft, path, overwrite: true);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException && Holds(path))
            {
                // Another start won, with the same bytes, and its java holds the file.
            }
        }
        finally
        {
            File.Delete(draft);
        }
        return folder;
    }

    private bool Holds(string path)
    {
        try
        {
            using var zip = ZipFile.OpenRead(path);
            if (zip.Entries is not [{ FullName: ManifestName } entry])
            {
                return false;
            }
            using var held = new MemoryStream();
            using (var manifest = entry.Open())
            {
                manifest.CopyTo(held);
            }
            return held.ToArray().AsSpan().SequenceEqual(_manifest);
        }
        catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException)
        {
            // No such file, or no jar.
            return false;
        }
    }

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

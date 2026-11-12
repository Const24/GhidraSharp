using System.Buffers.Binary;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Const24.GhidraSharp;

public sealed partial class GhidraServer
{
    private static readonly string JavaFileName = OperatingSystem.IsWindows() ? "java.exe" : "java";

    /// <summary>
    /// Which java a launch with these options would run, why that one, and what its files say about it. Runs nothing:
    /// the version and the architecture come from the runtime's <c>release</c> file and the executable's header.
    /// </summary>
    /// <param name="options">The options a launch would be given.</param>
    public static JavaLocation LocateJava(GhidraServerOptions? options = null) =>
        LocateJava(options ?? new GhidraServerOptions(), Environment.GetEnvironmentVariable);

    internal static JavaLocation LocateJava(GhidraServerOptions options, Func<string, string?> environment) =>
        InspectJava(FindJava(options, environment));

    internal static JavaLocation InspectJava((JavaSource Source, string? Path) found) => found.Path is null
        ? new JavaLocation(found.Source, null, null, null)
        : new JavaLocation(found.Source, found.Path, ReadJavaVersion(found.Path), ReadJavaArchitecture(found.Path));

    // The launch runs what this finds, so what LocateJava reports is the java that runs. Searching PATH here rather
    // than leaving it to the OS skips only the folders CreateProcess tries first (the app's, the working one,
    // System32), where no JDK that Ghidra accepts installs itself.
    internal static (JavaSource Source, string? Path) FindJava(GhidraServerOptions options, Func<string, string?> environment)
    {
        if (!string.IsNullOrWhiteSpace(options.JavaExe))
        {
            var named = options.JavaExe;
            return (JavaSource.JavaExeOption,
                Path.GetFileName(named) == named ? SearchPath(named, environment) ?? named : Path.GetFullPath(named));
        }
        if (JavaUnder(environment("JAVA_HOME")) is { } home)
        {
            return (JavaSource.JavaHome, home);
        }
        return SearchPath(JavaFileName, environment) is { } onPath
            ? (JavaSource.PathVariable, onPath)
            : (JavaSource.NotFound, null);
    }

    // What a failed start says about the java it ran: a client that passes on only part of the environment leaves
    // the server the first java on PATH, which can be any runtime another program put there.
    internal static string DescribeJava(JavaLocation java, Func<string, string?> environment)
    {
        var home = environment("JAVA_HOME");
        var homeSays = string.IsNullOrWhiteSpace(home) ? "JAVA_HOME is not set" : $"JAVA_HOME ('{home}') holds no bin/{JavaFileName}";
        string[] read = [.. new[] { java.Version, ArchitectureText(java.Architecture) }.OfType<string>()];
        var found = $"{java.Path}{(read.Length == 0 ? "" : $" ({string.Join(", ", read)})")}";
        return java.Source switch
        {
            JavaSource.JavaExeOption => $"{found}, named by GhidraServerOptions.JavaExe",
            JavaSource.JavaHome => $"{found}, from JAVA_HOME",
            JavaSource.PathVariable => $"{found}, the first java on PATH, as {homeSays}",
            JavaSource.NotFound => $"'{JavaFileName}', which nothing names: GhidraServerOptions.JavaExe is not set, {homeSays}, and no folder on PATH holds one",
            _ => throw new ArgumentOutOfRangeException(nameof(java)),
        };
    }

    internal static string? ArchitectureText(Architecture? architecture)
    {
        if (architecture is not { } known)
        {
            return null;
        }
        var name = known.ToString().ToLowerInvariant();
        return known is Architecture.X86 or Architecture.Arm ? $"32-bit {name}" : name;
    }

    private static string? JavaUnder(string? home)
    {
        if (string.IsNullOrWhiteSpace(home))
        {
            return null;
        }
        var candidate = Path.Combine(home, "bin", JavaFileName);
        return File.Exists(candidate) ? candidate : null;
    }

    private static string? SearchPath(string name, Func<string, string?> environment)
    {
        if (OperatingSystem.IsWindows() && Path.GetExtension(name).Length == 0)
        {
            name += ".exe";
        }
        foreach (var entry in (environment("PATH") ?? "").Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            var folder = entry.Trim().Trim('"');
            if (folder.Length > 0 && Path.Combine(folder, name) is var candidate && File.Exists(candidate))
            {
                return Path.GetFullPath(candidate);
            }
        }
        return null;
    }

    // JAVA_VERSION from the release file of the runtime the executable belongs to, following links to it. A launcher
    // copied out of its runtime, as some installers leave on PATH, has no release file, and on Windows says its version
    // in its own resources.
    private static string? ReadJavaVersion(string java)
    {
        if (ReleaseValue(java, "JAVA_VERSION") is { } released)
        {
            return released;
        }
        if (!OperatingSystem.IsWindows() || !File.Exists(java))
        {
            return null;
        }
        var info = FileVersionInfo.GetVersionInfo(java);
        return new[] { info.ProductVersion, info.FileVersion }.Select(v => v?.Trim()).FirstOrDefault(v => !string.IsNullOrEmpty(v));
    }

    // The executable's own header first, since that is what the OS loads; OS_ARCH from the release file where it has none.
    private static Architecture? ReadJavaArchitecture(string java) =>
        PeMachine(java) ?? ReleaseValue(java, "OS_ARCH")?.ToLowerInvariant() switch
        {
            "x86_64" or "amd64" or "x64" => Architecture.X64,
            "aarch64" or "arm64" => Architecture.Arm64,
            "x86" or "i386" or "i486" or "i586" or "i686" => Architecture.X86,
            "arm" or "aarch32" => Architecture.Arm,
            _ => null,
        };

    private static string? ReleaseValue(string java, string key)
    {
        var bin = Path.GetDirectoryName(RealPath(java));
        var home = bin is null ? null : Path.GetDirectoryName(bin);
        var release = home is null ? null : Path.Combine(home, "release");
        if (release is null || !File.Exists(release))
        {
            return null;
        }
        try
        {
            return File.ReadLines(release)
                .Where(l => l.StartsWith(key + "=", StringComparison.Ordinal))
                .Select(l => l[(key.Length + 1)..].Trim().Trim('"').Trim())
                .FirstOrDefault(v => v.Length > 0);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static string RealPath(string path)
    {
        try
        {
            return File.Exists(path) ? File.ResolveLinkTarget(path, returnFinalTarget: true)?.FullName ?? path : path;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return path;
        }
    }

    // The machine field of a PE header: the DOS stub's e_lfanew at 0x3C points at "PE\0\0", and the machine follows it.
    private static Architecture? PeMachine(string path)
    {
        try
        {
            using var file = File.OpenRead(path);
            Span<byte> dos = stackalloc byte[0x40];
            if (file.ReadAtLeast(dos, dos.Length, throwOnEndOfStream: false) < dos.Length || dos[0] != 'M' || dos[1] != 'Z')
            {
                return null;
            }
            var peAt = BinaryPrimitives.ReadInt32LittleEndian(dos[0x3C..]);
            if (peAt < dos.Length || peAt > file.Length - 6)
            {
                return null;
            }
            file.Position = peAt;
            Span<byte> pe = stackalloc byte[6];
            if (file.ReadAtLeast(pe, pe.Length, throwOnEndOfStream: false) < pe.Length || !pe[..4].SequenceEqual("PE\0\0"u8))
            {
                return null;
            }
            return BinaryPrimitives.ReadUInt16LittleEndian(pe[4..]) switch
            {
                0x014C => Architecture.X86,
                0x8664 => Architecture.X64,
                0x01C4 => Architecture.Arm,
                0xAA64 => Architecture.Arm64,
                _ => null,
            };
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}

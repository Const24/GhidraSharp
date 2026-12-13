using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Text;
using ModelContextProtocol;
using static System.FormattableString;

namespace Const24.GhidraSharp.Mcp.Session;

/// <summary>
/// Which process holds a project open, as the server that opened it wrote down beside it. Ghidra's own lock file names a
/// user, a host and a time and no process, so this is what lets a refused opener say who holds the project and whether
/// that process is still there.
/// </summary>
/// <param name="HostPid">The GhidraSharp MCP server that opened it.</param>
/// <param name="HostStarted">When that process started, UTC, so a later process that took its pid is not taken for it.</param>
/// <param name="JvmPid">The server JVM it opened the project through, which is what holds Ghidra's lock.</param>
/// <param name="JvmStarted">When that JVM started, UTC, or <c>null</c> if that could not be read.</param>
/// <param name="Machine">The machine both run on.</param>
/// <param name="Opened">When the project was opened, UTC.</param>
/// <param name="Writable">Whether it was opened for modification.</param>
// Why a marker beside the project, and why it outlives the process that wrote it: D98.
internal sealed record ProjectHolder(int HostPid, DateTime HostStarted, int JvmPid, DateTime? JvmStarted, string Machine, DateTime Opened, bool Writable)
{
    /// <summary>The marker's name, in the project's folder beside its <c>.gpr</c>.</summary>
    internal const string FileName = AnalysisStore.HolderFileName;

    // Ghidra's words for a project another process has open, which name neither the holder nor a way on.
    internal const string GhidraLockRefusal = AnalysisStore.GhidraLockRefusal;

    // Linux derives a start time from boot time and clock ticks, so two reads of one process can differ a little.
    internal static readonly TimeSpan StartTimeSlack = AnalysisStore.ProcessStartSlack;

    /// <summary>
    /// Record that <paramref name="server"/> holds the project in <paramref name="projectDir"/>. Best effort: without the
    /// marker a refused opener can still name what Ghidra's lock file says, and the open must not fail for it.
    /// </summary>
    internal static void Write(string projectDir, GhidraServer server, bool writable)
    {
        try
        {
            using var self = Process.GetCurrentProcess();
            var holder = new ProjectHolder(
                Environment.ProcessId, self.StartTime.ToUniversalTime(), server.ProcessId, StartOf(server.ProcessId),
                Environment.MachineName, DateTime.UtcNow, writable);
            File.WriteAllLines(Path.Combine(projectDir, FileName), holder.Lines());
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException or Win32Exception)
        {
            // See above.
        }
    }

    /// <summary>The marker in <paramref name="projectDir"/>, or <c>null</c> if there is none or it does not parse.</summary>
    internal static ProjectHolder? Read(string projectDir)
    {
        Dictionary<string, string> fields;
        try
        {
            var path = Path.Combine(projectDir, FileName);
            if (!File.Exists(path))
            {
                return null;
            }
            fields = File.ReadAllLines(path)
                .Select(line => line.Split('=', 2))
                .Where(pair => pair.Length == 2)
                .ToDictionary(pair => pair[0].Trim(), pair => pair[1].Trim(), StringComparer.Ordinal);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return null;
        }
        return int.TryParse(fields.GetValueOrDefault("host_pid"), NumberStyles.None, CultureInfo.InvariantCulture, out var hostPid)
            && Time(fields.GetValueOrDefault("host_started")) is { } hostStarted
            && int.TryParse(fields.GetValueOrDefault("jvm_pid"), NumberStyles.None, CultureInfo.InvariantCulture, out var jvmPid)
            && fields.GetValueOrDefault("machine") is { Length: > 0 } machine
            && Time(fields.GetValueOrDefault("opened")) is { } opened
            ? new ProjectHolder(hostPid, hostStarted, jvmPid, Time(fields.GetValueOrDefault("jvm_started")), machine, opened,
                fields.GetValueOrDefault("writable") == "true")
            : null;

        static DateTime? Time(string? text) =>
            DateTime.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var at) ? at : null;
    }

    internal IEnumerable<string> Lines() =>
    [
        Invariant($"host_pid={HostPid}"),
        Invariant($"host_started={HostStarted:o}"),
        Invariant($"jvm_pid={JvmPid}"),
        .. JvmStarted is { } jvmStarted ? [Invariant($"jvm_started={jvmStarted:o}")] : Array.Empty<string>(),
        $"machine={Machine}",
        Invariant($"opened={Opened:o}"),
        Writable ? "writable=true" : "writable=false",
    ];

    /// <summary>
    /// What a caller refused the project at <paramref name="gprPath"/>, because another process has it open, is told:
    /// the holder this server's kind recorded, and whether it is still there, then what Ghidra's lock file says.
    /// </summary>
    internal static string Refusal(string gprPath)
    {
        var text = new StringBuilder($"Another process holds the project {gprPath}, so it cannot be opened here. ");
        var holder = Read(Path.GetDirectoryName(gprPath) ?? "");
        text.Append(holder is null ? "No GhidraSharp server recorded opening it. " : holder.Says(DateTime.UtcNow));
        text.Append(GhidraLockFileSays(Path.ChangeExtension(gprPath, ".lock")));
        text.Append("Retry once its holder has closed it, or open_program with snapshot: true to read a copy of what it last saved.");
        return text.ToString();
    }

    /// <summary>
    /// Whether a process holds the project in <paramref name="projectDir"/> now, as Ghidra's lock says: a byte-range lock on
    /// <c>&lt;name&gt;.lock~</c>, which the system lets go of when its holder dies. <c>false</c> with no such file, or with
    /// one nobody locks, as a killed holder leaves it; <c>true</c> where the system refuses the open or the lock as in use;
    /// <c>null</c> where that cannot be told: on macOS, which takes no byte-range lock, and where the user may not open the
    /// file to write it (D225). Nothing is deleted, and the lock is taken for no longer than the look.
    /// </summary>
    internal static bool? HeldNow(string projectDir)
    {
        var channelLock = Path.Combine(projectDir, PersistStore.ProjectName + ".lock~");
        if (!File.Exists(channelLock))
        {
            return false;
        }
        return OperatingSystem.IsWindows() || OperatingSystem.IsLinux() ? LockHeld(channelLock) : null;
    }

    [System.Runtime.Versioning.UnsupportedOSPlatform("macos")]
    private static bool? LockHeld(string channelLock)
    {
        try
        {
            using var probe = new FileStream(channelLock, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete);
            probe.Lock(0, long.MaxValue);
            probe.Unlock(0, long.MaxValue);
            return false;
        }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException)
        {
            return false;   // its holder let go, and Ghidra deleted the file, since the look above
        }
        catch (IOException)
        {
            return true;
        }
        catch (Exception e) when (e is UnauthorizedAccessException or PlatformNotSupportedException)
        {
            return null;
        }
    }

    private string Says(DateTime now)
    {
        var how = Invariant($"{(Writable ? "writable" : "read-only")} {Ago(now - Opened)} ago ({Opened:yyyy-MM-dd HH:mm:ss}Z)");
        if (!string.Equals(Machine, Environment.MachineName, StringComparison.OrdinalIgnoreCase))
        {
            return Invariant(
                $"GhidraSharp server process {HostPid} on machine {Machine} opened it {how} through JVM process {JvmPid}; this server cannot see that machine's processes. ");
        }
        if (!IsRunning(JvmPid, JvmStarted))
        {
            return Invariant(
                $"The last GhidraSharp server to record opening it, process {HostPid}, opened it {how} through JVM process {JvmPid}, which is no longer running, so something else holds it now. ");
        }
        return IsRunning(HostPid, HostStarted)
            ? Invariant($"GhidraSharp server process {HostPid} opened it {how} through JVM process {JvmPid}, and both are running. ")
            : Invariant(
                $"GhidraSharp server process {HostPid} opened it {how} and has exited, but its JVM, process {JvmPid}, still runs and holds the project: ending that process frees it. ");
    }

    // A pid alone can name a later process that took the number; the start time says whether it is the one recorded.
    private static bool IsRunning(int pid, DateTime? started)
    {
        try
        {
            using var process = Process.GetProcessById(pid);
            return !process.HasExited
                && (started is not { } recorded || (process.StartTime.ToUniversalTime() - recorded).Duration() < StartTimeSlack);
        }
        catch (ArgumentException)
        {
            return false;   // no process has that id
        }
        catch (Exception e) when (e is InvalidOperationException or Win32Exception or NotSupportedException)
        {
            return true;    // there, and not ours to look into: saying it is gone would send the caller looking elsewhere
        }
    }

    private static DateTime? StartOf(int pid)
    {
        try
        {
            using var process = Process.GetProcessById(pid);
            return process.StartTime.ToUniversalTime();
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException or Win32Exception or NotSupportedException)
        {
            return null;
        }
    }

    private static string Ago(TimeSpan span) =>
        span.TotalMinutes < 1 ? "under a minute"
        : span.TotalHours < 1 ? Invariant($"{(int)span.TotalMinutes} min")
        : span.TotalDays < 1 ? Invariant($"{(int)span.TotalHours} h {span.Minutes} min")
        : Invariant($"{(int)span.TotalDays} d {span.Hours} h");

    // Ghidra writes the lock file with java.util.Properties: a user, a host and a time in the default format of the JVM
    // that took the lock, which is quoted as written rather than parsed.
    private static string GhidraLockFileSays(string lockPath)
    {
        Dictionary<string, string> properties;
        try
        {
            if (!File.Exists(lockPath))
            {
                return "";
            }
            properties = JavaProperties(File.ReadAllLines(lockPath));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return $"Ghidra's lock file {lockPath} could not be read. ";
        }
        return $"Ghidra's lock file {lockPath} names user '{properties.GetValueOrDefault("Username")}' on host " +
               $"'{properties.GetValueOrDefault("Hostname")}', locked at '{properties.GetValueOrDefault("Timestamp")}'. ";
    }

    /// <summary>The entries of a java.util.Properties file as Properties.store writes it: one per line, escaped.</summary>
    internal static Dictionary<string, string> JavaProperties(IEnumerable<string> lines)
    {
        var entries = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var raw in lines)
        {
            var line = raw.TrimStart();
            if (line.Length == 0 || line[0] is '#' or '!')
            {
                continue;
            }
            var split = Separator(line);
            entries[Unescape(line[..split].TrimEnd())] = split < line.Length ? Unescape(line[(split + 1)..].TrimStart()) : "";
        }
        return entries;

        static int Separator(string line)
        {
            for (var i = 0; i < line.Length; i++)
            {
                if (line[i] == '\\')
                {
                    i++;
                }
                else if (line[i] is '=' or ':')
                {
                    return i;
                }
            }
            return line.Length;
        }
    }

    private static string Unescape(string text)
    {
        var plain = new StringBuilder(text.Length);
        for (var i = 0; i < text.Length; i++)
        {
            if (text[i] != '\\' || i + 1 == text.Length)
            {
                plain.Append(text[i]);
                continue;
            }
            var next = text[++i];
            if (next == 'u' && i + 4 < text.Length
                && int.TryParse(text.AsSpan(i + 1, 4), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var code))
            {
                plain.Append((char)code);
                i += 4;
                continue;
            }
            plain.Append(next switch { 't' => '\t', 'n' => '\n', 'r' => '\r', 'f' => '\f', _ => next });
        }
        return plain.ToString();
    }
}

/// <summary>An open refused because another process holds the project, with <see cref="ProjectHolder.Refusal"/> as its text.</summary>
internal sealed class ProjectHeldException(string message, Exception inner) : McpException(message, inner);

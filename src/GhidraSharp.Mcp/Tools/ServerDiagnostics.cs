using System.Runtime.InteropServices;

namespace Const24.GhidraSharp.Mcp.Tools;

/// <summary>What can be told about this machine with no JVM: server_info's checks and the report at start.</summary>
internal static class ServerDiagnostics
{
    internal const string Ok = "ok", Failed = "failed", Unknown = "unknown";

    /// <param name="Name">Which check.</param>
    /// <param name="Status"><see cref="Unknown"/> is kept apart from <see cref="Failed"/>: nothing here runs a process, so some things cannot be read, and a working setup must not be told it is broken.</param>
    /// <param name="Detail">What was found.</param>
    /// <param name="Remedy">What to do about it, when anything can be done.</param>
    internal sealed record Check(string Name, string Status, string Detail, string? Remedy = null);

    internal static IReadOnlyList<Check> Run(McpOptions options, Func<string, string?> environment)
    {
        var install = NonEmpty(options.GhidraInstallDir) ?? NonEmpty(environment("GHIDRA_INSTALL_DIR"));
        var properties = ReadInstallProperties(install);
        var checks = new List<Check>
        {
            GhidraInstall(install, properties),
            Jdk(NonEmpty(environment("JAVA_HOME")), properties),
            Decompiler(install, properties),
            Server(options),
        };
        if (ArgFileGhidra(options, install) is { } argFile)
        {
            checks.Add(argFile);
        }
        checks.Add(Writable("store", options.StoreDir));
        checks.Add(Writable("journal", options.JournalDir));
        return checks;
    }

    // To the host's log at start. Which server won is the line nothing else would say: D30's trap was a stale
    // GHIDRASHARP_SERVER_DIR beating the folder beside the dll without a word.
    internal static IReadOnlyList<string> StartupReport(McpOptions options, Func<string, string?> environment)
    {
        var server = GhidraServer.Locate(options.ToServerOptions());
        var lines = new List<string>();
        if (server.Path is not null)
        {
            lines.Add($"server: {server.Path}, from {Why(server.Source)}");
        }
        if (server.PassedOver.Count > 0)
        {
            lines.Add($"passed over: {string.Join(", ", server.PassedOver)}");
        }
        lines.AddRange(Run(options, environment)
            .Where(c => c.Status == Failed)
            .Select(c => $"{c.Name} failed: {c.Detail}{(c.Remedy is null ? "" : " " + c.Remedy)}"));
        return lines;
    }

    internal static Check JvmLifetime(IEnumerable<GhidraServer> running)
    {
        const string name = "jvm_lifetime";
        if (!OperatingSystem.IsWindows())
        {
            return new Check(name, Unknown, "Only Windows ties a JVM to its host: a hard kill of this process leaves its JVMs holding their project locks.");
        }
        var servers = running.ToList();
        if (servers.Count == 0)
        {
            return new Check(name, Unknown, "No JVM is running to ask about.");
        }
        var untied = servers.Count(s => !s.DiesWithHost);
        return untied == 0
            ? new Check(name, Ok, $"All {servers.Count} running JVMs die with this process, however it dies.")
            : new Check(name, Failed, $"{untied} of {servers.Count} running JVMs could not be tied to this process, so a hard kill of it leaves them holding their project locks.",
                "Stop this server in an orderly way, and look for what refuses it a job object, such as a job the host itself runs under.");
    }

    private static string Why(ServerSource source) => source switch
    {
        ServerSource.ServerDirectoryOption => "--server-dir",
        ServerSource.ArgFileOption => "--argfile",
        ServerSource.EnvironmentVariable => "GHIDRASHARP_SERVER_DIR, which wins over the folder beside this dll",
        ServerSource.BesideApp => "the folder beside this dll",
        ServerSource.NotFound => "nothing",
        _ => throw new ArgumentOutOfRangeException(nameof(source)),
    };

    private static string? NonEmpty(string? value) => string.IsNullOrWhiteSpace(value) ? null : value;

    private static Dictionary<string, string>? ReadInstallProperties(string? install)
    {
        var path = install is null ? null : Path.Combine(install, "Ghidra", "application.properties");
        return path is null || !File.Exists(path)
            ? null
            : File.ReadLines(path)
                .Select(l => l.Split('=', 2))
                .Where(p => p.Length == 2)
                .GroupBy(p => p[0].Trim(), StringComparer.Ordinal)
                .ToDictionary(g => g.Key, g => g.Last()[1].Trim(), StringComparer.Ordinal);
    }

    private static Check GhidraInstall(string? install, Dictionary<string, string>? properties)
    {
        const string name = "ghidra_install";
        if (install is null)
        {
            return new Check(name, Failed, "No Ghidra install is named.", "Pass --ghidra or set GHIDRA_INSTALL_DIR.");
        }
        return properties is null
            ? new Check(name, Failed, $"'{install}' has no Ghidra/application.properties, so it is not a Ghidra install.", "Point --ghidra or GHIDRA_INSTALL_DIR at the folder that holds Ghidra/.")
            : new Check(name, Ok, $"Ghidra {properties.GetValueOrDefault("application.version", "of no stated version")} at {install}");
    }

    private static Check Jdk(string? javaHome, Dictionary<string, string>? properties)
    {
        const string name = "jdk";
        const string setJavaHome = "Set JAVA_HOME so this can be read.";
        if (javaHome is null || !File.Exists(Path.Combine(javaHome, "bin", OperatingSystem.IsWindows() ? "java.exe" : "java")))
        {
            return new Check(name, Unknown, "JAVA_HOME names no JDK, so java comes from PATH, and nothing here runs it to ask.", setJavaHome);
        }
        var release = Path.Combine(javaHome, "release");
        var version = !File.Exists(release)
            ? null
            : File.ReadLines(release)
                .Where(l => l.StartsWith("JAVA_VERSION=", StringComparison.Ordinal))
                .Select(l => l["JAVA_VERSION=".Length..].Trim('"', ' '))
                .FirstOrDefault();
        if (version is null || !int.TryParse(version.Split('.')[0], out var major))
        {
            return new Check(name, Unknown, $"{javaHome} has no readable release file, so its version cannot be read.");
        }
        if (properties is null || !int.TryParse(properties.GetValueOrDefault("application.java.min"), out var min))
        {
            return new Check(name, Unknown, $"JDK {version} at {javaHome}; no install declares what it needs.");
        }
        var max = int.TryParse(properties.GetValueOrDefault("application.java.max"), out var declared) ? declared : int.MaxValue;
        return major >= min && major <= max
            ? new Check(name, Ok, $"JDK {version} at {javaHome}")
            : new Check(name, Failed, $"JDK {version} at {javaHome}, and this Ghidra declares {min}{(max == int.MaxValue ? " or newer" : $" to {max}")}.", "Point JAVA_HOME at a JDK it accepts.");
    }

    private static Check Decompiler(string? install, Dictionary<string, string>? properties)
    {
        const string name = "decompiler";
        if (install is null || properties is null)
        {
            return new Check(name, Unknown, "There is no install to look in.");
        }
        var os = OperatingSystem.IsWindows() ? "win" : OperatingSystem.IsLinux() ? "linux" : OperatingSystem.IsMacOS() ? "mac" : null;
        var arch = RuntimeInformation.OSArchitecture == Architecture.X64 ? "x86_64" : RuntimeInformation.OSArchitecture == Architecture.Arm64 ? "arm_64" : null;
        if (os is null || arch is null)
        {
            return new Check(name, Unknown, $"Ghidra ships no folder this can name for {RuntimeInformation.OSDescription} on {RuntimeInformation.OSArchitecture}.");
        }
        var path = Path.Combine(install, "Ghidra", "Features", "Decompiler", "os", $"{os}_{arch}", OperatingSystem.IsWindows() ? "decompile.exe" : "decompile");
        return File.Exists(path)
            ? new Check(name, Ok, path)
            : new Check(name, Failed, $"{path} does not exist, so programs open and nothing decompiles.", "A release build carries it for its platforms; otherwise build it with Ghidra's support/buildNatives.");
    }

    private static Check Server(McpOptions options)
    {
        const string name = "server";
        var server = GhidraServer.Locate(options.ToServerOptions());
        if (server.Path is null)
        {
            return new Check(name, Failed, "No server is named and none is beside this dll.", "Pass --server-dir, or --argfile with one from 'writeServerArgs' or 'dotnet publish'.");
        }
        var found = server.Source == ServerSource.ArgFileOption ? File.Exists(server.Path) : Directory.Exists(Path.Combine(server.Path, "lib"));
        return found
            ? new Check(name, Ok, $"{server.Path}, from {Why(server.Source)}")
            : new Check(name, Failed, $"{server.Path}, from {Why(server.Source)}, does not exist.", "Pass --server-dir, or --argfile with one from 'writeServerArgs' or 'dotnet publish'.");
    }

    // Ghidra reads its version from the layout and runs the jars on the classpath, so an argfile from another
    // install gives the new version's name to the old version's code. Only an argfile launch has two inputs.
    private static Check? ArgFileGhidra(McpOptions options, string? install)
    {
        const string name = "argfile_ghidra";
        if (options.ArgFile is null || !File.Exists(options.ArgFile)
            || GhidraServer.Locate(options.ToServerOptions()).Source != ServerSource.ArgFileOption)
        {
            return null;
        }
        const string frameworkJars = "/Ghidra/Framework/";
        var root = File.ReadAllText(options.ArgFile)
            .Split(['\n', '\r', '"', Path.PathSeparator], StringSplitOptions.RemoveEmptyEntries)
            .Select(e => e.Replace('\\', '/').Trim())
            .Where(e => e.Contains(frameworkJars, StringComparison.Ordinal))
            .Select(e => e[..e.IndexOf(frameworkJars, StringComparison.Ordinal)])
            .FirstOrDefault();
        if (root is null)
        {
            return new Check(name, Unknown, $"{options.ArgFile} names no Ghidra jars.");
        }
        if (install is null)
        {
            return new Check(name, Unknown, $"The argfile's jars are from {root}, and no install is named to compare it with.");
        }
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        return string.Equals(FullDirectory(root), FullDirectory(install), comparison)
            ? new Check(name, Ok, $"The argfile and the install are both {install}")
            : new Check(name, Failed, $"The argfile's jars are from {root}, and the install named is {install}: Ghidra would report the second's version and run the first's code.",
                "Point --ghidra at the first, or rebuild the argfile against the second.");

        static string FullDirectory(string path) => Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
    }

    private static Check Writable(string name, string directory)
    {
        try
        {
            Directory.CreateDirectory(directory);
            var probe = Path.Combine(directory, $".write-check-{Guid.NewGuid():N}");
            File.WriteAllBytes(probe, []);
            File.Delete(probe);
            return new Check(name, Ok, directory);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return new Check(name, Failed, $"{directory} cannot be written: {e.Message}", $"Point --{name}-dir somewhere that can.");
        }
    }
}

using System.Globalization;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;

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
            Jdk(options, properties, environment),
            Decompiler(install, properties),
            Server(options.ToServerOptions()),
            ServerWire(options),
        };
        if (OperatingSystem.IsWindows())
        {
            checks.Add(CommandLine(options.ToServerOptions()));
        }
        if (Launch(options.ToServerOptions()) is { } launch)
        {
            checks.Add(launch);
        }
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

    /// <summary>
    /// Which server a start ran and what chose it, said where a start was refused: the refusal names a server older than
    /// this one, and only this says which folder or flag to change. A start that found none is told where to get one, as
    /// the client's own refusal speaks of its package and options, which a host's configuration does not have.
    /// </summary>
    /// <param name="server">What the start was given.</param>
    /// <param name="knownOlder">The refusal was for the server's wire. A start can also fail before the server says
    /// anything of itself, for an older server and for a java that would not run alike, and then its age is not known.</param>
    internal static string ServerStarted(GhidraServerOptions server, bool knownOlder) =>
        GhidraServer.Locate(server) is { Path: { } path } located
            ? $"The server it started is {path}, from {Why(located.Source)}. " +
              (knownOlder ? "server_info says which wire that one speaks." : "If that one is older than this tool, server_info's server_wire check fails it.")
            : NoServerToStart();

    /// <summary>A start with these options finds no server at all, named or beside this dll.</summary>
    internal static bool NoServerLocated(GhidraServerOptions server) => GhidraServer.Locate(server).Path is null;

    // The tool user's fix, which leads where a start found no server (D185): the installed tool and a published copy
    // start with a server beside the dll, so for them none there means the folder went away under a running tool.
    private static string NoServerToStart()
    {
        var beside = Path.Combine(AppContext.BaseDirectory, "ghidrasharp-server");
        var variable = NonEmpty(Environment.GetEnvironmentVariable("GHIDRASHARP_SERVER_DIR")) is { } named
            ? $"GHIDRASHARP_SERVER_DIR names {named}, which holds no lib folder"
            : "no --server-dir, --argfile or GHIDRASHARP_SERVER_DIR names another";
        return $"This tool has no Java server to start: {beside} holds none, and {variable}. The installed tool and a published copy " +
            "keep their server in that folder, and an update or an uninstall of the tool, or a cleaned packages folder, can take it " +
            $"from under a server that is running. {ToolUsersFix} {OwnServer("--server-dir", "Or point")}";
    }

    private const string ToolUsersFix =
        "Install this version of the tool again, or restart this MCP server so that the host starts the version installed now.";

    // The installed tool and a published copy have a server beside the dll and a build run from its output folder has
    // none, so a remedy may send a user to the folder beside this dll only where one is.
    private static bool ServerBesideThisDll => Directory.Exists(Path.Combine(AppContext.BaseDirectory, "ghidrasharp-server", "lib"));

    private static string OwnServer(string setting, string lead = "Point") =>
        $"{lead} {setting} at the server of this version: the folder ghidrasharp-server beside the dll of the installed " +
        $"Const24.GhidraSharp.Mcp {ServerInfoTools.Version} tool or of a copy 'dotnet publish' makes, or the one 'installDist' " +
        "builds from this version's source.";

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
            return new Check(name, Failed, "No Ghidra install is named.",
                "Pass --ghidra, or set GHIDRA_INSTALL_DIR in the env of this server's entry: an MCP client may start a server with only part of your environment.");
        }
        return properties is null
            ? new Check(name, Failed, $"'{install}' has no Ghidra/application.properties, so it is not a Ghidra install.", "Point --ghidra or GHIDRA_INSTALL_DIR at the folder that holds Ghidra/.")
            : new Check(name, Ok, $"Ghidra {properties.GetValueOrDefault("application.version", "of no stated version")} at {install}");
    }

    // LocateJava is the launch's own choice, so a java found only on PATH is named and judged here rather than left
    // unknown (D97).
    private static Check Jdk(McpOptions options, Dictionary<string, string>? properties, Func<string, string?> environment)
    {
        const string name = "jdk";
        var server = options.ToServerOptions();
        var java = GhidraServer.LocateJava(server);
        var remedy = java.Source switch
        {
            JavaSource.JavaExeOption => "Point --java at a 64-bit JDK this Ghidra accepts.",
            JavaSource.JavaHome => "Point JAVA_HOME at a 64-bit JDK this Ghidra accepts, or pass --java.",
            JavaSource.PathVariable or JavaSource.NotFound => NonEmpty(environment("JAVA_HOME")) is { } home
                ? $"JAVA_HOME ('{home}') holds no java: point it at a 64-bit JDK this Ghidra accepts, or pass --java."
                : "This server's environment has no JAVA_HOME, which an MCP client that passes on only part of your environment leaves out: " +
                    "set it in the env of this server's entry, or pass --java.",
            _ => throw new ArgumentOutOfRangeException(nameof(options)),
        };
        if (java.Path is null)
        {
            return new Check(name, Failed, "No java: --java is not given, JAVA_HOME names none, and no folder on PATH holds one.", remedy);
        }
        var found = $"{java.Path}, {JavaWhy(java.Source)}";
        if (!File.Exists(java.Path))
        {
            return new Check(name, Failed, $"{found}, does not exist.", remedy);
        }
        var described = $"java {java.Version ?? "of unread version"}{(java.Architecture is { } a ? $", {Arch(a)}," : "")} at {found}";
        if (java.Architecture is Architecture.X86 or Architecture.Arm)
        {
            return new Check(name, Failed, $"{described}: Ghidra asks for a 64-bit JDK, and a 32-bit JVM fails at start on a heap as large as a server's default.", remedy);
        }
        if (Major(java.Version) is not { } major)
        {
            return new Check(name, Unknown, $"java at {found}: its files do not say its version, and nothing here runs it to ask.");
        }
        if (properties is null || !int.TryParse(properties.GetValueOrDefault("application.java.min"), out var min))
        {
            return new Check(name, Unknown, $"{described}; no install declares what it needs.");
        }
        var max = int.TryParse(properties.GetValueOrDefault("application.java.max"), out var declared) ? declared : int.MaxValue;
        return major >= min && major <= max
            ? new Check(name, Ok, described)
            : new Check(name, Failed, $"{described}, and this Ghidra declares {min}{(max == int.MaxValue ? " or newer" : $" to {max}")}.", remedy);

        static string Arch(Architecture architecture) =>
            architecture is Architecture.X86 or Architecture.Arm ? $"32-bit {architecture.ToString().ToLowerInvariant()}" : architecture.ToString().ToLowerInvariant();
    }

    // The leading number. Any Java before 9 is below every Ghidra this server runs on, whether it says "1.8.0_511" or,
    // as a launcher's own resource does, "8.0.5110.33".
    private static int? Major(string? version) =>
        int.TryParse(version?.Split('.', '_', '+', '-')[0], NumberStyles.None, CultureInfo.InvariantCulture, out var major) ? major : null;

    private static string JavaWhy(JavaSource source) => source switch
    {
        JavaSource.JavaExeOption => "from --java",
        JavaSource.JavaHome => "from JAVA_HOME",
        JavaSource.PathVariable => "the first on PATH",
        JavaSource.NotFound => "found nowhere",
        _ => throw new ArgumentOutOfRangeException(nameof(source)),
    };

    /// <summary>
    /// What this process's environment lacks for a start, said where a start can fail. A client that starts a stdio
    /// server with only part of the user's environment leaves out <c>JAVA_HOME</c> and <c>GHIDRA_INSTALL_DIR</c>, and
    /// nothing else would say so. <c>null</c> when a flag or the environment gives both.
    /// </summary>
    internal static string? StartHint(GhidraServerOptions server, Func<string, string?> environment)
    {
        var lacking = new List<(string Variable, string Flag)>();
        if (NonEmpty(server.JavaExe) is null && NonEmpty(environment("JAVA_HOME")) is null)
        {
            lacking.Add(("JAVA_HOME", "--java <java executable>"));
        }
        if (NonEmpty(server.GhidraInstallDir) is null && NonEmpty(environment("GHIDRA_INSTALL_DIR")) is null)
        {
            lacking.Add(("GHIDRA_INSTALL_DIR", "--ghidra <install>"));
        }
        if (lacking.Count == 0)
        {
            return null;
        }
        var variables = string.Join(" and ", lacking.Select(l => l.Variable));
        return $"This server's environment has no {variables}. An MCP client can start a server with only part of your environment: " +
            $"set {variables} in the env of this server's entry, or pass {string.Join(" and ", lacking.Select(l => l.Flag))} in its args.";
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
        var root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(install));
        var path = Path.Combine(root, "Ghidra", "Features", "Decompiler", "os", $"{os}_{arch}", OperatingSystem.IsWindows() ? "decompile.exe" : "decompile");
        if (!File.Exists(path))
        {
            return new Check(name, Failed, $"{path} does not exist, so programs open and nothing decompiles.", "A release build carries it for its platforms; otherwise build it with Ghidra's support/buildNatives.");
        }
        // The file is there and Windows will not run it: a program's path takes MAX_PATH characters with the terminator
        // among them, whatever the machine's long-path setting, and Ghidra then says the decompiler is not found.
        const int windowsProgramPathLimit = 259;
        return OperatingSystem.IsWindows() && path.Length > windowsProgramPathLimit
            ? new Check(name, Failed,
                $"{path} is {path.Length} characters, and Windows starts no program whose path is longer than {windowsProgramPathLimit}: Ghidra would say the decompiler is not found, and no program would open.",
                $"Point --ghidra or GHIDRA_INSTALL_DIR at an install under a path of at most {root.Length - (path.Length - windowsProgramPathLimit)} characters.")
            : new Check(name, Ok, path);
    }

    private static Check Server(GhidraServerOptions options)
    {
        const string name = "server";
        var server = GhidraServer.Locate(options);
        if (server.Path is null)
        {
            // In the order a failed start gives (D185): the folder this would point --server-dir at first is the one that went.
            return new Check(name, Failed, "No server is named and none is beside this dll.",
                "The installed tool keeps its server beside its dll, so there the folder went away under a running server: " +
                $"{ToolUsersFix} {OwnServer("--server-dir", "Or point")} Or pass --argfile with one from 'writeServerArgs' or 'dotnet publish'.");
        }
        var found = server.Source == ServerSource.ArgFileOption ? File.Exists(server.Path) : Directory.Exists(Path.Combine(server.Path, "lib"));
        if (found)
        {
            return new Check(name, Ok, $"{server.Path}, from {Why(server.Source)}");
        }
        // Only a flag names a server that is not there: the variable and the folder beside the dll count once they exist.
        // The flag is given already, so the way out is another value for it, or none where this dll has a server.
        var remedy = server.Source == ServerSource.ArgFileOption
            ? "Point --argfile at one that exists, from 'writeServerArgs' or 'dotnet publish'" +
              (ServerBesideThisDll ? "; or leave it out for the server beside this dll." : ".")
            : ServerBesideThisDll
                ? "Point --server-dir at a ghidrasharp-server folder that exists, or leave it out for the server beside this dll."
                : OwnServer("--server-dir");
        return new Check(name, Failed, $"{server.Path}, from {Why(server.Source)}, does not exist.", remedy);
    }

    /// <summary>
    /// A server a flag names that is not there, said where a start fails on it: the client's own refusal speaks of its
    /// package and options, and a host's entry has flags. <c>null</c> where the server named exists, or none is named.
    /// </summary>
    internal static string? NamedServerGone(GhidraServerOptions server) =>
        GhidraServer.Locate(server).Path is not null && Server(server) is { Status: Failed } gone ? $"{gone.Detail} {gone.Remedy}" : null;

    /// <summary>What to move where java cannot take the command line of a start, said where that start is refused; else <c>null</c>.</summary>
    internal static string? CommandLineRefused(GhidraServerOptions server) =>
        OperatingSystem.IsWindows() && CommandLine(server) is { Status: Failed } refused ? refused.Remedy : null;

    /// <summary>
    /// Whether a start is refused before java runs, for its command line or for the launch check's reasons, and what to
    /// change where the refusal's own words do not say it in this server's flags. A refused start ran no server, so
    /// there is none to name.
    /// </summary>
    internal static (bool Refused, string? Remedy) StartRefused(GhidraServerOptions server) =>
        CommandLineRefused(server) is { } move ? (true, move)
        : Launch(server) is { Status: Failed } launch ? (true, launch.Remedy)
        : (false, null);

    // What a start settles before java runs, beyond the line: the paths Ghidra cannot work from, which the client
    // refuses in words that say what to move, and the launch folder, where the jar that carries the classpath has to be
    // and each JVM's own folder, where java runs unless that folder would be too deep or cannot be made, is made (B55, B70).
    // Asked as a start asks, so a jar missing from that folder is written here as it would be there, and a JVM's folder is
    // made there and removed.
    private static Check? Launch(GhidraServerOptions options)
    {
        const string name = "launch";
        if (GhidraServer.Locate(options).Path is null)
        {
            return new Check(name, Unknown, "There is no launch to prepare: no server is found, as its own check says.");
        }
        ServerLaunchFolder? folder;
        try
        {
            folder = GhidraServer.PrepareLaunchFolder(options);
        }
        catch (IOException)
        {
            return new Check(name, Unknown, "There is no launch to prepare: the server or the Ghidra install is missing, as its own check says.");
        }
        catch (InvalidOperationException refusal)
        {
            // The client's words name the path and where to move it, and a path is not this server's flag to name.
            return new Check(name, Failed, $"A start is refused before java runs. {refusal.Message}");
        }
        if (folder is null)
        {
            // An argfile that names no classpath: java reads it itself, from the folder this process runs in.
            return null;
        }
        var where = folder.Path is null
            ? "ghidrasharp-launch under the user's local application data"
            : $"{folder.Path}, {(string.IsNullOrWhiteSpace(options.LaunchDirectory) ? "the default under the user's local application data" : "from --launch-dir")}";
        if (folder.Problem is not null)
        {
            return new Check(name, Failed,
                $"A start keeps the jar that carries the classpath in {where}, and runs java in a folder of the JVM's own there, and cannot: " +
                $"{folder.Problem.TrimEnd('.')}.",
                "Point --launch-dir at a folder this user can write and no other user can" +
                (OperatingSystem.IsWindows() ? $", with a path of at most {WindowsWorkingDirectoryLimit} characters." : "."));
        }
        var tooDeep = JvmFolderTooDeep(folder.Path!);
        if (!TakesAJvmFolder(folder.Path!))
        {
            return new Check(name, Ok,
                $"java runs in the launch folder itself, {where}, which holds the jar that carries its classpath and takes no new folder, " +
                "so a start makes the JVM no folder of its own: java writes its crash report, its compiler's replay file and what else " +
                "it writes where it runs, a dump or a file a script names relatively, in the launch folder, and takes the temp folder of " +
                "this server's environment. A --launch-dir this user can make a folder in" +
                (tooDeep ? $", of at most {LongestLaunchFolderForOwnFolders} characters," : "") + " runs each JVM in a folder of its own");
        }
        return tooDeep
            ? new Check(name, Ok,
                $"java runs in the launch folder itself, {where}, which holds the jar that carries its classpath: a folder of a JVM's own " +
                $"there would pass the {WindowsWorkingDirectoryLimit} characters Windows starts a process in, so the folder a start makes " +
                "for the JVM takes only its crash report and its compiler's replay file, and what else java writes where it runs, a dump " +
                $"or a file a script names relatively, is in the launch folder. A --launch-dir of at most {LongestLaunchFolderForOwnFolders} " +
                "characters runs each JVM in a folder of its own")
            : new Check(name, Ok, $"java runs in a folder of each JVM's own in {where}, which holds the jar that carries its classpath");
    }

    // Windows starts no process in a folder whose path passes 258 characters, and a JVM's own folder is jvm- and 16 hex digits
    // in the launch folder: where its path would pass that, java runs in the launch folder itself (B70). The client's rule,
    // which ServerDiagnosticsTests holds this one to.
    private const int WindowsWorkingDirectoryLimit = 258;
    private const string JvmFolderOfItsLength = "jvm-0000000000000000";

    private static int LongestLaunchFolderForOwnFolders => WindowsWorkingDirectoryLimit - JvmFolderOfItsLength.Length - 1;

    private static bool JvmFolderTooDeep(string launchFolder) =>
        OperatingSystem.IsWindows() && Path.Combine(launchFolder, JvmFolderOfItsLength).Length > WindowsWorkingDirectoryLimit;

    // A start makes the JVM's folder in the launch folder, and a file in it that it holds, and where it cannot, runs java in the
    // launch folder with no folder of its own (B70). Asked the same way, under a name a start gives, so that a folder this
    // cannot remove goes with those a start removes a week on. ServerDiagnosticsTests holds this to a start.
    private static bool TakesAJvmFolder(string launchFolder)
    {
        var probe = Path.Combine(launchFolder, "jvm-" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8)));
        try
        {
            Directory.CreateDirectory(probe);
            new FileStream(Path.Combine(probe, "host.lock"), FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.DeleteOnClose).Dispose();
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return false;
        }
        finally
        {
            try
            {
                Directory.Delete(probe, recursive: true);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                // Not made, or held a moment by a scanner: a start removes it once it has aged.
            }
        }
    }

    // Java on Windows reads its command line, and finds its own runtime, through the ANSI code page, and Windows takes a
    // line of 32,767 characters. A start keeps the jars of the server and of Ghidra off the line, in the manifest of a
    // jar, so a tool under a profile named outside the code page starts: what can still fail is the java's own path, and
    // what an argfile puts on the line (B53, B55).
    [SupportedOSPlatform("windows")]
    private static Check CommandLine(GhidraServerOptions options)
    {
        const string name = "command_line";
        ServerCommandLine line;
        try
        {
            line = GhidraServer.MeasureCommandLine(options);
        }
        catch (Exception e) when (e is IOException or InvalidOperationException)
        {
            return new Check(name, Unknown, "There is no launch to measure: the server or the Ghidra install is missing, as its own check says, or a start refuses its path, as the launch check says.");
        }
        var measured = $"{line.Length} of the {line.Limit} characters Windows takes";
        if (line.UnwritableText is { } text)
        {
            return text == GhidraServer.LocateJava(options).Path
                ? new Check(name, Failed,
                    $"The java a start runs is '{text}', and this machine's ANSI code page ({line.CodePage}) cannot write that path: java finds " +
                    "its own runtime through it, and would exit saying it could not find java.dll.",
                    "Use a JDK under a folder whose name that code page writes, such as plain ASCII, and point --java or JAVA_HOME at it.")
                : new Check(name, Failed,
                    $"'{text}' is on java's command line, and this machine's ANSI code page ({line.CodePage}) cannot write it: java reads the " +
                    "line through it, and would read another text. The jars of the server and of Ghidra are not on the line, so this is from the " +
                    "argfile: an option in it, or the argfile's own path where it names no classpath.",
                    "Change that option to text the code page writes, such as plain ASCII; where what it cannot write is the name of a file, the " +
                    "argfile's own among them, put that file under a folder whose name the code page writes. Or leave --argfile out where a server is beside this dll.");
        }
        return line.Fits
            ? new Check(name, Ok, $"{measured}, and code page {line.CodePage} writes all of it; the jars of the server and of Ghidra are not on the line, wherever they are")
            : new Check(name, Failed,
                $"{measured}: Windows would refuse to start java. The jars of the server and of Ghidra are not on the line, so what fills it is the argfile's options.",
                "Give the argfile fewer options, or shorter ones.");
    }

    internal const string WireRevisionResource = "wire-revision";

    // The server keeps the number its Ping answers in a resource, which lies loose in a class directory and at the
    // root of the jar alike, so the first classpath entry that holds one says what a start would be refused on (B52).
    private static Check ServerWire(McpOptions options)
    {
        const string name = "server_wire";
        var server = GhidraServer.Locate(options.ToServerOptions());
        var entries = server switch
        {
            { Path: null } => null,
            { Source: ServerSource.ArgFileOption } => File.Exists(server.Path) ? ArgFileEntries(options.ToServerOptions(), server.Path) : null,
            _ => Directory.Exists(Path.Combine(server.Path, "lib")) ? Directory.GetFiles(Path.Combine(server.Path, "lib"), "*.jar").Order(StringComparer.Ordinal) : null,
        };
        if (entries is null)
        {
            return new Check(name, Unknown, "There is no server to look in.");
        }
        var mine = GhidraClient.WireRevision.ToString(CultureInfo.InvariantCulture);
        var (holder, held) = entries.Select(e => (Entry: e, Revision: WireRevisionIn(e))).FirstOrDefault(e => e.Revision is not null);
        var remedy = server.Source switch
        {
            ServerSource.ServerDirectoryOption => ServerBesideThisDll
                ? "Point --server-dir at the server of this version, or leave it out for the one beside this dll."
                : OwnServer("--server-dir"),
            ServerSource.ArgFileOption =>
                "Point --argfile at one written for this version's server: 'writeServerArgs' in this version's source, or 'dotnet publish'" +
                (ServerBesideThisDll ? "; or leave it out for the server beside this dll." : "."),
            ServerSource.EnvironmentVariable => ServerBesideThisDll
                ? "Point GHIDRASHARP_SERVER_DIR at the server of this version, or unset it for the one beside this dll."
                : OwnServer("GHIDRASHARP_SERVER_DIR"),
            ServerSource.BesideApp or ServerSource.NotFound =>
                "Install this version of the tool again, or publish it again from its source: either lays its own server beside the dll. Or " +
                OwnServer("--server-dir", lead: "point"),
            _ => throw new ArgumentOutOfRangeException(nameof(options)),
        };
        if (held is not { } revision)
        {
            return new Check(name, Failed,
                $"No classpath entry of {server.Path}, from {Why(server.Source)}, holds a {WireRevisionResource}, as in every server before 0.8.0: " +
                $"this version speaks wire revision {mine} and refuses that server at its start.", remedy);
        }
        var said = $"wire revision {revision.ToString(CultureInfo.InvariantCulture)} in {holder}";
        return revision >= GhidraClient.WireRevision
            ? new Check(name, Ok, said)
            : new Check(name, Failed, $"{said}, from {Why(server.Source)}: this version speaks revision {mine} and refuses that server at its start.", remedy);
    }

    private static int? WireRevisionIn(string classpathEntry)
    {
        try
        {
            string? text = null;
            if (Directory.Exists(classpathEntry))
            {
                var loose = Path.Combine(classpathEntry, WireRevisionResource);
                text = File.Exists(loose) ? File.ReadAllText(loose) : null;
            }
            else if (File.Exists(classpathEntry))
            {
                using var jar = ZipFile.OpenRead(classpathEntry);
                if (jar.GetEntry(WireRevisionResource) is { } packed)
                {
                    using var reader = new StreamReader(packed.Open());
                    text = reader.ReadToEnd();
                }
            }
            return int.TryParse(text?.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var revision) ? revision : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            return null;   // not a jar, or not readable: the JVM would find no resource in it either
        }
    }

    // The classpath as a start reads it out of the argfile, so this and the start read one file one way: as UTF-8, or
    // through the ANSI code page where it is not, a folder/* entry as that folder's jars, a relative entry against the
    // folder this process runs in. Where the file names no classpath, or a start refuses the launch, what is left to
    // read is the file's own text.
    private static IEnumerable<string> ArgFileEntries(GhidraServerOptions launch, string argFile)
    {
        try
        {
            if (GhidraServer.LocateClassPath(launch) is { } classPath)
            {
                return classPath;
            }
        }
        catch (Exception e) when (e is IOException or InvalidOperationException)
        {
            // Its own check says what a start refuses.
        }
        return File.ReadAllText(argFile)
            .Split(['\n', '\r', '"', Path.PathSeparator], StringSplitOptions.RemoveEmptyEntries)
            .Select(e => e.Trim());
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
        var root = ArgFileEntries(options.ToServerOptions(), options.ArgFile)
            .Select(e => e.Replace('\\', '/'))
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

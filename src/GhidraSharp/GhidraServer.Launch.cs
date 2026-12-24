namespace Const24.GhidraSharp;

public sealed partial class GhidraServer
{
    /// <summary>Which server a launch with these options would run, and what it passed over to get there. Starts nothing.</summary>
    /// <param name="options">The options a launch would be given.</param>
    public static ServerLocation Locate(GhidraServerOptions? options = null)
    {
        options ??= new GhidraServerOptions();
        var offered = new List<(ServerSource Source, string Path)>();
        if (!string.IsNullOrWhiteSpace(options.ServerDirectory))
        {
            offered.Add((ServerSource.ServerDirectoryOption, Path.GetFullPath(options.ServerDirectory)));
        }
        if (!string.IsNullOrWhiteSpace(options.ArgFile))
        {
            offered.Add((ServerSource.ArgFileOption, Path.GetFullPath(options.ArgFile)));
        }
        // Explicit options beat the ambient environment: GHIDRASHARP_SERVER_DIR is a fallback for "nothing
        // configured", not an override of a configured launch.
        var env = Environment.GetEnvironmentVariable("GHIDRASHARP_SERVER_DIR");
        if (!string.IsNullOrWhiteSpace(env) && IsServerDirectory(env))
        {
            offered.Add((ServerSource.EnvironmentVariable, Path.GetFullPath(env)));
        }
        var beside = Path.Combine(AppContext.BaseDirectory, "ghidrasharp-server");
        if (IsServerDirectory(beside))
        {
            offered.Add((ServerSource.BesideApp, beside));
        }
        // A flag naming the folder a launch would find anyway is the published copy's own launch: nothing lost to it.
        var seen = new HashSet<string>(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
        var servers = offered.Where(o => seen.Add(FolderOf(o.Source, o.Path))).ToList();
        return servers.Count == 0
            ? new ServerLocation(ServerSource.NotFound, null, [])
            : new ServerLocation(servers[0].Source, servers[0].Path, [.. servers.Skip(1).Select(o => o.Path)]);

        static string FolderOf(ServerSource source, string path) => Path.TrimEndingDirectorySeparator(
            source == ServerSource.ArgFileOption ? Path.GetDirectoryName(path) ?? path : path);
    }

    internal const string MainClass = "io.github.const24.ghidrasharp.server.GhidraSharpServer";

    /// <summary>
    /// What a start hands java. A launch with a jar that carries the classpath runs java in the folder of the JVM's own that the
    /// start makes in the launch folder, and names the jar from there (B70); one with no jar runs java where this process runs.
    /// </summary>
    /// <param name="JvmOptions">This client's own options, which come first.</param>
    /// <param name="CallerOptions">The options of <see cref="GhidraServerOptions.JvmArgs"/> and of an argfile, before the classpath.</param>
    /// <param name="Jar">The jar that carries the classpath, or <c>null</c> where an argfile java reads itself names none.</param>
    /// <param name="AfterClassPath">The main class and its arguments, or the argfile java reads itself.</param>
    internal sealed record ServerLaunch(
        IReadOnlyList<string> JvmOptions, IReadOnlyList<string> CallerOptions, LaunchJar? Jar, IReadOnlyList<string> AfterClassPath)
    {
        /// <summary>The arguments java is handed, JVM options first, as java takes no option after the classpath's main class.</summary>
        public List<string> Args =>
            [.. JvmOptions, .. CallerOptions, .. Jar is { } jar ? (string[])["-cp", Path.Combine("..", jar.FileName)] : [], .. AfterClassPath];
    }

    internal static List<string> BuildLaunchArgs(GhidraServerOptions options) => PlanLaunch(options).Args;

    // Java on Windows reads its command line through the ANSI code page, and Windows takes 32,767 characters of one, so
    // no path of the server or of Ghidra goes there: the classpath is the Class-Path of a jar that holds nothing else,
    // and the line names that jar from the folder java runs in (B55, B70).
    internal static ServerLaunch PlanLaunch(GhidraServerOptions options)
    {
        var server = Locate(options);
        if (server.Source == ServerSource.ArgFileOption)
        {
            if (!File.Exists(server.Path))
            {
                throw new FileNotFoundException(
                    $"Java argfile not found: {server.Path}. A source build gets one from the server's 'writeServerArgs' Gradle " +
                    "task; a published MCP copy has its own in ghidrasharp-server/ beside the dll, written by 'dotnet publish'.",
                    server.Path);
            }
            var read = ArgFile.Read(server.Path);
            if (read.ClassPath is null)
            {
                // Nothing here to carry: java reads this one itself, as it always did, from the folder this process runs in,
                // with no folder of its own there and this process's temp folder.
                return new ServerLaunch(OwnJvmOptions(options), options.JvmArgs ?? [], null, ["@" + server.Path]);
            }
            var jar = LaunchJar.For(read.ClassPath);
            RefuseWhatGhidraCannotRunFrom(jar.ClassPath, options);
            return new ServerLaunch(OwnJvmOptions(options), [.. options.JvmArgs ?? [], .. read.Before], jar, read.After);
        }
        if (server.Path is not null)
        {
            var jar = LaunchJar.For(ServerClassPath(server.Path, options));
            RefuseWhatGhidraCannotRunFrom(jar.ClassPath, options);
            return new ServerLaunch(OwnJvmOptions(options), options.JvmArgs ?? [], jar, [MainClass]);
        }

        var env = Environment.GetEnvironmentVariable("GHIDRASHARP_SERVER_DIR");
        var envHint = string.IsNullOrWhiteSpace(env)
            ? ""
            : $" GHIDRASHARP_SERVER_DIR is set ('{env}') but does not contain a lib/ folder.";
        throw new InvalidOperationException(
            "No GhidraSharpServer found." + envHint + " Install the Const24.GhidraSharp.Server package, which lays one next " +
            "to your app, or set GhidraServerOptions.ServerDirectory to a ghidrasharp-server folder of this client's " +
            "version, or set ArgFile when building from source.");
    }

    // CreateProcess takes a program's path of MAX_PATH characters with the terminator among them, whatever the
    // machine's long-path setting: measured, a decompile.exe of 259 characters runs and one of 260 is "not found".
    private const int WindowsProgramPathLimit = 259;

    // Java starts from any folder under this launch, and three paths still leave Ghidra unable to work, each in words
    // that name no cause: a start says which before java runs.
    private static void RefuseWhatGhidraCannotRunFrom(IReadOnlyList<string> classPath, GhidraServerOptions options)
    {
        // The server writes the jar's entries back into java.class.path, one text parted at this character, which is
        // where Ghidra looks for its classes: an entry that holds it is two there, and Ghidra finds no extension point.
        if (classPath.FirstOrDefault(entry => entry.Contains(Path.PathSeparator)) is { } parted)
        {
            throw new InvalidOperationException(
                $"The classpath entry '{parted}' holds '{Path.PathSeparator}', the character that parts the entries of a classpath. Ghidra " +
                "reads its classes from the classpath as one text parted there, and would find none and never answer. Move the folder " +
                $"that entry is under, the server's or the Ghidra install's, to a path with no '{Path.PathSeparator}' in it.");
        }
        var named = options.GhidraInstallDir ?? Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR");
        if (string.IsNullOrWhiteSpace(named))
        {
            return;
        }
        var ghidra = Path.TrimEndingDirectorySeparator(Path.GetFullPath(named));
        if (ghidra.Contains('!'))
        {
            throw new InvalidOperationException(
                $"The Ghidra install is at '{ghidra}', and Ghidra takes no path that holds '!': its own launchers refuse one, and a server " +
                "started on it finds no language and opens no program. Use an install under a path with no '!' in it.");
        }
        if (OperatingSystem.IsWindows())
        {
            // win_x86_64 and win_arm_64 are one length, so which of the two Ghidra runs does not matter here.
            var decompiler = Path.Combine(ghidra, "Ghidra", "Features", "Decompiler", "os", "win_x86_64", "decompile.exe");
            if (decompiler.Length > WindowsProgramPathLimit)
            {
                throw new InvalidOperationException(
                    $"The Ghidra install is at '{ghidra}', {ghidra.Length} characters, which puts its decompiler at a path of {decompiler.Length}: " +
                    $"Windows starts no program whose path is longer than {WindowsProgramPathLimit}, so Ghidra would say the decompiler is not found " +
                    $"and open no program. Use an install under a path of at most {WindowsProgramPathLimit - (decompiler.Length - ghidra.Length)} characters.");
            }
        }
    }

    /// <summary>
    /// The classpath a launch with these options carries, each entry by its full path in the order java takes them: the
    /// jars of the server folder and of Ghidra, or what an argfile names, read as a start reads it, as UTF-8 and with a
    /// <c>folder/*</c> entry as the jars of that folder. <c>null</c> where the launch is an argfile that names no
    /// classpath, which java reads itself. Starts nothing and writes nothing.
    /// </summary>
    /// <param name="options">The options a launch would be given.</param>
    /// <exception cref="InvalidOperationException">No server is found, or the launch is one a start refuses for a path of
    /// the server or of Ghidra, as at a start.</exception>
    /// <exception cref="IOException">The server or the Ghidra install named does not exist, as at a start.</exception>
    public static IReadOnlyList<string>? LocateClassPath(GhidraServerOptions? options = null) =>
        PlanLaunch(options ?? new GhidraServerOptions()).Jar?.ClassPath;

    /// <summary>
    /// The launch folder a start with these options keeps the jar that carries the classpath in, and makes each JVM's own
    /// folder in, where java runs, asked as a start asks it: its path's length, on Windows at most 234 characters; the jar,
    /// where one found whole is left and one missing is written; and a JVM's folder, made there and removed again. Starts
    /// nothing. <c>null</c> where the launch is an argfile that names no classpath, which java reads itself from the folder
    /// this process runs in.
    /// </summary>
    /// <param name="options">The options a launch would be given.</param>
    /// <exception cref="InvalidOperationException">No server is found, or the launch is one a start refuses for a path of
    /// the server or of Ghidra, as at a start.</exception>
    /// <exception cref="IOException">The server or the Ghidra install named does not exist, as at a start.</exception>
    public static ServerLaunchFolder? PrepareLaunchFolder(GhidraServerOptions? options = null)
    {
        options ??= new GhidraServerOptions();
        if (PlanLaunch(options).Jar is not { } jar)
        {
            return null;
        }
        var folder = PrepareLaunchFolder(jar, options, LaunchJar.DefaultFolder(), out var own);
        // No JVM runs in this one: a start makes its own.
        own?.End(jvmExited: true);
        return folder;
    }

    // The steps a start and a check of the folder share, so that the two agree (B71). userFolder is the user's own folder for
    // launch jars, LaunchJar.DefaultFolder, or null where the user has none; own is the JVM's folder, which the caller ends, or
    // null where the folder has a problem.
    internal static ServerLaunchFolder PrepareLaunchFolder(LaunchJar jar, GhidraServerOptions options, string? userFolder, out JvmFolder? own)
    {
        own = null;
        var named = string.IsNullOrWhiteSpace(options.LaunchDirectory) ? userFolder : options.LaunchDirectory;
        if (named is null)
        {
            // No temp folder in its place: that one can be everyone's, and a jar found there is taken as the classpath.
            return new ServerLaunchFolder(null, "this user has no local application data folder to keep it under");
        }
        // A separator at the end of the name is no part of the folder's length, nor of the paths below it.
        var folder = Path.TrimEndingDirectorySeparator(Path.GetFullPath(named));
        if (folder.Length > JvmFolder.LongestLaunchFolder)
        {
            return new ServerLaunchFolder(folder,
                $"its path is {folder.Length} characters, and on Windows a start takes one of at most {JvmFolder.LongestLaunchFolder}: a JVM's temp " +
                $"folder in it is {JvmFolder.TempPathBelowLaunchFolder} characters longer, and java reads that path whole only up to {JvmFolder.WindowsTempPathLimit}");
        }
        try
        {
            jar.WriteTo(folder);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return new ServerLaunchFolder(folder, $"the jar that carries java's classpath, {jar.FileName}, is not in it and could not be written. {e.Message}");
        }
        try
        {
            own = JvmFolder.Create(folder, JvmFolder.NewName());
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return new ServerLaunchFolder(folder, $"it takes no new folder, and each JVM runs in a folder of its own there. {e.Message}");
        }
        return new ServerLaunchFolder(folder, null);
    }

    /// <summary>What a start throws where <see cref="PrepareLaunchFolder(GhidraServerOptions?)"/> finds a problem.</summary>
    internal static string LaunchFolderRefusal(ServerLaunchFolder folder, GhidraServerOptions options) =>
        "A start keeps the jar that carries the classpath in a folder of its own, and runs java in a folder of the JVM's own there: " +
        (folder.Path is null
            ? "ghidrasharp-launch under the user's local application data"
            : string.IsNullOrWhiteSpace(options.LaunchDirectory)
                ? $"'{folder.Path}', under the user's local application data"
                : $"'{folder.Path}', from GhidraServerOptions.LaunchDirectory") +
        $". It cannot: {folder.Problem!.TrimEnd('.')}. Name a folder this user can write" +
        (JvmFolder.LongestLaunchFolder is { } longest ? $", with a path of at most {longest} characters," : "") +
        " in GhidraServerOptions.LaunchDirectory.";

    private static List<string> OwnJvmOptions(GhidraServerOptions options)
    {
        var args = new List<string>();
        if (options.JvmMaxHeapMb is int mb && mb > 0)
        {
            args.Add($"-Xmx{mb}m");
        }
        if (options.ExitOnOutOfMemory)
        {
            args.Add("-XX:+ExitOnOutOfMemoryError");
        }
        return args;
    }

    // An explicit ServerDirectory, else what a launch with nothing configured would find.
    internal static string? ResolveServerDirectory(GhidraServerOptions options) =>
        Locate(new GhidraServerOptions { ServerDirectory = options.ServerDirectory }).Path;

    private static bool IsServerDirectory(string dir) => Directory.Exists(Path.Combine(dir, "lib"));

    internal static List<string> ServerClassPath(string serverDir, GhidraServerOptions options)
    {
        var dir = Path.GetFullPath(serverDir);
        var libDir = Path.Combine(dir, "lib");
        if (!Directory.Exists(libDir))
        {
            throw new DirectoryNotFoundException(
                $"ServerDirectory '{dir}' has no lib/ folder. Point it at a ghidrasharp-server folder: the one the " +
                "Const24.GhidraSharp.Server package lays next to an app, or the one 'installDist' builds from source.");
        }

        var ghidra = options.GhidraInstallDir ?? Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR");
        if (string.IsNullOrWhiteSpace(ghidra) || !Directory.Exists(ghidra))
        {
            throw new DirectoryNotFoundException(
                "Ghidra install not found. Set GhidraServerOptions.GhidraInstallDir (or the " +
                "GHIDRA_INSTALL_DIR environment variable) to your Ghidra 12.x install.");
        }
        if (!Directory.Exists(Path.Combine(ghidra, "Ghidra")))
        {
            throw new DirectoryNotFoundException(
                $"'{ghidra}' is not a Ghidra install: it has no Ghidra folder. Point GhidraServerOptions.GhidraInstallDir " +
                "(or the GHIDRA_INSTALL_DIR environment variable) at the folder that holds it.");
        }

        var jars = new List<string>(Directory.GetFiles(libDir, "*.jar"));
        jars.AddRange(FindGhidraJars(ghidra));

        return jars;
    }

    // Mirrors the server build's Ghidra fileTree: Ghidra/**/lib/*.jar, minus the Debug
    // tree, guava (gRPC's is used instead), and -src jars.
    private static IEnumerable<string> FindGhidraJars(string ghidraInstall)
    {
        var root = Path.Combine(ghidraInstall, "Ghidra");
        return Directory.EnumerateFiles(root, "*.jar", SearchOption.AllDirectories)
            .Where(p =>
            {
                var u = p.Replace('\\', '/');
                var name = Path.GetFileName(p);
                return u.Contains("/lib/", StringComparison.Ordinal)
                    && !u.Contains("/Debug/", StringComparison.Ordinal)
                    && !name.StartsWith("guava", StringComparison.OrdinalIgnoreCase)
                    && !name.EndsWith("-src.jar", StringComparison.OrdinalIgnoreCase);
            });
    }
}

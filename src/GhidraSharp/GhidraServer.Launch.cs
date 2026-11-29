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

    /// <summary>What a start hands java: its arguments, and the jar that carries the classpath where the launch has one.</summary>
    internal sealed record ServerLaunch(List<string> Args, LaunchJar? Jar);

    internal static List<string> BuildLaunchArgs(GhidraServerOptions options) => PlanLaunch(options).Args;

    // Java on Windows reads its command line through the ANSI code page, and Windows takes 32,767 characters of one, so
    // no path of the server or of Ghidra goes there: the classpath is the Class-Path of a jar that holds nothing else,
    // and the line names that jar from the folder java runs in (B-D-1).
    internal static ServerLaunch PlanLaunch(GhidraServerOptions options)
    {
        // JVM options MUST precede -cp.
        var args = JvmArgs(options);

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
                // Nothing here to carry: java reads this one itself, as it always did, from the folder this process runs in.
                args.Add("@" + server.Path);
                return new ServerLaunch(args, null);
            }
            var jar = LaunchJar.For(read.ClassPath);
            args.AddRange(read.Before);
            args.AddRange(["-cp", jar.FileName]);
            args.AddRange(read.After);
            return new ServerLaunch(args, jar);
        }
        if (server.Path is not null)
        {
            var jar = LaunchJar.For(ServerClassPath(server.Path, options));
            args.AddRange(["-cp", jar.FileName, MainClass]);
            return new ServerLaunch(args, jar);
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

    private static List<string> JvmArgs(GhidraServerOptions options)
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
        if (options.JvmArgs is { Count: > 0 })
        {
            args.AddRange(options.JvmArgs);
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

using System.Diagnostics;
using System.Globalization;
using Grpc.Core;

namespace Const24.GhidraSharp;

/// <summary>Options for launching a <see cref="GhidraServer"/>.</summary>
public sealed class GhidraServerOptions
{
    /// <summary>
    /// Path to an unzipped server distribution (the folder holding <c>lib/</c>). Leave
    /// <c>null</c> to auto-detect: the <c>GHIDRASHARP_SERVER_DIR</c> environment variable,
    /// else a <c>ghidrasharp-server</c> folder next to the app (shipped by the
    /// <c>Const24.GhidraSharp.Server</c> package). Set explicitly only to override,
    /// or use <see cref="ArgFile"/> for a source build.
    /// </summary>
    public string? ServerDirectory { get; init; }

    /// <summary>
    /// Path to a Java <c>@argfile</c> (classpath + main class): the one the server's
    /// <c>writeServerArgs</c> Gradle task produces for running from a source build, or the one
    /// inside a published MCP copy. Set this
    /// <b>or</b> <see cref="ServerDirectory"/>; an explicit <see cref="ArgFile"/> beats
    /// the auto-detected directories.
    /// </summary>
    public string? ArgFile { get; init; }

    /// <summary>Java executable. Defaults to <c>$JAVA_HOME/bin/java</c>, else <c>java</c> on PATH.</summary>
    public string? JavaExe { get; init; }

    /// <summary>Ghidra installation directory, passed as <c>GHIDRA_INSTALL_DIR</c>. Falls back to the
    /// <c>GHIDRA_INSTALL_DIR</c> environment variable, else the start fails.</summary>
    public string? GhidraInstallDir { get; init; }

    /// <summary>TCP port to serve on. <c>null</c> picks a free port automatically.</summary>
    public int? Port { get; init; }

    /// <summary>How long to wait for the server to start listening and Ghidra to load before failing.</summary>
    public TimeSpan StartupTimeout { get; init; } = TimeSpan.FromSeconds(120);

    /// <summary>
    /// Max JVM heap in MB (<c>-Xmx</c>) for the server process. Defaults to <c>8192</c>. Left unset, HotSpot's default
    /// max heap is a quarter of physical RAM — far too large when a <see cref="GhidraServerPool"/> runs many servers
    /// on one host (N × ¼-RAM overcommits and OOMs), so a cap is applied by default to keep the pool's memory ceiling
    /// predictable. This is a CEILING, not a reservation (no <c>-Xms</c>): small programs stay well under it while a
    /// large binary's analysis can still use the headroom it needs, so the default is set generously. On a
    /// RAM-constrained host running a big pool, lower it (roughly host RAM ÷ pool size, leaving room for each
    /// server's native decompiler); set <c>null</c> to inherit the JVM default.
    /// </summary>
    public int? JvmMaxHeapMb { get; init; } = 8192;

    /// <summary>Extra JVM options placed before the classpath (e.g. GC flags). Optional; applied after <c>-Xmx</c>.</summary>
    public IReadOnlyList<string>? JvmArgs { get; init; }

    /// <summary>
    /// Kill the JVM on <c>OutOfMemoryError</c> instead of letting it limp (default <c>true</c>).
    /// HotSpot's own default is to survive an OOM, which here produces the one state nothing can
    /// recover from: a process that is alive — so <see cref="GhidraServerPool"/> never restarts it —
    /// but whose engine lock may be held forever, hanging a batch with no error and no progress.
    /// Death is the healable outcome: the pool restarts the slot and retries the item.
    /// </summary>
    public bool ExitOnOutOfMemory { get; init; } = true;

    /// <summary>
    /// How long the server may answer nothing, while a call waits on it, before it is killed, or <c>null</c>, the
    /// default, for no limit. Nothing else gets back a call that never returns: cancelling stops only the wait, and
    /// the JVM keeps its engine lock with every later call queued behind it. A call waiting then throws
    /// <see cref="GhidraServerDiedException"/>, and whatever the program held unsaved is gone. Any answer restarts the
    /// count and a cancel does not. A script, an import and the whole-program sweep may rightly take hours, as may
    /// opening a program and listing the languages, one of which carries Ghidra's own start-up, so nothing is counted
    /// while one of these is the oldest call waiting, and a script waiting behind an older call is asked about before a
    /// kill, so one that overtook that call costs nothing. Nothing can see the end of a call given up on, so a script sent
    /// after one should follow an ordinary call that has been answered, or the count stops with the engine still stuck.
    /// </summary>
    public TimeSpan? CallLimit { get; init; }
}

/// <summary>
/// Owns a spawned Java <c>GhidraSharpServer</c> process and a <see cref="GhidraClient"/>
/// connected to it. Dispose to shut the server down.
/// </summary>
/// <remarks>
/// Point <see cref="GhidraServerOptions.ServerDirectory"/> at an unzipped
/// <c>ghidrasharp-server</c> (download it from the GitHub Releases) and
/// <see cref="StartAsync"/> launches it for you — no manual run, no port juggling.
/// When building from source, set <see cref="GhidraServerOptions.ArgFile"/> from the
/// <c>writeServerArgs</c> task instead.
/// </remarks>
public sealed class GhidraServer : IAsyncDisposable, IDisposable
{
    // A JVM's socket closes before its process reads as exited, and a big heap takes its time to go.
    private static readonly TimeSpan ExitSettleTime = TimeSpan.FromSeconds(5);

    private readonly Process _process;
    private readonly ProcessLog _log;
    private readonly ServerCallWatch _calls;

    private GhidraServer(Process process, int port, ProcessLog log, TimeSpan? callLimit, bool diesWithHost)
    {
        _process = process;
        Port = port;
        DiesWithHost = diesWithHost;
        _log = log;
        _calls = new ServerCallWatch(KillFor, ExplainAsync, callLimit);
        Client = GhidraClient.ConnectWatched($"http://127.0.0.1:{port}", _calls);
    }

    /// <summary>What a call that failed in a way only the transport can report should say, now the process has been asked.</summary>
    internal async Task<Exception> ExplainAsync(RpcException failure, string method)
    {
        try
        {
            using var settle = new CancellationTokenSource(ExitSettleTime);
            await _process.WaitForExitAsync(settle.Token).ConfigureAwait(false);
        }
        catch (Exception e) when (e is OperationCanceledException or InvalidOperationException)
        {
            // Still running, or already disposed. HasExited says which.
        }
        if (HasExited)
        {
            return new GhidraServerDiedException(this, method, failure);
        }
        return failure.StatusCode == StatusCode.Unavailable
            ? new GhidraException(
                $"The GhidraSharpServer this client started is still running on port {Port}, and did not answer '{method}': {failure.Status.Detail}",
                failure)
            : failure;
    }

    /// <summary>
    /// The tail of what this JVM printed. When a server dies mid-call the transport reports only
    /// "unreachable" — the actual cause (a Java fatal error, an OOM stack) is here and nowhere else.
    /// </summary>
    internal string LogTail => _log.ToString();

    /// <summary>
    /// The last lines this JVM printed, at most 20 of them and 4 KB: what can go into a message about
    /// its death. Stays readable after it exits, and after this object is disposed.
    /// </summary>
    public string LastOutput => _log.Tail();

    /// <summary>Which call this client killed the JVM over, past <see cref="GhidraServerOptions.CallLimit"/>, or <c>null</c> if it did not.</summary>
    public string? KilledFor { get; private set; }

    internal void KillFor(string reason)
    {
        KilledFor = reason;
        TryKill(_process);
    }

    /// <summary>What the JVM exited with, or <c>null</c> while it runs and once this object is disposed.</summary>
    public int? ExitCode
    {
        get
        {
            try { return _process.HasExited ? _process.ExitCode : null; }
            catch (InvalidOperationException) { return null; }
        }
    }

    /// <summary>
    /// The JVM's output, kept to a bounded tail. The pipes must go on being drained for the whole
    /// process lifetime or a full pipe blocks the JVM, but nothing reads the output after startup —
    /// so keeping all of it is a steady leak per server, for hours, times N in a pool.
    /// </summary>
    private sealed class ProcessLog
    {
        private const int MaxLines = 200;
        private const int MaxTailLines = 20;
        private const int MaxTailChars = 4096;
        private readonly Queue<string> _lines = new();

        public void Append(string? line)
        {
            if (line is null)
            {
                return;
            }
            lock (_lines)
            {
                _lines.Enqueue(line);
                while (_lines.Count > MaxLines)
                {
                    _lines.Dequeue();
                }
            }
        }

        public override string ToString()
        {
            lock (_lines)
            {
                return string.Join(Environment.NewLine, _lines);
            }
        }

        public string Tail()
        {
            string tail;
            lock (_lines)
            {
                tail = string.Join(Environment.NewLine, _lines.TakeLast(MaxTailLines));
            }
            return tail.Length <= MaxTailChars ? tail : tail[^MaxTailChars..];
        }
    }

    /// <summary>The connected client for this server.</summary>
    public GhidraClient Client { get; }

    /// <summary>
    /// What this server answered when it started: the Ghidra it runs on and its own version, which is empty in a
    /// source build. A start that could not get this far failed.
    /// </summary>
    public ServerInfo Info { get; private set; } = new() { GhidraVersion = "" };

    /// <summary>
    /// Whether the operating system ends this JVM when this process dies, however it dies. Windows only, and best effort
    /// there: when it is false only an orderly dispose stops the JVM, and a hard kill leaves it holding its project lock.
    /// </summary>
    public bool DiesWithHost { get; }

    /// <summary>
    /// The latest call whose caller gave up, if the engine has answered nothing since, or <c>null</c>. Cancelling ends
    /// the wait and not the work, so the JVM may still be on it, with every later call queued behind it.
    /// </summary>
    public string? CallGivenUp => _calls.GivenUp;

    /// <summary>The port the server is listening on.</summary>
    public int Port { get; }

    /// <summary>Whether the underlying server process has exited (the pool uses this to detect a crash).</summary>
    public bool HasExited
    {
        get
        {
            try { return _process.HasExited; }
            catch { return true; }
        }
    }

    /// <summary>Launch the server and return once it has answered, from the Ghidra it runs on (<see cref="Info"/>).</summary>
    /// <param name="options">How to launch it. Omit for the batteries-included case: the server is
    /// found next to the app (the <c>Const24.GhidraSharp.Server</c> package puts it there) or through
    /// <c>GHIDRASHARP_SERVER_DIR</c>, and Ghidra through <c>GHIDRA_INSTALL_DIR</c>.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">The server started and Ghidra did not, such as with no install named.</exception>
    /// <exception cref="InvalidOperationException">The server exited first, or reports a port it was not asked for.</exception>
    /// <exception cref="TimeoutException"><see cref="GhidraServerOptions.StartupTimeout"/> ran out.</exception>
    public static async Task<GhidraServer> StartAsync(GhidraServerOptions? options = null, CancellationToken ct = default)
    {
        options ??= new GhidraServerOptions();
        var launchArgs = BuildLaunchArgs(options);
        var deadline = DateTime.UtcNow + options.StartupTimeout;

        var psi = new ProcessStartInfo
        {
            FileName = ResolveJava(options.JavaExe),
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var arg in launchArgs)
        {
            psi.ArgumentList.Add(arg);
        }
        // 0 has the JVM take any free port and say which. A free port found here and bound there can go to
        // another process in between, and any listener answering on it would pass for the server.
        psi.Environment["GHIDRASHARP_PORT"] = (options.Port ?? 0).ToString(CultureInfo.InvariantCulture);
        if (!string.IsNullOrWhiteSpace(options.GhidraInstallDir))
        {
            psi.Environment["GHIDRA_INSTALL_DIR"] = options.GhidraInstallDir;
        }

        var log = new ProcessLog();
        var announced = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        var process = new Process { StartInfo = psi };
        process.OutputDataReceived += (_, e) =>
        {
            log.Append(e.Data);
            if (AnnouncedPort(e.Data) is { } said)
            {
                announced.TrySetResult(said);
            }
        };
        process.ErrorDataReceived += (_, e) => log.Append(e.Data);

        process.Start();
        // Before anything can go wrong: hand the JVM to the OS-level kill-on-close job, so it dies
        // with us even on a hard kill that runs no disposal (see ProcessJob).
        var diesWithHost = ProcessJob.TryAssign(process);
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();

        GhidraServer? server = null;
        try
        {
            var port = await WaitUntilListening(process, announced.Task, options.Port, deadline, log, ct).ConfigureAwait(false);
            server = new GhidraServer(process, port, log, options.CallLimit, diesWithHost);
            await server.HandshakeAsync(deadline, ct).ConfigureAwait(false);
            return server;
        }
        catch
        {
            if (server is not null)
            {
                server.Dispose();
            }
            else
            {
                TryKill(process);
                process.Dispose();
            }
            throw;
        }
    }

    // First contact, so a Ghidra that cannot load fails the start rather than the first real call. Ping alone has no deadline.
    private async Task HandshakeAsync(DateTime deadline, CancellationToken ct)
    {
        using var bound = CancellationTokenSource.CreateLinkedTokenSource(ct);
        bound.CancelAfter(Max(deadline - DateTime.UtcNow, TimeSpan.Zero));
        try
        {
            Info = await Client.PingAsync(bound.Token).ConfigureAwait(false);
        }
        catch (Exception e) when (e is RpcException { StatusCode: StatusCode.Cancelled } or OperationCanceledException)
        {
            ct.ThrowIfCancellationRequested();
            throw new TimeoutException($"Ghidra did not load behind GhidraSharpServer on port {Port} in time.\n{_log}", e);
        }
        catch (RpcException e)
        {
            throw new GhidraException($"GhidraSharpServer started and Ghidra did not: {e.Status.Detail}", e);
        }

        static TimeSpan Max(TimeSpan a, TimeSpan b) => a > b ? a : b;
    }

    private const string ListeningLine = "[GhidraSharpServer] listening on 127.0.0.1:";

    // The JVM's own stdout, which is what proves the listener is this child and not whatever holds that port.
    private static int? AnnouncedPort(string? line)
    {
        if (line is null || !line.StartsWith(ListeningLine, StringComparison.Ordinal))
        {
            return null;
        }
        var rest = line.AsSpan(ListeningLine.Length);
        var end = rest.IndexOf(' ');
        return int.TryParse(end < 0 ? rest : rest[..end], NumberStyles.None, CultureInfo.InvariantCulture, out var port) ? port : null;
    }

    private static async Task<int> WaitUntilListening(
        Process process, Task<int> announced, int? asked, DateTime deadline, ProcessLog log, CancellationToken ct)
    {
        while (DateTime.UtcNow < deadline)
        {
            ct.ThrowIfCancellationRequested();
            if (announced.IsCompleted)
            {
                var port = await announced.ConfigureAwait(false);
                // 0 is what a server from before it could report a port it was given says, when asked to pick one.
                return port != 0 && (asked is null || asked == port)
                    ? port
                    : throw new InvalidOperationException(
                        $"GhidraSharpServer says it is listening on port {port}, asked for {asked?.ToString(CultureInfo.InvariantCulture) ?? "any free port"}. " +
                        "It is most likely older than this client: use a matching server version.");
            }
            if (process.HasExited)
            {
                throw new InvalidOperationException(
                    $"GhidraSharpServer exited with code {process.ExitCode} before listening.\n{log}");
            }
            await Task.WhenAny(announced, Task.Delay(200, ct)).ConfigureAwait(false);
        }
        throw new TimeoutException($"GhidraSharpServer did not start listening in time.\n{log}");
    }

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

    internal static string ResolveJava(string? javaExe)
    {
        if (!string.IsNullOrWhiteSpace(javaExe))
        {
            return javaExe;
        }
        var home = Environment.GetEnvironmentVariable("JAVA_HOME");
        if (!string.IsNullOrWhiteSpace(home))
        {
            var candidate = Path.Combine(home, "bin", OperatingSystem.IsWindows() ? "java.exe" : "java");
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }
        return OperatingSystem.IsWindows() ? "java.exe" : "java";
    }

    private const string MainClass = "io.github.const24.ghidrasharp.server.GhidraSharpServer";

    internal static List<string> BuildLaunchArgs(GhidraServerOptions options)
    {
        // JVM options MUST precede -cp / @argfile.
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
            args.Add("@" + server.Path);
            return args;
        }
        if (server.Path is not null)
        {
            args.AddRange(BuildClasspathArgs(server.Path, options));
            return args;
        }

        var env = Environment.GetEnvironmentVariable("GHIDRASHARP_SERVER_DIR");
        var envHint = string.IsNullOrWhiteSpace(env)
            ? ""
            : $" GHIDRASHARP_SERVER_DIR is set ('{env}') but does not contain a lib/ folder.";
        throw new InvalidOperationException(
            "No GhidraSharpServer found." + envHint + " Install the Const24.GhidraSharp.Server package (it ships one next " +
            "to your app), or download ghidrasharp-server from https://github.com/Const24/GhidraSharp/releases " +
            "and set GhidraServerOptions.ServerDirectory, or set ArgFile when building from source.");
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

    private static List<string> BuildClasspathArgs(string serverDir, GhidraServerOptions options)
    {
        var dir = Path.GetFullPath(serverDir);
        var libDir = Path.Combine(dir, "lib");
        if (!Directory.Exists(libDir))
        {
            throw new DirectoryNotFoundException(
                $"ServerDirectory '{dir}' has no lib/ folder. Point it at an unzipped " +
                "ghidrasharp-server-<version> from https://github.com/Const24/GhidraSharp/releases.");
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

        return ["-cp", string.Join(Path.PathSeparator, jars), MainClass];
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

    /// <summary>Force-kill the server process and wait for it to exit (test hook to simulate a crash).</summary>
    internal void Kill()
    {
        TryKill(_process);
        try { _process.WaitForExit(5000); } catch { /* best effort */ }
    }

    private static void TryKill(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
        catch
        {
            // best effort
        }
    }

    /// <summary>Kills the server immediately, without asking it to release the project's
    /// on-disk lock first — prefer <see cref="DisposeAsync"/> (<c>await using</c>) where possible.</summary>
    public void Dispose()
    {
        _calls.Dispose();
        Client.Dispose();
        TryKill(_process);
        _process.Dispose();
    }

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        _calls.Dispose();
        await TryReleaseAsync();
        await Client.DisposeAsync();
        TryKill(_process);
        _process.Dispose();
    }

    // Best-effort: ask the server to close its current project so it releases the on-disk
    // lock before we kill the process. Bounded so a hung or crashed server can't block disposal.
    private async Task TryReleaseAsync()
    {
        // The exception-safe property, not _process.HasExited: after a Dispose the handle is gone and
        // the raw read throws ObjectDisposedException, which would make disposal non-idempotent.
        if (HasExited)
        {
            return;
        }
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            await Client.CloseProgramAsync(cts.Token);
        }
        catch
        {
            // server may be mid-operation or unreachable; the kill below still cleans up
        }
    }
}

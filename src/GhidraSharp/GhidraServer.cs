using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using Grpc.Core;

namespace Const24.GhidraSharp;

/// <summary>
/// Owns a spawned Java <c>GhidraSharpServer</c> process and a <see cref="GhidraClient"/>
/// connected to it. Dispose to shut the server down.
/// </summary>
/// <remarks>
/// With the <c>Const24.GhidraSharp.Server</c> package installed, <see cref="StartAsync"/> finds the
/// <c>ghidrasharp-server</c> folder next to the app and launches it for you — no manual run, no port juggling;
/// <see cref="GhidraServerOptions.ServerDirectory"/> names another such folder.
/// When building from source, set <see cref="GhidraServerOptions.ArgFile"/> from the
/// <c>writeServerArgs</c> task instead.
/// </remarks>
public sealed partial class GhidraServer : IAsyncDisposable, IDisposable
{
    // A JVM's socket closes before its process reads as exited, and a big heap takes its time to go.
    private static readonly TimeSpan ExitSettleTime = TimeSpan.FromSeconds(5);

    private readonly Process _process;
    private readonly ProcessLog _log;
    private readonly ServerCallWatch _calls;
    private readonly JvmFolder? _own;

    private GhidraServer(Process process, int port, ProcessLog log, TimeSpan? callLimit, bool diesWithHost, JvmFolder? own)
    {
        _process = process;
        ProcessId = process.Id;
        Port = port;
        DiesWithHost = diesWithHost;
        _log = log;
        _own = own;
        _calls = new ServerCallWatch(KillFor, ExplainAsync, callLimit);
        Client = GhidraClient.ConnectWatched($"http://127.0.0.1:{port}", _calls);
    }

    /// <summary>The folder of this JVM's own in the launch folder, by its full path, or <c>null</c> where it has none.</summary>
    internal string? OwnFolder => _own?.Path;

    /// <summary>
    /// The crash report this JVM wrote, <c>hs_err_pid&lt;pid&gt;.log</c>, by its full path, or <c>null</c> if it wrote none in its
    /// own folder in the launch folder. Stays readable after the JVM exits and after this object is disposed, which keeps a
    /// folder that holds one, until a start removes the folder once it is seven days old.
    /// </summary>
    public string? CrashReport => _own?.CrashReport;

    /// <summary>The connected client for this server.</summary>
    public GhidraClient Client { get; }

    /// <summary>The port the server is listening on.</summary>
    public int Port { get; }

    /// <summary>The server JVM's process id: the process that holds the lock on whatever project it has open.</summary>
    public int ProcessId { get; }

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

    /// <summary>Whether the underlying server process has exited (the pool uses this to detect a crash).</summary>
    public bool HasExited
    {
        get
        {
            try { return _process.HasExited; }
            catch { return true; }
        }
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
    /// The last lines this JVM printed, at most 20 of them and 4 KB: what can go into a message about
    /// its death. Stays readable after it exits, and after this object is disposed.
    /// </summary>
    public string LastOutput => _log.Tail();

    /// <summary>
    /// The tail of what this JVM printed. When a server dies mid-call the transport reports only
    /// "unreachable" — the actual cause (a Java fatal error, an OOM stack) is here and nowhere else.
    /// </summary>
    internal string LogTail => _log.ToString();

    /// <summary>
    /// Why this client killed the JVM past <see cref="GhidraServerOptions.CallLimit"/>, or <c>null</c> if it did not. The call it
    /// names is the one that had waited longest, which need not be the one the JVM was stuck on.
    /// </summary>
    public string? KilledFor { get; private set; }

    /// <summary>
    /// The latest call whose caller gave up, if the engine has answered nothing since, or <c>null</c>. Canceling ends
    /// the wait and not the work, so the JVM may still be on it, with every later call queued behind it.
    /// </summary>
    public string? CallGivenUp => _calls.GivenUp;

    /// <summary>Launch the server and return once it has answered, from the Ghidra it runs on (<see cref="Info"/>).</summary>
    /// <param name="options">How to launch it. Omit for the batteries-included case: the server is
    /// found next to the app (the <c>Const24.GhidraSharp.Server</c> package puts it there) or through
    /// <c>GHIDRASHARP_SERVER_DIR</c>, and Ghidra through <c>GHIDRA_INSTALL_DIR</c>.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">The server started and Ghidra did not, such as with no install named.</exception>
    /// <exception cref="GhidraServerTooOldException">The server speaks an older wire than this client, or does not say which,
    /// or does not say it took its classpath from the jar a start hands java, which a server from before that jar cannot.</exception>
    /// <exception cref="InvalidOperationException">The server exited first, or reports a port it was not asked for, or its
    /// command line is one java on this machine would not take (<see cref="MeasureCommandLine(GhidraServerOptions?)"/>), or
    /// the server or Ghidra is under a path Ghidra cannot work from: a classpath entry that holds the character parting a
    /// classpath's entries, a Ghidra install whose path holds <c>!</c>, or on Windows one so long that the decompiler's
    /// path passes 259 characters.</exception>
    /// <exception cref="IOException">The launch folder cannot be used: the jar that carries the classpath is not there and
    /// could not be written, or its path is longer than Windows starts a process in
    /// (<see cref="PrepareLaunchFolder(GhidraServerOptions?)"/>).</exception>
    /// <exception cref="TimeoutException"><see cref="GhidraServerOptions.StartupTimeout"/> ran out.</exception>
    /// <exception cref="Win32Exception">The java could not be started. This message, and that of a server that exited
    /// first or ran out of time, names the java and what chose it, as <see cref="LocateJava(GhidraServerOptions?)"/> does.</exception>
    public static async Task<GhidraServer> StartAsync(GhidraServerOptions? options = null, CancellationToken ct = default)
    {
        options ??= new GhidraServerOptions();
        var launch = PlanLaunch(options);
        var deadline = DateTime.UtcNow + options.StartupTimeout;
        var java = FindJava(options, Environment.GetEnvironmentVariable);
        // A java under a path its code page cannot write exits saying it cannot find java.dll, one given such an option
        // reads another, and Windows refuses a line too long as a file name too long: none says what to change.
        var commandLine = MeasureCommandLine(java.Path ?? JavaFileName, launch.Args, OperatingSystem.IsWindows() ? (int?)GetACP() : null);
        if (!commandLine.Fits)
        {
            throw new InvalidOperationException(CommandLineRefusal(commandLine, java.Path ?? JavaFileName));
        }

        var psi = new ProcessStartInfo
        {
            FileName = java.Path ?? JavaFileName,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        JvmFolder? own = null;
        if (launch.Jar is { } jar)
        {
            var folder = PrepareLaunchFolder(jar, options);
            if (folder.Problem is not null)
            {
                throw new IOException(LaunchFolderRefusal(folder, options));
            }
            // Made before the line is settled, as the line names the jar from where java runs: a launch folder that takes no
            // new folder runs java with none, there (B70).
            own = JvmFolder.TryCreate(folder.Path!, launch.OwnFolder!);
            if (own is null)
            {
                launch = launch.WithNoOwnFolder();
            }
            psi.WorkingDirectory = launch.RunsInOwnFolder ? own!.Path : folder.Path!;
            // Ghidra wipes the cache files of its temp folder as it loads, whoever made them: a JVM's own is no other's (B69).
            if (own?.TempPath is { } temp)
            {
                psi.Environment["TMP"] = temp;
                psi.Environment["TEMP"] = temp;
            }
            LaunchFolder.RemoveAged(folder.Path!, DateTime.UtcNow);
        }
        foreach (var arg in launch.Args)
        {
            psi.ArgumentList.Add(arg);
        }
        // 0 has the JVM take any free port and say which. A free port found here and bound there can go to
        // another process in between, and any listener answering on it would pass for the server.
        psi.Environment["GHIDRASHARP_PORT"] = (options.Port ?? 0).ToString(CultureInfo.InvariantCulture);
        // Java reads a variable whole, whatever the code page, and a path in it against the folder java runs in, which
        // is no longer this process's: so the install goes by its full path, the one this process inherited too.
        var ghidra = options.GhidraInstallDir ?? Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR");
        if (!string.IsNullOrWhiteSpace(ghidra))
        {
            psi.Environment["GHIDRA_INSTALL_DIR"] = Path.GetFullPath(ghidra);
        }

        var log = new ProcessLog();
        var announced = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        // A server that knows this launch says it took its classpath from the jar, before it says it listens. One
        // from before the launch says nothing, and its Ghidra, which looks for its classes in java.class.path, would
        // find the jar's name there and never load.
        var classPathTaken = launch.Jar is null;
        var process = new Process { StartInfo = psi };
        process.OutputDataReceived += (_, e) =>
        {
            log.Append(e.Data);
            classPathTaken |= e.Data?.StartsWith(ClassPathTakenLine, StringComparison.Ordinal) == true;
            if (AnnouncedPort(e.Data) is { } said)
            {
                announced.TrySetResult(said);
            }
        };
        process.ErrorDataReceived += (_, e) => log.Append(e.Data);

        try
        {
            process.Start();
        }
        catch (Win32Exception e)
        {
            process.Dispose();
            own?.End(jvmExited: true);
            throw new Win32Exception(e.NativeErrorCode, JavaNotStarted(e, psi.WorkingDirectory, RanJava()));
        }
        // Before anything can go wrong: hand the JVM to the OS-level kill-on-close job, so it dies
        // with us even on a hard kill that runs no disposal (see ProcessJob).
        var diesWithHost = ProcessJob.TryAssign(process);
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();

        GhidraServer? server = null;
        try
        {
            var port = await WaitUntilListening(process, announced.Task, options.Port, deadline, log, RanJava, own, ct).ConfigureAwait(false);
            // Read after the listening line, which the server prints second and the handler above passes on second.
            if (!classPathTaken)
            {
                throw new GhidraServerTooOldException(
                    $"GhidraSharpServer listens on port {port} and did not say it took its classpath from {launch.Jar!.FileName}, the jar this " +
                    $"start gave java: it is older than this client; {GhidraServerTooOldException.Remedy}.");
            }
            server = new GhidraServer(process, port, log, options.CallLimit, diesWithHost, own);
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
                var exited = WaitForExit(process);
                process.Dispose();
                own?.End(exited);
            }
            throw;
        }

        // Read only when a start fails, so a good start pays for no file reads.
        string RanJava() => DescribeJava(InspectJava(java), Environment.GetEnvironmentVariable);
    }

    // What a failure says of the crash report a JVM left in its folder, which stays there for its reader.
    private static string KeptReport(string? report) => report is null ? "" : $" Its crash report is kept at {report}.";

    // ERROR_DIRECTORY: what Windows refused is the folder the process was to run in, and its message, "the directory name
    // is invalid", stands beside the java's path, which is not what to change.
    private const int WindowsDirectoryNameInvalid = 267;

    internal static string JavaNotStarted(Win32Exception failure, string workingDirectory, string ranJava) =>
        failure.NativeErrorCode == WindowsDirectoryNameInvalid && workingDirectory.Length != 0
            ? $"{failure.Message} What Windows refused is the folder java was to run in, '{workingDirectory}', not the java: name another " +
              $"in GhidraServerOptions.LaunchDirectory. It tried {ranJava}."
            : $"{failure.Message} It tried {ranJava}.";

    // First contact, so a Ghidra that cannot load fails the start rather than the first real call. Ping alone has no deadline.
    private async Task HandshakeAsync(DateTime deadline, CancellationToken ct)
    {
        using var bound = CancellationTokenSource.CreateLinkedTokenSource(ct);
        bound.CancelAfter(Max(deadline - DateTime.UtcNow, TimeSpan.Zero));
        try
        {
            Info = await Client.PingAsync(bound.Token).ConfigureAwait(false);
            // That Ping passed a server of this wire already. An older one is asked once more and refused here, at the
            // start, where a server given its port would otherwise start and take a call (B52).
            await Client.EnsureWireRevisionAsync(bound.Token).ConfigureAwait(false);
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
    private const string ClassPathTakenLine = "[GhidraSharpServer] classpath from ";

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
        Process process, Task<int> announced, int? asked, DateTime deadline, ProcessLog log, Func<string> ranJava, JvmFolder? own, CancellationToken ct)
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
                        $"It is most likely older than this client: {GhidraServerTooOldException.Remedy}.");
            }
            if (process.HasExited)
            {
                throw new InvalidOperationException(
                    $"GhidraSharpServer exited with code {process.ExitCode} before listening. It ran {ranJava()}.{KeptReport(own?.CrashReport)}\n{log}");
            }
            await Task.WhenAny(announced, Task.Delay(200, ct)).ConfigureAwait(false);
        }
        throw new TimeoutException($"GhidraSharpServer did not start listening in time. It ran {ranJava()}.\n{log}");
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

    internal void KillFor(string reason)
    {
        KilledFor = reason;
        TryKill(_process);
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
        var exited = WaitForExit(_process);
        _process.Dispose();
        _own?.End(exited);
    }

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        _calls.Dispose();
        await TryReleaseAsync();
        await Client.DisposeAsync();
        TryKill(_process);
        var exited = await WaitForExitAsync(_process);
        _process.Dispose();
        _own?.End(exited);
    }

    // Whether a process killed has gone, given the time a big heap takes, or was disposed already. Its folder waits for it.
    private static bool WaitForExit(Process process)
    {
        try
        {
            return process.WaitForExit(ExitSettleTime);
        }
        catch (Exception e) when (e is InvalidOperationException or Win32Exception)
        {
            return true;
        }
    }

    private static async Task<bool> WaitForExitAsync(Process process)
    {
        try
        {
            using var settle = new CancellationTokenSource(ExitSettleTime);
            await process.WaitForExitAsync(settle.Token).ConfigureAwait(false);
            return true;
        }
        catch (OperationCanceledException)
        {
            return false;
        }
        catch (Exception e) when (e is InvalidOperationException or Win32Exception)
        {
            return true;
        }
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

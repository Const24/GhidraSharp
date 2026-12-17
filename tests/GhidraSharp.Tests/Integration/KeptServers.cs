using System.Diagnostics;
using System.Globalization;
using Grpc.Core;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// A real server JVM the replay sweep keeps across the rows of one bench. Each half of a row reaches it through a stand-in
/// its session manager starts as it would start java, which names this JVM's port once and lives no longer than the JVM.
/// </summary>
internal sealed class KeptJvm : IAsyncDisposable
{
    private readonly Process _watched;
    private readonly Lock _gate = new();
    private readonly List<StandIn> _standIns = [];
    private int _leases;
    private int _disposed;

    private KeptJvm(GhidraServer server, string home)
    {
        Server = server;
        Home = home;
        Port = server.Port;
        _watched = Process.GetProcessById(server.ProcessId);
        _watched.EnableRaisingEvents = true;
        _watched.Exited += (_, _) => EndStandIns();
        if (server.HasExited)
        {
            EndStandIns();
        }
    }

    /// <summary>The JVM, started by <see cref="GhidraServer.StartAsync"/> as any server is, and its own client.</summary>
    public GhidraServer Server { get; }

    /// <summary>A folder of its own: its stand-ins, their argfile and the marks of their starts.</summary>
    public string Home { get; }

    /// <summary>The port its stand-ins name: the JVM's own, unless a test puts a relay of its own in front of it.</summary>
    public int Port { get; set; }

    public int ProcessId => Server.ProcessId;

    public bool HasExited => Server.HasExited;

    /// <summary>The launch folder its stand-ins' starts are given, as every start of the run is; the user's own unless set.</summary>
    public string? LaunchDirectory { get; set; }

    /// <summary>Why the harness killed it, or <c>null</c>.</summary>
    public string? KilledFor { get; private set; }

    /// <summary>
    /// How long a stand-in outlives this JVM: not at all in a sweep, and forever where it is <c>null</c>; a test lets one
    /// linger to show what the checks make of a launcher that does.
    /// </summary>
    public TimeSpan? StandInsOutlive { get; set; } = TimeSpan.Zero;

    /// <summary>The JVM's private bytes now, 0 once it has exited.</summary>
    public long PrivateBytes
    {
        get
        {
            try
            {
                _watched.Refresh();
                return _watched.HasExited ? 0 : _watched.PrivateMemorySize64;
            }
            catch (InvalidOperationException)
            {
                return 0;
            }
        }
    }

    public static async Task<KeptJvm> StartAsync(GhidraServerOptions options, CancellationToken ct)
    {
        var home = Directory.CreateTempSubdirectory("ghs_kept_").FullName;
        var server = await GhidraServer.StartAsync(options, ct);
        return new KeptJvm(server, home);
    }

    /// <summary>
    /// A stand-in for one half of a row, bound to this JVM: its first start names <paramref name="ports"/>' first, its
    /// second the next, and a start past them is refused. A sweep's names this JVM's port alone.
    /// </summary>
    public StandIn Lease(params int[] ports)
    {
        var lease = StandIn.Write(Path.Combine(Home, $"lease-{Interlocked.Increment(ref _leases).ToString(CultureInfo.InvariantCulture)}"), ports.Length > 0 ? ports : [Port], this, LaunchDirectory);
        lock (_gate)
        {
            _standIns.Add(lease);
        }
        return lease;
    }

    /// <summary>
    /// (d) Whether it lives, answers Ping and holds no program: a close is asked of it and waited for, at most
    /// <paramref name="limit"/>, which an engine that takes its calls one at a time answers once every earlier close is
    /// through. Returns the problem, or <c>null</c>, and how long it waited.
    /// </summary>
    public async Task<(string? Problem, TimeSpan Waited)> ReadyAsync(TimeSpan limit)
    {
        var clock = Stopwatch.StartNew();
        if (HasExited)
        {
            return ($"its JVM {ProcessId} has exited", clock.Elapsed);
        }
        using var bound = new CancellationTokenSource(limit);
        try
        {
            await Server.Client.PingAsync(bound.Token);
            await Server.Client.CloseProgramAsync(bound.Token);
            return (null, clock.Elapsed);
        }
        catch (Exception e) when (e is GhidraException or RpcException or OperationCanceledException)
        {
            return (HasExited ? $"its JVM {ProcessId} has exited"
                : bound.IsCancellationRequested ? $"its JVM {ProcessId} did not close its program in {limit.TotalSeconds:0} s"
                : $"its JVM {ProcessId} did not answer: {e.Message}", clock.Elapsed);
        }
    }

    /// <summary>Kills the JVM, and with it every stand-in that names it.</summary>
    public void KillFor(string reason)
    {
        KilledFor ??= reason;
        Server.Kill();
    }

    // (b) A JVM that ends takes its stand-ins with it, so a session's call meets a launcher that has exited, as a cold
    // session's meets java that has.
    private void EndStandIns()
    {
        StandIn[] standIns;
        lock (_gate)
        {
            standIns = [.. _standIns];
        }
        if (StandInsOutlive is not { } outlive)
        {
            return;
        }
        foreach (var standIn in standIns)
        {
            if (outlive == TimeSpan.Zero)
            {
                standIn.End();
            }
            else
            {
                _ = Task.Delay(outlive).ContinueWith(_ => standIn.End(), TaskScheduler.Default);
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }
        lock (_gate)
        {
            foreach (var standIn in _standIns)
            {
                standIn.Release();
            }
        }
        await Server.DisposeAsync();
        _watched.Dispose();
        try
        {
            Directory.Delete(Home, recursive: true);
        }
        catch (IOException)
        {
            // A stand-in on its way out can hold its script for a moment, and a temp folder can wait.
        }
    }
}

/// <summary>
/// A launcher that stands in for java: it says the server listens on its JVM's port, as the JVM does, and waits to be
/// killed. One-shot and bound to its lease: a start past the ports it was given is refused, and once the half that started
/// it has opened, its exit outside a harness dispose kills its JVM (b).
/// </summary>
internal sealed class StandIn
{
    private readonly KeptJvm? _jvm;
    private GhidraServer? _started;
    private Process? _process;
    private volatile bool _released;

    private StandIn(string folder, KeptJvm? jvm, GhidraServerOptions options)
    {
        Folder = folder;
        _jvm = jvm;
        Options = options;
    }

    /// <summary>What a session manager is given to start it: the launcher as java, and an argfile with no classpath.</summary>
    public GhidraServerOptions Options { get; }

    public string Folder { get; }

    /// <summary>How many of its starts named a port: a refused start marks nothing.</summary>
    public int Uses => Directory.EnumerateFiles(Folder, "use-*").Count();

    /// <summary>Whether the launcher a half started has exited; <c>null</c> before the half has opened.</summary>
    public bool? HasExited
    {
        get
        {
            try
            {
                return _process?.HasExited;
            }
            catch (InvalidOperationException)
            {
                return true;
            }
        }
    }

    /// <param name="folder">A folder of its own, made here.</param>
    /// <param name="ports">The port each start names, in order: a start past them exits with 3 before it says anything.</param>
    /// <param name="jvm">The JVM it is bound to, which it kills and which kills it.</param>
    /// <param name="launchDirectory">Given to the start as every start's is; with no classpath, a stand-in's writes nothing there.</param>
    public static StandIn Write(string folder, int[] ports, KeptJvm? jvm, string? launchDirectory = null)
    {
        Directory.CreateDirectory(folder);
        // A trivial argfile, as D142's stand-in engine has, but with no classpath: a start then writes no jar of its own.
        var argFile = Path.Combine(folder, "stand-in.args");
        File.WriteAllText(argFile, "stand.In\n");
        string script;
        if (OperatingSystem.IsWindows())
        {
            script = Path.Combine(folder, "stand-in.cmd");
            var lines = new List<string> { "@echo off" };
            for (var use = 0; use < ports.Length; use++)
            {
                var mark = Path.Combine(folder, $"use-{use}");
                lines.Add($"if not exist \"{mark}\" (");
                lines.Add($"  type nul > \"{mark}\"");
                lines.Add($"  echo [GhidraSharpServer] listening on 127.0.0.1:{ports[use].ToString(CultureInfo.InvariantCulture)}");
                lines.Add("  goto wait");
                lines.Add(")");
            }
            lines.Add("exit /b 3");
            lines.Add(":wait");
            lines.Add("ping -n 3600 127.0.0.1 >nul");
            lines.Add("goto wait");
            File.WriteAllText(script, string.Concat(lines.Select(line => line + "\r\n")));
        }
        else
        {
            script = Path.Combine(folder, "stand-in");
            var lines = new List<string> { "#!/bin/sh" };
            for (var use = 0; use < ports.Length; use++)
            {
                var mark = Path.Combine(folder, $"use-{use}");
                lines.Add($"if [ ! -e '{mark}' ]; then : > '{mark}'; echo '[GhidraSharpServer] listening on 127.0.0.1:{ports[use].ToString(CultureInfo.InvariantCulture)}'; "
                    + "while :; do sleep 3600; done; fi");
            }
            lines.Add("exit 3");
            File.WriteAllText(script, string.Concat(lines.Select(line => line + "\n")));
            File.SetUnixFileMode(script, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
        return new StandIn(folder, jvm, new GhidraServerOptions { JavaExe = script, ArgFile = argFile, LaunchDirectory = launchDirectory });
    }

    /// <summary>The half that started it has opened: from now on its exit, but in a harness dispose, kills its JVM.</summary>
    public void Bind(GhidraServer started)
    {
        _started = started;
        try
        {
            var process = Process.GetProcessById(started.ProcessId);
            process.EnableRaisingEvents = true;
            process.Exited += (_, _) => Exited();
            _process = process;
            if (process.HasExited)
            {
                Exited();
            }
        }
        catch (ArgumentException)
        {
            // Gone before it could be watched.
            Exited();
        }
        if (_jvm is { HasExited: true, StandInsOutlive: { } outlive } && outlive == TimeSpan.Zero)
        {
            End();
        }
    }

    /// <summary>The harness is about to dispose the half: the stand-in's exit from now on is the dispose's.</summary>
    public void Release() => _released = true;

    /// <summary>Kills the launcher, as its JVM ended (b).</summary>
    public void End() => _started?.Kill();

    private void Exited()
    {
        if (!_released && _jvm is { HasExited: false } jvm)
        {
            jvm.KillFor("its stand-in exited outside a harness dispose");
        }
    }
}

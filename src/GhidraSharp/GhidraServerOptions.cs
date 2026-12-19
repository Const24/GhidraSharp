namespace Const24.GhidraSharp;

/// <summary>Options for launching a <see cref="GhidraServer"/>.</summary>
public sealed class GhidraServerOptions
{
    /// <summary>
    /// Path to a server distribution (the folder holding <c>lib/</c>). Leave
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
    /// the auto-detected directories. The client reads the file itself, as UTF-8, and takes the classpath out of it
    /// into the jar a start hands java: what else the file holds goes on java's command line, where an option the
    /// machine's ANSI code page cannot write is refused (B55 in <c>docs/bridge/decisions.md</c>).
    /// </summary>
    public string? ArgFile { get; init; }

    /// <summary>
    /// The folder a start keeps the small jar that carries the classpath in, and a folder of each JVM's own, <c>jvm-</c> and
    /// 16 hex digits, where java runs and so writes its crash report, with the JVM's temp folder in it where java can read that
    /// path whole, on Windows where this folder's path has at most 234 characters; else the JVM takes this process's temp folder.
    /// The server's dispose removes the temp folder, and the JVM's folder unless the JVM wrote anything else there, such as a
    /// crash report.
    /// Leave <c>null</c> for <c>ghidrasharp-launch</c> under the user's local application data. Name one the user can write
    /// and no other user can: a jar found there is taken as the classpath. On Windows its full path has at most 258
    /// characters, and where a JVM's folder would be longer java runs in this one
    /// (<see cref="GhidraServer.PrepareLaunchFolder(GhidraServerOptions?)"/>).
    /// </summary>
    public string? LaunchDirectory { get; init; }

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

    /// <summary>
    /// Extra JVM options placed before the classpath (e.g. GC flags). Optional; applied after <c>-Xmx</c>. They go on
    /// java's command line: on Windows a start refuses one the machine's ANSI code page cannot write, and a file one
    /// names by a relative path is read and written in the JVM's own folder in <see cref="LaunchDirectory"/>, where java
    /// runs, which the server's dispose keeps while it holds such a file; to choose the place, name the file by its full
    /// path (B55, B70 in <c>docs/bridge/decisions.md</c>).
    /// </summary>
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
    /// default, for no limit. Nothing else gets back a call that never returns: canceling stops only the wait, and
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

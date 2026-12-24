namespace Const24.GhidraSharp;

/// <summary>Information about the Ghidra instance the server is running.</summary>
public sealed record ServerInfo
{
    /// <summary>The Ghidra release version, e.g. <c>"12.1"</c> (Ghidra's <c>Application.getApplicationVersion()</c>).</summary>
    public required string GhidraVersion { get; init; }

    /// <summary>The GhidraSharpServer's own version, e.g. <c>"0.2.0"</c> (empty if the server predates this field).
    /// Compare with your installed client package version to catch a client/server skew.</summary>
    public string ServerVersion { get; init; } = "";

    /// <summary>Whether a script held the engine when the server answered. A ping does not wait for the engine, so this can tell
    /// a script from a call stuck holding it. <c>false</c> from a server that predates this field.</summary>
    public bool ScriptRunning { get; init; }
}

/// <summary>What made <see cref="GhidraServer"/> pick the server it runs, strongest first.</summary>
public enum ServerSource
{
    /// <summary><see cref="GhidraServerOptions.ServerDirectory"/>.</summary>
    ServerDirectoryOption,

    /// <summary><see cref="GhidraServerOptions.ArgFile"/>.</summary>
    ArgFileOption,

    /// <summary>The <c>GHIDRASHARP_SERVER_DIR</c> environment variable, which wins over the folder beside the app.</summary>
    EnvironmentVariable,

    /// <summary>A <c>ghidrasharp-server</c> folder beside the app.</summary>
    BesideApp,

    /// <summary>Nothing named one and none is beside the app, so a start would fail.</summary>
    NotFound,
}

/// <summary>Which server a launch would run and why. Nothing else says so: the losers are passed over without a word.</summary>
/// <param name="Source">What made this the one.</param>
/// <param name="Path">The server directory or argfile, or <c>null</c> when none was found.</param>
/// <param name="PassedOver">Every other server that was on offer, strongest first. One folder reached two ways is one server.</param>
public sealed record ServerLocation(ServerSource Source, string? Path, IReadOnlyList<string> PassedOver);

/// <summary>What made <see cref="GhidraServer"/> pick the java it runs, strongest first.</summary>
public enum JavaSource
{
    /// <summary><see cref="GhidraServerOptions.JavaExe"/>, a bare name in it looked up on <c>PATH</c>.</summary>
    JavaExeOption,

    /// <summary>The <c>JAVA_HOME</c> environment variable, when its <c>bin</c> folder holds a java.</summary>
    JavaHome,

    /// <summary>The first folder on <c>PATH</c> that holds a java. A host that passes on only part of its environment leaves this one.</summary>
    PathVariable,

    /// <summary>Nothing named one and no folder on <c>PATH</c> holds one, so a start hands the bare name to the operating system and most likely fails.</summary>
    NotFound,
}

/// <summary>Which java a launch would run and why, and what its files say about it. Nothing is run to find out.</summary>
/// <param name="Source">What made this the one.</param>
/// <param name="Path">The executable, or <c>null</c> when none was found.</param>
/// <param name="Version"><c>JAVA_VERSION</c> from the <c>release</c> file of the runtime it belongs to, else, on Windows, the
/// executable's own version resource, such as <c>8.0.5110.33</c> for a Java 8 launcher; <c>null</c> when neither says.</param>
/// <param name="Architecture">What the executable is built for, from its header, else <c>OS_ARCH</c> in the <c>release</c> file;
/// <c>null</c> when neither says. Ghidra asks for a 64-bit JDK, and a 32-bit one cannot reserve the heap a server asks for.</param>
public sealed record JavaLocation(JavaSource Source, string? Path, string? Version, System.Runtime.InteropServices.Architecture? Architecture);

/// <summary>
/// The command line a launch hands java, against what this machine takes (<see cref="GhidraServer.MeasureCommandLine(GhidraServerOptions?)"/>).
/// Windows takes a command line of 32,767 characters, and java there reads the line, and finds its own runtime, through
/// the machine's ANSI code page. The classpath is not on the line: a start writes it into a jar's manifest, which java
/// reads whole, so the line holds java's path, the JVM options and that jar's name. Elsewhere neither limit holds.
/// </summary>
/// <param name="Length">Its length in characters, with the java's path and every quote.</param>
/// <param name="Limit">The most characters the operating system takes, or <c>null</c> where it sets no limit a launch can reach.</param>
/// <param name="CodePage">The ANSI code page java reads its command line through, or <c>null</c> off Windows.</param>
/// <param name="UnwritableText">What the code page cannot write, first of: the java's own path; a JVM option, whole, whether
/// or not it names a file; the path of an argfile that names no classpath, which java reads itself. <c>null</c> when it
/// writes them all, as a machine set to UTF-8 does.</param>
public sealed record ServerCommandLine(int Length, int? Limit, int? CodePage, string? UnwritableText)
{
    /// <summary>Whether java can take it: within the limit, and all of it text the code page writes.</summary>
    public bool Fits => UnwritableText is null && (Limit is not { } limit || Length <= limit);
}

/// <summary>
/// The launch folder a start keeps the jar that carries the classpath in (<see cref="GhidraServer.PrepareLaunchFolder(GhidraServerOptions?)"/>).
/// Java runs in a folder of the JVM's own there, and the command line names the jar from it, relatively: a start refuses a
/// launch folder in which that folder cannot be made, and on Windows one whose path has more than 234 characters.
/// </summary>
/// <param name="Path">The folder by its full path: <see cref="GhidraServerOptions.LaunchDirectory"/>, else
/// <c>ghidrasharp-launch</c> under the user's local application data; <c>null</c> where no option names one and the user
/// has no such folder.</param>
/// <param name="Problem">Why a start cannot use the folder, or <c>null</c> when the jar is in it and a JVM's folder can be made
/// there: the jar is not there and could not be written, no new folder can be made, or on Windows the path has more than 234
/// characters.</param>
public sealed record ServerLaunchFolder(string? Path, string? Problem);

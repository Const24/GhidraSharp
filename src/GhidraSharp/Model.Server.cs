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

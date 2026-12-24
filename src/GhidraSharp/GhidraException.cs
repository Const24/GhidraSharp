namespace Const24.GhidraSharp;

/// <summary>Error raised when the Ghidra server reports a failure for a request.</summary>
public class GhidraException : Exception
{
    /// <summary>Create a <see cref="GhidraException"/> with the server-provided message.</summary>
    public GhidraException(string message) : base(message)
    {
    }

    /// <summary>Create a <see cref="GhidraException"/> wrapping an underlying error.</summary>
    public GhidraException(string message, Exception innerException) : base(message, innerException)
    {
    }
}

/// <summary>A script threw, or could not be started.</summary>
public sealed class GhidraScriptFailedException : GhidraException
{
    internal GhidraScriptFailedException(string message, ScriptEffects? effects, string stdout = "", string stderr = "", string scriptStack = "")
        : base(message)
    {
        Effects = effects;
        Stdout = stdout;
        Stderr = stderr;
        ScriptStack = scriptStack;
    }

    /// <summary>What it did before it failed, which stands, as nothing around a script rolls it back. <c>null</c> if it never started.</summary>
    public ScriptEffects? Effects { get; }

    /// <summary>What it wrote to standard out before it failed; empty if it never started.</summary>
    public string Stdout { get; }

    /// <summary>What it wrote to standard error before it failed; empty if it never started.</summary>
    public string Stderr { get; }

    /// <summary>
    /// Where it threw, one <c>at</c> line per frame from the top down to the script's own deepest frame, a run of one frame
    /// folded into a count, and each cause after; empty if it never started.
    /// </summary>
    public string ScriptStack { get; }
}

/// <summary>
/// The server a <see cref="GhidraServer"/> started died under a call. A client connected any other way can
/// say only that nothing answered; this one watched it go, and says so.
/// </summary>
public sealed class GhidraServerDiedException : GhidraException
{
    internal GhidraServerDiedException(GhidraServer server, string method, Exception innerException)
        : base(Describe(server, method), innerException)
    {
        Server = server;
        ExitCode = server.ExitCode;
        LastOutput = server.LastOutput;
        KilledFor = server.KilledFor;
        CrashReport = server.CrashReport;
    }

    /// <summary>The server that died.</summary>
    public GhidraServer Server { get; }

    /// <summary>What its JVM exited with, or <c>null</c> if that could not be read.</summary>
    public int? ExitCode { get; }

    /// <summary>The last lines its JVM printed, which is the only account of why.</summary>
    public string LastOutput { get; }

    /// <summary>Which call this client killed it over, or <c>null</c> if it died by itself.</summary>
    public string? KilledFor { get; }

    /// <summary>
    /// The crash report its JVM wrote, <c>hs_err_pid&lt;pid&gt;.log</c>, by its full path, or <c>null</c> if it wrote none. It
    /// is in the JVM's own folder in the launch folder, which the server's dispose keeps and a start removes once it is seven
    /// days old.
    /// </summary>
    public string? CrashReport { get; }

    private static string Describe(GhidraServer server, string method)
    {
        var exit = server.ExitCode is { } code ? code.ToString(System.Globalization.CultureInfo.InvariantCulture) : "unknown";
        var output = server.LastOutput;
        var how = server.KilledFor is { } reason
            ? $"{reason}, so the GhidraSharpServer process running it was killed (exit code {exit})."
            : $"The GhidraSharpServer process exited under '{method}', with exit code {exit}.";
        return how +
            (server.CrashReport is { } report ? $"{Environment.NewLine}Its crash report is kept at {report}." : "") +
            (output.Length == 0 ? "" : $"{Environment.NewLine}Its last output:{Environment.NewLine}{output}");
    }
}

/// <summary>
/// The server is older than this client: it speaks an older wire than <see cref="GhidraClient.WireRevision"/> or
/// names none, it lacks the RPC a call made, or its reply leaves out what this client needs to read it right. Updating
/// the server to this client's version is the cure, and nothing about the program or the project is wrong.
/// </summary>
public sealed class GhidraServerTooOldException : GhidraException
{
    /// <summary>What every refusal of an older server tells the caller to do, the start's included.</summary>
    internal const string Remedy = "use the server of this client's version, which the Const24.GhidraSharp.Server package of that version carries";

    internal GhidraServerTooOldException(string message) : base(message)
    {
    }

    internal GhidraServerTooOldException(string message, Exception innerException) : base(message, innerException)
    {
    }
}

/// <summary>
/// A function was asked for by a name several functions have, which is common: on a C++ binary about half
/// the functions share one. None was chosen, because the first of them is as likely to be wrong as right.
/// </summary>
/// <param name="name">The name that was asked for.</param>
/// <param name="entries">The entry point of every function with that name.</param>
/// <param name="message">The server's message.</param>
public sealed class AmbiguousFunctionNameException(string name, IReadOnlyList<string> entries, string message)
    : GhidraException(message)
{
    /// <summary>The name that was asked for.</summary>
    public string Name { get; } = name;

    /// <summary>The entry point of every function with that name. Any of them identifies one.</summary>
    public IReadOnlyList<string> Entries { get; } = entries;
}

/// <summary>
/// No type has the name or spelling a call asked for, which a caller tells apart from a refusal of a type the program
/// has: a type a script made, say, is missing from a program rebuilt without that script.
/// </summary>
/// <param name="dataType">The type as it was asked for.</param>
/// <param name="message">The server's message.</param>
public sealed class UnknownDataTypeException(string dataType, string message) : GhidraException(message)
{
    /// <summary>The type as it was asked for.</summary>
    public string DataType { get; } = dataType;
}

/// <summary>
/// A type cannot be laid at a place, since data just before it is held short of its type's length by what stands there: once
/// the clear took that, the data would grow into the place. Laying <see cref="Held"/>'s own type again first gives it its
/// whole length.
/// </summary>
/// <param name="held">The data held short, as it stands.</param>
/// <param name="message">The server's message.</param>
public sealed class DataHeldShortException(TakenData held, string message) : GhidraException(message)
{
    /// <summary>The data held short, as it stands: its <see cref="TakenData.Length"/> is the shorter one it has now.</summary>
    public TakenData Held { get; } = held;
}

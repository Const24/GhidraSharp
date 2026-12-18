namespace Const24.GhidraSharp.Tests;

/// <summary>
/// The servers the tests start, each with what it needs checked by one <see cref="Prerequisite.Require(bool, string)"/>
/// and named in one message, so a test that needs one skips, or fails under the strict flag, saying the same thing
/// wherever it asks.
/// </summary>
internal static class TestEngine
{
    /// <summary>The variable that names release 0.7.0's unzipped <c>ghidrasharp-server</c>.</summary>
    internal const string ReleasedOlderVariable = "GHIDRASHARP_V070_SERVER_DIR";

    internal const string RealNeeds = "set GHIDRA_INSTALL_DIR + JAVA_HOME and run `server/gradlew writeServerArgs`";
    internal const string StubNeeds = "set JAVA_HOME and run `server/gradlew writeServerArgs`";
    internal const string DistNeeds = "set GHIDRA_INSTALL_DIR + JAVA_HOME and run `cd server && ./gradlew writeServerArgs installDist`";
    internal const string ReleasedOlderNeeds = $"set GHIDRA_INSTALL_DIR + JAVA_HOME, and {ReleasedOlderVariable} to the unzipped ghidrasharp-server of 0.7.0";
    internal const string GhidraNeeds = "set GHIDRA_INSTALL_DIR + JAVA_HOME";
    internal const string JavaNeeds = "set JAVA_HOME";
    internal const string McpServerNeeds = "needs the MCP server built in this checkout, which --artifacts-path moves";

    /// <summary>The source build on real Ghidra: <c>GHIDRA_INSTALL_DIR</c>, <c>JAVA_HOME</c> and the argfile <c>writeServerArgs</c> writes.</summary>
    public static GhidraServerOptions Real()
    {
        var real = RealOrNull();
        Prerequisite.Require(real is not null, RealNeeds);
        return real!;
    }

    /// <summary>
    /// What <see cref="Real"/> gives, or <c>null</c> where it would skip: for a fixture that builds before its tests ask, each
    /// of which then calls <see cref="Real"/>.
    /// </summary>
    public static GhidraServerOptions? RealOrNull()
    {
        EngineGate.RequireHeld();
        var ghidra = Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR");
        return HasJava && !string.IsNullOrEmpty(ghidra) && SourceArgFile() is { } argFile
            ? new GhidraServerOptions { ArgFile = argFile, GhidraInstallDir = ghidra }
            : null;
    }

    /// <summary>
    /// The source build for the stub engine, which needs no Ghidra: <c>JAVA_HOME</c> and the argfile. The test selects the
    /// stub by <c>GHIDRASHARP_ENGINE</c>.
    /// </summary>
    public static GhidraServerOptions Stub()
    {
        EngineGate.RequireHeld();
        var argFile = HasJava ? SourceArgFile() : null;
        Prerequisite.Require(argFile is not null, StubNeeds);
        return new GhidraServerOptions { ArgFile = argFile };
    }

    /// <summary>The dist <c>installDist</c> lays, on real Ghidra; one that is not of the tree's sources fails (D248).</summary>
    public static GhidraServerOptions Dist()
    {
        EngineGate.RequireHeld();
        var ghidra = Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR");
        var dist = RepoLayout.Dist;
        Prerequisite.Require(
            HasJava && !string.IsNullOrEmpty(ghidra) && dist is not null && Directory.Exists(Path.Combine(dist, "lib")), DistNeeds);
        return new GhidraServerOptions { ServerDirectory = dist, GhidraInstallDir = ghidra };
    }

    /// <summary>Release 0.7.0's server on real Ghidra, from the folder <see cref="ReleasedOlderVariable"/> names.</summary>
    public static GhidraServerOptions ReleasedOlder()
    {
        EngineGate.RequireHeld();
        var dist = Environment.GetEnvironmentVariable(ReleasedOlderVariable);
        var ghidra = Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR");
        Prerequisite.Require(
            HasJava && !string.IsNullOrEmpty(ghidra) && !string.IsNullOrEmpty(dist) && Directory.Exists(Path.Combine(dist, "lib")),
            ReleasedOlderNeeds);
        return new GhidraServerOptions { ServerDirectory = Path.GetFullPath(dist!), GhidraInstallDir = ghidra };
    }

    /// <summary>
    /// Real Ghidra and a JDK, <c>GHIDRA_INSTALL_DIR</c> and <c>JAVA_HOME</c>, for a test that brings a server build of its own,
    /// as a published copy does: the install folder.
    /// </summary>
    public static string Ghidra()
    {
        EngineGate.RequireHeld();
        var ghidra = Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR");
        Prerequisite.Require(HasJava && !string.IsNullOrEmpty(ghidra), GhidraNeeds);
        return ghidra!;
    }

    /// <summary>A JDK alone, <c>JAVA_HOME</c>, for a test that runs java on an argfile of its own and starts no server.</summary>
    public static void Java() => Prerequisite.Require(HasJava, JavaNeeds);

    /// <summary>The MCP server as this checkout builds it, for a test that starts it as a process.</summary>
    public static string McpServer()
    {
        var dll = RepoLayout.McpServerDll;
        Prerequisite.Require(File.Exists(dll), McpServerNeeds);
        return dll!;
    }

    private static bool HasJava => !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("JAVA_HOME"));

    private static string? SourceArgFile() => RepoLayout.ArgFile is { } argFile && File.Exists(argFile) ? argFile : null;
}

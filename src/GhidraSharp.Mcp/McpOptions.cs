using System.Globalization;

namespace Const24.GhidraSharp.Mcp;

/// <summary>Launch configuration, parsed from process arguments.</summary>
public sealed record McpOptions
{
    /// <summary>
    /// Enable the arbitrary-script tool. OFF by default and NOT advertised in <c>tools/list</c> when
    /// off. The name carries the warning: enabling it lets a program's own content steer the agent
    /// into executing code (prompt injection -> RCE). Only for binaries you trust.
    /// </summary>
    public bool AllowScripts { get; init; }

    /// <summary>Where analyzed <c>.gpr</c> projects are cached (content-addressed). A regenerable cache.</summary>
    public required string StoreDir { get; init; }

    /// <summary>Where the append-only markup journals live — separate from the store so a cache wipe can't lose them.</summary>
    public required string JournalDir { get; init; }

    /// <summary>Where a tool writes what is too large for a reply, a folder per program. Regenerable, like the store.</summary>
    public string ExportDir { get; init; } = Path.Combine(Path.GetTempPath(), "ghidrasharp-mcp-exports");

    /// <summary>Optional content-addressed source-binary tree the resolver reads for <c>open_program(sha)</c>.</summary>
    public string? SourceDir { get; init; }

    /// <summary>Max programs open at once (one server JVM each). Bounded to keep host memory predictable.</summary>
    public int MaxOpen { get; init; } = 4;

    /// <summary>A <c>ghidrasharp-server</c> directory to run in place of the one beside the dll. Given with ArgFile, this is the one a launch runs.</summary>
    public string? ServerDir { get; init; }

    /// <summary>Java <c>@argfile</c> from a source build or a published copy. A ServerDir given beside it wins, and this is not read.</summary>
    public string? ArgFile { get; init; }

    /// <summary>The folder where a start keeps the jar that carries its classpath and each JVM runs in a folder of its own, or <c>null</c> for the library's own under the user's local application data.</summary>
    public string? LaunchDir { get; init; }

    /// <summary>The java each program's JVM runs, or <c>null</c> for <c>JAVA_HOME</c>'s, else the first on <c>PATH</c>. A client that passes on only part of its environment leaves the server no <c>JAVA_HOME</c>.</summary>
    public string? JavaExe { get; init; }

    /// <summary>Ghidra install passed to the server (else it uses <c>GHIDRA_INSTALL_DIR</c>).</summary>
    public string? GhidraInstallDir { get; init; }

    /// <summary>
    /// How long a program's JVM may answer nothing, while a call waits on it, before it is killed, or <c>null</c> for
    /// no limit. Well past the decompiler's own ten-minute ceiling, because a kill costs whatever is unsaved.
    /// </summary>
    public TimeSpan? CallLimit { get; init; } = DefaultCallLimit;

    private static readonly TimeSpan DefaultCallLimit = TimeSpan.FromMinutes(30);

    /// <summary>Max heap of each program's JVM in MB, or <c>null</c> for the library's default.</summary>
    public int? JvmMaxHeapMb { get; init; }

    /// <summary>How long a JVM may take to come up, Ghidra's own start-up included, or <c>null</c> for the library's default.</summary>
    public TimeSpan? StartupTimeout { get; init; }

    /// <summary>Server-launch options derived from this config.</summary>
    public GhidraServerOptions ToServerOptions()
    {
        var defaults = new GhidraServerOptions();
        return new()
        {
            ServerDirectory = ServerDir,
            ArgFile = ArgFile,
            LaunchDirectory = LaunchDir,
            GhidraInstallDir = GhidraInstallDir,
            JavaExe = JavaExe,
            CallLimit = CallLimit,
            JvmMaxHeapMb = JvmMaxHeapMb ?? defaults.JvmMaxHeapMb,
            StartupTimeout = StartupTimeout ?? defaults.StartupTimeout,
        };
    }

    internal static readonly (string Name, string? Value, string Meaning)[] Flags =
    [
        ("--data-dir", "<dir>", "holds store/ and markup/ unless they are named apart; default: ghidrasharp-mcp in the user's local application data"),
        ("--store-dir", "<dir>", "the analyzed projects, a cache an import can rebuild"),
        ("--journal-dir", "<dir>", "the markup journals, which nothing can rebuild"),
        ("--export-dir", "<dir>", "what a tool writes that is too large for a reply, such as decompile_all's file"),
        ("--source-dir", "<dir>", "binaries filed by sha256, for open_program by sha"),
        ("--max-open", "<n>", "programs resident at once, one JVM each; default 4"),
        ("--server-dir", "<dir>", "another ghidrasharp-server than the one beside this dll"),
        ("--argfile", "<file>", "a Java @argfile that names another server's classpath"),
        ("--launch-dir", "<dir>", "the folder each JVM runs in a folder of its own in; default: ghidrasharp-launch in the user's local application data"),
        ("--ghidra", "<dir>", "the Ghidra install; default GHIDRA_INSTALL_DIR"),
        ("--java", "<file>", "the java to run; default JAVA_HOME's, else the first on PATH"),
        ("--call-limit-seconds", "<n>", "how long a JVM may answer nothing before it is killed, 0 for never; default 1800"),
        ("--jvm-max-heap-mb", "<n>", "each JVM's maximum heap"),
        ("--startup-timeout-seconds", "<n>", "how long a JVM may take to come up"),
        ("--dangerously-allow-scripts", null, "offer run_script, which runs any code with your privileges"),
        ("--version", null, "print the version and exit"),
        ("--help", null, "print this and exit"),
    ];

    /// <summary>What <c>--version</c> or <c>--help</c> asks to be printed instead of serving, or <c>null</c> when the server is to start.</summary>
    public static string? Printout(string[] args)
    {
        ArgumentNullException.ThrowIfNull(args);
        return args.Contains("--help")
            ? "Usage: ghidrasharp-mcp [flags]\n" + string.Join('\n', Flags.Select(f => $"  {f.Name} {f.Value}".PadRight(36) + f.Meaning))
            : args.Contains("--version") ? Tools.ServerInfoTools.Version : null;
    }

    /// <summary>Parse <paramref name="args"/> into options, applying defaults for unset paths.</summary>
    /// <exception cref="ArgumentException">A flag this server does not have, a flag's missing value, or a number it cannot read: each would leave the host running on a default it believes it changed.</exception>
    public static McpOptions Parse(string[] args)
    {
        ArgumentNullException.ThrowIfNull(args);
        var switches = new HashSet<string>(StringComparer.Ordinal);
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        for (var i = 0; i < args.Length; i++)
        {
            var (name, value, _) = Array.Find(Flags, f => f.Name == args[i]);
            if (name is null)
            {
                throw new ArgumentException($"'{args[i]}' is not a flag of this server; --help lists them");
            }
            if (value is null)
            {
                switches.Add(name);
                continue;
            }
            values[name] = i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal)
                ? args[++i]
                : throw new ArgumentException($"{name} needs a value: {value}");
        }

        var dataRoot = values.GetValueOrDefault("--data-dir")
            ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ghidrasharp-mcp");
        var callLimit = Number(values, "--call-limit-seconds", least: 0);
        return new McpOptions
        {
            JvmMaxHeapMb = Number(values, "--jvm-max-heap-mb", least: 1),
            StartupTimeout = Number(values, "--startup-timeout-seconds", least: 1) is { } startup ? TimeSpan.FromSeconds(startup) : null,
            AllowScripts = switches.Contains("--dangerously-allow-scripts"),
            StoreDir = values.GetValueOrDefault("--store-dir") ?? Path.Combine(dataRoot, "store"),
            JournalDir = values.GetValueOrDefault("--journal-dir") ?? Path.Combine(dataRoot, "markup"),
            ExportDir = values.GetValueOrDefault("--export-dir") ?? Path.Combine(dataRoot, "exports"),
            SourceDir = values.GetValueOrDefault("--source-dir"),
            MaxOpen = Number(values, "--max-open", least: 1) ?? 4,
            ServerDir = values.GetValueOrDefault("--server-dir"),
            ArgFile = values.GetValueOrDefault("--argfile"),
            LaunchDir = values.GetValueOrDefault("--launch-dir"),
            GhidraInstallDir = values.GetValueOrDefault("--ghidra"),
            JavaExe = values.GetValueOrDefault("--java"),
            CallLimit = callLimit switch
            {
                null => DefaultCallLimit,
                0 => null,
                var seconds => TimeSpan.FromSeconds(seconds.Value),
            },
        };
    }

    private static int? Number(Dictionary<string, string> values, string flag, int least) =>
        !values.TryGetValue(flag, out var text)
            ? null
            : int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var n) && n >= least
                ? n
                : throw new ArgumentException($"{flag} takes a whole number from {least} up, not '{text}'");
}

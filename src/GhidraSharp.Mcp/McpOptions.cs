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

    /// <summary>Optional content-addressed source-binary tree the resolver reads for <c>open_program(sha)</c>.</summary>
    public string? SourceDir { get; init; }

    /// <summary>Max programs open at once (one server JVM each). Bounded to keep host memory predictable.</summary>
    public int MaxOpen { get; init; } = 4;

    /// <summary>Unzipped <c>ghidrasharp-server</c> directory (one of ServerDir / ArgFile locates the server).</summary>
    public string? ServerDir { get; init; }

    /// <summary>Java <c>@argfile</c> from a source build or a published copy (alternative to ServerDir).</summary>
    public string? ArgFile { get; init; }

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
            GhidraInstallDir = GhidraInstallDir,
            CallLimit = CallLimit,
            JvmMaxHeapMb = JvmMaxHeapMb ?? defaults.JvmMaxHeapMb,
            StartupTimeout = StartupTimeout ?? defaults.StartupTimeout,
        };
    }

    // A cap that silently falls back to the default leaves a host believing it set one, so these refuse what they cannot read.
    private static int? PositiveNumber(string flag, HashSet<string> flags, Dictionary<string, string> values)
    {
        if (flags.Contains(flag))
        {
            throw new ArgumentException($"{flag} needs a value");
        }
        return !values.TryGetValue(flag, out var text)
            ? null
            : int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var n) && n > 0
                ? n
                : throw new ArgumentException($"{flag} takes a positive whole number, not '{text}'");
    }

    /// <summary>Parse <paramref name="args"/> into options, applying defaults for unset paths.</summary>
    public static McpOptions Parse(string[] args)
    {
        ArgumentNullException.ThrowIfNull(args);
        var flags = new HashSet<string>(StringComparer.Ordinal);
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        for (var i = 0; i < args.Length; i++)
        {
            var a = args[i];
            if (!a.StartsWith("--", StringComparison.Ordinal))
            {
                continue;
            }
            if (i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal))
            {
                values[a] = args[++i];
            }
            else
            {
                flags.Add(a);
            }
        }

        var dataRoot = values.GetValueOrDefault("--data-dir")
            ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ghidrasharp-mcp");

        var startupSeconds = PositiveNumber("--startup-timeout-seconds", flags, values);
        return new McpOptions
        {
            JvmMaxHeapMb = PositiveNumber("--jvm-max-heap-mb", flags, values),
            StartupTimeout = startupSeconds is { } seconds2 ? TimeSpan.FromSeconds(seconds2) : null,
            AllowScripts = flags.Contains("--dangerously-allow-scripts"),
            StoreDir = values.GetValueOrDefault("--store-dir") ?? Path.Combine(dataRoot, "store"),
            JournalDir = values.GetValueOrDefault("--journal-dir") ?? Path.Combine(dataRoot, "markup"),
            SourceDir = values.GetValueOrDefault("--source-dir"),
            MaxOpen = int.TryParse(values.GetValueOrDefault("--max-open"), out var n) && n > 0 ? n : 4,
            ServerDir = values.GetValueOrDefault("--server-dir"),
            ArgFile = values.GetValueOrDefault("--argfile"),
            GhidraInstallDir = values.GetValueOrDefault("--ghidra"),
            CallLimit = int.TryParse(values.GetValueOrDefault("--call-limit-seconds"), out var seconds) && seconds >= 0
                ? (seconds == 0 ? null : TimeSpan.FromSeconds(seconds))
                : DefaultCallLimit,
        };
    }
}

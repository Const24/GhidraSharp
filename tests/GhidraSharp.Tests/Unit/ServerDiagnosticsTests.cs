using Const24.GhidraSharp.Mcp;
using Const24.GhidraSharp.Mcp.Tools;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>server_info's answers about a machine, on installs written here. Nothing in them runs.</summary>
[Collection("GHIDRASHARP_SERVER_DIR")]
public sealed class ServerDiagnosticsTests
{
    [Fact]
    public void A_good_setup_has_nothing_to_report()
    {
        var run = new Scene();

        Assert.All(run.Checks(), c => Assert.Equal(ServerDiagnostics.Ok, c.Status));
    }

    // Ghidra reads its version from the layout, so a stale argfile reports the new version while running the old
    // jars. A JDK found only on PATH is unknown: nothing here runs a process to read it, and a working setup must
    // not be told it is broken.
    [Theory]
    [InlineData("argfile from another install", "argfile_ghidra", ServerDiagnostics.Failed)]
    [InlineData("JDK below the install's minimum", "jdk", ServerDiagnostics.Failed)]
    [InlineData("JDK only on PATH", "jdk", ServerDiagnostics.Unknown)]
    [InlineData("no Ghidra in the install folder", "ghidra_install", ServerDiagnostics.Failed)]
    [InlineData("no decompiler for this platform", "decompiler", ServerDiagnostics.Failed)]
    [InlineData("a store that cannot be written", "store", ServerDiagnostics.Failed)]
    public void A_broken_part_is_reported_by_its_own_check(string broken, string check, string status)
    {
        var run = broken switch
        {
            "argfile from another install" => new Scene { ArgFileInstall = "another-install" },
            "JDK below the install's minimum" => new Scene { JdkVersion = "21.0.5" },
            "JDK only on PATH" => new Scene { JdkVersion = null },
            "no Ghidra in the install folder" => new Scene { WithGhidraFolder = false },
            "no decompiler for this platform" => new Scene { WithDecompiler = false },
            _ => new Scene(),
        };
        if (broken == "a store that cannot be written")
        {
            run.BlockTheStore();
        }

        Assert.Equal(status, run.StatusOf(check));
    }

    [Fact]
    public void An_argfile_the_launch_passes_over_for_a_server_folder_is_not_judged()
    {
        var run = new Scene { ArgFileInstall = "another-install", WithServerDir = true };

        Assert.DoesNotContain(run.Checks(), c => c.Name == "argfile_ghidra");
        Assert.All(run.Checks(), c => Assert.Equal(ServerDiagnostics.Ok, c.Status));
    }

    [Fact]
    public void The_report_at_start_names_the_server_that_won_what_it_passed_over_and_what_is_broken()
    {
        var run = new Scene { JdkVersion = "21.0.5" };
        var passedOver = Directory.CreateTempSubdirectory("ghs_passed_over_").FullName;
        Directory.CreateDirectory(Path.Combine(passedOver, "lib"));
        using var env = new EnvVarScope("GHIDRASHARP_SERVER_DIR", passedOver);

        var report = string.Join('\n', ServerDiagnostics.StartupReport(run.Options, run.Environment));

        Assert.Contains(run.Options.ArgFile!, report, StringComparison.Ordinal);
        Assert.Contains(passedOver, report, StringComparison.Ordinal);
        Assert.Contains("jdk", report, StringComparison.Ordinal);
    }

    private sealed class Scene
    {
        private readonly string _root = Directory.CreateTempSubdirectory("ghs_doctor_").FullName;
        private string? _blockedStore;

        public string ArgFileInstall { get; init; } = "install";

        public string? JdkVersion { get; init; } = "25.0.1";

        public bool WithGhidraFolder { get; init; } = true;

        public bool WithDecompiler { get; init; } = true;

        public bool WithServerDir { get; init; }

        private string Install => Path.Combine(_root, "install");

        public McpOptions Options
        {
            get
            {
                Directory.CreateDirectory(Install);
                if (WithGhidraFolder)
                {
                    Write(Path.Combine(Install, "Ghidra", "application.properties"), "application.version=99.1\napplication.java.min=25\napplication.java.max=\n");
                    var platform = OperatingSystem.IsWindows() ? "win_x86_64" : OperatingSystem.IsLinux() ? "linux_x86_64" : "mac_arm_64";
                    if (WithDecompiler)
                    {
                        Write(Path.Combine(Install, "Ghidra", "Features", "Decompiler", "os", platform, OperatingSystem.IsWindows() ? "decompile.exe" : "decompile"), "");
                    }
                }
                var argFile = Path.Combine(_root, "server.args");
                var jar = Path.Combine(_root, ArgFileInstall, "Ghidra", "Framework", "Generic", "lib", "Generic.jar").Replace('\\', '/');
                File.WriteAllText(argFile, $"-cp\n\"{jar}\"\nsome.Main\n");
                var serverDir = Path.Combine(_root, "server");
                if (WithServerDir)
                {
                    Directory.CreateDirectory(Path.Combine(serverDir, "lib"));
                }
                return new McpOptions
                {
                    StoreDir = _blockedStore ?? Path.Combine(_root, "store"),
                    JournalDir = Path.Combine(_root, "journal"),
                    ArgFile = argFile,
                    ServerDir = WithServerDir ? serverDir : null,
                    GhidraInstallDir = Install,
                };
            }
        }

        public string? Environment(string name)
        {
            if (name != "JAVA_HOME" || JdkVersion is null)
            {
                return null;
            }
            var home = Path.Combine(_root, "jdk");
            Write(Path.Combine(home, "release"), $"IMPLEMENTOR=\"Someone\"\nJAVA_VERSION=\"{JdkVersion}\"\n");
            Write(Path.Combine(home, "bin", OperatingSystem.IsWindows() ? "java.exe" : "java"), "");
            return home;
        }

        public void BlockTheStore()
        {
            var file = Path.Combine(_root, "a-file");
            File.WriteAllText(file, "");
            _blockedStore = Path.Combine(file, "store");
        }

        public IReadOnlyList<ServerDiagnostics.Check> Checks() => ServerDiagnostics.Run(Options, Environment);

        public string StatusOf(string check) => Checks().Single(c => c.Name == check).Status;

        private static void Write(string path, string text)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, text);
        }
    }
}

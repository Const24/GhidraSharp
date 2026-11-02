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

    [Fact]
    public void An_argfile_built_against_another_install_fails()
    {
        // Ghidra reads its version from the layout, so a stale argfile reports the new version while running the old jars.
        var run = new Scene { ArgFileInstall = "another-install" };

        Assert.Equal(ServerDiagnostics.Failed, run.StatusOf("argfile_ghidra"));
    }

    [Fact]
    public void A_JDK_below_what_the_install_declares_fails()
    {
        var run = new Scene { JdkVersion = "21.0.5" };

        Assert.Equal(ServerDiagnostics.Failed, run.StatusOf("jdk"));
    }

    [Fact]
    public void A_JDK_found_only_on_PATH_is_unknown_and_not_a_failure()
    {
        // Nothing here runs a process, so it cannot read that one, and a working setup must not be told it is broken.
        var run = new Scene { JdkVersion = null };

        Assert.Equal(ServerDiagnostics.Unknown, run.StatusOf("jdk"));
    }

    [Fact]
    public void An_install_folder_with_no_Ghidra_in_it_fails()
    {
        var run = new Scene { WithGhidraFolder = false };

        Assert.Equal(ServerDiagnostics.Failed, run.StatusOf("ghidra_install"));
    }

    [Fact]
    public void An_install_with_no_decompiler_for_this_platform_fails()
    {
        var run = new Scene { WithDecompiler = false };

        Assert.Equal(ServerDiagnostics.Failed, run.StatusOf("decompiler"));
    }

    [Fact]
    public void A_store_that_cannot_be_written_fails()
    {
        var run = new Scene();
        run.BlockTheStore();

        Assert.Equal(ServerDiagnostics.Failed, run.StatusOf("store"));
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
                return new McpOptions
                {
                    StoreDir = _blockedStore ?? Path.Combine(_root, "store"),
                    JournalDir = Path.Combine(_root, "journal"),
                    ArgFile = argFile,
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

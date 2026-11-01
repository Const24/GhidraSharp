using System.Net;
using System.Net.Sockets;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>What a started server is known to be before its caller gets it. Real JVMs: the claim is about the launch.</summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class StartupIdentityTests
{
    private const string Sh2 = "SuperH:BE:32:SH-2";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_port_held_by_another_process_is_not_taken_for_the_server()
    {
        var (argFile, _) = Gate();
        using var stub = new EnvVarScope("GHIDRASHARP_ENGINE", "stub");
        using var foreign = new TcpListener(IPAddress.Loopback, 0);
        foreign.Start();
        var taken = ((IPEndPoint)foreign.LocalEndpoint).Port;

        // Any accept used to count as ready, so the caller got a client talking to whatever held the port.
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => GhidraServer.StartAsync(new GhidraServerOptions { ArgFile = argFile, Port = taken }, Ct));
    }

    [Fact]
    public async Task A_started_server_says_which_Ghidra_it_runs_on_without_being_asked()
    {
        var (argFile, ghidra) = Gate();

        await using var server = await GhidraServer.StartAsync(new GhidraServerOptions { ArgFile = argFile, GhidraInstallDir = ghidra }, Ct);

        Assert.Equal(VersionOf(ghidra), server.Info.GhidraVersion);
    }

    [Fact]
    public async Task A_started_server_says_whether_it_dies_with_its_host()
    {
        var (argFile, _) = Gate();
        using var stub = new EnvVarScope("GHIDRASHARP_ENGINE", "stub");

        await using var server = await GhidraServer.StartAsync(new GhidraServerOptions { ArgFile = argFile }, Ct);

        Assert.Equal(OperatingSystem.IsWindows(), server.DiesWithHost);
    }

    [Fact]
    public async Task A_start_with_no_Ghidra_install_named_fails_at_the_start()
    {
        var (argFile, _) = Gate();
        using var noInstall = new EnvVarScope("GHIDRA_INSTALL_DIR", null);

        // It used to start, on a hardcoded path nobody had, and leave the failure to the first real call.
        await Assert.ThrowsAsync<GhidraException>(() => GhidraServer.StartAsync(new GhidraServerOptions { ArgFile = argFile }, Ct));
    }

    [Fact]
    public async Task An_opened_program_says_which_Ghidra_created_it()
    {
        var (argFile, ghidra) = Gate();
        var dir = Directory.CreateTempSubdirectory("ghs_created_with_").FullName;
        var image = Path.Combine(dir, "image.bin");
        await File.WriteAllBytesAsync(image, new byte[64], Ct);
        await using var server = await GhidraServer.StartAsync(new GhidraServerOptions { ArgFile = argFile, GhidraInstallDir = ghidra }, Ct);

        var created = await server.Client.CreateProjectAsync(image, dir, "prog", Sh2, ct: Ct);
        var reopened = await server.Client.OpenProgramAsync(created.Name, projectPath: Path.Combine(dir, "prog.gpr"), ct: Ct);

        Assert.Equal(VersionOf(ghidra), reopened.CreatedWith);
    }

    private static string VersionOf(string ghidra) =>
        File.ReadAllLines(Path.Combine(ghidra, "Ghidra", "application.properties"))
            .Single(l => l.StartsWith("application.version=", StringComparison.Ordinal))["application.version=".Length..];

    private static (string ArgFile, string Ghidra) Gate()
    {
        var ghidra = Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR");
        var argFile = RepoLayout.ArgFile;
        Prerequisite.Require(
            !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("JAVA_HOME")) && !string.IsNullOrEmpty(ghidra) && argFile is not null && File.Exists(argFile),
            "set GHIDRA_INSTALL_DIR + JAVA_HOME and run `server/gradlew writeServerArgs`");
        return (argFile!, ghidra!);
    }
}

using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using Const24.GhidraSharp.Mcp;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// The server 0.7.0 shipped, on every way this client reaches a server (B52). The fakes in <c>WireRevisionTests</c> are this
/// code's picture of that server, and this is the server: <see cref="DistVariable"/> names its unzipped folder.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class ReleasedOlderServerTests
{
    /// <summary>The folder holding <c>lib/</c> of the 0.7.0 server, from that release's zip or from its tag's <c>installDist</c>.</summary>
    internal const string DistVariable = "GHIDRASHARP_V070_SERVER_DIR";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Connect_reads_which_server_it_is_and_refuses_its_next_call()
    {
        var (dist, ghidra) = Gate();
        var port = FreePort();
        using var jvm = await StartedByHandAsync(dist, ghidra, port);
        using var client = GhidraClient.Connect($"http://127.0.0.1:{port.ToString(CultureInfo.InvariantCulture)}");

        var info = await client.PingAsync(Ct);
        var refused = await Assert.ThrowsAsync<GhidraServerTooOldException>(() => client.ListLanguagesAsync("SuperH", Ct));

        Assert.Equal("0.7.0", info.ServerVersion);
        Assert.Contains("version 0.7.0", refused.Message, StringComparison.Ordinal);
    }

    // Given its port, 0.7.0 names that port, and before the revision the start took it.
    [Fact]
    public async Task A_start_with_a_port_refuses_it()
    {
        var (dist, ghidra) = Gate();

        await Assert.ThrowsAsync<GhidraServerTooOldException>(
            () => GhidraServer.StartAsync(new GhidraServerOptions { ServerDirectory = dist, GhidraInstallDir = ghidra, Port = FreePort() }, Ct));
    }

    // Asked to pick a port, 0.7.0 names the 0 it was given, which fails the start before any Ping (B24).
    [Fact]
    public async Task A_default_start_refuses_it()
    {
        var (dist, ghidra) = Gate();

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => GhidraServer.StartAsync(new GhidraServerOptions { ServerDirectory = dist, GhidraInstallDir = ghidra }, Ct));
    }

    [Fact]
    public async Task The_MCP_server_refuses_an_open_naming_the_folder_and_what_chose_it_and_leaves_the_cached_project()
    {
        var (dist, ghidra) = Gate();
        var root = Directory.CreateTempSubdirectory("ghs_v070_").FullName;
        var options = new McpOptions
        {
            StoreDir = Path.Combine(root, "store"),
            JournalDir = Path.Combine(root, "journal"),
            ServerDir = dist,
            GhidraInstallDir = ghidra,
        };
        var image = Path.Combine(root, "image.bin");
        await File.WriteAllBytesAsync(image, [0x00, 0x0B, 0x00, 0x09], Ct);
        var store = new PersistStore(options.StoreDir);
        Contract.CachedProject.Write(store, image);
        var cached = Contract.CachedProject.Files(options.StoreDir);
        using var journal = new MarkupJournal(options.JournalDir);
        await using var sessions = new SessionManager(1, options.ToServerOptions(), store, new DirectoryProgramResolver(root), journal);

        var refused = await Assert.ThrowsAsync<McpException>(() => ProgramTools.OpenProgram(sessions, journal, image, ct: Ct));
        var wire = ServerDiagnostics.Run(options, Environment.GetEnvironmentVariable).Single(c => c.Name == "server_wire");

        Assert.Contains($"The server it started is {dist}, from --server-dir", refused.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("leaves the store", refused.Message, StringComparison.Ordinal);
        Assert.Equal(cached, Contract.CachedProject.Files(options.StoreDir));
        Assert.Equal(ServerDiagnostics.Failed, wire.Status);
    }

    private static (string Dist, string Ghidra) Gate()
    {
        var dist = Environment.GetEnvironmentVariable(DistVariable);
        var ghidra = Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR");
        Prerequisite.Require(
            !string.IsNullOrEmpty(dist) && Directory.Exists(Path.Combine(dist, "lib"))
                && !string.IsNullOrEmpty(ghidra) && !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("JAVA_HOME")),
            $"set GHIDRA_INSTALL_DIR + JAVA_HOME, and {DistVariable} to the unzipped ghidrasharp-server of 0.7.0");
        return (Path.GetFullPath(dist!), ghidra!);
    }

    private static int FreePort()
    {
        using var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        return ((IPEndPoint)probe.LocalEndpoint).Port;
    }

    // As the 0.7.0 client started one, every jar on java's command line, which is where that server's Ghidra looks for
    // its classpath; and without what a start does next: this client's own start refuses this server.
    private static async Task<Jvm> StartedByHandAsync(string dist, string ghidra, int port)
    {
        var options = new GhidraServerOptions { ServerDirectory = dist, GhidraInstallDir = ghidra };
        var start = new ProcessStartInfo
        {
            FileName = GhidraServer.LocateJava(options).Path,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var arg in (string[])["-cp", string.Join(Path.PathSeparator, GhidraServer.ServerClassPath(dist, options)), GhidraServer.MainClass])
        {
            start.ArgumentList.Add(arg);
        }
        start.Environment["GHIDRASHARP_PORT"] = port.ToString(CultureInfo.InvariantCulture);
        start.Environment["GHIDRA_INSTALL_DIR"] = ghidra;
        var listening = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var jvm = new Jvm(new Process { StartInfo = start });
        jvm.Process.OutputDataReceived += (_, line) =>
        {
            if (line.Data?.Contains("listening on 127.0.0.1:", StringComparison.Ordinal) == true)
            {
                listening.TrySetResult();
            }
        };
        jvm.Process.ErrorDataReceived += (_, _) => { };
        jvm.Process.Start();
        jvm.Process.BeginOutputReadLine();
        jvm.Process.BeginErrorReadLine();
        try
        {
            await listening.Task.WaitAsync(TimeSpan.FromSeconds(60), Ct);
        }
        catch
        {
            jvm.Dispose();
            throw;
        }
        return jvm;
    }

    private sealed class Jvm(Process process) : IDisposable
    {
        public Process Process => process;

        public void Dispose()
        {
            try
            {
                process.Kill(entireProcessTree: true);
                process.WaitForExit(TimeSpan.FromSeconds(10));
            }
            catch (InvalidOperationException)
            {
                // It never started, or has exited already.
            }
            process.Dispose();
        }
    }
}

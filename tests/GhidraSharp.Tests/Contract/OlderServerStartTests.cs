using System.IO.Compression;
using Const24.GhidraSharp.Mcp;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Protocol;
using Grpc.Core;
using ModelContextProtocol;
using ProtoSvc = Const24.GhidraSharp.Protocol.GhidraSharpService;

namespace Const24.GhidraSharp.Tests.Contract;

/// <summary>
/// What the MCP server says when the server it started is older than itself: which server that was and what chose it,
/// with the store as it was (B52). The server here is a folder as 0.7.0 shipped it and a java that only names a port.
/// </summary>
public sealed class OlderServerStartTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // 0.7.0 given no port names port 0 and fails the start there (B24). Given one, it listens without saying it took
    // its classpath from the start's jar, and is refused there: its Ghidra would find no class, and its Ping never
    // answer. A server that takes the jar and answers no revision is refused by its Ping (B52).
    [Theory]
    [InlineData("names no port", typeof(InvalidOperationException), "asked for any free port")]
    [InlineData("does not take the start's jar", typeof(GhidraServerTooOldException), "did not say it took its classpath from")]
    [InlineData("answers no wire revision", typeof(GhidraServerTooOldException), "does not say which wire it speaks")]
    public async Task An_open_refused_for_the_server_names_it_and_what_chose_it_and_leaves_the_cached_project(string older, Type refusal, string inWords)
    {
        var answers = new BeforeTheRevisionFake();
        await using var engine = await FakeServer.StartAsync(answers);
        var run = new OldDist(older == "names no port" ? 0 : new Uri(engine.Url).Port, takesTheJar: older == "answers no wire revision");
        var cached = run.StoreFiles();
        await using var sessions = run.Sessions();

        var refused = await Assert.ThrowsAsync<McpException>(() => ProgramTools.OpenProgram(sessions, run.Journal, run.Image, ct: Ct));

        Assert.IsType(refusal, refused.InnerException);
        Assert.Contains(inWords, refused.InnerException!.Message, StringComparison.Ordinal);
        // The client's own words for either name the package that carries the server of its version, and no download.
        Assert.Contains("which the Const24.GhidraSharp.Server package of that version carries", refused.InnerException!.Message, StringComparison.Ordinal);
        Assert.Contains($"The server it started is {run.ServerDir}, from --server-dir", refused.Message, StringComparison.Ordinal);
        // A start that fails before any Ping fails as one whose java would not run: only the refusal for the wire calls the server older.
        Assert.Equal(refusal == typeof(GhidraServerTooOldException), refused.Message.Contains("which wire that one speaks", StringComparison.Ordinal));
        Assert.DoesNotContain("leaves the store", refused.Message, StringComparison.Ordinal);
        Assert.NotEmpty(cached);
        Assert.Equal(cached, run.StoreFiles());
        Assert.Equal(0, answers.Calls);
    }

    [Fact]
    public void Server_info_fails_that_folder_with_no_start()
    {
        var run = new OldDist(0);

        var wire = ServerDiagnostics.Run(run.Options, _ => null).Single(c => c.Name == "server_wire");

        Assert.Equal(ServerDiagnostics.Failed, wire.Status);
        Assert.Contains($"{run.ServerDir}, from --server-dir", wire.Detail, StringComparison.Ordinal);
    }

    /// <summary>A server folder with no <c>wire-revision</c> in its jar, an install only by its folder, and one program in the store.</summary>
    private sealed class OldDist
    {
        private readonly string _root = Directory.CreateTempSubdirectory("ghs_old_dist_").FullName;
        private readonly PersistStore _store;

        public OldDist(int announcedPort, bool takesTheJar = false)
        {
            Directory.CreateDirectory(Path.Combine(ServerDir, "lib"));
            using (var jar = ZipFile.Open(Path.Combine(ServerDir, "lib", "GhidraSharpServer-0.7.0.jar"), ZipArchiveMode.Create))
            {
                jar.CreateEntry("META-INF/MANIFEST.MF");
            }
            Directory.CreateDirectory(Path.Combine(_root, "install", "Ghidra"));
            File.WriteAllBytes(Image, [0x90, 0xC3]);
            Options = new McpOptions
            {
                StoreDir = Path.Combine(_root, "store"),
                JournalDir = Path.Combine(_root, "journal"),
                ServerDir = ServerDir,
                GhidraInstallDir = Path.Combine(_root, "install"),
                JavaExe = FakeJava.Announcing(announcedPort, takesTheJar),
            };
            _store = new PersistStore(Options.StoreDir);
            Journal = new MarkupJournal(Options.JournalDir);
            CachedProject.Write(_store, Image);
        }

        public string ServerDir => Path.Combine(_root, "server");

        public string Image => Path.Combine(_root, "image.bin");

        public McpOptions Options { get; }

        public MarkupJournal Journal { get; }

        public SessionManager Sessions() =>
            Integration.ToolBench.NewSessions(Options.ToServerOptions(), _store, Journal, maxOpen: 1, resolver: new DirectoryProgramResolver(_root), environment: _ => null);

        public IReadOnlyList<string> StoreFiles() => CachedProject.Files(Options.StoreDir);
    }

    /// <summary>A server from before the revision: its Ping names none, and it counts what else reaches it.</summary>
    private sealed class BeforeTheRevisionFake : ProtoSvc.GhidraSharpServiceBase
    {
        private int _calls;

        public int Calls => Volatile.Read(ref _calls);

        public override Task<PingReply> Ping(PingRequest request, ServerCallContext context) =>
            Task.FromResult(new PingReply { Message = "pong", GhidraVersion = "12.2", ServerVersion = "0.7.0" });

        public override Task<OpenProgramReply> OpenProgram(OpenProgramRequest request, ServerCallContext context)
        {
            Interlocked.Increment(ref _calls);
            return Task.FromResult(new OpenProgramReply { Success = true, ProgramName = "image.bin" });
        }
    }
}

/// <summary>A store entry as an earlier open left it, whole enough that the store's heal leaves it where it is.</summary>
internal static class CachedProject
{
    public static void Write(PersistStore store, string image)
    {
        var key = PersistStore.Sha256OfFile(image);
        var index = Path.Combine(store.DirectoryFor(key), PersistStore.ProjectName + ".rep", "idata", "~index.dat");
        Directory.CreateDirectory(Path.GetDirectoryName(index)!);
        File.WriteAllText(index, "index");
        File.WriteAllText(Path.Combine(store.DirectoryFor(key), PersistStore.ProjectName + ".rep", "project.prp"), "x");
        File.WriteAllText(store.GprPathFor(key), "");
        store.SaveProgramName(key, Path.GetFileName(image));
    }

    /// <summary>Every file and folder under the store, with what each file holds.</summary>
    public static IReadOnlyList<string> Files(string storeDir) =>
        [.. Directory.EnumerateFileSystemEntries(storeDir, "*", SearchOption.AllDirectories)
            .Order(StringComparer.Ordinal)
            .Select(p => File.Exists(p) ? $"{p}={Convert.ToHexString(File.ReadAllBytes(p))}" : p)];
}

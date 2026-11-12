using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol;
using static System.FormattableString;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>A program whose project another server holds open: two servers on one store, as two agents' are on one machine.</summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class HeldProjectTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed class TwoServers : IAsyncDisposable
    {
        private readonly string _image;
        private readonly MarkupJournal _holderJournal;
        private readonly MarkupJournal _otherJournal;

        private TwoServers(string root, string image)
        {
            var engine = ToolBench.RealEngine();
            _image = image;
            _holderJournal = new MarkupJournal(Path.Combine(root, "journal"));
            _otherJournal = new MarkupJournal(Path.Combine(root, "journal"));
            Holder = new SessionManager(1, engine, new PersistStore(Path.Combine(root, "store")), new DirectoryProgramResolver(root), _holderJournal);
            Other = new SessionManager(1, engine, new PersistStore(Path.Combine(root, "store")), new DirectoryProgramResolver(root), _otherJournal);
        }

        public SessionManager Holder { get; }

        public SessionManager Other { get; }

        public static async Task<TwoServers> StartAsync(string prefix)
        {
            var root = Directory.CreateTempSubdirectory(prefix).FullName;
            var image = Path.Combine(root, "image.bin");
            await File.WriteAllBytesAsync(image, X86Image.FiveFunctions(), Ct);
            return new TwoServers(root, image);
        }

        public Task<ProgramSession> OpenAsync(SessionManager sessions, bool writable) =>
            sessions.OpenAsync(_image, writable, new PersistStore.ImportSpec(X86Image.Language, X86Image.Base, null), Ct);

        public async ValueTask DisposeAsync()
        {
            await Other.DisposeAsync();
            await Holder.DisposeAsync();
            _otherJournal.Dispose();
            _holderJournal.Dispose();
        }
    }

    [Fact]
    public async Task A_project_another_server_holds_is_refused_with_the_jvm_that_holds_it_named()
    {
        // Ghidra's words were "Unable to lock project", which say neither who holds it nor whether it is still there.
        await using var two = await TwoServers.StartAsync("ghs_held_refused_");
        var held = await two.OpenAsync(two.Holder, writable: false);

        var refused = await Assert.ThrowsAsync<McpException>(() => two.OpenAsync(two.Other, writable: false));

        Assert.Contains(Invariant($"through JVM process {held.Server!.ProcessId}, and both are running"), refused.Message, StringComparison.Ordinal);
        Assert.Contains($"names user '{Environment.UserName}'", refused.Message, StringComparison.Ordinal);
    }
}

using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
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

        private TwoServers(string root, string image)
        {
            var engine = ToolBench.RealEngine();
            _image = image;
            _holderJournal = new MarkupJournal(Path.Combine(root, "journal"));
            OtherJournal = new MarkupJournal(Path.Combine(root, "journal"));
            Holder = new SessionManager(1, engine, new PersistStore(Path.Combine(root, "store")), new DirectoryProgramResolver(root), _holderJournal);
            Other = new SessionManager(1, engine, new PersistStore(Path.Combine(root, "store")), new DirectoryProgramResolver(root), OtherJournal);
        }

        public SessionManager Holder { get; }

        public SessionManager Other { get; }

        public MarkupJournal OtherJournal { get; }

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
            OtherJournal.Dispose();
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

    [Fact]
    public async Task A_snapshot_of_a_held_project_reads_what_its_holder_saved_writes_no_journal_and_goes_on_close()
    {
        // Waiting for the holder to let go was the only way to read the program, however long it kept it open.
        await using var two = await TwoServers.StartAsync("ghs_held_snapshot_");
        var held = await two.OpenAsync(two.Holder, writable: true);
        await held.Client.SetCommentAsync(X86Image.ReturnsOne, CommentType.Plate, "saved before the copy", Ct);
        await held.Client.SaveProgramAsync(Ct);
        await held.Client.SetCommentAsync(X86Image.ReturnsTwo, CommentType.Plate, "never saved", Ct);
        var journalLines = (await two.OtherJournal.ReadAsync(held.Sha256, Ct)).Count;

        var copy = await two.Other.OpenSnapshotAsync(held.Sha256, ct: Ct);

        Assert.Equal(held.ProgramId, copy.ProgramId);
        Assert.False(copy.Writable);
        Assert.Equal("saved before the copy", (await copy.Client.GetCommentsAsync(X86Image.ReturnsOne, Ct)).Plate);
        Assert.Equal("", (await copy.Client.GetCommentsAsync(X86Image.ReturnsTwo, Ct)).Plate);
        // A line from the copy among the holder's would read as a script run on the project.
        await ScriptTools.RunScript(two.Other, two.OtherJournal, copy.ProgramId, inlineText: "println(\"on the copy\");", ct: Ct);
        Assert.Equal(journalLines, (await two.OtherJournal.ReadAsync(held.Sha256, Ct)).Count);
        var folder = copy.Snapshot!.Folder;
        Assert.True(Directory.Exists(folder));

        await two.Other.CloseAsync(copy.ProgramId, force: false, Ct);

        Assert.False(Directory.Exists(folder));
    }
}

using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// The store keeps a program as its import left it before the first save, and open_program asImported opens a read-only
/// copy of that under an id of its own: the analysis alone, which a copy "as last saved" stops being once anyone saves
/// (D-B1-2).
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class AsImportedTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed class Bench : IAsyncDisposable
    {
        private readonly string _work = Directory.CreateTempSubdirectory("ghs_as_imported_").FullName;
        private readonly GhidraServerOptions _options = ToolBench.RealEngine();

        public Bench()
        {
            Store = new PersistStore(Path.Combine(_work, "store"));
            Image = Path.Combine(_work, "image.bin");
            File.WriteAllBytes(Image, X86Image.FiveFunctions());
            Sha = PersistStore.Sha256OfFile(Image);
            Journal = new MarkupJournal(Path.Combine(_work, "journal"));
            Sessions = NewSessions();
        }

        public PersistStore Store { get; }

        public MarkupJournal Journal { get; }

        public SessionManager Sessions { get; private set; }

        public string Image { get; }

        public string Sha { get; }

        private SessionManager NewSessions() => new(3, _options, Store, new DirectoryProgramResolver(Path.GetTempPath()), Journal);

        public async Task<string> OpenWritableAsync() =>
            Id(await ProgramTools.OpenProgram(Sessions, Journal, Image, writable: true, X86Image.Language, X86Image.Base, ct: Ct));

        public Task<object> OpenAsImportedAsync() => ProgramTools.OpenProgram(Sessions, Journal, Sha, asImported: true, ct: Ct);

        public Task<object> OpenSeparateCopyAsync() => ProgramTools.OpenProgram(Sessions, Journal, Sha, separateCopy: true, ct: Ct);

        public async Task RenameAndSaveAsync(string id, string address, string name)
        {
            await AnnotationTools.Rename(Sessions, Journal, id, "0x" + address, name, Ct);
            Assert.Equal("saved", await AnnotationTools.SaveProgram(Sessions, Journal, id, Ct));
        }

        public async Task<IReadOnlyList<string>> NamesAsync(string id)
        {
            using var lease = await Sessions.LeaseAsync(id, Ct);
            return [.. (await lease.Session.Client.ListFunctionsAsync(false, Ct)).Select(f => f.Name)];
        }

        public string? StoreSaysAsImported() =>
            (string?)ToolReply.Field(Assert.Single(ToolReply.Rows(ProgramTools.ListStore(Sessions))), "as_imported");

        public async Task RestartAsync()
        {
            await Sessions.DisposeAsync();
            Sessions = NewSessions();
        }

        public async ValueTask DisposeAsync()
        {
            await Sessions.DisposeAsync();
            Journal.Dispose();
            try
            {
                Directory.Delete(_work, recursive: true);
            }
            catch (IOException)
            {
                // A JVM on its way out can hold a lock file for a moment, and a temp folder can wait.
            }
        }
    }

    private static string Id(object opened) => (string)ToolReply.Field(opened, "program_id")!;

    [Fact]
    public async Task A_copy_as_imported_holds_the_analysis_alone_through_two_saves_and_a_restart()
    {
        await using var bench = new Bench();
        var id = await bench.OpenWritableAsync();
        Assert.Equal("the project, not saved since its import", bench.StoreSaysAsImported());

        await bench.RenameAndSaveAsync(id, X86Image.ReturnsOne, "first_save_name");
        Assert.Equal("a copy kept before the first save", bench.StoreSaysAsImported());
        await bench.RenameAndSaveAsync(id, X86Image.ReturnsTwo, "second_save_name");
        await bench.RestartAsync();
        var journalBefore = (await bench.Journal.ReadAsync(bench.Sha, Ct)).Count;

        var copy = await bench.OpenAsImportedAsync();

        var copyId = Id(copy);
        Assert.Equal(id + "_copy1", copyId);
        Assert.False((bool)ToolReply.Field(copy, "writable")!);
        var snapshot = ToolReply.Field(copy, "snapshot")!;
        Assert.True(ToolReply.Field(snapshot, "as_imported") is true);
        Assert.Equal(bench.Store.GprPathFor(bench.Sha), (string)ToolReply.Field(snapshot, "of_project")!);
        var names = await bench.NamesAsync(copyId);
        Assert.Contains("FUN_" + X86Image.ReturnsOne, names);
        Assert.Contains("FUN_" + X86Image.ReturnsTwo, names);
        Assert.Contains("as its import left it", (string)ToolReply.Field(ToolReply.Field(copy, "prior_markup")!, "note")!, StringComparison.Ordinal);

        // The control: the copy as last saved holds what the saves wrote, which is why it is not the analysis alone.
        var saved = await bench.NamesAsync(Id(await bench.OpenSeparateCopyAsync()));
        Assert.Contains("first_save_name", saved);
        Assert.Contains("second_save_name", saved);

        // Nothing of the copy reaches the journal, and closing it deletes it.
        await ProgramTools.CloseProgram(bench.Sessions, copyId, ct: Ct);
        await ProgramTools.CloseProgram(bench.Sessions, id + "_copy2", ct: Ct);
        Assert.Equal(journalBefore, (await bench.Journal.ReadAsync(bench.Sha, Ct)).Count);
        Assert.Empty(Directory.EnumerateFileSystemEntries(bench.Store.SnapshotsDirectory));
        Assert.Equal("a copy kept before the first save", bench.StoreSaysAsImported());
    }

    [Fact]
    public async Task Before_any_save_the_copy_is_of_the_project_and_an_entry_with_no_record_is_refused_with_the_way_round()
    {
        await using var bench = new Bench();
        var id = await bench.OpenWritableAsync();
        await AnnotationTools.Rename(bench.Sessions, bench.Journal, id, "0x" + X86Image.ReturnsOne, "held_unsaved", Ct);

        // Nothing has saved it, so the project on disk is the import's, whatever the open session holds.
        var copy = await bench.OpenAsImportedAsync();
        Assert.True(ToolReply.Field(ToolReply.Field(copy, "snapshot")!, "as_imported") is true);
        Assert.Contains("FUN_" + X86Image.ReturnsOne, await bench.NamesAsync(Id(copy)));
        await ProgramTools.CloseProgram(bench.Sessions, Id(copy), ct: Ct);

        // An entry stored before the store kept anything has no record of what its import left, saved or not. Its first
        // save keeps nothing, and said only "saved": the caller learned it at a refused asImported open.
        Directory.Delete(Path.Combine(bench.Store.BaseDirectory, PersistStore.AsImportedFolder), recursive: true);
        Assert.Null(bench.StoreSaysAsImported());
        var firstSave = await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, id, Ct);
        Assert.StartsWith("saved. The store holds no copy of this program as imported", firstSave, StringComparison.Ordinal);
        Assert.Contains("from before the store kept such copies", firstSave, StringComparison.Ordinal);
        // Once in a session: the saves after it would only repeat it.
        Assert.Equal("saved", await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, id, Ct));

        var refused = await Assert.ThrowsAsync<McpException>(bench.OpenAsImportedAsync);

        Assert.Contains("has no copy as imported", refused.Message, StringComparison.Ordinal);
        Assert.Contains("analyzerOptions", refused.Message, StringComparison.Ordinal);
        Assert.Contains("import_tag", refused.Message, StringComparison.Ordinal);
        // A version would mislead: builds of one version came before the store kept such copies and after.
        Assert.DoesNotContain("0.8.0", refused.Message, StringComparison.Ordinal);
        // The store keeps the binary, so the second import the refusal names needs no path.
        Assert.DoesNotContain("--source-dir", refused.Message, StringComparison.Ordinal);
        Assert.Null(bench.StoreSaysAsImported());
        Assert.Equal([id], bench.Sessions.OpenSessions().Select(s => s.ProgramId));

        // With no binary kept, as for an import made before the store kept binaries, that import by sha alone is refused.
        Directory.Delete(Path.Combine(bench.Store.BaseDirectory, PersistStore.BinariesFolder), recursive: true);
        var noBinary = await Assert.ThrowsAsync<McpException>(bench.OpenAsImportedAsync);
        Assert.Contains("give open_program its path, or start the server with --source-dir", noBinary.Message, StringComparison.Ordinal);
    }
}

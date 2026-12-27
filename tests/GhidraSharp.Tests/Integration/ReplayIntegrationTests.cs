using System.Text;
using Const24.GhidraSharp.Mcp;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Tests.Correctness;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>A project rebuilt from nothing and given its journal back, on an image whose every answer is known.</summary>
[Trait("Category", "Integration")]
public sealed class ReplayIntegrationTests : IEngineGated
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed class Bench : IAsyncDisposable
    {
        private readonly string _work = Directory.CreateTempSubdirectory("ghs_replay_").FullName;
        private readonly GhidraServerOptions _options = TestEngine.Real();
        private readonly PersistStore _store;
        private readonly string _image;
        private readonly string _language;
        private readonly string _placedAt;

        public Bench(byte[]? image = null, string language = Sh2Image.Language, string placedAt = Sh2Image.Base)
        {
            _language = language;
            _placedAt = placedAt;
            _store = new PersistStore(Path.Combine(_work, "store"));
            _image = Path.Combine(_work, "image.bin");
            File.WriteAllBytes(_image, image ?? Sh2Image.Build());
            Sha = PersistStore.Sha256OfFile(_image);
            Journal = new MarkupJournal(Path.Combine(_work, "journal"));
            Sessions = NewSessions();
        }

        public MarkupJournal Journal { get; }

        public SessionManager Sessions { get; private set; }

        public string Sha { get; }

        public string ProgramId { get; private set; } = "";

        private SessionManager NewSessions() => ToolBench.NewSessions(_options, _store, Journal);

        public async Task<object> OpenAsync(bool writable = true)
        {
            var opened = await ProgramTools.OpenProgram(Sessions, Journal, _image, writable, _language, _placedAt, _placedAt, ct: Ct);
            ProgramId = (string)ToolReply.Field(opened, "program_id")!;
            return opened;
        }

        // A store entry deleted by hand is the only way a project goes on purpose, and the journal outlives it.
        public async Task RebuildAsync()
        {
            await Sessions.DisposeAsync();
            Directory.Delete(_store.DirectoryFor(Sha), recursive: true);
            Sessions = NewSessions();
            await OpenAsync();
        }

        public Task<object> ReplayAsync(bool dryRun, string onConflict = "keep_journal", int offset = 0, int limit = 100) =>
            AnnotationTools.ReplayMarkup(Sessions, Journal, ProgramId, dryRun, onConflict, offset, limit, Ct);

        public async Task<T> WithClientAsync<T>(Func<GhidraClient, Task<T>> read)
        {
            using var lease = await Sessions.LeaseAsync(ProgramId, Ct);
            return await read(lease.Session.Client);
        }

        public async Task<string> RunScriptDirectlyAsync(string className, string body)
        {
            var folder = Directory.CreateDirectory(Path.Combine(_work, "script-" + className)).FullName;
            var path = Path.Combine(folder, className + ".java");
            await File.WriteAllTextAsync(path, $$"""
                import ghidra.app.script.GhidraScript;
                import ghidra.program.model.symbol.SourceType;

                public class {{className}} extends GhidraScript {
                    @Override protected void run() throws Exception {
                        {{body}}
                    }
                }
                """, Ct);
            return await WithClientAsync(async client => (await client.RunScriptAsync(path, ct: Ct)).Stdout);
        }

        /// <summary>The name that stands at an address, and whose Ghidra says it is.</summary>
        public Task<(string Name, string Source)> PrimaryAsync(string address) =>
            WithClientAsync(async client => (await client.GetSymbolsAtAsync(address, Ct)).Where(s => s.IsPrimary).Select(s => (s.Name, s.Source)).Single());

        public Task<string> PrimaryNameAsync(string address) =>
            WithClientAsync(async client => (await client.GetSymbolsAtAsync(address, Ct)).Single(s => s.IsPrimary).Name);

        public async ValueTask DisposeAsync()
        {
            await Sessions.DisposeAsync();
            Journal.Dispose();
        }
    }

    private static int Total(object report, string bucket) =>
        ((IReadOnlyDictionary<string, int>)ToolReply.Field(report, bucket)!).Values.Sum();

    private static int Count(object report, string bucket, string kind) =>
        ((IReadOnlyDictionary<string, int>)ToolReply.Field(report, bucket)!).GetValueOrDefault(kind);

    private static IReadOnlyList<ReplayRow> Rows(object report) =>
        ((Page<ReplayRow>)ToolReply.Field(report, "rows")!).Items;

    private static int Superseded(object report) => (int)ToolReply.Field(ToolReply.Field(report, "journal")!, "superseded")!;

    private static void AssertAccountedFor(object report)
    {
        Assert.True((bool)ToolReply.Field(report, "completed")!);
        var journal = ToolReply.Field(report, "journal")!;
        Assert.Equal(
            (int)ToolReply.Field(journal, "entries")!,
            (int)ToolReply.Field(journal, "records")! + (int)ToolReply.Field(journal, "damaged")! + (int)ToolReply.Field(journal, "superseded")!
                + Total(report, "applied") + Total(report, "existing") + Total(report, "conflict")
                + Total(report, "failed") + Total(report, "unmapped") + Total(report, "refused") + Total(report, "other_form"));
    }

    [Fact]
    public async Task A_rebuilt_project_gets_its_markup_back_and_a_second_replay_writes_nothing()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        var (sessions, journal, id) = (bench.Sessions, bench.Journal, bench.ProgramId);
        await AnnotationTools.DefineFunction(sessions, journal, id, Sh2Image.Island, "island", Ct);
        await AnnotationTools.SetType(sessions, journal, id, Sh2Image.MarkerOne, "dword", Ct);
        await AnnotationTools.Rename(sessions, journal, id, "0x" + Sh2Image.LeafOne, "leaf_one", Ct);
        await AnnotationTools.Rename(sessions, journal, id, "0x" + Sh2Image.LeafOne, "leaf_one_better", Ct);
        await AnnotationTools.Comment(sessions, journal, id, Sh2Image.LeafOne, "why", "Pre", Ct);
        await AnnotationTools.Bookmark(sessions, journal, id, Sh2Image.LeafTwo, "note", "cat", Ct);
        await AnnotationTools.SaveProgram(sessions, journal, id, Ct);

        var control = await bench.ReplayAsync(dryRun: true);
        Assert.Equal(5, Total(control, "existing"));
        Assert.Equal(0, Total(control, "applied"));
        Assert.Equal(0, Total(control, "conflict"));
        AssertAccountedFor(control);

        await bench.RebuildAsync();
        var fresh = MarkupSummary.Of(await journal.ReadAsync(bench.Sha, Ct));
        Assert.True(fresh.FreshlyImported);
        Assert.Contains("replay_markup", fresh.Note, StringComparison.Ordinal);

        var dry = await bench.ReplayAsync(dryRun: true);
        Assert.Empty(Rows(dry));
        Assert.Equal(
            ["bookmark", "comment", "define_function", "rename", "set_type"],
            ((IReadOnlyDictionary<string, int>)ToolReply.Field(dry, "applied")!).Keys);
        Assert.Equal(0, Total(dry, "existing"));
        Assert.Empty(await bench.WithClientAsync(c => c.GetSymbolsAtAsync(Sh2Image.Island, Ct)));
        using (var lease = await bench.Sessions.LeaseAsync(bench.ProgramId, Ct))
        {
            Assert.False(lease.Session.IsDirty);
        }
        AssertAccountedFor(dry);

        var applied = await bench.ReplayAsync(dryRun: false);
        Assert.Empty(Rows(applied));
        Assert.Equal(5, Total(applied, "applied"));
        AssertAccountedFor(applied);
        Assert.Equal("island", await bench.PrimaryNameAsync(Sh2Image.Island));
        Assert.Equal("leaf_one_better", await bench.PrimaryNameAsync(Sh2Image.LeafOne));
        Assert.Equal("why", (await bench.WithClientAsync(c => c.GetCommentsAsync(Sh2Image.LeafOne, Ct))).Pre);
        Assert.Equal("note", Assert.Single(await bench.WithClientAsync(c => c.GetBookmarksAsync(Sh2Image.LeafTwo, Ct))).Comment);
        Assert.Equal("dword", (await bench.WithClientAsync(c => c.GetDataAtAsync(Sh2Image.MarkerOne, Ct))).DataType);

        var lines = (await journal.ReadAsync(bench.Sha, Ct)).Count;
        var again = await bench.ReplayAsync(dryRun: false);
        Assert.Equal(5, Total(again, "existing"));
        Assert.Equal(0, Total(again, "applied"));
        Assert.Equal(0, Total(again, "conflict"));
        var after = await journal.ReadAsync(bench.Sha, Ct);
        Assert.Equal(lines + 1, after.Count);
        Assert.Equal("replay", after[^1].Kind);

        var restored = MarkupSummary.Of(after);
        Assert.False(restored.FreshlyImported);
        Assert.Equal(0, restored.BeforeLastImport);
        Assert.Equal(5, restored.Unsaved);
        Assert.Equal(5, restored.Replayed);
    }

    [Fact]
    public async Task A_value_the_journal_never_recorded_is_a_conflict_and_the_caller_says_who_wins()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await AnnotationTools.Rename(bench.Sessions, bench.Journal, bench.ProgramId, "0x" + Sh2Image.LeafOne, "from_journal", Ct);
        await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
        await bench.RebuildAsync();
        await bench.WithClientAsync(c => c.RenameSymbolAtAsync(Sh2Image.LeafOne, "from_elsewhere", Ct));

        var dry = await bench.ReplayAsync(dryRun: true);
        var row = Assert.Single(Rows(dry));
        Assert.Equal(1, Count(dry, "conflict", "rename"));
        Assert.Equal(("value_differs", "from_elsewhere", "from_journal", "journal"), (row.Reason, row.Current, row.Wanted, row.Kept));

        var keptProgram = await bench.ReplayAsync(dryRun: false, onConflict: "keep_program");
        Assert.Equal("program", Assert.Single(Rows(keptProgram)).Kept);
        Assert.Equal("from_elsewhere", await bench.PrimaryNameAsync(Sh2Image.LeafOne));

        await bench.ReplayAsync(dryRun: false);
        Assert.Equal("from_journal", await bench.PrimaryNameAsync(Sh2Image.LeafOne));
        var displaced = (await bench.Journal.ReadAsync(bench.Sha, Ct)).Single(line => line.Actor == "replay");
        Assert.Equal(("rename", "from_elsewhere", "from_journal"), (displaced.Kind, displaced.Old, displaced.New));

        var again = await bench.ReplayAsync(dryRun: false);
        Assert.Equal(1, Total(again, "existing"));
        Assert.Equal(0, Total(again, "conflict"));
    }

    // A read-only file still reads, so the pass compares and writes, and only its lines are refused.
    private static async Task<object> ReplayOnReadOnlyJournalAsync(Bench bench)
    {
        var file = new FileInfo(bench.Journal.PathFor(bench.Sha)) { IsReadOnly = true };
        try
        {
            return await bench.ReplayAsync(dryRun: false);
        }
        finally
        {
            file.IsReadOnly = false;
        }
    }

    [Fact]
    public async Task A_replay_whose_line_the_journal_refuses_answers_with_what_it_wrote_and_a_second_writes_nothing()
    {
        // The pass had written, and its reply was the I/O error, so a caller took the writes for ones that had not landed.
        await using var bench = new Bench();
        await bench.OpenAsync();
        await AnnotationTools.Rename(bench.Sessions, bench.Journal, bench.ProgramId, "0x" + Sh2Image.LeafOne, "leaf_one", Ct);
        await AnnotationTools.Comment(bench.Sessions, bench.Journal, bench.ProgramId, Sh2Image.LeafOne, "why", "Pre", Ct);
        await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
        await bench.RebuildAsync();
        var lines = (await bench.Journal.ReadAsync(bench.Sha, Ct)).Count;

        var replayed = await ReplayOnReadOnlyJournalAsync(bench);

        Assert.Equal(2, Total(replayed, "applied"));
        var notice = (string?)ToolReply.Field(replayed, "notice");
        Assert.NotNull(notice);
        Assert.StartsWith("The journal did not take this pass's replay line", notice, StringComparison.Ordinal);
        Assert.Contains("does not write it again", notice, StringComparison.Ordinal);
        Assert.Equal("leaf_one", await bench.PrimaryNameAsync(Sh2Image.LeafOne));
        Assert.Equal("why", (await bench.WithClientAsync(c => c.GetCommentsAsync(Sh2Image.LeafOne, Ct))).Pre);
        Assert.Equal(lines, (await bench.Journal.ReadAsync(bench.Sha, Ct)).Count);

        var again = await bench.ReplayAsync(dryRun: false);
        Assert.Equal(2, Total(again, "existing"));
        Assert.Equal(0, Total(again, "applied"));
        Assert.Null(ToolReply.Field(again, "notice"));
    }

    [Fact]
    public async Task A_replay_whose_journal_refuses_the_lines_holding_what_it_displaced_is_rolled_back_whole()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await AnnotationTools.Rename(bench.Sessions, bench.Journal, bench.ProgramId, "0x" + Sh2Image.LeafOne, "from_journal", Ct);
        await AnnotationTools.Comment(bench.Sessions, bench.Journal, bench.ProgramId, Sh2Image.LeafTwo, "after the rename", "Pre", Ct);
        await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
        await bench.RebuildAsync();
        await bench.WithClientAsync(c => c.RenameSymbolAtAsync(Sh2Image.LeafOne, "from_elsewhere", Ct));

        var refused = await ReplayOnReadOnlyJournalAsync(bench);

        // The counts say what the pass came to, each line in them, and the program holds none of it: the name from elsewhere
        // would have gone with no record, and the comment waits with it for a journal that takes lines (D282).
        Assert.False((bool)ToolReply.Field(refused, "completed")!);
        Assert.Equal("applied comment 1; conflict rename 1; row conflict rename at 2020: value_differs", ToolReply.Replayed(refused));
        var notice = (string?)ToolReply.Field(refused, "notice");
        Assert.NotNull(notice);
        Assert.StartsWith("The journal did not take the lines holding what this pass displaced (", notice, StringComparison.Ordinal);
        Assert.EndsWith(
            "), so the pass was rolled back: nothing was written, and the counts say what it came to. A replay_markup once the journal takes lines does it from the start.",
            notice,
            StringComparison.Ordinal);
        Assert.StartsWith("Nothing was written:", (string)ToolReply.Field(refused, "note")!, StringComparison.Ordinal);
        Assert.Equal("from_elsewhere", await bench.PrimaryNameAsync(Sh2Image.LeafOne));
        Assert.True(string.IsNullOrEmpty((await bench.WithClientAsync(c => c.GetCommentsAsync(Sh2Image.LeafTwo, Ct))).Pre));
        Assert.Equal(false, ToolReply.Field(Assert.Single((IEnumerable<object>)ProgramTools.ListPrograms(bench.Sessions)), "unsaved_changes"));

        var whole = await bench.ReplayAsync(dryRun: false);
        Assert.Equal("applied comment 1; conflict rename 1; row conflict rename at 2020: value_differs", ToolReply.Replayed(whole));
        Assert.Null(ToolReply.Field(whole, "notice"));
        AssertAccountedFor(whole);
        Assert.Equal("from_journal", await bench.PrimaryNameAsync(Sh2Image.LeafOne));
    }

    // A function made inside another takes code out of it, and a line says from which: with that line refused the other has its
    // code again (D282).
    [Fact]
    public async Task A_function_carved_out_of_another_goes_back_into_it_when_the_journal_refuses_the_line()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, "00002022", "carved", Ct);
        await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
        await bench.RebuildAsync();
        var whole = (await bench.WithClientAsync(c => c.GetFunctionAtAsync(Sh2Image.LeafOne, ct: Ct))).Size;

        var refused = await ReplayOnReadOnlyJournalAsync(bench);

        Assert.Equal((false, 1), ((bool)ToolReply.Field(refused, "completed")!, Count(refused, "applied", "define_function")));
        Assert.Equal(whole, (await bench.WithClientAsync(c => c.GetFunctionAtAsync(Sh2Image.LeafOne, ct: Ct))).Size);
        Assert.DoesNotContain(await bench.WithClientAsync(c => c.ListFunctionsAsync(ct: Ct)), f => f.EntryPoint == "00002022");

        await bench.ReplayAsync(dryRun: false);
        Assert.Equal("carved", await bench.PrimaryNameAsync("00002022"));
        var line = Assert.Single(await bench.Journal.ReadAsync(bench.Sha, Ct), line => line.Actor == MarkupEntry.ReplayActor);
        Assert.Equal((MarkupEntry.DefineFunctionKind, Sh2Image.LeafOne, "carved"), (line.Kind, line.Old, line.New));
    }

    // Where a function already stands, the line only renames it, and the line of what it displaced holds the name it had.
    [Fact]
    public async Task A_function_line_that_renames_the_function_standing_there_leaves_its_name_when_the_journal_refuses_the_line()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, "00002022", "carved", Ct);
        await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
        await bench.RebuildAsync();
        await bench.WithClientAsync(c => c.DefineFunctionAsync("00002022", "from_elsewhere", Ct));

        var refused = await ReplayOnReadOnlyJournalAsync(bench);

        Assert.Equal((false, 1), ((bool)ToolReply.Field(refused, "completed")!, Count(refused, "conflict", "define_function")));
        Assert.Equal("from_elsewhere", await bench.PrimaryNameAsync("00002022"));

        await bench.ReplayAsync(dryRun: false);
        Assert.Equal("carved", await bench.PrimaryNameAsync("00002022"));
        var line = Assert.Single(await bench.Journal.ReadAsync(bench.Sha, Ct), line => line.Actor == MarkupEntry.ReplayActor);
        Assert.Equal((MarkupEntry.DefineFunctionKind, "from_elsewhere", "carved"), (line.Kind, line.Old, line.New));
    }

    // A read-only file refuses the pass's own line as well, so only a journal that refuses one line of what the pass displaced
    // shows that the pass leaves no line at all, the other of what it displaced among them, and what an open makes of that.
    [Fact]
    public async Task A_replay_rolled_back_for_one_refused_line_leaves_none_and_an_open_still_counts_the_edits()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await AnnotationTools.Rename(bench.Sessions, bench.Journal, bench.ProgramId, "0x" + Sh2Image.LeafOne, "from_journal", Ct);
        await AnnotationTools.Comment(bench.Sessions, bench.Journal, bench.ProgramId, Sh2Image.LeafTwo, "after the rename", "Pre", Ct);
        await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
        await bench.RebuildAsync();
        await bench.WithClientAsync(c => c.RenameSymbolAtAsync(Sh2Image.LeafOne, "from_elsewhere", Ct));
        await bench.WithClientAsync(c => c.SetCommentAsync(Sh2Image.LeafTwo, CommentType.Pre, "words from elsewhere", Ct));
        var lines = (await bench.Journal.ReadAsync(bench.Sha, Ct)).Count;

        bench.Journal.RefuseLine = line => line is { Actor: MarkupEntry.ReplayActor, Kind: MarkupEntry.CommentKind } ? new IOException("refused by the test") : null;
        var refused = await bench.ReplayAsync(dryRun: false);
        bench.Journal.RefuseLine = null;

        Assert.Equal((2, 0), (Total(refused, "conflict"), Total(refused, "applied")));
        var notice = (string?)ToolReply.Field(refused, "notice");
        Assert.NotNull(notice);
        Assert.Contains("(refused by the test), so the pass was rolled back", notice, StringComparison.Ordinal);
        Assert.DoesNotContain("this pass's replay line", notice, StringComparison.Ordinal);
        var history = await bench.Journal.ReadAsync(bench.Sha, Ct);
        Assert.Equal(lines, history.Count);
        Assert.Equal("from_elsewhere", await bench.PrimaryNameAsync(Sh2Image.LeafOne));
        // What an open says from that: both edits are missing, and a pass that is kept puts them back.
        Assert.Equal(2, MarkupSummary.Of(history).BeforeLastImport);

        var whole = await bench.ReplayAsync(dryRun: false);
        Assert.Equal(2, Total(whole, "conflict"));
        history = await bench.Journal.ReadAsync(bench.Sha, Ct);
        Assert.Equal(0, MarkupSummary.Of(history).BeforeLastImport);
        Assert.Equal(
            ["from_elsewhere", "words from elsewhere"],
            history.Where(line => line.Actor == MarkupEntry.ReplayActor).Select(line => line.Old));
    }

    // A dry run writes a line of each kind to the engine, on a program opened for reading too, and its roll back is what keeps
    // the program as it was, by what the reads give and by what the program says of unsaved changes (D281).
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_dry_replay_leaves_the_program_and_what_it_says_of_unsaved_changes_as_they_were(bool writable)
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        var (sessions, journal, id) = (bench.Sessions, bench.Journal, bench.ProgramId);
        await AnnotationTools.DefineFunction(sessions, journal, id, Sh2Image.Island, ct: Ct);
        await AnnotationTools.DefineStruct(sessions, journal, id, "Rec", [new(0, "int", "a"), new(4, "int", "b")], ct: Ct);
        await AnnotationTools.SetType(sessions, journal, id, Sh2Image.MarkerOne, "Rec", Ct);
        await AnnotationTools.Rename(sessions, journal, id, "0x" + Sh2Image.LeafOne, "leaf_one", Ct);
        await AnnotationTools.Comment(sessions, journal, id, Sh2Image.LeafOne, "why", "Pre", Ct);
        await AnnotationTools.Bookmark(sessions, journal, id, Sh2Image.LeafTwo, "a note", "cat", Ct);
        await bench.RebuildAsync();
        if (!writable)
        {
            await bench.Sessions.CloseAsync(bench.ProgramId, force: true, Ct);
            await bench.OpenAsync(writable: false);
        }
        async Task<string> PictureAsync() => await bench.WithClientAsync(async c => string.Join('\n',
            string.Join(',', (await c.ListFunctionsAsync(ct: Ct)).Select(f => $"{f.EntryPoint} {f.Name}")),
            string.Join(',', (await c.ListDataItemsAsync("0x2000", "0x20ff", ct: Ct)).Items.Select(d => $"{d.Address} {d.DataType} {d.Length}")),
            string.Join(',', (await c.ListDataTypesAsync("Rec", Ct)).Select(t => t.Path)),
            string.Join(',', (await c.ListAllCommentsAsync(Ct)).Select(x => $"{x.Address} {x.Comments.Pre}")),
            string.Join(',', (await c.GetBookmarksAsync(Sh2Image.LeafTwo, Ct)).Select(m => m.Comment))));
        async Task<(string, object?, string)> StateAsync() => (
            await PictureAsync(),
            ToolReply.Field(Assert.Single((IEnumerable<object>)ProgramTools.ListPrograms(bench.Sessions)), "unsaved_changes"),
            (await bench.RunScriptDirectlyAsync("SaysChanged", "println(\"changed \" + currentProgram.isChanged());")).Trim()[^5..]);
        var before = await StateAsync();
        Assert.Equal(false, before.Item2);

        var dry = await bench.ReplayAsync(dryRun: true);

        Assert.Equal("applied bookmark 1, comment 1, define_function 1, define_struct 1, rename 1, set_type 1", ToolReply.Replayed(dry));
        Assert.Equal(before, await StateAsync());
    }

    [Fact]
    public async Task A_rename_to_the_name_a_symbol_already_has_makes_it_the_callers()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await bench.RunScriptDirectlyAsync(
            "SeenByAnalysis", """currentProgram.getSymbolTable().createLabel(toAddr(0x2048), "seen", SourceType.ANALYSIS);""");
        Assert.Equal("ANALYSIS", Assert.Single(await bench.WithClientAsync(c => c.GetSymbolsAtAsync("0x2048", Ct))).Source);

        await bench.WithClientAsync(c => c.RenameSymbolAtAsync("0x2048", "seen", Ct));

        Assert.Equal("USER_DEFINED", Assert.Single(await bench.WithClientAsync(c => c.GetSymbolsAtAsync("0x2048", Ct))).Source);
    }

    [Fact]
    public async Task A_name_analysis_also_gave_is_existing_and_becomes_the_callers()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await bench.RunScriptDirectlyAsync(
            "SeenByAnalysis", """currentProgram.getSymbolTable().createLabel(toAddr(0x2048), "seen", SourceType.ANALYSIS);""");
        await bench.Journal.AppendRenameAsync(bench.Sha, "2048", null, "seen");

        var dry = await bench.ReplayAsync(dryRun: true);
        Assert.Equal(1, Count(dry, "existing", "rename"));
        Assert.Equal("ANALYSIS", Assert.Single(await bench.WithClientAsync(c => c.GetSymbolsAtAsync("0x2048", Ct))).Source);

        var applied = await bench.ReplayAsync(dryRun: false);
        Assert.Equal(1, Count(applied, "existing", "rename"));
        Assert.Equal("USER_DEFINED", Assert.Single(await bench.WithClientAsync(c => c.GetSymbolsAtAsync("0x2048", Ct))).Source);
    }

    [Fact]
    public async Task A_name_with_no_symbol_left_to_take_it_becomes_a_label_and_says_if_a_function_stood_there()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await bench.Journal.AppendRenameAsync(bench.Sha, "2044", "FUN_00002044", "was_a_function");
        await bench.Journal.AppendRenameAsync(bench.Sha, "2048", null, "was_a_label");

        var dry = await bench.ReplayAsync(dryRun: true);
        Assert.Empty(await bench.WithClientAsync(c => c.GetSymbolsAtAsync("0x2044", Ct)));

        var applied = await bench.ReplayAsync(dryRun: false);

        Assert.Equal(2, Count(applied, "applied", "rename"));
        Assert.Equal(
            [("no_symbol", true), ("no_symbol", null)],
            Rows(applied).Select(r => (r.Reason!, r.FunctionMissing)));
        Assert.Equal(Rows(dry).Select(r => r.FunctionMissing), Rows(applied).Select(r => r.FunctionMissing));
        Assert.Equal("was_a_function", await bench.PrimaryNameAsync("0x2044"));
        Assert.Equal("USER_DEFINED", Assert.Single(await bench.WithClientAsync(c => c.GetSymbolsAtAsync("0x2044", Ct))).Source);
    }

    // A dry run that counted the function's line without making it found no symbol for the name behind it: a row said that the
    // name would become a label, where the wet pass finds the function and names it (D279).
    [Fact]
    public async Task A_name_on_a_function_the_same_pass_makes_has_no_row_dry_as_wet()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, Sh2Image.Island, ct: Ct);
        await AnnotationTools.Rename(bench.Sessions, bench.Journal, bench.ProgramId, "0x" + Sh2Image.Island, "island", Ct);
        await bench.RebuildAsync();

        var dry = await bench.ReplayAsync(dryRun: true);
        var wet = await bench.ReplayAsync(dryRun: false);

        const string Both = "applied define_function 1, rename 1";
        Assert.Equal((Both, Both), (ToolReply.Replayed(dry), ToolReply.Replayed(wet)));
        Assert.Equal("island", await bench.PrimaryNameAsync(Sh2Image.Island));
    }

    // Each kind's value reached a save, and a later one no save reached is the journal's last word there: the pass writes it over
    // the saved one, and counted it applied with no row, dry and wet (D277). The comment on a bare place replaces nothing.
    [Fact]
    public async Task An_applied_line_that_replaces_a_saved_value_names_it_dry_as_wet()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        async Task MarkAsync(string name, string words, string plate, string note, string type)
        {
            var (sessions, journal, id) = (bench.Sessions, bench.Journal, bench.ProgramId);
            await AnnotationTools.Rename(sessions, journal, id, "0x" + Sh2Image.LeafOne, name, Ct);
            await AnnotationTools.Comment(sessions, journal, id, Sh2Image.LeafOne, words, "Pre", Ct);
            await AnnotationTools.Comment(sessions, journal, id, Sh2Image.LeafTwo, plate, "Plate", Ct);
            await AnnotationTools.Bookmark(sessions, journal, id, Sh2Image.LeafTwo, note, "cat", Ct);
            await AnnotationTools.SetType(sessions, journal, id, Sh2Image.MarkerOne, type, Ct);
        }
        await MarkAsync("saved_name", "saved words", "saved plate", "saved note", "dword");
        await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
        await MarkAsync("later_name", "later words", "", "later note", "float");
        await AnnotationTools.Comment(bench.Sessions, bench.Journal, bench.ProgramId, "0x2008", "nothing stood here", ct: Ct);
        await bench.Sessions.CloseAsync(bench.ProgramId, force: true, Ct);
        await bench.OpenAsync();

        var dry = await bench.ReplayAsync(dryRun: true);
        var wet = await bench.ReplayAsync(dryRun: false);

        (string, string?, string?, string?, string?)[] replaced =
        [
            ("set_type", "2050", null, "dword", "float"),
            ("rename", "2020", null, "saved_name", "later_name"),
            ("comment", "2020", "Pre", "saved words", "later words"),
            ("comment", "2030", "Plate", "saved plate", ""),
            ("bookmark", "2030", null, "saved note", "later note"),
        ];
        foreach (var report in new[] { dry, wet })
        {
            Assert.Equal(replaced, Rows(report).Select(row => (row.Kind, row.Address, row.Slot, row.Current, row.Wanted)));
            Assert.All(Rows(report), row => Assert.Equal(("applied", "value_replaced", null), (row.Outcome, row.Reason, row.Kept)));
            Assert.Equal(6, Total(report, "applied"));
        }
        Assert.Empty(Rows(await bench.ReplayAsync(dryRun: true)));
    }

    // The int was laid with the array lost, so both lines stand in a journal with no type line, and on a rebuilt project the
    // int takes the array this pass laid: no value that stood, and a dry run, which lays nothing, could not name it (D277).
    [Fact]
    public async Task A_type_that_takes_what_the_same_pass_laid_replaces_no_standing_value()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await AnnotationTools.SetType(bench.Sessions, bench.Journal, bench.ProgramId, Sh2Image.MarkerOne, "int[2]", Ct);
        await bench.Sessions.CloseAsync(bench.ProgramId, force: true, Ct);
        await bench.OpenAsync();
        await AnnotationTools.SetType(bench.Sessions, bench.Journal, bench.ProgramId, "0x2054", "int", Ct);
        await bench.RebuildAsync();

        var dry = await bench.ReplayAsync(dryRun: true);
        var wet = await bench.ReplayAsync(dryRun: false);

        Assert.Equal(("applied set_type 2", "applied set_type 2"), (ToolReply.Replayed(dry), ToolReply.Replayed(wet)));
        Assert.Equal("int", (await bench.WithClientAsync(c => c.GetDataAtAsync("0x2054", Ct))).DataType);
        Assert.Equal("existing set_type 2", ToolReply.Replayed(await bench.ReplayAsync(dryRun: true)));
    }

    // Names replay before comments, so the row of the name the pass replaces would stand above the conflict. The label's row is
    // an applied line's too, which asks for something, and stays where the pass counted it (D277).
    [Fact]
    public async Task Rows_that_are_not_clean_come_first_and_the_note_counts_what_is_replaced()
    {
        const string Counted = " 1 applied lines replace a value that stands: each has a row of reason value_replaced, with that value in current.";
        await using var bench = new Bench();
        await bench.OpenAsync();
        await AnnotationTools.Rename(bench.Sessions, bench.Journal, bench.ProgramId, "0x" + Sh2Image.LeafOne, "saved_name", Ct);
        await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
        await AnnotationTools.Rename(bench.Sessions, bench.Journal, bench.ProgramId, "0x" + Sh2Image.LeafOne, "later_name", Ct);
        await bench.Journal.AppendRenameAsync(bench.Sha, "2048", null, "a_label");
        await AnnotationTools.Comment(bench.Sessions, bench.Journal, bench.ProgramId, Sh2Image.LeafTwo, "from the journal", "Pre", Ct);
        await bench.Sessions.CloseAsync(bench.ProgramId, force: true, Ct);
        await bench.OpenAsync();
        await bench.WithClientAsync(c => c.SetCommentAsync(Sh2Image.LeafTwo, CommentType.Pre, "from elsewhere", Ct));

        var dry = await bench.ReplayAsync(dryRun: true);
        var wet = await bench.ReplayAsync(dryRun: false);

        foreach (var report in new[] { dry, wet })
        {
            Assert.Equal(
                "applied rename 2; conflict comment 1; row applied rename at 2048: no_symbol; row conflict comment at 2030: value_differs; "
                + "row applied rename at 2020: value_replaced",
                ToolReply.Replayed(report));
            Assert.Contains(Counted, (string)ToolReply.Field(report, "note")!, StringComparison.Ordinal);
        }
        Assert.DoesNotContain("value_replaced", (string)ToolReply.Field(await bench.ReplayAsync(dryRun: true), "note")!, StringComparison.Ordinal);
    }

    // Each page is a pass of its own, so the offset a pass that wrote gives leads to a page with none of its rows: a dry run's
    // pages hold them, and once it has written, the journal's lines there hold the values.
    [Fact]
    public async Task What_a_wet_pass_replaced_past_its_first_page_is_on_no_later_page_and_on_the_journals_own_lines()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        string[] places = [Sh2Image.LeafOne, Sh2Image.LeafTwo];
        async Task CommentEachAsync(string words)
        {
            foreach (var at in places)
            {
                await AnnotationTools.Comment(bench.Sessions, bench.Journal, bench.ProgramId, at, $"{words} at {at}", "Pre", Ct);
            }
        }
        await CommentEachAsync("saved");
        await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
        await CommentEachAsync("later");
        await bench.Sessions.CloseAsync(bench.ProgramId, force: true, Ct);
        await bench.OpenAsync();

        var dry = await bench.ReplayAsync(dryRun: true, limit: 1);
        var dryNext = await bench.ReplayAsync(dryRun: true, offset: 1, limit: 1);
        var wet = await bench.ReplayAsync(dryRun: false, limit: 1);
        var wetNext = await bench.ReplayAsync(dryRun: false, offset: 1, limit: 1);

        Assert.Equal(places.Select(at => $"saved at {at}"), Rows(dry).Concat(Rows(dryNext)).Select(row => row.Current));
        Assert.Equal(("value_replaced", $"saved at {places[0]}"), (Assert.Single(Rows(wet)).Reason, Rows(wet)[0].Current));
        Assert.Equal(1, ((Page<ReplayRow>)ToolReply.Field(wet, "rows")!).NextOffset);
        Assert.Equal("existing comment 2", ToolReply.Replayed(wetNext));
        var history = (Page<MarkupEntry>)await AnnotationTools.MarkupHistory(bench.Sessions, bench.Journal, bench.ProgramId, kinds: ["comment"], ct: Ct);
        Assert.All(places, at => Assert.Contains(
            history.Items, line => (line.Address, line.Old, line.New) == (AddressForm.Normalize(at), $"saved at {at}", $"later at {at}")));
    }

    // The engine's words for what a type takes name eight items and count the rest, and a row made of them left the ninth saved
    // value untold (D277). With no type line in the journal the array's line has taken the places it covers, and what stands there
    // is no line's: a conflict. With one, each line is a step of its own and explains what it laid.
    [Theory]
    [InlineData(false, "conflict", "data_in_range")]
    [InlineData(true, "applied", "value_replaced")]
    public async Task A_type_over_more_than_eight_saved_values_names_each(bool withATypeLine, string outcome, string reason)
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        var (sessions, journal, id) = (bench.Sessions, bench.Journal, bench.ProgramId);
        if (withATypeLine)
        {
            await AnnotationTools.DefineStruct(sessions, journal, id, "Rec", [new(0, "int", "a")], ct: Ct);
        }
        var places = Enumerable.Range(0, 12).Select(i => (0x2080 + (2 * i)).ToString("x", System.Globalization.CultureInfo.InvariantCulture)).ToList();
        foreach (var at in places)
        {
            await AnnotationTools.SetType(sessions, journal, id, "0x" + at, "short", Ct);
        }
        await AnnotationTools.SaveProgram(sessions, journal, id, Ct);
        await AnnotationTools.SetType(sessions, journal, id, "0x2080", "int[6]", Ct);
        await sessions.CloseAsync(id, force: true, Ct);
        await bench.OpenAsync();

        var dry = await bench.ReplayAsync(dryRun: true);
        var wet = await bench.ReplayAsync(dryRun: false);

        var each = string.Join(", ", places.Select(at => at == "2080" ? "short" : $"short at {at}"));
        Assert.All([dry, wet], report =>
        {
            var row = Assert.Single(Rows(report));
            Assert.Equal((outcome, reason, each, "int[6]"), (row.Outcome, row.Reason, row.Current, row.Wanted));
        });
    }

    [Fact]
    public async Task A_function_Ghidra_named_with_its_space_in_the_name_comes_back_under_its_own_name()
    {
        var image = new byte[0x200];
        Array.Fill(image, (byte)0xFF);
        byte[] ret = [0x08, 0x95];
        ret.CopyTo(image, 0);
        ret.CopyTo(image, 0x40);
        await using var bench = new Bench(image, "avr8:LE:16:default", "code:0000");
        await bench.OpenAsync();
        await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, "code:0020", ct: Ct);
        await bench.RebuildAsync();

        var dry = await bench.ReplayAsync(dryRun: true);
        Assert.Equal(1, Count(dry, "applied", "define_function"));

        var real = await bench.ReplayAsync(dryRun: false);
        Assert.Equal(1, Count(real, "applied", "define_function"));
        Assert.Equal(0, Total(real, "failed"));
        Assert.Equal("FUN_code_0020", await bench.PrimaryNameAsync("code:0020"));
    }

    [Fact]
    public async Task An_edit_under_another_base_or_off_the_map_is_reported_and_not_placed()
    {
        await using var bench = new Bench();
        var earlier = new[]
        {
            """{"v":2,"ts":"t","kind":"import","actor":"agent","base":"9000"}""",
            """{"v":2,"ts":"t","kind":"rename","actor":"agent","address":"2020","old":null,"new":"under_another_base"}""",
        };
        Directory.CreateDirectory(Path.GetDirectoryName(bench.Journal.PathFor(bench.Sha))!);
        await File.WriteAllLinesAsync(bench.Journal.PathFor(bench.Sha), earlier, Ct);
        await bench.OpenAsync();
        await bench.Journal.AppendRenameAsync(bench.Sha, "0x100000", null, "off_the_map");

        var report = await bench.ReplayAsync(dryRun: false);

        Assert.Equal(1, Count(report, "failed", "rename"));
        Assert.Equal(1, Count(report, "unmapped", "rename"));
        Assert.Equal("other_base", Rows(report).Single(r => r.Outcome == "failed").Reason);
        Assert.NotEqual("under_another_base", await bench.PrimaryNameAsync(Sh2Image.LeafOne));
        AssertAccountedFor(report);
    }

    [Fact]
    public async Task A_type_on_code_is_a_conflict_that_says_the_code_goes()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await bench.Journal.AppendSetTypeAsync(bench.Sha, Sh2Image.LeafOne, "/dword", "none", null, "dword", 4);

        var dry = await bench.ReplayAsync(dryRun: true);
        var row = Assert.Single(Rows(dry));
        Assert.Equal(("instruction_in_range", "journal"), (row.Reason, row.Kept));
        Assert.Contains("clears the code", row.Detail, StringComparison.Ordinal);

        var kept = await bench.ReplayAsync(dryRun: false, onConflict: "keep_program");
        Assert.Equal(1, Count(kept, "conflict", "set_type"));
        Assert.Single(await bench.WithClientAsync(c => c.GetInstructionsAsync(Sh2Image.LeafOne, 1, Ct)));
    }

    [Fact]
    public async Task A_type_reaching_code_past_its_first_byte_is_the_same_conflict_and_names_the_code()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await bench.Journal.AppendSetTypeAsync(bench.Sha, "0000201e", "/dword", "none", null, "dword", 4);
        Task<string> FirstInstructionFromLeafOneAsync() =>
            bench.WithClientAsync(async c => (await c.GetInstructionsAsync(Sh2Image.LeafOne, 1, Ct)).Single().Address);

        var dry = await bench.ReplayAsync(dryRun: true);
        var row = Assert.Single(Rows(dry));
        Assert.Equal(("conflict", "instruction_in_range", "journal"), (row.Outcome, row.Reason, row.Kept));
        Assert.Contains(Sh2Image.LeafOne, row.Detail, StringComparison.Ordinal);

        var kept = await bench.ReplayAsync(dryRun: false, onConflict: "keep_program");
        Assert.Equal(1, Count(kept, "conflict", "set_type"));
        Assert.Equal(Sh2Image.LeafOne, await FirstInstructionFromLeafOneAsync());

        var journalKept = await bench.ReplayAsync(dryRun: false);
        Assert.Equal(1, Count(journalKept, "conflict", "set_type"));
        Assert.NotEqual(Sh2Image.LeafOne, await FirstInstructionFromLeafOneAsync());
    }

    // The word the code loads its call target from is typed by analysis at every import, so only the clear's own line
    // takes it away again: set_type to undefined, holding the type it took, which makes finding that type no conflict.
    [Fact]
    public async Task An_item_clear_data_took_is_cleared_again_on_a_rebuilt_project()
    {
        const string Pool = "00002014";
        await using var bench = new Bench();
        await bench.OpenAsync();
        Assert.True((await bench.WithClientAsync(c => c.GetDataAtAsync(Pool, Ct))).Defined);
        await AnnotationTools.ClearData(bench.Sessions, bench.Journal, bench.ProgramId, Pool, ct: Ct);

        await bench.RebuildAsync();
        Assert.True((await bench.WithClientAsync(c => c.GetDataAtAsync(Pool, Ct))).Defined);
        var report = await bench.ReplayAsync(dryRun: false, onConflict: "keep_program");

        Assert.Equal("applied set_type 1; row applied set_type at 2014: value_replaced", ToolReply.Replayed(report));
        var row = Assert.Single(Rows(report));
        Assert.Equal(("pointer", "undefined"), (row.Current, row.Wanted));
        Assert.False((await bench.WithClientAsync(c => c.GetDataAtAsync(Pool, Ct))).Defined);
    }

    // Bytes that hold nothing are what a clear's line wants, on the project it was written on and on one a replay
    // has cleared: a pass that counted the line applied would write it again each time, and leave unsaved edits behind
    // a pass that changed nothing.
    [Fact]
    public async Task A_clear_already_in_the_program_is_existing_and_a_second_replay_writes_nothing()
    {
        const string Pool = "00002014";
        await using var bench = new Bench();
        await bench.OpenAsync();
        await AnnotationTools.ClearData(bench.Sessions, bench.Journal, bench.ProgramId, Pool, ct: Ct);

        var onItsOwnProject = await bench.ReplayAsync(dryRun: true);

        Assert.Empty(Rows(onItsOwnProject));
        Assert.Equal((0, 1), (Total(onItsOwnProject, "applied"), Count(onItsOwnProject, "existing", "set_type")));

        await bench.RebuildAsync();
        var first = await bench.ReplayAsync(dryRun: false);
        await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
        var second = await bench.ReplayAsync(dryRun: false);

        Assert.Equal(1, Count(first, "applied", "set_type"));
        Assert.Empty(Rows(second));
        Assert.Equal((0, 1), (Total(second, "applied"), Count(second, "existing", "set_type")));
        using var lease = await bench.Sessions.LeaseAsync(bench.ProgramId, Ct);
        Assert.False(lease.Session.IsDirty);
    }

    // Analysis decodes the code again at every import, so the instruction a clear took is the journal's own past where it
    // starts at the line's address, under either answer to a conflict, as the type a clear took is; and where a type line
    // makes each set_type line a step, the place reads as code, which the step clears again.
    [Theory]
    [InlineData("keep_journal", false)]
    [InlineData("keep_program", false)]
    [InlineData("keep_program", true)]
    public async Task An_instruction_clear_data_took_is_cleared_again_on_a_rebuilt_project_with_no_conflict(string onConflict, bool typeLine)
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await AnnotationTools.ClearData(bench.Sessions, bench.Journal, bench.ProgramId, Sh2Image.LeafOne, includeInstructions: true, ct: Ct);
        if (typeLine)
        {
            await AnnotationTools.DefineStruct(bench.Sessions, bench.Journal, bench.ProgramId, "Rec", [new(0, "int", "a")], ct: Ct);
        }
        Task<string?> UnitAsync() => bench.WithClientAsync(async c => (await c.DescribeAddressAsync(Sh2Image.LeafOne, Ct)).CodeUnit);
        Assert.Equal("undefined", await UnitAsync());

        await bench.RebuildAsync();
        Assert.Equal("instruction", await UnitAsync());
        var dry = await bench.ReplayAsync(dryRun: true, onConflict);
        var real = await bench.ReplayAsync(dryRun: false, onConflict);
        var second = await bench.ReplayAsync(dryRun: true, onConflict);

        Assert.Empty(Rows(dry));
        Assert.Empty(Rows(real));
        Assert.Equal((1, 1), (Count(dry, "applied", "set_type"), Count(real, "applied", "set_type")));
        Assert.Equal("undefined", await UnitAsync());
        Assert.Equal((0, 1), (Total(second, "applied"), Count(second, "existing", "set_type")));
    }

    // To clear data and define a function in its room is what define_function tells a caller to do. The replay made the function
    // and then cleared its first instruction for the clear above it, on the program the session had left as on one built again.
    [Theory]
    [InlineData("carried", false, "keep_journal")]
    [InlineData("carried", false, "keep_program")]
    [InlineData("carried", true, "keep_journal")]
    [InlineData("rebuilt", false, "keep_journal")]
    [InlineData("rebuilt", true, "keep_program")]
    [InlineData("the function lost", false, "keep_journal")]
    public async Task A_clear_is_done_where_a_function_made_since_has_its_code(string program, bool byAType, string onConflict)
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await AnnotationTools.SetType(bench.Sessions, bench.Journal, bench.ProgramId, Sh2Image.Island, "int", Ct);
        await (byAType
            ? AnnotationTools.SetType(bench.Sessions, bench.Journal, bench.ProgramId, Sh2Image.Island, "undefined", Ct)
            : (Task)AnnotationTools.ClearData(bench.Sessions, bench.Journal, bench.ProgramId, Sh2Image.Island, ct: Ct));
        var lost = program == "the function lost";
        if (lost)
        {
            await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
        }
        await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, Sh2Image.Island, ct: Ct);
        var live = await CodeOfAsync(bench, Sh2Image.Island);
        Assert.Equal("00002040-00002045: 00002040 mov; 00002042 rts; 00002044 _nop", live);
        if (lost)
        {
            await bench.Sessions.CloseAsync(bench.ProgramId, force: true, Ct);
            await bench.OpenAsync();
        }
        else
        {
            await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
        }
        if (program == "rebuilt")
        {
            await bench.RebuildAsync();
        }

        var dry = await bench.ReplayAsync(dryRun: true, onConflict);
        var wet = await bench.ReplayAsync(dryRun: false, onConflict);
        var second = await bench.ReplayAsync(dryRun: true, onConflict);

        var stands = program == "carried";
        var expected = stands ? "existing define_function 1, set_type 1" : "applied define_function 1; existing set_type 1";
        Assert.Equal((expected, expected), (ToolReply.Replayed(dry), ToolReply.Replayed(wet)));
        Assert.Equal(live, await CodeOfAsync(bench, Sh2Image.Island));
        Assert.Equal("existing define_function 1, set_type 1", ToolReply.Replayed(second));
        using var lease = await bench.Sessions.LeaseAsync(bench.ProgramId, Ct);
        Assert.Equal(!stands, lease.Session.IsDirty);
    }

    // A save held the data, so the function was refused for what the clear behind it took, and the pass after that one made it. By a
    // clear and by the type undefined, and where the data starts ahead of the function and reaches into it (D287).
    [Theory]
    [InlineData("2040", false, "keep_journal")]
    [InlineData("2040", true, "keep_program")]
    [InlineData("203e", false, "keep_journal")]
    public async Task A_function_made_where_a_clear_had_made_room_comes_back_in_one_pass(string typed, bool byAType, string onConflict)
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        var live = await TypeSaveClearDefineAndLoseAsync(bench, typed, "int", byAType);

        await AssertComesBackBehindTheClearAsync(bench, typed, live, onConflict);
    }

    // Nothing refused this one: decoding stopped at the data, or at the branch whose slot holds it, and the function was made of
    // what came before, applied with no row. Every later pass found both lines existing (D287).
    [Theory]
    [InlineData("2042")]
    [InlineData("2044")]
    public async Task A_function_whose_body_a_clear_had_opened_comes_back_whole(string typed)
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        var live = await TypeSaveClearDefineAndLoseAsync(bench, typed, "short", byAType: false);

        await AssertComesBackBehindTheClearAsync(bench, typed, live, "keep_journal");
    }

    private static async Task<string> TypeSaveClearDefineAndLoseAsync(Bench bench, string typed, string type, bool byAType)
    {
        var (sessions, journal, id) = (bench.Sessions, bench.Journal, bench.ProgramId);
        await AnnotationTools.SetType(sessions, journal, id, typed, type, Ct);
        await AnnotationTools.SaveProgram(sessions, journal, id, Ct);
        await (byAType ? AnnotationTools.SetType(sessions, journal, id, typed, "undefined", Ct) : (Task)AnnotationTools.ClearData(sessions, journal, id, typed, ct: Ct));
        await AnnotationTools.DefineFunction(sessions, journal, id, Sh2Image.Island, ct: Ct);
        var live = await CodeOfAsync(bench, Sh2Image.Island);
        Assert.Equal("00002040-00002045: 00002040 mov; 00002042 rts; 00002044 _nop", live);
        await sessions.CloseAsync(id, force: true, Ct);
        await bench.OpenAsync();
        return live;
    }

    private static async Task AssertComesBackBehindTheClearAsync(Bench bench, string typed, string live, string onConflict)
    {
        var plays = await PlaysAsync(bench);
        var dry = await bench.ReplayAsync(dryRun: true, onConflict);
        var wet = await bench.ReplayAsync(dryRun: false, onConflict);

        var expected = $"applied define_function 1, set_type 1; row applied set_type at {typed}: value_replaced";
        Assert.Equal((expected, expected), (ToolReply.Replayed(dry), ToolReply.Replayed(wet)));
        Assert.Equal(live, await CodeOfAsync(bench, Sh2Image.Island));
        Assert.Equal("existing define_function 1, set_type 1", ToolReply.Replayed(await bench.ReplayAsync(dryRun: false, onConflict)));
        Assert.Equal(2, plays);
    }

    // How many plays a dry pass takes.
    private static async Task<int> PlaysAsync(Bench bench, bool keepJournal = true)
    {
        using var lease = await bench.Sessions.LeaseAsync(bench.ProgramId, Ct);
        var entries = await MarkupReplay.ResolvedAsync(lease.Session, await bench.Journal.ReadAsync(bench.Sha, Ct), Ct);
        return (await MarkupReplay.RunAsync(lease.Session, bench.Journal, MarkupFold.Of(entries), dryRun: true, keepJournal, Ct, Ct)).Plays;
    }

    // The control: a script's data in a function's way, which the one type above the function's line does not name. The line is asked
    // for once and refused as before.
    [Fact]
    public async Task A_function_refused_for_data_no_line_above_it_takes_stays_failed_with_its_row()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await AnnotationTools.SetType(bench.Sessions, bench.Journal, bench.ProgramId, Sh2Image.MarkerOne, "dword", Ct);
        await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, Sh2Image.Island, ct: Ct);
        await bench.RebuildAsync();
        await bench.WithClientAsync(c => c.ApplyDataTypeAsync(Sh2Image.Island, "int", Ct));

        Assert.Equal(1, await PlaysAsync(bench));
        Assert.Equal(
            "applied set_type 1; failed define_function 1; row failed define_function at 2040: defined_data",
            ToolReply.Replayed(await bench.ReplayAsync(dryRun: false)));
    }

    // The clear that would make room is a conflict kept for the program, as the data is no line's, so the function stays refused.
    [Fact]
    public async Task A_function_behind_a_clear_kept_back_for_the_program_stays_failed_with_its_row()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await AnnotationTools.SetType(bench.Sessions, bench.Journal, bench.ProgramId, Sh2Image.Island, "short", Ct);
        await AnnotationTools.ClearData(bench.Sessions, bench.Journal, bench.ProgramId, Sh2Image.Island, ct: Ct);
        await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, Sh2Image.Island, ct: Ct);
        await bench.RebuildAsync();
        await bench.WithClientAsync(c => c.ApplyDataTypeAsync(Sh2Image.Island, "int", Ct));

        var wet = await bench.ReplayAsync(dryRun: false, "keep_program");

        Assert.Equal(
            "conflict set_type 1; failed define_function 1; row conflict set_type at 2040: value_differs; row failed define_function at 2040: defined_data",
            ToolReply.Replayed(wet));
        Assert.Equal("int", (await bench.WithClientAsync(c => c.GetDataAtAsync(Sh2Image.Island, Ct))).DataType);
    }

    // The control: the type was laid over the function's code live, and is laid so again.
    [Fact]
    public async Task A_function_made_before_a_type_is_still_made_before_it()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, Sh2Image.Island, ct: Ct);
        await AnnotationTools.SetType(bench.Sessions, bench.Journal, bench.ProgramId, "2042", "short", Ct);
        var live = await CodeOfAsync(bench, Sh2Image.Island);
        await bench.RebuildAsync();

        Assert.Equal(1, await PlaysAsync(bench));
        var wet = await bench.ReplayAsync(dryRun: false);

        Assert.Equal("applied define_function 1; conflict set_type 1; row conflict set_type at 2042: instruction_in_range", ToolReply.Replayed(wet));
        Assert.Equal(live, await CodeOfAsync(bench, Sh2Image.Island));
    }

    // The type's line stands above the function's and was lost before the function was made, whole, on a program without it. Counted as
    // laid before it, the type cut the function short with no row, where it is a conflict that names the code (D287).
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_type_lost_before_the_function_was_made_does_not_go_ahead_of_it(bool typeLine)
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await AnnotationTools.SetType(bench.Sessions, bench.Journal, bench.ProgramId, "2042", "short", Ct);
        await bench.Sessions.CloseAsync(bench.ProgramId, force: true, Ct);
        await bench.OpenAsync();
        await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, Sh2Image.Island, ct: Ct);
        if (typeLine)
        {
            await AnnotationTools.DefineStruct(bench.Sessions, bench.Journal, bench.ProgramId, "Rec", [new(0, "int", "a")], ct: Ct);
        }
        await bench.RebuildAsync();

        Assert.Equal(1, await PlaysAsync(bench));
        Assert.Equal(
            $"applied define_function 1{(typeLine ? ", define_struct 1" : "")}; conflict set_type 1; row conflict set_type at 2042: instruction_in_range",
            ToolReply.Replayed(await bench.ReplayAsync(dryRun: false, "keep_program")));
        Assert.Equal("00002040-00002045: 00002040 mov; 00002042 rts; 00002044 _nop", await CodeOfAsync(bench, Sh2Image.Island));
    }

    // The control: a type and a clear above the function's line and a type below it, none in its way.
    [Fact]
    public async Task A_replay_where_no_function_meets_a_type_plays_once()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        var (sessions, journal, id) = (bench.Sessions, bench.Journal, bench.ProgramId);
        await AnnotationTools.SetType(sessions, journal, id, Sh2Image.MarkerOne, "dword", Ct);
        await AnnotationTools.SetType(sessions, journal, id, Sh2Image.MarkerThree, "dword", Ct);
        await AnnotationTools.ClearData(sessions, journal, id, Sh2Image.MarkerThree, ct: Ct);
        await AnnotationTools.DefineFunction(sessions, journal, id, Sh2Image.Island, "island", Ct);
        await AnnotationTools.SetType(sessions, journal, id, Sh2Image.MarkerTwo, "dword", Ct);
        await AnnotationTools.Rename(sessions, journal, id, "0x" + Sh2Image.LeafOne, "leaf_one", Ct);
        await bench.RebuildAsync();

        Assert.Equal(1, await PlaysAsync(bench));
        Assert.Equal("applied define_function 1, rename 1, set_type 2; existing set_type 1", ToolReply.Replayed(await bench.ReplayAsync(dryRun: false)));
    }

    // The routine a later definition calls is decoded and made no function, so no line of the journal names its code.
    [Fact]
    public async Task A_clear_of_data_leaves_code_no_function_holds()
    {
        await using var bench = new Bench(FlowImage.Of(
            0x60,
            (0x00, [0x000B, 0x0009]),                       // rts; nop
            (0x20, [0xB00E, 0x0009, 0x000B, 0x0009]),       // bsr 0x2040; nop; rts; nop
            (0x40, [0xE003, 0x000B, 0x0009])));             // mov #3,r0; rts; nop
        await bench.OpenAsync();
        await AnnotationTools.SetType(bench.Sessions, bench.Journal, bench.ProgramId, "0x2040", "int", Ct);
        await AnnotationTools.ClearData(bench.Sessions, bench.Journal, bench.ProgramId, "0x2040", ct: Ct);
        await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, "0x2020", ct: Ct);
        Task<(string? Unit, string? Function)> CalleeAsync() => bench.WithClientAsync(async c =>
            await c.DescribeAddressAsync("0x2040", Ct) is var callee ? (callee.CodeUnit, callee.FunctionEntry) : default);
        Assert.Equal(("instruction", null), await CalleeAsync());

        var wet = await bench.ReplayAsync(dryRun: false);

        Assert.Equal("existing define_function 1, set_type 1", ToolReply.Replayed(wet));
        Assert.Equal(("instruction", null), await CalleeAsync());
    }

    // A routine at 0x2040 that one function calls directly, one through a register, and one jumps to.
    private static byte[] ARoutineAndItsCallers() => FlowImage.Of(
        0x80,
        (0x00, [0x000B, 0x0009]),                                           // rts; nop
        (0x20, [0xB00E, 0x0009, 0x000B, 0x0009]),                           // bsr 0x2040; nop; rts; nop
        (0x30, [0xE001, 0xA005, 0x0009]),                                   // mov #1,r0; bra 0x2040; nop
        (0x40, [0xE003, 0x8F01, 0xE104, 0xE205, 0x000B, 0x0009]),           // mov #3,r0; bf/s 0x2048; mov #4,r1; mov #5,r2; rts; nop
        (0x60, [0xD102, 0x410B, 0x0009, 0x000B, 0x0009, 0x0009, 0x0000, 0x2040]));  // mov.l @(0x206c),r1; jsr @r1; nop; rts; nop

    private const string Routine = "00002040";
    private const string Caller = "00002020";
    private const string CallerThroughARegister = "00002060";
    private const string Jumper = "00002030";
    private const string Whole = "2040 instruction, 2042 instruction, 2044 instruction, 2046 instruction, 2048 instruction, 204a instruction";

    private static async Task<string> RoutineAsync(Bench bench)
    {
        var units = new List<string>();
        foreach (var at in new[] { "2040", "2042", "2044", "2046", "2048", "204a" })
        {
            units.Add($"{at} {await UnitAtAsync(bench, at)}");
        }
        return string.Join(", ", units);
    }

    // As an import decodes code, with no line.
    private static Task<string> DecodeTheRoutineAsync(Bench bench) => bench.RunScriptDirectlyAsync("DecodeRoutine", "disassemble(toAddr(0x2040));");

    // The definition of a function decodes what it calls and makes no function of it. A replay took the routine for the clear's own
    // past and cut its first instruction with no row, on the program that had lost nothing too; and made the function ahead of a
    // clear whose data stood where it calls, which left the routine undecoded with no row. A clear over a range has a line for each
    // instruction, and data in two items one for each, the second from a delay slot on, and the call names the first alone. A routine
    // that was a function before the clear is decoded again as well, by a jump as by a call; and a clear lost before the function was
    // made says nothing of what that decoded. The clears stand in any order, and one of them may take data the routine starts in
    // (D286, D287).
    [Theory]
    [InlineData("carried", "existing define_function 1, set_type 1", 1)]
    [InlineData("carried, saved", "existing define_function 1, set_type 1", 1)]
    [InlineData("rebuilt", "applied define_function 1; existing set_type 1", 1)]
    [InlineData("rebuilt, the routine decoded", "applied define_function 1; existing set_type 1", 1)]
    [InlineData("the caller lost", "applied define_function 1; existing set_type 1", 1)]
    [InlineData("data, the caller and its clear lost", "applied define_function 1, set_type 1; row applied set_type at 2040: value_replaced", 2)]
    [InlineData("data, rebuilt", "applied define_function 1; existing set_type 1", 1)]
    [InlineData("carried, a type line", "existing define_function 1, define_struct 1, set_type 1", 1)]
    [InlineData("carried, saved, a type line", "existing define_function 1, define_struct 1, set_type 1", 1)]
    [InlineData("rebuilt, a type line", "applied define_function 1, define_struct 1; existing set_type 1", 1)]
    [InlineData("rebuilt, the routine decoded, a type line", "applied define_function 1, define_struct 1; existing set_type 1", 1)]
    [InlineData("the caller lost, a type line", "applied define_function 1, define_struct 1; existing set_type 1", 1)]
    [InlineData("data, the caller and its clear lost, a type line", "applied define_function 1, define_struct 1, set_type 1; existing set_type 1; row applied set_type at 2040: value_replaced", 2)]
    [InlineData("data, rebuilt, a type line", "applied define_function 1, define_struct 1, set_type 2", 2)]
    [InlineData("whole, carried, saved", "existing define_function 1, set_type 4", 1)]
    [InlineData("whole, carried, saved, a type line", "existing define_function 1, define_struct 1, set_type 4", 1)]
    [InlineData("whole, rebuilt", "applied define_function 1; existing set_type 4", 1)]
    [InlineData("whole, rebuilt, the routine decoded, a type line", "applied define_function 1, define_struct 1; existing set_type 4", 1)]
    [InlineData("whole, the caller lost", "applied define_function 1; existing set_type 4", 1)]
    [InlineData("data, whole, the caller and its clear lost", "applied define_function 1, set_type 2; row applied set_type at 2040: value_replaced; row applied set_type at 2044: value_replaced", 2)]
    [InlineData("data, whole, rebuilt, a type line", "applied define_function 1, define_struct 1, set_type 4", 2)]
    [InlineData("a function, carried, saved", "existing define_function 2, set_type 1", 1)]
    [InlineData("a function, whole, rebuilt", "applied define_function 2; existing set_type 4", 1)]
    [InlineData("a function, whole, carried, saved, a type line", "existing define_function 2, define_struct 1, set_type 4", 1)]
    [InlineData("a function, by a jump, carried, saved", "existing define_function 2, set_type 1", 1)]
    [InlineData("a function, by a jump, whole, rebuilt", "applied define_function 2; existing set_type 4", 1)]
    [InlineData("from its end, carried, saved", "existing define_function 1, set_type 4", 1)]
    [InlineData("from its end, rebuilt, the routine decoded, a type line", "applied define_function 1, define_struct 1; existing set_type 4", 1)]
    [InlineData("typed at its start, whole, carried, saved", "existing define_function 1, set_type 4", 1)]
    [InlineData("typed at its start, whole, rebuilt, a type line", "applied define_function 1, define_struct 1, set_type 2; existing set_type 3", 2)]
    [InlineData("typed at its start, whole, rebuilt, the routine decoded, a type line", "applied define_function 1, define_struct 1, set_type 1; existing set_type 3; conflict set_type 1; row conflict set_type at 2040: instruction_in_range", 2)]
    [InlineData("the clear lost, carried, saved", "existing define_function 1, set_type 1", 1)]
    [InlineData("the clear lost, rebuilt, the routine decoded", "applied define_function 1; existing set_type 1", 1)]
    public async Task A_routine_a_clear_had_opened_is_decoded_again_by_the_function_that_calls_it(string shape, string expected, int plays)
    {
        bool Is(string part) => shape.Split(", ").Contains(part);
        await using var bench = new Bench(ARoutineAndItsCallers());
        await bench.OpenAsync();
        var (sessions, journal, id) = (bench.Sessions, bench.Journal, bench.ProgramId);
        if (Is("data"))
        {
            await AnnotationTools.SetType(sessions, journal, id, Routine, "int", Ct);
            if (Is("whole"))
            {
                await AnnotationTools.SetType(sessions, journal, id, "2044", "int", Ct);
            }
        }
        else if (Is("typed at its start"))
        {
            await AnnotationTools.SetType(sessions, journal, id, Routine, "int", Ct);
            await bench.RunScriptDirectlyAsync("DecodeTheRest", "disassemble(toAddr(0x2044));");
        }
        else if (Is("a function"))
        {
            await AnnotationTools.DefineFunction(sessions, journal, id, Routine, ct: Ct);
        }
        else
        {
            await DecodeTheRoutineAsync(bench);
        }
        if (Is("the caller and its clear lost") || Is("the clear lost"))
        {
            await AnnotationTools.SaveProgram(sessions, journal, id, Ct);
        }
        foreach (var place in Is("from its end") ? new[] { "2048", "2046", "2042" } : [])
        {
            await AnnotationTools.ClearData(sessions, journal, id, place, includeInstructions: true, ct: Ct);
        }
        await (Is("whole")
            ? AnnotationTools.ClearData(sessions, journal, id, start: Routine, end: "204b", includeInstructions: !Is("data"), ct: Ct)
            : AnnotationTools.ClearData(sessions, journal, id, Routine, includeInstructions: !Is("data"), ct: Ct));
        if (Is("the caller lost"))
        {
            await AnnotationTools.SaveProgram(sessions, journal, id, Ct);
        }
        if (Is("the clear lost"))
        {
            await sessions.CloseAsync(id, force: true, Ct);
            await bench.OpenAsync();
        }
        await AnnotationTools.DefineFunction(sessions, journal, id, Is("by a jump") ? Jumper : Caller, ct: Ct);
        if (Is("a type line"))
        {
            await AnnotationTools.DefineStruct(sessions, journal, id, "Rec", [new(0, "int", "a")], ct: Ct);
        }
        Assert.Equal(Whole, await RoutineAsync(bench));
        if (Is("saved") || Is("rebuilt"))
        {
            await AnnotationTools.SaveProgram(sessions, journal, id, Ct);
        }
        if (Is("the caller lost") || Is("the caller and its clear lost"))
        {
            await sessions.CloseAsync(id, force: true, Ct);
            await bench.OpenAsync();
        }
        if (Is("rebuilt"))
        {
            await bench.RebuildAsync();
        }
        if (Is("the routine decoded"))
        {
            await DecodeTheRoutineAsync(bench);
        }

        var played = await PlaysAsync(bench);
        var dry = await bench.ReplayAsync(dryRun: true);
        var wet = await bench.ReplayAsync(dryRun: false);

        Assert.Equal(Whole, await RoutineAsync(bench));
        Assert.Equal((expected, expected), (ToolReply.Replayed(dry), ToolReply.Replayed(wet)));
        Assert.DoesNotContain("applied", ToolReply.Replayed(await bench.ReplayAsync(dryRun: false)), StringComparison.Ordinal);
        Assert.Equal(plays, played);
        if (Is("saved"))
        {
            using var lease = await bench.Sessions.LeaseAsync(bench.ProgramId, Ct);
            Assert.False(lease.Session.IsDirty);
        }
    }

    // The controls: a caller defined before the clear, which decoded nothing since; a function that calls it through a register, by a
    // reference analysis makes, where a definition decodes nothing; and code that no function of the journal calls. And of a routine
    // that is called, an instruction behind one that stood when the caller was defined, where the decoding ended: the second with the
    // first never cleared, and the third with the second never cleared, or cleared after. Each is cut as the clear left it.
    [Theory]
    [InlineData("the caller above", "2040", "2040")]
    [InlineData("a computed call", "2040", "2040")]
    [InlineData("nobody calls", "2040", "2040")]
    [InlineData("the second alone", "2042", "2042 2044")]
    [InlineData("the first and the third", "2040 2046", "2046")]
    [InlineData("the second after the caller", "2040 2046", "2042 2044 2046")]
    public async Task A_routine_no_later_line_decoded_again_is_cleared_again(string control, string cleared, string cut)
    {
        await using var bench = new Bench(ARoutineAndItsCallers());
        await bench.OpenAsync();
        await DecodeTheRoutineAsync(bench);
        if (control == "the caller above")
        {
            await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, Caller, ct: Ct);
        }
        foreach (var place in cleared.Split(' '))
        {
            await AnnotationTools.ClearData(bench.Sessions, bench.Journal, bench.ProgramId, place, includeInstructions: true, ct: Ct);
        }
        if (control != "the caller above")
        {
            var later = control is "a computed call" or "nobody calls" ? CallerThroughARegister : Caller;
            await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, later, ct: Ct);
        }
        if (control == "the second after the caller")
        {
            await AnnotationTools.ClearData(bench.Sessions, bench.Journal, bench.ProgramId, "2042", includeInstructions: true, ct: Ct);
        }
        var left = cut.Split(' ').Aggregate(Whole, (units, place) => units.Replace($"{place} instruction", $"{place} undefined", StringComparison.Ordinal));
        Assert.Equal(left, await RoutineAsync(bench));
        // A project that lacks the clear: on one that holds it, code that came since stays whoever decoded it.
        await bench.RebuildAsync();
        await DecodeTheRoutineAsync(bench);
        if (control == "a computed call")
        {
            // What analysis finds of the call, in the code it decodes there.
            await bench.RunScriptDirectlyAsync("ReferToRoutine", """
                disassemble(toAddr(0x2060));
                currentProgram.getReferenceManager().addMemoryReference(
                    toAddr(0x2062), toAddr(0x2040), ghidra.program.model.symbol.RefType.COMPUTED_CALL, SourceType.ANALYSIS, 0);
                """);
        }
        Assert.Equal(Whole, await RoutineAsync(bench));

        var wet = await bench.ReplayAsync(dryRun: false);

        Assert.Equal(left, await RoutineAsync(bench));
        Assert.Equal(
            control switch
            {
                "the first and the third" => "applied define_function 1, set_type 1; existing set_type 1",
                "the second after the caller" => "applied define_function 1, set_type 2; existing set_type 1",
                _ => "applied define_function 1, set_type 1",
            },
            ToolReply.Replayed(wet));
    }

    // The control: a function's own first instruction, taken after its line, is taken again once the replay has made the function.
    [Fact]
    public async Task An_instruction_cleared_out_of_a_function_made_before_is_cleared_again()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, Sh2Image.Island, ct: Ct);
        await AnnotationTools.ClearData(bench.Sessions, bench.Journal, bench.ProgramId, Sh2Image.Island, includeInstructions: true, ct: Ct);
        Assert.Equal("undefined", await UnitAtAsync(bench, Sh2Image.Island));

        await bench.RebuildAsync();
        var wet = await bench.ReplayAsync(dryRun: false);

        Assert.Equal("applied define_function 1, set_type 1", ToolReply.Replayed(wet));
        Assert.Equal("undefined", await UnitAtAsync(bench, Sh2Image.Island));
    }

    // One address under two bases is two places of the image: a function made there under another base is not the one that stands.
    [Fact]
    public async Task A_function_made_since_under_another_base_keeps_no_code_from_a_clear()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await AnnotationTools.ClearData(bench.Sessions, bench.Journal, bench.ProgramId, Sh2Image.LeafOne, includeInstructions: true, ct: Ct);
        await bench.RebuildAsync();
        static string Import(string at) => $$"""{"v":2,"ts":"2026-12-20T00:00:00.0000000Z","kind":"import","actor":"agent","base":"{{at}}","source_revision":null}""";
        await File.AppendAllLinesAsync(
            bench.Journal.PathFor(bench.Sha),
            [
                Import("00001000"),
                """{"v":2,"ts":"2026-12-20T00:00:00.0000000Z","kind":"define_function","actor":"agent","address":"2020","old":null,"new":"FUN_00002020","source_revision":null}""",
                Import("00002000"),
            ],
            Ct);

        var wet = await bench.ReplayAsync(dryRun: false);

        Assert.Equal("applied set_type 1; failed define_function 1; row failed define_function at 2020: other_base", ToolReply.Replayed(wet));
        Assert.Equal("undefined", await UnitAtAsync(bench, Sh2Image.LeafOne));
    }

    // The type took the code and the clear the type, so with no type line in the journal the one line left of the two stands for
    // both. The code analysis decodes there again is the conflict it is for the type alone, and goes where the journal's value is
    // kept: left as code the clear's own call did not take, it stood again with no row.
    [Theory]
    [InlineData("keep_journal", "undefined")]
    [InlineData("keep_program", "instruction")]
    public async Task Code_a_type_took_that_was_cleared_since_is_a_conflict_of_the_clear(string onConflict, string leaves)
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await AnnotationTools.SetType(bench.Sessions, bench.Journal, bench.ProgramId, Sh2Image.LeafOne, "int", Ct);
        await AnnotationTools.ClearData(bench.Sessions, bench.Journal, bench.ProgramId, Sh2Image.LeafOne, ct: Ct);
        Assert.Equal("undefined", await UnitAtAsync(bench, Sh2Image.LeafOne));

        await bench.RebuildAsync();
        Assert.Equal("instruction", await UnitAtAsync(bench, Sh2Image.LeafOne));
        var dry = await bench.ReplayAsync(dryRun: true, onConflict);
        var wet = await bench.ReplayAsync(dryRun: false, onConflict);

        const string Met = "conflict set_type 1; row conflict set_type at 2020: instruction_in_range";
        Assert.Equal((Met, Met), (ToolReply.Replayed(dry), ToolReply.Replayed(wet)));
        Assert.Equal(leaves, await UnitAtAsync(bench, Sh2Image.LeafOne));
        Assert.Equal(leaves == "undefined" ? "existing set_type 1" : Met, ToolReply.Replayed(await bench.ReplayAsync(dryRun: true, onConflict)));
    }

    private static Task<string?> UnitAtAsync(Bench bench, string address) =>
        bench.WithClientAsync(async c => (await c.DescribeAddressAsync(address, Ct)).CodeUnit);

    // A function's body and each instruction in it: one whose code was cleared keeps its body.
    private static Task<string> CodeOfAsync(Bench bench, string entry) => bench.WithClientAsync(async c =>
    {
        var function = (await c.ListFunctionsAsync(false, Ct)).Single(f => f.EntryPoint == entry);
        var code = await c.GetInstructionsAsync(entry, 0, Ct);
        return $"{string.Join(' ', function.Body.Select(range => $"{range.Start}-{range.End}"))}: {string.Join("; ", code.Select(i => $"{i.Address} {i.Mnemonic}"))}";
    });

    // A type that took an earlier type of the journal, and was cleared: the earlier type's line must not bring it back.
    [Fact]
    public async Task A_cleared_type_that_had_taken_the_journals_earlier_type_brings_neither_back_on_a_rebuilt_project()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await AnnotationTools.SetType(bench.Sessions, bench.Journal, bench.ProgramId, Sh2Image.MarkerTwo, "word", Ct);
        await AnnotationTools.SetType(bench.Sessions, bench.Journal, bench.ProgramId, Sh2Image.MarkerOne, "dword[4]", Ct);
        await AnnotationTools.ClearData(bench.Sessions, bench.Journal, bench.ProgramId, Sh2Image.MarkerThree, ct: Ct);
        Task<(bool One, bool Two)> DefinedAsync() => bench.WithClientAsync(async c =>
            ((await c.GetDataAtAsync(Sh2Image.MarkerOne, Ct)).Defined, (await c.GetDataAtAsync(Sh2Image.MarkerTwo, Ct)).Defined));
        Assert.Equal((false, false), await DefinedAsync());

        var onItsOwnProject = await bench.ReplayAsync(dryRun: true);
        await bench.RebuildAsync();
        var rebuilt = await bench.ReplayAsync(dryRun: false);

        Assert.Equal(0, Total(onItsOwnProject, "applied"));
        Assert.Empty(Rows(rebuilt));
        Assert.Equal((false, false), await DefinedAsync());
    }

    [Fact]
    public async Task A_type_taking_data_past_its_first_byte_is_a_conflict_that_says_what_goes()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await bench.WithClientAsync(c => c.ApplyDataTypeAsync("0x2052", "ushort", Ct));
        await bench.Journal.AppendSetTypeAsync(bench.Sha, Sh2Image.MarkerOne, "/dword", "none", null, "dword", 4);

        var kept = await bench.ReplayAsync(dryRun: false, onConflict: "keep_program");

        var row = Assert.Single(Rows(kept));
        Assert.Equal(("data_in_range", "program"), (row.Reason, row.Kept));
        Assert.Contains("ushort at", row.Current, StringComparison.Ordinal);
        Assert.Equal("ushort", (await bench.WithClientAsync(c => c.GetDataAtAsync("0x2052", Ct))).DataType);
    }

    // A type whose data took a place another line typed, laid again shorter, leaves that place empty. Folded to each
    // place's last line, the taken place's line came back. A char[16] takes nine chars: its line names eight, and past
    // the eight it names, its length reaches the ninth.
    [Theory]
    [InlineData(true)]
    public async Task A_place_whose_data_a_later_type_took_stays_empty_on_a_rebuilt_project_where_that_type_is_laid_shorter(bool pastTheNames)
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        string[] places = pastTheNames ? [.. Enumerable.Range(0xc1, 9).Select(at => $"0x20{at:x2}")] : ["0x20c4"];
        (string Place, string Type)[] calls = pastTheNames
            ? [.. places.Select(place => (place, "char")), ("0x20c0", "char[16]"), ("0x20c0", "char")]
            : [("0x20c4", "int"), ("0x20c0", "int[2]"), ("0x20c0", "short")];
        foreach (var (place, type) in calls)
        {
            await AnnotationTools.SetType(bench.Sessions, bench.Journal, bench.ProgramId, place, type, Ct);
        }
        Task<string> StandingAsync() => bench.WithClientAsync(async c =>
        {
            var standing = new List<string>();
            foreach (var place in places.Prepend("0x20c0"))
            {
                var data = await c.GetDataAtAsync(place, Ct);
                standing.Add($"{place}: {data.DataType} of {data.Length}");
            }
            return string.Join("\n", standing);
        });
        var live = await StandingAsync();
        Assert.DoesNotContain(pastTheNames ? "char of" : "int of", live[(live.IndexOf('\n', StringComparison.Ordinal) + 1)..], StringComparison.Ordinal);
        var carried = await bench.ReplayAsync(dryRun: false);
        Assert.Empty(Rows(carried));
        Assert.Equal(0, Total(carried, "applied"));
        Assert.Equal(live, await StandingAsync());

        await bench.RebuildAsync();
        var dry = await bench.ReplayAsync(dryRun: true);
        var wet = await bench.ReplayAsync(dryRun: false);

        Assert.Equal(live, await StandingAsync());
        Assert.Empty(Rows(dry));
        Assert.Empty(Rows(wet));
        Assert.Equal((1, 1), (Count(dry, "applied", "set_type"), Count(wet, "applied", "set_type")));
        // Each line but the last at 0x20c0 is superseded, on the program that wrote them as on a rebuilt one: the lines of
        // the places the longer type took, and that type's own line.
        var superseded = pastTheNames ? places.Length + 1 : 2;
        Assert.Equal((superseded, superseded, superseded), (Superseded(carried), Superseded(dry), Superseded(wet)));
        AssertAccountedFor(dry);
        AssertAccountedFor(wet);
        Assert.Equal(0, Total(await bench.ReplayAsync(dryRun: false), "applied"));
    }

    // undefined4 gives a size and claims nothing about the bytes: where the journal's line laid it, the line finds it and
    // writes nothing, and a line wanting another type writes over it as over bare bytes, with no conflict.
    [Fact]
    public async Task Undefined_data_a_line_laid_is_existing_and_a_line_wanting_another_type_takes_it_with_no_conflict()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await AnnotationTools.SetType(bench.Sessions, bench.Journal, bench.ProgramId, Sh2Image.MarkerOne, "undefined4", Ct);

        var carried = await bench.ReplayAsync(dryRun: false);

        Assert.Empty(Rows(carried));
        Assert.Equal((0, 1), (Total(carried, "applied"), Count(carried, "existing", "set_type")));

        await bench.WithClientAsync(c => c.ApplyDataTypeAsync(Sh2Image.MarkerTwo, "undefined4", Ct));
        await bench.Journal.AppendSetTypeAsync(bench.Sha, Sh2Image.MarkerTwo, "/dword", "none", null, "dword", 4);
        var over = await bench.ReplayAsync(dryRun: false);

        Assert.Empty(Rows(over));
        Assert.Equal((1, 1), (Count(over, "applied", "set_type"), Count(over, "existing", "set_type")));
        Assert.Equal("dword", (await bench.WithClientAsync(c => c.GetDataAtAsync(Sh2Image.MarkerTwo, Ct))).DataType);
    }

    // 0.7.0's journal of the field run, each line in format 1 in the file of its layout, and a second bookmark at the
    // field run's, whose line holds the note it replaced: on the program that carries it and on a rebuilt one, dry and
    // wet, every line has a row of its own and none is applied (D219).
    [Fact]
    public async Task A_journal_0_7_0_wrote_is_named_line_by_line_and_changes_no_program_live_or_rebuilt()
    {
        await using var bench = OlderJournals.FieldBench();
        await bench.OpenAsync();
        var files = MarkupJournalFiles.Of(bench);
        var opened = File.ReadAllLines(files.Flat).Length;
        await OlderJournals.OlderTypesAsync(bench);
        await AnnotationTools.Bookmark(bench.Sessions, bench.Journal, bench.ProgramId, "0x20b0", "look again", "probe", Ct);
        var taken = OlderJournals.Rewrite(files, opened, OlderJournals.V070);
        Assert.Equal([null, "look here"], taken.Where(line => (string?)line["kind"] == "bookmark").Select(line => (string?)line["old"]));
        var kinds = KindsOf(taken);
        Assert.Equal(["bookmark", "comment", "rename", "set_type"], kinds.Distinct().Order(StringComparer.Ordinal));
        var live = await FieldStateAsync(bench);

        foreach (var dryRun in new[] { true, false })
        {
            var report = await ReplayFieldAsync(bench, dryRun);
            await AssertNamedAsync(bench, report, kinds, OtherForm.FormatOne);
            Assert.Equal(0, Total(report, "applied") + Total(report, "existing") + Total(report, "conflict") + Total(report, "failed"));
        }
        Assert.Equal(live, await FieldStateAsync(bench));

        await bench.RebuildAsync();
        var imported = await FieldStateAsync(bench);
        Assert.NotEqual(live, imported);
        foreach (var dryRun in new[] { true, false })
        {
            var report = await ReplayFieldAsync(bench, dryRun);
            await AssertNamedAsync(bench, report, kinds, OtherForm.FormatOne);
            Assert.Equal(0, Total(report, "applied") + Total(report, "existing") + Total(report, "conflict") + Total(report, "failed"));
        }
        Assert.Equal(imported, await FieldStateAsync(bench));
    }

    // 0.7.0's lines, then this version's at three of their places: this version's replay as they would alone, and every
    // place only 0.7.0's lines marked stands as the program has it, live or rebuilt.
    [Fact]
    public async Task In_a_journal_of_0_7_0s_lines_then_this_versions_only_this_versions_replay()
    {
        await using var bench = OlderJournals.FieldBench();
        await bench.OpenAsync();
        var files = MarkupJournalFiles.Of(bench);
        var opened = File.ReadAllLines(files.Flat).Length;
        await OlderJournals.OlderTypesAsync(bench);
        var kinds = KindsOf(OlderJournals.Rewrite(files, opened, OlderJournals.V070));
        await AnnotationTools.SetType(bench.Sessions, bench.Journal, bench.ProgramId, "0x20a0", "int", Ct);
        await AnnotationTools.Comment(bench.Sessions, bench.Journal, bench.ProgramId, "0x20a4", "second", "Eol", Ct);
        await AnnotationTools.Rename(bench.Sessions, bench.Journal, bench.ProgramId, "0x2000", "begin", Ct);
        // The int at 0x20a0 takes 0x20a2 too.
        string[] touched = ["data 0x20a0", "comments 0x20a4", "name 0x2000", "data 0x20a2"];
        var live = await FieldStateAsync(bench);
        Assert.Equal(("int of 4", "eol second, plate ", "begin"), (live[touched[0]], live[touched[1]], live[touched[2]]));

        foreach (var dryRun in new[] { true, false })
        {
            var report = await ReplayFieldAsync(bench, dryRun);
            await AssertNamedAsync(bench, report, kinds, OtherForm.FormatOne);
            Assert.Equal((0, 3, 0, 0), (Total(report, "applied"), Total(report, "existing"), Total(report, "conflict"), Total(report, "failed")));
        }
        Assert.Equal(live, await FieldStateAsync(bench));

        await bench.RebuildAsync();
        var imported = await FieldStateAsync(bench);
        foreach (var dryRun in new[] { true, false })
        {
            var report = await ReplayFieldAsync(bench, dryRun);
            await AssertNamedAsync(bench, report, kinds, OtherForm.FormatOne);
            Assert.Equal(
                new Dictionary<string, int> { ["comment"] = 1, ["rename"] = 1, ["set_type"] = 1 },
                StructBench.Bucket(report, "applied"));
            Assert.Equal(0, Total(report, "existing") + Total(report, "conflict") + Total(report, "failed"));
        }
        var rebuilt = await FieldStateAsync(bench);
        Assert.Equal(touched.Select(subject => live[subject]), touched.Select(subject => rebuilt[subject]));
        Assert.Equal(imported.Where(pair => !touched.Contains(pair.Key)), rebuilt.Where(pair => !touched.Contains(pair.Key)));
    }

    // A candidate's lines as its writer wrote them, side by side with this version's: a rename, a comment, a bookmark and
    // a define_function in this version's shape replay as this version's do; every set_type line, a clear's among them,
    // holds no length, which this version writes on each, so each is named and applied nowhere (D219).
    [Theory]
    [InlineData(OlderJournals.Rc2)]
    public async Task A_candidates_lines_replay_where_this_version_writes_their_shape_and_its_type_lines_are_named(string writer)
    {
        await using var bench = OlderJournals.FieldBench();
        await bench.OpenAsync();
        var files = MarkupJournalFiles.Of(bench);
        var opened = File.ReadAllLines(files.Flat).Length;
        await OlderJournals.OlderTypesAsync(bench);
        await OlderJournals.OlderClearsAsync(bench);
        var kinds = KindsOf(OlderJournals.Rewrite(files, opened, writer));
        var typeLines = kinds.Where(kind => kind == "set_type").ToList();
        var replayed = kinds.Where(kind => kind != "set_type").CountBy(kind => kind).ToDictionary();
        Assert.Equal(4, replayed.Count);
        var live = await FieldStateAsync(bench);

        foreach (var dryRun in new[] { true, false })
        {
            var report = await ReplayFieldAsync(bench, dryRun);
            await AssertNamedAsync(bench, report, typeLines, OtherForm.MissingField);
            Assert.Equal(replayed, StructBench.Bucket(report, "existing"));
            Assert.Equal(0, Total(report, "applied") + Total(report, "conflict") + Total(report, "failed"));
        }
        Assert.Equal(live, await FieldStateAsync(bench));

        await bench.RebuildAsync();
        var imported = await FieldStateAsync(bench);
        var dry = await ReplayFieldAsync(bench, dryRun: true);
        var wet = await ReplayFieldAsync(bench, dryRun: false);
        foreach (var report in new[] { dry, wet })
        {
            await AssertNamedAsync(bench, report, typeLines, OtherForm.MissingField);
            Assert.Equal(replayed, StructBench.Bucket(report, "applied"));
            Assert.Equal(0, Total(report, "conflict") + Total(report, "failed"));
        }
        // The names, comments, bookmark and function as live left them, and the data as the import laid it.
        var rebuilt = await FieldStateAsync(bench);
        Assert.Equal(
            live.Select(pair => pair.Key.StartsWith("data ", StringComparison.Ordinal) && pair.Key != "data 0x2070" ? imported[pair.Key] : pair.Value),
            rebuilt.Values);
        var second = await ReplayFieldAsync(bench, dryRun: false);
        Assert.Equal((0, 0), (Total(second, "applied"), Total(second, "conflict")));
    }

    // The correction line rc.1 and rc.2 told a person to append to give a comment its slot is a kind no tool of this
    // version writes: with its text or without, it is named and moves no comment, on the program it was appended to and on
    // a rebuilt one.
    [Fact]
    public async Task A_correction_with_or_without_its_text_is_named_and_moves_no_comment()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await AnnotationTools.Comment(bench.Sessions, bench.Journal, bench.ProgramId, Sh2Image.LeafOne, "words", "Eol", Ct);
        await File.AppendAllLinesAsync(
            bench.Journal.PathFor(bench.Sha),
            [
                $$"""{"v":2,"ts":"2026-01-02T03:04:05Z","kind":"correction","actor":"you","of":"comment","address":"{{Sh2Image.LeafOne}}","slot":"Pre"}""",
                $$"""{"v":2,"ts":"2026-01-02T03:04:06Z","kind":"correction","actor":"you","of":"comment","address":"{{Sh2Image.LeafOne}}","slot":"Plate","text":"words"}""",
            ],
            Ct);
        Task<(string, string, string)> CommentsAsync() => bench.WithClientAsync(async c =>
        {
            var comments = await c.GetCommentsAsync(Sh2Image.LeafOne, Ct);
            return (comments.Eol, comments.Pre, comments.Plate);
        });

        foreach (var rebuilt in new[] { false, true })
        {
            if (rebuilt)
            {
                await bench.RebuildAsync();
            }
            foreach (var dryRun in new[] { true, false })
            {
                var report = await bench.ReplayAsync(dryRun);
                await AssertNamedAsync(bench.Sessions, bench.Journal, bench.ProgramId, report, ["correction", "correction"], OtherForm.OtherKind);
                Assert.Equal(1, Count(report, rebuilt ? "applied" : "existing", "comment"));
                Assert.Equal(0, Total(report, "conflict") + Total(report, "failed"));
            }
            Assert.Equal(("words", "", ""), await CommentsAsync());
        }
    }

    private static Task<object> ReplayFieldAsync(PlacedBench bench, bool dryRun) =>
        AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun, ct: Ct);

    private static List<string> KindsOf(IEnumerable<System.Text.Json.Nodes.JsonObject> lines) => [.. lines.Select(line => (string)line["kind"]!)];

    private static readonly string[] FieldComments = ["0x2000", "0x20a4"];
    private static readonly string[] FieldNames = ["0x2000", "0x2070"];

    // What the field run's calls mark, by subject: each place's data, the comments, the bookmarks and the names.
    private static Task<Dictionary<string, string>> FieldStateAsync(PlacedBench bench) => bench.WithClientAsync(async c =>
    {
        var state = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var at in OlderJournals.FieldPlaces)
        {
            var data = await c.GetDataAtAsync(at, Ct);
            state[$"data {at}"] = $"{data.DataType} of {data.Length}";
        }
        foreach (var at in FieldComments)
        {
            var comments = await c.GetCommentsAsync(at, Ct);
            state[$"comments {at}"] = $"eol {comments.Eol}, plate {comments.Plate}";
        }
        state["bookmarks 0x20b0"] = string.Join("; ", (await c.GetBookmarksAsync("0x20b0", Ct)).Select(mark => $"{mark.Type} {mark.Category} {mark.Comment}"));
        foreach (var at in FieldNames)
        {
            state[$"name {at}"] = (await c.GetSymbolsAtAsync(at, Ct)).FirstOrDefault(symbol => symbol.IsPrimary)?.Name ?? "";
        }
        return state;
    });

    private static Task AssertNamedAsync(PlacedBench bench, object report, IReadOnlyList<string> kinds, string reason) =>
        AssertNamedAsync(bench.Sessions, bench.Journal, bench.ProgramId, report, kinds, reason);

    // Each line in another form has a row of outcome other_form, in journal order and of its kind, counted by kind, and
    // markup_history read unfiltered gives that line at the row's line.
    private static async Task AssertNamedAsync(SessionManager sessions, MarkupJournal journal, string programId, object report, IReadOnlyList<string> kinds, string reason)
    {
        AssertAccountedFor(report);
        Assert.Equal(kinds.CountBy(kind => kind).ToDictionary(), StructBench.Bucket(report, "other_form"));
        var rows = Rows(report).Where(row => row.Outcome == "other_form").ToList();
        Assert.Equal(kinds.Select(kind => (kind, reason)), rows.Select(row => (row.Kind!, row.Reason!)));
        Assert.All(rows, row => Assert.Contains("nothing was written", row.Detail, StringComparison.Ordinal));
        foreach (var row in rows)
        {
            var page = (Page<MarkupEntry>)await AnnotationTools.MarkupHistory(sessions, journal, programId, offset: row.Line!.Value, limit: 1, ct: Ct);
            var line = Assert.Single(page.Items);
            Assert.Equal((row.Kind, row.Address), (line.Kind, line.Address));
        }
    }

    [Fact]
    public async Task A_type_the_program_cannot_resolve_is_a_failed_row_with_the_engines_words()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await bench.Journal.AppendSetTypeAsync(bench.Sha, Sh2Image.MarkerOne, "/made_by_a_script", "none", null, "made_by_a_script", 1);

        var report = await bench.ReplayAsync(dryRun: false);

        var row = Assert.Single(Rows(report));
        Assert.Equal(("failed", "unresolved_type"), (row.Outcome, row.Reason));
        Assert.False(string.IsNullOrEmpty(row.Detail));
    }

    [Fact]
    public async Task Functions_and_labels_may_share_a_name_so_a_name_elsewhere_is_no_clash()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await bench.WithClientAsync(c => c.RenameSymbolAtAsync(Sh2Image.LeafOne, "shared", Ct));
        await bench.Journal.AppendRenameAsync(bench.Sha, Sh2Image.LeafTwo, null, "shared");

        var report = await bench.ReplayAsync(dryRun: false);

        Assert.Equal(1, Count(report, "applied", "rename"));
        Assert.Equal("shared", await bench.PrimaryNameAsync(Sh2Image.LeafTwo));
        Assert.Equal("shared", await bench.PrimaryNameAsync(Sh2Image.LeafOne));
    }

    [Fact]
    public async Task A_thunk_given_its_own_name_holds_it_and_then_compares_equal()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await bench.RunScriptDirectlyAsync(
            "MakeThunk",
            "var functions = currentProgram.getFunctionManager(); " +
            "functions.getFunctionAt(toAddr(0x2030)).setThunkedFunction(functions.getFunctionAt(toAddr(0x2020)));");
        Assert.StartsWith("thunk_", await bench.PrimaryNameAsync(Sh2Image.LeafTwo), StringComparison.Ordinal);
        await bench.Journal.AppendRenameAsync(bench.Sha, Sh2Image.LeafTwo, null, "own_name");

        var first = await bench.ReplayAsync(dryRun: false);
        var second = await bench.ReplayAsync(dryRun: false);

        Assert.Equal(1, Count(first, "applied", "rename"));
        Assert.Equal("own_name", await bench.PrimaryNameAsync(Sh2Image.LeafTwo));
        Assert.Equal(1, Count(second, "existing", "rename"));
    }

    // FingerprintCases' stub at 0x2030 only jumps to 0x2040, and the one at 0x2078 only to that stub, so define_function
    // makes a thunk of each, and a function of what it jumps to where none stands. A thunk's name is Ghidra's, read from the
    // target each time, and its line holds it.
    private const string Stub = "0x2030";
    private const string StubOfTheStub = "0x2078";
    private const string JumpedTo = "0x2040";

    // The first pass makes the stub and its target again. The second met the name Ghidra computes: standing as the line had
    // it, that name could not be made the caller's, which ended the pass; changed since, as the journal's rename of the
    // target had changed it, the stub was given the old one, as a name somebody chose (D261).
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_stub_defined_with_no_name_comes_back_on_a_rebuilt_project_and_a_second_replay_finds_every_line_existing(bool targetNamedSince)
    {
        await using var bench = new Bench(Sh2Image.FingerprintCases());
        await bench.OpenAsync();
        await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, Stub, ct: Ct);
        await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
        if (targetNamedSince)
        {
            await AnnotationTools.Rename(bench.Sessions, bench.Journal, bench.ProgramId, JumpedTo, "jumped_to", Ct);
        }
        await AnnotationTools.Comment(bench.Sessions, bench.Journal, bench.ProgramId, "0x2008", "why", ct: Ct);
        await AnnotationTools.Bookmark(bench.Sessions, bench.Journal, bench.ProgramId, "0x2010", "note", "cat", Ct);
        await AnnotationTools.SetType(bench.Sessions, bench.Journal, bench.ProgramId, "0x2080", "dword", Ct);
        var lines = $"bookmark 1, comment 1, define_function 2, {(targetNamedSince ? "rename 1, " : "")}set_type 1";
        await bench.RebuildAsync();

        var first = await bench.ReplayAsync(dryRun: false);
        var second = await bench.ReplayAsync(dryRun: false);

        Assert.Equal("applied " + lines, ToolReply.Replayed(first));
        Assert.Equal("existing " + lines, ToolReply.Replayed(second));
        Assert.Equal((targetNamedSince ? "jumped_to" : "thunk_FUN_00002040", "DEFAULT"), await bench.PrimaryAsync(Stub));
    }

    // Where the target had a name when the stub was made, the line holds that name, which looks like one a caller gave. Its
    // source says whose it is: the line is existing, the name stays Ghidra's, and the pass goes on to what no save reached
    // (D261).
    [Fact]
    public async Task A_stub_reading_its_targets_name_is_existing_and_what_was_never_saved_comes_back()
    {
        await using var bench = new Bench(Sh2Image.FingerprintCases());
        await bench.OpenAsync();
        await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, JumpedTo, "jumped_to", Ct);
        var stub = await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, Stub, ct: Ct);
        Assert.Equal("jumped_to", ToolReply.Field(stub, "name"));
        await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
        await AnnotationTools.Comment(bench.Sessions, bench.Journal, bench.ProgramId, "0x2008", "never saved", ct: Ct);
        await bench.Sessions.CloseAsync(bench.ProgramId, force: true, Ct);
        await bench.OpenAsync();

        var brought = await bench.ReplayAsync(dryRun: false);

        Assert.Equal("applied comment 1; existing define_function 2", ToolReply.Replayed(brought));
        Assert.Equal(("jumped_to", "DEFAULT"), await bench.PrimaryAsync(Stub));
    }

    // The stub reads the name its target has now, and its line the one the target had then: written, the old name stood on
    // the stub as the caller's, the pass counted it applied with no row, and the stub followed its target no more. A stub of
    // the stub reads the same name through it (D261).
    [Theory]
    [InlineData(Stub)]
    [InlineData(StubOfTheStub)]
    public async Task A_stub_whose_target_was_renamed_since_its_line_is_existing_and_goes_on_reading_the_new_name(string stub)
    {
        await using var bench = new Bench(Sh2Image.FingerprintCases());
        await bench.OpenAsync();
        await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, JumpedTo, "jumped_to", Ct);
        await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, stub, ct: Ct);
        Assert.Equal(("jumped_to", "DEFAULT"), await bench.PrimaryAsync(stub));
        await AnnotationTools.Rename(bench.Sessions, bench.Journal, bench.ProgramId, JumpedTo, "renamed_since", Ct);
        await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);

        var dry = await bench.ReplayAsync(dryRun: true);
        var wet = await bench.ReplayAsync(dryRun: false);

        // A line for the target and one for each stub, the one between them made with the one defined.
        var allExisting = $"existing define_function {(stub == StubOfTheStub ? 3 : 2)}, rename 1";
        Assert.Equal((allExisting, allExisting, ("renamed_since", "DEFAULT")), (ToolReply.Replayed(dry), ToolReply.Replayed(wet), await bench.PrimaryAsync(stub)));
    }

    // The journal has no line of what a script did, so nothing in it says that the target ever had another name than its own
    // line gives. The target is the conflict, and the stub reads whichever name the caller keeps there (D261).
    [Theory]
    [InlineData("keep_program", "by_a_script")]
    [InlineData("keep_journal", "jumped_to")]
    public async Task A_stub_whose_target_a_script_renamed_is_existing_and_reads_the_name_the_target_is_left_with(string onConflict, string kept)
    {
        await using var bench = new Bench(Sh2Image.FingerprintCases());
        await bench.OpenAsync();
        await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, JumpedTo, "jumped_to", Ct);
        await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, Stub, ct: Ct);
        await bench.RunScriptDirectlyAsync("RenameTheTarget", "getFunctionAt(toAddr(0x2040)).setName(\"by_a_script\", SourceType.USER_DEFINED);");
        Assert.Equal(("by_a_script", "DEFAULT"), await bench.PrimaryAsync(Stub));

        var dry = await bench.ReplayAsync(dryRun: true, onConflict);
        var wet = await bench.ReplayAsync(dryRun: false, onConflict);

        const string TheTargetAlone = "existing define_function 1; conflict define_function 1; row conflict define_function at 2040: value_differs";
        Assert.Equal((TheTargetAlone, TheTargetAlone, (kept, "DEFAULT")), (ToolReply.Replayed(dry), ToolReply.Replayed(wet), await bench.PrimaryAsync(Stub)));
    }

    // A function that is no stub has a name of source DEFAULT too, where analysis found it again and nobody named it: taken for
    // the program's own as a stub's is, it kept Ghidra's name, and the one its line gave was lost with an existing (D261).
    [Fact]
    public async Task A_function_that_is_no_stub_gets_the_name_its_line_gave_where_it_stands_under_Ghidras_own()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, Sh2Image.Island, "island", Ct);
        await bench.RebuildAsync();
        await bench.WithClientAsync(c => c.DefineFunctionAsync(Sh2Image.Island, ct: Ct));
        Assert.Equal(("FUN_00002040", "DEFAULT"), await bench.PrimaryAsync(Sh2Image.Island));

        var dry = await bench.ReplayAsync(dryRun: true);
        var wet = await bench.ReplayAsync(dryRun: false);

        const string Named = "applied define_function 1";
        Assert.Equal((Named, Named, ("island", "USER_DEFINED")), (ToolReply.Replayed(dry), ToolReply.Replayed(wet), await bench.PrimaryAsync(Sh2Image.Island)));
    }

    [Fact]
    public async Task A_script_on_record_is_refused_with_what_a_reader_needs_and_never_runs()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        const string Text = "void run() {\n  createFunction(toAddr(0x2040), \"made_by_script\");\n}";
        var source = await bench.Journal.StoreScriptSourceAsync(Encoding.UTF8.GetBytes(Text), ".java", Ct);
        await bench.Journal.AppendRunScriptAsync(bench.Sha, source, scriptPath: null, args: null);
        await bench.Journal.AppendScriptResultAsync(bench.Sha, source, "ok", 0, null, null);

        var report = await bench.ReplayAsync(dryRun: false);

        Assert.Equal(1, Count(report, "refused", "run_script"));
        var row = Assert.Single(Rows(report));
        Assert.Equal(["createFunction"], row.Mentions);
        Assert.Equal("ok", row.ScriptOutcome);
        Assert.Contains(row.ScriptSha256!, source, StringComparison.Ordinal);
        Assert.Contains("none was run", (string)ToolReply.Field(report, "note")!, StringComparison.Ordinal);
        Assert.Empty(await bench.WithClientAsync(c => c.GetSymbolsAtAsync(Sh2Image.Island, Ct)));
        AssertAccountedFor(report);
    }

    [Fact]
    public async Task A_replay_that_would_write_needs_a_writable_program_and_a_known_conflict_rule()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        var refused = await Assert.ThrowsAsync<ModelContextProtocol.McpException>(() => bench.ReplayAsync(dryRun: true, onConflict: "keep_both"));
        Assert.Contains("keep_journal", refused.Message, StringComparison.Ordinal);
    }
}

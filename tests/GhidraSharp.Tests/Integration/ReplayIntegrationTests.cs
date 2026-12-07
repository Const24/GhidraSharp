using System.Text;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Tests.Correctness;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>A project rebuilt from nothing and given its journal back, on an image whose every answer is known.</summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class ReplayIntegrationTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed class Bench : IAsyncDisposable
    {
        private readonly string _work = Directory.CreateTempSubdirectory("ghs_replay_").FullName;
        private readonly GhidraServerOptions _options = ToolBench.RealEngine();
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

        private SessionManager NewSessions() =>
            new(2, _options, _store, new DirectoryProgramResolver(Path.GetTempPath()), Journal);

        public async Task<object> OpenAsync()
        {
            var opened = await ProgramTools.OpenProgram(Sessions, Journal, _image, true, _language, _placedAt, _placedAt, ct: Ct);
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

        public Task<object> ReplayAsync(bool dryRun, string onConflict = "keep_journal") =>
            AnnotationTools.ReplayMarkup(Sessions, Journal, ProgramId, dryRun, onConflict, ct: Ct);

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

    private static void AssertAccountedFor(object report)
    {
        Assert.True((bool)ToolReply.Field(report, "completed")!);
        var journal = ToolReply.Field(report, "journal")!;
        Assert.Equal(
            (int)ToolReply.Field(journal, "entries")!,
            (int)ToolReply.Field(journal, "records")! + (int)ToolReply.Field(journal, "damaged")! + (int)ToolReply.Field(journal, "superseded")!
                + Total(report, "applied") + Total(report, "existing") + Total(report, "conflict")
                + Total(report, "failed") + Total(report, "unmapped") + Total(report, "refused"));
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
    public async Task A_replay_stops_where_the_journal_refuses_the_line_holding_what_it_displaced()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await AnnotationTools.Rename(bench.Sessions, bench.Journal, bench.ProgramId, "0x" + Sh2Image.LeafOne, "from_journal", Ct);
        await AnnotationTools.Comment(bench.Sessions, bench.Journal, bench.ProgramId, Sh2Image.LeafTwo, "after the rename", "Pre", Ct);
        await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
        await bench.RebuildAsync();
        await bench.WithClientAsync(c => c.RenameSymbolAtAsync(Sh2Image.LeafOne, "from_elsewhere", Ct));

        var stopped = await ReplayOnReadOnlyJournalAsync(bench);

        // The rename went in, and the comment after it, which would have gone in too, waits for a journal that takes lines.
        // The reply says so, as the description's "every line is counted" holds only for a pass that went to the end.
        Assert.False((bool)ToolReply.Field(stopped, "completed")!);
        Assert.Equal(1, Count(stopped, "conflict", "rename"));
        Assert.Equal(0, Total(stopped, "applied"));
        var notice = (string?)ToolReply.Field(stopped, "notice");
        Assert.NotNull(notice);
        Assert.Contains("replaced from_elsewhere", notice, StringComparison.Ordinal);
        Assert.Contains("The pass stopped there", notice, StringComparison.Ordinal);
        // It wrote only a conflict, and still tried to leave its own line.
        Assert.Contains("The journal did not take this pass's replay line", notice, StringComparison.Ordinal);
        Assert.Equal("from_journal", await bench.PrimaryNameAsync(Sh2Image.LeafOne));
        Assert.True(string.IsNullOrEmpty((await bench.WithClientAsync(c => c.GetCommentsAsync(Sh2Image.LeafTwo, Ct))).Pre));

        var rest = await bench.ReplayAsync(dryRun: false);
        Assert.Equal(1, Count(rest, "existing", "rename"));
        Assert.Equal(1, Count(rest, "applied", "comment"));
        Assert.Null(ToolReply.Field(rest, "notice"));
        AssertAccountedFor(rest);
    }

    // A function made inside another takes code out of it, and the notice said it "replaced" that function, which stays.
    [Fact]
    public async Task A_function_carved_out_of_another_says_where_it_took_its_code_from_when_the_journal_refuses_the_line()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, "00002022", "carved", Ct);
        await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
        await bench.RebuildAsync();

        var stopped = await ReplayOnReadOnlyJournalAsync(bench);

        var notice = (string?)ToolReply.Field(stopped, "notice");
        Assert.NotNull(notice);
        Assert.Contains($"the define_function at 2022 took its code out of the function at {Sh2Image.LeafOne},", notice, StringComparison.Ordinal);
        Assert.Equal("carved", await bench.PrimaryNameAsync("00002022"));
    }

    // Where a function already stands, the line only renames it, and the notice said code was carved out of "the function
    // at" the name it had, which no address is.
    [Fact]
    public async Task A_function_line_that_renames_the_function_standing_there_says_it_replaced_its_name_when_the_journal_refuses_the_line()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, "00002022", "carved", Ct);
        await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
        await bench.RebuildAsync();
        await bench.WithClientAsync(c => c.DefineFunctionAsync("00002022", "from_elsewhere", Ct));

        var stopped = await ReplayOnReadOnlyJournalAsync(bench);

        Assert.Equal(1, Count(stopped, "conflict", "define_function"));
        var notice = (string?)ToolReply.Field(stopped, "notice");
        Assert.NotNull(notice);
        Assert.Contains("the define_function at 2022 replaced from_elsewhere,", notice, StringComparison.Ordinal);
        Assert.Equal("carved", await bench.PrimaryNameAsync("00002022"));
    }

    // A read-only file refuses the pass's own line as well, so only a journal that refuses the displaced value alone shows
    // the line a pass cut off leaves, and what an open makes of it (D119, D143).
    [Fact]
    public async Task A_replay_cut_off_by_a_refused_displaced_value_leaves_its_line_as_cut_off_and_an_open_reads_it_so()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await AnnotationTools.Rename(bench.Sessions, bench.Journal, bench.ProgramId, "0x" + Sh2Image.LeafOne, "from_journal", Ct);
        await AnnotationTools.Comment(bench.Sessions, bench.Journal, bench.ProgramId, Sh2Image.LeafTwo, "after the rename", "Pre", Ct);
        await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
        await bench.RebuildAsync();
        await bench.WithClientAsync(c => c.RenameSymbolAtAsync(Sh2Image.LeafOne, "from_elsewhere", Ct));

        bench.Journal.RefuseLine = line => line.Actor == MarkupEntry.ReplayActor ? new IOException("refused by the test") : null;
        var stopped = await bench.ReplayAsync(dryRun: false);
        bench.Journal.RefuseLine = null;

        Assert.Equal(1, Count(stopped, "conflict", "rename"));
        Assert.Equal(0, Total(stopped, "applied"));
        var notice = (string?)ToolReply.Field(stopped, "notice");
        Assert.NotNull(notice);
        Assert.Contains("The pass stopped there", notice, StringComparison.Ordinal);
        Assert.DoesNotContain("this pass's replay line", notice, StringComparison.Ordinal);
        var history = await bench.Journal.ReadAsync(bench.Sha, Ct);
        Assert.DoesNotContain(history, line => line.Actor == MarkupEntry.ReplayActor);
        var cutOff = history[^1];
        Assert.Equal(
            (MarkupEntry.ReplayKind, false, 0, 1),
            (cutOff.Kind, cutOff.DetailFlag("completed"), cutOff.DetailCount("applied"), cutOff.DetailCount("conflicts")));
        // What an open says from that line: both edits may still be missing, and a pass that completes puts them back.
        var prior = MarkupSummary.Of(history);
        Assert.Equal(2, prior.BeforeLastImport);
        Assert.Contains("stopped part way through putting back", prior.Note, StringComparison.Ordinal);

        var rest = await bench.ReplayAsync(dryRun: false);
        Assert.Equal(1, Count(rest, "existing", "rename"));
        Assert.Equal(1, Count(rest, "applied", "comment"));
        Assert.Equal(0, MarkupSummary.Of(await bench.Journal.ReadAsync(bench.Sha, Ct)).BeforeLastImport);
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

    [Fact]
    public async Task A_format_1_comment_finds_its_slot_by_its_text_or_says_it_guessed_one()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await bench.WithClientAsync(c => c.SetCommentAsync(Sh2Image.LeafOne, CommentType.Plate, "old words", Ct));
        var lines = new[]
        {
            $$"""{"ts":"t","sha256":"{{bench.Sha}}","actor":"agent","tool":"comment","action":"comment","address":"0x{{Sh2Image.LeafOne}}","old":null,"new":"old words"}""",
            $$"""{"ts":"t","sha256":"{{bench.Sha}}","actor":"agent","tool":"comment","action":"comment","address":"0x{{Sh2Image.LeafTwo}}","old":null,"new":"lost words"}""",
        };
        await File.AppendAllLinesAsync(bench.Journal.PathFor(bench.Sha), lines, Ct);

        var report = await bench.ReplayAsync(dryRun: false);

        Assert.Equal(1, Count(report, "existing", "comment"));
        Assert.Equal(1, Count(report, "applied", "comment"));
        Assert.Equal(
            [("slot_recovered", "Plate", null), ("slot_assumed", "Eol", true)],
            Rows(report).Select(r => (r.Reason!, r.Slot!, r.Assumed)));
        Assert.Equal("lost words", (await bench.WithClientAsync(c => c.GetCommentsAsync(Sh2Image.LeafTwo, Ct))).Eol);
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

    private static string FormatOneComment(string sha, string address, string text) =>
        $$"""{"ts":"t","sha256":"{{sha}}","actor":"agent","tool":"comment","action":"comment","address":"0x{{address}}","old":null,"new":"{{text}}"}""";

    [Fact]
    public async Task A_format_1_comment_a_later_line_replaced_does_not_come_back()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await bench.WithClientAsync(c => c.SetCommentAsync(Sh2Image.LeafOne, CommentType.Pre, "new words", Ct));
        await File.AppendAllLinesAsync(bench.Journal.PathFor(bench.Sha), [FormatOneComment(bench.Sha, Sh2Image.LeafOne, "old words")], Ct);
        await bench.Journal.AppendCommentAsync(bench.Sha, Sh2Image.LeafOne, "Pre", "old words", "new words");

        var dry = await bench.ReplayAsync(dryRun: true);
        Assert.Equal(1, Count(dry, "existing", "comment"));
        Assert.Equal(0, Total(dry, "applied"));
        Assert.Empty(Rows(dry));
        AssertAccountedFor(dry);

        await bench.ReplayAsync(dryRun: false);
        var comments = await bench.WithClientAsync(c => c.GetCommentsAsync(Sh2Image.LeafOne, Ct));
        Assert.Equal(("", "new words"), (comments.Eol, comments.Pre));
    }

    // A later line that says it replaced nothing wrote another slot than a format 1 comment's, so the format 1 one goes on
    // Eol where no other line takes it, as on a store rebuilt with neither, and the two stand as live left them.
    [Fact]
    public async Task A_format_1_comment_beside_a_later_comment_in_another_slot_goes_on_Eol()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await bench.WithClientAsync(c => c.SetCommentAsync(Sh2Image.LeafOne, CommentType.Pre, "new words", Ct));
        await File.AppendAllLinesAsync(bench.Journal.PathFor(bench.Sha), [FormatOneComment(bench.Sha, Sh2Image.LeafOne, "old words")], Ct);
        await bench.Journal.AppendCommentAsync(bench.Sha, Sh2Image.LeafOne, "Pre", null, "new words");

        var dry = await bench.ReplayAsync(dryRun: true);
        var wet = await bench.ReplayAsync(dryRun: false);

        foreach (var report in new[] { dry, wet })
        {
            Assert.Equal((1, 1), (Count(report, "applied", "comment"), Count(report, "existing", "comment")));
            var row = Assert.Single(Rows(report));
            Assert.Equal(("applied", "slot_assumed", "Eol", true), (row.Outcome, row.Reason, row.Slot, row.Assumed));
            AssertAccountedFor(report);
        }
        var comments = await bench.WithClientAsync(c => c.GetCommentsAsync(Sh2Image.LeafOne, Ct));
        Assert.Equal(("old words", "new words"), (comments.Eol, comments.Pre));
    }

    // Eol is the one slot a replay can give a format 1 comment, and a later line there that says it replaced nothing
    // holds it, so the format 1 words were elsewhere: a row names them, and nothing is guessed, in a dry run as in a wet
    // one. A correction line naming their slot settles it.
    [Fact]
    public async Task A_format_1_comment_whose_Eol_another_line_takes_is_a_row_and_no_guess()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await bench.WithClientAsync(c => c.SetCommentAsync(Sh2Image.LeafOne, CommentType.Eol, "new words", Ct));
        await File.AppendAllLinesAsync(bench.Journal.PathFor(bench.Sha), [FormatOneComment(bench.Sha, Sh2Image.LeafOne, "old words")], Ct);
        await bench.Journal.AppendCommentAsync(bench.Sha, Sh2Image.LeafOne, "Eol", null, "new words");

        foreach (var dryRun in new[] { true, false })
        {
            var report = await bench.ReplayAsync(dryRun);
            Assert.Equal(0, Total(report, "applied"));
            var row = Assert.Single(Rows(report));
            Assert.Equal(("failed", "slot_ambiguous", "old words"), (row.Outcome, row.Reason, row.Wanted));
            AssertAccountedFor(report);
        }
        var comments = await bench.WithClientAsync(c => c.GetCommentsAsync(Sh2Image.LeafOne, Ct));
        Assert.Equal(("new words", ""), (comments.Eol, comments.Pre));

        await File.AppendAllLinesAsync(
            bench.Journal.PathFor(bench.Sha),
            [$$"""{"v":2,"ts":"2026-01-02T03:04:05Z","kind":"correction","actor":"you","of":"comment","address":"{{Sh2Image.LeafOne}}","slot":"Pre"}"""],
            Ct);
        var settled = await bench.ReplayAsync(dryRun: false);
        Assert.Empty(Rows(settled));
        Assert.Equal((1, 1), (Count(settled, "applied", "comment"), Count(settled, "existing", "comment")));
        Assert.Equal("old words", (await bench.WithClientAsync(c => c.GetCommentsAsync(Sh2Image.LeafOne, Ct))).Pre);
    }

    [Fact]
    public async Task A_guessed_slot_holding_words_nobody_recorded_is_a_conflict()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await bench.WithClientAsync(c => c.SetCommentAsync(Sh2Image.LeafOne, CommentType.Eol, "unrecorded", Ct));
        await File.AppendAllLinesAsync(bench.Journal.PathFor(bench.Sha), [FormatOneComment(bench.Sha, Sh2Image.LeafOne, "lost words")], Ct);

        var kept = await bench.ReplayAsync(dryRun: false, onConflict: "keep_program");

        var row = Assert.Single(Rows(kept));
        Assert.Equal(("conflict", "value_differs", "Eol", true, "unrecorded", "program"), (row.Outcome, row.Reason, row.Slot!, row.Assumed, row.Current, row.Kept));
        Assert.Equal("unrecorded", (await bench.WithClientAsync(c => c.GetCommentsAsync(Sh2Image.LeafOne, Ct))).Eol);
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
        await bench.Journal.AppendSetTypeAsync(bench.Sha, Sh2Image.LeafOne, "/dword", "none", null, "dword");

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
        await bench.Journal.AppendSetTypeAsync(bench.Sha, "0000201e", "/dword", "none", null, "dword");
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

    [Theory]
    [InlineData("keep_journal")]
    [InlineData("keep_program")]
    public async Task A_type_taking_the_journals_own_earlier_type_is_no_conflict_and_a_second_replay_is_quiet(string onConflict)
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await bench.Journal.AppendSetTypeAsync(bench.Sha, "0x2052", "/ushort", "none", null, "ushort");
        await bench.Journal.AppendSetTypeAsync(bench.Sha, Sh2Image.MarkerOne, "/dword", "none", null, "dword");

        var dry = await bench.ReplayAsync(dryRun: true, onConflict);
        var real = await bench.ReplayAsync(dryRun: false, onConflict);

        Assert.Equal(Total(dry, "applied"), Total(real, "applied"));
        Assert.Empty(Rows(real));
        Assert.Equal("dword", (await bench.WithClientAsync(c => c.GetDataAtAsync(Sh2Image.MarkerOne, Ct))).DataType);

        var second = await bench.ReplayAsync(dryRun: true, onConflict);

        // The lines hold no length, so the dword's is read from the program, and the ushort's place inside it is superseded.
        Assert.Empty(Rows(second));
        Assert.Equal((0, 1, 1), (Total(second, "applied"), Total(second, "existing"), (int)ToolReply.Field(ToolReply.Field(second, "journal")!, "superseded")!));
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

        Assert.Empty(Rows(report));
        Assert.Equal(1, Count(report, "applied", "set_type"));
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
    [InlineData("keep_journal", true)]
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
        await bench.Journal.AppendSetTypeAsync(bench.Sha, Sh2Image.MarkerOne, "/dword", "none", null, "dword");

        var kept = await bench.ReplayAsync(dryRun: false, onConflict: "keep_program");

        var row = Assert.Single(Rows(kept));
        Assert.Equal(("data_in_range", "program"), (row.Reason, row.Kept));
        Assert.Contains("ushort at", row.Current, StringComparison.Ordinal);
        Assert.Equal("ushort", (await bench.WithClientAsync(c => c.GetDataAtAsync("0x2052", Ct))).DataType);
    }

    // A type whose data took a place another line typed, laid again shorter, leaves that place empty. Folded to each
    // place's last line, the taken place's line came back. Its line names the place it took, as a server before set_type
    // wrote a length did, and past the eight it names its length reaches the place: the line's own, or where such a
    // server wrote none, the length its type takes there, read from the program, on the one that carries it too.
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, true)]
    [InlineData(true, false)]
    public async Task A_place_whose_data_a_later_type_took_stays_empty_on_a_rebuilt_project_where_that_type_is_laid_shorter(bool pastTheNames, bool lengthWritten)
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        string[] places = pastTheNames ? [.. Enumerable.Range(0xc1, 9).Select(at => $"0x20{at:x2}")] : ["0x20c4"];
        (string Place, string Type)[] calls = pastTheNames
            ? [.. places.Select(place => (place, "char")), ("0x20c0", "char[16]"), ("0x20c0", "char")]
            : [("0x20c4", "int"), ("0x20c0", "int[2]"), ("0x20c0", "short")];
        foreach (var (place, type) in calls)
        {
            if (lengthWritten)
            {
                await AnnotationTools.SetType(bench.Sessions, bench.Journal, bench.ProgramId, place, type, Ct);
                continue;
            }
            // The line such a server wrote for the call, with no length.
            var applied = await bench.WithClientAsync(c => c.ApplyDataTypeAsync(place, type, Ct));
            await bench.Journal.AppendSetTypeAsync(bench.Sha, place, applied.ResolvedPath, applied.Displaced, applied.Replaced, type);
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

    // A format 1 bookmark line recorded no category: the bookmark of its type holding its text is the one it made, in the
    // category it stands in, and a replay neither writes it again nor puts another beside it.
    [Fact]
    public async Task A_format_1_bookmark_line_finds_its_bookmark_in_any_category()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await bench.WithClientAsync(c => c.SetBookmarkAsync(Sh2Image.LeafOne, "look here", "probe", BookmarkType.Note, Ct));
        await File.AppendAllLinesAsync(
            bench.Journal.PathFor(bench.Sha),
            [$$"""{"ts":"t","sha256":"{{bench.Sha}}","actor":"agent","tool":"bookmark","action":"bookmark","address":"0x{{Sh2Image.LeafOne}}","old":null,"new":"look here"}"""],
            Ct);

        var dry = await bench.ReplayAsync(dryRun: true);
        var wet = await bench.ReplayAsync(dryRun: false);

        Assert.Empty(Rows(wet));
        Assert.Equal((0, 1), (Total(dry, "applied"), Count(dry, "existing", "bookmark")));
        Assert.Equal((0, 1), (Total(wet, "applied"), Count(wet, "existing", "bookmark")));
        var bookmark = Assert.Single(await bench.WithClientAsync(c => c.GetBookmarksAsync(Sh2Image.LeafOne, Ct)));
        Assert.Equal(("probe", "look here"), (bookmark.Category, bookmark.Comment));
    }

    private static string FormatOneBookmark(string sha, string address, string? note, string? old = null) =>
        $$"""{"ts":"t","sha256":"{{sha}}","actor":"agent","tool":"bookmark","action":"bookmark","address":"0x{{address}}","old":{{(old is null ? "null" : $"\"{old}\"")}},"new":{{(note is null ? "null" : $"\"{note}\"")}}}""";

    // The empty category is the one a replay can give a format 1 bookmark, and a later line there holds it: the format 1
    // words stand elsewhere live, so on a rebuilt store a row names them, in a dry run as in a wet one, and the later
    // line's bookmark is not taken for theirs. On live they are found where they stand.
    [Fact]
    public async Task A_format_1_bookmark_whose_empty_category_another_line_takes_is_a_row_and_no_guess()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await bench.WithClientAsync(c => c.SetBookmarkAsync(Sh2Image.LeafOne, "look here", "probe", BookmarkType.Note, Ct));
        await File.AppendAllLinesAsync(bench.Journal.PathFor(bench.Sha), [FormatOneBookmark(bench.Sha, Sh2Image.LeafOne, "look here")], Ct);
        await AnnotationTools.Bookmark(bench.Sessions, bench.Journal, bench.ProgramId, Sh2Image.LeafOne, "later words", null, Ct);

        var live = await bench.ReplayAsync(dryRun: true);
        Assert.Equal((0, 2), (Total(live, "applied"), Count(live, "existing", "bookmark")));
        Assert.Empty(Rows(live));

        await bench.RebuildAsync();
        var dry = await bench.ReplayAsync(dryRun: true);
        var wet = await bench.ReplayAsync(dryRun: false);
        var again = await bench.ReplayAsync(dryRun: false);

        foreach (var report in new[] { dry, wet, again })
        {
            var row = Assert.Single(Rows(report));
            Assert.Equal(("failed", "category_ambiguous", "look here"), (row.Outcome, row.Reason, row.Wanted));
            AssertAccountedFor(report);
        }
        Assert.Equal((1, 1), (Count(dry, "applied", "bookmark"), Count(wet, "applied", "bookmark")));
        Assert.Equal((0, 1), (Total(again, "applied"), Count(again, "existing", "bookmark")));
        var bookmark = Assert.Single(await bench.WithClientAsync(c => c.GetBookmarksAsync(Sh2Image.LeafOne, Ct)));
        Assert.Equal(("", "later words"), (bookmark.Category, bookmark.Comment));
    }

    // A later bookmark line of its type that says it replaced nothing says so over a bookmark with no note too, so one
    // with no note from a format 1 line may stand in another category or may be gone: a replay never writes it, and a row
    // says so, existing and assumed where the program holds a bookmark of its type there, failed where it holds none.
    [Fact]
    public async Task A_format_1_bookmark_with_no_note_a_later_line_may_have_replaced_is_a_row_and_never_written()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await bench.WithClientAsync(c => c.SetBookmarkAsync(Sh2Image.LeafOne, "", "", BookmarkType.Note, Ct));
        await bench.WithClientAsync(c => c.SetBookmarkAsync(Sh2Image.LeafOne, "a", "x", BookmarkType.Note, Ct));
        await File.AppendAllLinesAsync(
            bench.Journal.PathFor(bench.Sha),
            [FormatOneBookmark(bench.Sha, Sh2Image.LeafOne, null), FormatOneBookmark(bench.Sha, Sh2Image.LeafOne, "a")],
            Ct);

        foreach (var dryRun in new[] { true, false })
        {
            var live = await bench.ReplayAsync(dryRun);
            Assert.Equal((0, 2), (Total(live, "applied"), Count(live, "existing", "bookmark")));
            var row = Assert.Single(Rows(live));
            Assert.Equal(("existing", "maybe_replaced", true, ""), (row.Outcome, row.Reason, row.Assumed, row.Wanted));
        }

        await bench.RebuildAsync();
        var dry = await bench.ReplayAsync(dryRun: true);
        var wet = await bench.ReplayAsync(dryRun: false);
        foreach (var report in new[] { dry, wet })
        {
            Assert.Equal((1, 1), (Count(report, "applied", "bookmark"), Count(report, "failed", "bookmark")));
            var row = Assert.Single(Rows(report));
            Assert.Equal(("failed", "maybe_replaced", null, ""), (row.Outcome, row.Reason, row.Assumed, row.Wanted));
        }
        var bookmark = Assert.Single(await bench.WithClientAsync(c => c.GetBookmarksAsync(Sh2Image.LeafOne, Ct)));
        Assert.Equal(("", "a"), (bookmark.Category, bookmark.Comment));
    }

    // The bookmarks of one type at an address are placed from one read taken before the pass writes any, so a bookmark
    // an earlier line of the same pass wrote is not taken for the one a later line may have replaced: a dry run and a wet
    // one name it alike.
    [Fact]
    public async Task A_format_1_bookmark_with_no_note_is_placed_from_the_program_before_the_pass_wrote()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await AnnotationTools.Bookmark(bench.Sessions, bench.Journal, bench.ProgramId, Sh2Image.LeafOne, "a", "x", Ct);
        await bench.WithClientAsync(c => c.SetBookmarkAsync(Sh2Image.LeafOne, "d", "", BookmarkType.Note, Ct));
        await File.AppendAllLinesAsync(
            bench.Journal.PathFor(bench.Sha),
            [FormatOneBookmark(bench.Sha, Sh2Image.LeafOne, null), FormatOneBookmark(bench.Sha, Sh2Image.LeafOne, "d")],
            Ct);

        var live = await bench.ReplayAsync(dryRun: true);
        Assert.Equal((0, 3), (Total(live, "applied"), Count(live, "existing", "bookmark")));
        var onLive = Assert.Single(Rows(live));
        Assert.Equal(("existing", "maybe_replaced", true), (onLive.Outcome, onLive.Reason, onLive.Assumed));

        await bench.RebuildAsync();
        var dry = await bench.ReplayAsync(dryRun: true);
        var wet = await bench.ReplayAsync(dryRun: false);
        foreach (var report in new[] { dry, wet })
        {
            Assert.Equal((2, 1), (Count(report, "applied", "bookmark"), Count(report, "failed", "bookmark")));
            var row = Assert.Single(Rows(report));
            Assert.Equal(("failed", "maybe_replaced", null, ""), (row.Outcome, row.Reason, row.Assumed, row.Wanted));
        }
        var bookmarks = await bench.WithClientAsync(c => c.GetBookmarksAsync(Sh2Image.LeafOne, Ct));
        Assert.Equal([("", "d"), ("x", "a")], bookmarks.Select(b => (b.Category, b.Comment)).Order());
    }

    // The calls of the field journals, each line as the release wrote it: replayed on the program that carries them and on
    // a rebuilt one, every place stands as live left it, nothing fails or conflicts, and a second pass applies nothing.
    // 0.7.0's lines name nothing their clear took elsewhere and a candidate's at most eight, with no length, so a place
    // such a line took comes back unless the length its type takes is read from the program. rc.2's clears of what the
    // journal typed are its own past. A define_struct line after a 0.7.0 journal makes each of its set_type lines a step.
    [Theory]
    [InlineData(OlderJournals.V070, false)]
    [InlineData(OlderJournals.Rc1, false)]
    [InlineData(OlderJournals.Rc2, false)]
    [InlineData(OlderJournals.V070, true)]
    public async Task A_journal_a_release_wrote_replays_as_live_left_it_on_its_own_program_and_on_a_rebuilt_one(string writer, bool typeLineAfter)
    {
        await using var bench = OlderJournals.FieldBench();
        await bench.OpenAsync();
        var files = MarkupJournalFiles.Of(bench);
        var opened = File.ReadAllLines(files.Flat).Length;
        await OlderJournals.OlderTypesAsync(bench);
        if (writer == OlderJournals.Rc2)
        {
            await OlderJournals.OlderClearsAsync(bench);
        }
        OlderJournals.Rewrite(files, opened, writer);
        if (typeLineAfter)
        {
            await AnnotationTools.DefineStruct(bench.Sessions, bench.Journal, bench.ProgramId, "Rec", [new(0, "int", "a"), new(4, "int", "b")], ct: Ct);
        }
        Task<string> PlacesAsync() => bench.WithClientAsync(async c =>
        {
            var standing = new List<string>();
            foreach (var at in OlderJournals.FieldPlaces)
            {
                var data = await c.GetDataAtAsync(at, Ct);
                standing.Add($"{at}: {data.DataType} of {data.Length}");
            }
            return string.Join("\n", standing);
        });
        Task<object> ReplayAsync(bool dryRun) => AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun, ct: Ct);
        var live = await PlacesAsync();

        foreach (var dryRun in new[] { true, false, false })
        {
            var carried = await ReplayAsync(dryRun);
            Assert.Equal((0, 0, 0), (Total(carried, "failed"), Total(carried, "conflict"), Total(carried, "applied")));
        }
        Assert.Equal(live, await PlacesAsync());

        await bench.RebuildAsync();
        var dry = await ReplayAsync(dryRun: true);
        var wet = await ReplayAsync(dryRun: false);

        // A dry run makes no function, so the name for it is counted as a label's, with a row saying so.
        Assert.Equal((0, 0), (Total(dry, "failed"), Total(dry, "conflict")));
        Assert.Equal((0, 0), (Total(wet, "failed"), Total(wet, "conflict")));
        Assert.Equal(StructBench.Bucket(dry, "applied"), StructBench.Bucket(wet, "applied"));
        Assert.Equal(live, await PlacesAsync());
        var second = await ReplayAsync(dryRun: false);
        Assert.Equal((0, 0, 0), (Total(second, "failed"), Total(second, "conflict"), Total(second, "applied")));
        Assert.Equal(live, await PlacesAsync());
    }

    [Fact]
    public async Task A_type_the_program_cannot_resolve_is_a_failed_row_with_the_engines_words()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await bench.Journal.AppendSetTypeAsync(bench.Sha, Sh2Image.MarkerOne, "/made_by_a_script", "none", null, "made_by_a_script");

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

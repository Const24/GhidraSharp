using System.Globalization;
using System.Text.Json;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>
/// What an open says about earlier markup. A journal is a log of what happened, so the counts have to
/// separate what is in this project from what cannot be, and from what nobody recorded.
/// </summary>
public sealed class MarkupSummaryTests
{
    private static MarkupEntry Edit(string kind = "rename", int version = 2, string ts = "t") =>
        new() { Version = version, Timestamp = ts, Kind = kind, Actor = "agent" };

    private static MarkupEntry Line(string kind, string actor = "agent", string ts = "t") =>
        new() { Version = 2, Timestamp = ts, Kind = kind, Actor = actor };

    // A journal written as its kinds in order: "edit" is a format 2 edit, "v1_edit" a format 1 one,
    // "migrated_import" the line a migration appends, and "cut_off_replay" a replay that did not complete; any other
    // word is a line of that kind, a "replay" one that completed.
    private static MarkupSummary Summary(string journal) =>
        MarkupSummary.Of([.. journal.Split(' ').Select(word => word switch
        {
            "edit" => Edit(),
            "v1_edit" => Edit(version: 1),
            "migrated_import" => Line("import", actor: "migration"),
            "cut_off_replay" => Line("replay") with { Details = new() { ["completed"] = JsonSerializer.SerializeToElement(false) } },
            _ => Line(word),
        })]);

    // Only the counts that are not zero, so a row says everything the summary holds about its edits.
    private static string Counts(MarkupSummary summary) =>
        string.Join(", ", new (string Name, int Count)[]
        {
            ("edits", summary.Edits),
            ("unsaved", summary.Unsaved),
            ("lost", summary.Lost),
            ("save_unknown", summary.SaveUnknown),
            ("before_last_import", summary.BeforeLastImport),
            ("replayed", summary.Replayed),
            ("freshly_imported", summary.FreshlyImported ? 1 : 0),
        }.Where(count => count.Count > 0).Select(count => $"{count.Name} {count.Count}"));

    private const string Sha = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

    // Two edits, a new import, then the replay line, written by the journal so that the fields read are the ones a replay writes.
    private static async Task<MarkupSummary> AfterReplayAsync(bool completed, int applied, int conflicts, string onConflict)
    {
        var root = Directory.CreateTempSubdirectory("ghs_summary_unit_").FullName;
        try
        {
            using var journal = new MarkupJournal(root);
            await journal.AppendRenameAsync(Sha, "1000", "FUN_1000", "one");
            await journal.AppendRenameAsync(Sha, "2000", "FUN_2000", "two");
            await journal.AppendImportAsync(Sha, new ImportOutcome(
                Analyzed: true, FunctionsBeforeAnalysis: 1, FunctionsAfterAnalysis: 2, Program: "image.bin",
                Processor: "SuperH:BE:32:SH-2", Compiler: "default", Base: "0", Entry: "0x0", EngineVersion: "12.2"));
            await journal.AppendReplayAsync(Sha, "journal", "report", onConflict, completed, applied, conflicts);
            return MarkupSummary.Of(await journal.ReadAsync(Sha, TestContext.Current.CancellationToken));
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch (IOException) { /* best effort */ }
        }
    }

    [Theory]
    // A pass cut off, by its caller, a dead JVM or a journal that refused a displaced value, put back some at most: any
    // replay line used to clear before_last_import, so one that wrote a single conflict read as having put back all.
    [InlineData(false, 0, 1, "keep_journal", "edits 2, unsaved 1, before_last_import 2, replayed 1")]
    [InlineData(false, 1, 0, "keep_journal", "edits 2, unsaved 1, before_last_import 2, replayed 1")]
    // A conflict kept for the journal is a write, as unsaved as an applied line; one kept for the program wrote nothing.
    [InlineData(true, 1, 1, "keep_journal", "edits 2, unsaved 2, replayed 2")]
    [InlineData(true, 1, 1, "keep_program", "edits 2, unsaved 1, replayed 1")]
    public async Task A_replay_counts_what_it_wrote_and_clears_what_is_missing_only_if_it_completed(
        bool completed, int applied, int conflicts, string onConflict, string counts) =>
        Assert.Equal(counts, Counts(await AfterReplayAsync(completed, applied, conflicts, onConflict)));

    [Fact]
    public async Task After_a_replay_cut_off_the_note_says_it_stopped_part_way_and_what_puts_the_rest_back()
    {
        var note = (await AfterReplayAsync(completed: false, applied: 0, conflicts: 1, "keep_journal")).Note;

        Assert.Contains(
            "Edits from before the last import, which the last replay_markup stopped part way through putting back, so some may not be in this project until a replay_markup completes: 2.",
            note,
            StringComparison.Ordinal);
    }

    [Fact]
    public void On_a_copy_the_unsaved_line_points_at_the_program_it_was_taken_of_and_the_note_says_what_the_copy_holds()
    {
        // The journal is the parent's, and so is the session an unsaved edit lives in: list_programs shows the copy clean,
        // so "gone unless ... this program" said of a live edit that it was lost.
        IReadOnlyList<MarkupEntry> entries = [Line("import"), Line("writable_open"), Edit("rename")];

        var onProgram = MarkupSummary.Of(entries, null, []).Note;
        var onCopy = MarkupSummary.Of(entries, null, [], new MarkupSummary.CopyOf("prog_parent", AsImported: false, Start)).Note;
        var asImported = MarkupSummary.Of(entries, null, [], new MarkupSummary.CopyOf("prog_parent", AsImported: true, Start)).Note;

        Assert.Contains("gone unless list_programs shows unsaved_changes on this program: 1.", onProgram, StringComparison.Ordinal);
        Assert.DoesNotContain("on this program", onCopy, StringComparison.Ordinal);
        Assert.Contains(
            "which this copy does not hold: they are alive only while list_programs shows unsaved_changes on 'prog_parent': 1.",
            onCopy,
            StringComparison.Ordinal);
        Assert.Contains("a copy of 'prog_parent' as its project was last saved", onCopy, StringComparison.Ordinal);
        Assert.Contains("a copy of 'prog_parent' as its import left it", asImported, StringComparison.Ordinal);
        Assert.Contains("none of the edits, script runs or analyses counted are in this copy", asImported, StringComparison.Ordinal);

        // A snapshot has its parent's own program_id, so list_programs on that id here is the copy: the edit lives in the
        // process holding the project.
        var snapshot = MarkupSummary.Of(entries, null, [], new MarkupSummary.CopyOf("prog_parent", AsImported: false, Start, Snapshot: true, HeldByAnotherProcess: true)).Note;
        Assert.Contains(
            "which this copy does not hold: they are alive only in the process that holds the project, while list_programs there shows unsaved_changes on 'prog_parent': 1.",
            snapshot,
            StringComparison.Ordinal);
        Assert.Contains("a copy of its project as last saved, which another process holds open", snapshot, StringComparison.Ordinal);
    }

    // A snapshot is taken whoever holds the project, nobody too: then no process has the edit, and the line that sent its
    // reader to one named a holder that did not exist.
    [Fact]
    public void A_snapshot_no_process_held_says_its_unsaved_edit_is_gone_and_one_it_could_not_tell_says_if()
    {
        IReadOnlyList<MarkupEntry> entries = [Line("import"), Line("writable_open"), Edit("rename", ts: Minute(0))];

        var unheld = MarkupSummary.Of(entries, null, [], new MarkupSummary.CopyOf("prog_parent", AsImported: false, Start, Snapshot: true, HeldByAnotherProcess: false)).Note;
        var untold = MarkupSummary.Of(entries, null, [], new MarkupSummary.CopyOf("prog_parent", AsImported: false, Start, Snapshot: true)).Note;

        Assert.Contains("a copy of its project as last saved, which no process held open as it was taken", unheld, StringComparison.Ordinal);
        Assert.Contains(
            "Edits with no save after them, which this copy does not hold: no process held the project as the copy was taken, so they are gone: 1.",
            unheld,
            StringComparison.Ordinal);
        Assert.DoesNotContain("another process holds", unheld, StringComparison.Ordinal);
        Assert.DoesNotContain("the process that holds", unheld, StringComparison.Ordinal);
        Assert.Contains("taken where this server could not tell whether another process held it open", untold, StringComparison.Ordinal);
        Assert.Contains(
            "they are alive only in a process that holds the project, if one does, while list_programs there shows unsaved_changes on 'prog_parent': 1.",
            untold,
            StringComparison.Ordinal);
    }

    [Fact]
    public void Only_lines_about_the_journal_itself_leave_nothing_to_say()
    {
        // The first open of a binary writes its import line and then reads the journal back, and
        // that open has nothing to report: the field exists for the open where it matters.
        var summary = MarkupSummary.Of(
        [
            Line("import"),
            Line("writable_open"),
            Line("save"),
            Line("script_result"),
            Line("correction", actor: "migration"),
            Line("import", actor: "migration"),
        ]);

        Assert.Equal(0, summary.Edits);
        Assert.False(summary.HasAnything);
    }

    [Fact]
    public void Every_kind_of_typed_edit_counts_and_a_script_counts_apart()
    {
        var summary = MarkupSummary.Of(
        [
            Edit("rename"), Edit("comment"), Edit("bookmark"), Edit("set_type"),
            Line("run_script", ts: "newest"), Line("script_result", ts: "not an event of its own"),
        ]);

        Assert.Equal(4, summary.Edits);
        Assert.Equal(1, summary.Scripts);
        Assert.True(summary.HasAnything);
        Assert.Equal("newest", summary.Last);
    }

    [Fact]
    public void A_journal_of_nothing_but_scripts_still_has_something_to_say()
    {
        // A script may have rebased the program, and the opener would have no other way to know.
        var summary = MarkupSummary.Of([Line("run_script")]);

        Assert.Equal(0, summary.Edits);
        Assert.True(summary.HasAnything);
    }

    [Fact]
    public void A_run_of_analyze_counts_apart_and_the_project_is_no_longer_fresh()
    {
        // What a run made sits in the program as an edit does, and no replay makes it again, so the opener hears of it.
        var summary = Summary("import analyze");

        Assert.Equal((0, 1, false), (summary.Edits, summary.Analyses, summary.FreshlyImported));
        Assert.True(summary.HasAnything);
        Assert.Contains("replay_markup does not run them again: 1.", summary.Note, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("edit edit save edit", "edits 3, unsaved 1")]
    // The edits died with their JVM, unseen by the log: a forced close, a kill, a dead process. The
    // save after the next open has nothing to do, and it must not read as having saved them.
    [InlineData("writable_open edit edit writable_open save edit save", "edits 3, lost 2")]
    [InlineData("writable_open edit save writable_open edit", "edits 2, unsaved 1")]
    // A kill can land after the save reached the project and before its line, and those edits read back.
    // "Not in this project" was a flat falsehood about them, and it stayed in the count for good.
    [InlineData("writable_open edit edit save_attempt edit writable_open", "edits 3, lost 1, save_unknown 2")]
    // No later JVM has spoken yet, and still nothing says those two are gone.
    [InlineData("writable_open edit edit save_attempt edit", "edits 3, unsaved 1, save_unknown 2")]
    [InlineData("writable_open edit save_attempt save writable_open", "edits 1")]
    [InlineData("writable_open edit writable_open edit import writable_open", "edits 2, before_last_import 2, freshly_imported 1")]
    // Format 1 recorded no saves, so those sessions may have saved, and a save now says nothing about them.
    [InlineData("v1_edit writable_open", "edits 1, save_unknown 1")]
    [InlineData("v1_edit v1_edit save edit", "edits 3, unsaved 1, save_unknown 2")]
    // A project imported after every edit cannot hold any of them, whatever became of them; a replay puts back all but
    // the format 1 one.
    [InlineData("import edit v1_edit save edit run_script import", "edits 3, before_last_import 2, freshly_imported 1")]
    // Anything since the import, an edit or a script, means the project is no longer fresh.
    [InlineData("edit import edit", "edits 2, unsaved 1, before_last_import 1")]
    [InlineData("edit import run_script", "edits 1, before_last_import 1")]
    [InlineData("edit import damaged_line", "edits 1, before_last_import 1")]
    // Appended once to an existing log to record where an existing project was placed: the edits above it
    // are in that project, not lost to a re-import.
    [InlineData("v1_edit migrated_import", "edits 1, save_unknown 1")]
    [InlineData("import edit", "edits 1, unsaved 1")]
    public void An_edit_is_counted_by_what_became_of_it(string journal, string counts) =>
        Assert.Equal(counts, Counts(Summary(journal)));

    [Theory]
    // A replay never applies an edit in another form, so before_last_import counting a 0.7.0 one promised it back, and a
    // completed replay then cleared the count while that edit was still not in the project.
    [InlineData("v1_edit import edit", "edits 2, unsaved 1")]
    [InlineData("v1_edit import edit replay", "edits 2, unsaved 1")]
    [InlineData("v1_edit edit import edit cut_off_replay", "edits 3, unsaved 1, before_last_import 1")]
    public void An_edit_in_another_form_above_the_import_is_counted_apart_from_what_a_replay_puts_back(string journal, string counts)
    {
        var summary = Summary(journal);

        Assert.Equal(counts, Counts(summary));
        Assert.Contains("which replay_markup names by a row and never applies: 1.", summary.Note, StringComparison.Ordinal);
    }

    // Left out of before_last_import, an edit in another form above the import was counted only as one a replay never
    // applies, and no sentence said that its markup is not in this project.
    [Theory]
    [InlineData("v1_edit import edit", 1, 1)]
    [InlineData("v1_edit import edit replay", 1, 1)]
    [InlineData("v1_edit v1_edit import v1_edit edit", 3, 2)]
    [InlineData("import v1_edit edit", 1, 0)]
    public void The_note_says_how_many_edits_in_another_form_stand_above_the_last_import(string journal, int otherForm, int above)
    {
        var note = Summary(journal).Note;

        const string Above = "Of those, the ones from before the last import, which are not in this project";
        Assert.Contains($"never applies: {otherForm}.", note, StringComparison.Ordinal);
        if (above == 0)
        {
            Assert.DoesNotContain(Above, note, StringComparison.Ordinal);
        }
        else
        {
            Assert.Contains($"never applies: {otherForm}. {Above}: {above}.", note, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData("writable_open edit edit writable_open save edit save", "Edits that no save reached before the JVM holding them went away, so they are not in this project: 2.")]
    [InlineData("import edit save import", "none of that markup is in it")]
    [InlineData("edit import edit", "Edits from before the last import, which are not in this project until replay_markup puts them back: 1.")]
    [InlineData("edit run_script", "Edits with no save after them, gone unless list_programs shows unsaved_changes on this program: 1.")]
    public void The_note_names_each_count(string journal, string sentence) =>
        Assert.Contains(sentence, Summary(journal).Note, StringComparison.Ordinal);

    [Fact]
    public void Format_1_is_not_promised_what_its_lines_never_recorded()
    {
        var format1 = MarkupSummary.Of([Edit(version: 1)]).Note;
        Assert.DoesNotContain("says what it replaced", format1, StringComparison.Ordinal);
        Assert.Contains("names no slot or category", format1, StringComparison.Ordinal);
        Assert.DoesNotContain("old_captured", format1, StringComparison.Ordinal);
        Assert.Contains("whether they reached this project is unknown", format1, StringComparison.Ordinal);
        Assert.Contains("which replay_markup names by a row and never applies: 1.", format1, StringComparison.Ordinal);

        var format2 = MarkupSummary.Of([Edit()]).Note;
        Assert.Contains("says what it replaced", format2, StringComparison.Ordinal);
        Assert.DoesNotContain("v:1", format2, StringComparison.Ordinal);
        Assert.DoesNotContain("never applies", format2, StringComparison.Ordinal);
    }

    [Fact]
    public void The_note_says_where_to_read_and_what_a_script_line_cannot_tell()
    {
        var note = MarkupSummary.Of([Edit(), Line("run_script")]).Note;

        Assert.Contains("markup_history", note, StringComparison.Ordinal);
        Assert.Contains("A script's effects are not recorded", note, StringComparison.Ordinal);
    }

    private static readonly DateTime Start = new(2026, 11, 1, 10, 0, 0, DateTimeKind.Utc);

    private static string Minute(double minutes) => Start.AddMinutes(minutes).ToString("o", CultureInfo.InvariantCulture);

    private static JsonElement Text(string text) => JsonSerializer.SerializeToElement(text);

    // A journal written as "kind@minute" words, "kind@?" for a line whose time no reader can read, and "import@minute=minute"
    // for an import line that says when its record was written. A "replay" is one that wrote one edit.
    private static List<MarkupEntry> Timed(string journal) =>
        [.. journal.Split(' ').Select(word =>
        {
            var (kind, when) = (word[..word.IndexOf('@')], word[(word.IndexOf('@') + 1)..]);
            var (written, importedAt) = when.Split('=') is [var w, var a] ? (w, a) : (when, null);
            return new MarkupEntry
            {
                Version = 2,
                Timestamp = written == "?" ? "no time" : Minute(double.Parse(written, CultureInfo.InvariantCulture)),
                Kind = kind,
                Actor = "agent",
                Details = kind == "replay"
                    ? new() { ["applied"] = JsonSerializer.SerializeToElement(1) }
                    : importedAt is null ? null : new() { ["imported_at"] = Text(Minute(double.Parse(importedAt, CultureInfo.InvariantCulture))) },
            };
        })];

    // Such a journal, with the store's record of its entry's import, made that many minutes in, or none.
    private static MarkupSummary Summary(string journal, double? storeImportedAt) =>
        MarkupSummary.Of(
            Timed(journal),
            storeImportedAt is { } at ? new AnalysisStore.ImportProvenance(Start.AddMinutes(at), "GhidraSharp BatchExtractor", 1, Start, "host") : null,
            []);

    private const double Taken = 2;

    private static string NoteOnCopy(string journal, bool snapshot = true, bool asImported = false, bool? held = true) =>
        MarkupSummary.Of(Timed(journal), null, [], new MarkupSummary.CopyOf("prog_parent", asImported, Start.AddMinutes(Taken), snapshot, held)).Note;

    private const string SavedSince = "Edits, script runs and analyses saved after this copy was taken, which it does not hold: ";

    // The journal is the project's, and a save in it says nothing of a copy taken before: the count of edits with no save
    // after them went to nothing at the holder's save, and with it the one word that the copy lacked them (D262). Each copy
    // here is taken at minute 2.
    [Theory]
    [InlineData("rename@1 save@3", 1)]
    // The line follows the save to disk, so one written at the very time of the copy is of a save the copy holds.
    [InlineData("rename@1 save@2", 0)]
    [InlineData("rename@1 save@1.5 comment@1.7 save@3 bookmark@4 save@5", 2)]
    [InlineData("run_script@1 script_result@1 save@3", 1)]
    [InlineData("analyze@1 save@3", 1)]
    [InlineData("replay@1 save@3", 1)]
    // Under way as the copy was taken, and with no time to read: either may be in the copy, and is not called so.
    [InlineData("rename@1 save_attempt@1.9 save@2.1", 1)]
    [InlineData("rename@1 save@?", 1)]
    // Gone with the JVM that made them, or with the project an import replaced: a newer copy would hold them no more.
    [InlineData("rename@1 run_script@1 writable_open@2.5 save@3", 0)]
    [InlineData("rename@1 save@3 import@4", 0)]
    public void A_copy_counts_what_a_save_reached_after_it_was_taken(string journal, int since)
    {
        var note = NoteOnCopy(journal);

        if (since == 0)
        {
            Assert.DoesNotContain(SavedSince, note, StringComparison.Ordinal);
        }
        else
        {
            Assert.Contains($"{SavedSince}{since}. For a newer copy, close_program this and open_program with snapshot:true again.", note, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void A_separate_copy_says_how_a_newer_one_is_taken_and_one_as_imported_counts_nothing_saved_since()
    {
        const string Journal = "rename@1 save@3";

        Assert.Contains(SavedSince + "1. open_program with separateCopy:true takes a newer one.", NoteOnCopy(Journal, snapshot: false, held: null), StringComparison.Ordinal);
        Assert.DoesNotContain(SavedSince, NoteOnCopy(Journal, snapshot: false, asImported: true, held: null), StringComparison.Ordinal);
    }

    // Nobody held the project as the copy was taken, so what was unsaved then is gone. An edit from after it is another
    // process's, which opened the project since, and it was called gone while that process held it (D262).
    [Theory]
    [InlineData("rename@1", 1, 0)]
    [InlineData("rename@2", 1, 0)]
    [InlineData("rename@3", 0, 1)]
    [InlineData("rename@1 comment@3 bookmark@4", 1, 2)]
    [InlineData("rename@1 replay@3", 1, 1)]
    [InlineData("rename@?", 0, 1)]
    // What a save on its way carried is counted as unknown, and in neither.
    [InlineData("rename@1 comment@3 save_attempt@3 bookmark@4", 0, 1)]
    public void An_edit_made_after_a_copy_nobody_held_the_project_for_is_not_called_gone(string journal, int gone, int perhapsAlive)
    {
        var note = NoteOnCopy(journal, held: false);

        const string Gone = "no process held the project as the copy was taken, so they are gone: ";
        const string PerhapsAlive = "they are alive only in a process that holds the project, if one does, while list_programs there shows unsaved_changes on 'prog_parent': ";
        Assert.Equal(gone > 0, note.Contains($"{Gone}{gone}.", StringComparison.Ordinal));
        Assert.Equal(perhapsAlive > 0, note.Contains($"{PerhapsAlive}{perhapsAlive}.", StringComparison.Ordinal));
        Assert.Equal((gone > 0, perhapsAlive > 0), (note.Contains(Gone, StringComparison.Ordinal), note.Contains(PerhapsAlive, StringComparison.Ordinal)));
    }

    [Theory]
    // A batch healed the entry, or imported it into a store wiped or an entry moved out by hand, and wrote no line here.
    [InlineData("import@0=0 rename@1 save@2", 5.0, "edits 1, before_last_import 1, freshly_imported 1", true)]
    [InlineData("rename@1 save@2", 5.0, "edits 1, before_last_import 1, freshly_imported 1", true)]
    // What was journaled after that import is in its project, as below an import line.
    [InlineData("import@0=0 rename@1 save@2 rename@6", 5.0, "edits 2, unsaved 1, before_last_import 1", true)]
    // The import the line is of, said by the time both carry, or by a record written just after a line that carries none.
    [InlineData("import@0=0 rename@1 save@2", 0.0, "edits 1", false)]
    [InlineData("import@0=0.5 rename@1 save@2", 0.5, "edits 1", false)]
    [InlineData("import@0 rename@2 save@3", 0.01, "edits 1", false)]
    [InlineData("import@0 rename@2 save@3", 5.0, "edits 1, before_last_import 1, freshly_imported 1", true)]
    // A line that says its record's time needs no slack: another import half a minute after it is another.
    [InlineData("import@0=0 rename@0.1 save@0.2", 0.5, "edits 1, before_last_import 1, freshly_imported 1", true)]
    // An import record older than the last import line says the two disagree, and the lines are read as they were.
    [InlineData("import@3=3 rename@4", 1.0, "edits 1, unsaved 1", false)]
    // An entry from before the record was kept.
    [InlineData("import@0=0 rename@1", null, "edits 1, unsaved 1", false)]
    public void An_import_the_store_records_and_no_line_does_starts_a_new_project(
        string journal, double? storeImportedAt, string counts, bool unrecorded)
    {
        var summary = Summary(journal, storeImportedAt);

        Assert.Equal(counts, Counts(summary));
        Assert.Equal(unrecorded, summary.UnrecordedImport is not null);
    }

    [Fact]
    public void The_note_says_who_made_an_import_no_line_records_and_what_puts_the_markup_back()
    {
        var note = Summary("import@0=0 rename@1 save@2", 5.0).Note;

        Assert.Contains($"This project was imported at {Minute(5)} by GhidraSharp BatchExtractor, which wrote no line here", note, StringComparison.Ordinal);
        Assert.Contains("replay_markup puts it back", note, StringComparison.Ordinal);
    }

    [Fact]
    public void A_folder_the_quarantine_holds_is_said_once_and_with_the_reason_a_line_gave_where_one_names_it()
    {
        var root = Directory.CreateTempSubdirectory("ghs_summary_unit_").FullName;
        try
        {
            var named = Directory.CreateDirectory(Path.Combine(root, "quarantine", Sha + ".20261101T100000000Z")).FullName;
            var unnamed = Directory.CreateDirectory(Path.Combine(root, "quarantine", Sha + ".20261102T100000000Z")).FullName;
            // The base as another start of the server spelled it.
            var spelledOtherwise = Path.Combine(root, ".", "quarantine", Path.GetFileName(named));
            var line = new MarkupEntry
            {
                Version = 2,
                Timestamp = Minute(0),
                Kind = "quarantine",
                Actor = "agent",
                Details = new() { ["path"] = Text(spelledOtherwise), ["reason"] = Text("its index is empty") },
            };

            var summary = MarkupSummary.Of([line], null, [named, unnamed]);

            Assert.Equal(
                [(spelledOtherwise, "its index is empty"), (unnamed, MarkupSummary.SetAsideElsewhere)],
                summary.Quarantined.Select(q => (q.Path, q.Reason)));
            Assert.True(summary.HasAnything);
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch (IOException) { /* best effort */ }
        }
    }

    [Fact]
    public void A_damaged_line_is_counted_rather_than_read_as_nothing()
    {
        var summary = MarkupSummary.Of(
            [new MarkupEntry { Version = 0, Kind = MarkupEntry.DamagedKind, Actor = MarkupEntry.DamagedActor, New = "{torn" }]);

        Assert.Equal(1, summary.DamagedLines);
        Assert.True(summary.HasAnything);
        Assert.Contains("Lines that could not be read: 1.", summary.Note, StringComparison.Ordinal);
    }
}

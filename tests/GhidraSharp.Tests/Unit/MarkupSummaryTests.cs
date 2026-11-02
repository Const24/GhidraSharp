using Const24.GhidraSharp.Mcp.Markup;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>
/// What an open says about earlier markup. A journal is a log of what happened, so the counts have to
/// separate what is in this project from what cannot be, and from what nobody recorded.
/// </summary>
public sealed class MarkupSummaryTests
{
    private static MarkupEntry Edit(string kind = "comment", int version = 2, string ts = "t") =>
        new() { Version = version, Timestamp = ts, Kind = kind, Actor = "agent" };

    private static MarkupEntry Line(string kind, string actor = "agent", string ts = "t") =>
        new() { Version = 2, Timestamp = ts, Kind = kind, Actor = actor };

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
    public void Edits_after_the_last_save_are_the_unsaved_ones()
    {
        var summary = MarkupSummary.Of([Edit(), Edit(), Line("save"), Edit()]);

        Assert.Equal(3, summary.Edits);
        Assert.Equal(1, summary.Unsaved);
    }

    [Fact]
    public void A_save_vouches_only_for_edits_made_since_a_JVM_took_the_project_from_disk()
    {
        // The edits died with their JVM, unseen by the log: a forced close, a kill, a dead process. The
        // save after the next open has nothing to do, and it must not read as having saved them.
        var summary = MarkupSummary.Of(
            [Line("writable_open"), Edit(), Edit(), Line("writable_open"), Line("save"), Edit(), Line("save")]);

        Assert.Equal(3, summary.Edits);
        Assert.Equal(2, summary.Lost);
        Assert.Equal(0, summary.Unsaved);
        Assert.Contains("Edits that no save reached before the JVM holding them went away, so they are not in this project: 2.", summary.Note, StringComparison.Ordinal);
    }

    [Fact]
    public void An_open_loses_nothing_a_save_already_reached()
    {
        var summary = MarkupSummary.Of([Line("writable_open"), Edit(), Line("save"), Line("writable_open"), Edit()]);

        Assert.Equal(0, summary.Lost);
        Assert.Equal(1, summary.Unsaved);
    }

    [Fact]
    public void A_save_attempt_with_no_save_after_it_leaves_what_it_carried_unknown_rather_than_lost()
    {
        // A kill can land after the save reached the project and before its line, and those edits read back.
        // "Not in this project" was a flat falsehood about them, and it stayed in the count for good.
        var interrupted = MarkupSummary.Of([Line("writable_open"), Edit(), Edit(), Line("save_attempt"), Edit(), Line("writable_open")]);
        Assert.Equal(2, interrupted.SaveUnknown);
        Assert.Equal(1, interrupted.Lost);

        // No later JVM has spoken yet, and still nothing says those two are gone.
        var stillOpen = MarkupSummary.Of([Line("writable_open"), Edit(), Edit(), Line("save_attempt"), Edit()]);
        Assert.Equal(2, stillOpen.SaveUnknown);
        Assert.Equal(1, stillOpen.Unsaved);

        var landed = MarkupSummary.Of([Line("writable_open"), Edit(), Line("save_attempt"), Line("save"), Line("writable_open")]);
        Assert.Equal(0, landed.SaveUnknown);
        Assert.Equal(0, landed.Lost);
    }

    [Fact]
    public void An_import_after_lost_edits_counts_them_only_as_before_it()
    {
        var summary = MarkupSummary.Of([Line("writable_open"), Edit(), Line("writable_open"), Edit(), Line("import"), Line("writable_open")]);

        Assert.Equal(2, summary.BeforeLastImport);
        Assert.True(summary.FreshlyImported);
        Assert.Equal(0, summary.Lost);
        Assert.Equal(0, summary.Unsaved);
    }

    [Fact]
    public void An_open_says_nothing_of_format_1_edits_either()
    {
        // Those sessions may have saved, and the format never said.
        var summary = MarkupSummary.Of([Edit(version: 1), Line("writable_open")]);

        Assert.Equal(1, summary.SaveUnknown);
        Assert.Equal(0, summary.Lost);
    }

    [Fact]
    public void Format_1_edits_stay_save_unknown_and_a_later_save_does_not_vouch_for_them()
    {
        // Format 1 recorded no saves, and a save now says nothing about a session that ended then.
        var summary = MarkupSummary.Of([Edit(version: 1), Edit(version: 1), Line("save"), Edit()]);

        Assert.Equal(2, summary.SaveUnknown);
        Assert.Equal(1, summary.Unsaved);
    }

    [Fact]
    public void A_project_imported_after_every_edit_cannot_hold_any_of_them()
    {
        var summary = MarkupSummary.Of(
            [Line("import"), Edit(), Edit(version: 1), Line("save"), Edit(), Line("run_script"), Line("import")]);

        Assert.Equal(3, summary.Edits);
        Assert.True(summary.FreshlyImported);
        Assert.Equal(3, summary.BeforeLastImport);
        // They are gone from the project whatever became of them, so neither of these can apply.
        Assert.Equal(0, summary.Unsaved);
        Assert.Equal(0, summary.SaveUnknown);
        Assert.Contains("none of that markup is in it", summary.Note, StringComparison.Ordinal);
    }

    [Fact]
    public void Edits_since_the_import_are_not_called_fresh()
    {
        var summary = MarkupSummary.Of([Edit(), Line("import"), Edit()]);

        Assert.False(summary.FreshlyImported);
        Assert.Equal(1, summary.BeforeLastImport);
        Assert.Equal(1, summary.Unsaved);
        Assert.Contains("Edits from before the last import, which are not in this project until replay_markup puts them back: 1.", summary.Note, StringComparison.Ordinal);
    }

    [Fact]
    public void A_script_since_the_import_means_the_project_is_no_longer_fresh()
    {
        var summary = MarkupSummary.Of([Edit(), Line("import"), Line("run_script")]);

        Assert.False(summary.FreshlyImported);
    }

    [Fact]
    public void A_migration_line_records_an_old_import_and_opens_no_new_project()
    {
        // Appended once to an existing log to record where an existing project was placed: the
        // edits above it are in that project, not lost to a re-import.
        var summary = MarkupSummary.Of([Edit(version: 1), Line("import", actor: "migration")]);

        Assert.False(summary.FreshlyImported);
        Assert.Equal(0, summary.BeforeLastImport);
        Assert.Equal(1, summary.SaveUnknown);
    }

    [Fact]
    public void The_first_import_of_a_binary_is_not_a_fresh_import_over_anything()
    {
        var summary = MarkupSummary.Of([Line("import"), Edit()]);

        Assert.False(summary.FreshlyImported);
        Assert.Equal(0, summary.BeforeLastImport);
    }

    [Fact]
    public void Format_1_is_not_promised_a_replaced_value_it_never_recorded()
    {
        var format1 = MarkupSummary.Of([Edit(version: 1)]).Note;
        Assert.DoesNotContain("says what it replaced", format1, StringComparison.Ordinal);
        Assert.Contains("old_captured", format1, StringComparison.Ordinal);
        Assert.Contains("whether they reached this project is unknown", format1, StringComparison.Ordinal);

        var format2 = MarkupSummary.Of([Edit()]).Note;
        Assert.Contains("says what it replaced", format2, StringComparison.Ordinal);
        Assert.DoesNotContain("old_captured", format2, StringComparison.Ordinal);
    }

    [Fact]
    public void The_note_says_where_to_read_and_what_a_script_line_cannot_tell()
    {
        var note = MarkupSummary.Of([Edit(), Line("run_script")]).Note;

        Assert.Contains("markup_history", note, StringComparison.Ordinal);
        Assert.Contains("A script's effects are not recorded", note, StringComparison.Ordinal);
        Assert.Contains("Edits with no save after them, gone unless list_programs shows unsaved_changes on this program: 1.", note, StringComparison.Ordinal);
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

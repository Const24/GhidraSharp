using System.Diagnostics;
using Const24.GhidraSharp.Mcp;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using static System.FormattableString;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>A program whose project another server holds open: two servers on one store, as two agents' are on one machine.</summary>
[Trait("Category", "Integration")]
[Collection(SerialCore.Name)]
public sealed class HeldProjectTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed class TwoServers : IAsyncDisposable
    {
        private TwoServers(string root, string image)
        {
            var engine = TestEngine.Real();
            Image = image;
            HolderJournal = new MarkupJournal(Path.Combine(root, "journal"));
            OtherJournal = new MarkupJournal(Path.Combine(root, "journal"));
            Holder = ToolBench.NewSessions(engine, new PersistStore(Path.Combine(root, "store")), HolderJournal, maxOpen: 1, resolver: new DirectoryProgramResolver(root));
            Other = ToolBench.NewSessions(engine, new PersistStore(Path.Combine(root, "store")), OtherJournal, maxOpen: 1, resolver: new DirectoryProgramResolver(root));
        }

        public SessionManager Holder { get; }

        public SessionManager Other { get; }

        public MarkupJournal HolderJournal { get; }

        public MarkupJournal OtherJournal { get; }

        public string Image { get; }

        public static async Task<TwoServers> StartAsync(string prefix)
        {
            var root = Directory.CreateTempSubdirectory(prefix).FullName;
            var image = Path.Combine(root, "image.bin");
            await File.WriteAllBytesAsync(image, X86Image.FiveFunctions(), Ct);
            return new TwoServers(root, image);
        }

        public Task<ProgramSession> OpenAsync(SessionManager sessions, bool writable) =>
            sessions.OpenAsync(Image, writable, new ImportSpec(X86Image.Language, X86Image.Base, null), Ct);

        // Another binary, whose open takes the one slot each server has and so suspends the program.
        public async Task OpenAnotherAsync(SessionManager sessions)
        {
            var another = Path.ChangeExtension(Image, ".other.bin");
            await File.WriteAllBytesAsync(another, [.. X86Image.FiveFunctions(), 0x90], Ct);
            await sessions.OpenAsync(another, writable: false, new ImportSpec(X86Image.Language, X86Image.Base, null), Ct);
        }

        public async ValueTask DisposeAsync()
        {
            await Other.DisposeAsync();
            await Holder.DisposeAsync();
            OtherJournal.Dispose();
            HolderJournal.Dispose();
        }
    }

    [Fact]
    public async Task A_project_another_server_holds_is_refused_with_the_jvm_that_holds_it_named()
    {
        // Ghidra's words were "Unable to lock project", which say neither who holds it nor whether it is still there.
        await using var two = await TwoServers.StartAsync("ghs_held_refused_");
        var held = await two.OpenAsync(two.Holder, writable: false);

        var refused = await Assert.ThrowsAsync<ProjectHeldException>(() => two.OpenAsync(two.Other, writable: false));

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

    // A snapshot has the program_id the project would, so on its own server "list_programs shows unsaved_changes" on that
    // id meant the copy, which has nothing unsaved: a live edit in the holder read there as one no save would keep.
    [Fact]
    public async Task A_snapshots_prior_markup_sends_its_reader_to_the_holder_for_an_edit_with_no_save_after_it()
    {
        await using var two = await TwoServers.StartAsync("ghs_held_unsaved_");
        var opened = await ProgramTools.OpenProgram(two.Holder, two.HolderJournal, two.Image, true, X86Image.Language, X86Image.Base, ct: Ct);
        var id = (string)ToolReply.Field(opened, "program_id")!;
        await AnnotationTools.Rename(two.Holder, two.HolderJournal, id, "0x" + X86Image.ReturnsOne, "held_unsaved", Ct);

        var copy = await ProgramTools.OpenProgram(two.Other, two.OtherJournal, two.Image, snapshot: true, ct: Ct);

        Assert.Equal(id, ToolReply.Field(copy, "program_id"));
        var note = (string)ToolReply.Field(ToolReply.Field(copy, "prior_markup")!, "note")!;
        Assert.Contains("a copy of its project as last saved, which another process holds open", note, StringComparison.Ordinal);
        Assert.Contains(
            $"alive only in the process that holds the project, while list_programs there shows unsaved_changes on '{id}': 1.",
            note,
            StringComparison.Ordinal);
    }

    // The journal is the project's, so the holder's save cleared the count of edits with no save after them, while the copy,
    // taken before that save, still lacked them: opened again, it read as holding all there was (D262).
    [Fact]
    public async Task A_snapshot_opened_again_counts_what_its_holder_saved_since_and_a_newer_one_holds_it()
    {
        await using var two = await TwoServers.StartAsync("ghs_held_since_");
        var opened = await ProgramTools.OpenProgram(two.Holder, two.HolderJournal, two.Image, true, X86Image.Language, X86Image.Base, ct: Ct);
        var id = (string)ToolReply.Field(opened, "program_id")!;
        Task RenameAsync(string address, string name) => AnnotationTools.Rename(two.Holder, two.HolderJournal, id, "0x" + address, name, Ct);
        Task<object> SnapshotAsync() => ProgramTools.OpenProgram(two.Other, two.OtherJournal, two.Image, snapshot: true, ct: Ct);
        static string Note(object reply) => (string)ToolReply.Field(ToolReply.Field(reply, "prior_markup")!, "note")!;
        static object? TakenAt(object reply) => ToolReply.Field(ToolReply.Field(reply, "snapshot")!, "taken_at");
        const string SavedSince = "Edits, script runs and analyses saved after this copy was taken, which it does not hold: ";

        await RenameAsync(X86Image.Entry, "saved_before");
        await AnnotationTools.SaveProgram(two.Holder, two.HolderJournal, id, Ct);
        await RenameAsync(X86Image.ReturnsOne, "unsaved_at_the_taking");
        var first = await SnapshotAsync();
        await RenameAsync(X86Image.ReturnsTwo, "made_after_it");
        await AnnotationTools.SaveProgram(two.Holder, two.HolderJournal, id, Ct);
        await RenameAsync(X86Image.LoadsFirstGlobal, "never_saved");
        var again = await SnapshotAsync();

        Assert.DoesNotContain(SavedSince, Note(first), StringComparison.Ordinal);
        Assert.Equal(TakenAt(first), TakenAt(again));
        Assert.Contains(SavedSince + "2. For a newer copy, close_program this and open_program with snapshot:true again.", Note(again), StringComparison.Ordinal);
        Assert.Contains($"while list_programs there shows unsaved_changes on '{id}': 1.", Note(again), StringComparison.Ordinal);

        await ProgramTools.CloseProgram(two.Other, id, ct: Ct);
        var newer = await SnapshotAsync();

        Assert.DoesNotContain(SavedSince, Note(newer), StringComparison.Ordinal);
        using var lease = await two.Other.LeaseAsync(id, Ct);
        var names = (await lease.Session.Client.ListFunctionsAsync(false, Ct)).Select(function => function.Name).ToList();
        Assert.Contains("unsaved_at_the_taking", names);
        Assert.Contains("made_after_it", names);
        Assert.DoesNotContain("never_saved", names);
    }

    // A snapshot is taken whoever holds the project, nobody too, and the note sent its reader to a holder that did not
    // exist for an edit that went with the JVM it was made in.
    [Fact]
    public async Task A_snapshot_no_process_holds_says_its_edit_with_no_save_after_it_is_gone()
    {
        await using var two = await TwoServers.StartAsync("ghs_held_none_");
        var opened = await ProgramTools.OpenProgram(two.Holder, two.HolderJournal, two.Image, true, X86Image.Language, X86Image.Base, ct: Ct);
        var id = (string)ToolReply.Field(opened, "program_id")!;
        await AnnotationTools.Rename(two.Holder, two.HolderJournal, id, "0x" + X86Image.ReturnsOne, "never_saved", Ct);
        await two.Holder.CloseAsync(id, force: true, Ct);

        var copy = await ProgramTools.OpenProgram(two.Other, two.OtherJournal, two.Image, snapshot: true, ct: Ct);

        var note = (string)ToolReply.Field(ToolReply.Field(copy, "prior_markup")!, "note")!;
        Assert.Contains("a copy of its project as last saved, which no process held open as it was taken", note, StringComparison.Ordinal);
        Assert.Contains("no process held the project as the copy was taken, so they are gone: 1.", note, StringComparison.Ordinal);
        Assert.DoesNotContain("the process that holds the project", note, StringComparison.Ordinal);
    }

    // A killed holder leaves Ghidra's lock file behind with no lock on it, and a look that took the file for the lock sent
    // the snapshot's reader to a process that had died with the edit.
    [Fact]
    public async Task A_snapshot_of_a_project_whose_holder_was_killed_says_its_edit_with_no_save_after_it_is_gone()
    {
        Assert.SkipWhen(OperatingSystem.IsMacOS(), "macOS takes no byte-range lock, so a lock file there tells nothing");
        await using var two = await TwoServers.StartAsync("ghs_held_killed_");
        var held = await two.OpenAsync(two.Holder, writable: true);
        await AnnotationTools.Rename(two.Holder, two.HolderJournal, held.ProgramId, "0x" + X86Image.ReturnsOne, "never_saved", Ct);
        using (var jvm = Process.GetProcessById(held.Server!.ProcessId))
        {
            jvm.Kill();
            await jvm.WaitForExitAsync(Ct);
        }
        var projectDir = two.Holder.Store.DirectoryFor(held.StoreKey);
        Assert.True(File.Exists(Path.Combine(projectDir, PersistStore.ProjectName + ".lock~")));
        // The system lets go of a dead process's lock in its own time, not as the process ends (LockFileEx): in one run of
        // the class the snapshot came before it had.
        for (var waited = 0; ProjectHolder.HeldNow(projectDir) is not false && waited < 300; waited++)
        {
            await Task.Delay(100, Ct);
        }

        var copy = await ProgramTools.OpenProgram(two.Other, two.OtherJournal, two.Image, snapshot: true, ct: Ct);

        var note = (string)ToolReply.Field(ToolReply.Field(copy, "prior_markup")!, "note")!;
        Assert.Contains("a copy of its project as last saved, which no process held open as it was taken", note, StringComparison.Ordinal);
        Assert.Contains("no process held the project as the copy was taken, so they are gone: 1.", note, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_snapshot_of_an_entry_whose_name_marker_went_opens_its_copy_by_the_binarys_hash()
    {
        // Either marker says an import finished. The copy read the name marker alone, and said there was no project in
        // the store to copy; it opens the program in the copy that records the binary's hash (D115).
        await using var two = await TwoServers.StartAsync("ghs_held_no_name_");
        var held = await two.OpenAsync(two.Holder, writable: false);
        File.Delete(Path.Combine(two.Holder.Store.DirectoryFor(held.Sha256), ".program"));

        var copy = await two.Other.OpenSnapshotAsync(held.Sha256, ct: Ct);

        Assert.Equal(held.ProgramName, copy.ProgramName);
        Assert.Equal(
            (await held.Client.ListFunctionsAsync(false, Ct)).Count,
            (await copy.Client.ListFunctionsAsync(false, Ct)).Count);
    }

    [Fact]
    public async Task An_entry_whose_name_marker_went_is_refused_while_another_server_holds_it_and_gains_no_marker()
    {
        // D114's open listed the held project through Ghidra's lock-free view for the name, wrote the marker into the
        // entry, and only then met the holder's refusal. Opened by hash, the lock comes before any read (D115).
        await using var two = await TwoServers.StartAsync("ghs_held_no_name_refused_");
        var held = await two.OpenAsync(two.Holder, writable: true);
        var marker = Path.Combine(two.Holder.Store.DirectoryFor(held.Sha256), ".program");
        File.Delete(marker);

        var refused = await Assert.ThrowsAsync<ProjectHeldException>(() => two.OpenAsync(two.Other, writable: false));

        Assert.Contains(Invariant($"through JVM process {held.Server!.ProcessId}, and both are running"), refused.Message, StringComparison.Ordinal);
        Assert.False(File.Exists(marker));
    }

    [Fact]
    public async Task A_snapshot_of_a_program_this_server_suspended_while_another_took_it_reads_a_copy_under_its_id()
    {
        // The server resumed its own suspended session on the project itself, the holder refused that, and the refusal
        // sent the caller to snapshot: true again, which met the same refusal.
        await using var two = await TwoServers.StartAsync("ghs_held_suspended_");
        var own = await two.OpenAsync(two.Other, writable: false);
        await two.OpenAnotherAsync(two.Other);
        Assert.False(own.IsResident);
        await two.OpenAsync(two.Holder, writable: false);
        var refused = await Assert.ThrowsAsync<ProjectHeldException>(() => two.Other.LeaseAsync(own.ProgramId, Ct));
        Assert.StartsWith("Another process holds the project", refused.Message, StringComparison.Ordinal);

        var copy = await two.Other.OpenSnapshotAsync(own.Sha256, ct: Ct);

        Assert.Equal(own.ProgramId, copy.ProgramId);
        Assert.NotNull(copy.Snapshot);
        using var lease = await two.Other.LeaseAsync(copy.ProgramId, Ct);
        Assert.Equal(5, (await lease.Session.Client.ListFunctionsAsync(false, Ct)).Count);
    }

    [Fact]
    public async Task A_copy_taking_the_place_of_a_session_whose_jvm_died_with_an_edit_carries_that_death()
    {
        // The session giving way to the copy was the only one that knew its JVM had died holding an edit.
        await using var two = await TwoServers.StartAsync("ghs_held_died_");
        var own = await two.OpenAsync(two.Other, writable: true);
        await AnnotationTools.Comment(two.Other, two.OtherJournal, own.ProgramId, X86Image.ReturnsOne, "never saved", ct: Ct);
        using (var jvm = Process.GetProcessById(own.Server!.ProcessId))
        {
            jvm.Kill();
            await jvm.WaitForExitAsync(Ct);
        }
        await two.OpenAsync(two.Holder, writable: false);

        var copy = await two.Other.OpenSnapshotAsync(own.Sha256, ct: Ct);

        Assert.NotNull(copy.Snapshot);
        Assert.Equal(1, copy.ClaimUntoldDeath()?.EditsHeld);
    }
}

using System.Globalization;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using static Const24.GhidraSharp.Tests.Integration.JournalBench;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// The import line: down before a project counts as imported, and nothing for the next open to report
/// after an import that was refused or canceled.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class JournalImportLinesTests
{
    [Fact]
    public async Task A_refused_raw_import_leaves_nothing_the_next_open_reports()
    {
        var options = ToolBench.RealEngine();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_raw_fail_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Sessions(root, "store", options, journal);

        // Zeros decode to nothing on this processor, so a stated entry there refuses the import after the project exists.
        await Assert.ThrowsAnyAsync<Exception>(
            () => ProgramTools.OpenProgram(sessions, journal, image, languageId: Sh2, baseAddress: Base, entryPoint: "0x1100", ct: ct));

        var opened = await ProgramTools.OpenProgram(sessions, journal, image, languageId: Sh2, baseAddress: Base, ct: ct);

        Assert.Null(Field(Field(opened, "prior_markup") ?? new { }, "quarantined"));
        Assert.Single(await journal.ReadAsync((string)Field(opened, "sha")!, ct), l => l.Kind == "import");
    }

    [Fact]
    public async Task An_import_canceled_with_its_database_on_disk_is_not_reported_as_a_damaged_project()
    {
        // Canceling a long import given the wrong base and opening again at the right one is the ordinary way out,
        // and nothing can be saved in a project no caller ever reached. Told otherwise, the caller goes looking for it.
        var options = ToolBench.RealEngine();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_raw_cancel_").FullName;
        // Big enough that its analysis outlasts the moment the database appears, which is what the cancel waits for.
        var bytes = new byte[0x100000];
        new Random(0x5348).NextBytes(bytes);
        var image = Path.Combine(root, "large.bin");
        await File.WriteAllBytesAsync(image, bytes, ct);
        var sha = PersistStore.Sha256OfFile(image);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Sessions(root, "store", options, journal);

        using (var leave = CancellationTokenSource.CreateLinkedTokenSource(ct))
        {
            var wrongBase = ProgramTools.OpenProgram(sessions, journal, image, languageId: Sh2, baseAddress: "0x2000", ct: leave.Token);
            var entry = sessions.Store.DirectoryFor(sha);
            while (!Directory.Exists(entry) || !Directory.EnumerateFiles(entry, "*.gbf", SearchOption.AllDirectories).Any())
            {
                await Task.Delay(5, ct);
            }
            await leave.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => wrongBase);
        }

        var opened = await ProgramTools.OpenProgram(sessions, journal, image, languageId: Sh2, baseAddress: Base, ct: ct);

        Assert.Null(Field(Field(opened, "prior_markup") ?? new { }, "quarantined"));
        Assert.DoesNotContain(await journal.ReadAsync(sha, ct), l => l.Kind == "quarantine");
    }

    [Fact]
    public async Task A_project_that_counts_as_imported_already_has_its_import_line()
    {
        // The marker is what makes a project count, and a caller can leave any time after it appears.
        // Later opens are cached and write nothing, so a line owed by this one would never come, and the
        // journal would go on describing old edits as if they could be in this project.
        var options = ToolBench.RealEngine();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_import_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        string sha;

        await using (var sessions = Sessions(root, "store", options, journal))
        {
            var opened = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, languageId: Sh2, baseAddress: Base, ct: ct);
            var id = (string)Field(opened, "program_id")!;
            sha = (string)Field(opened, "sha")!;
            await AnnotationTools.Comment(sessions, journal, id, "1000", "from the wiped store", "Plate", ct);
            await AnnotationTools.SaveProgram(sessions, journal, id, ct);
            await ProgramTools.CloseProgram(sessions, id, ct: ct);
        }

        await using (var sessions = Sessions(root, "wiped", options, journal))
        {
            // With the journal shut the line cannot be written, so a marker now came before its line, which
            // is the window a kill would leave. Polling for the line once the marker is there sees neither.
            var marker = Path.Combine(new PersistStore(Path.Combine(root, "wiped")).DirectoryFor(sha), ".program");
            using (HoldJournalShut(journal, sha))
            {
                await Assert.ThrowsAsync<IOException>(
                    () => ProgramTools.OpenProgram(sessions, journal, image, writable: true, languageId: Sh2, baseAddress: Base, ct: ct));
                Assert.False(File.Exists(marker), "the project counts as imported with no import line");
            }

            using var cancel = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var opening = ProgramTools.OpenProgram(sessions, journal, image, writable: true, languageId: Sh2, baseAddress: Base, ct: cancel.Token);
            await WaitForFileAsync(marker, ct);

            Assert.Equal(2, (await journal.ReadAsync(sha, ct)).Count(l => l.Kind == "import"));

            cancel.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => opening);

            var prior = Field(await ProgramTools.OpenProgram(sessions, journal, image, ct: ct), "prior_markup");
            Assert.NotNull(prior);
            Assert.Equal(true, Field(prior, "freshly_imported"));
            Assert.Equal(1, Field(prior, "before_last_import"));
        }
    }

    // A batch run imports into the store, and heals an entry, writing no line here. The open reads the entry's own record
    // of its import, and the quarantine, beside the journal; this record is rewritten as a batch would leave it.
    [Fact]
    public async Task An_open_reads_an_import_and_a_folder_set_aside_that_the_store_has_and_no_line_records()
    {
        var options = ToolBench.RealEngine();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_unrecorded_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Sessions(root, "store", options, journal);
        var opened = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, languageId: Sh2, baseAddress: Base, ct: ct);
        var id = (string)Field(opened, "program_id")!;
        var sha = (string)Field(opened, "sha")!;
        await AnnotationTools.Comment(sessions, journal, id, "1000", "saved before the batch", "Plate", ct);
        await AnnotationTools.SaveProgram(sessions, journal, id, ct);
        var store = sessions.Store;
        // One instant on both records of the server's own import is what tells it from another's.
        var line = Assert.Single(await journal.ReadAsync(sha, ct), l => l.Kind == "import");
        Assert.Equal(store.ReadImportedBy(sha)?.At?.ToString("o", CultureInfo.InvariantCulture), line.Detail("imported_at"));
        Assert.Null(Field(Field(await ProgramTools.OpenProgram(sessions, journal, image, ct: ct), "prior_markup") ?? new { }, "unrecorded_import"));

        store.SaveImportRecord(sha, [], null, store.ReadImportedAs(sha), AnalysisStore.ImportProvenance.OfThisProcess("GhidraSharp BatchExtractor"));
        var aside = Directory.CreateDirectory(Path.Combine(store.BaseDirectory, "quarantine", $"{sha}.20200101T000000000Z", "prog.rep")).Parent!.FullName;
        var prior = Field(await ProgramTools.OpenProgram(sessions, journal, image, ct: ct), "prior_markup")!;

        Assert.Equal("GhidraSharp BatchExtractor", Field(Field(prior, "unrecorded_import") ?? new { }, "by"));
        Assert.Equal(1, Field(prior, "before_last_import"));
        Assert.Equal(aside, Field(Assert.Single((IEnumerable<object>)Field(prior, "quarantined")!), "path"));
    }
}

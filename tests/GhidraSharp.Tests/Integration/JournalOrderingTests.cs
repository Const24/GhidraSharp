using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Tools;
using static Const24.GhidraSharp.Tests.Integration.JournalBench;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// The order of a line and the engine call it records: a line is down before the next write reaches the
/// engine, so a save line cannot vouch for an edit that reached it later.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class JournalOrderingTests
{
    [Fact]
    public async Task A_line_is_down_before_the_next_write_reaches_the_engine()
    {
        // The journal is held shut so that the first write has its reply and no line. Reply order used to
        // be line order, and the engine's order could differ, with nothing to say which way round it was.
        var options = ToolBench.RealEngine();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_order_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Sessions(root, "store", options, journal);

        var opened = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, languageId: Sh2, baseAddress: Base, ct: ct);
        var id = (string)Field(opened, "program_id")!;
        var sha = (string)Field(opened, "sha")!;
        using var lease = await sessions.LeaseAsync(id, ct);
        var session = lease.Session;

        Task<string> first, second;
        using (HoldJournalShut(journal, sha))
        {
            first = AnnotationTools.Comment(sessions, journal, id, "1000", "first", "Plate", ct);
            while ((await session.Client.GetCommentsAsync("1000", ct)).Plate != "first")
            {
                await Task.Delay(5, ct);
            }

            second = AnnotationTools.Comment(sessions, journal, id, "1002", "second", "Plate", ct);
            await Task.Delay(250, ct);
            Assert.True(
                string.IsNullOrEmpty((await session.Client.GetCommentsAsync("1002", ct)).Plate),
                "the second write reached the engine with the first one's line not yet down");
        }
        await first;
        await second;

        Assert.Equal(["first", "second"], (await journal.ReadAsync(sha, ct)).Where(l => l.Kind == "comment").Select(l => l.New));
    }

    [Fact]
    public async Task A_save_line_cannot_vouch_for_an_edit_that_reached_the_engine_after_the_save()
    {
        // The defect: a save reaches the engine, an edit lands just after it, and their lines land the
        // other way round. The log then calls that edit saved, and the save's false can be set last on
        // the flag, over changes the engine holds, with nothing left to stop an eviction.
        var options = ToolBench.RealEngine();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_saveorder_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Sessions(root, "store", options, journal);

        var opened = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, languageId: Sh2, baseAddress: Base, ct: ct);
        var id = (string)Field(opened, "program_id")!;
        var sha = (string)Field(opened, "sha")!;
        using var lease = await sessions.LeaseAsync(id, ct);
        var session = lease.Session;

        await AnnotationTools.Comment(sessions, journal, id, "1000", "saved", "Plate", ct);
        Assert.True(session.IsDirty);

        // Held so that the journal can be shut between the save's first line and its last.
        var holding = await HoldTheEngineAsync(session, root, ct, holdMilliseconds: 3000);
        var save = AnnotationTools.SaveProgram(sessions, journal, id, ct);
        while (!(await journal.ReadAsync(sha, ct)).Any(l => l.Kind == "save_attempt"))
        {
            await Task.Delay(5, ct);
        }

        Task<string> late;
        using (HoldJournalShut(journal, sha))
        {
            while (session.IsDirty)
            {
                await Task.Delay(5, ct);
            }

            late = AnnotationTools.Comment(sessions, journal, id, "1002", "not saved", "Plate", ct);
            await Task.Delay(250, ct);
            Assert.True(
                string.IsNullOrEmpty((await session.Client.GetCommentsAsync("1002", ct)).Plate),
                "an edit reached the engine with the save's line not yet down");
        }
        await holding;
        await save;
        await late;

        var lines = await journal.ReadAsync(sha, ct);
        Assert.Equal(["comment", "save_attempt", "save", "comment"], lines.Skip(2).Select(l => l.Kind));
        Assert.Equal(1, MarkupSummary.Of(lines).Unsaved);
        Assert.True(session.IsDirty);
    }
}

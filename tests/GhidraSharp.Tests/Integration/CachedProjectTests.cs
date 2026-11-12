using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Tools;
using static Const24.GhidraSharp.Tests.Integration.JournalBench;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// A cached project the store keeps, as it should, and the engine cannot open.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class CachedProjectTests
{
    [Fact]
    public async Task An_open_of_a_whole_project_with_an_unreadable_database_names_its_store_entry()
    {
        // Nothing moves such a project aside, so without the folder in the error every open fails alike and the caller has nowhere to look.
        var options = ToolBench.RealEngine();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_cached_unreadable_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Sessions(root, "store", options, journal);
        var opened = await ProgramTools.OpenProgram(sessions, journal, image, languageId: Sh2, baseAddress: Base, ct: ct);
        var sha = (string)Field(opened, "sha")!;
        await ProgramTools.CloseProgram(sessions, (string)Field(opened, "program_id")!, ct: ct);

        var entry = sessions.Store.DirectoryFor(sha);
        var databases = Directory.GetFiles(entry, "*.gbf", SearchOption.AllDirectories);
        Assert.NotEmpty(databases);
        var garbage = new byte[0x1000];
        Array.Fill(garbage, (byte)0x5A);
        foreach (var database in databases)
        {
            await File.WriteAllBytesAsync(database, garbage, ct);
        }

        var failed = await Assert.ThrowsAnyAsync<Exception>(() => ProgramTools.OpenProgram(sessions, journal, image, ct: ct));

        Assert.Contains(entry, failed.Message, StringComparison.Ordinal);
        Assert.True(Directory.Exists(entry));
        Assert.DoesNotContain(await journal.ReadAsync(sha, ct), l => l.Kind == "quarantine");
    }
}

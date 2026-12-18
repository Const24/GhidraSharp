using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;

namespace Const24.GhidraSharp.Tests.Unit;

public sealed class PersistStoreEntriesTests
{
    private static readonly string ShaA = new('a', 64);
    private static readonly string ShaB = new('b', 64);

    [Fact]
    public void Every_imported_binary_is_listed_with_what_its_import_recorded_and_nothing_else_is()
    {
        var root = Directory.CreateTempSubdirectory("ghs_store_entries_").FullName;
        var store = new PersistStore(root);
        Import(store, ShaA);
        store.SaveProgramName(ShaA, "image.bin");
        store.SaveImport(ShaA, new PersistStore.ImportSpec("SuperH:BE:32:SH-2", "1000", null), analyzedByServer: "9.9.9");
        Import(store, ShaB);
        store.SaveProgramName(ShaB, "other.bin");
        // A damaged project set aside, a folder an import left with no project in it, and the project a failed
        // import leaves, which never gets its program name, are not programs to open.
        Directory.CreateDirectory(Path.Combine(root, "quarantine", ShaA + ".20260101T000000000Z"));
        Directory.CreateDirectory(store.DirectoryFor(new string('c', 64)));
        Import(store, new string('d', 64));

        var entries = store.Entries().OrderBy(e => e.Sha256).ToList();

        Assert.Equal([ShaA, ShaB], entries.Select(e => e.Sha256));
        Assert.Equal("image.bin", entries[0].ProgramName);
        Assert.Equal("SuperH:BE:32:SH-2", entries[0].Import.LanguageId);
        Assert.Equal("9.9.9", entries[0].AnalyzedByServer);
        Assert.Null(entries[1].AnalyzedByServer);
    }

    // The project still holds the program, and an open reads its name from there, so a lost marker hides nothing.
    [Fact]
    public void An_entry_whose_name_marker_went_is_listed_with_no_name()
    {
        var store = new PersistStore(Directory.CreateTempSubdirectory("ghs_store_entries_").FullName);
        Import(store, ShaA);
        store.SaveImport(ShaA, new PersistStore.ImportSpec(null, null, null), analyzedByServer: "9.9.9");

        var entry = Assert.Single(store.Entries());

        Assert.Equal(ShaA, entry.Sha256);
        Assert.Null(entry.ProgramName);
        Assert.Equal("9.9.9", entry.AnalyzedByServer);
    }

    [Fact]
    public void A_recorded_server_version_is_no_part_of_how_the_binary_was_placed()
    {
        // The placement record decides whether a reopen is refused, so a new field in it would refuse every old entry.
        var store = new PersistStore(Directory.CreateTempSubdirectory("ghs_store_entries_").FullName);
        Import(store, ShaA);
        store.SaveImport(ShaA, new PersistStore.ImportSpec(null, null, null), analyzedByServer: "9.9.9");

        Assert.True(store.ReadImport(ShaA).IsEmpty);
    }

    // Agents opening one image under two languages could not tell from the store which placement was there, nor that a
    // second one was: the first import's row is unchanged, and the second import's has an id of its own.
    [Fact]
    public async Task A_second_import_is_listed_beside_its_binarys_first_import_under_an_id_of_its_own()
    {
        var root = Directory.CreateTempSubdirectory("ghs_store_entries_").FullName;
        var store = new PersistStore(root);
        var second = ShaA + "-0123abcd";
        Import(store, ShaA);
        store.SaveProgramName(ShaA, "image.bin");
        store.SaveImport(ShaA, new PersistStore.ImportSpec("SuperH:BE:32:SH-2", "1000", null));
        Import(store, second);
        store.SaveProgramName(second, "image.bin");
        store.SaveImport(second, new PersistStore.ImportSpec("SuperH:BE:32:SH-2A", "1000", null));

        var rows = await ListStoreAsync(root);

        Assert.Equal(2, rows.Count);
        Assert.Equal("prog_" + ShaA[..16], ToolReply.Field(rows[0], "program_id"));
        Assert.Null(ToolReply.Field(rows[0], "import_tag"));
        Assert.Equal("SuperH:BE:32:SH-2", ToolReply.Field(rows[0], "language"));
        Assert.Equal("prog_" + ShaA[..16] + "-0123abcd", ToolReply.Field(rows[1], "program_id"));
        Assert.Equal("0123abcd", ToolReply.Field(rows[1], "import_tag"));
        Assert.Equal(ShaA, ToolReply.Field(rows[1], "sha"));
        Assert.Equal("SuperH:BE:32:SH-2A", ToolReply.Field(rows[1], "language"));
    }

    // Written by hand here, as a store from this version holds them, so the reader is held to the lines and not to the writer.
    [Fact]
    public async Task Who_made_an_import_and_what_it_came_to_are_listed_and_are_no_part_of_its_placement()
    {
        var root = Directory.CreateTempSubdirectory("ghs_store_entries_").FullName;
        var store = new PersistStore(root);
        Import(store, ShaA);
        store.SaveProgramName(ShaA, "image.bin");
        using var self = System.Diagnostics.Process.GetCurrentProcess();
        var started = self.StartTime.ToUniversalTime().ToString("o", System.Globalization.CultureInfo.InvariantCulture);
        File.WriteAllLines(Path.Combine(store.DirectoryFor(ShaA), ".import"),
        [
            "compiler=default",
            "imported_language=x86:LE:32:default",
            "imported_base=00400000",
            "imported_at=2026-11-15T10:00:00.0000000Z",
            "imported_by_client=some-client 1.2.3",
            $"imported_by_process={Environment.ProcessId}",
            $"imported_by_process_started={started}",
            $"imported_by_machine={Environment.MachineName}",
        ]);
        Import(store, ShaB);
        store.SaveProgramName(ShaB, "other.bin");
        File.WriteAllLines(Path.Combine(store.DirectoryFor(ShaB), ".import"),
        [
            "imported_at=2026-11-15T11:00:00.0000000Z",
            "imported_by_process=1",
            "imported_by_process_started=2000-01-01T00:00:00.0000000Z",
            "imported_by_machine=elsewhere",
        ]);

        var rows = await ListStoreAsync(root);

        Assert.Equal("x86:LE:32:default", ToolReply.Field(rows[0], "language"));
        Assert.Equal("00400000", ToolReply.Field(rows[0], "base_address"));
        Assert.Equal("default", ToolReply.Field(rows[0], "compiler_spec"));
        Assert.Equal(new DateTime(2026, 11, 15, 10, 0, 0, DateTimeKind.Utc), ToolReply.Field(rows[0], "imported_at"));
        var mine = ToolReply.Field(rows[0], "imported_by")!;
        Assert.Equal("some-client 1.2.3", ToolReply.Field(mine, "client"));
        Assert.Equal(Environment.ProcessId, ToolReply.Field(mine, "process"));
        Assert.Equal(true, ToolReply.Field(mine, "this_process"));
        var theirs = ToolReply.Field(rows[1], "imported_by")!;
        Assert.Null(ToolReply.Field(theirs, "client"));
        Assert.Equal("elsewhere", ToolReply.Field(theirs, "machine"));
        Assert.Equal(false, ToolReply.Field(theirs, "this_process"));
        // ReadImport decides whether a reopen goes to this program, and none of this is anything a caller states.
        Assert.True(store.ReadImport(ShaA).IsEmpty);
    }

    // A client names itself, and a name with a line break in it wrote a line of its own into .import: one saying
    // language= would have placed the import there, for every later open to agree or disagree with.
    [Fact]
    public async Task A_client_name_with_a_line_break_stays_in_its_own_line()
    {
        var root = Directory.CreateTempSubdirectory("ghs_store_entries_").FullName;
        var store = new PersistStore(root);
        Import(store, ShaA);
        store.SaveProgramName(ShaA, "image.bin");
        var by = PersistStore.ImportProvenance.OfThisProcess("client 1.0\nlanguage=ARM:LE:32:v7\r\nbase=1000");

        store.SaveImport(ShaA, new PersistStore.ImportSpec(null, null, null), importedBy: by);

        Assert.True(store.ReadImport(ShaA).IsEmpty);
        var row = Assert.Single(await ListStoreAsync(root));
        Assert.Equal("client 1.0 language=ARM:LE:32:v7  base=1000", ToolReply.Field(ToolReply.Field(row, "imported_by")!, "client"));
    }

    private static async Task<List<object>> ListStoreAsync(string root)
    {
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Integration.ToolBench.NewSessions(new GhidraServerOptions(), new PersistStore(root), journal, maxOpen: 1, resolver: new DirectoryProgramResolver(root));
        return ToolReply.Rows(ProgramTools.ListStore(sessions));
    }

    private static void Import(PersistStore store, string sha)
    {
        Directory.CreateDirectory(store.DirectoryFor(sha));
        File.WriteAllBytes(store.GprPathFor(sha), []);
    }
}

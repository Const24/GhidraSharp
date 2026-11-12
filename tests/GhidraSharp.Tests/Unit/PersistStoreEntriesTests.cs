using Const24.GhidraSharp.Mcp.Session;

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

    private static void Import(PersistStore store, string sha)
    {
        Directory.CreateDirectory(store.DirectoryFor(sha));
        File.WriteAllBytes(store.GprPathFor(sha), []);
    }
}

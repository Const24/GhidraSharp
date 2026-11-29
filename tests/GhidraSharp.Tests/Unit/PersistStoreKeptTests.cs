using Const24.GhidraSharp.Mcp.Session;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>
/// What the store keeps beside its projects: a program as its import left it, and the binary an import read (D-B1-2,
/// D-B1-3). Neither is an entry, and neither moves a key.
/// </summary>
public sealed class PersistStoreKeptTests
{
    private static readonly string Sha = new('a', 64);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static PersistStore NewStore() => new(Directory.CreateTempSubdirectory("ghs_store_kept_").FullName);

    // A project as an import leaves it: the marker file, one database file, and the import's record.
    private static string Import(PersistStore store, string key, DateTime at)
    {
        var database = Path.Combine(store.DirectoryFor(key), "prog.rep", "idata", "00", "~00000000.db");
        Directory.CreateDirectory(database);
        File.WriteAllBytes(store.GprPathFor(key), []);
        foreach (var old in Directory.EnumerateFiles(database))
        {
            File.Delete(old);
        }
        File.WriteAllText(Path.Combine(database, "db.1.gbf"), "as imported");
        File.WriteAllText(Path.Combine(store.DirectoryFor(key), "prog.rep", "project.prp"), "");
        store.SaveProgramName(key, "image.bin");
        store.SaveImport(
            key,
            new PersistStore.ImportSpec(null, null, null),
            importedBy: new AnalysisStore.ImportProvenance(at, "test", 1, at, "machine"));
        return database;
    }

    // What a save does to the files: the next version beside the last, and the one before that gone.
    private static void Save(string database, int version, string content)
    {
        File.WriteAllText(Path.Combine(database, $"db.{version}.gbf"), content);
        File.Delete(Path.Combine(database, $"db.{version - 2}.gbf"));
    }

    [Fact]
    public void A_project_is_as_imported_until_a_save_and_the_copy_taken_before_the_first_one_stays_through_later_saves()
    {
        var store = NewStore();
        var database = Import(store, Sha, new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        store.NoteImported(Sha);
        Assert.Equal(PersistStore.AsImportedSource.UnsavedProject, store.AsImported(Sha));

        Assert.Null(store.KeepAsImportedBeforeSave(Sha, Ct));
        Save(database, 2, "first save");
        Assert.Null(store.KeepAsImportedBeforeSave(Sha, Ct));
        Save(database, 3, "second save");

        Assert.Equal(PersistStore.AsImportedSource.KeptCopy, store.AsImported(Sha));
        var kept = Path.Combine(store.AsImportedCopyDirectoryFor(Sha), "prog.rep", "idata", "00", "~00000000.db");
        Assert.Equal(["db.1.gbf"], Directory.EnumerateFiles(kept).Select(Path.GetFileName));
        Assert.Equal("as imported", File.ReadAllText(Path.Combine(kept, "db.1.gbf")));
        Assert.True(File.Exists(Path.Combine(store.AsImportedCopyDirectoryFor(Sha), "prog.gpr")));
    }

    [Fact]
    public void A_project_saved_with_no_copy_taken_and_one_with_no_record_have_nothing_as_imported()
    {
        var store = NewStore();
        var database = Import(store, Sha, new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc));

        // An entry from before the store kept the record: nothing says its project is what the import wrote.
        Assert.Equal(PersistStore.AsImportedSource.None, store.AsImported(Sha));
        Assert.Null(store.KeepAsImportedBeforeSave(Sha, Ct));
        Assert.False(Directory.Exists(store.AsImportedCopyDirectoryFor(Sha)));

        // A save by a server that keeps no copy, an older one sharing the store: the files are not the import's any more.
        store.NoteImported(Sha);
        Save(database, 2, "saved by another server");
        Assert.Equal(PersistStore.AsImportedSource.None, store.AsImported(Sha));
    }

    [Fact]
    public void An_import_made_again_drops_the_copy_of_the_one_before()
    {
        var store = NewStore();
        var database = Import(store, Sha, new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        store.NoteImported(Sha);
        Assert.Null(store.KeepAsImportedBeforeSave(Sha, Ct));
        Save(database, 2, "first save");

        // The entry set aside and imported again elsewhere leaves a record of another import: it says nothing of this one.
        Import(store, Sha, new DateTime(2026, 2, 2, 0, 0, 0, DateTimeKind.Utc));
        Assert.Equal(PersistStore.AsImportedSource.None, store.AsImported(Sha));

        store.NoteImported(Sha);
        Assert.Equal(PersistStore.AsImportedSource.UnsavedProject, store.AsImported(Sha));
        Assert.False(Directory.Exists(store.AsImportedCopyDirectoryFor(Sha)));
    }

    [Fact]
    public void What_the_store_keeps_is_no_entry_and_a_key_written_before_it_kept_anything_is_the_key_still()
    {
        var store = NewStore();
        var placed = new PersistStore.ImportSpec("SuperH:BE:32:SH-2", "0x1000", "0x1100")
        {
            MemoryPlan = [new MemoryPlanEntry("io", "0xFFFF8000", "0x1000", "rw")],
        };
        // The tag 0.8.0 before D-B1-2 gave this placement: a store written then holds its import under this key.
        var key = PersistStore.KeyFor(Sha, PersistStore.ImportTagFor(placed, null));
        Assert.Equal(Sha + "-" + TagBeforeTheStoreKeptAnything, key);

        Import(store, Sha, new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        Import(store, key, new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        store.NoteImported(Sha);
        Assert.Null(store.KeepAsImportedBeforeSave(Sha, Ct));
        var binary = Path.Combine(store.BaseDirectory, "source.bin");
        File.WriteAllText(binary, "the binary");
        Assert.Null(store.KeepBinary(PersistStore.Sha256OfFile(binary), binary));

        Assert.Equal([Sha, key], store.FinishedKeys());
        Assert.Equal([key], store.OtherImportKeys(Sha));
    }

    private const string TagBeforeTheStoreKeptAnything = "94ebd35e";

    [Fact]
    public void A_binary_is_kept_once_under_its_name_and_one_that_no_longer_hashes_to_its_sha_is_not()
    {
        var store = NewStore();
        var binary = Path.Combine(store.BaseDirectory, "image.bin");
        File.WriteAllText(binary, "the bytes an import read");
        var sha = PersistStore.Sha256OfFile(binary);
        Assert.Null(store.KeptBinaryPath(sha));

        Assert.Null(store.KeepBinary(sha, binary));

        var kept = store.KeptBinaryPath(sha)!;
        Assert.Equal("image.bin", Path.GetFileName(kept));
        Assert.Equal("the bytes an import read", File.ReadAllText(kept));
        Assert.Equal(kept, store.KeptBinary(sha, out var damaged));
        Assert.Null(damaged);

        // The file changed after it was hashed for the key: what is kept has to be what the sha names.
        var other = Path.Combine(store.BaseDirectory, "other.bin");
        File.WriteAllText(other, "something else by now");
        var refused = store.KeepBinary(new string('b', 64), other);
        Assert.Contains("no longer hashes", refused, StringComparison.Ordinal);
        Assert.Null(store.KeptBinaryPath(new string('b', 64)));

        // A kept copy that changed is not what an import under this sha may read, and it goes.
        File.WriteAllText(kept, "tampered");
        Assert.Null(store.KeptBinary(sha, out damaged));
        Assert.Equal(kept, damaged);
        Assert.Null(store.KeptBinaryPath(sha));
    }
}

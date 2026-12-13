using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Const24.GhidraSharp.Mcp.Session;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>
/// What the store keeps beside its projects: a program as its import left it, and the binary an import read (D167,
/// D168). Neither is an entry, and neither moves a key.
/// </summary>
public sealed class PersistStoreKeptTests
{
    private static readonly string Sha = new('a', 64);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static PersistStore NewStore() => new(Directory.CreateTempSubdirectory("ghs_store_kept_").FullName);

    private static readonly DateTime At = new(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    private static readonly PersistStore.ImportSpec Placed = new("x86:LE:32:default", "0x1000", null);

    private static AnalysisStore.ImportProvenance By(DateTime at) => new(at, "test", 1, at, "machine");

    // A project as an import leaves it: the marker file, one database file, and the import's record.
    private static string Import(PersistStore store, string key, DateTime at)
    {
        var database = Project(store, key);
        store.SaveProgramName(key, "image.bin");
        store.SaveImport(key, new PersistStore.ImportSpec(null, null, null), importedBy: By(at));
        return database;
    }

    // The record of what an import left, which the store writes as it finishes one.
    private static void NoteAsImported(PersistStore store, string key) => store.NoteImported(key, store.ReadImportedBy(key)?.At);

    // What an import's JVM wrote, before the store marks the import finished.
    private static string Project(PersistStore store, string key)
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
        NoteAsImported(store, Sha);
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
        NoteAsImported(store, Sha);
        Save(database, 2, "saved by another server");
        Assert.Equal(PersistStore.AsImportedSource.None, store.AsImported(Sha));
    }

    [Fact]
    public void An_import_made_again_drops_the_copy_of_the_one_before()
    {
        var store = NewStore();
        var database = Import(store, Sha, new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        NoteAsImported(store, Sha);
        Assert.Null(store.KeepAsImportedBeforeSave(Sha, Ct));
        Save(database, 2, "first save");

        // The entry set aside and imported again elsewhere leaves a record of another import: it says nothing of this one.
        Import(store, Sha, new DateTime(2026, 2, 2, 0, 0, 0, DateTimeKind.Utc));
        Assert.Equal(PersistStore.AsImportedSource.None, store.AsImported(Sha));

        NoteAsImported(store, Sha);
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
        // The tag 0.8.0 before D167 gave this placement: a store written then holds its import under this key.
        var key = PersistStore.KeyFor(Sha, PersistStore.ImportTagFor(placed, null));
        Assert.Equal(Sha + "-" + TagBeforeTheStoreKeptAnything, key);

        Import(store, Sha, new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        Import(store, key, new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        NoteAsImported(store, Sha);
        Assert.Null(store.KeepAsImportedBeforeSave(Sha, Ct));
        var binary = Path.Combine(store.BaseDirectory, "source.bin");
        File.WriteAllText(binary, "the binary");
        Assert.Null(store.KeepBinary(PersistStore.Sha256OfFile(binary), binary));

        Assert.Equal([Sha, key], store.FinishedKeys());
        Assert.Equal([key], store.OtherImportKeys(Sha));
    }

    private const string TagBeforeTheStoreKeptAnything = "94ebd35e";

    // The two states a server killed while it finished an import can leave, each made by a folder where the next file goes.
    [Fact]
    public void An_import_stopped_before_its_record_is_not_finished()
    {
        var store = NewStore();
        Project(store, Sha);
        Directory.CreateDirectory(Path.Combine(store.DirectoryFor(Sha), ".import"));

        var stopped = Record.Exception(() => store.FinishImport(Sha, "image.bin", Placed, importedBy: By(At)));

        Assert.True(stopped is IOException or UnauthorizedAccessException, $"{stopped}");
        // With the name there and no record, the entry read as one that stated no placement, and the open_program that
        // was killed made a second import beside it when it was sent again.
        Assert.False(store.IsImportFinished(Sha));
        Assert.Null(store.ReadProgramName(Sha));
    }

    [Fact]
    public void An_import_stopped_before_its_name_is_finished_with_its_placement_and_what_it_left_on_record()
    {
        var store = NewStore();
        Project(store, Sha);
        Directory.CreateDirectory(Path.Combine(store.DirectoryFor(Sha), ".program"));

        var stopped = Record.Exception(() => store.FinishImport(Sha, "image.bin", Placed, importedBy: By(At)));

        Assert.True(stopped is IOException or UnauthorizedAccessException, $"{stopped}");
        Assert.True(store.IsImportFinished(Sha));
        Assert.Equal(Placed.LanguageId, store.ReadImport(Sha).LanguageId);
        // Written after the markers, the record of what the import left was missing for good, and with it the copy as imported.
        Assert.Equal(PersistStore.AsImportedSource.UnsavedProject, store.AsImported(Sha));
    }

    [Fact]
    public void A_copy_a_killed_server_left_half_made_goes_at_a_later_save_though_a_copy_is_kept_by_then()
    {
        var store = NewStore();
        var database = Import(store, Sha, At);
        NoteAsImported(store, Sha);
        Assert.Null(store.KeepAsImportedBeforeSave(Sha, Ct));
        Save(database, 2, "first save");
        var beside = Path.GetDirectoryName(store.AsImportedCopyDirectoryFor(Sha))!;
        var abandoned = Directory.CreateDirectory(Path.Combine(beside, ".copying.4242.0123")).FullName;
        Directory.SetLastWriteTimeUtc(abandoned, DateTime.UtcNow.AddHours(-2));
        // Another server's copy under way now is not abandoned.
        var underWay = Directory.CreateDirectory(Path.Combine(beside, ".copying.4343.4567")).FullName;

        Assert.Null(store.KeepAsImportedBeforeSave(Sha, Ct));

        Assert.False(Directory.Exists(abandoned));
        Assert.True(Directory.Exists(underWay));
        Assert.Equal(PersistStore.AsImportedSource.KeptCopy, store.AsImported(Sha));
    }

    [Fact]
    public void The_copy_kept_leaves_out_what_the_holder_has_not_saved()
    {
        var store = NewStore();
        var database = Import(store, Sha, At);
        NoteAsImported(store, Sha);
        // Ghidra's buffer of an open program's unsaved changes, as large as the database file beside it.
        File.WriteAllText(Path.Combine(database, "tmp1234567890.ps"), "edits not saved");

        Assert.Null(store.KeepAsImportedBeforeSave(Sha, Ct));

        var kept = Path.Combine(store.AsImportedCopyDirectoryFor(Sha), "prog.rep", "idata", "00", "~00000000.db");
        Assert.Equal(["db.1.gbf"], Directory.EnumerateFiles(kept).Select(Path.GetFileName));
    }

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

    [Fact]
    public void A_binary_a_killed_server_left_half_copied_goes_at_a_later_keep_though_a_whole_one_is_kept_by_then()
    {
        var store = NewStore();
        var binary = Path.Combine(store.BaseDirectory, "image.bin");
        File.WriteAllText(binary, "the bytes an import read");
        var sha = PersistStore.Sha256OfFile(binary);
        Assert.Null(store.KeepBinary(sha, binary));
        var beside = Path.GetDirectoryName(store.KeptBinaryPath(sha))!;
        var abandoned = Path.Combine(beside, ".copying.4242.0123");
        File.WriteAllText(abandoned, "the bytes an import");
        File.SetLastWriteTimeUtc(abandoned, DateTime.UtcNow.AddHours(-2));
        // Another server's copy under way now is not abandoned.
        var underWay = Path.Combine(beside, ".copying.4343.4567");
        File.WriteAllText(underWay, "the bytes");

        Assert.Null(store.KeepBinary(sha, binary));

        Assert.False(File.Exists(abandoned));
        Assert.True(File.Exists(underWay));
        Assert.Equal("image.bin", Path.GetFileName(store.KeptBinaryPath(sha)));
    }

    // D198 said a folder the sweep cannot list holds no keep back, and the look after the sweep listed it again and threw
    // out of the import that asked for the keep.
    [Fact]
    [SupportedOSPlatform("windows")]
    public void A_keep_into_a_folder_it_cannot_list_says_why_and_a_later_keep_sweeps_it_and_keeps()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "the folder its owner may write and not list is made by an access rule");
        var store = NewStore();
        var binary = Path.Combine(store.BaseDirectory, "image.bin");
        File.WriteAllText(binary, "the bytes an import read");
        var sha = PersistStore.Sha256OfFile(binary);
        var folder = Directory.CreateDirectory(Path.Combine(store.BaseDirectory, PersistStore.BinariesFolder, sha[..2], sha));
        var abandoned = Path.Combine(folder.FullName, ".copying.4242.0123");
        File.WriteAllText(abandoned, "the bytes an import");
        File.SetLastWriteTimeUtc(abandoned, DateTime.UtcNow.AddHours(-2));
        var noListing = new FileSystemAccessRule(WindowsIdentity.GetCurrent().User!, FileSystemRights.ListDirectory, AccessControlType.Deny);
        var rules = folder.GetAccessControl();
        rules.AddAccessRule(noListing);
        folder.SetAccessControl(rules);
        try
        {
            Assert.NotNull(store.KeepBinary(sha, binary));
        }
        finally
        {
            rules.RemoveAccessRule(noListing);
            folder.SetAccessControl(rules);
        }

        Assert.Null(store.KeepBinary(sha, binary));

        Assert.False(File.Exists(abandoned));
        Assert.Equal("image.bin", Path.GetFileName(store.KeptBinaryPath(sha)));
    }

    // File.Copy gave the copy its source's write time, so a copy of a source an hour old was, to another server's keep of
    // the same sha, a part a killed server left, and that keep could delete it before this one moved it into place.
    [Fact]
    public void A_binary_is_kept_with_the_time_it_was_copied_not_its_sources()
    {
        var store = NewStore();
        var binary = Path.Combine(store.BaseDirectory, "image.bin");
        File.WriteAllText(binary, "the bytes an import read");
        File.SetLastWriteTimeUtc(binary, DateTime.UtcNow.AddDays(-2));
        var sha = PersistStore.Sha256OfFile(binary);
        var before = DateTime.UtcNow.AddMinutes(-1);

        Assert.Null(store.KeepBinary(sha, binary));

        Assert.InRange(File.GetLastWriteTimeUtc(store.KeptBinaryPath(sha)!), before, DateTime.UtcNow.AddMinutes(1));
    }
}

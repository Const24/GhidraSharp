using System.Runtime.Versioning;
using Const24.GhidraSharp.Mcp;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>
/// Recovery from a previous run that died mid-flight. The dangerous half of this is the false
/// positive: a Ghidra <c>.gpr</c> is a 0-byte marker by design, so "empty file" must NOT read as
/// corruption or every healthy cached project would be thrown away on open.
/// </summary>
public sealed class PersistStoreHealTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("ghs_heal_").FullName;
    private const string Sha = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch (IOException) { /* best effort */ }
    }

    private PersistStore NewStore() => new(_root);

    private string MakeProject(bool healthy)
    {
        var store = NewStore();
        var dir = store.DirectoryFor(Sha);
        var rep = Path.Combine(dir, "prog.rep");
        var idata = Path.Combine(rep, "idata");
        Directory.CreateDirectory(idata);
        File.WriteAllText(store.GprPathFor(Sha), "");           // the marker is always 0 bytes
        File.WriteAllText(Path.Combine(rep, "project.prp"), "x");
        File.WriteAllText(Path.Combine(idata, "~index.dat"), healthy ? "index" : "");
        store.SaveProgramName(Sha, "prog");
        return dir;
    }

    [Fact]
    public void A_healthy_project_survives_healing_even_though_its_gpr_is_empty()
    {
        MakeProject(healthy: true);
        var store = NewStore();

        store.Heal(Sha);

        Assert.True(store.IsAnalyzed(Sha));
        Assert.Equal("prog", store.ReadProgramName(Sha));
    }

    [Fact]
    public void An_import_that_died_before_writing_the_index_is_discarded_for_reimport()
    {
        MakeProject(healthy: false); // zero-length ~index.dat is Ghidra's own "empty index" failure
        var store = NewStore();

        store.Heal(Sha);

        Assert.False(store.IsAnalyzed(Sha));
        Assert.Null(store.ReadProgramName(Sha));
    }

    [Fact]
    public void A_damaged_project_holding_a_program_is_moved_aside_whole()
    {
        // Deleted, it took everything ever saved in it, which a re-import cannot give back.
        var dir = MakeProject(healthy: false);
        var database = Path.Combine(dir, "prog.rep", "idata", "00", "~00000000.db", "db.1.gbf");
        Directory.CreateDirectory(Path.GetDirectoryName(database)!);
        File.WriteAllBytes(database, [1, 2, 3]);
        var store = NewStore();

        store.Heal(Sha);

        Assert.False(store.IsAnalyzed(Sha));
        Assert.Null(store.ReadProgramName(Sha));
        var kept = Assert.Single(Directory.GetFiles(_root, "db.1.gbf", SearchOption.AllDirectories));
        Assert.Equal([1, 2, 3], File.ReadAllBytes(kept));
        Assert.Equal("prog", File.ReadAllText(Path.Combine(Path.GetDirectoryName(kept)!, "..", "..", "..", "..", ".program")));
    }

    // A process that sets one aside tells only its caller, so an MCP server learns of a batch run's from the folder alone.
    [Fact]
    public void The_quarantine_lists_what_the_heals_of_one_key_set_aside_oldest_first()
    {
        var dir = MakeProject(healthy: false);
        var database = Path.Combine(dir, "prog.rep", "idata", "00", "~00000000.db", "db.1.gbf");
        Directory.CreateDirectory(Path.GetDirectoryName(database)!);
        File.WriteAllBytes(database, [1, 2, 3]);
        var store = NewStore();
        var healed = store.Heal(Sha)!.Path;
        var quarantine = Path.GetDirectoryName(healed)!;
        var older = Directory.CreateDirectory(Path.Combine(quarantine, $"{Sha}.20200101T000000000Z", "prog.rep")).Parent!.FullName;
        // A tagged import's key starts with the first import's, and a folder of another shape is no heal's.
        foreach (var name in new[] { $"{Sha}-0123abcd.20200101T000000000Z", $"{Sha}.notes", $"{Sha}.20200101T000000000Z.old" })
        {
            Directory.CreateDirectory(Path.Combine(quarantine, name, "prog.rep"));
        }

        Assert.Equal([older, healed], store.QuarantinedFolders(Sha));
    }

    // The folder is made before anything moves into it, so a process killed in between left an empty one, as did every
    // refused move before the heal removed what it made: read as a project set aside, it sent each open to look for markup.
    [Fact]
    public void An_empty_folder_in_the_quarantine_is_not_listed_as_a_project_set_aside()
    {
        var store = NewStore();
        var quarantine = Path.Combine(store.BaseDirectory, "quarantine");
        Directory.CreateDirectory(Path.Combine(quarantine, $"{Sha}.20200101T000000000Z"));
        var holding = Directory.CreateDirectory(Path.Combine(quarantine, $"{Sha}.20200102T000000000Z", "prog.rep")).Parent!.FullName;

        Assert.Equal([holding], store.QuarantinedFolders(Sha));
    }

    // A refused move left the folder made for it in the quarantine, one more with each refusal.
    [Fact]
    public void A_heal_whose_move_is_refused_leaves_no_folder_in_the_quarantine()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "only Windows refuses to move a folder holding a file another handle holds");
        var dir = MakeProject(healthy: false);
        var database = Path.Combine(dir, "prog.rep", "idata", "00", "~00000000.db", "db.1.gbf");
        Directory.CreateDirectory(Path.GetDirectoryName(database)!);
        File.WriteAllBytes(database, [1, 2, 3]);
        var store = NewStore();

        using (new FileStream(database, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            Assert.Throws<IOException>(() => store.Heal(Sha));
            Assert.Throws<IOException>(() => store.Heal(Sha));
        }

        // On disk, not through the listing, which passes an empty folder over.
        var quarantine = Path.Combine(store.BaseDirectory, "quarantine");
        Assert.Empty(Directory.Exists(quarantine) ? Directory.GetFileSystemEntries(quarantine) : []);
        Assert.Equal([1, 2, 3], File.ReadAllBytes(database));
    }

    // A batch run that set a project aside told only its own caller, and the error of a failed open read the journal alone.
    [Fact]
    public async Task The_error_of_an_open_that_fails_names_a_folder_another_process_set_aside()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "only Windows refuses to move a folder holding a file another handle holds");
        var ct = TestContext.Current.CancellationToken;
        var dir = MakeProject(healthy: false);
        var database = Path.Combine(dir, "prog.rep", "idata", "00", "~00000000.db", "db.1.gbf");
        Directory.CreateDirectory(Path.GetDirectoryName(database)!);
        File.WriteAllBytes(database, [1, 2, 3]);
        var store = NewStore();
        var setAside = Directory.CreateDirectory(Path.Combine(store.BaseDirectory, "quarantine", $"{Sha}.20200101T000000000Z", "prog.rep")).Parent!.FullName;
        using var journal = new MarkupJournal(Path.Combine(_root, "journal"));
        await using var sessions = Integration.ToolBench.NewSessions(new GhidraServerOptions(), store, journal, maxOpen: 1, resolver: new DirectoryProgramResolver(_root));

        Exception failed;
        using (new FileStream(database, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            failed = await Assert.ThrowsAnyAsync<Exception>(() => ProgramTools.OpenProgram(sessions, journal, Sha, ct: ct));
        }

        Assert.Contains("could not be moved", failed.Message, StringComparison.Ordinal);
        Assert.Contains(setAside, failed.Message, StringComparison.Ordinal);
    }

    // A file held open refusing its move is what this asserts about, and only Windows refuses one.
    [Fact]
    public async Task A_project_moved_aside_without_the_rest_of_its_entry_is_on_record_where_it_went()
    {
        // The next Heal finds no program in what is left and clears it without a word, so a line written only after a
        // whole move left the saved work in a folder no open ever named again.
        Assert.SkipUnless(OperatingSystem.IsWindows(), "only Windows refuses to move a file another handle holds");
        var ct = TestContext.Current.CancellationToken;
        var dir = MakeProject(healthy: false);
        var database = Path.Combine(dir, "prog.rep", "idata", "00", "~00000000.db", "db.1.gbf");
        Directory.CreateDirectory(Path.GetDirectoryName(database)!);
        File.WriteAllBytes(database, [1, 2, 3]);
        var store = NewStore();
        using var journal = new MarkupJournal(Path.Combine(_root, "journal"));
        await using var sessions = Integration.ToolBench.NewSessions(new GhidraServerOptions(), store, journal, maxOpen: 1, resolver: new DirectoryProgramResolver(_root));

        using (new FileStream(store.GprPathFor(Sha), FileMode.Open, FileAccess.Read, FileShare.None))
        {
            await Assert.ThrowsAnyAsync<Exception>(() => ProgramTools.OpenProgram(sessions, journal, Sha, ct: ct));
        }
        store.Heal(Sha);

        Assert.False(store.IsAnalyzed(Sha));
        var aside = Assert.Single(MarkupSummary.Of(await journal.ReadAsync(Sha, ct)).Quarantined).Path;
        Assert.Equal([1, 2, 3], await File.ReadAllBytesAsync(Path.Combine(aside, "prog.rep", "idata", "00", "~00000000.db", "db.1.gbf"), ct));
    }

    [Fact]
    public void A_project_holding_a_program_behind_a_missing_gpr_is_moved_aside_too()
    {
        // With no .gpr the entry read as never imported, and the import replaced the folder holding what
        // was saved. A cleaner or a partial copy drops an empty file more readily than anything else here.
        var dir = MakeProject(healthy: true);
        var database = Path.Combine(dir, "prog.rep", "idata", "00", "~00000000.db", "db.1.gbf");
        Directory.CreateDirectory(Path.GetDirectoryName(database)!);
        File.WriteAllBytes(database, [1, 2, 3]);
        var store = NewStore();
        File.Delete(store.GprPathFor(Sha));

        Assert.NotNull(store.Heal(Sha));

        Assert.False(File.Exists(database));
        Assert.Equal([1, 2, 3], File.ReadAllBytes(Assert.Single(Directory.GetFiles(_root, "db.1.gbf", SearchOption.AllDirectories))));
    }

    // Taken for damage, a lost name marker set aside a whole analysis and every markup saved in it, though the
    // project says what the program inside is called.
    [Fact]
    public void A_project_whose_name_marker_went_is_kept_while_its_import_record_is_there()
    {
        var dir = MakeProject(healthy: true);
        var store = NewStore();
        store.SaveImport(Sha, new ImportSpec(null, null, null));
        File.Delete(Path.Combine(dir, ".program"));

        Assert.Null(store.Heal(Sha));

        Assert.True(store.IsAnalyzed(Sha));
        Assert.True(store.IsImportFinished(Sha));
    }

    // Neither marker is what a run killed between saving the project and writing them leaves.
    [Fact]
    public void A_project_with_neither_marker_is_moved_aside_as_an_unfinished_import()
    {
        var dir = MakeProject(healthy: true);
        var database = Path.Combine(dir, "prog.rep", "idata", "00", "~00000000.db", "db.1.gbf");
        Directory.CreateDirectory(Path.GetDirectoryName(database)!);
        File.WriteAllBytes(database, [1, 2, 3]);
        File.Delete(Path.Combine(dir, ".program"));
        var store = NewStore();

        var aside = store.Heal(Sha);

        Assert.NotNull(aside);
        Assert.Contains("neither its .import nor its .program", aside.Reason, StringComparison.Ordinal);
        Assert.False(store.IsAnalyzed(Sha));
    }

    // What a server killed while it wrote the name left, when the name was written in place and first.
    [Fact]
    public void A_name_marker_with_nothing_in_it_finishes_no_import()
    {
        var dir = MakeProject(healthy: true);
        DatabaseFile(dir, "~00000000.db", 1, finished: true);
        File.WriteAllText(Path.Combine(dir, ".program"), "");
        var store = NewStore();

        Assert.False(store.IsImportFinished(Sha));
        Assert.Null(store.ReadProgramName(Sha));
        var aside = store.Heal(Sha);
        Assert.NotNull(aside);
        Assert.Contains("neither its .import nor its .program", aside.Reason, StringComparison.Ordinal);
        Assert.False(store.IsAnalyzed(Sha));
    }

    // A database file as Ghidra leaves it: finished, with the header it writes last, or from a save killed before that,
    // with none.
    private static string DatabaseFile(string dir, string database, int version, bool finished)
    {
        var file = Path.Combine(dir, "prog.rep", "idata", "00", database, $"db.{version}.gbf");
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        File.WriteAllBytes(file, [.. finished ? [0x2f, 0x30, 0x31, 0x2c, 0x34, 0x29, 0x2c, 0x2a] : new byte[8], (byte)version, 0, 0, 0]);
        return file;
    }

    // Ghidra opens the highest version in the folder, so with this file there every open failed on it.
    [Fact]
    public void A_save_killed_while_it_wrote_is_dropped_and_the_save_before_it_stays()
    {
        var dir = MakeProject(healthy: true);
        var before = DatabaseFile(dir, "~00000000.db", 2, finished: true);
        var killed = DatabaseFile(dir, "~00000000.db", 3, finished: false);

        Assert.Null(NewStore().Heal(Sha));

        Assert.False(File.Exists(killed));
        Assert.True(File.Exists(before));
        Assert.True(NewStore().IsAnalyzed(Sha));
    }

    [Fact]
    public void A_database_file_goes_only_as_the_newest_of_its_folder_with_no_header_over_one_that_has_it()
    {
        var dir = MakeProject(healthy: true);
        string[] stay =
        [
            // The newest is finished, and it is the one Ghidra opens.
            DatabaseFile(dir, "~00000001.db", 2, finished: false),
            DatabaseFile(dir, "~00000001.db", 10, finished: true),
            // Nothing finished is behind it to open instead.
            DatabaseFile(dir, "~00000002.db", 1, finished: false),
            DatabaseFile(dir, "~00000003.db", 4, finished: false),
            DatabaseFile(dir, "~00000003.db", 5, finished: false),
            // Two saves that finished.
            DatabaseFile(dir, "~00000004.db", 1, finished: true),
            DatabaseFile(dir, "~00000004.db", 2, finished: true),
        ];

        Assert.Null(NewStore().Heal(Sha));

        Assert.All(stay, file => Assert.True(File.Exists(file), file));
    }

    // A save under way looks the same as one that was killed, until its last write.
    [Fact]
    [UnsupportedOSPlatform("macos")]
    public void A_save_under_way_in_a_live_owner_is_left_alone()
    {
        Assert.SkipWhen(OperatingSystem.IsMacOS(), "byte-range locks are unavailable on macOS");
        var dir = MakeProject(healthy: true);
        DatabaseFile(dir, "~00000000.db", 2, finished: true);
        var underWay = DatabaseFile(dir, "~00000000.db", 3, finished: false);
        var channelLock = Path.Combine(dir, "prog.lock~");
        File.WriteAllText(channelLock, "");

        using var held = new FileStream(channelLock, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
        held.Lock(0, long.MaxValue);
        try
        {
            NewStore().Heal(Sha);
            Assert.True(File.Exists(underWay));
        }
        finally
        {
            held.Unlock(0, long.MaxValue);
        }
    }

    [Fact]
    public void A_project_missing_its_rep_directory_is_discarded()
    {
        var store = NewStore();
        Directory.CreateDirectory(store.DirectoryFor(Sha));
        File.WriteAllText(store.GprPathFor(Sha), "");

        store.Heal(Sha);

        Assert.False(store.IsAnalyzed(Sha));
    }

    [Fact]
    public void A_lock_left_by_a_dead_owner_is_cleared_and_the_project_kept()
    {
        var dir = MakeProject(healthy: true);
        var lockFile = Path.Combine(dir, "prog.lock");
        File.WriteAllText(lockFile, "Hostname=somebody\n");
        File.WriteAllText(lockFile + "~", "");   // no live process holds a byte-range lock on it

        var store = NewStore();
        store.Heal(Sha);

        Assert.False(File.Exists(lockFile));
        Assert.False(File.Exists(lockFile + "~"));
        Assert.True(store.IsAnalyzed(Sha));
    }

    // Byte-range locks — what this asserts about — do not exist on macOS.
    [Fact]
    [UnsupportedOSPlatform("macos")]
    public void A_lock_held_by_a_live_owner_is_left_alone()
    {
        Assert.SkipWhen(OperatingSystem.IsMacOS(), "byte-range locks are unavailable on macOS");
        var dir = MakeProject(healthy: true);
        var lockFile = Path.Combine(dir, "prog.lock");
        File.WriteAllText(lockFile, "Hostname=somebody\n");
        var channelLock = lockFile + "~";
        File.WriteAllText(channelLock, "");

        // Stand in for a running Ghidra: hold the byte-range lock the way FileChannelLock does.
        using var held = new FileStream(channelLock, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
        held.Lock(0, long.MaxValue);
        try
        {
            NewStore().Heal(Sha);
            Assert.True(File.Exists(channelLock), "a live owner's lock must never be removed");
            Assert.True(File.Exists(lockFile));
        }
        finally
        {
            held.Unlock(0, long.MaxValue);
        }
    }

    // Byte-range locks — what this asserts about — do not exist on macOS.
    [Fact]
    [UnsupportedOSPlatform("macos")]
    public async Task A_lock_whose_owner_is_on_its_way_out_does_not_leave_a_damaged_project_in_place()
    {
        // A kill only starts a JVM going, and its handles close last. Taken for a live owner, the entry stayed,
        // and the open after it failed for good on a marker that would never come back.
        Assert.SkipWhen(OperatingSystem.IsMacOS(), "byte-range locks are unavailable on macOS");
        var ct = TestContext.Current.CancellationToken;
        MakeProject(healthy: false);
        var store = NewStore();
        var channelLock = Path.Combine(store.DirectoryFor(Sha), "prog.lock~");
        await File.WriteAllTextAsync(channelLock, "", ct);

        var held = new FileStream(channelLock, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
        held.Lock(0, long.MaxValue);
        var dying = Task.Run(
            async () =>
            {
                await Task.Delay(1000, ct);
                await held.DisposeAsync();
            },
            ct);

        store.Heal(Sha);
        await dying;

        Assert.False(store.IsAnalyzed(Sha));
    }

    // Byte-range locks — what this asserts about — do not exist on macOS.
    [Fact]
    [UnsupportedOSPlatform("macos")]
    public void A_free_lock_something_else_has_open_is_not_a_live_owner()
    {
        // The lock is what says a project is owned. A scanner holding the file for a moment refuses its
        // deletion, which said the same as a held lock, and the damaged entry stayed.
        Assert.SkipWhen(OperatingSystem.IsMacOS(), "byte-range locks are unavailable on macOS");
        MakeProject(healthy: false);
        var store = NewStore();
        var channelLock = Path.Combine(store.DirectoryFor(Sha), "prog.lock~");
        File.WriteAllText(channelLock, "");

        using var scanner = new FileStream(channelLock, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        store.Heal(Sha);

        Assert.False(store.IsAnalyzed(Sha));
    }

    // Byte-range locks — what this asserts about — do not exist on macOS.
    [Fact]
    [UnsupportedOSPlatform("macos")]
    public void A_project_that_looks_damaged_under_a_live_owner_is_left_alone()
    {
        // Another server on this store can be rewriting the index when this one looks, and an empty
        // index is what damage looks like. Taking the project away would be the damage.
        Assert.SkipWhen(OperatingSystem.IsMacOS(), "byte-range locks are unavailable on macOS");
        MakeProject(healthy: false);
        var store = NewStore();
        var channelLock = Path.Combine(store.DirectoryFor(Sha), "prog.lock~");
        File.WriteAllText(channelLock, "");

        using var held = new FileStream(channelLock, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
        held.Lock(0, long.MaxValue);
        try
        {
            store.Heal(Sha);
            Assert.True(store.IsAnalyzed(Sha));
            Assert.Equal("prog", store.ReadProgramName(Sha));
        }
        finally
        {
            held.Unlock(0, long.MaxValue);
        }
    }
}

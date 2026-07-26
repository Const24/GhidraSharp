using System.Runtime.Versioning;
using Const24.GhidraSharp.Mcp.Session;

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
}

using Const24.GhidraSharp.Mcp.Session;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>An import's tag names its folder in the store, so a tag that moves strands the import made under it.</summary>
public sealed class ImportTagTests
{
    private static PersistStore.ImportSpec Placed(params MemoryPlanEntry[] plan) =>
        new("SuperH:BE:32:SH-2", "0x2000", "0x2000") { MemoryPlan = plan };

    private static readonly MemoryPlanEntry Code = new("code", "0x2000", "0x50", "rx");
    private static readonly MemoryPlanEntry Mirror = new("mirror", "0x90000", "0x10", "r", "0x20");

    // The literal is the first eight hex digits of the SHA-256 of the placement's text as the store wrote it before volatile
    // and context existed (a 0.8.0 candidate; 0.7.x had no memory plan), hashed by hand:
    // language=superh:be:32:sh-2, base=2000, entry=2000 and memory_plan=[{"name":"code","start":"2000","size":"50",
    // "permissions":"rx"},{"name":"mirror","start":"90000","size":"10","permissions":"r","fileOffset":"20"}], one a line.
    private const string TagBeforeTheNewFields = "2c264bfa";

    [Fact]
    public void A_plan_stated_before_volatile_existed_keeps_its_tag() =>
        Assert.Equal(TagBeforeTheNewFields, PersistStore.ImportTagFor(Placed(Code, Mirror), statedSeeds: null));

    [Fact]
    public void Volatile_stated_false_is_the_plan_without_it_and_stated_true_is_another_import()
    {
        var unset = PersistStore.ImportTagFor(Placed(Code, Mirror), statedSeeds: null);

        Assert.Equal(unset, PersistStore.ImportTagFor(Placed(Code, Mirror with { Volatile = false }), statedSeeds: null));
        Assert.NotEqual(unset, PersistStore.ImportTagFor(Placed(Code, Mirror with { Volatile = true }), statedSeeds: null));
    }

    private static string TagWith(params ContextEntry[] context) =>
        PersistStore.ImportTagFor(Placed(Code, Mirror) with { Context = context }, statedSeeds: null);

    [Fact]
    public void A_context_is_part_of_the_tag_in_one_spelling_and_no_part_of_it_when_none_is_stated()
    {
        Assert.Equal(TagBeforeTheNewFields, TagWith());
        var everywhere = TagWith(new ContextEntry("vle", 1));
        Assert.NotEqual(TagBeforeTheNewFields, everywhere);
        Assert.NotEqual(everywhere, TagWith(new ContextEntry("vle", 0)));
        Assert.NotEqual(everywhere, TagWith(new ContextEntry("vle", 1, "0x0", "0xFF")));
        // The register keeps its case: an import takes a field in the language's own spelling only.
        Assert.NotEqual(everywhere, TagWith(new ContextEntry("VLE", 1)));
        Assert.Equal(
            TagWith(new ContextEntry("vle", 1, "0x0", "0xFF"), new ContextEntry("TMode", 0)),
            TagWith(new ContextEntry(" TMode ", 0), new ContextEntry("vle", 1, "0000", "ff")));
    }

    [Fact]
    public void A_context_survives_the_store_record_and_a_record_written_before_the_field_reads_as_none()
    {
        var root = Directory.CreateTempSubdirectory("ghs_import_tag_").FullName;
        try
        {
            var store = new PersistStore(root);
            var key = new string('a', 64);
            Directory.CreateDirectory(store.DirectoryFor(key));
            store.SaveImport(key, Placed(Code) with { Context = [new ContextEntry("vle", 1, "0x0", "0xFF"), new ContextEntry("vle", 0)] });

            Assert.Equal([new ContextEntry("vle", 0), new ContextEntry("vle", 1, "0", "ff")], store.ReadImport(key).Context);

            // The record as 0.7.x wrote it for this placement.
            File.WriteAllLines(Path.Combine(store.DirectoryFor(key), ".import"), ["language=SuperH:BE:32:SH-2", "base=0x2000", "entry=0x2000"]);
            var before = store.ReadImport(key);
            Assert.Null(before.Context);
            Assert.Equal(("SuperH:BE:32:SH-2", "0x2000", "0x2000"), (before.LanguageId, before.BaseAddress, before.EntryPoint));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void A_volatile_range_survives_the_store_record_and_one_without_it_reads_as_unset()
    {
        var kept = MemoryPlanEntry.ParseCanonical(MemoryPlanEntry.Canonical([Code, Mirror with { Volatile = true }]))!;

        Assert.Null(kept.Single(e => e.Name == "code").Volatile);
        Assert.True(kept.Single(e => e.Name == "mirror").Volatile);
    }
}

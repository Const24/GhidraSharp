using Const24.GhidraSharp.Mcp.Tools;
using static Const24.GhidraSharp.Tests.ToolReply;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// What the tools say of the imports of a PE on a real engine, each reached by the code in another way: called through its
/// slot, jumped to through it, called through a stub, read as data, or not reached at all.
/// </summary>
[Trait("Category", "Integration")]
public sealed class PeImportsTests : IEngineGated
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static Task<ToolBench> OpenAsync() =>
        ToolBench.OpenAsync(PeWithImports.Build(), writable: false, baseAddress: null, language: null);

    // The field held what the file has in the slot, which is no address of this program, and three texts said that the slot
    // answers nothing. The import by ordinal held its number there.
    [Fact]
    public async Task Iat_slot_is_the_address_of_the_slot_and_xrefs_on_it_gives_the_instructions_that_read_it()
    {
        await using var bench = await OpenAsync();

        var slots = Rows(await NavigationTools.Imports(bench.Sessions, bench.ProgramId, ct: Ct))
            .ToDictionary(row => (string)Field(row, "name")!, row => (string?)Field(row, "iat_slot"), StringComparer.Ordinal);

        // The stub reads its slot, and the function that calls the stub does not.
        (string Import, string[] Readers)[] read =
        [
            (PeWithImports.Called, [PeWithImports.CallsTheSlot]),
            (PeWithImports.Jumped, [PeWithImports.TheJump]),
            (PeWithImports.Stubbed, [PeWithImports.Stub]),
            (PeWithImports.Datum, [PeWithImports.ReadsTheDatum]),
            (PeWithImports.ByOrdinal, [PeWithImports.CallsTheOrdinal]),
            (PeWithImports.Unused, []),
        ];
        Assert.Equal(read.ToDictionary(r => r.Import, r => (string?)PeWithImports.SlotOf(r.Import)), slots);
        foreach (var (import, readers) in read)
        {
            // The first slot is where its section starts too, so fields of the file's header refer to it, from no function.
            var rows = Rows(await NavigationTools.Xrefs(bench.Sessions, bench.ProgramId, slots[import], ct: Ct));
            Assert.Equal(readers, rows.Where(row => Field(row, "from_function") is not null).Select(row => (string)Field(row, "from")!));
        }
    }

    // An instruction can refer to an import by a data reference too, from its start or from inside it, and it is no slot,
    // however low it sits.
    [Fact]
    public async Task An_import_with_two_slots_gives_the_lowest()
    {
        await using var bench = await ToolBench.OpenAsync(X86Image.FiveFunctions(), writable: true);
        await bench.RunScriptAsync("TwoSlots", """
            import ghidra.app.script.GhidraScript;
            import ghidra.program.model.symbol.RefType;
            import ghidra.program.model.symbol.SourceType;

            public class TwoSlots extends GhidraScript {
                @Override protected void run() throws Exception {
                    for (long from : new long[] { 0x401900L, 0x401800L, 0x401a00L, 0x401040L, 0x401052L }) {
                        currentProgram.getReferenceManager().addExternalReference(
                            toAddr(from), "LIB.dll", "twice", null, SourceType.USER_DEFINED, 0, RefType.DATA);
                    }
                }
            }
            """);

        var import = Assert.Single(Rows(await NavigationTools.Imports(bench.Sessions, bench.ProgramId, ct: Ct)));

        Assert.Equal("twice", Field(import, "name"));
        Assert.Equal("00401800", Field(import, "iat_slot"));
        // Each of the five is on record, so the lowest slot was picked and not the one there was.
        Assert.Equal(
            5, Field(await NavigationTools.Xrefs(bench.Sessions, bench.ProgramId, (string)Field(import, "xref_address")!, ct: Ct), "Total"));
    }

    [Fact]
    public async Task An_import_with_no_slot_leaves_iat_slot_out()
    {
        await using var bench = await ToolBench.OpenAsync(ElfWithImports.Build().Image, writable: false, baseAddress: null, language: null);

        var rows = Rows(await NavigationTools.Imports(bench.Sessions, bench.ProgramId, ct: Ct));

        Assert.Equal(4, rows.Count);
        Assert.All(rows, row => Assert.Null(Field(row, "iat_slot")));
    }
}

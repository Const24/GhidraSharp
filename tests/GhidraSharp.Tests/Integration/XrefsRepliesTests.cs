using Const24.GhidraSharp.Mcp.Tools;
using static Const24.GhidraSharp.Tests.Integration.X86Image;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// What <c>xrefs</c> says on a real engine about an address nothing refers to.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class XrefsRepliesTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // total 0 was one answer for an address off the map, one inside a function that nothing names, and one
    // nothing refers to. address_in_memory and the function tell them apart, and the entry is where to ask next.
    // The address comes back as the server read it, which is what shows a bare number went to the default space.
    [Theory]
    [InlineData("0x900000", "00900000", false, null, null)]
    [InlineData(LooseCode, LooseCode, true, null, null)]
    [InlineData("00401041", "00401041", true, "FUN_00401040", ReturnsOne)]
    [InlineData(Entry, Entry, true, "FUN_00401000", Entry)]
    public async Task Xrefs_with_no_rows_says_what_the_address_is(string address, string read, bool inMemory, string? function, string? entry)
    {
        await using var bench = await OpenWithLooseCodeAsync();

        var page = await NavigationTools.Xrefs(bench.Sessions, bench.ProgramId, address, ct: Ct);

        Assert.Equal(0, ToolReply.Field(page, "Total"));
        var absence = ToolReply.Field(page, "Absence")!;
        Assert.Equal(read, ToolReply.Field(absence, "address"));
        Assert.Equal(inMemory, ToolReply.Field(absence, "address_in_memory"));
        Assert.Equal(function, ToolReply.Field(absence, "containing_function"));
        Assert.Equal(entry, ToolReply.Field(absence, "function_entry"));
        Assert.NotNull(ToolReply.Field(absence, "scope"));
    }

    // On a reply with rows the same block is noise a reader learns to skip (D31).
    [Fact]
    public async Task Xrefs_with_rows_carries_no_absence()
    {
        await using var bench = await ToolBench.OpenAsync(FiveFunctions(), writable: false);

        var page = await NavigationTools.Xrefs(bench.Sessions, bench.ProgramId, ReturnsOne, ct: Ct);

        Assert.Equal(1, ToolReply.Field(page, "Total"));
        Assert.Null(ToolReply.Field(page, "Absence"));
    }

    // At the entry's second call: what that call points to, who points at its target, and for function every
    // reference the containing body makes, its calls and a leaf's read alike.
    [Theory]
    [InlineData("from", "00401005", new[] { "00401005>00401030 UNCONDITIONAL_CALL" })]
    [InlineData("to", LoadsSecondGlobal, new[] { "00401005>00401030 UNCONDITIONAL_CALL" })]
    [InlineData("function", "00401005", new[]
    {
        "00401000>00401020 UNCONDITIONAL_CALL", "00401005>00401030 UNCONDITIONAL_CALL",
        "0040100a>00401040 UNCONDITIONAL_CALL", "0040100f>00401050 UNCONDITIONAL_CALL",
    })]
    [InlineData("function", "00401025", new[] { "00401020>00404000 READ" })]
    public async Task Xrefs_reads_the_references_its_direction_names(string direction, string address, string[] references)
    {
        await using var bench = await ToolBench.OpenAsync(FiveFunctions(), writable: false);

        var page = await NavigationTools.Xrefs(bench.Sessions, bench.ProgramId, address, direction, ct: Ct);

        var rows = ((IEnumerable<object>)ToolReply.Field(page, "Items")!)
            .Select(r => $"{ToolReply.Field(r, "from")}>{ToolReply.Field(r, "to")} {ToolReply.Field(r, "type")}")
            .Order(StringComparer.Ordinal);
        Assert.Equal(references, rows);
    }

    // Resolved against the bodies the server reports: the read sits inside the function at LoadsFirstGlobal, and the
    // pointer in data inside none.
    [Fact]
    public async Task Xrefs_names_the_function_each_reference_comes_from()
    {
        await using var bench = await FindStringsRepliesTests.OpenWithReferencedStringAsync();

        var page = await NavigationTools.Xrefs(bench.Sessions, bench.ProgramId, FindStringsRepliesTests.ReferencedString, ct: Ct);

        var rows = ((IEnumerable<object>)ToolReply.Field(page, "Items")!)
            .Select(r => $"{ToolReply.Field(r, "from")} {ToolReply.Field(r, "from_function")} {ToolReply.Field(r, "from_function_entry")}")
            .Order(StringComparer.Ordinal);
        Assert.Equal([$"{LoadsFirstGlobal} FUN_00401020 {LoadsFirstGlobal}", $"{FindStringsRepliesTests.PointerInData}  "], rows);
    }

    [Fact]
    public async Task Xrefs_to_a_function_of_this_program_leaves_out_the_calls_to_a_thunk_of_it()
    {
        var image = FiveFunctions();
        new byte[] { 0xE9, 0xDB, 0xFF, 0xFF, 0xFF }.CopyTo(image, 0x60);         // JMP 0x401040
        new byte[] { 0xE8, 0xEB, 0xFF, 0xFF, 0xFF, 0xC3 }.CopyTo(image, 0x70);   // CALL 0x401060; RET
        await using var bench = await ToolBench.OpenAsync(image, writable: true);
        await bench.RunScriptAsync("AddThunkOfReturnsOne", """
            import ghidra.app.script.GhidraScript;
            import ghidra.program.model.address.AddressSet;
            import ghidra.program.model.symbol.SourceType;

            public class AddThunkOfReturnsOne extends GhidraScript {
                @Override protected void run() throws Exception {
                    disassemble(toAddr(0x401060L));
                    disassemble(toAddr(0x401070L));
                    var thunk = toAddr(0x401060L);
                    currentProgram.getFunctionManager().createThunkFunction("thunk_of_returns_one", currentProgram.getGlobalNamespace(),
                        thunk, new AddressSet(thunk, toAddr(0x401064L)), getFunctionAt(toAddr(0x401040L)), SourceType.USER_DEFINED);
                    createFunction(toAddr(0x401070L), "calls_the_thunk");
                }
            }
            """);

        static async Task<string[]> References(ToolBench bench, string address)
        {
            var page = await NavigationTools.Xrefs(bench.Sessions, bench.ProgramId, address, ct: Ct);
            return [.. ((IEnumerable<object>)ToolReply.Field(page, "Items")!)
                .Select(r => $"{ToolReply.Field(r, "from")}>{ToolReply.Field(r, "to")} {ToolReply.Field(r, "type")}")
                .Order(StringComparer.Ordinal)];
        }

        Assert.Equal(["00401070>00401060 UNCONDITIONAL_CALL"], await References(bench, "00401060"));
        Assert.Equal(["0040100a>00401040 UNCONDITIONAL_CALL", "00401060>00401040 UNCONDITIONAL_JUMP"], await References(bench, ReturnsOne));
    }

    // What imports gives for one nobody calls: not in memory, which alone would read as a bad address.
    [Fact]
    public async Task Xrefs_on_an_import_nothing_calls_names_the_import()
    {
        await using var bench = await ToolBench.OpenAsync(FiveFunctions(), writable: true);
        await bench.RunScriptAsync("AddImport", AddImport);
        var import = Assert.Single(await bench.ClientCallAsync(c => c.ListImportsAsync(null, Ct)));

        var page = await NavigationTools.Xrefs(bench.Sessions, bench.ProgramId, import.ExternalAddress, ct: Ct);

        var absence = ToolReply.Field(page, "Absence")!;
        Assert.Equal(false, ToolReply.Field(absence, "address_in_memory"));
        Assert.Equal("imported_fn", ToolReply.Field(absence, "containing_function"));
    }
}

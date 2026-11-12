using Const24.GhidraSharp.Mcp.Tools;
using static Const24.GhidraSharp.Tests.Integration.X86Image;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// What <c>listing</c> says on a real engine about why it stopped, and about a function it has nothing
/// to list for.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class ListingRepliesTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // The silent 64: hasMore false and a total of what was read, so it read as all there is.
    [Fact]
    public async Task Listing_outside_any_function_says_it_stopped_at_a_window_and_a_count_reads_further()
    {
        await using var bench = await OpenWithLooseCodeAsync();

        var window = await CodeTools.Listing(bench.Sessions, bench.ProgramId, LooseCode, ct: Ct);

        Assert.Equal(64, ToolReply.Field(window, "Total"));
        Assert.Equal("default_window", ToolReply.Field(window, "StoppedBy"));
        Assert.NotNull(ToolReply.Field(window, "Notice"));

        var further = await CodeTools.Listing(bench.Sessions, bench.ProgramId, LooseCode, count: 65, ct: Ct);
        Assert.Equal(65, ToolReply.Field(further, "Total"));
    }

    [Fact]
    public async Task Listing_outside_any_function_that_runs_out_first_does_not_blame_the_window()
    {
        await using var bench = await OpenWithLooseCodeAsync();

        // 80 of the 100 alternating bytes in, so 21 instructions are left.
        var page = await CodeTools.Listing(bench.Sessions, bench.ProgramId, "00401850", ct: Ct);

        Assert.Equal(21, ToolReply.Field(page, "Total"));
        Assert.Equal("end_of_listing", ToolReply.Field(page, "StoppedBy"));
    }

    [Theory]
    [InlineData("00401100")]
    [InlineData("overlay::00401100")]
    public async Task Listing_past_the_last_code_of_an_address_space_does_not_go_on_into_another(string address)
    {
        await using var bench = await ToolBench.OpenAsync(FiveFunctions(), writable: true);
        await bench.RunScriptAsync("AddOverlayWithCode", """
            import ghidra.app.script.GhidraScript;

            public class AddOverlayWithCode extends GhidraScript {
                @Override protected void run() throws Exception {
                    var overlay = currentProgram.getMemory().createInitializedBlock(
                        "overlay", toAddr(0x401000L), 0x200, (byte) 0, monitor, true);
                    setBytes(overlay.getStart(), new byte[] { (byte) 0x90, (byte) 0x90, (byte) 0xC3 });
                    disassemble(overlay.getStart());
                }
            }
            """);

        var window = await CodeTools.Listing(bench.Sessions, bench.ProgramId, address, ct: Ct);
        var counted = await CodeTools.Listing(bench.Sessions, bench.ProgramId, address, count: 10, ct: Ct);

        Assert.Equal(0, ToolReply.Field(window, "Total"));
        Assert.Equal("end_of_listing", ToolReply.Field(window, "StoppedBy"));
        Assert.Equal(0, ToolReply.Field(counted, "Total"));
    }

    // A count equal to what is left is the case the reply cannot see without looking one past it.
    [Theory]
    [InlineData(LooseCodeInstructions - 1, LooseCodeInstructions - 1, "count")]
    [InlineData(LooseCodeInstructions, LooseCodeInstructions, "end_of_listing")]
    [InlineData(LooseCodeInstructions + 1, LooseCodeInstructions, "end_of_listing")]
    [InlineData(int.MaxValue, LooseCodeInstructions, "end_of_listing")]
    public async Task Listing_with_a_count_tells_stopping_at_it_from_running_out(int count, int rows, string stoppedBy)
    {
        await using var bench = await OpenWithLooseCodeAsync();

        var page = await CodeTools.Listing(bench.Sessions, bench.ProgramId, LooseCode, count: count, limit: 1000, ct: Ct);

        Assert.Equal(rows, ToolReply.Field(page, "Total"));
        Assert.Equal(stoppedBy, ToolReply.Field(page, "StoppedBy"));
    }

    // The first row moved on silently, so it read as code at the address asked for.
    [Theory]
    [InlineData("00401700", 5, "the bytes there are undefined", LooseCode, 0x100UL)]
    [InlineData("00401700", 0, "the bytes there are undefined", LooseCode, 0x100UL)]
    [InlineData("00401001", 3, "it is inside the instruction at 00401000", "00401005", 4UL)]
    public async Task Listing_from_an_address_with_no_instruction_says_how_far_on_the_first_row_is(
        string address, int count, string says, string firstRow, ulong skipped)
    {
        await using var bench = await OpenWithLooseCodeAsync();

        var page = await CodeTools.Listing(bench.Sessions, bench.ProgramId, address, count: count, ct: Ct);

        Assert.Equal(firstRow, ToolReply.Field(page, "FirstRowAt"));
        Assert.Equal(skipped, ToolReply.Field(page, "SkippedBytes"));
        var notice = (string)ToolReply.Field(page, "Notice")!;
        Assert.StartsWith($"no instruction at {address}: {says}", notice, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Listing_from_an_instruction_says_nothing_of_skipping()
    {
        await using var bench = await OpenWithLooseCodeAsync();

        var page = await CodeTools.Listing(bench.Sessions, bench.ProgramId, LooseCode, count: 5, ct: Ct);

        Assert.Null(ToolReply.Field(page, "FirstRowAt"));
        Assert.Null(ToolReply.Field(page, "SkippedBytes"));
        Assert.Null(ToolReply.Field(page, "Notice"));
    }

    // An empty read of a function reads as a function with no code, which is a different thing.
    [Fact]
    public async Task Listing_a_function_with_nothing_disassembled_says_so()
    {
        await using var bench = await ToolBench.OpenAsync(FiveFunctions(), writable: true);
        await bench.RunScriptAsync("AddPlaceholderAndUnbackedFunction", AddPlaceholderAndUnbackedFunction);

        var page = await CodeTools.Listing(bench.Sessions, bench.ProgramId, Unbacked, ct: Ct);

        Assert.Equal(0, ToolReply.Field(page, "Total"));
        Assert.Equal("not_disassembled", ToolReply.Field(page, "StoppedBy"));
    }

    // Nothing could be disassembled in either, and saying that it is not reads as something to fix.
    [Fact]
    public async Task Listing_an_import_or_its_placeholder_says_it_is_imported()
    {
        await using var bench = await ToolBench.OpenAsync(FiveFunctions(), writable: true);
        await bench.RunScriptAsync("AddPlaceholderAndUnbackedFunction", AddPlaceholderAndUnbackedFunction);
        var import = Assert.Single(await bench.ClientCallAsync(c => c.ListImportsAsync(null, Ct)));

        foreach (var address in new[] { import.ExternalAddress, Placeholder })
        {
            var page = await CodeTools.Listing(bench.Sessions, bench.ProgramId, address, ct: Ct);

            Assert.Equal(0, ToolReply.Field(page, "Total"));
            Assert.Equal("imported", ToolReply.Field(page, "StoppedBy"));
        }
    }
}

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

    // The text says [EBP + -0x4] where function's locals say Stack[-0x8]:4, and nothing tied the two.
    [Fact]
    public async Task Listing_names_the_stack_variables_a_row_refers_to_as_function_names_its_locals()
    {
        var image = new byte[0x1000];
        void Put(int at, params byte[] bytes) => bytes.CopyTo(image, at);
        Put(0x000, 0xE8, 0xFB, 0x00, 0x00, 0x00);      // CALL 0x401100
        Put(0x005, 0xC3);                              // RET
        Put(0x100, 0x55, 0x89, 0xE5);                  // PUSH EBP; MOV EBP,ESP
        Put(0x103, 0x83, 0xEC, 0x08);                  // SUB ESP,8
        Put(0x106, 0xC7, 0x45, 0xFC, 7, 0, 0, 0);      // MOV dword ptr [EBP-4],7
        Put(0x10D, 0x8B, 0x45, 0xFC);                  // MOV EAX,dword ptr [EBP-4]
        Put(0x110, 0xC9);                              // LEAVE
        Put(0x111, 0xC3);                              // RET
        await using var bench = await ToolBench.OpenAsync(image, writable: true);

        var page = await CodeTools.Listing(bench.Sessions, bench.ProgramId, "00401100", ct: Ct);
        var rows = ((System.Collections.IEnumerable)ToolReply.Field(page, "Items")!).Cast<Mcp.Payload.ListingRow>().ToList();
        var function = await bench.ClientCallAsync(c => c.GetFunctionAtAsync("0x401100", false, Ct));

        var local = Assert.Single(function.Locals, l => l.Storage == "Stack[-0x8]:4");
        Assert.Equal([local.Name], Assert.Single(rows, r => r.Address == "0040110d").StackVariables);
        Assert.Null(Assert.Single(rows, r => r.Address == "00401100").StackVariables);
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

    // listing reads from an address, and a function's name read as one came back as the server's bad address, which does not
    // say a name is not taken there or where one is (D228). A count reads from the address, and none asks what holds it.
    [Theory]
    [InlineData(0)]
    [InlineData(5)]
    public async Task Listing_refuses_a_functions_name_saying_it_takes_an_address(int count)
    {
        await using var bench = await ToolBench.OpenAsync(FiveFunctions(), writable: false);
        var named = (await bench.ClientCallAsync(c => c.ListFunctionsAsync(ct: Ct))).First(f => f.EntryPoint == ReturnsOne).Name;

        var refused = await Assert.ThrowsAsync<ModelContextProtocol.McpException>(
            () => CodeTools.Listing(bench.Sessions, bench.ProgramId, named, count: count, ct: Ct));

        Assert.StartsWith($"listing takes an address, not a name, and '{named}' does not read as one.", refused.Message, StringComparison.Ordinal);
    }
}

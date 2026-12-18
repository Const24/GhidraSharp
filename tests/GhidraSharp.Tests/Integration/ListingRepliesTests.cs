using Const24.GhidraSharp.Mcp.Payload;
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

    // The text says [EBP + -0x4] where function's locals say Stack[-0x8]:4, and a name alone was all that tied the two.
    [Fact]
    public async Task Listing_gives_the_stack_place_a_row_refers_to_with_the_local_function_gives_there()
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
        var rows = ((System.Collections.IEnumerable)ToolReply.Field(page, "Items")!).Cast<ListingRow>().ToList();
        var function = await bench.ClientCallAsync(c => c.GetFunctionAtAsync("0x401100", false, Ct));

        var local = Assert.Single(function.Locals, l => l.Storage == "Stack[-0x8]:4");
        Assert.Equal(
            [new ListingRowStackVariable { FrameOffset = "-0x8", Name = local.Name, Storage = local.Storage }],
            Assert.Single(rows, r => r.Address == "0040110d").StackVariables);
        Assert.Null(Assert.Single(rows, r => r.Address == "00401100").StackVariables);
    }

    // Two buffers passed by LEA, a read into the first, and a write whose local is then taken out of the frame. A row named
    // the variable alone, which in a buffer is not where the row reads, and dropped a reference no variable held (D235).
    [Fact]
    public async Task Listing_gives_each_stack_reference_its_own_offset_and_keeps_one_no_variable_holds()
    {
        var image = new byte[0x1000];
        void Put(int at, params byte[] bytes) => bytes.CopyTo(image, at);
        Put(0x000, 0xE8, 0xFB, 0x00, 0x00, 0x00);             // CALL 0x401100
        Put(0x005, 0xC3);                                     // RET
        Put(0x080, 0xC3);                                     // RET
        Put(0x100, 0x55, 0x89, 0xE5);                         // PUSH EBP; MOV EBP,ESP
        Put(0x103, 0x81, 0xEC, 0x70, 0x04, 0x00, 0x00);       // SUB ESP,0x470
        Put(0x109, 0x8D, 0x4D, 0xB4);                         // LEA ECX,[EBP-0x4c]
        Put(0x10C, 0x51, 0xE8, 0x6E, 0xFF, 0xFF, 0xFF);       // PUSH ECX; CALL 0x401080
        Put(0x112, 0x83, 0xC4, 0x04);                         // ADD ESP,4
        Put(0x115, 0x8D, 0x95, 0x94, 0xFB, 0xFF, 0xFF);       // LEA EDX,[EBP-0x46c]
        Put(0x11B, 0x52, 0xE8, 0x5F, 0xFF, 0xFF, 0xFF);       // PUSH EDX; CALL 0x401080
        Put(0x121, 0x83, 0xC4, 0x04);                         // ADD ESP,4
        Put(0x124, 0x8B, 0x45, 0xC0);                         // MOV EAX,dword ptr [EBP-0x40]
        Put(0x127, 0xC7, 0x45, 0xF8, 0, 0, 0, 0);             // MOV dword ptr [EBP-0x8],0
        Put(0x12E, 0xC9, 0xC3);                               // LEAVE; RET
        await using var bench = await ToolBench.OpenAsync(image, writable: true);

        // As analysis left it, each LEA's place starts a local, which function gives with the same storage.
        var (rows, locals) = await FrameAsync(bench);
        foreach (var (row, offset) in new[] { ("00401109", "-0x50"), ("00401115", "-0x470") })
        {
            var place = Assert.Single(rows[row]!);
            Assert.Equal(offset, place.FrameOffset);
            Assert.Contains(locals, l => l.Name == place.Name && l.Storage == place.Storage);
        }

        // An analyst's two buffers over those places, and the local the write went to removed.
        await bench.RunScriptAsync("MakeBuffers", """
            import ghidra.app.script.GhidraScript;
            import ghidra.program.model.data.ArrayDataType;
            import ghidra.program.model.data.ByteDataType;
            import ghidra.program.model.symbol.SourceType;

            public class MakeBuffers extends GhidraScript {
                @Override protected void run() throws Exception {
                    var fn = getFunctionAt(toAddr(0x401100L));
                    for (var v : fn.getStackFrame().getStackVariables()) {
                        int at = v.getStackOffset();
                        if ((at >= -0x50 && at < -0x10) || (at >= -0x470 && at < -0x70) || at == -0xc) {
                            fn.removeVariable(v);
                        }
                    }
                    var bytes = ByteDataType.dataType;
                    fn.getStackFrame().createVariable("first", -0x50, new ArrayDataType(bytes, 0x40, 1), SourceType.USER_DEFINED);
                    fn.getStackFrame().createVariable("second", -0x470, new ArrayDataType(bytes, 0x400, 1), SourceType.USER_DEFINED);
                }
            }
            """);
        (rows, locals) = await FrameAsync(bench);

        Assert.Contains(locals, l => l.Name == "first" && l.Storage == "Stack[-0x50]:64");
        Assert.Equal(
            [new ListingRowStackVariable { FrameOffset = "-0x44", Name = "first", Storage = "Stack[-0x50]:64" }],
            rows["00401124"]);
        Assert.Equal([new ListingRowStackVariable { FrameOffset = "-0xc" }], rows["00401127"]);
        Assert.DoesNotContain(locals, l => l.Storage.StartsWith("Stack[-0xc]", StringComparison.Ordinal));
    }

    private static async Task<(Dictionary<string, IReadOnlyList<ListingRowStackVariable>?> Rows, IReadOnlyList<GhidraVariable> Locals)> FrameAsync(
        ToolBench bench)
    {
        var page = await CodeTools.Listing(bench.Sessions, bench.ProgramId, "00401100", ct: Ct);
        var rows = ((System.Collections.IEnumerable)ToolReply.Field(page, "Items")!).Cast<ListingRow>()
            .ToDictionary(r => r.Address, r => r.StackVariables);
        var function = await bench.ClientCallAsync(c => c.GetFunctionAtAsync("0x401100", false, Ct));
        return (rows, function.Locals);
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

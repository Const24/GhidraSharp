using Const24.GhidraSharp.Mcp.Tools;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// Reads and calls where an address is not a plain byte offset, on an AVR8 code space that counts words,
/// and a read that reaches the top of an address space.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class AddressSpaceEdgeTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private const string WordAddressed = "avr8:LE:16:default";

    // RET in every word, so the vectors the language defines each stop at once, and two functions calling a third.
    private static byte[] CallsWhereAddressesCountWords()
    {
        var image = new byte[0x100];
        void Word(int at, int value) => BitConverter.TryWriteBytes(image.AsSpan(at * 2), (ushort)value);
        for (var at = 0; at < image.Length / 2; at++)
        {
            Word(at, 0x9508);
        }
        void RelativeCall(int at, int target) => Word(at, 0xD000 | (target - at - 1));
        RelativeCall(0x40, 0x60);
        RelativeCall(0x50, 0x60);
        return image;
    }

    private const string DefineThreeFunctions = """
        import ghidra.app.script.GhidraScript;

        public class DefineThreeFunctions extends GhidraScript {
            @Override protected void run() throws Exception {
                String[][] functions = { { "code:0060", "called_api" }, { "code:0040", "first_caller" }, { "code:0050", "second_caller" } };
                for (String[] function : functions) {
                    disassemble(toAddr(function[0]));
                    createFunction(toAddr(function[0]), function[1]);
                }
            }
        }
        """;

    // This language has several memory spaces, so Ghidra prints every address with its space's name, and reads bare hex
    // as the code space. Compared as typed, a bare bound matched no body, and the reply said no function was there.
    [Theory]
    [InlineData("0x40", "0x50")]
    [InlineData("code:0040", "code:0050")]
    public async Task A_bare_bound_lists_the_functions_where_every_address_names_its_space(string start, string end)
    {
        await using var bench = await ToolBench.OpenAsync(CallsWhereAddressesCountWords(), writable: true, "0x0", WordAddressed);
        await bench.RunScriptAsync("DefineThreeFunctions", DefineThreeFunctions);

        var page = await NavigationTools.ListFunctions(bench.Sessions, bench.ProgramId, start: start, end: end, ct: Ct);

        var names = ((System.Collections.IEnumerable)ToolReply.Field(page, "Items")!)
            .Cast<object>().Select(row => (string)ToolReply.Field(row, "name")!);
        Assert.Equal(["first_caller", "second_caller"], names);
    }

    // Every body here ends in a word's last byte, which the server prints as code:0041.1. The index could not read
    // that, so it held no function at all, and every caller read as code no function covers.
    [Fact]
    public async Task Anchors_names_the_caller_where_addresses_count_words()
    {
        await using var bench = await ToolBench.OpenAsync(CallsWhereAddressesCountWords(), writable: true, "0x0", WordAddressed);
        await bench.RunScriptAsync("DefineThreeFunctions", DefineThreeFunctions);

        var rows = (IEnumerable<object>)ToolReply.Field(
            await GraphTools.Anchors(bench.Sessions, bench.ProgramId, ["called_api"], ct: Ct), "matches")!;

        Assert.Equal(
            [("code:0040", "first_caller"), ("code:0050", "second_caller")],
            rows.Select(row => ((string)ToolReply.Field(row, "call_site")!, (string?)ToolReply.Field(row, "containing_function")))
                .OrderBy(row => row.Item1, StringComparer.Ordinal));
    }

    // 128 bytes on from word 0 is word 0x40, which is the gap. A client adding 128 to the word's number landed on
    // the block at word 0x80, spliced it on and called the two contiguous.
    [Fact]
    public async Task A_read_where_addresses_count_words_ends_at_a_gap()
    {
        var image = new byte[128];
        Array.Fill(image, (byte)0x11);
        await using var bench = await ToolBench.OpenAsync(image, writable: true, "0x0", WordAddressed);
        await bench.RunScriptAsync("AddBlockPastAGap", """
            import ghidra.app.script.GhidraScript;

            public class AddBlockPastAGap extends GhidraScript {
                @Override protected void run() throws Exception {
                    currentProgram.getMemory().createInitializedBlock("past_the_gap", toAddr("code:0080"), 64, (byte) 0xAA, monitor, false);
                }
            }
            """);

        var reply = await NavigationTools.ReadBytes(bench.Sessions, bench.ProgramId, "code:0000", 200, Ct);

        Assert.Equal(NavigationTools.HexDump(image), ToolReply.Field(reply, "dump"));
        Assert.Equal("end_of_memory", ToolReply.Field(reply, "stopped_by"));
    }

    // 8,192 bytes on is word 0x1000. A caller told to add that count to the word's number reads on from word 0x2000, twice as far.
    [Fact]
    public async Task Next_address_is_where_the_bytes_go_on_where_addresses_count_words()
    {
        var image = new byte[0x8000];
        for (var at = 0; at < image.Length; at++)
        {
            image[at] = (byte)((at % 251) + 1);   // no terminator, so a string read stops at its ceiling too
        }
        await using var bench = await ToolBench.OpenAsync(image, writable: false, "0x0", WordAddressed);

        var first = await NavigationTools.ReadBytes(bench.Sessions, bench.ProgramId, "code:0000", 20000, Ct);

        Assert.Equal("length_ceiling", ToolReply.Field(first, "stopped_by"));
        var next = (string)ToolReply.Field(first, "next_address")!;
        var second = await NavigationTools.ReadBytes(bench.Sessions, bench.ProgramId, next, 16, Ct);
        Assert.Equal(NavigationTools.HexDump(image[NavigationTools.MaxReadBytes..(NavigationTools.MaxReadBytes + 16)]), ToolReply.Field(second, "dump"));

        // A string scan goes twice as far as a read, so two reads on reach where it says to go on.
        var text = await NavigationTools.ReadString(bench.Sessions, bench.ProgramId, "code:0000", maxBytes: 16384, ct: Ct);
        var third = await NavigationTools.ReadBytes(bench.Sessions, bench.ProgramId, next, NavigationTools.MaxReadBytes, Ct);
        Assert.Equal("scan_limit", ToolReply.Field(text, "stopped_by"));
        Assert.Equal(ToolReply.Field(third, "next_address"), ToolReply.Field(text, "next_address"));
    }

    // Nothing lies past the top of a space: a read reaching it keeps its bytes, and does not wrap to the block at 0.
    [Fact]
    public async Task A_read_reaching_the_top_of_the_address_space_keeps_its_bytes_and_goes_no_further()
    {
        var image = new byte[0x100];
        Array.Fill(image, (byte)0xC3);
        await using var bench = await ToolBench.OpenAsync(image, writable: true, "0xffffffffffffff00", "x86:LE:64:default");
        await bench.RunScriptAsync("AddBlockAtZero", """
            import ghidra.app.script.GhidraScript;

            public class AddBlockAtZero extends GhidraScript {
                @Override protected void run() throws Exception {
                    currentProgram.getMemory().createInitializedBlock("at_zero", toAddr(0L), 64, (byte) 0xAA, monitor, false);
                }
            }
            """);

        var reply = await NavigationTools.ReadBytes(bench.Sessions, bench.ProgramId, "ffffffffffffff00", 0x200, Ct);

        Assert.Equal(NavigationTools.HexDump(image), ToolReply.Field(reply, "dump"));
        Assert.Equal("end_of_memory", ToolReply.Field(reply, "stopped_by"));
    }
}

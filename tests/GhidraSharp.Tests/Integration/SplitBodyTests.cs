using Const24.GhidraSharp.Mcp.Tools;
using static Const24.GhidraSharp.Tests.ToolReply;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// A function whose body runs below its entry, the shape analysis gives a cold path: each tool reads the
/// whole body, whichever of its addresses it was given.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class SplitBodyTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // A function whose cold path sits below its entry, which analysis finds with no help: 310 of the 9,504
    // functions of Ghidra's own Linux decompile have this shape.
    private const string SplitEntry = "00401280";
    private const string SplitBelowEntry = "00401200";

    private static byte[] ColdPathBelowEntry(byte coldConstant)
    {
        var image = new byte[0x1000];
        void Put(int at, params byte[] bytes) => bytes.CopyTo(image, at);
        Put(0x000, 0xE8, 0x7B, 0x02, 0, 0);                  // CALL +0x280
        Put(0x005, 0xC3);                                    // RET
        Put(0x200, 0xB8, coldConstant, 0, 0, 0);             // MOV EAX,c
        Put(0x205, 0xE9, 0x83, 0, 0, 0);                     // JMP +0x28D
        Put(0x280, 0x85, 0xC0);                              // TEST EAX,EAX
        Put(0x282, 0x0F, 0x84, 0x78, 0xFF, 0xFF, 0xFF);      // JZ +0x200
        Put(0x288, 0xB8, 1, 0, 0, 0);                        // MOV EAX,1
        Put(0x28D, 0xC3);                                    // RET
        return image;
    }

    [Fact]
    public async Task Code_hash_covers_code_below_the_functions_entry()
    {
        await using var bench = await ToolBench.OpenAsync(ColdPathBelowEntry(0x11), writable: false);
        await using var other = await ToolBench.OpenAsync(ColdPathBelowEntry(0x99), writable: false);

        var fingerprint = await bench.FingerprintAsync(SplitEntry);

        Assert.Equal(SplitEntry, ToolReply.Field(fingerprint, "entry"));
        Assert.Equal(6, ToolReply.Field(fingerprint, "instruction_count"));
        // One byte apart, in the part of the body below the entry.
        Assert.NotEqual(CodeHash(fingerprint), CodeHash(await other.FingerprintAsync(SplitEntry)));
        // What is hashed, spelled out: the body in address order, so the cold path comes first.
        Assert.Equal(
            HashOf("MOV EAX,0x11\nJMP ADDR\nTEST EAX,EAX\nJZ ADDR\nMOV EAX,0x1\nRET"),
            CodeHash(fingerprint));
    }

    [Theory]
    [InlineData(SplitEntry)]
    [InlineData("00401288")]
    [InlineData(SplitBelowEntry)]
    public async Task Listing_with_no_count_reads_the_whole_function_whichever_address_names_it(string address)
    {
        await using var bench = await ToolBench.OpenAsync(ColdPathBelowEntry(0x11), writable: false);

        var page = await CodeTools.Listing(bench.Sessions, bench.ProgramId, "0x" + address, ct: Ct);

        Assert.Equal(6, ToolReply.Field(page, "Total"));
        var first = ((System.Collections.IEnumerable)ToolReply.Field(page, "Items")!).Cast<object>().First();
        Assert.Equal(SplitBelowEntry, ToolReply.Field(first, "Address"));
        Assert.Equal("function_end", ToolReply.Field(page, "StoppedBy"));
    }

    // Three functions whose cold paths lie apart from their entries, and a call to one function from each of those
    // paths. FUN_00401100's far run makes its size reach past 0x180, where FUN_00401300's cold path is, so entry
    // plus size names the wrong function there. At 0x600 it finds none. Its own call is in the run above its lowest,
    // so a body cut down to one run loses it, and the other two are below their entries, where entry and size miss.
    private static byte[] CallsFromColdPaths()
    {
        var image = new byte[0x1000];
        void Put(int at, params byte[] bytes) => bytes.CopyTo(image, at);
        void Rel32(int at, byte opcode, int target)
        {
            image[at] = opcode;
            BitConverter.TryWriteBytes(image.AsSpan(at + 1), target - (at + 5));
        }
        void HotPath(int entry, int cold)
        {
            Put(entry, 0x85, 0xC0);                              // TEST EAX,EAX
            Put(entry + 2, 0x0F, 0x84);                          // JZ cold
            BitConverter.TryWriteBytes(image.AsSpan(entry + 4), cold - (entry + 8));
            Put(entry + 8, 0xB8, 1, 0, 0, 0);                    // MOV EAX,1
            Put(entry + 13, 0xC3);                               // RET
        }

        Rel32(0x000, 0xE8, 0x100);
        Rel32(0x005, 0xE8, 0x300);
        Rel32(0x00A, 0xE8, 0x680);
        Put(0x00F, 0xC3);

        HotPath(0x100, 0x500);
        for (var at = 0x500; at < 0x590; at += 2)
        {
            // INC EAX; DEC EAX, as a run of one byte stops the disassembler.
            image[at] = 0x40;
            image[at + 1] = 0x48;
        }
        Rel32(0x590, 0xE8, 0x400);
        Rel32(0x595, 0xE9, 0x10D);

        HotPath(0x300, 0x180);
        Rel32(0x180, 0xE8, 0x400);
        Rel32(0x185, 0xE9, 0x30D);

        Put(0x400, 0xB8, 1, 0, 0, 0, 0xC3);                      // the function both call

        HotPath(0x680, 0x600);
        Rel32(0x600, 0xE8, 0x400);
        Rel32(0x605, 0xE9, 0x68D);
        return image;
    }

    [Fact]
    public async Task Anchors_names_the_function_a_call_in_a_split_body_belongs_to()
    {
        await using var bench = await ToolBench.OpenAsync(CallsFromColdPaths(), writable: true);
        await bench.RunScriptAsync("NameTheCallee", """
            import ghidra.app.script.GhidraScript;
            import ghidra.program.model.symbol.SourceType;

            public class NameTheCallee extends GhidraScript {
                @Override protected void run() throws Exception {
                    currentProgram.getFunctionManager().getFunctionAt(toAddr(0x401400L)).setName("called_api", SourceType.USER_DEFINED);
                }
            }
            """);

        var rows = (IEnumerable<object>)ToolReply.Field(
            await GraphTools.Anchors(bench.Sessions, bench.ProgramId, ["called_api"], ct: Ct), "matches")!;

        Assert.Equal(
            [("00401180", "FUN_00401300"), ("00401590", "FUN_00401100"), ("00401600", "FUN_00401680")],
            rows.Select(row => ((string)ToolReply.Field(row, "call_site")!, (string?)ToolReply.Field(row, "containing_function")))
                .OrderBy(row => row.Item1, StringComparer.Ordinal));
    }
}

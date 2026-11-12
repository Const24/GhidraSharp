using System.Text;
using Const24.GhidraSharp.Mcp.Tools;
using static Const24.GhidraSharp.Tests.Integration.X86Image;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// When <c>find_strings</c> says it was cut short, how paging reaches every match, and what it says it
/// searched when nothing matched.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class FindStringsRepliesTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // Four defined strings, and the last of them does not match "match": the shape that made a search say it
    // was cut short when nothing else would have matched.
    private static async Task<ToolBench> OpenWithStringsAsync()
    {
        var image = FiveFunctions();
        foreach (var (at, text) in new[] { (0x800, "match one"), (0x820, "other"), (0x840, "match two"), (0x860, "last") })
        {
            Encoding.ASCII.GetBytes(text).CopyTo(image, at);
        }
        var bench = await ToolBench.OpenAsync(image, writable: true);
        await bench.RunScriptAsync("DefineStrings", """
            import ghidra.app.script.GhidraScript;

            public class DefineStrings extends GhidraScript {
                @Override protected void run() throws Exception {
                    for (long at : new long[] { 0x401800L, 0x401820L, 0x401840L, 0x401860L }) {
                        clearListing(toAddr(at), toAddr(at + 0x1F));
                        createAsciiString(toAddr(at));
                    }
                }
            }
            """);
        return bench;
    }

    [Theory]
    [InlineData(1, true)]
    [InlineData(2, false)]
    [InlineData(3, false)]
    public async Task A_string_search_is_cut_short_only_when_another_match_exists(int limit, bool truncated)
    {
        await using var bench = await OpenWithStringsAsync();

        var found = await bench.ClientCallAsync(c => c.FindStringsAsync("match", limit, Ct));

        Assert.Equal(truncated, found.Truncated);
    }

    [Fact]
    public async Task Find_strings_reaches_every_match_by_paging()
    {
        await using var bench = await OpenWithStringsAsync();

        var seen = new List<string>();
        int? next = 0;
        while (next is { } offset)
        {
            var page = await NavigationTools.FindStrings(bench.Sessions, bench.ProgramId, offset: offset, limit: 3, ct: Ct);
            seen.AddRange(((IEnumerable<object>)ToolReply.Field(page, "strings")!).Select(s => (string)ToolReply.Field(s, "text")!));
            next = (int?)ToolReply.Field(page, "next_offset");
            Assert.Equal(next is not null, ToolReply.Field(page, "has_more"));
        }

        Assert.Equal(["match one", "other", "match two", "last"], seen);
    }

    // "Not found" reads as "not in the program", and only what Ghidra defined as a string was looked at. Past
    // the end of what did match, that would be a false thing to say.
    [Theory]
    [InlineData("absent", 0, true)]
    [InlineData("match", 0, false)]
    [InlineData("match", 5, false)]
    public async Task Find_strings_says_what_it_searched_only_when_nothing_matched(string substring, int offset, bool scoped)
    {
        await using var bench = await OpenWithStringsAsync();

        var page = await NavigationTools.FindStrings(bench.Sessions, bench.ProgramId, substring, offset: offset, ct: Ct);

        Assert.Equal(scoped, ToolReply.Field(page, "absence") is not null);
        Assert.Equal(offset > 0, ToolReply.Field(page, "notice") is not null);
    }

    // "match one" read by the code at LoadsFirstGlobal and pointed at from data no function covers, as a table of
    // pointers would.
    internal const string ReferencedString = "00401800";
    internal const string PointerInData = "00401900";

    internal static async Task<ToolBench> OpenWithReferencedStringAsync()
    {
        var bench = await OpenWithStringsAsync();
        await bench.RunScriptAsync("ReferenceString", """
            import ghidra.app.script.GhidraScript;
            import ghidra.program.model.symbol.RefType;
            import ghidra.program.model.symbol.SourceType;

            public class ReferenceString extends GhidraScript {
                @Override protected void run() throws Exception {
                    var refs = currentProgram.getReferenceManager();
                    refs.addMemoryReference(toAddr(0x401020L), toAddr(0x401800L), RefType.READ, SourceType.USER_DEFINED, 0);
                    refs.addMemoryReference(toAddr(0x401900L), toAddr(0x401800L), RefType.DATA, SourceType.USER_DEFINED, 0);
                }
            }
            """);
        return bench;
    }

    [Fact]
    public async Task A_found_string_names_the_function_that_reads_it_and_counts_the_reference_from_data()
    {
        await using var bench = await OpenWithReferencedStringAsync();

        var page = await NavigationTools.FindStrings(bench.Sessions, bench.ProgramId, "match one", ct: Ct);

        var found = Assert.Single((IEnumerable<object>)ToolReply.Field(page, "strings")!);
        var function = Assert.Single((IEnumerable<object>)ToolReply.Field(found, "xref_functions")!);
        Assert.Equal("FUN_00401020", ToolReply.Field(function, "name"));
        Assert.Equal(LoadsFirstGlobal, ToolReply.Field(function, "entry"));
        Assert.Equal(1, ToolReply.Field(found, "xrefs_outside_functions"));
    }

    // Text no string was defined for, written after analysis: UTF-16 behind a count of its characters, in three places.
    // In ram it sits beside the four defined strings, as undefined text sits beside the strings a loader defined in a
    // PE's resources. "blob" is a block of its own with no defined string in it. "notes" is not loaded.
    private const string HiddenText = "hidden text";
    private const string StringlessBlock = "blob";
    private const string NotLoadedBlock = "notes";
    private const string HiddenTextInRam = "00401a02";
    private const string HiddenTextInBlob = "00600002";

    private static async Task<ToolBench> OpenWithHiddenTextAsync()
    {
        var bench = await OpenWithStringsAsync();
        byte[] bytes = [(byte)HiddenText.Length, 0, .. Encoding.Unicode.GetBytes(HiddenText)];
        var literal = string.Join(", ", bytes.Select(b => $"(byte) 0x{b:X2}"));
        await bench.RunScriptAsync("AddHiddenText", $$"""
            import ghidra.app.script.GhidraScript;

            public class AddHiddenText extends GhidraScript {
                @Override protected void run() throws Exception {
                    var memory = currentProgram.getMemory();
                    var other = currentProgram.getAddressFactory().getAddressSpace("OTHER").getAddress(0x100L);
                    memory.createInitializedBlock("{{StringlessBlock}}", toAddr(0x600000L), 0x100, (byte) 0, monitor, false);
                    memory.createInitializedBlock("{{NotLoadedBlock}}", other, 0x100, (byte) 0, monitor, false);
                    byte[] text = new byte[] { {{literal}} };
                    setBytes(toAddr(0x401A00L), text);
                    setBytes(toAddr(0x600000L), text);
                    memory.setBytes(other, text);
                }
            }
            """);
        return bench;
    }

    // The search read the four strings the program defines, and only "blob" holds none of them. ram holds the text too,
    // but it holds strings, so the list is no map of where undefined text is. "notes" holds no string either, but
    // find_bytes, where the list points, does not walk it.
    [Fact]
    public async Task Find_strings_that_misses_counts_what_it_read_and_names_the_loaded_blocks_holding_none()
    {
        await using var bench = await OpenWithHiddenTextAsync();

        var page = await NavigationTools.FindStrings(bench.Sessions, bench.ProgramId, HiddenText, ct: Ct);

        Assert.Empty((IEnumerable<object>)ToolReply.Field(page, "strings")!);
        var absence = ToolReply.Field(page, "absence")!;
        Assert.Equal(4L, ToolReply.Field(absence, "searched_strings"));
        var blocks = ((IEnumerable<object>)ToolReply.Field(absence, "blocks_without_strings")!).Select(b => ToolReply.Field(b, "name"));
        Assert.Equal([StringlessBlock], blocks);
    }

    // The way on that the absence names: the same text, as the bytes UTF-16 stores it in, found in every loaded block
    // that holds it, the one with defined strings too, and in either case when asked.
    [Theory]
    [InlineData(HiddenText, false)]
    [InlineData("HIDDEN Text", true)]
    public async Task Find_bytes_with_text_finds_what_find_strings_could_not(string text, bool ignoreCase)
    {
        await using var bench = await OpenWithHiddenTextAsync();

        var reply = await NavigationTools.FindBytes(
            bench.Sessions, bench.ProgramId, text: text, encoding: "utf-16le", ignoreCase: ignoreCase, ct: Ct);

        var matches = (IEnumerable<object>)ToolReply.Field(reply, "matches")!;
        Assert.Equal(
            [(HiddenTextInRam, "ram"), (HiddenTextInBlob, StringlessBlock)],
            matches.Select(m => ((string)ToolReply.Field(m, "address")!, (string)ToolReply.Field(m, "block")!)));
        Assert.All(matches, m => Assert.Equal(false, ToolReply.Field(m, "in_function")));
    }

    // Asking for one match where four exist stops at the second, before it has read every block.
    [Fact]
    public async Task A_string_search_cut_short_names_no_block()
    {
        await using var bench = await OpenWithHiddenTextAsync();

        var found = await bench.ClientCallAsync(c => c.FindStringsAsync(null, 1, Ct));

        Assert.True(found.Truncated);
        Assert.Equal(2, found.SearchedStrings);
        Assert.Empty(found.BlocksWithoutStrings);
    }
}

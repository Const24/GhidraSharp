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

    // Anything past the ceiling used to be out of reach, whatever the caller did but guess a narrower substring.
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
}

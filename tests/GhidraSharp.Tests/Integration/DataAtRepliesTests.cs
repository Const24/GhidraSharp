using Const24.GhidraSharp.Mcp.Tools;
using static Const24.GhidraSharp.Tests.Integration.X86Image;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// What <c>data_at</c> says on a real engine about undefined bytes, and about the same bytes read as a type.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class DataAtRepliesTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private const string Word = "00401900";      // 78 56 34 12, nothing defined on it
    private const string Pointer = "00401904";   // the address of the entry
    private const string Float = "00401908";     // 00 00 C0 3F, defined as a float

    private static async Task<ToolBench> OpenWithBytesAsync()
    {
        var image = FiveFunctions();
        new byte[] { 0x78, 0x56, 0x34, 0x12 }.CopyTo(image, 0x900);
        new byte[] { 0x00, 0x10, 0x40, 0x00 }.CopyTo(image, 0x904);
        new byte[] { 0x00, 0x00, 0xC0, 0x3F }.CopyTo(image, 0x908);
        var bench = await ToolBench.OpenAsync(image, writable: true);
        await bench.RunScriptAsync("DefineAFloat", """
            import ghidra.app.script.GhidraScript;

            public class DefineAFloat extends GhidraScript {
                @Override protected void run() throws Exception {
                    createFloat(toAddr(0x401908L));
                }
            }
            """);
        return bench;
    }

    // It said defined true with one byte of type undefined, which reads as a one-byte item someone defined.
    [Fact]
    public async Task Undefined_bytes_are_not_defined_data_and_the_reply_says_how_to_read_them()
    {
        await using var bench = await OpenWithBytesAsync();

        var reply = await NavigationTools.DataAt(bench.Sessions, bench.ProgramId, Word, ct: Ct);

        Assert.False((bool)ToolReply.Field(reply, "defined")!);
        Assert.Equal("undefined", ToolReply.Field(reply, "data_type"));
        Assert.Contains("as_type", (string)ToolReply.Field(reply, "notice")!, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_type_to_read_as_gives_the_value_and_writes_nothing()
    {
        await using var bench = await OpenWithBytesAsync();

        var read = await NavigationTools.DataAt(bench.Sessions, bench.ProgramId, Word, asType: "dword", ct: Ct);
        var after = await NavigationTools.DataAt(bench.Sessions, bench.ProgramId, Word, ct: Ct);

        Assert.Equal("dword", ToolReply.Field(read, "data_type"));
        Assert.Equal(4, ToolReply.Field(read, "length"));
        Assert.Equal("12345678h", ToolReply.Field(read, "value"));
        Assert.False((bool)ToolReply.Field(read, "defined")!);
        Assert.Equal($"read as dword, writing nothing: the program defines no data item at {Word}.", ToolReply.Field(read, "notice"));
        Assert.Equal("undefined", ToolReply.Field(after, "data_type"));
    }

    [Fact]
    public async Task A_read_over_defined_data_says_what_the_program_defines_there()
    {
        await using var bench = await OpenWithBytesAsync();

        var read = await NavigationTools.DataAt(bench.Sessions, bench.ProgramId, Float, asType: "dword", ct: Ct);

        Assert.Equal("3FC00000h", ToolReply.Field(read, "value"));
        Assert.Equal($"read as dword, writing nothing: the program defines float at {Float}.", ToolReply.Field(read, "notice"));
    }

    [Fact]
    public async Task A_pointer_read_names_its_target()
    {
        await using var bench = await OpenWithBytesAsync();

        var read = await NavigationTools.DataAt(bench.Sessions, bench.ProgramId, Pointer, asType: "pointer", ct: Ct);

        Assert.True((bool)ToolReply.Field(read, "is_pointer")!);
        Assert.Equal(Entry, ToolReply.Field(read, "pointer_target"));
    }

    // A value off bytes that are not there would read as bytes that are.
    [Theory]
    [InlineData("00401ffe", "dword", "run past the memory there")]
    [InlineData(Word, "no_such_type", "unknown data type: no_such_type")]
    [InlineData(Placeholder, "dword", "are not all initialized memory")]
    public async Task A_read_the_bytes_cannot_answer_is_refused(string address, string asType, string says)
    {
        await using var bench = await OpenWithBytesAsync();
        await bench.RunScriptAsync("AddPlaceholderAndUnbackedFunction", AddPlaceholderAndUnbackedFunction);

        var refused = await Assert.ThrowsAsync<GhidraException>(
            () => NavigationTools.DataAt(bench.Sessions, bench.ProgramId, address, asType: asType, ct: Ct));

        Assert.Contains(says, refused.Message, StringComparison.Ordinal);
    }
}

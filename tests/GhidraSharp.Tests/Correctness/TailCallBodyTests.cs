using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Tests.Integration;

namespace Const24.GhidraSharp.Tests.Correctness;

/// <summary>
/// An SH-2 routine that calls one routine and ends by jumping to another, on an image where neither is a function yet:
/// what <c>define_function</c> at the first makes of the two, and how the one jumped to comes out of its body again.
/// </summary>
[Trait("Category", "Integration")]
[Trait("Tier", "Correctness")]
[Collection("Ghidra servers")]
public sealed class TailCallBodyTests
{
    private const string Jumper = "00002010";
    private const string Called = "00002040";
    private const string JumpedTo = "00002050";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static byte[] Image()
    {
        var image = new byte[0x100];
        void Words(int at, params ushort[] words)
        {
            foreach (var word in words)
            {
                image[at++] = (byte)(word >> 8);
                image[at++] = (byte)word;
            }
        }
        Words(0x00, 0x000B, 0x0009);                                    // the entry: rts; nop
        Words(0x10, 0x4F22, 0xB015, 0x0009, 0x4F26, 0xA01A, 0x0009);    // sts.l pr,@-r15; bsr Called; nop; lds.l @r15+,pr; bra JumpedTo; nop
        Words(0x40, 0x000B, 0x0009);                                    // Called: rts; nop
        Words(0x50, 0xE003, 0x000B, 0x0009);                            // JumpedTo: mov #3,r0; rts; nop
        return image;
    }

    [Fact]
    public async Task A_routine_jumped_to_is_taken_into_the_body_named_in_the_notice_and_carved_out_at_its_start()
    {
        await using var bench = await ToolBench.OpenAsync(Image(), writable: true, Sh2Image.Base, Sh2Image.Language);

        var jumper = await DefineAsync(bench, Jumper);

        // The routine called is not in the body, and the one jumped to is.
        Assert.Equal(["00002010-0000201b", "00002050-00002055"], Body(jumper));
        var notice = (string)ToolReply.Field(jumper, "notice")!;
        Assert.Contains("2 ranges", notice, StringComparison.Ordinal);
        Assert.Contains(JumpedTo, notice, StringComparison.Ordinal);
        Assert.DoesNotContain(Called, notice, StringComparison.Ordinal);

        var jumpedTo = await DefineAsync(bench, JumpedTo);

        Assert.Equal(Jumper, ToolReply.Field(jumpedTo, "carved_from"));
        Assert.Equal(["00002050-00002055"], Body(jumpedTo));
        Assert.Null(ToolReply.Field(jumpedTo, "notice"));
        Assert.Equal(["00002010-0000201b"], await BodyOfAsync(bench, Jumper));
    }

    [Fact]
    public async Task A_routine_defined_before_the_one_that_jumps_to_it_stays_out_of_that_body_and_there_is_no_notice()
    {
        await using var bench = await ToolBench.OpenAsync(Image(), writable: true, Sh2Image.Base, Sh2Image.Language);
        await DefineAsync(bench, JumpedTo);

        var jumper = await DefineAsync(bench, Jumper);

        Assert.Equal(["00002010-0000201b"], Body(jumper));
        Assert.Null(ToolReply.Field(jumper, "notice"));
    }

    [Fact]
    public async Task Analysis_after_the_definition_splits_the_routine_jumped_to_off()
    {
        await using var bench = await ToolBench.OpenAsync(Image(), writable: true, Sh2Image.Base, Sh2Image.Language);
        await DefineAsync(bench, Jumper);

        await AnnotationTools.Analyze(bench.Sessions, bench.Journal, bench.ProgramId, ct: Ct);

        Assert.Equal(["00002010-0000201b"], await BodyOfAsync(bench, Jumper));
        Assert.Equal(["00002050-00002055"], await BodyOfAsync(bench, JumpedTo));
    }

    private static Task<object> DefineAsync(ToolBench bench, string address) =>
        AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, address, null, Ct);

    private static List<string> Body(object reply) =>
        [.. ((IEnumerable<object>)ToolReply.Field(reply, "body")!).Select(r => $"{ToolReply.Field(r, "start")}-{ToolReply.Field(r, "end")}")];

    private static async Task<List<string>> BodyOfAsync(ToolBench bench, string entry)
    {
        var functions = await bench.ClientCallAsync(c => c.ListFunctionsAsync(ct: Ct));
        return [.. functions.Single(f => f.EntryPoint == entry).Body.Select(r => $"{r.Start}-{r.End}")];
    }
}

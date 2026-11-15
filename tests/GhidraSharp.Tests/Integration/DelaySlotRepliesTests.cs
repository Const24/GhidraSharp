using System.ComponentModel;
using System.Reflection;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Tools;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// What Ghidra prints for an instruction in a delay slot and for a nop, and that the descriptions say so: scripts that
/// counted mnemonics and pcode missed every slot, and read a nop as a write to r0.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class DelaySlotRepliesTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private const string Language = "SuperH:BE:32:SH-2";

    [Fact]
    public async Task A_delay_slot_prints_with_an_underscore_and_listing_says_so()
    {
        await using var bench = await ToolBench.OpenAsync(Image(), writable: false, baseAddress: "0x2000", language: Language);

        var page = Assert.IsType<Page<ListingRow>>(await CodeTools.Listing(bench.Sessions, bench.ProgramId, "0x2000", count: 8, ct: Ct));
        var rows = page.Items.ToDictionary(r => r.Address, r => r.Mnemonic);

        Assert.Equal("bsr", rows["00002002"]);
        Assert.Equal("_mov", rows["00002004"]);
        Assert.Equal("_mov.l", rows["0000200a"]);
        Assert.Equal("_nop", rows["0000200e"]);
        Assert.Contains("delay slot", DescriptionOf(nameof(CodeTools.Listing), typeof(CodeTools)), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_branch_holds_its_slots_pcode_and_a_nop_copies_r0_onto_itself_as_instruction_detail_says()
    {
        await using var bench = await ToolBench.OpenAsync(Image(), writable: false, baseAddress: "0x2000", language: Language);

        var slot = Pcode(await NavigationTools.InstructionDetail(bench.Sessions, bench.ProgramId, "0x2004", Ct));
        var branch = Pcode(await NavigationTools.InstructionDetail(bench.Sessions, bench.ProgramId, "0x2002", Ct));
        var nop = Pcode(await NavigationTools.InstructionDetail(bench.Sessions, bench.ProgramId, "0x200e", Ct));

        // mov #5,r1 is one COPY, under its own address and again under the bsr whose slot it fills.
        var write = Assert.Single(slot);
        Assert.Contains(write, branch);
        Assert.Equal(["COPY (register, 0x0, 4) <- (register, 0x0, 4)"], nop);

        var description = DescriptionOf(nameof(NavigationTools.InstructionDetail), typeof(NavigationTools));
        Assert.Contains("delay slot", description, StringComparison.Ordinal);
        Assert.Contains("COPY of a register onto itself", description, StringComparison.Ordinal);
    }

    // sts.l pr,@-r15; bsr 0x200c with mov #5,r1 in its slot; lds.l @r15+,pr; rts with mov.l @r1,r1 in its slot; and at
    // 0x200c rts with nop in its slot.
    private static byte[] Image()
    {
        ushort[] words = [0x4F22, 0xB003, 0xE105, 0x4F26, 0x000B, 0x6112, 0x000B, 0x0009];
        var image = new byte[0x40];
        for (var i = 0; i < words.Length; i++)
        {
            image[2 * i] = (byte)(words[i] >> 8);
            image[(2 * i) + 1] = (byte)words[i];
        }
        return image;
    }

    private static List<string> Pcode(object detail) =>
        [.. ((System.Collections.IEnumerable)ToolReply.Field(detail, "pcode")!).Cast<object>().Select(op =>
            $"{ToolReply.Field(op, "Mnemonic")} {ToolReply.Field(op, "output")} <- " +
            string.Join(", ", (IEnumerable<string>)ToolReply.Field(op, "inputs")!))];

    private static string DescriptionOf(string method, Type tools) =>
        tools.GetMethod(method, BindingFlags.Public | BindingFlags.Static)!.GetCustomAttribute<DescriptionAttribute>()!.Description;
}

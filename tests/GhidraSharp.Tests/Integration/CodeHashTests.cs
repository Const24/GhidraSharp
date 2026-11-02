using static Const24.GhidraSharp.Tests.Integration.X86Image;
using static Const24.GhidraSharp.Tests.ToolReply;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// What <c>code_hash</c> covers on a real engine: the instruction text with what moves masked, so that it
/// survives relocation and still tells two constants apart.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class CodeHashTests
{
    [Fact]
    public async Task Code_hash_compares_instruction_text_with_what_moves_masked()
    {
        await using var bench = await ToolBench.OpenAsync(FiveFunctions(), writable: false);

        var firstGlobal = await bench.FingerprintAsync(LoadsFirstGlobal);
        var secondGlobal = await bench.FingerprintAsync(LoadsSecondGlobal);
        var one = await bench.FingerprintAsync(ReturnsOne);
        var two = await bench.FingerprintAsync(ReturnsTwo);

        // Different globals, one text after the mask: equal does not mean the same object.
        Assert.Equal(CodeHash(firstGlobal), CodeHash(secondGlobal));
        Assert.Equal(1, ToolReply.Field(firstGlobal, "masked_operands"));
        // Constants stay in, which is the point of hashing operands at all.
        Assert.NotEqual(CodeHash(one), CodeHash(two));
        Assert.Equal(0, ToolReply.Field(one, "masked_operands"));
        // What is hashed, spelled out: a recorded hash has to stay comparable, so this may not move.
        Assert.Equal(HashOf("MOV EAX,0x1\nRET"), CodeHash(one));
        Assert.Equal(HashOf("MOV EAX,[ADDR]\nRET"), CodeHash(firstGlobal));
    }

    [Fact]
    public async Task Code_hash_stays_the_same_when_the_code_moves()
    {
        await using var here = await ToolBench.OpenAsync(FiveFunctions(), writable: false);
        await using var moved = await ToolBench.OpenAsync(FiveFunctions(), writable: false, "0x501000");

        Assert.Equal(CodeHash(await here.FingerprintAsync(Entry)), CodeHash(await moved.FingerprintAsync("00501000")));
    }

    // SH-2 prints a literal load with the pool's resolved address, outside any brackets, and a branch with its
    // target. So before the operands were masked, equal hashes survived on 26 of 1,205 moved functions of a
    // real pair of images. One function three times over in one image: at two places, and at a third with one
    // constant changed. Each copy has its own pool and a different distance to the helper they all call.
    private const string Sh2Original = "00001100";
    private const string Sh2Moved = "00001300";
    private const string Sh2OtherConstant = "00001500";

    private static byte[] OneSh2FunctionMoved()
    {
        var image = new byte[0x1000];
        void Words(int at, params ushort[] words)
        {
            foreach (var word in words)
            {
                image[at++] = (byte)(word >> 8);
                image[at++] = (byte)word;
            }
        }

        void Copy(int at, ushort loadConstant, ushort callHelper) => Words(
            at,
            0x4F22,         // sts.l pr,@-r15
            0xD105,         // mov.l @(pool,pc),r1
            0x6012,         // mov.l @r1,r0
            0x8801,         // cmp/eq #1,r0
            0x8B01,         // bf .+6
            loadConstant,   // mov #c,r0
            callHelper,     // bsr helper
            0x0009,         // nop
            0x4F26,         // lds.l @r15+,pr
            0x000B,         // rts
            0x0009,         // nop
            0x0009,         // nop, padding up to the pool
            0x0000, 0x4000);

        Words(0x000, 0xB07E, 0x0009, 0xB17C, 0x0009, 0xB27A, 0x0009, 0x000B, 0x0009);  // bsr each copy; rts
        Copy(0x100, 0xE002, 0xB2F8);
        Copy(0x300, 0xE002, 0xB1F8);
        Copy(0x500, 0xE003, 0xB0F8);
        Words(0x700, 0x000B, 0x0009);                                                  // helper: rts
        return image;
    }

    [Fact]
    public async Task Code_hash_of_an_sh2_function_survives_a_move_and_still_tells_a_constant_apart()
    {
        await using var bench = await ToolBench.OpenAsync(OneSh2FunctionMoved(), writable: false, "0x1000", "SuperH:BE:32:SH-2");

        var original = await bench.FingerprintAsync(Sh2Original);

        Assert.Equal(CodeHash(original), CodeHash(await bench.FingerprintAsync(Sh2Moved)));
        Assert.NotEqual(CodeHash(original), CodeHash(await bench.FingerprintAsync(Sh2OtherConstant)));
        // The literal load, the branch and the call.
        Assert.Equal(3, ToolReply.Field(original, "masked_operands"));
    }
}

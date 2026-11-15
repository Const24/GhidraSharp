namespace Const24.GhidraSharp.Tests.Correctness;

/// <summary>
/// An SH-2 image written here instruction by instruction, so every answer about it is known exactly. Nothing
/// reaches <see cref="Island"/>, which is what tells a function set from a guess.
/// </summary>
internal static class Sh2Image
{
    public const string Language = "SuperH:BE:32:SH-2";
    public const string Base = "0x2000";

    public const string Entry = "00002000";
    public const string LeafOne = "00002020";
    public const string LeafTwo = "00002030";
    public const string Island = "00002040";

    // Three words find_bytes has to tell apart, in bytes no instruction reaches.
    public const string MarkerOne = "00002050";
    public const string MarkerTwo = "00002054";
    public const string MarkerThree = "00002058";

    // Words no SH-2 instruction encodes.
    public const string Undecodable = "0x2060";

    public static byte[] Build()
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

        Words(
            0x00,
            0x4F22,             // sts.l pr,@-r15
            0xB00D,             // bsr LeafOne
            0x0009,             // nop
            0xD103,             // mov.l @(pool,pc),r1
            0x410B,             // jsr @r1
            0x0009,             // nop
            0x4F26,             // lds.l @r15+,pr
            0x000B,             // rts
            0x0009,             // nop
            0x0009,             // nop, up to the pool
            0x0000, 0x2030);    // pool: LeafTwo
        Words(0x20, 0xE001, 0x000B, 0x0009);    // LeafOne: mov #1,r0; rts; nop
        Words(0x30, 0xE002, 0x000B, 0x0009);    // LeafTwo: mov #2,r0; rts; nop
        Words(0x40, 0xE003, 0x000B, 0x0009);    // Island: mov #3,r0; rts; nop
        Words(0x60, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF);
        Words(0x50, 0xCAFE, 0xBABE, 0xCAFE, 0x0001, 0xCAFE, 0xBABE);
        Words(0xFE, 0x1122);    // the last word, for a pattern that runs on into a block added after it
        return image;
    }

    public const string Sh2A = "SuperH:BE:32:SH-2A";

    // Where the entry's flow meets an instruction SH-2A has and SH-2 does not.
    public const string FpuWord = "00002002";

    /// <summary>A function whose second instruction is one of SH-2A's floating-point ones, which SH-2 decodes to nothing.</summary>
    public static byte[] WithAnInstructionSh2Lacks()
    {
        var image = new byte[0x10];
        ushort[] words =
        [
            0xE001,     // mov #1,r0
            0xF120,     // fadd fr2,fr1
            0x000B,     // rts
            0x0009,     // nop
        ];
        for (var i = 0; i < words.Length; i++)
        {
            image[2 * i] = (byte)(words[i] >> 8);
            image[(2 * i) + 1] = (byte)words[i];
        }
        return image;
    }

    /// <summary>The same image, except that it opens with words that decode to nothing, as a vector table can.</summary>
    public static byte[] OpeningWithNoCode()
    {
        var image = Build();
        image[0] = 0xFF;
        image[1] = 0xFF;
        return image;
    }
}

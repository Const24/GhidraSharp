using System.Buffers.Binary;
using System.Globalization;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// An x86-64 executable written here byte by byte, of one segment and no sections: its entry calls a short
/// function, then runs on past the 50,000 instructions the server lets the decompiler follow.
/// </summary>
internal static class ElfWithLongFunction
{
    private const ulong LoadedAt = 0x400000;
    private const int LongFunctionAt = 0x100;
    private const int CallSize = 5;
    private const int Nops = 60_000;
    private const int ShortFunctionAt = LongFunctionAt + CallSize + Nops + 1;

    /// <summary>The entry, as the server prints it.</summary>
    public static string LongFunctionAddress => Printed(LongFunctionAt);

    /// <summary>What the entry calls, as the server prints it.</summary>
    public static string ShortFunctionAddress => Printed(ShortFunctionAt);

    public static byte[] Build()
    {
        byte[] returnsOne = [0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3];
        var image = new byte[ShortFunctionAt + returnsOne.Length];

        image[LongFunctionAt] = 0xE8;
        BinaryPrimitives.WriteInt32LittleEndian(image.AsSpan(LongFunctionAt + 1), ShortFunctionAt - (LongFunctionAt + CallSize));
        image.AsSpan(LongFunctionAt + CallSize, Nops).Fill(0x90);
        image[ShortFunctionAt - 1] = 0xC3;
        returnsOne.CopyTo(image, ShortFunctionAt);

        new byte[] { 0x7F, (byte)'E', (byte)'L', (byte)'F', 2 /* 64-bit */, 1 /* little-endian */, 1 }.CopyTo(image, 0);
        BinaryPrimitives.WriteUInt16LittleEndian(image.AsSpan(16), 2);      // ET_EXEC
        BinaryPrimitives.WriteUInt16LittleEndian(image.AsSpan(18), 62);     // EM_X86_64
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(20), 1);
        BinaryPrimitives.WriteUInt64LittleEndian(image.AsSpan(24), LoadedAt + LongFunctionAt);
        BinaryPrimitives.WriteUInt64LittleEndian(image.AsSpan(32), 64);     // the program header follows this one
        BinaryPrimitives.WriteUInt16LittleEndian(image.AsSpan(52), 64);
        BinaryPrimitives.WriteUInt16LittleEndian(image.AsSpan(54), 56);
        BinaryPrimitives.WriteUInt16LittleEndian(image.AsSpan(56), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(image.AsSpan(58), 64);

        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(64), 1);      // PT_LOAD
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(68), 5);      // read, execute
        BinaryPrimitives.WriteUInt64LittleEndian(image.AsSpan(80), LoadedAt);
        BinaryPrimitives.WriteUInt64LittleEndian(image.AsSpan(88), LoadedAt);
        BinaryPrimitives.WriteUInt64LittleEndian(image.AsSpan(96), (ulong)image.Length);
        BinaryPrimitives.WriteUInt64LittleEndian(image.AsSpan(104), (ulong)image.Length);
        BinaryPrimitives.WriteUInt64LittleEndian(image.AsSpan(112), 0x1000);
        return image;
    }

    private static string Printed(int at) => (LoadedAt + (ulong)at).ToString("x8", CultureInfo.InvariantCulture);
}

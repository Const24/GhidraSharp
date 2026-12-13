using System.Buffers.Binary;
using System.Text;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>A PE32 image written here: one RET in <c>.text</c>, all a loader needs to place the image itself.</summary>
internal static class PeImage
{
    internal const uint ImageBase = 0x400000;

    internal static byte[] Build()
    {
        var image = new byte[0x400];
        var span = image.AsSpan();
        "MZ"u8.CopyTo(span);
        BinaryPrimitives.WriteInt32LittleEndian(span[0x3C..], 0x40);
        "PE\0\0"u8.CopyTo(span[0x40..]);
        var file = span[0x44..];
        BinaryPrimitives.WriteUInt16LittleEndian(file, 0x14C);         // i386
        BinaryPrimitives.WriteUInt16LittleEndian(file[2..], 1);        // sections
        BinaryPrimitives.WriteUInt16LittleEndian(file[16..], 0xE0);    // optional header size
        BinaryPrimitives.WriteUInt16LittleEndian(file[18..], 0x0102);  // executable, 32-bit
        var optional = span[0x58..];
        BinaryPrimitives.WriteUInt16LittleEndian(optional, 0x10B);
        BinaryPrimitives.WriteUInt32LittleEndian(optional[4..], 0x200);               // code size
        BinaryPrimitives.WriteUInt32LittleEndian(optional[16..], 0x1000);             // entry point
        BinaryPrimitives.WriteUInt32LittleEndian(optional[20..], 0x1000);             // base of code
        BinaryPrimitives.WriteUInt32LittleEndian(optional[24..], 0x2000);             // base of data
        BinaryPrimitives.WriteUInt32LittleEndian(optional[28..], ImageBase);
        BinaryPrimitives.WriteUInt32LittleEndian(optional[32..], 0x1000);             // section alignment
        BinaryPrimitives.WriteUInt32LittleEndian(optional[36..], 0x200);              // file alignment
        BinaryPrimitives.WriteUInt16LittleEndian(optional[40..], 4);                  // OS version
        BinaryPrimitives.WriteUInt16LittleEndian(optional[48..], 4);                  // subsystem version
        BinaryPrimitives.WriteUInt32LittleEndian(optional[56..], 0x2000);             // image size
        BinaryPrimitives.WriteUInt32LittleEndian(optional[60..], 0x200);              // headers size
        BinaryPrimitives.WriteUInt16LittleEndian(optional[68..], 3);                  // console
        BinaryPrimitives.WriteUInt32LittleEndian(optional[72..], 0x100000);
        BinaryPrimitives.WriteUInt32LittleEndian(optional[76..], 0x1000);
        BinaryPrimitives.WriteUInt32LittleEndian(optional[80..], 0x100000);
        BinaryPrimitives.WriteUInt32LittleEndian(optional[84..], 0x1000);
        BinaryPrimitives.WriteUInt32LittleEndian(optional[92..], 16);                 // data directories, all empty
        var text = span[0x138..];
        Encoding.ASCII.GetBytes(".text").CopyTo(text);
        BinaryPrimitives.WriteInt32LittleEndian(text[8..], 0x10);                     // virtual size
        BinaryPrimitives.WriteUInt32LittleEndian(text[12..], 0x1000);                 // RVA
        BinaryPrimitives.WriteInt32LittleEndian(text[16..], 0x200);                   // raw size
        BinaryPrimitives.WriteInt32LittleEndian(text[20..], 0x200);                   // raw offset
        BinaryPrimitives.WriteUInt32LittleEndian(text[36..], 0x60000020);             // code, execute, read
        image[0x200] = 0xC3;  // RET
        return image;
    }
}

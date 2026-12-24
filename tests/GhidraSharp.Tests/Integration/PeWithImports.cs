using System.Buffers.Binary;
using System.Globalization;
using System.Text;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// A PE32 program written here byte by byte, in the shape a linker leaves: a code section, and a read-only data section
/// with the import table of one library, whose slots the code reaches each in its own way. One function calls through a
/// pointer beside them that holds the address of a string.
/// </summary>
internal static class PeWithImports
{
    /// <summary>The library's name, in the capitals Ghidra gives it.</summary>
    internal const string Library = "INVENTED.DLL";

    internal const string Called = "called_import";
    internal const string Jumped = "jumped_import";
    internal const string Stubbed = "stubbed_import";
    internal const string Datum = "datum_import";
    internal const string Unused = "unused_import";

    /// <summary>The name Ghidra gives an import the file names by its number alone.</summary>
    internal const string ByOrdinal = "Ordinal_7";

    private const uint ImageBase = 0x400000;
    private const uint TextRva = 0x1000;
    private const uint DataRva = 0x2000;
    private const int HeadersSize = 0x200;
    private const int SectionSize = 0x200;

    // The code section: the entry, and after it one function every sixteen bytes.
    private const uint EntryRva = TextRva;
    private const uint CallsTheSlotRva = 0x1040;
    private const uint JumpsThroughTheSlotRva = 0x1050;
    private const uint CallsTheStubRva = 0x1060;
    private const uint StubRva = 0x1070;
    private const uint ReadsTheDatumRva = 0x1080;
    private const uint CallsTheOrdinalRva = 0x1090;
    private const uint CallsThroughTheTableRva = 0x10A0;

    // The data section: the slots a loader fills, the one descriptor and the empty one that ends the list, the same
    // entries once more for the loader to read, their names, and what is no part of the import table.
    private const uint SlotsRva = DataRva;
    private const uint DescriptorsRva = 0x2020;
    private const uint LookupRva = 0x2050;
    private const uint NamesRva = 0x2080;
    private const uint TableRva = 0x2180;
    private const uint StringRva = 0x2190;

    private const uint Ordinal = 7;
    private const uint OrdinalFlag = 0x80000000;

    // In the order of their slots. A null name is the import by ordinal.
    private static readonly string?[] Imports = [Called, Jumped, Stubbed, Datum, Unused, null];

    internal static string Entry => Text(EntryRva);

    /// <summary>A function whose first instruction is <c>CALL dword ptr [slot]</c>.</summary>
    internal static string CallsTheSlot => Text(CallsTheSlotRva);

    /// <summary>A function that calls another and then ends in <c>JMP dword ptr [slot]</c>, at <see cref="TheJump"/>.</summary>
    internal static string JumpsThroughTheSlot => Text(JumpsThroughTheSlotRva);

    internal static string TheJump => Text(JumpsThroughTheSlotRva + 5);

    /// <summary>A function whose first instruction calls <see cref="Stub"/>.</summary>
    internal static string CallsTheStub => Text(CallsTheStubRva);

    /// <summary>One <c>JMP dword ptr [slot]</c> and nothing else.</summary>
    internal static string Stub => Text(StubRva);

    /// <summary>A function whose first instruction loads the slot of the imported datum.</summary>
    internal static string ReadsTheDatum => Text(ReadsTheDatumRva);

    internal static string CallsTheOrdinal => Text(CallsTheOrdinalRva);

    /// <summary>A function whose first instruction calls through <see cref="Table"/>.</summary>
    internal static string CallsThroughTheTable => Text(CallsThroughTheTableRva);

    /// <summary>A pointer no import has, which holds the address of <see cref="TheString"/>.</summary>
    internal static string Table => Text(TableRva);

    internal static string TheString => Text(StringRva);

    /// <summary>The address of an import's slot, by the name Ghidra gives the import.</summary>
    internal static string SlotOf(string import) => Text(SlotRva(import));

    internal static byte[] Build()
    {
        var image = new byte[HeadersSize + (2 * SectionSize)];
        PutHeaders(image);

        // The entry calls each function, so that analysis finds them all.
        uint[] called = [CallsTheSlotRva, JumpsThroughTheSlotRva, CallsTheStubRva, ReadsTheDatumRva, CallsTheOrdinalRva, CallsThroughTheTableRva];
        var at = EntryRva;
        foreach (var target in called)
        {
            at = PutCall(image, at, target);
        }
        Put(image, at, 0xC3);

        at = PutThroughPointer(image, CallsTheSlotRva, Call, SlotRva(Called));
        Put(image, at, 0xC3);

        // A call first: a function that is one jump through a slot is a stub, which is another case.
        at = PutCall(image, JumpsThroughTheSlotRva, CallsTheSlotRva);
        _ = PutThroughPointer(image, at, Jump, SlotRva(Jumped));

        at = PutCall(image, CallsTheStubRva, StubRva);
        Put(image, at, 0xC3);
        _ = PutThroughPointer(image, StubRva, Jump, SlotRva(Stubbed));

        Put(image, ReadsTheDatumRva, 0xA1);                    // MOV EAX,[slot]
        PutU32(image, ReadsTheDatumRva + 1, ImageBase + SlotRva(Datum));
        Put(image, ReadsTheDatumRva + 5, 0x8B, 0x00, 0xC3);    // MOV EAX,dword ptr [EAX]; RET

        at = PutThroughPointer(image, CallsTheOrdinalRva, Call, SlotRva(ByOrdinal));
        Put(image, at, 0xC3);

        at = PutThroughPointer(image, CallsThroughTheTableRva, Call, TableRva);
        Put(image, at, 0xC3);

        PutImports(image);
        PutU32(image, TableRva, ImageBase + StringRva);
        PutText(image, StringRva, "a line of text and no code");
        return image;
    }

    // Both FF with an absolute operand, told apart by the byte after it.
    private const byte Call = 0x15;
    private const byte Jump = 0x25;

    private static uint PutThroughPointer(byte[] image, uint rva, byte operation, uint pointer)
    {
        Put(image, rva, 0xFF, operation);
        PutU32(image, rva + 2, ImageBase + pointer);
        return rva + 6;
    }

    private static uint PutCall(byte[] image, uint rva, uint target)
    {
        Put(image, rva, 0xE8);
        PutU32(image, rva + 1, target - (rva + 5));
        return rva + 5;
    }

    private static void PutImports(byte[] image)
    {
        var name = NamesRva;
        for (var i = 0; i < Imports.Length; i++)
        {
            var entry = OrdinalFlag | Ordinal;
            if (Imports[i] is { } text)
            {
                entry = name;
                PutText(image, name + 2, text);    // after a hint, which stays 0
                name = (uint)((name + 2 + text.Length + 2) & ~1);
            }
            // A file that is not bound holds in the slot what the loader is to look up.
            PutU32(image, SlotsRva + (uint)(i * 4), entry);
            PutU32(image, LookupRva + (uint)(i * 4), entry);
        }
        PutText(image, name, Library.ToLowerInvariant());
        PutU32(image, DescriptorsRva, LookupRva);
        PutU32(image, DescriptorsRva + 12, name);
        PutU32(image, DescriptorsRva + 16, SlotsRva);
    }

    private static void PutHeaders(byte[] image)
    {
        var span = image.AsSpan();
        "MZ"u8.CopyTo(span);
        BinaryPrimitives.WriteInt32LittleEndian(span[0x3C..], 0x40);
        "PE\0\0"u8.CopyTo(span[0x40..]);
        var file = span[0x44..];
        BinaryPrimitives.WriteUInt16LittleEndian(file, 0x14C);         // i386
        BinaryPrimitives.WriteUInt16LittleEndian(file[2..], 2);        // sections
        BinaryPrimitives.WriteUInt16LittleEndian(file[16..], 0xE0);    // optional header size
        BinaryPrimitives.WriteUInt16LittleEndian(file[18..], 0x0102);  // executable, 32-bit
        var optional = span[0x58..];
        BinaryPrimitives.WriteUInt16LittleEndian(optional, 0x10B);
        BinaryPrimitives.WriteUInt32LittleEndian(optional[4..], SectionSize);         // code size
        BinaryPrimitives.WriteUInt32LittleEndian(optional[8..], SectionSize);         // data size
        BinaryPrimitives.WriteUInt32LittleEndian(optional[16..], EntryRva);
        BinaryPrimitives.WriteUInt32LittleEndian(optional[20..], TextRva);
        BinaryPrimitives.WriteUInt32LittleEndian(optional[24..], DataRva);
        BinaryPrimitives.WriteUInt32LittleEndian(optional[28..], ImageBase);
        BinaryPrimitives.WriteUInt32LittleEndian(optional[32..], 0x1000);             // section alignment
        BinaryPrimitives.WriteUInt32LittleEndian(optional[36..], 0x200);              // file alignment
        BinaryPrimitives.WriteUInt16LittleEndian(optional[40..], 4);                  // OS version
        BinaryPrimitives.WriteUInt16LittleEndian(optional[48..], 4);                  // subsystem version
        BinaryPrimitives.WriteUInt32LittleEndian(optional[56..], 0x3000);             // image size
        BinaryPrimitives.WriteUInt32LittleEndian(optional[60..], HeadersSize);
        BinaryPrimitives.WriteUInt16LittleEndian(optional[68..], 3);                  // console
        BinaryPrimitives.WriteUInt32LittleEndian(optional[72..], 0x100000);
        BinaryPrimitives.WriteUInt32LittleEndian(optional[76..], 0x1000);
        BinaryPrimitives.WriteUInt32LittleEndian(optional[80..], 0x100000);
        BinaryPrimitives.WriteUInt32LittleEndian(optional[84..], 0x1000);
        BinaryPrimitives.WriteUInt32LittleEndian(optional[92..], 16);                 // data directories
        var directories = optional[96..];
        PutDirectory(directories, 1, DescriptorsRva, 40);                             // the import table
        PutDirectory(directories, 12, SlotsRva, (uint)((Imports.Length + 1) * 4));    // the slots
        PutSection(span[0x138..], ".text", TextRva, HeadersSize, 0x60000020);                 // code, execute, read
        PutSection(span[0x160..], ".rdata", DataRva, HeadersSize + SectionSize, 0x40000040);  // data, read
    }

    private static void PutDirectory(Span<byte> directories, int index, uint rva, uint size)
    {
        BinaryPrimitives.WriteUInt32LittleEndian(directories[(index * 8)..], rva);
        BinaryPrimitives.WriteUInt32LittleEndian(directories[((index * 8) + 4)..], size);
    }

    private static void PutSection(Span<byte> header, string name, uint rva, int fileOffset, uint flags)
    {
        Encoding.ASCII.GetBytes(name).CopyTo(header);
        BinaryPrimitives.WriteInt32LittleEndian(header[8..], SectionSize);     // virtual size
        BinaryPrimitives.WriteUInt32LittleEndian(header[12..], rva);
        BinaryPrimitives.WriteInt32LittleEndian(header[16..], SectionSize);    // raw size
        BinaryPrimitives.WriteInt32LittleEndian(header[20..], fileOffset);
        BinaryPrimitives.WriteUInt32LittleEndian(header[36..], flags);
    }

    private static uint SlotRva(string import)
    {
        var index = Array.IndexOf(Imports, import == ByOrdinal ? null : import);
        return index >= 0 ? SlotsRva + (uint)(index * 4) : throw new ArgumentException($"no import '{import}' in the image", nameof(import));
    }

    private static string Text(uint rva) => (ImageBase + rva).ToString("x8", CultureInfo.InvariantCulture);

    private static int Offset(uint rva) => (int)(rva - (rva < DataRva ? TextRva : DataRva)) + (rva < DataRva ? HeadersSize : HeadersSize + SectionSize);

    private static void Put(byte[] image, uint rva, params byte[] bytes) => bytes.CopyTo(image, Offset(rva));

    private static void PutU32(byte[] image, uint rva, uint value) =>
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(Offset(rva)), value);

    // The zero that ends it is there already.
    private static void PutText(byte[] image, uint rva, string text) => Encoding.ASCII.GetBytes(text).CopyTo(image, Offset(rva));
}

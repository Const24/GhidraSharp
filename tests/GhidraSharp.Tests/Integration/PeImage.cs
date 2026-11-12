using System.Buffers.Binary;
using System.Text;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// A PE32 image written here: a RET in <c>.text</c> and, in <c>.rsrc</c>, a resource directory laid out as a linker
/// lays one out, holding a string table block and a version resource whose every value the test chose.
/// </summary>
internal static class PeImage
{
    internal const uint ImageBase = 0x400000;
    internal const uint ResourceRva = 0x2000;
    internal const int StringBlock = 7;
    internal const int English = 1033;

    // Block 7 holds strings 96 to 111; slot 1 is string 97, slot 15 string 111, and the rest are empty.
    internal static readonly IReadOnlyDictionary<int, string> Strings = new Dictionary<int, string> { [97] = "Ready", [111] = "Done" };

    internal static byte[] WithResources() =>
        Build([(6, StringBlock, English, StringTable(StringBlock, Strings)), (16, 1, English, VersionInfo())]);

    /// <summary>The image, with each resource as (type, id, language, data), numbered and in the order given.</summary>
    internal static byte[] Build(IReadOnlyList<(int Type, int Id, int Language, byte[] Data)> resources)
    {
        var rsrc = Directory(resources);
        var rsrcRaw = Align(rsrc.Length, 0x200);
        var image = new byte[0x400 + rsrcRaw];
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
        BinaryPrimitives.WriteUInt32LittleEndian(optional[4..], 0x200);               // code size
        BinaryPrimitives.WriteUInt32LittleEndian(optional[8..], (uint)rsrcRaw);       // initialized data size
        BinaryPrimitives.WriteUInt32LittleEndian(optional[16..], 0x1000);             // entry point
        BinaryPrimitives.WriteUInt32LittleEndian(optional[20..], 0x1000);             // base of code
        BinaryPrimitives.WriteUInt32LittleEndian(optional[24..], ResourceRva);        // base of data
        BinaryPrimitives.WriteUInt32LittleEndian(optional[28..], ImageBase);
        BinaryPrimitives.WriteUInt32LittleEndian(optional[32..], 0x1000);             // section alignment
        BinaryPrimitives.WriteUInt32LittleEndian(optional[36..], 0x200);              // file alignment
        BinaryPrimitives.WriteUInt16LittleEndian(optional[40..], 4);                  // OS version
        BinaryPrimitives.WriteUInt16LittleEndian(optional[48..], 4);                  // subsystem version
        BinaryPrimitives.WriteUInt32LittleEndian(optional[56..], ResourceRva + (uint)Align(rsrc.Length, 0x1000));
        BinaryPrimitives.WriteUInt32LittleEndian(optional[60..], 0x200);              // headers size
        BinaryPrimitives.WriteUInt16LittleEndian(optional[68..], 3);                  // console
        BinaryPrimitives.WriteUInt32LittleEndian(optional[72..], 0x100000);
        BinaryPrimitives.WriteUInt32LittleEndian(optional[76..], 0x1000);
        BinaryPrimitives.WriteUInt32LittleEndian(optional[80..], 0x100000);
        BinaryPrimitives.WriteUInt32LittleEndian(optional[84..], 0x1000);
        BinaryPrimitives.WriteUInt32LittleEndian(optional[92..], 16);                 // data directories
        BinaryPrimitives.WriteUInt32LittleEndian(optional[(96 + 16)..], ResourceRva);
        BinaryPrimitives.WriteUInt32LittleEndian(optional[(96 + 20)..], (uint)rsrc.Length);
        Section(span[0x138..], ".text", 0x10, 0x1000, 0x200, 0x200, 0x60000020);
        Section(span[0x160..], ".rsrc", rsrc.Length, ResourceRva, rsrcRaw, 0x400, 0x40000040);
        image[0x200] = 0xC3;  // RET
        rsrc.CopyTo(span[0x400..]);
        return image;
    }

    /// <summary>A string table block: sixteen counted UTF-16 strings, string <c>n</c> in slot <c>n % 16</c>.</summary>
    internal static byte[] StringTable(int block, IReadOnlyDictionary<int, string> strings)
    {
        var bytes = new List<byte>();
        for (var i = 0; i < 16; i++)
        {
            var text = strings.GetValueOrDefault(((block - 1) * 16) + i, "");
            bytes.AddRange(BitConverter.GetBytes((ushort)text.Length));
            bytes.AddRange(Encoding.Unicode.GetBytes(text));
        }
        return [.. bytes];
    }

    /// <summary>VS_VERSIONINFO: version 1.2.3.4 of product 5.6.7.8, two strings in one table, one translation.</summary>
    internal static byte[] VersionInfo()
    {
        var fixedInfo = new List<byte>();
        foreach (var word in new uint[] { 0xFEEF04BD, 0x00010000, 0x00010002, 0x00030004, 0x00050006, 0x00070008, 0x3F, 0, 0x40004, 1, 0, 0, 0 })
        {
            fixedInfo.AddRange(BitConverter.GetBytes(word));
        }
        var table = Node("040904B0", 1, [], 0, Text("CompanyName", "Example Works"), Text("FileDescription", "Sample tool"));
        var translation = Node("Translation", 0, [0x09, 0x04, 0xB0, 0x04], 4);
        return Node("VS_VERSION_INFO", 0, [.. fixedInfo], 52,
            Node("StringFileInfo", 1, [], 0, table),
            Node("VarFileInfo", 1, [], 0, translation));
    }

    private static byte[] Text(string key, string value) =>
        Node(key, 1, Encoding.Unicode.GetBytes(value + "\0"), value.Length + 1);

    private static byte[] Node(string key, int type, byte[] value, int valueLength, params byte[][] children)
    {
        var bytes = new List<byte>();
        bytes.AddRange(new byte[2]);
        bytes.AddRange(BitConverter.GetBytes((ushort)valueLength));
        bytes.AddRange(BitConverter.GetBytes((ushort)type));
        bytes.AddRange(Encoding.Unicode.GetBytes(key + "\0"));
        Pad(bytes);
        bytes.AddRange(value);
        foreach (var child in children)
        {
            Pad(bytes);
            bytes.AddRange(child);
        }
        BinaryPrimitives.WriteUInt16LittleEndian(System.Runtime.InteropServices.CollectionsMarshal.AsSpan(bytes), (ushort)bytes.Count);
        return [.. bytes];
    }

    private static void Pad(List<byte> bytes)
    {
        while (bytes.Count % 4 != 0)
        {
            bytes.Add(0);
        }
    }

    // Three levels of directories, then the data entries, then the data, each blob at a 4-byte boundary.
    private static byte[] Directory(IReadOnlyList<(int Type, int Id, int Language, byte[] Data)> resources)
    {
        var types = resources.GroupBy(r => r.Type).Select(t => (t.Key, Ids: t.GroupBy(r => r.Id).ToList())).ToList();
        var directories = 16 + (8 * types.Count) + types.Sum(t => 16 + (8 * t.Ids.Count) + t.Ids.Sum(i => 16 + (8 * i.Count())));
        var blobs = directories + (16 * resources.Count);
        var size = resources.Aggregate(blobs, (at, r) => Align(at + r.Data.Length, 4));
        var bytes = new byte[size];
        var span = bytes.AsSpan();
        var nextDirectory = 16 + (8 * types.Count);
        var nextEntry = directories;
        var nextBlob = blobs;
        Header(span, types.Count);
        var typeSlot = 16;
        foreach (var (type, ids) in types)
        {
            var idsAt = nextDirectory;
            nextDirectory += 16 + (8 * ids.Count);
            Slot(span[typeSlot..], type, idsAt | unchecked((int)0x80000000));
            typeSlot += 8;
            Header(span[idsAt..], ids.Count);
            var idSlot = idsAt + 16;
            foreach (var id in ids)
            {
                var languagesAt = nextDirectory;
                nextDirectory += 16 + (8 * id.Count());
                Slot(span[idSlot..], id.Key, languagesAt | unchecked((int)0x80000000));
                idSlot += 8;
                Header(span[languagesAt..], id.Count());
                var languageSlot = languagesAt + 16;
                foreach (var resource in id)
                {
                    Slot(span[languageSlot..], resource.Language, nextEntry);
                    languageSlot += 8;
                    BinaryPrimitives.WriteUInt32LittleEndian(span[nextEntry..], ResourceRva + (uint)nextBlob);
                    BinaryPrimitives.WriteInt32LittleEndian(span[(nextEntry + 4)..], resource.Data.Length);
                    nextEntry += 16;
                    resource.Data.CopyTo(span[nextBlob..]);
                    nextBlob = Align(nextBlob + resource.Data.Length, 4);
                }
            }
        }
        return bytes;

        static void Header(Span<byte> at, int count) => BinaryPrimitives.WriteUInt16LittleEndian(at[14..], (ushort)count);

        static void Slot(Span<byte> at, int name, int target)
        {
            BinaryPrimitives.WriteInt32LittleEndian(at, name);
            BinaryPrimitives.WriteInt32LittleEndian(at[4..], target);
        }
    }

    private static void Section(Span<byte> at, string name, int virtualSize, uint rva, int rawSize, int rawAt, uint characteristics)
    {
        Encoding.ASCII.GetBytes(name).CopyTo(at);
        BinaryPrimitives.WriteInt32LittleEndian(at[8..], virtualSize);
        BinaryPrimitives.WriteUInt32LittleEndian(at[12..], rva);
        BinaryPrimitives.WriteInt32LittleEndian(at[16..], rawSize);
        BinaryPrimitives.WriteInt32LittleEndian(at[20..], rawAt);
        BinaryPrimitives.WriteUInt32LittleEndian(at[36..], characteristics);
    }

    private static int Align(int value, int to) => (value + to - 1) / to * to;
}

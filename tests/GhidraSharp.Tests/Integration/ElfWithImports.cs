using System.Buffers.Binary;
using System.Text;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// A dynamically linked x86-64 library written here byte by byte, in the shape a linker leaves: each
/// import has a PLT stub, a GOT slot and a jump-slot relocation, and a call reaches the stub. Mangled
/// names demangle into namespaces, and two of them end in the same word.
/// </summary>
internal static class ElfWithImports
{
    private const int DynsymAt = 0x200;
    private const int PltAt = 0x1000;
    private const int DynamicAt = 0x2000;
    private const int DynamicEntries = 9;
    private const int GotPltAt = DynamicAt + (DynamicEntries * 16);
    private const int SectionHeadersAt = 0x2800;
    private const int FirstRealGotSlot = 3;
    private const int PltEntrySize = 16;
    private const int CallSize = 5;
    private const ulong JumpSlot = 7;
    private const int PltSection = 4;
    private const ushort TextSection = 5;

    private static readonly (string Mangled, string Name)[] Imports =
    [
        ("_ZN3Foo3bazEi", "Foo::baz"),
        ("_ZN3Foo3Bar3bazEi", "Foo::Bar::baz"),
        ("plain_import", "plain_import"),
        ("_ZN3Foo6unusedEv", "Foo::unused"),
    ];

    private static readonly (string Name, string[] Calls)[] Functions =
    [
        ("use", ["Foo::baz", "Foo::Bar::baz", "plain_import"]),
        ("second", ["Foo::baz"]),
    ];

    /// <summary>The number of functions the library defines, which is what its symbols name.</summary>
    public static int DefinedFunctions => Functions.Length;

    /// <summary>The image, and each call to an import as (function, offset of the call in that function).</summary>
    public static (byte[] Image, ILookup<string, (string Function, int Offset)> Calls) Build()
    {
        var image = new byte[0x3000];
        var strings = new StringTable();
        var sections = new StringTable();

        var symbolCount = 1 + Imports.Length + Functions.Length;
        var dynstrAt = DynsymAt + (symbolCount * 24);
        var pltSize = PltEntrySize * (1 + Imports.Length);
        var textAt = PltAt + pltSize;
        int StubAt(int import) => PltAt + (PltEntrySize * (import + 1));
        int GotSlotAt(int import) => GotPltAt + ((FirstRealGotSlot + import) * 8);

        // PLT: the resolver entry, then one stub per import, as lazy binding lays them out.
        Put(image, PltAt, 0xFF, 0x35);
        PutU32(image, PltAt + 2, GotPltAt + 8 - (PltAt + 6));
        Put(image, PltAt + 6, 0xFF, 0x25);
        PutU32(image, PltAt + 8, GotPltAt + 16 - (PltAt + 12));
        Put(image, PltAt + 12, 0x0F, 0x1F, 0x40, 0x00);
        for (var i = 0; i < Imports.Length; i++)
        {
            var stub = StubAt(i);
            Put(image, stub, 0xFF, 0x25);
            PutU32(image, stub + 2, (uint)(GotSlotAt(i) - (stub + 6)));
            image[stub + 6] = 0x68;
            PutU32(image, stub + 7, (uint)i);
            image[stub + 11] = 0xE9;
            PutU32(image, stub + 12, (uint)(PltAt - (stub + 16)));
        }

        // Each function: PUSH RBX, one CALL per import it uses, POP RBX, RET.
        var calls = new List<(string Import, string Function, int Offset)>();
        var entries = new List<(int At, int Size)>();
        var at = textAt;
        foreach (var (name, called) in Functions)
        {
            var entry = at;
            image[at++] = 0x53;
            foreach (var import in called)
            {
                var stub = StubAt(Array.FindIndex(Imports, x => x.Name == import));
                calls.Add((import, name, at - entry));
                image[at] = 0xE8;
                PutU32(image, at + 1, (uint)(stub - (at + CallSize)));
                at += CallSize;
            }
            Put(image, at, 0x5B, 0xC3);
            at += 2;
            entries.Add((entry, at - entry));
            at = (at + 15) & ~15;
        }
        var textEnd = at;

        // Dynamic symbols: index 0 is the null entry, imports are undefined, functions name their bodies.
        var symbol = DynsymAt + 24;
        foreach (var (mangled, _) in Imports)
        {
            PutSymbol(image, symbol, strings.Add(mangled), section: 0, value: 0, size: 0);
            symbol += 24;
        }
        for (var i = 0; i < Functions.Length; i++)
        {
            PutSymbol(image, symbol, strings.Add(Functions[i].Name), section: TextSection, (ulong)entries[i].At, (ulong)entries[i].Size);
            symbol += 24;
        }
        var dynstr = strings.ToArray();
        dynstr.CopyTo(image, dynstrAt);

        var relaAt = (dynstrAt + dynstr.Length + 7) & ~7;
        for (var i = 0; i < Imports.Length; i++)
        {
            var rela = relaAt + (i * 24);
            PutU64(image, rela, (ulong)GotSlotAt(i));
            PutU64(image, rela + 8, ((ulong)(i + 1) << 32) | JumpSlot);
            PutU64(image, rela + 16, 0);
        }
        var relaSize = Imports.Length * 24;

        (ulong Tag, ulong Value)[] dynamic =
        [
            (5, (ulong)dynstrAt),         // DT_STRTAB
            (6, DynsymAt),                // DT_SYMTAB
            (10, (ulong)dynstr.Length),   // DT_STRSZ
            (11, 24),                     // DT_SYMENT
            (3, GotPltAt),                // DT_PLTGOT
            (2, (ulong)relaSize),         // DT_PLTRELSZ
            (20, 7),                      // DT_PLTREL = DT_RELA
            (23, (ulong)relaAt),          // DT_JMPREL
            (0, 0),                       // DT_NULL
        ];
        for (var i = 0; i < dynamic.Length; i++)
        {
            PutU64(image, DynamicAt + (i * 16), dynamic[i].Tag);
            PutU64(image, DynamicAt + (i * 16) + 8, dynamic[i].Value);
        }

        // .got.plt: its first slot names .dynamic, the next two belong to the resolver, the rest point
        // back into their stub until the first call binds them.
        PutU64(image, GotPltAt, DynamicAt);
        for (var i = 0; i < Imports.Length; i++)
        {
            PutU64(image, GotSlotAt(i), (ulong)(StubAt(i) + 6));
        }
        var gotPltSize = (FirstRealGotSlot + Imports.Length) * 8;

        PutHeader(image, programHeaders: 3, sectionHeaders: 9);
        PutProgramHeader(image, 0, type: 1, flags: 5, at: 0, size: DynamicAt, align: 0x1000);
        PutProgramHeader(image, 1, type: 1, flags: 6, at: DynamicAt, size: (DynamicEntries * 16) + gotPltSize, align: 0x1000);
        PutProgramHeader(image, 2, type: 2, flags: 6, at: DynamicAt, size: DynamicEntries * 16, align: 8);

        void Section(int index, string name, uint type, ulong flags, int addressAt, int size, uint link = 0, uint info = 0, ulong entrySize = 0) =>
            PutSectionHeader(image, index, sections.Add(name), type, flags, addressAt, size, link, info, entrySize);

        Section(1, ".dynsym", 11, 2, DynsymAt, symbolCount * 24, link: 2, info: 1, entrySize: 24);
        Section(2, ".dynstr", 3, 2, dynstrAt, dynstr.Length);
        Section(3, ".rela.plt", 4, 0x42, relaAt, relaSize, link: 1, info: PltSection, entrySize: 24);
        Section(PltSection, ".plt", 1, 6, PltAt, pltSize, entrySize: PltEntrySize);
        Section(TextSection, ".text", 1, 6, textAt, textEnd - textAt);
        Section(6, ".dynamic", 6, 3, DynamicAt, DynamicEntries * 16, link: 2, entrySize: 16);
        Section(7, ".got.plt", 1, 3, GotPltAt, gotPltSize, entrySize: 8);
        var shstrtabAt = SectionHeadersAt + (9 * 64);
        var shstrtabName = sections.Add(".shstrtab");
        var shstrtab = sections.ToArray();
        shstrtab.CopyTo(image, shstrtabAt);
        PutSectionHeader(image, 8, shstrtabName, 3, 0, shstrtabAt, shstrtab.Length, 0, 0, 0);

        return (image, calls.ToLookup(c => c.Import, c => (c.Function, c.Offset)));
    }

    /// <summary>
    /// The same library, with the names of both its functions, local now, at the first one's code, which only jumps to the second
    /// one's: a stub with two names and its target with none. Ghidra loads the image at 0x100000.
    /// </summary>
    public static (byte[] Image, string Stub, string Target) WithTwoNamesAtAStub()
    {
        var (image, _) = Build();
        var first = DynsymAt + (24 * (1 + Imports.Length));
        var second = first + 24;
        var stub = (int)BinaryPrimitives.ReadUInt64LittleEndian(image.AsSpan(first + 8));
        var target = (int)BinaryPrimitives.ReadUInt64LittleEndian(image.AsSpan(second + 8));
        PutU64(image, second + 8, (ulong)stub);
        image[first + 4] = 0;   // STB_LOCAL, STT_NOTYPE
        image[second + 4] = 0;
        image[stub] = 0xE9;     // jmp target
        PutU32(image, stub + 1, (uint)(target - (stub + 5)));
        return (image, $"{0x100000 + stub:x8}", $"{0x100000 + target:x8}");
    }

    private static void PutHeader(byte[] image, ushort programHeaders, ushort sectionHeaders)
    {
        Put(image, 0, 0x7F, (byte)'E', (byte)'L', (byte)'F', 2 /* 64-bit */, 1 /* little-endian */, 1);
        PutU16(image, 16, 3);       // ET_DYN
        PutU16(image, 18, 62);      // EM_X86_64
        PutU32(image, 20, 1);
        PutU64(image, 32, 64);      // program headers follow this header
        PutU64(image, 40, SectionHeadersAt);
        PutU16(image, 52, 64);
        PutU16(image, 54, 56);
        PutU16(image, 56, programHeaders);
        PutU16(image, 58, 64);
        PutU16(image, 60, sectionHeaders);
        PutU16(image, 62, (ushort)(sectionHeaders - 1));  // .shstrtab is the last
    }

    private static void PutProgramHeader(byte[] image, int index, uint type, uint flags, int at, int size, ulong align)
    {
        var header = 64 + (index * 56);
        PutU32(image, header, type);
        PutU32(image, header + 4, flags);
        PutU64(image, header + 8, (ulong)at);
        PutU64(image, header + 16, (ulong)at);
        PutU64(image, header + 24, (ulong)at);
        PutU64(image, header + 32, (ulong)size);
        PutU64(image, header + 40, (ulong)size);
        PutU64(image, header + 48, align);
    }

    private static void PutSectionHeader(
        byte[] image, int index, uint name, uint type, ulong flags, int at, int size, uint link, uint info, ulong entrySize)
    {
        var header = SectionHeadersAt + (index * 64);
        PutU32(image, header, name);
        PutU32(image, header + 4, type);
        PutU64(image, header + 8, flags);
        PutU64(image, header + 16, (flags & 2) != 0 ? (ulong)at : 0);
        PutU64(image, header + 24, (ulong)at);
        PutU64(image, header + 32, (ulong)size);
        PutU32(image, header + 40, link);
        PutU32(image, header + 44, info);
        PutU64(image, header + 48, 8);
        PutU64(image, header + 56, entrySize);
    }

    private static void PutSymbol(byte[] image, int at, uint name, ushort section, ulong value, ulong size)
    {
        PutU32(image, at, name);
        image[at + 4] = 0x12;   // STB_GLOBAL, STT_FUNC
        PutU16(image, at + 6, section);
        PutU64(image, at + 8, value);
        PutU64(image, at + 16, size);
    }

    private static void Put(byte[] image, int at, params byte[] bytes) => bytes.CopyTo(image, at);

    private static void PutU16(byte[] image, int at, ushort value) =>
        BinaryPrimitives.WriteUInt16LittleEndian(image.AsSpan(at), value);

    private static void PutU32(byte[] image, int at, uint value) =>
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(at), value);

    private static void PutU64(byte[] image, int at, ulong value) =>
        BinaryPrimitives.WriteUInt64LittleEndian(image.AsSpan(at), value);

    private sealed class StringTable
    {
        private readonly List<byte> _bytes = [0];

        public uint Add(string value)
        {
            var at = (uint)_bytes.Count;
            _bytes.AddRange(Encoding.ASCII.GetBytes(value));
            _bytes.Add(0);
            return at;
        }

        public byte[] ToArray() => [.. _bytes];
    }
}

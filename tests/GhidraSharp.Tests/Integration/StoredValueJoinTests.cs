using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using static Const24.GhidraSharp.Tests.Integration.X86Image;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// What a constructor stores at this+0, read by joining field_access and function's calls by instruction address, on an
/// x86 image and on an SH-2 one whose code a memory plan makes read-only (D234).
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class StoredValueJoinTests
{
    private const string X86StoresATable = "00401000";
    private const string X86StoresANumber = "00401040";
    private const string Sh2StoresATable = "00002000";
    private const string Sh2StoresANumber = "00002040";

    // MOV dword ptr [ECX],0x402000 after a NOP at the entry, the address of a table of two functions; MOV dword ptr
    // [ECX],0x12345678, a number at no address the image has, after a NOP at 0x401040: neither store is at an entry, so a
    // row that names its function's entry for the store's instruction is no join.
    private static byte[] X86()
    {
        var image = new byte[0x2000];
        void Put(int at, params byte[] bytes) => bytes.CopyTo(image, at);
        Put(0x00, 0x90, 0xC7, 0x01, 0x00, 0x20, 0x40, 0x00, 0x8B, 0xC1, 0xC3);  // NOP; MOV [ECX],0x402000; MOV EAX,ECX; RET
        Put(0x10, 0xB8, 1, 0, 0, 0, 0xC3);                                  // MOV EAX,1; RET
        Put(0x20, 0xB8, 2, 0, 0, 0, 0xC3);                                  // MOV EAX,2; RET
        Put(0x40, 0x90, 0xC7, 0x01, 0x78, 0x56, 0x34, 0x12, 0xC3);          // NOP; MOV [ECX],0x12345678; RET
        Put(0x1000, 0x10, 0x10, 0x40, 0x00, 0x20, 0x10, 0x40, 0x00);        // the table: 0x401010, 0x401020
        return image;
    }

    // On SH-2 one instruction loads the value from a literal pool and the next stores it at r4, this: the table's address
    // 0x2100 at the entry, the number 0x12345678 at 0x2040.
    private static byte[] Sh2()
    {
        var image = new byte[0x110];
        void Words(int at, params ushort[] words)
        {
            foreach (var word in words)
            {
                image[at++] = (byte)(word >> 8);
                image[at++] = (byte)word;
            }
        }
        Words(0x00, 0xD101, 0x2412, 0x000B, 0x6043, 0x0000, 0x2100);    // mov.l @(pool,pc),r1; mov.l r1,@r4; rts; mov r4,r0; pool
        Words(0x20, 0xE001, 0x000B, 0x0009);                            // mov #1,r0; rts; nop
        Words(0x30, 0xE002, 0x000B, 0x0009);                            // mov #2,r0; rts; nop
        Words(0x40, 0xD101, 0x2412, 0x000B, 0x0009, 0x1234, 0x5678);    // mov.l @(pool,pc),r1; mov.l r1,@r4; rts; nop; pool
        Words(0x100, 0x0000, 0x2020, 0x0000, 0x2030);                   // the table: 0x2020, 0x2030
        return image;
    }

    private sealed class Opened(SessionManager sessions, string programId, string work) : IAsyncDisposable
    {
        public async Task<(object Calls, List<object> Writes)> ReadAsync(string function)
        {
            var calls = await CodeTools.Function(sessions, programId, "0x" + function, detail: "calls", ct: Ct);
            var fields = await GraphTools.FieldAccess(sessions, programId, fieldOffset: "0x0", functions: ["0x" + function], ct: Ct);
            return (calls, [.. ToolReply.Items(fields).Where(r => (string)ToolReply.Field(r, "kind")! == "write")]);
        }

        public async ValueTask DisposeAsync()
        {
            await sessions.DisposeAsync();
            try
            {
                Directory.Delete(work, recursive: true);
            }
            catch (IOException)
            {
                // A JVM on its way out can hold a lock file for a moment, and a temp folder can wait.
            }
        }
    }

    // The second constructor is no function analysis finds: it is made one, and analysis runs again over it, as an analyst
    // does.
    private static async Task<Opened> OpenAsync(byte[] image, string language, string baseAddress, IReadOnlyList<MemoryPlanEntry>? plan, string second)
    {
        var work = Directory.CreateTempSubdirectory("ghs_stored_").FullName;
        var path = Path.Combine(work, "image.bin");
        await File.WriteAllBytesAsync(path, image, Ct);
        var sessions = new SessionManager(
            2, ToolBench.RealEngine(), new PersistStore(Path.Combine(work, "store")), new DirectoryProgramResolver(Path.GetTempPath()),
            new MarkupJournal(Path.Combine(work, "markup")));
        var session = await sessions.OpenAsync(path, true, new PersistStore.ImportSpec(language, baseAddress, null) { MemoryPlan = plan }, Ct);
        using (var lease = await sessions.LeaseAsync(session.ProgramId, Ct))
        {
            await lease.Session.Client.DefineFunctionAsync(second, ct: Ct);
            await lease.Session.Client.AnalyzeAsync(ct: Ct);
        }
        return new Opened(sessions, session.ProgramId, work);
    }

    private static Task<Opened> OpenX86Async() => OpenAsync(X86(), Language, Base, null, X86StoresANumber);

    private static Task<Opened> OpenSh2Async() =>
        OpenAsync(Sh2(), "SuperH:BE:32:SH-2", "0x2000", [new MemoryPlanEntry("code", "0x2000", "0x110", "rx")], Sh2StoresANumber);

    private static IEnumerable<object> Rows(object reply, string field) => ((System.Collections.IEnumerable)ToolReply.Field(reply, field)!).Cast<object>();

    private static IEnumerable<string> From(object row) => (IEnumerable<string>)ToolReply.Field(row, "from")!;

    // The data rows function's calls lists from an instruction, by where each refers to.
    private static IEnumerable<string> DataFrom(object calls, string instruction) =>
        Rows(calls, "data").Where(r => From(r).Contains(instruction)).Select(r => (string)ToolReply.Field(r, "to")!);

    private static IEnumerable<string> ConstantsAt(object calls, string instruction) =>
        Rows(calls, "constants")
            .Where(r => ((IEnumerable<string>)ToolReply.Field(r, "at")!).Contains(instruction))
            .Select(r => (string)ToolReply.Field(r, "value")!);

    private static string WriteAt(List<object> writes, string register)
    {
        var write = Assert.Single(writes);
        Assert.Equal((register, "0x0", 4), ((string)ToolReply.Field(write, "base")!, (string)ToolReply.Field(write, "offset")!, (int)ToolReply.Field(write, "size")!));
        return (string)ToolReply.Field(write, "address")!;
    }

    // The store's own instruction carries the value, and analysis made a reference from it to the table.
    [Fact]
    public async Task On_x86_the_store_of_a_table_is_a_data_row_from_its_instruction_and_a_number_a_constant_at_it()
    {
        await using var opened = await OpenX86Async();

        var (calls, writes) = await opened.ReadAsync(X86StoresATable);
        var store = WriteAt(writes, "ECX");
        Assert.Equal("00401001", store);
        Assert.Equal(["00402000"], DataFrom(calls, store));

        var (numberCalls, numberWrites) = await opened.ReadAsync(X86StoresANumber);
        var numberStore = WriteAt(numberWrites, "ECX");
        Assert.Equal("00401041", numberStore);
        Assert.Empty(DataFrom(numberCalls, numberStore));
        Assert.Equal(["0x12345678"], ConstantsAt(numberCalls, numberStore));
    }

    // Analysis follows the value the pool load leaves in r1 and makes a reference from the store to the table it is the
    // address of; a number at no address of the image gets none, so the store's instruction holds nothing, and the value is
    // the pool's, which the load before it refers to.
    [Fact]
    public async Task On_sh2_the_store_of_a_table_is_a_data_row_from_its_instruction_and_a_number_is_at_the_pool_load()
    {
        await using var opened = await OpenSh2Async();

        var (calls, writes) = await opened.ReadAsync(Sh2StoresATable);
        var store = WriteAt(writes, "r4");
        Assert.Equal("00002002", store);
        Assert.Equal(["00002100"], DataFrom(calls, store));

        var (numberCalls, numberWrites) = await opened.ReadAsync(Sh2StoresANumber);
        var numberStore = WriteAt(numberWrites, "r4");
        Assert.Equal("00002042", numberStore);
        Assert.Empty(DataFrom(numberCalls, numberStore));
        Assert.Empty(ConstantsAt(numberCalls, numberStore));
        var pool = Assert.Single(Rows(numberCalls, "data"));
        Assert.Equal(("00002048", "12345678h", Sh2StoresANumber), ((string)ToolReply.Field(pool, "to")!, (string)ToolReply.Field(pool, "value")!, From(pool).Single()));
    }
}

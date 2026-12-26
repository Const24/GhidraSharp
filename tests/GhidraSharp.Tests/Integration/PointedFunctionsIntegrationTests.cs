using System.Buffers.Binary;
using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Tests.Correctness;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// A table of code pointers read once the program is open, on images whose every pointer and instruction is written here:
/// what it makes, what it says of a pointer that leads nowhere, and what the journal keeps to make the same again.
/// </summary>
[Trait("Category", "Integration")]
[Trait("Tier", "Correctness")]
public sealed class PointedFunctionsIntegrationTests : IEngineGated
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private const string TableAt = "0x20a0";

    private static readonly string[] Handlers = ["00002070", "00002078", "00002080"];

    // The SH-2 image with three handlers nothing reaches and a table that names each, an unused slot after each.
    private static byte[] WithATableOfHandlers()
    {
        var image = Sh2Image.Build();
        foreach (var (at, value) in new[] { (0x70, 4), (0x78, 5), (0x80, 6) })
        {
            BinaryPrimitives.WriteUInt16BigEndian(image.AsSpan(at), (ushort)(0xE000 | value));  // mov #value,r0
            BinaryPrimitives.WriteUInt16BigEndian(image.AsSpan(at + 2), 0x000B);                // rts
            BinaryPrimitives.WriteUInt16BigEndian(image.AsSpan(at + 4), 0x0009);                // nop
        }
        foreach (var (slot, pointer) in new[] { (0xA0, 0x2070u), (0xA8, 0x2078u), (0xB0, 0x2080u) })
        {
            BinaryPrimitives.WriteUInt32BigEndian(image.AsSpan(slot), pointer);
        }
        return image;
    }

    private static PlacedBench Sh2() => new(WithATableOfHandlers(), Sh2Image.Language, Sh2Image.Base);

    // ARM's eight vectors, which the processor names as entries and an import decodes, each a return. Past them a table at
    // 0x40: a Thumb pointer, an unused slot, an ARM pointer, and one that names the ARM code at 0x78 as Thumb. Thumb code
    // at 0x60 and 0x68 and at 0x50 a jump to the second, ARM code at 0x70 and 0x78, and between them words neither set decodes.
    private static PlacedBench Arm()
    {
        var image = new byte[0x80];
        image.AsSpan().Fill(0xFF);
        const uint ArmReturn = 0xE12FFF1E;                                          // bx lr
        for (var vector = 0; vector < 0x20; vector += 4)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(vector), ArmReturn);
        }
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(0x40), 0x00000061);
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(0x44), 0);
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(0x48), 0x00000070);
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(0x4C), 0x00000079);
        BinaryPrimitives.WriteUInt16LittleEndian(image.AsSpan(0x50), 0xE00A);       // b 0x68, in Thumb
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(0x60), 0x47702003);   // movs r0,#3; bx lr, in Thumb
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(0x68), 0x47702004);   // movs r0,#4; bx lr, in Thumb
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(0x70), ArmReturn);
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(0x78), ArmReturn);
        return new PlacedBench(image, "ARM:LE:32:v7", "0x0");
    }

    private static List<object> Pointers(object reply) => [.. (IEnumerable<object>)ToolReply.Field(reply, "pointers")!];

    private static (object? Created, object? Existing, object? Failed) Counts(object reply) =>
        (ToolReply.Field(reply, "created"), ToolReply.Field(reply, "existing"), ToolReply.Field(reply, "failed"));

    private static Task<object> PointedAsync(PlacedBench bench, string address, int count) =>
        AnnotationTools.DefinePointedFunctions(bench.Sessions, bench.Journal, bench.ProgramId, address, count, Ct);

    [Fact]
    public async Task A_table_read_on_an_open_program_makes_what_an_import_stating_it_makes()
    {
        await using var bench = Sh2();
        await bench.OpenAsync();
        Assert.DoesNotContain(Handlers[0], await bench.FunctionEntriesAsync());

        var reply = await PointedAsync(bench, TableAt, 6);

        Assert.Equal((3, 0, 3), Counts(reply));
        Assert.Equal(
            [
                ("000020a0", "00002070", "created", null), ("000020a4", null, "failed", "null_pointer"),
                ("000020a8", "00002078", "created", null), ("000020ac", null, "failed", "null_pointer"),
                ("000020b0", "00002080", "created", null), ("000020b4", null, "failed", "null_pointer"),
            ],
            Pointers(reply).Select(row => (
                (string?)ToolReply.Field(row, "pointer"), (string?)ToolReply.Field(row, "target"),
                (string?)ToolReply.Field(row, "outcome"), (string?)ToolReply.Field(row, "reason"))));
        Assert.Null(ToolReply.Field(reply, "pointers_total"));
        Assert.Null(ToolReply.Field(reply, "notice"));
        var made = await bench.FunctionEntriesAsync();

        await using var stated = Sh2();
        var import = ToolReply.Field(await stated.OpenAsync(seeds: TableAt + "\tpointers\t6\n"), "import")!;
        var pointer = (Dictionary<string, int>)ToolReply.Field(ToolReply.Field(import, "seeds")!, "pointer")!;
        Assert.Equal((3, 3), (pointer["created"], pointer["failed"]));
        Assert.Equal(await stated.FunctionEntriesAsync(), made);
    }

    [Fact]
    public async Task Each_function_a_table_made_is_a_journal_line_that_a_replay_makes_again_without_the_table()
    {
        await using var bench = Sh2();
        await bench.OpenAsync();
        await PointedAsync(bench, TableAt, 6);

        Assert.Equal(
            Handlers.Select(entry => ("define_function", entry.TrimStart('0'))),
            (await bench.EditLinesAsync()).Select(line => (line.Kind!, line.Address!)));
        Assert.Equal((0, 3, 3), Counts(await PointedAsync(bench, TableAt, 6)));
        Assert.Equal(3, (await bench.EditLinesAsync()).Count);

        await bench.RebuildAsync();
        Assert.DoesNotContain(Handlers[0], await bench.FunctionEntriesAsync());
        await bench.ReplayAsync();

        Assert.Superset(Handlers.ToHashSet(), (await bench.FunctionEntriesAsync()).ToHashSet());
    }

    // A line the journal refuses does not keep the next function from its try, and the reply names every function a
    // replay would not put back.
    [Fact]
    public async Task A_journal_that_refuses_the_lines_leaves_each_function_named_in_the_notice()
    {
        await using var bench = Sh2();
        await bench.OpenAsync();
        var file = new FileInfo(bench.Journal.PathFor(bench.Sha)) { IsReadOnly = true };
        object reply;
        try
        {
            reply = await PointedAsync(bench, TableAt, 6);
        }
        finally
        {
            file.IsReadOnly = false;
        }

        Assert.Equal((3, 0, 3), Counts(reply));
        var notice = (string)ToolReply.Field(reply, "notice")!;
        Assert.All(Handlers, entry => Assert.Contains(entry, notice, StringComparison.Ordinal));
        Assert.Empty(await bench.EditLinesAsync());
        Assert.Superset(Handlers.ToHashSet(), (await bench.FunctionEntriesAsync()).ToHashSet());
    }

    [Fact]
    public async Task A_table_longer_than_a_reply_lists_is_counted_whole_and_says_how_many_rows_there_are()
    {
        await using var bench = Sh2();
        await bench.OpenAsync();

        // From the table on to the end of the image and past it: the three handlers, unused slots, the image's last word
        // read as a pointer to no memory, and slots no bytes hold.
        var reply = await PointedAsync(bench, TableAt, 300);

        Assert.Equal((3, 0, 297), Counts(reply));
        Assert.Equal(AnnotationTools.MostPointerRows, Pointers(reply).Count);
        Assert.Equal(300, ToolReply.Field(reply, "pointers_total"));
        var reasons = Pointers(reply).Select(row => (string?)ToolReply.Field(row, "reason")).Distinct().ToList();
        Assert.Equal([null, "null_pointer", "not_in_memory", "no_bytes"], reasons);
    }

    [Fact]
    public async Task A_table_on_a_program_opened_read_only_is_refused_and_makes_nothing()
    {
        await using var bench = Sh2();
        await bench.OpenAsync(writable: false);

        var refused = await Assert.ThrowsAsync<McpException>(() => PointedAsync(bench, TableAt, 6));

        Assert.Contains("writable", refused.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(Handlers[0], await bench.FunctionEntriesAsync());
        await Assert.ThrowsAsync<McpException>(() => PointedAsync(bench, TableAt, 0));
        await Assert.ThrowsAsync<McpException>(() => PointedAsync(bench, TableAt, 4097));
    }

    private static async Task<(string Mnemonic, int Length)> InstructionAsync(PlacedBench bench, string address)
    {
        var detail = await bench.WithClientAsync(c => c.GetInstructionDetailAsync(address, Ct));
        return (detail.Mnemonic, detail.Length);
    }

    // The entry of a Thumb function is even, so a line holding only the entry made ARM code of it on a wiped store.
    [Fact]
    public async Task A_pointer_with_the_low_bit_set_makes_a_thumb_function_and_a_replay_makes_it_thumb_again()
    {
        await using var bench = Arm();
        await bench.OpenAsync();

        var reply = await PointedAsync(bench, "0x40", 3);

        Assert.Equal((2, 0, 1), Counts(reply));
        Assert.Equal(
            [("00000040", "00000060"), ("00000044", null), ("00000048", "00000070")],
            Pointers(reply).Select(row => ((string?)ToolReply.Field(row, "pointer"), (string?)ToolReply.Field(row, "target"))));
        Assert.Equal(("movs", 2), await InstructionAsync(bench, "00000060"));
        Assert.Equal(("bx", 4), await InstructionAsync(bench, "00000070"));
        Assert.Equal(
            [("60", true), ("70", false)],
            (await bench.EditLinesAsync()).Select(line => (line.Address!, line.Flag("instruction_set_bit"))));

        await bench.RebuildAsync();
        Assert.DoesNotContain("00000060", await bench.FunctionEntriesAsync());
        await bench.ReplayAsync();

        Assert.Superset(new HashSet<string> { "00000060", "00000070" }, (await bench.FunctionEntriesAsync()).ToHashSet());
        Assert.Equal(("movs", 2), await InstructionAsync(bench, "00000060"));
        Assert.Equal(("bx", 4), await InstructionAsync(bench, "00000070"));
    }

    [Fact]
    public async Task Define_function_at_an_odd_address_makes_the_thumb_function_at_the_even_one_and_journals_the_bit()
    {
        await using var bench = Arm();
        await bench.OpenAsync();

        var reply = await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, "0x69", ct: Ct);

        Assert.Equal((true, "00000068"), (ToolReply.Field(reply, "defined"), ToolReply.Field(reply, "entry")));
        Assert.Equal(("movs", 2), await InstructionAsync(bench, "00000068"));
        var line = Assert.Single(await bench.EditLinesAsync());
        Assert.Equal(("68", true), (line.Address, line.Flag("instruction_set_bit")));

        await bench.RebuildAsync();
        await bench.ReplayAsync();

        Assert.Equal(("movs", 2), await InstructionAsync(bench, "00000068"));
    }

    // Nothing in the stub's line says how the code it jumps to was decoded. The target lies above the stub, so on a rebuilt
    // store a replay makes it first, by its own line alone, where ARM code would stand without the bit.
    [Fact]
    public async Task A_stubs_target_in_the_low_bits_instruction_set_comes_back_in_it()
    {
        await using var bench = Arm();
        await bench.OpenAsync();

        var reply = await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, "0x51", ct: Ct);

        Assert.Equal("00000050", ToolReply.Field(reply, "entry"));
        Assert.Equal("00000068", ToolReply.Field(Assert.Single((IEnumerable<object>?)ToolReply.Field(reply, "also_made") ?? []), "entry"));
        Assert.Equal(
            [("50", true, null), ("68", true, "50")],
            (await bench.EditLinesAsync()).Select(line => (line.Address!, line.Flag("instruction_set_bit"), line.Detail("made_with_stub"))));

        await bench.RebuildAsync();
        Assert.DoesNotContain("00000068", await bench.FunctionEntriesAsync());
        await bench.ReplayAsync();

        Assert.Superset(new HashSet<string> { "00000050", "00000068" }, (await bench.FunctionEntriesAsync()).ToHashSet());
        Assert.Equal(("movs", 2), await InstructionAsync(bench, "00000068"));
        Assert.Equal(("b", 2), await InstructionAsync(bench, "00000050"));
    }

    // Past ARM's eight vectors, a stub in each set of code in the other: at 0x40 in Thumb, over an ARM jump at 0x44, of the ARM
    // code at 0x70, and at 0x50 in ARM, through a constant, of the Thumb code at 0x68.
    private static PlacedBench ArmWithStubsOfTheOtherSet()
    {
        var image = new byte[0x80];
        image.AsSpan().Fill(0xFF);
        for (var vector = 0; vector < 0x20; vector += 4)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(vector), 0xE12FFF1E); // bx lr
        }
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(0x40), 0x46C04778);   // bx pc; nop, in Thumb
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(0x44), 0xEA000009);   // b 0x70
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(0x50), 0xE59FC000);   // ldr r12,[0x58]
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(0x54), 0xE12FFF1C);   // bx r12
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(0x58), 0x00000069);
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(0x68), 0x47702004);   // movs r0,#4; bx lr, in Thumb
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(0x70), 0xE3A00005);   // mov r0,#5
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(0x74), 0xE12FFF1E);   // bx lr
        return new PlacedBench(image, "ARM:LE:32:v7", "0x0");
    }

    // The stub's own bit on the line of what was made with it made no ARM function again, refused as other_instruction_set, and
    // of Thumb code made ARM code with no word: a line says how its own function was decoded, whatever the stub's says.
    [Theory]
    [InlineData("0x41", "40 thumb, 44 arm with 40, 70 arm with 40")]
    [InlineData("0x50", "50 arm, 68 thumb with 50")]
    public async Task A_stub_and_its_target_in_different_instruction_sets_come_back_each_in_its_own(string stub, string journaled)
    {
        await using var bench = ArmWithStubsOfTheOtherSet();
        // Ghidra takes code for a stub only where its target is decoded: a seed decodes the ARM jump, and a script the Thumb code.
        await bench.OpenAsync(seeds: "0x44\tcode\n");
        await DecodeThumbAsync(bench, 0x68);
        var stood = await bench.FunctionEntriesAsync();

        await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, stub, ct: Ct);

        Assert.Equal(
            journaled,
            string.Join(", ", (await bench.EditLinesAsync()).Select(line =>
                $"{line.Address} {(line.Flag("instruction_set_bit") ? "thumb" : "arm")}{(line.Detail("made_with_stub") is { } with ? $" with {with}" : "")}")));
        var made = (await bench.FunctionEntriesAsync()).Except(stood).ToList();
        var live = await FunctionsAsync(bench, made);

        await bench.RebuildAsync();
        var dry = await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun: true, ct: Ct);
        var wet = await bench.ReplayAsync();

        var applied = $"applied define_function {made.Count}";
        Assert.Equal((applied, applied), (ToolReply.Replayed(dry), ToolReply.Replayed(wet)));
        Assert.Equal(live, await FunctionsAsync(bench, made));
    }

    // The way past other_instruction_set is to clear the code and decode it again, and the clear's line took code. So a replay took
    // the function's code for the clear's own past, with no row, on the program that had lost nothing. With a type line in the journal
    // the clear is a step, which reads as done: the replay goes on from the first line the program lacks. On a store built again the
    // seed's code refuses the function until the clear has taken it, and a pass made the function only after one that had (D287).
    [Theory]
    [InlineData(false, false, "existing define_function 1, set_type 1")]
    [InlineData(true, false, "applied comment 1; existing define_function 1, define_struct 1, set_type 1")]
    [InlineData(false, true, "applied define_function 1, set_type 1")]
    [InlineData(true, true, "applied comment 1, define_function 1, define_struct 1, set_type 1")]
    public async Task Code_cleared_and_decoded_again_under_the_other_set_stays_as_it_was_made(bool typeLineAndALoss, bool rebuilt, string expected)
    {
        await using var bench = Arm();
        await bench.OpenAsync(seeds: "0x60\tcode\n");
        Assert.Equal(4, (await InstructionAsync(bench, "00000060")).Length);
        await AnnotationTools.ClearData(bench.Sessions, bench.Journal, bench.ProgramId, "0x60", includeInstructions: true, ct: Ct);
        await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, "0x61", ct: Ct);
        Assert.Equal(("movs", 2), await InstructionAsync(bench, "00000060"));
        if (typeLineAndALoss)
        {
            await StructBench.DefineAsync(bench, "Rec", [new(0, "int", "a")]);
            await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
            await AnnotationTools.Comment(bench.Sessions, bench.Journal, bench.ProgramId, "0x70", "lost", ct: Ct);
            await bench.Sessions.CloseAsync(bench.ProgramId, force: true, Ct);
            await bench.OpenAsync();
        }
        if (rebuilt)
        {
            await bench.RebuildAsync();
            Assert.Equal(4, (await InstructionAsync(bench, "00000060")).Length);
        }

        var dry = await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun: true, ct: Ct);
        var wet = await bench.ReplayAsync();

        Assert.Equal((expected, expected), (ToolReply.Replayed(dry), ToolReply.Replayed(wet)));
        Assert.Equal(("movs", 2), await InstructionAsync(bench, "00000060"));
    }

    // A seed decodes the code again at the import and the replay makes the function of it first, so its clear finds a later line's
    // code, with a type line in the journal at the step's own turn.
    [Theory]
    [InlineData(false, "applied define_function 1; existing set_type 1")]
    [InlineData(true, "applied define_function 1, define_struct 1; existing set_type 1")]
    public async Task Code_cleared_and_decoded_again_comes_back_whole_on_a_rebuilt_store(bool typeLine, string expected)
    {
        await using var bench = Sh2();
        await bench.OpenAsync(seeds: "0x2070\tcode\n");
        await AnnotationTools.ClearData(bench.Sessions, bench.Journal, bench.ProgramId, "0x2070", includeInstructions: true, ct: Ct);
        await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, "0x2070", ct: Ct);
        if (typeLine)
        {
            await StructBench.DefineAsync(bench, "Rec", [new(0, "int", "a")]);
        }

        await bench.RebuildAsync();
        var dry = await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun: true, ct: Ct);
        var wet = await bench.ReplayAsync();

        Assert.Equal((expected, expected), (ToolReply.Replayed(dry), ToolReply.Replayed(wet)));
        Assert.Equal(("mov", 2), await InstructionAsync(bench, "00002070"));
    }

    // An instruction of four bytes cleared and a function defined at its second half, which the first would not let in: on a project built
    // again, where the four stand decoded, the function waits for the clear.
    [Fact]
    public async Task A_function_inside_an_instruction_that_a_clear_took_is_made_behind_the_clear()
    {
        var image = new byte[0x80];
        image.AsSpan().Fill(0xFF);
        BinaryPrimitives.WriteUInt32LittleEndian(image, 0xE12FFF1E);                 // bx lr
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(0x60), 0x0004F8D1);    // ldr.w r0,[r1,#4], in Thumb, whose second half is movs r4,r0
        BinaryPrimitives.WriteUInt16LittleEndian(image.AsSpan(0x64), 0x4770);        // bx lr
        await using var bench = new PlacedBench(image, "ARM:LE:32:v7", "0x0");
        await bench.OpenAsync();
        await DecodeThumbAsync(bench, 0x60);
        await AnnotationTools.ClearData(bench.Sessions, bench.Journal, bench.ProgramId, "0x60", includeInstructions: true, ct: Ct);
        Assert.Equal(true, ToolReply.Field(await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, "0x63", ct: Ct), "defined"));
        var live = await FunctionsAsync(bench, ["00000062"]);

        await bench.RebuildAsync();
        await DecodeThumbAsync(bench, 0x60);
        var wet = await bench.ReplayAsync();

        Assert.Equal("applied define_function 1, set_type 1", ToolReply.Replayed(wet));
        Assert.Equal(live, await FunctionsAsync(bench, ["00000062"]));
    }

    private static async Task<List<string>> FunctionsAsync(PlacedBench bench, IReadOnlyList<string> entries)
    {
        var functions = await bench.WithClientAsync(c => c.ListFunctionsAsync(false, Ct));
        var told = new List<string>();
        foreach (var entry in entries)
        {
            told.Add($"{functions.Single(f => f.EntryPoint == entry).Name}: {await InstructionAsync(bench, entry)}");
        }
        return told;
    }

    // Through the client, so that the journal has no line of the script.
    private static async Task DecodeThumbAsync(PlacedBench bench, int at)
    {
        var path = Path.Combine(Directory.CreateTempSubdirectory("ghs_decode_thumb_").FullName, "DecodeThumb.java");
        await File.WriteAllTextAsync(path, $$"""
            import ghidra.app.script.GhidraScript;
            import ghidra.app.util.PseudoDisassembler;

            public class DecodeThumb extends GhidraScript {
                @Override protected void run() throws Exception {
                    PseudoDisassembler.setTargetContextForDisassembly(currentProgram, toAddr({{at | 1}}));
                    disassemble(toAddr({{at}}));
                }
            }
            """, Ct);
        await bench.WithClientAsync(c => c.RunScriptAsync(path, ct: Ct));
    }

    // Code is not decoded twice, so a function made there would be of the other instruction set than the address asked for.
    [Fact]
    public async Task Define_function_at_an_odd_address_over_arm_code_is_refused_and_the_code_stays()
    {
        await using var bench = Arm();
        await bench.OpenAsync(seeds: "0x78\tcode\n");
        Assert.Equal(("bx", 4), await InstructionAsync(bench, "00000078"));

        var reply = await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, "0x79", ct: Ct);

        Assert.Equal((false, "other_instruction_set"), (ToolReply.Field(reply, "defined"), ToolReply.Field(reply, "refusal")));
        Assert.Equal(("bx", 4), await InstructionAsync(bench, "00000078"));
        Assert.Empty(await bench.EditLinesAsync());

        // A pointer naming it so goes by the import's rule: the function is made of the code that stands, and its line
        // does not say Thumb, so a replay does not ask for what would be refused.
        var pointed = await PointedAsync(bench, "0x4c", 1);
        Assert.Equal((1, 0, 0), Counts(pointed));
        Assert.Equal(("bx", 4), await InstructionAsync(bench, "00000078"));
        var line = Assert.Single(await bench.EditLinesAsync());
        Assert.Equal(("78", false), (line.Address, line.Flag("instruction_set_bit")));
    }
}

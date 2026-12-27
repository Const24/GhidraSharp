using System.Text.Json;
using System.Text.RegularExpressions;
using Const24.GhidraSharp.Mcp;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Tests.Correctness;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>What an import is told beyond where the image runs, on an image whose every answer is known.</summary>
[Trait("Category", "Integration")]
public sealed class ImportPlanIntegrationTests : IEngineGated
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed class Bench : IAsyncDisposable
    {
        private readonly string _work = Directory.CreateTempSubdirectory("ghs_plan_").FullName;
        private readonly GhidraServerOptions _options = TestEngine.Real();
        private readonly PersistStore _store;
        private readonly string _image;

        public Bench(byte[]? image = null)
        {
            _store = new PersistStore(Path.Combine(_work, "store"));
            _image = Path.Combine(_work, "image.bin");
            File.WriteAllBytes(_image, image ?? Sh2Image.Build());
            Sha = PersistStore.Sha256OfFile(_image);
            Journal = new MarkupJournal(Path.Combine(_work, "journal"));
            Directory.CreateDirectory(Path.Combine(_work, "journal"));
            Sessions = NewSessions();
        }

        public MarkupJournal Journal { get; }

        public SessionManager Sessions { get; private set; }

        public string Sha { get; }

        public string ProgramId { get; private set; } = "";

        private SessionManager NewSessions() => ToolBench.NewSessions(_options, _store, Journal);

        public async Task<object> OpenAsync(
            IReadOnlyList<MemoryPlanEntry>? plan = null,
            IReadOnlyDictionary<string, bool>? analyzers = null,
            string? seedFile = null,
            bool statePlacement = true,
            (string Language, string Base)? placement = null)
        {
            var (language, imageBase) = placement ?? (Sh2Image.Language, Sh2Image.Base);
            var opened = await ProgramTools.OpenProgram(
                Sessions,
                Journal,
                _image,
                writable: true,
                statePlacement ? language : null,
                statePlacement ? imageBase : null,
                statePlacement ? imageBase : null,
                plan,
                analyzers,
                seedFile,
                ct: Ct);
            ProgramId = (string)ToolReply.Field(opened, "program_id")!;
            return opened;
        }

        // Another binary in the same store, placed by what the call names and nothing else.
        public async Task<object> OpenOtherAsync(
            byte[] image, string? placementFrom, string? language = null, IReadOnlyList<MemoryPlanEntry>? plan = null, string? imageBase = null)
        {
            var path = Path.Combine(_work, "other.bin");
            File.WriteAllBytes(path, image);
            var opened = await ProgramTools.OpenProgram(
                Sessions, Journal, path, languageId: language, baseAddress: imageBase, memoryPlan: plan, placementFrom: placementFrom, ct: Ct);
            ProgramId = (string)ToolReply.Field(opened, "program_id")!;
            return opened;
        }

        public string WriteSeeds(string text, string? path = null)
        {
            path ??= Journal.SeedFilePathFor(Sha);
            File.WriteAllText(path, text);
            return path;
        }

        public string NamedSeedFile(string text) => WriteSeeds(text, Path.Combine(_work, "named.seeds.tsv"));

        public string ImportMarkerPath => Path.Combine(_store.DirectoryFor(Sha), ".import");

        public string ImportMarkerText() => File.ReadAllText(ImportMarkerPath);

        public async Task CloseAsync()
        {
            await Sessions.DisposeAsync();
            Sessions = NewSessions();
        }

        public async Task WipeStoreAsync()
        {
            await CloseAsync();
            Directory.Delete(_store.DirectoryFor(Sha), recursive: true);
        }

        public async Task<T> WithClientAsync<T>(Func<GhidraClient, Task<T>> read)
        {
            using var lease = await Sessions.LeaseAsync(ProgramId, Ct);
            return await read(lease.Session.Client);
        }

        public Task<IReadOnlyList<string>> FunctionEntriesAsync() =>
            WithClientAsync<IReadOnlyList<string>>(async client =>
                [.. (await client.ListFunctionsAsync(false, Ct)).Select(f => f.EntryPoint).Order(StringComparer.Ordinal)]);

        public Task<IReadOnlyList<GhidraMemoryBlock>> BlocksAsync() => WithClientAsync(client => client.ListMemoryBlocksAsync(Ct));

        public async ValueTask DisposeAsync()
        {
            await Sessions.DisposeAsync();
            try
            {
                Directory.Delete(_work, recursive: true);
            }
            catch (IOException)
            {
                // A JVM on its way out can hold a lock file for a moment, and a temp folder can wait.
            }
        }
    }

    private static object Import(object opened) => ToolReply.Field(opened, "import")!;

    private static MemoryPlanEntry Range(string name, string start, string size, string permissions, string? fileOffset = null) =>
        new(name, start, size, permissions, fileOffset);

    private static string Rendered(object value) => JsonSerializer.Serialize(value);

    [Fact]
    public async Task A_range_on_the_image_takes_its_permissions_there_and_nowhere_else()
    {
        await using var bench = new Bench();

        await bench.OpenAsync([Range("code", "0x2000", "0x50", "rx")]);

        var blocks = await bench.BlocksAsync();
        var code = Assert.Single(blocks, b => b.Name == "code");
        Assert.Equal(("00002000", 0x50UL), (code.Start, code.Size));
        Assert.Equal((true, false, true), (code.Read, code.Write, code.Execute));
        var rest = Assert.Single(blocks, b => b.Start == "00002050");
        Assert.True(rest.Write, "the rest of the image keeps what it had");

        // No byte of the file is left outside a block: the range cut the loader's one in two, and verify_image reads the
        // whole file back where the import put it (D238).
        Assert.Equal((ulong)Sh2Image.Build().Length, code.Size + rest.Size);
        var verified = await ProgramTools.VerifyImage(bench.Sessions, bench.ProgramId, Ct);
        Assert.Equal("matched", ToolReply.Field(verified, "verdict"));
        Assert.Equal(Sh2Image.Build().Length, (long)ToolReply.Field(ToolReply.Field(verified, "bytes")!, "mapped_bytes")!);
    }

    [Fact]
    public async Task Read_only_code_lets_the_decompiler_read_a_literal_pool_as_a_constant()
    {
        // mov.l @(pool,pc),r0; mov.l @r0,r0; rts; nop; pool: the word's address. On a writable block the pool word
        // could change, so a read of the global stays a dereference of it.
        byte[] readsThroughItsPool = [0xD0, 0x01, 0x60, 0x02, 0x00, 0x0B, 0x00, 0x09, 0x00, 0x00, 0x20, 0x50, .. new byte[0x44], 0xCA, 0xFE, 0xBA, 0xBE];

        await using var writable = new Bench(readsThroughItsPool);
        await writable.OpenAsync();
        var asLoaded = await writable.WithClientAsync(c => c.DecompileAtAsync(Sh2Image.Entry, ct: Ct));

        await using var readOnly = new Bench(readsThroughItsPool);
        await readOnly.OpenAsync([Range("code", "0x2000", "0x54", "rx")]);
        var claimed = await readOnly.WithClientAsync(c => c.DecompileAtAsync(Sh2Image.Entry, ct: Ct));

        Assert.Contains("DAT_00002008", asLoaded.CCode, StringComparison.Ordinal);
        Assert.DoesNotContain("DAT_00002008", claimed.CCode, StringComparison.Ordinal);
    }

    // Three routines on a register block at ffffe000, with their pools:
    //   2000  mov.l @(pool,pc),r1; mov.b @r1,r0; again: mov.b @r1,r2; cmp/eq r0,r2; bt again; rts; mov r2,r0
    //         waits until the register at ffffe004 reads another value than it first did.
    //   2020  mov.l @(pool,pc),r1; mov #0x5a,r0; again: mov.b r0,@r1; bra again; nop
    //         writes 0x5a to ffffe010 forever.
    //   2034  mov.l @(pool,pc),r1; mov.b @(4,r1),r0; mov #0,r0; mov.b r0,@(4,r1); rts; nop
    //         reads the register at ffffe018, uses the value nowhere, and clears it.
    private static readonly byte[] PollsARegister =
    [
        0xD1, 0x03, 0x60, 0x10, 0x62, 0x10, 0x32, 0x00, 0x89, 0xFC, 0x00, 0x0B, 0x60, 0x23, 0x00, 0x09,
        0xFF, 0xFF, 0xE0, 0x04, .. new byte[0x0C],
        0xD1, 0x03, 0xE0, 0x5A, 0x21, 0x00, 0xAF, 0xFD, 0x00, 0x09, 0x00, 0x09, 0x00, 0x09, 0x00, 0x09,
        0xFF, 0xFF, 0xE0, 0x10,
        0xD1, 0x02, 0x84, 0x14, 0xE0, 0x00, 0x80, 0x14, 0x00, 0x0B, 0x00, 0x09,
        0xFF, 0xFF, 0xE0, 0x14,
    ];

    private const string Writer = "00002020";
    private const string Clearer = "00002034";

    private static async Task<(string Waiter, string Writer)> DecompiledOverRegistersAsync(Bench bench, bool? isVolatile)
    {
        await bench.OpenAsync([Range("code", "0x2000", "0x44", "rx"), Range("io", "0xffffe000", "0x100", "rw") with { Volatile = isVolatile }]);
        return await bench.WithClientAsync(async client =>
        {
            await client.DefineFunctionAsync(Writer, ct: Ct);
            return ((await client.DecompileAtAsync(Sh2Image.Entry, ct: Ct)).CCode, (await client.DecompileAtAsync(Writer, ct: Ct)).CCode);
        });
    }

    [Fact]
    public async Task A_volatile_range_keeps_a_loop_that_waits_on_a_register_and_a_write_no_return_follows()
    {
        const string LoopWithNothingInIt = "Do nothing block with infinite loop";

        // The control: with the registers an ordinary block, two reads of one address are one value, so the wait never
        // ends, and nothing reads what a function that never returns wrote.
        await using var plain = new Bench(PollsARegister);
        var folded = await DecompiledOverRegistersAsync(plain, isVolatile: null);
        Assert.Contains(LoopWithNothingInIt, folded.Waiter, StringComparison.Ordinal);
        Assert.DoesNotContain("return", folded.Waiter, StringComparison.Ordinal);
        Assert.DoesNotContain("0x5a", folded.Writer, StringComparison.Ordinal);

        await using var marked = new Bench(PollsARegister);
        var kept = await DecompiledOverRegistersAsync(marked, isVolatile: true);
        Assert.DoesNotContain(LoopWithNothingInIt, kept.Waiter, StringComparison.Ordinal);
        Assert.Equal(2, Regex.Count(kept.Waiter, @"= \w*ffffe004;"));
        Assert.Contains("return", kept.Waiter, StringComparison.Ordinal);
        Assert.Matches(@"\w*ffffe010 = 0x5a;", kept.Writer);
    }

    // What the mark does not hold: a read whose value no code uses, at an offset from the address the code loads, is gone
    // from the C with no warning, and there the register looks as if it were only cleared (D263).
    [Fact]
    public async Task An_unused_read_of_a_volatile_register_is_absent_from_the_C_and_stands_in_the_listing()
    {
        await using var bench = new Bench(PollsARegister);
        await bench.OpenAsync([Range("code", "0x2000", "0x44", "rx"), Range("io", "0xffffe000", "0x100", "rw") with { Volatile = true }]);
        await bench.WithClientAsync(client => client.DefineFunctionAsync(Clearer, ct: Ct));

        var listing = await bench.WithClientAsync(client => client.ReadListingAsync(Clearer, 4, Ct));
        var decompiled = (await bench.WithClientAsync(client => client.DecompileAtAsync(Clearer, ct: Ct))).CCode;

        Assert.Equal(["mov.b @(0x4,r1),r0", "mov.b r0,@(0x4,r1)"], listing.Instructions.Where(i => i.Mnemonic == "mov.b").Select(i => i.Representation));
        Assert.Matches(@"\w*ffffe018 = 0;", decompiled);
        Assert.Equal(1, Regex.Count(decompiled, "ffffe018"));
        Assert.DoesNotContain("WARNING", decompiled, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_memory_map_says_which_block_a_plan_marked_volatile()
    {
        await using var bench = new Bench(PollsARegister);
        await bench.OpenAsync([Range("code", "0x2000", "0x44", "rx"), Range("io", "0xffffe000", "0x100", "rw") with { Volatile = true }]);

        var map = (System.Collections.IEnumerable)await ProgramTools.MemoryMap(bench.Sessions, bench.ProgramId, Ct);

        Assert.Equal(
            [("code", false), ("io", true)],
            map.Cast<object>().Select(b => ((string)ToolReply.Field(b, "name")!, (bool)ToolReply.Field(b, "volatile")!)));
    }

    [Fact]
    public async Task A_plan_differing_only_in_volatile_opens_another_import_and_stating_it_again_reopens_it()
    {
        await using var bench = new Bench(PollsARegister);
        MemoryPlanEntry[] plain = [Range("code", "0x2000", "0x44", "rx"), Range("io", "0xffffe000", "0x100", "rw")];
        MemoryPlanEntry[] marked = [plain[0], plain[1] with { Volatile = true }];
        await bench.OpenAsync(plain);
        var first = bench.ProgramId;

        var opened = await bench.OpenAsync(marked);
        var second = bench.ProgramId;
        Assert.StartsWith(first + "-", second, StringComparison.Ordinal);
        Assert.Contains("\"volatile\":true", Rendered(ToolReply.Field(opened, "memory_plan")!), StringComparison.Ordinal);

        await bench.CloseAsync();
        await bench.OpenAsync(marked);
        Assert.Equal(second, bench.ProgramId);
        // false is what leaving it out says, so it is the first import and no third.
        await bench.OpenAsync([plain[0], plain[1] with { Volatile = false }]);
        Assert.Equal(first, bench.ProgramId);
    }

    // A processor whose definition places blocks of its own: flash at 80000000, RAM at 70000000, a timer's registers
    // at f0000000 with a label on each. The image is `ret` in every word.
    private const string PlacesBlocks = "tricore:LE:32:tc29x";

    private static byte[] ReturnsEverywhere()
    {
        var image = new byte[0x40];
        for (var at = 0; at < image.Length; at += 2)
        {
            image[at + 1] = 0x90;
        }
        return image;
    }

    private static Dictionary<string, string> ProcessorBlocks(IReadOnlyList<GhidraMemoryBlock> blocks) =>
        blocks.Where(b => !b.FileBacked).ToDictionary(b => b.Name, b => b.Start);

    [Fact]
    public async Task A_raw_image_at_a_stated_base_leaves_the_processors_blocks_and_labels_where_the_processor_has_them()
    {
        await using var atZero = new Bench(ReturnsEverywhere());
        await atZero.OpenAsync(placement: (PlacesBlocks, "0x0"));
        var defined = ProcessorBlocks(await atZero.BlocksAsync());
        Assert.Equal(("f0000000", "70000000", "80000000"), (defined["STM0"], defined["CPU0_DSPR"], defined["PFLASH0"]));

        await using var based = new Bench(ReturnsEverywhere());
        var opened = await based.OpenAsync(placement: (PlacesBlocks, "0x80000000"));

        var blocks = await based.BlocksAsync();
        Assert.Equal("80000000", Assert.Single(blocks, b => b.FileBacked).Start);
        Assert.Equal("80000000", ToolReply.Field(opened, "base_address"));
        // The image lies where the processor has its flash, so that block is not made, and the import says so. Every
        // other block is where an import that moved nothing has it.
        var kept = ProcessorBlocks(blocks);
        Assert.Equal(defined.Where(b => b.Key != "PFLASH0").OrderBy(b => b.Key), kept.OrderBy(b => b.Key));
        Assert.Contains("PFLASH0 is not made", Rendered(ToolReply.Field(Import(opened), "warnings")!), StringComparison.Ordinal);
        var label = await based.WithClientAsync(c => c.ListSymbolsAsync(exactName: "STM0_CLC", ct: Ct));
        Assert.Equal("f0000000", Assert.Single(label).Address);
    }

    private const string MovesTheBaseAsAnOlderServerDid = """
        import ghidra.app.script.GhidraScript;

        public class MovesTheBase extends GhidraScript {
            @Override protected void run() throws Exception {
                currentProgram.setImageBase(toAddr(0x80000000L), true);
            }
        }
        """;

    [Fact]
    public async Task An_import_whose_base_moved_the_processors_blocks_is_refused_and_the_refusal_names_the_way_out()
    {
        await using var bench = new Bench(ReturnsEverywhere());
        await bench.OpenAsync(placement: (PlacesBlocks, "0x0"));
        // What a server before this one did to a raw image with a base: the loader's layout, moved as a whole.
        var script = Path.Combine(Directory.CreateTempSubdirectory("ghs_moves_base_").FullName, "MovesTheBase.java");
        await File.WriteAllTextAsync(script, MovesTheBaseAsAnOlderServerDid, Ct);
        await bench.WithClientAsync(async client =>
        {
            await client.RunScriptAsync(script, ct: Ct);
            await client.SaveProgramAsync(Ct);
            return 0;
        });
        await bench.CloseAsync();

        var refused = await Assert.ThrowsAsync<McpException>(() => bench.OpenAsync(placement: (PlacesBlocks, "0x0")));

        var named = Regex.Match(refused.Message, @"(\w+) starts at ([0-9a-f]{8}) and the processor has it at ([0-9a-f]{8}), and \d+ more");
        Assert.True(named.Success, refused.Message);
        Assert.Equal(
            Convert.ToUInt32(named.Groups[3].Value, 16) + 0x80000000u, Convert.ToUInt32(named.Groups[2].Value, 16));
        Assert.Contains(Path.GetDirectoryName(bench.ImportMarkerPath)!, refused.Message, StringComparison.Ordinal);
        Assert.Contains("replay_markup", refused.Message, StringComparison.Ordinal);

        // The way out it names: with the folder gone the same placement imports afresh, under the key it had.
        var id = bench.ProgramId;
        await bench.WipeStoreAsync();
        await bench.OpenAsync(placement: (PlacesBlocks, "0x0"));
        Assert.Equal(id, bench.ProgramId);
        Assert.Equal("f0000000", ProcessorBlocks(await bench.BlocksAsync())["STM0"]);
    }

    // A processor whose definition places no blocks and names entry points: Cortex-M's vectors, Reset at 4 among them.
    // The image is Thumb's `bx lr` in every halfword.
    private const string NamesEntryPoints = "ARM:LE:32:Cortex";

    private const string FlashBase = "0x08000000";

    private static byte[] ThumbReturnsEverywhere()
    {
        var image = new byte[0x80];
        for (var at = 0; at < image.Length; at += 2)
        {
            (image[at], image[at + 1]) = (0x70, 0x47);
        }
        return image;
    }

    private static Task<IReadOnlyList<string>> EntryPointsAsync(Bench bench) =>
        bench.WithClientAsync<IReadOnlyList<string>>(async client =>
            [.. (await client.ListExportsAsync(Ct)).Select(e => e.Address).Order(StringComparer.Ordinal)]);

    // As Ghidra's own raw load at that base has them: the processor's addresses, where this image has no bytes.
    [Fact]
    public async Task A_raw_image_at_a_stated_base_leaves_the_processors_entry_points_where_the_processor_has_them()
    {
        await using var bench = new Bench(ThumbReturnsEverywhere());
        await bench.OpenAsync(placement: (NamesEntryPoints, FlashBase));

        var entries = await EntryPointsAsync(bench);

        // The stated entry is the image's first word, and no vector of the processor's is one base away.
        Assert.Contains("00000004", entries);
        Assert.DoesNotContain("08000004", entries);
    }

    [Fact]
    public async Task An_import_whose_base_moved_the_processors_entry_points_is_refused_and_the_refusal_names_the_way_out()
    {
        await using var bench = new Bench(ThumbReturnsEverywhere());
        await bench.OpenAsync(placement: (NamesEntryPoints, "0x0"));
        var script = Path.Combine(Directory.CreateTempSubdirectory("ghs_moves_base_").FullName, "MovesTheBase.java");
        await File.WriteAllTextAsync(script, MovesTheBaseAsAnOlderServerDid.Replace("0x80000000L", "0x08000000L", StringComparison.Ordinal), Ct);
        await bench.WithClientAsync(async client =>
        {
            await client.RunScriptAsync(script, ct: Ct);
            await client.SaveProgramAsync(Ct);
            return 0;
        });
        await bench.CloseAsync();

        var refused = await Assert.ThrowsAsync<McpException>(() => bench.OpenAsync(placement: (NamesEntryPoints, "0x0")));

        Assert.Contains("Reset is an entry point at 08000004 and the processor has it at 00000004", refused.Message, StringComparison.Ordinal);
        Assert.Contains(Path.GetDirectoryName(bench.ImportMarkerPath)!, refused.Message, StringComparison.Ordinal);
        Assert.Contains("replay_markup", refused.Message, StringComparison.Ordinal);

        var id = bench.ProgramId;
        await bench.WipeStoreAsync();
        await bench.OpenAsync(placement: (NamesEntryPoints, "0x0"));
        Assert.Equal(id, bench.ProgramId);
        Assert.Contains("00000004", await EntryPointsAsync(bench));
    }

    [Fact]
    public async Task An_unmapped_range_is_a_window_with_no_bytes_or_with_the_file_bytes_it_names()
    {
        await using var bench = new Bench();

        await bench.OpenAsync([
            Range("window", "0x80000", "0x1000", "rw"),
            Range("mirror", "0x90000", "0x10", "r", fileOffset: "0x20"),
        ]);

        var blocks = await bench.BlocksAsync();
        Assert.False(Assert.Single(blocks, b => b.Name == "window").Initialized);
        var mirrored = await bench.WithClientAsync(c => c.ReadBytesAsync("0x90000", 6, Ct));
        Assert.Equal(Sh2Image.Build().AsSpan(0x20, 6).ToArray(), mirrored);
    }

    // open_program takes the plan as fileOffset and a reply has one naming style (D55), so the three replies that give the
    // plan back are where the input's spelling would reach a caller: markup_history from the journal line, which keeps it.
    [Fact]
    public async Task A_memory_plan_given_back_in_a_reply_is_spelled_as_every_reply_is()
    {
        await using var bench = new Bench();
        var opened = await bench.OpenAsync([Range("mirror", "0x90000", "0x10", "r", fileOffset: "0x20")]);

        (string Tool, object Reply)[] replies =
        [
            ("open_program", opened),
            ("list_store", ProgramTools.ListStore(bench.Sessions)),
            ("markup_history", await AnnotationTools.MarkupHistory(bench.Sessions, bench.Journal, bench.ProgramId, ct: Ct)),
        ];

        var names = replies
            .SelectMany(r => FieldNames(JsonSerializer.SerializeToElement(r.Reply, McpJsonUtilities.DefaultOptions)).Select(name => (r.Tool, Name: name)))
            .ToList();
        string[] giveItBack = ["open_program", "list_store", "markup_history"];
        Assert.Equal(giveItBack, names.Where(n => n.Name == "file_offset").Select(n => n.Tool));
        Assert.DoesNotContain(names, n => !Regex.IsMatch(n.Name, "^[a-z0-9_]+$"));
    }

    private static IEnumerable<string> FieldNames(JsonElement value) =>
        value.ValueKind == JsonValueKind.Object ? value.EnumerateObject().SelectMany(field => FieldNames(field.Value).Prepend(field.Name))
        : value.ValueKind == JsonValueKind.Array ? value.EnumerateArray().SelectMany(FieldNames)
        : [];

    [Theory]
    [InlineData("0x2000", "0x50", "rx", "0x10", "file offset")]    // the image has offset 0 there
    [InlineData("0x20f0", "0x100", "rw", null, "partly mapped")]   // runs off the end of the image
    [InlineData("0x2000", "0x50", "", null, "permissions")]        // never defaulted
    [InlineData("0x2000", "0x50", "xr", null, "permissions")]      // in one spelling, or a plan could compare unequal to itself
    [InlineData("0xffffffff", "0x10", "rw", null, "past the end")]
    public async Task A_range_that_fits_nothing_refuses_the_import_and_leaves_room_for_the_corrected_one(
        string start, string size, string permissions, string? fileOffset, string says)
    {
        await using var bench = new Bench();

        var refused = await Assert.ThrowsAsync<McpException>(() => bench.OpenAsync([Range("wrong", start, size, permissions, fileOffset)]));
        Assert.Contains(says, refused.Message, StringComparison.Ordinal);

        await bench.OpenAsync([Range("code", "0x2000", "0x50", "rx")]);
        Assert.Single(await bench.BlocksAsync(), b => b.Name == "code");
    }

    [Fact]
    public async Task Two_ranges_stating_one_place_refuse_the_import()
    {
        await using var bench = new Bench();

        var refused = await Assert.ThrowsAsync<McpException>(
            () => bench.OpenAsync([Range("one", "0x2000", "0x50", "rx"), Range("two", "0x2040", "0x20", "r")]));

        Assert.Contains("overlaps 'one'", refused.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_range_reaching_the_last_address_is_warned_about_and_one_ending_short_of_it_is_not()
    {
        await using var last = new Bench();
        var warned = Import(await last.OpenAsync([Range("window", "0xfffff000", "0x1000", "rw")]));
        Assert.Contains("last address", Rendered(ToolReply.Field(warned, "warnings")!), StringComparison.Ordinal);

        await using var shorter = new Bench();
        var quiet = Import(await shorter.OpenAsync([Range("window", "0xfffff000", "0xff0", "rw")]));
        Assert.Null(ToolReply.Field(quiet, "warnings"));
    }

    [Fact]
    public async Task A_reopen_stating_another_plan_opens_another_import_and_the_same_plan_in_another_spelling_does_not()
    {
        await using var bench = new Bench();
        await bench.OpenAsync([Range("code", "0x2000", "0x50", "rx")]);
        var first = bench.ProgramId;

        await bench.OpenAsync([Range("code", "0x2000", "0x50", "r")]);
        var secondImport = bench.ProgramId;
        Assert.StartsWith(first + "-", secondImport, StringComparison.Ordinal);

        // Each found again by what it was placed with, whatever the spelling.
        await bench.OpenAsync([Range(" code", "2000", "50", "rx")]);
        Assert.Equal(first, bench.ProgramId);
        await bench.OpenAsync([Range(" code", "2000", "50", "r")]);
        Assert.Equal(secondImport, bench.ProgramId);
        await bench.OpenAsync();
        Assert.Equal(first, bench.ProgramId);
    }

    // A plan of several ranges is the hardware's, and every image of that hardware used to need it stated again in full.
    [Fact]
    public async Task Another_image_takes_the_language_base_and_plan_of_an_import_named_by_its_id()
    {
        await using var bench = new Bench();
        MemoryPlanEntry[] plan = [Range("code", "0x2000", "0x50", "rx"), Range("io", "0xffff8000", "0x100", "rw")];
        await bench.OpenAsync(plan);
        var first = bench.ProgramId;
        var sibling = Sh2Image.Build();
        sibling[^1] ^= 0xFF;

        var opened = await bench.OpenOtherAsync(sibling, placementFrom: first);

        var second = bench.ProgramId;
        Assert.NotEqual(first, second);
        Assert.Equal(Sh2Image.Language, ToolReply.Field(opened, "language"));
        // The plan as the store keeps it, which is where it was taken from: one spelling for a plan however it was stated.
        var kept = MemoryPlanEntry.ParseCanonical(MemoryPlanEntry.Canonical(plan));
        Assert.Equal(Rendered(MemoryPlanEntry.Reply(kept)!), Rendered(ToolReply.Field(opened, "memory_plan")!));
        var blocks = await bench.BlocksAsync();
        var code = Assert.Single(blocks, b => b.Name == "code");
        Assert.Equal(("00002000", 0x50UL, false), (code.Start, code.Size, code.Write));
        Assert.False(Assert.Single(blocks, b => b.Name == "io").Initialized);
        // The base is the one value a sibling may not share, and the reply said only what it came to (D177).
        var taken = ToolReply.Field(opened, "placement_taken")!;
        Assert.Equal(first, ToolReply.Field(taken, "from"));
        Assert.Equal(["languageId", "baseAddress", "memoryPlan"], (string[])ToolReply.Field(taken, "parameters")!);
        Assert.StartsWith("base_address was taken from an import of another image", (string)ToolReply.Field(taken, "note")!, StringComparison.Ordinal);

        // The values taken are the import's identity, so stating them by hand opens it and no third import.
        var byHand = await bench.OpenOtherAsync(sibling, placementFrom: null, Sh2Image.Language, plan, Sh2Image.Base);
        Assert.Equal(second, ToolReply.Field(byHand, "program_id"));
        Assert.Null(ToolReply.Field(byHand, "placement_taken"));
    }

    [Fact]
    public async Task What_a_call_states_wins_over_the_placement_it_takes_and_an_empty_plan_takes_none()
    {
        await using var bench = new Bench();
        await bench.OpenAsync([Range("code", "0x2000", "0x50", "rx")]);
        var first = bench.ProgramId;
        var sibling = Sh2Image.Build();
        sibling[^1] ^= 0xFF;

        var opened = await bench.OpenOtherAsync(sibling, placementFrom: first, Sh2Image.Sh2A, plan: []);

        Assert.Equal(Sh2Image.Sh2A, ToolReply.Field(opened, "language"));
        Assert.Null(ToolReply.Field(opened, "memory_plan"));
        Assert.DoesNotContain(await bench.BlocksAsync(), b => b.Name == "code");
        Assert.Contains(await bench.BlocksAsync(), b => b.Start == "00002000");
        Assert.Equal(["baseAddress"], (string[])ToolReply.Field(ToolReply.Field(opened, "placement_taken")!, "parameters")!);

        // Another import of the same image takes its own base, which needs no word.
        var again = await bench.OpenOtherAsync(Sh2Image.Build(), placementFrom: first, plan: []);
        var taken = ToolReply.Field(again, "placement_taken")!;
        Assert.Equal(["languageId", "baseAddress"], (string[])ToolReply.Field(taken, "parameters")!);
        Assert.Null(ToolReply.Field(taken, "note"));
    }

    [Fact]
    public async Task A_placement_is_not_taken_from_an_id_that_names_nothing_or_an_import_that_stated_none()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();

        var unknown = await Assert.ThrowsAsync<McpException>(() => bench.OpenOtherAsync(Sh2Image.Build(), placementFrom: "prog_0000000000000000"));
        Assert.Contains("list_store", unknown.Message, StringComparison.Ordinal);

        // A container states its own placement, and the import of one records none for another image to take.
        var container = (string)ToolReply.Field(await bench.OpenOtherAsync(PeImage.Build(), placementFrom: null), "program_id")!;
        var sibling = Sh2Image.Build();
        sibling[^1] ^= 0xFF;
        var nothing = await Assert.ThrowsAsync<McpException>(() => bench.OpenOtherAsync(sibling, placementFrom: container));
        Assert.Contains("nothing to take", nothing.Message, StringComparison.Ordinal);
        // Each of the four it would have taken, context among them (D243).
        Assert.Contains("stated no languageId, baseAddress, memoryPlan or context", nothing.Message, StringComparison.Ordinal);
    }

    // A plan taken is checked against the image that takes it, as one stated is: the range is named, and nothing is imported.
    [Fact]
    public async Task A_plan_taken_that_does_not_fit_the_image_taking_it_refuses_the_import_and_names_the_range()
    {
        await using var bench = new Bench();
        await bench.OpenAsync([Range("code", "0x2000", "0x50", "rx")]);
        var first = bench.ProgramId;

        var refused = await Assert.ThrowsAsync<McpException>(() => bench.OpenOtherAsync(Sh2Image.Build()[..0x40], placementFrom: first));

        Assert.Contains("'code'", refused.Message, StringComparison.Ordinal);
        Assert.Contains("partly mapped", refused.Message, StringComparison.Ordinal);
        Assert.Equal([first], bench.Sessions.OpenSessions().Select(s => s.ProgramId));
    }

    [Fact]
    public async Task An_analyzer_turned_off_stays_off_through_the_analysis_itself()
    {
        // A string nothing refers to, which only this analyzer defines. GhidraProject.analyze asks each analyzer afresh
        // as it starts, so a string that fails to appear is what proves it was asked with the plan's value.
        var image = Sh2Image.Build();
        System.Text.Encoding.ASCII.GetBytes("a string left for the analyzer\0").CopyTo(image, 0xC0);
        const string Filter = "left for the analyzer";

        await using var asLoaded = new Bench(image);
        await asLoaded.OpenAsync();
        Assert.NotEmpty((await asLoaded.WithClientAsync(c => c.FindStringsAsync(Filter, ct: Ct))).Matches);

        await using var off = new Bench(image);
        var opened = await off.OpenAsync(analyzers: new Dictionary<string, bool> { ["ASCII Strings"] = false });

        Assert.Empty((await off.WithClientAsync(c => c.FindStringsAsync(Filter, ct: Ct))).Matches);
        var row = Assert.Single((System.Collections.IEnumerable)ToolReply.Field(Import(opened), "analyzers")!)!;
        Assert.Equal("set", ToolReply.Field(row, "status"));
    }

    [Fact]
    public async Task An_unknown_analyzer_refuses_the_import_and_the_refusal_names_the_registered_ones()
    {
        await using var bench = new Bench();

        var refused = await Assert.ThrowsAsync<McpException>(
            () => bench.OpenAsync(analyzers: new Dictionary<string, bool> { ["Subroutine Referencez"] = false }));

        Assert.Contains("Subroutine Referencez", refused.Message, StringComparison.Ordinal);
        Assert.Contains("Subroutine References", refused.Message, StringComparison.Ordinal);
        await bench.OpenAsync(analyzers: new Dictionary<string, bool> { ["Subroutine References"] = true });
    }

    [Fact]
    public async Task An_analyzer_that_declines_this_program_says_so_rather_than_seeming_set()
    {
        await using var bench = new Bench();

        var opened = await bench.OpenAsync(analyzers: new Dictionary<string, bool> { ["x86 Constant Reference Analyzer"] = true });

        var row = Assert.Single((System.Collections.IEnumerable)ToolReply.Field(Import(opened), "analyzers")!)!;
        Assert.Equal("not_applicable", ToolReply.Field(row, "status"));
    }

    [Fact]
    public async Task Seeds_make_what_analysis_did_not_and_are_counted_apart_from_what_it_found()
    {
        await using var plain = new Bench();
        var before = Import(await plain.OpenAsync());
        var analysisFound = (int)ToolReply.Field(before, "functions_after_analysis")!;

        await using var bench = new Bench();
        var opened = Import(await bench.OpenAsync(seedFile: bench.NamedSeedFile($"{Sh2Image.Island}\tfunction\tmade_by_hand\n")));

        Assert.Equal(1, ToolReply.Field(opened, "seeded"));
        Assert.Equal(analysisFound + 1, ToolReply.Field(opened, "functions_after_analysis"));
        Assert.Equal(ToolReply.Field(before, "functions_before_analysis"), ToolReply.Field(opened, "functions_before_analysis"));
        var named = await bench.WithClientAsync(c => c.ListFunctionsAsync(false, Ct));
        Assert.Equal("made_by_hand", Assert.Single(named, f => f.EntryPoint == Sh2Image.Island).Name);
    }

    // One seed makes three functions here: the stub it names, the stub that one jumps to and the code behind both.
    [Fact]
    public async Task Functions_made_of_a_seeds_stub_targets_are_counted_as_seeded()
    {
        await using var plain = new Bench(Sh2Image.FingerprintCases());
        var analysisFound = (int)ToolReply.Field(Import(await plain.OpenAsync()), "functions_after_analysis")!;

        await using var bench = new Bench(Sh2Image.FingerprintCases());
        var import = Import(await bench.OpenAsync(seedFile: bench.NamedSeedFile("0x2078\tfunction\n")));

        Assert.Equal(3, ToolReply.Field(import, "seeded"));
        Assert.Equal(analysisFound + 3, ToolReply.Field(import, "functions_after_analysis"));
        var seeds = ToolReply.Field(import, "seeds")!;
        Assert.Equal(new Dictionary<string, int> { ["created"] = 1 }, (Dictionary<string, int>)ToolReply.Field(seeds, "function")!);
        Assert.Equal(
            [("0x2078", Stub, "thunk_FUN_00002040"), ("0x2078", JumpTarget, "FUN_00002040")],
            ((IEnumerable<object>)ToolReply.Field(seeds, "also_made")!).Select(row => (
                (string?)ToolReply.Field(row, "address"), (string?)ToolReply.Field(row, "entry"), (string?)ToolReply.Field(row, "name"))));
    }

    [Fact]
    public async Task A_code_seed_decodes_before_analysis_and_makes_no_function()
    {
        await using var bench = new Bench();

        var opened = Import(await bench.OpenAsync(seedFile: bench.NamedSeedFile($"{Sh2Image.Island}\tcode\n")));

        Assert.DoesNotContain(Sh2Image.Island, await bench.FunctionEntriesAsync());
        var decoded = await bench.WithClientAsync(c => c.GetInstructionDetailAsync(Sh2Image.Island, Ct));
        Assert.Equal("mov", decoded.Mnemonic);
        Assert.Equal(1, ((Dictionary<string, int>)ToolReply.Field(ToolReply.Field(opened, "seeds")!, "code")!)["decoded"]);
    }

    [Fact]
    public async Task A_seed_that_fails_is_a_row_with_its_reason_and_leaves_the_import_standing()
    {
        await using var bench = new Bench();
        var path = bench.NamedSeedFile(
            $"{Sh2Image.Undecodable}\tfunction\n" +
            "0x2021\tfunction\n" +
            "0x9000\tfunction\n" +
            $"{Sh2Image.Island}\tfunction\tFUN_00002040\n" +
            $"{Sh2Image.Entry}\tfunction\n");

        var seeds = ToolReply.Field(Import(await bench.OpenAsync(seedFile: path)), "seeds")!;

        var function = (Dictionary<string, int>)ToolReply.Field(seeds, "function")!;
        Assert.Equal((1, 4), (function["existing"], function["failed"]));
        var rendered = Rendered(ToolReply.Field(seeds, "failed")!);
        foreach (var reason in new[] { "undecodable", "inside_instruction", "not_in_memory", "name_refused" })
        {
            Assert.Contains(reason, rendered, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task A_pointer_table_makes_a_function_where_each_pointer_leads_and_one_leading_nowhere_is_a_row()
    {
        var image = Sh2Image.Build();
        // Big-endian words at 0x2090: the island twice, as a vector table names one handler in many slots, then off the map.
        foreach (var (offset, word) in new[] { (0x90, 0x00002040u), (0x94, 0x00002040u), (0x98, 0x00009000u) })
        {
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(image.AsSpan(offset), word);
        }
        await using var bench = new Bench(image);

        var import = Import(await bench.OpenAsync(seedFile: bench.NamedSeedFile("0x2090\tpointers\t3\n")));

        Assert.Contains(Sh2Image.Island, await bench.FunctionEntriesAsync());
        Assert.Equal(1, ToolReply.Field(import, "seeded"));
        var seeds = ToolReply.Field(import, "seeds")!;
        var pointer = (Dictionary<string, int>)ToolReply.Field(seeds, "pointer")!;
        Assert.Equal((1, 1, 1), (pointer["created"], pointer["existing"], pointer["failed"]));
        var failed = Assert.Single((IEnumerable<object>)ToolReply.Field(seeds, "failed")!);
        Assert.Equal(("pointer", "00002098", "00009000", "not_in_memory"), (
            ToolReply.Field(failed, "kind"), ToolReply.Field(failed, "address"), ToolReply.Field(failed, "target"),
            ToolReply.Field(failed, "reason")));
    }

    [Fact]
    public async Task A_pointer_with_the_thumb_bit_decodes_as_thumb_under_a_language_that_starts_in_arm()
    {
        var image = new byte[0x40];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(image, 0xE12FFF1E);              // the entry: bx lr, in ARM
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(0x10), 0x00000021);  // a pointer to Thumb code at 0x20
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(0x20), 0x47702003);  // movs r0,#3; bx lr, in Thumb
        await using var bench = new Bench(image);

        var import = Import(await bench.OpenAsync(
            seedFile: bench.NamedSeedFile("0x10\tpointers\t2\n"), placement: ("ARM:LE:32:v7", "0x0")));

        Assert.Equal(1, ToolReply.Field(import, "seeded"));
        Assert.Contains("00000020", await bench.FunctionEntriesAsync());
        // The slot after it holds 0, as an unused one does, and address 0 is the entry here: it read as a handler found there.
        var unused = Assert.Single((IEnumerable<object>)ToolReply.Field(ToolReply.Field(import, "seeds")!, "failed")!);
        Assert.Equal(("pointer", "00000014", "null_pointer"), (
            ToolReply.Field(unused, "kind"), ToolReply.Field(unused, "address"), ToolReply.Field(unused, "reason")));
        var first = await bench.WithClientAsync(c => c.GetInstructionDetailAsync("00000020", Ct));
        Assert.Equal(("movs", 2), (first.Mnemonic, first.Length));
    }

    [Fact]
    public async Task A_name_stated_for_a_function_analysis_also_found_is_the_name_it_gets()
    {
        await using var bench = new Bench();
        var seeds = ToolReply.Field(
            Import(await bench.OpenAsync(seedFile: bench.NamedSeedFile($"{Sh2Image.Entry}\tfunction\tnamed_found\n{Sh2Image.LeafOne}\tfunction\n"))),
            "seeds")!;

        var entry = (await bench.WithClientAsync(c => c.GetSymbolsAtAsync(Sh2Image.Entry, Ct))).Single(s => s.IsPrimary);
        Assert.Equal(("named_found", "USER_DEFINED"), (entry.Name, entry.Source));
        var function = (Dictionary<string, int>)ToolReply.Field(seeds, "function")!;
        Assert.Equal((1, 1), (function["named"], function["existing"]));
        Assert.Empty((System.Collections.IEnumerable)ToolReply.Field(seeds, "replaced_names")!);
    }

    [Fact]
    public async Task A_stated_name_that_takes_the_place_of_a_chosen_one_says_which()
    {
        await using var bench = new Bench();

        // The first line makes the function and names it, so the second has a chosen name to take the place of.
        var seeds = ToolReply.Field(
            Import(await bench.OpenAsync(seedFile: bench.NamedSeedFile($"{Sh2Image.Island}\tfunction\tfirst_name\n{Sh2Image.Island}\tfunction\tsecond_name\n"))),
            "seeds")!;

        var named = await bench.WithClientAsync(c => c.ListFunctionsAsync(false, Ct));
        Assert.Equal("second_name", Assert.Single(named, f => f.EntryPoint == Sh2Image.Island).Name);
        var function = (Dictionary<string, int>)ToolReply.Field(seeds, "function")!;
        Assert.Equal((1, 1), (function["created"], function["named"]));
        var rendered = Rendered(ToolReply.Field(seeds, "replaced_names")!);
        Assert.Contains("first_name", rendered, StringComparison.Ordinal);
        Assert.Contains("second_name", rendered, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_name_stated_for_a_stub_that_already_reads_it_leaves_the_import_standing()
    {
        await using var bench = new Bench(Sh2Image.FingerprintCases());

        // 2030 jumps to 2040 and does nothing else, so Ghidra calls it by its target's name, and stores none of its own.
        var import = Import(await bench.OpenAsync(seedFile: bench.NamedSeedFile(
            $"{JumpTarget}\tfunction\tcalc\n{Stub}\tfunction\n{Stub}\tfunction\tcalc\n")));

        var seeds = ToolReply.Field(import, "seeds")!;
        var function = (Dictionary<string, int>)ToolReply.Field(seeds, "function")!;
        Assert.Empty((System.Collections.IEnumerable)ToolReply.Field(seeds, "failed")!);
        Assert.Equal(new Dictionary<string, int> { ["created"] = 2, ["existing"] = 1 }, function);
        Assert.Equal(("calc", "DEFAULT"), await PrimaryNameAsync(bench, Stub));
    }

    [Fact]
    public async Task A_name_stated_for_a_stub_that_reads_another_is_the_name_it_gets()
    {
        await using var bench = new Bench(Sh2Image.FingerprintCases());

        var import = Import(await bench.OpenAsync(seedFile: bench.NamedSeedFile(
            $"{JumpTarget}\tfunction\tcalc\n{Stub}\tfunction\n{Stub}\tfunction\town\n")));

        var seeds = ToolReply.Field(import, "seeds")!;
        var function = (Dictionary<string, int>)ToolReply.Field(seeds, "function")!;
        Assert.Equal(new Dictionary<string, int> { ["created"] = 2, ["named"] = 1 }, function);
        // The name it took the place of was Ghidra's to compute, and nobody chose it.
        Assert.Empty((System.Collections.IEnumerable)ToolReply.Field(seeds, "replaced_names")!);
        Assert.Equal(("own", "USER_DEFINED"), await PrimaryNameAsync(bench, Stub));
        Assert.Equal(("calc", "USER_DEFINED"), await PrimaryNameAsync(bench, JumpTarget));
    }

    // Ghidra makes the stub without the name, and one row of the file named a stub analysis found and not one it made itself.
    [Fact]
    public async Task A_name_stated_for_a_stub_the_seed_makes_is_the_name_it_gets()
    {
        await using var bench = new Bench(Sh2Image.FingerprintCases());

        var import = Import(await bench.OpenAsync(seedFile: bench.NamedSeedFile($"{Stub}\tfunction\town\n")));

        Assert.Equal(2, ToolReply.Field(import, "seeded"));
        var seeds = ToolReply.Field(import, "seeds")!;
        Assert.Equal(new Dictionary<string, int> { ["created"] = 1 }, (Dictionary<string, int>)ToolReply.Field(seeds, "function")!);
        Assert.Equal(("own", "USER_DEFINED"), await PrimaryNameAsync(bench, Stub));
        Assert.Equal(("FUN_00002040", "DEFAULT"), await PrimaryNameAsync(bench, JumpTarget));
    }

    // A stub takes the name that stands first at its place, and Ghidra refuses it the second one's while that one stands. The
    // row said that the seed failed, and no reply told the two functions the import had gained.
    [Fact]
    public async Task A_seed_whose_name_Ghidra_refuses_tells_what_it_made_and_the_name_it_did_not_give()
    {
        var (image, stub, target) = ElfWithImports.WithTwoNamesAtAStub();
        await using var plain = new Bench(image);
        var analysisFound = (int)ToolReply.Field(Import(await plain.OpenAsync(statePlacement: false)), "functions_after_analysis")!;

        await using var bench = new Bench(image);
        var import = Import(await bench.OpenAsync(seedFile: bench.NamedSeedFile($"{stub}\tfunction\tuse\n"), statePlacement: false));

        Assert.Equal((2, 2), (ToolReply.Field(import, "seeded"), (int)ToolReply.Field(import, "functions_after_analysis")! - analysisFound));
        var seeds = ToolReply.Field(import, "seeds")!;
        Assert.Equal(new Dictionary<string, int> { ["created"] = 1 }, (Dictionary<string, int>)ToolReply.Field(seeds, "function")!);
        var made = Assert.Single((IEnumerable<object>)ToolReply.Field(seeds, "also_made")!);
        Assert.Equal((stub, target), (ToolReply.Field(made, "address"), ToolReply.Field(made, "entry")));
        var row = Assert.Single((IEnumerable<object>)ToolReply.Field(seeds, "failed")!);
        Assert.Equal(("function", stub, "name_refused"), (ToolReply.Field(row, "kind"), ToolReply.Field(row, "address"), ToolReply.Field(row, "reason")));
        Assert.Equal(
            "The function was made, but the name use was refused (A symbol named use already exists at this address!): it is called second.",
            ToolReply.Field(row, "detail"));
        Assert.Equal(("second", "IMPORTED"), await PrimaryNameAsync(bench, stub));
    }

    // In FingerprintCases: the stub, a bra and its delay slot, and where it lands.
    private const string Stub = "00002030";
    private const string JumpTarget = "00002040";

    private static async Task<(string Name, string Source)> PrimaryNameAsync(Bench bench, string address)
    {
        var symbol = (await bench.WithClientAsync(c => c.GetSymbolsAtAsync(address, Ct))).Single(s => s.IsPrimary);
        return (symbol.Name, symbol.Source);
    }

    [Fact]
    public async Task Function_seeds_run_highest_first_so_that_none_is_cut_out_of_another()
    {
        await using var bench = new Bench();

        // 2042 lies in the body 2040 would get. Lowest first, 2042 would have been carved from it.
        var seeds = ToolReply.Field(
            Import(await bench.OpenAsync(seedFile: bench.NamedSeedFile("00002040\tfunction\n00002042\tfunction\n"))),
            "seeds")!;

        Assert.Equal(2, ((Dictionary<string, int>)ToolReply.Field(seeds, "function")!)["created"]);
        Assert.Empty((System.Collections.IEnumerable)ToolReply.Field(seeds, "carved")!);
    }

    [Fact]
    public async Task The_default_seed_file_serves_the_import_and_growing_it_later_blocks_no_reopen()
    {
        await using var bench = new Bench();
        bench.WriteSeeds($"{Sh2Image.Island}\tfunction\n");

        await bench.OpenAsync();
        Assert.Contains(Sh2Image.Island, await bench.FunctionEntriesAsync());
        Assert.Contains("seeds=", bench.ImportMarkerText(), StringComparison.Ordinal);

        bench.WriteSeeds("# grown since\n");
        await bench.OpenAsync();
    }

    [Fact]
    public async Task A_named_seed_file_that_differs_from_what_was_applied_opens_another_import()
    {
        await using var bench = new Bench();
        var path = bench.NamedSeedFile($"{Sh2Image.Island}\tfunction\n");
        await bench.OpenAsync(seedFile: path);
        var first = bench.ProgramId;
        await bench.OpenAsync(seedFile: path);
        Assert.Equal(first, bench.ProgramId);

        bench.NamedSeedFile("# something else\n");

        // The seeds are part of what the program was built from, so other seeds are another program.
        await bench.OpenAsync(seedFile: path);
        Assert.StartsWith(first + "-", bench.ProgramId, StringComparison.Ordinal);
        Assert.DoesNotContain(Sh2Image.Island, await bench.FunctionEntriesAsync());
    }

    [Fact]
    public async Task A_wiped_store_gets_its_placement_back_from_the_journal_and_says_so()
    {
        await using var bench = new Bench();
        await bench.OpenAsync([Range("code", "0x2000", "0x50", "rx")]);
        await bench.WipeStoreAsync();

        var opened = await bench.OpenAsync(statePlacement: false);

        Assert.Equal(true, ToolReply.Field(Import(opened), "placement_from_journal"));
        Assert.Equal("2000", ToolReply.Field(opened, "base_address"));
        Assert.Single(await bench.BlocksAsync(), b => b.Name == "code");
    }

    [Fact]
    public async Task A_wiped_store_applies_the_named_seed_file_its_journal_recorded()
    {
        await using var bench = new Bench();
        var first = await bench.OpenAsync(seedFile: bench.NamedSeedFile($"{Sh2Image.Island}\tfunction\tmade_by_hand\n"));
        await bench.WipeStoreAsync();

        var opened = await bench.OpenAsync(statePlacement: false);

        Assert.Equal(true, ToolReply.Field(Import(opened), "placement_from_journal"));
        Assert.Contains(Sh2Image.Island, await bench.FunctionEntriesAsync());
        Assert.Equal(ToolReply.Field(first, "seeds_sha256"), ToolReply.Field(opened, "seeds_sha256"));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_wiped_store_whose_named_seed_file_went_or_changed_is_refused_until_a_placement_is_stated(bool gone)
    {
        await using var bench = new Bench();
        var path = bench.NamedSeedFile($"{Sh2Image.Island}\tfunction\n");
        await bench.OpenAsync(seedFile: path);
        await bench.WipeStoreAsync();
        if (gone)
        {
            File.Delete(path);
        }
        else
        {
            bench.NamedSeedFile("# something else\n");
        }

        var refused = await Assert.ThrowsAsync<McpException>(() => bench.OpenAsync(statePlacement: false));
        Assert.Contains(path, refused.Message, StringComparison.Ordinal);

        await bench.OpenAsync();
        Assert.DoesNotContain(Sh2Image.Island, await bench.FunctionEntriesAsync());
    }

    [Fact]
    public async Task A_wiped_store_whose_default_seed_file_changed_opens_and_says_so()
    {
        await using var bench = new Bench();
        var path = bench.WriteSeeds($"{Sh2Image.Island}\tfunction\n");
        await bench.OpenAsync();
        await bench.WipeStoreAsync();
        File.Delete(path);

        var opened = await bench.OpenAsync(statePlacement: false);

        Assert.Equal(true, ToolReply.Field(Import(opened), "placement_from_journal"));
        Assert.Contains("applied none", Rendered(ToolReply.Field(Import(opened), "warnings")!), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Stating_a_placement_after_a_wipe_is_not_answered_from_the_journal()
    {
        await using var bench = new Bench();
        await bench.OpenAsync([Range("code", "0x2000", "0x50", "rx")]);
        await bench.WipeStoreAsync();

        var opened = await bench.OpenAsync();

        Assert.Null(ToolReply.Field(Import(opened), "placement_from_journal"));
        Assert.DoesNotContain(await bench.BlocksAsync(), b => b.Name == "code");
    }

    [Fact]
    public async Task A_replay_compares_the_last_two_imports_and_says_when_they_differ()
    {
        await using var bench = new Bench();
        await bench.OpenAsync();
        await bench.WipeStoreAsync();
        await bench.OpenAsync();

        var same = ToolReply.Field(await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, ct: Ct), "baseline")!;
        Assert.Equal(true, ToolReply.Field(same, "same_functions"));
        Assert.Equal(true, ToolReply.Field(same, "same_instructions"));
        Assert.Equal(true, ToolReply.Field(same, "same_placement"));
        Assert.Null(ToolReply.Field(same, "note"));

        await bench.WipeStoreAsync();
        await bench.OpenAsync(seedFile: bench.NamedSeedFile($"{Sh2Image.Island}\tfunction\n"));

        var moved = ToolReply.Field(await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, ct: Ct), "baseline")!;
        Assert.Equal(false, ToolReply.Field(moved, "same_functions"));
        Assert.Equal(false, ToolReply.Field(moved, "same_placement"));
        Assert.Contains("placed differently", (string)ToolReply.Field(moved, "note")!, StringComparison.Ordinal);
    }
}

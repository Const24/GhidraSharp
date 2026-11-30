using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// What <see cref="BatchExtractor"/> writes for a real binary: one row for each reference to an import, a row for
/// the function the decompiler refused beside the code of the others, the functions, instructions and strings of
/// the analysis, and that analysis in a store a later run and the MCP server open.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class BatchExtractorIntegrationTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // BatchExtractor walks symbols, and an import and its stub each have one under the same short name.
    [Fact]
    public async Task A_batch_writes_each_reference_to_an_import_once()
    {
        var work = Directory.CreateTempSubdirectory("ghs_batch_anchors_").FullName;
        var path = Path.Combine(work, "library.so");
        await File.WriteAllBytesAsync(path, ElfWithImports.Build().Image, Ct);
        await using var pool = await GhidraServerPool.StartAsync(1, ToolBench.RealEngine(), Ct);

        var summaries = await BatchExtractor.RunAsync(
            pool,
            [path],
            work,
            new BatchExtractorOptions
            {
                Decompile = new DecompileOptions { Enabled = false },
                Symbols = false,
                Anchors = new AnchorOptions { Apis = ["plain_import"] },
            },
            ct: Ct);

        Assert.Null(summaries.Single().Error);
        Assert.Empty(summaries.Single().Failures);
        var rows = (await File.ReadAllLinesAsync(Path.Combine(work, summaries.Single().OutputStem + ".anchors.tsv"), Ct))
            .Skip(1)
            .Select(line => line.Split('\t'))
            .ToList();
        // The call, the stub's jump and the table entry.
        Assert.Equal(3, rows.Count);
        Assert.Equal(summaries.Single().AnchorHits, rows.Count);
        Assert.Contains(rows, row => row[3] == "use");
        Assert.All(rows, row => Assert.Equal("plain_import", row[0]));
        // Not the import's own address, which no reference names.
        Assert.DoesNotContain(rows, row => row[1].StartsWith("EXTERNAL:", StringComparison.Ordinal));
    }

    // Past the instruction limit the server sets, the real decompiler refuses and the sweep goes on.
    [Fact]
    public async Task A_batch_gives_the_function_the_decompiler_refused_a_row_and_writes_the_others()
    {
        var work = Directory.CreateTempSubdirectory("ghs_batch_refused_").FullName;
        var path = Path.Combine(work, "long.bin");
        await File.WriteAllBytesAsync(path, ElfWithLongFunction.Build(), Ct);
        await using var pool = await GhidraServerPool.StartAsync(1, ToolBench.RealEngine(), Ct);

        var summary = (await BatchExtractor.RunAsync(
            pool,
            [path],
            work,
            new BatchExtractorOptions { Symbols = false, Anchors = new AnchorOptions { Enabled = false } },
            ct: Ct)).Single();

        Assert.Null(summary.Error);
        Assert.Equal(1, summary.DecompiledOk);
        Assert.Equal(1, summary.DecompiledFailed);
        var row = (await File.ReadAllLinesAsync(Path.Combine(work, summary.OutputStem + ".failures.tsv"), Ct)).Skip(1).Single().Split('\t');
        Assert.Equal(["function", ElfWithLongFunction.LongFunctionAddress], row[..2]);
        Assert.Equal(summary.Failures.Single().Name, row[2]);
        Assert.Contains("instructions", row[3], StringComparison.OrdinalIgnoreCase);
        var decompiled = await File.ReadAllTextAsync(Path.Combine(work, summary.OutputStem + ".c"), Ct);
        Assert.Contains("fn @" + ElfWithLongFunction.ShortFunctionAddress, decompiled, StringComparison.Ordinal);
        Assert.DoesNotContain("fn @" + ElfWithLongFunction.LongFunctionAddress, decompiled, StringComparison.Ordinal);
    }

    private static readonly BatchExtractorOptions OnlyTheTables = new()
    {
        Decompile = new DecompileOptions { Enabled = false },
        Symbols = false,
        Anchors = new AnchorOptions { Enabled = false },
        Functions = true,
        Listing = true,
        Strings = true,
    };

    [Fact]
    public async Task A_second_run_opens_the_analysis_the_first_saved_and_writes_the_same_files()
    {
        var work = Directory.CreateTempSubdirectory("ghs_batch_cache_").FullName;
        var path = await LibraryAsync(work, "library.so");
        var options = OnlyTheTables with { CacheDirectory = Path.Combine(work, "cache") };
        await using var pool = await GhidraServerPool.StartAsync(1, ToolBench.RealEngine(), Ct);

        var first = (await BatchExtractor.RunAsync(pool, [path], Path.Combine(work, "first"), options, ct: Ct)).Single();
        var second = (await BatchExtractor.RunAsync(pool, [path], Path.Combine(work, "second"), options, ct: Ct)).Single();

        Assert.Null(first.Error);
        Assert.Null(second.Error);
        Assert.False(first.FromCache);
        Assert.True(second.FromCache);
        Assert.Null(second.CacheNote);
        Assert.Equal("analyzed", IndexRows(Path.Combine(work, "first")).Single()[4]);
        Assert.Equal("cached", IndexRows(Path.Combine(work, "second")).Single()[4]);
        foreach (var file in (string[])[".functions.tsv", ".listing.tsv", ".strings.tsv"])
        {
            Assert.Equal(
                await File.ReadAllTextAsync(Path.Combine(work, "first", first.OutputStem + file), Ct),
                await File.ReadAllTextAsync(Path.Combine(work, "second", second.OutputStem + file), Ct));
        }
    }

    // The store is the MCP server's: a hash alone opens there only what the store has an import of.
    [Fact]
    public async Task The_mcp_server_opens_by_its_hash_the_analysis_a_batch_saved()
    {
        var work = Directory.CreateTempSubdirectory("ghs_batch_shared_").FullName;
        var path = await LibraryAsync(work, "library.so");
        var cache = Path.Combine(work, "cache");
        BinaryExtractSummary summary;
        await using (var pool = await GhidraServerPool.StartAsync(1, ToolBench.RealEngine(), Ct))
        {
            summary = (await BatchExtractor.RunAsync(
                pool, [path], Path.Combine(work, "out"), OnlyTheTables with { CacheDirectory = cache }, ct: Ct)).Single();
        }
        Assert.Null(summary.Error);

        var store = new PersistStore(cache);
        var entry = Assert.Single(store.Entries());
        Assert.Equal((summary.OutputStem, summary.LanguageId), (entry.Sha256, entry.ImportedAs?.LanguageId));
        await using var sessions = new SessionManager(
            1, ToolBench.RealEngine(), store, new DirectoryProgramResolver(Path.GetTempPath()), new MarkupJournal(Path.Combine(work, "markup")));
        var session = await sessions.OpenAsync(summary.OutputStem, writable: false, ct: Ct);

        Assert.Equal(summary.LanguageId, session.Language);
        var functions = await session.Client.ListFunctionsAsync(ct: Ct);
        Assert.Equal(summary.FingerprintedFunctions, functions.Count);
    }

    [Fact]
    public async Task The_same_bytes_under_two_paths_are_analyzed_once_and_have_a_row_of_the_index_each()
    {
        var work = Directory.CreateTempSubdirectory("ghs_batch_same_").FullName;
        var path = await LibraryAsync(work, "library.so");
        var copy = await LibraryAsync(work, "renamed.so");
        var outDir = Path.Combine(work, "out");
        var progress = new LastProgress();
        await using var pool = await GhidraServerPool.StartAsync(1, ToolBench.RealEngine(), Ct);

        var summaries = await BatchExtractor.RunAsync(pool, [path, copy], outDir, OnlyTheTables, progress, Ct);

        Assert.All(summaries, s => Assert.Null(s.Error));
        Assert.Equal(new PoolProgress(1, 1, 0), progress.Last);
        Assert.Equal([path, copy], summaries.Select(s => s.Path));
        var stem = AnalysisStore.Sha256OfFile(path);
        Assert.Equal([stem, stem], summaries.Select(s => s.OutputStem));
        Assert.Equal(
            [$"{stem}\t{path}", $"{stem}\t{copy}"],
            IndexRows(outDir).Select(row => $"{row[0]}\t{row[1]}"));
        Assert.All(IndexRows(outDir), row => Assert.Equal(["analyzed", "ok"], row[4..]));
        // The lock the run held stays (B51).
        Assert.Equal(
            [".batch.lock", stem + ".failures.tsv", stem + ".functions.tsv", stem + ".listing.tsv", stem + ".strings.tsv", "index.tsv"],
            Directory.GetFiles(outDir).Select(Path.GetFileName).Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task A_batch_lists_each_function_under_the_hash_of_its_masked_instructions()
    {
        var work = Directory.CreateTempSubdirectory("ghs_batch_listing_").FullName;
        var path = await LibraryAsync(work, "library.so");
        await using var pool = await GhidraServerPool.StartAsync(1, ToolBench.RealEngine(), Ct);

        var summary = (await BatchExtractor.RunAsync(pool, [path], work, OnlyTheTables, ct: Ct)).Single();

        Assert.Null(summary.Error);
        Assert.Empty(summary.Failures);
        var functions = await RowsAsync(work, summary.OutputStem + ".functions.tsv", CodeFingerprint.TsvHeader);
        var listing = await RowsAsync(work, summary.OutputStem + ".listing.tsv", BatchExtractor.ListingHeader);
        Assert.Equal(summary.FingerprintedFunctions, functions.Count);
        Assert.Equal(summary.ListedInstructions, listing.Count);
        foreach (var function in functions)
        {
            var masked = listing.Where(row => row[0] == function[0]).Select(row => row[5]).ToArray();
            Assert.Equal(masked.Length.ToString(System.Globalization.CultureInfo.InvariantCulture), function[Column("instruction_count")]);
            var hash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join('\n', masked))))[..16];
            Assert.Equal("v2:" + hash, function[Column("code_hash")]);
            Assert.StartsWith("b1:", function[Column("instruction_bytes_hash")], StringComparison.Ordinal);
        }

        // `use` calls three imports: each call's operand prints an address, a call goes there, and the mask took it.
        var use = Assert.Single(functions, row => row[1] == "use");
        var calls = listing.Where(row => row[0] == use[0] && row[3] == "CALL").ToList();
        Assert.Equal(3, calls.Count);
        Assert.All(calls, row => Assert.Equal("address+target", row[6]));
        Assert.All(calls, row => Assert.NotEqual(row[3] + " " + row[4], row[5]));
        Assert.Equal("3", use[Column("masked_operands")]);
        // A return has no operand, and so no word for one.
        Assert.Contains(listing, row => row[0] == use[0] && row[3] == "RET" && row[4].Length == 0 && row[6].Length == 0 && row[7].Length == 0);
    }

    [Fact]
    public async Task A_batch_writes_every_string_the_analysis_defined()
    {
        var work = Directory.CreateTempSubdirectory("ghs_batch_strings_").FullName;
        var path = await LibraryAsync(work, "library.so");
        await using var pool = await GhidraServerPool.StartAsync(1, ToolBench.RealEngine(), Ct);

        var summary = (await BatchExtractor.RunAsync(pool, [path], work, OnlyTheTables, ct: Ct)).Single();

        Assert.Null(summary.Error);
        var strings = await RowsAsync(work, summary.OutputStem + ".strings.tsv", BatchExtractor.StringsHeader);
        Assert.Equal(summary.StringCount, strings.Count);
        // The names the library's own string table has, then its section names, which no address in memory holds.
        Assert.Equal(
            [
                "_ZN3Foo3bazEi", "_ZN3Foo3Bar3bazEi", "plain_import", "_ZN3Foo6unusedEv", "use", "second",
                ".dynsym", ".dynstr", ".rela.plt", ".plt", ".text", ".dynamic", ".got.plt", ".shstrtab",
            ],
            strings.Select(row => row[3]));
        // The length is the bytes in memory, the terminator among them.
        Assert.Equal(["001002a9", "UTF-8", "14", "_ZN3Foo3bazEi", ""], strings[0]);
    }

    // The server reads a file when its turn comes, long after the run hashed it. Before the check, the new bytes were
    // analyzed and cached under the hash of the old ones, and a later run over the old bytes got them as a cache hit.
    [Fact]
    public async Task A_binary_written_while_the_run_was_on_another_fails_and_a_later_run_analyzes_its_own_bytes()
    {
        var work = Directory.CreateTempSubdirectory("ghs_batch_changed_").FullName;
        var first = await LibraryAsync(work, "first.so");
        var changing = Path.Combine(work, "changing.so");
        byte[] original = [.. ElfWithImports.Build().Image, 0x43];
        await File.WriteAllBytesAsync(changing, original, Ct);
        var stem = AnalysisStore.Sha256OfFile(changing);
        var options = OnlyTheTables with { CacheDirectory = Path.Combine(work, "cache") };
        var outDir = Path.Combine(work, "out");
        await using var pool = await GhidraServerPool.StartAsync(1, ToolBench.RealEngine(), Ct);

        var run = await BatchExtractor.RunAsync(
            pool, [first, changing], outDir, options, new OnProgress(p =>
            {
                if (p.Done == 1)
                {
                    File.WriteAllBytes(changing, ElfWithLongFunction.Build());
                }
            }), Ct);

        Assert.Null(run[0].Error);
        Assert.Equal(stem, run[1].OutputStem);
        Assert.Contains("changed while the run was on it", run[1].Error, StringComparison.Ordinal);
        Assert.Equal(["", "", "failed: " + run[1].Error], IndexRows(outDir)[1][3..]);
        Assert.Equal([stem + ".failures.tsv"], Directory.GetFiles(outDir, stem + "*").Select(Path.GetFileName));
        var store = new AnalysisStore(options.CacheDirectory);
        Assert.False(store.IsAnalyzed(stem));

        await File.WriteAllBytesAsync(changing, original, Ct);
        var later = (await BatchExtractor.RunAsync(pool, [changing], Path.Combine(work, "later"), options, ct: Ct)).Single();

        Assert.Null(later.Error);
        Assert.False(later.FromCache);
        Assert.Equal(run[0].FunctionCount, later.FunctionCount);
        Assert.True(store.IsAnalyzed(stem));
    }

    // The files are named by hash and the summaries go with the throw: the index is what says which path each is.
    [Fact]
    public async Task A_canceled_run_leaves_the_rows_of_the_binaries_it_finished_in_the_index()
    {
        var work = Directory.CreateTempSubdirectory("ghs_batch_canceled_").FullName;
        var finished = await LibraryAsync(work, "finished.so");
        var never = Path.Combine(work, "never.bin");
        await File.WriteAllBytesAsync(never, ElfWithLongFunction.Build(), Ct);
        var outDir = Path.Combine(work, "out");
        await using var pool = await GhidraServerPool.StartAsync(1, ToolBench.RealEngine(), Ct);
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(Ct);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => BatchExtractor.RunAsync(
            pool, [finished, never], outDir, OnlyTheTables, new OnProgress(p =>
            {
                if (p.Done == 1)
                {
                    cancel.Cancel();
                }
            }), cancel.Token));

        var row = Assert.Single(IndexRows(outDir));
        Assert.Equal([AnalysisStore.Sha256OfFile(finished), finished], row[..2]);
        Assert.Equal(["analyzed", "ok"], row[4..]);
    }

    // A Thumb function: push {lr}; bl helper; ldr r0,[pc,#8]; pop {pc}, then the helper and the literal.
    private static byte[] ThumbElf() => Elf32Arm(0x10061, // the entry, odd for Thumb
        [
            0x00, 0xB5,             // 10060 push {lr}
            0x00, 0xF0, 0x03, 0xF8, // 10062 bl 0x1006c
            0x02, 0x48,             // 10066 ldr r0,[pc,#8], the word at 0x10070
            0x00, 0xBD,             // 10068 pop {pc}
            0xC0, 0x46,             // 1006a nop
            0x70, 0x47,             // 1006c bx lr
            0xC0, 0x46,             // 1006e nop
            0x78, 0x00, 0x01, 0x00, // 10070 .word 0x10078
        ]);

    // An A32 function: push {r4,lr}; bl helper; ldr r0,[pc,#8]; add r1,pc,#4; pop {r4,pc}, the helper and the literal.
    internal static byte[] ArmElf() => Elf32Arm(0x10060,
        [
            0x10, 0x40, 0x2D, 0xE9, // 10060 push {r4,lr}
            0x02, 0x00, 0x00, 0xEB, // 10064 bl 0x10074
            0x08, 0x00, 0x9F, 0xE5, // 10068 ldr r0,[pc,#8], the word at 0x10078
            0x04, 0x10, 0x8F, 0xE2, // 1006c add r1,pc,#4
            0x10, 0x80, 0xBD, 0xE8, // 10070 pop {r4,pc}
            0x1E, 0xFF, 0x2F, 0xE1, // 10074 bx lr
            0x80, 0x00, 0x01, 0x00, // 10078 .word 0x10080
        ]);

    private static byte[] Elf32Arm(uint entry, byte[] code)
    {
        var image = new byte[0x80];
        var s = image.AsSpan();
        new byte[] { 0x7f, (byte)'E', (byte)'L', (byte)'F', 1, 1, 1, 0 }.CopyTo(s);
        BinaryPrimitives.WriteUInt16LittleEndian(s[16..], 2);           // ET_EXEC
        BinaryPrimitives.WriteUInt16LittleEndian(s[18..], 40);          // EM_ARM
        BinaryPrimitives.WriteUInt32LittleEndian(s[20..], 1);
        BinaryPrimitives.WriteUInt32LittleEndian(s[24..], entry);
        BinaryPrimitives.WriteUInt32LittleEndian(s[28..], 52);          // program headers
        BinaryPrimitives.WriteUInt32LittleEndian(s[36..], 0x05000000);  // EABI 5
        BinaryPrimitives.WriteUInt16LittleEndian(s[40..], 52);
        BinaryPrimitives.WriteUInt16LittleEndian(s[42..], 32);
        BinaryPrimitives.WriteUInt16LittleEndian(s[44..], 1);
        BinaryPrimitives.WriteUInt16LittleEndian(s[46..], 40);
        var load = s[52..];
        BinaryPrimitives.WriteUInt32LittleEndian(load, 1);              // PT_LOAD
        BinaryPrimitives.WriteUInt32LittleEndian(load[8..], 0x10000);
        BinaryPrimitives.WriteUInt32LittleEndian(load[12..], 0x10000);
        BinaryPrimitives.WriteUInt32LittleEndian(load[16..], (uint)image.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(load[20..], (uint)image.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(load[24..], 7);
        BinaryPrimitives.WriteUInt32LittleEndian(load[28..], 4);
        code.CopyTo(s[0x60..]);
        return image;
    }

    // An x86-64 function at 0x400080: lea rcx,[rip+0x100]; mov rax,0x400190; call rax; ret, and a ret at 0x400190.
    private static byte[] X64Elf()
    {
        const ulong loadedAt = 0x400000;
        var image = new byte[0x200];
        var s = image.AsSpan();
        new byte[] { 0x7F, (byte)'E', (byte)'L', (byte)'F', 2, 1, 1 }.CopyTo(s);
        BinaryPrimitives.WriteUInt16LittleEndian(s[16..], 2);           // ET_EXEC
        BinaryPrimitives.WriteUInt16LittleEndian(s[18..], 62);          // EM_X86_64
        BinaryPrimitives.WriteUInt32LittleEndian(s[20..], 1);
        BinaryPrimitives.WriteUInt64LittleEndian(s[24..], loadedAt + 0x80);
        BinaryPrimitives.WriteUInt64LittleEndian(s[32..], 64);          // program headers
        BinaryPrimitives.WriteUInt16LittleEndian(s[52..], 64);
        BinaryPrimitives.WriteUInt16LittleEndian(s[54..], 56);
        BinaryPrimitives.WriteUInt16LittleEndian(s[56..], 1);
        BinaryPrimitives.WriteUInt16LittleEndian(s[58..], 64);
        var load = s[64..];
        BinaryPrimitives.WriteUInt32LittleEndian(load, 1);              // PT_LOAD
        BinaryPrimitives.WriteUInt32LittleEndian(load[4..], 7);
        BinaryPrimitives.WriteUInt64LittleEndian(load[16..], loadedAt);
        BinaryPrimitives.WriteUInt64LittleEndian(load[24..], loadedAt);
        BinaryPrimitives.WriteUInt64LittleEndian(load[32..], (ulong)image.Length);
        BinaryPrimitives.WriteUInt64LittleEndian(load[40..], (ulong)image.Length);
        BinaryPrimitives.WriteUInt64LittleEndian(load[48..], 0x1000);
        new byte[]
        {
            0x48, 0x8D, 0x0D, 0x00, 0x01, 0x00, 0x00,                   // 400080 lea rcx,[rip+0x100], 0x400187
            0x48, 0xB8, 0x90, 0x01, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, // 400087 mov rax,0x400190
            0xFF, 0xD0,                                                 // 400091 call rax
            0xC3,                                                       // 400093 ret
        }.CopyTo(s[0x80..]);
        image[0x190] = 0xC3;
        return image;
    }

    // `pop {pc}` was `pc_relative`, a kind the guide gives as something that moves with the code, while its masked
    // text was its own text: a reader masking by kind hashed every such return differently from the `masked` column.
    [Fact]
    public async Task An_operand_that_only_names_the_program_counter_is_plain_and_the_literal_load_beside_it_is_an_address()
    {
        var work = Directory.CreateTempSubdirectory("ghs_batch_thumb_").FullName;
        var path = Path.Combine(work, "thumb.elf");
        await File.WriteAllBytesAsync(path, ThumbElf(), Ct);
        await using var pool = await GhidraServerPool.StartAsync(1, ToolBench.RealEngine(), Ct);

        var summary = (await BatchExtractor.RunAsync(pool, [path], work, OnlyTheTables, ct: Ct)).Single();

        Assert.Null(summary.Error);
        var listing = await RowsAsync(work, summary.OutputStem + ".listing.tsv", BatchExtractor.ListingHeader);
        Assert.Equal(["00010068", "00bd", "pop", "{pc}", "pop {pc}", "plain", "[\"{pc}\"]"], Assert.Single(listing, row => row[3] == "pop")[1..]);
        Assert.Equal(
            ["00010066", "0248", "ldr", "r0,[0x00010070]", "ldr r0,[ADDR]", "plain address", "[\"r0\",\"[0x00010070]\"]"],
            Assert.Single(listing, row => row[3] == "ldr")[1..]);
    }

    // The words were the server's flags, and x86-64 prints a RIP-relative address as a bracketed number its pieces
    // do not call an address: the library masked the LEA and its words said plain. A reader masking by the words
    // hashed it apart from code_hash. The call through a register goes where analysis resolved it, and keeps its text;
    // `adr` prints what it computes from the pc as a plain number, which the mask leaves, and so do the words.
    [Theory]
    [InlineData("x64.elf", "LEA", "RCX,[0x400187]", "LEA RCX,[ADDR]", "plain address", "[\"RCX\",\"[0x400187]\"]")]
    [InlineData("x64.elf", "CALL", "RAX", "CALL RAX", "target", "[\"RAX\"]")]
    [InlineData("arm.elf", "ldr", "r0,[0x10078]", "ldr r0,[ADDR]", "plain address", "[\"r0\",\"[0x10078]\"]")]
    [InlineData("arm.elf", "adr", "r1,0x10078", "adr r1,0x10078", "plain plain", "[\"r1\",\"0x10078\"]")]
    [InlineData("arm.elf", "bl", "0x00010074", "bl ADDR", "address+target", "[\"0x00010074\"]")]
    [InlineData("arm.elf", "stmdb", "sp!,{r4,lr}", "stmdb sp!,{r4,lr}", "plain", "[\"sp!,{r4,lr}\"]")]
    public async Task An_operand_has_a_mask_word_exactly_where_the_masked_column_changes_its_text(
        string file, string mnemonic, string operands, string masked, string kinds, string texts)
    {
        var work = Directory.CreateTempSubdirectory("ghs_batch_words_").FullName;
        var path = Path.Combine(work, file);
        await File.WriteAllBytesAsync(path, file == "x64.elf" ? X64Elf() : ArmElf(), Ct);
        await using var pool = await GhidraServerPool.StartAsync(1, ToolBench.RealEngine(), Ct);

        var summary = (await BatchExtractor.RunAsync(pool, [path], work, OnlyTheTables, ct: Ct)).Single();

        Assert.Null(summary.Error);
        var listing = await RowsAsync(work, summary.OutputStem + ".listing.tsv", BatchExtractor.ListingHeader);
        Assert.Equal([mnemonic, operands, masked, kinds, texts], Assert.Single(listing, row => row[3] == mnemonic)[3..]);
        // The hash is of the masked column, which the words describe.
        var functions = await RowsAsync(work, summary.OutputStem + ".functions.tsv", CodeFingerprint.TsvHeader);
        Assert.NotEmpty(functions);
        foreach (var function in functions)
        {
            var lines = listing.Where(row => row[0] == function[0]).Select(row => row[5]);
            Assert.Equal("v2:" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join('\n', lines))))[..16], function[Column("code_hash")]);
        }
    }

    private static async Task<string> LibraryAsync(string directory, string name)
    {
        var path = Path.Combine(directory, name);
        await File.WriteAllBytesAsync(path, ElfWithImports.Build().Image, Ct);
        return path;
    }

    private static List<string[]> IndexRows(string outDir)
    {
        var lines = File.ReadAllLines(Path.Combine(outDir, BatchExtractor.IndexFileName));
        Assert.Equal(BatchExtractor.IndexHeader, lines[0]);
        return [.. lines.Skip(1).Select(line => line.Split('\t'))];
    }

    // A column of <stem>.functions.tsv by its header name, so a column added between two others moves no read.
    private static int Column(string name)
    {
        var index = Array.IndexOf(CodeFingerprint.TsvHeader.Split('\t'), name);
        Assert.True(index >= 0, $"functions.tsv has no column '{name}'");
        return index;
    }

    private static async Task<List<string[]>> RowsAsync(string directory, string file, string header)
    {
        var lines = await File.ReadAllLinesAsync(Path.Combine(directory, file), Ct);
        Assert.Equal(header, lines[0]);
        return [.. lines.Skip(1).Select(line => line.Split('\t'))];
    }

    // Called by the pool as a binary completes, before the next is taken: what a test does there is done in time.
    private sealed class OnProgress(Action<PoolProgress> act) : IProgress<PoolProgress>
    {
        public void Report(PoolProgress value) => act(value);
    }

    // Progress<T> posts its reports, and the last could land after the run returned.
    private sealed class LastProgress : IProgress<PoolProgress>
    {
        public PoolProgress Last { get; private set; }

        public void Report(PoolProgress value) => Last = value;
    }
}

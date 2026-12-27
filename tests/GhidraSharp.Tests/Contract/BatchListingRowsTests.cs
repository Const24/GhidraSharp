using System.Security.Cryptography;
using System.Text;
using Const24.GhidraSharp.Mcp;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Protocol;
using Grpc.Core;

namespace Const24.GhidraSharp.Tests.Contract;

/// <summary>
/// The rows a batch writes of a binary's functions, their instructions and its strings, and where it opens the binary
/// from when it has a cache, on a server scripted to answer one way.
/// </summary>
public sealed class BatchListingRowsTests : IDisposable
{
    private readonly HashedBinary _binary = new();

    private static readonly BatchExtractorOptions OnlyTheNewFiles = new()
    {
        Decompile = new DecompileOptions { Enabled = false },
        Symbols = false,
        Anchors = new AnchorOptions { Enabled = false },
        Functions = true,
        Listing = true,
        Strings = true,
    };

    private readonly string _outDir = Directory.CreateTempSubdirectory("ghs_batch_listing_").FullName;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private string Stem => _binary.Sha256;

    public void Dispose()
    {
        Directory.Delete(_outDir, recursive: true);
        _binary.Dispose();
    }

    [Fact]
    public async Task A_function_is_a_row_with_its_shape_and_the_hash_of_its_masked_text()
    {
        var summary = await ExtractAsync(new ScriptedServer());

        Assert.Equal(
            [
                CodeFingerprint.TsvHeader,
                $"00001000\ta\t7\t2\tv2:{HashOf("CALL ADDR", "RET")}\tb1:{HashOfBytes(0xE8, 0xFB, 0x0F, 0x00, 0x00, 0xC3)}\t1\t2\thelper",
                $"00002000\tb\t3\t1\tv2:{HashOf("mov.l @(ADDR,pc),r1")}\tb1:{HashOfBytes(0xD1, 0x02)}\t1\t0\t",
            ],
            await LinesAsync(".functions.tsv"));
        Assert.Equal(2, summary.FingerprintedFunctions);
    }

    [Fact]
    public async Task An_instruction_is_a_row_with_its_bytes_its_text_and_what_masks_each_operand()
    {
        var summary = await ExtractAsync(new ScriptedServer());

        Assert.Equal(
            [
                BatchExtractor.ListingHeader,
                "00001000\t00001000\te8fb0f0000\tCALL\t0x00402000\tCALL ADDR\taddress+target\t[\"0x00402000\"]",
                "00001000\t00001005\tc3\tRET\t\tRET\t\t",
                "00002000\t00002000\td102\tmov.l\t@(0x1028,pc),r1\tmov.l @(ADDR,pc),r1\tpc_relative plain\t[\"@(0x1028,pc)\",\"r1\"]",
            ],
            await LinesAsync(".listing.tsv"));
        Assert.Equal(3, summary.ListedInstructions);
    }

    // What lets a reader with its own decoder check its mask against this one: the hash is of the column.
    [Fact]
    public async Task A_functions_hash_is_the_hash_of_its_masked_column()
    {
        await ExtractAsync(new ScriptedServer());

        var listing = (await LinesAsync(".listing.tsv")).Skip(1).Select(line => line.Split('\t')).ToList();
        foreach (var function in (await LinesAsync(".functions.tsv")).Skip(1).Select(line => line.Split('\t')))
        {
            var masked = listing.Where(row => row[0] == function[0]).Select(row => row[5]).ToArray();
            Assert.Equal("v2:" + HashOf(masked), function[4]);
        }
    }

    [Fact]
    public async Task A_function_whose_instructions_the_server_refused_is_a_row_with_no_hash_and_a_failure()
    {
        var summary = await ExtractAsync(new ScriptedServer { ListingRefusedAt = "00002000" });

        Assert.Equal("00002000\tb\t3\t0\t\t\t0\t0\t", (await LinesAsync(".functions.tsv"))[2]);
        Assert.DoesNotContain(await LinesAsync(".listing.tsv"), line => line.StartsWith("00002000\t", StringComparison.Ordinal));
        var failure = Assert.Single(summary.Failures);
        Assert.Equal((ExtractFailureKind.Listing, "00002000", "b"), (failure.Kind, failure.Address, failure.Name));
        Assert.Equal("listing\t00002000\tb\tGetInstructions failed: no instructions here", (await LinesAsync(".failures.tsv"))[1]);
        // Not a function the decompiler refused: the count beside DecompiledOk is of those.
        Assert.Equal(0, summary.DecompiledFailed);
    }

    // The server before this one sends no operands, and its listing would say every instruction has none.
    [Fact]
    public async Task A_listing_from_a_server_that_says_nothing_of_operands_is_refused_and_not_written()
    {
        var server = new ScriptedServer { SaysNothingOfOperands = true };

        await Assert.ThrowsAsync<GhidraServerTooOldException>(() => ExtractAsync(server));

        Assert.Empty(Directory.GetFiles(_outDir, "*.listing.tsv*"));
        // The fingerprints need only the masked text, which that server sends.
        var summary = await ExtractAsync(server, OnlyTheNewFiles with { Listing = false });
        Assert.Equal(2, summary.FingerprintedFunctions);
    }

    // The server masks what its operand pieces call an address; the library's pattern also takes a bracketed number,
    // and these rows said `plain` where `masked` had masked it: a reader masking by the words hashed them apart.
    [Fact]
    public async Task An_operand_has_a_mask_word_exactly_where_the_masked_column_changes_its_text()
    {
        await ExtractAsync(new ScriptedServer { AlsoInB = [RipRelativeLea, RelativeCallInBrackets, CallThroughRegister, AddressBesideThePc] });

        Assert.Equal(
            [
                ["@(0x1028,pc),r1", "mov.l @(ADDR,pc),r1", "pc_relative plain"],
                ["RCX,[0x1400c0538]", "LEA RCX,[ADDR]", "plain address"],
                ["PC[0x80001234]", "rcall PC[ADDR]", "plain address+target"],
                ["@r1", "jsr @r1", "target"],
                ["@(0x1030,pc),r0", "mova @(ADDR,pc),r0", "address+pc_relative plain"],
            ],
            (await LinesAsync(".listing.tsv")).Skip(1).Select(line => line.Split('\t')).Where(row => row[0] == "00002000").Select(row => row[4..7]));
    }

    // What lets a reader with its own decoder check its mask against this one, on the rows where the library's mask
    // and the server's masked text differ.
    [Fact]
    public async Task A_functions_hash_is_the_hash_of_its_masked_column_where_the_server_left_a_bracketed_number()
    {
        await ExtractAsync(new ScriptedServer { AlsoInB = [RipRelativeLea, RelativeCallInBrackets] });

        var masked = (await LinesAsync(".listing.tsv")).Skip(1).Select(line => line.Split('\t')).Where(row => row[0] == "00002000").Select(row => row[5]).ToArray();
        var codeHash = (await LinesAsync(".functions.tsv"))[2].Split('\t')[4];
        Assert.Equal("v2:" + HashOf(masked), codeHash);
        Assert.Equal(["mov.l @(ADDR,pc),r1", "LEA RCX,[ADDR]", "rcall PC[ADDR]"], masked);
    }

    // The words follow Ghidra's operands, and `sp!,{r4,lr}` is one: split at the commas, the words would not line up.
    [Fact]
    public async Task Each_operands_text_is_a_string_of_a_json_array_in_the_order_of_the_words()
    {
        string[] texts = ["sp!,{r4,lr}", "a \"quoted\" \\ text\twith a tab"];
        var instruction = new Protocol.Instruction
        {
            Address = "00002002",
            Mnemonic = "stmdb",
            Representation = "stmdb " + texts[0] + " " + texts[1],
            MaskedRepresentation = "stmdb " + texts[0] + " " + texts[1],
            RawBytes = Google.Protobuf.ByteString.CopyFrom(0x10, 0x40, 0x2d, 0xe9),
            Length = 4,
            Operands =
            {
                new ListingOperand { Text = texts[0], MaskedText = texts[0] },
                new ListingOperand { Text = texts[1], SeparatorBefore = " ", MaskedText = texts[1] },
            },
        };

        await ExtractAsync(new ScriptedServer { AlsoInB = [instruction] });

        var row = Assert.Single((await LinesAsync(".listing.tsv")).Skip(1), line => line.Split('\t')[1] == "00002002").Split('\t');
        Assert.Equal(texts, System.Text.Json.JsonSerializer.Deserialize<string[]>(row[7]));
        Assert.Equal(texts.Length, row[6].Split(' ').Length);
    }

    // A server between the operands and their separators says what masks each operand and not where it prints, and a
    // bracketed number between two of them could not be put on either.
    [Fact]
    public async Task A_listing_from_a_server_that_says_nothing_of_where_operands_print_is_refused_and_not_written()
    {
        var server = new ScriptedServer { SaysNothingOfWhereOperandsPrint = true };

        var refused = await Assert.ThrowsAsync<GhidraServerTooOldException>(() => ExtractAsync(server));

        Assert.Contains("00001000", refused.Message, StringComparison.Ordinal);
        Assert.Empty(Directory.GetFiles(_outDir, "*.listing.tsv*"));
    }

    // The server before charset and length sends neither, and every row would read as a string of no bytes.
    [Fact]
    public async Task Strings_from_a_server_that_says_nothing_of_their_charset_or_length_are_refused_and_not_written()
    {
        var server = new ScriptedServer { SaysNothingOfStrings = true };

        await Assert.ThrowsAsync<GhidraServerTooOldException>(() => ExtractAsync(server));

        Assert.Empty(Directory.GetFiles(_outDir, "*.tsv*"));
        var summary = await ExtractAsync(server, OnlyTheNewFiles with { Strings = false });
        Assert.Equal(2, summary.FingerprintedFunctions);
    }

    /// <summary>x86-64 prints a RIP-relative operand as the address it reaches, a plain number in brackets.</summary>
    private static Protocol.Instruction RipRelativeLea => new()
    {
        Address = "00002002",
        Mnemonic = "LEA",
        Representation = "LEA RCX,[0x1400c0538]",
        MaskedRepresentation = "LEA RCX,[0x1400c0538]",
        RawBytes = Google.Protobuf.ByteString.CopyFrom(0x48, 0x8d, 0x0d, 0xed, 0xf4, 0x0b, 0x00),
        Length = 7,
        Operands =
        {
            new ListingOperand { Text = "RCX", MaskedText = "RCX" },
            new ListingOperand { Text = "[0x1400c0538]", SeparatorBefore = ",", MaskedText = "[0x1400c0538]" },
        },
    };

    /// <summary>
    /// A relative call printed as AVR32 prints it, the brackets between the operands and not in the second one, and left
    /// unmasked by the server, as Ghidra 12.2 does not leave a real one: the case a match placed by where operands print is for.
    /// </summary>
    private static Protocol.Instruction RelativeCallInBrackets => new()
    {
        Address = "00002009",
        Mnemonic = "rcall",
        Representation = "rcall PC[0x80001234]",
        MaskedRepresentation = "rcall PC[0x80001234]",
        RawBytes = Google.Protobuf.ByteString.CopyFrom(0xe0, 0xa0, 0x00, 0x10),
        Length = 4,
        Operands =
        {
            new ListingOperand { Text = "PC", MaskedText = "PC" },
            new ListingOperand { Text = "0x80001234", SeparatorBefore = "[", MaskedText = "0x80001234", FlowTarget = true },
        },
    };

    /// <summary>A call through a register analysis resolved: SH-2 loads the callee from a literal pool and calls through r1.</summary>
    private static Protocol.Instruction CallThroughRegister => new()
    {
        Address = "0000200d",
        Mnemonic = "jsr",
        Representation = "jsr @r1",
        MaskedRepresentation = "jsr @r1",
        RawBytes = Google.Protobuf.ByteString.CopyFrom(0x41, 0x0b),
        Length = 2,
        Operands = { new ListingOperand { Text = "r1", SeparatorBefore = "@", MaskedText = "r1", FlowTarget = true } },
    };

    /// <summary>An operand the server says both prints an address and names the program counter, which no program run here has had.</summary>
    private static Protocol.Instruction AddressBesideThePc => new()
    {
        Address = "0000200f",
        Mnemonic = "mova",
        Representation = "mova @(0x1030,pc),r0",
        MaskedRepresentation = "mova @(ADDR,pc),r0",
        RawBytes = Google.Protobuf.ByteString.CopyFrom(0xC7, 0x08),
        Length = 2,
        Operands =
        {
            new ListingOperand { Text = "@(0x1030,pc)", IsAddress = true, PcRelative = true, MaskedText = "@(ADDR,pc)" },
            new ListingOperand { Text = "r0", SeparatorBefore = ",", MaskedText = "r0" },
        },
    };

    [Fact]
    public async Task A_string_is_a_row_on_one_line_whatever_its_text_holds()
    {
        var summary = await ExtractAsync(new ScriptedServer());

        Assert.Equal(
            [
                BatchExtractor.StringsHeader,
                "00003000\tUS-ASCII\t11\tconfig.ini\t00001000 00002000",
                "00003010\tUTF-16\t20\ta\\tb\\\\n\\nc\\r\\x00\\x1b\\u2028d\t",
            ],
            await LinesAsync(".strings.tsv"));
        Assert.Equal(2, summary.StringCount);
    }

    [Fact]
    public async Task A_file_that_was_not_asked_for_is_not_written()
    {
        await ExtractAsync(new ScriptedServer(), OnlyTheNewFiles with { Functions = false, Strings = false });

        Assert.Equal([Stem + ".failures.tsv", Stem + ".listing.tsv"], Directory.GetFiles(_outDir).Select(Path.GetFileName).Order());
    }

    [Fact]
    public async Task A_binary_is_imported_into_the_cache_once_and_opened_from_it_after()
    {
        var server = new ScriptedServer();
        var cached = OnlyTheNewFiles with { CacheDirectory = Path.Combine(_outDir, "cache") };

        var first = await ExtractAsync(server, cached);
        var second = await ExtractAsync(server, cached);

        Assert.False(first.FromCache);
        Assert.True(second.FromCache);
        var store = new AnalysisStore(cached.CacheDirectory);
        Assert.Equal([$"create {store.DirectoryFor(Stem)}", $"open scripted.bin in {store.GprPathFor(Stem)}"], server.Opens);
        Assert.Equal("x86:LE:64:default", store.ReadImportedAs(Stem)?.LanguageId);
    }

    // The holder may be an agent with unsaved work in the project, and the batch still owes the binary's rows.
    [Fact]
    public async Task A_cached_project_another_process_holds_is_left_alone_and_the_binary_analyzed_again()
    {
        var server = new ScriptedServer();
        var cached = OnlyTheNewFiles with { CacheDirectory = Path.Combine(_outDir, "cache") };
        await ExtractAsync(server, cached);
        server.ProjectIsHeld = true;

        var summary = await ExtractAsync(server, cached);

        Assert.True(summary.IsSuccess);
        Assert.False(summary.FromCache);
        Assert.Contains("another process", summary.CacheNote, StringComparison.Ordinal);
        Assert.Equal($"open {_binary.Path}", server.Opens[^1]);
        Assert.True(new AnalysisStore(cached.CacheDirectory).IsAnalyzed(Stem));
    }

    // Left there, the half-made project would be opened as a cached one by the next run.
    [Fact]
    public async Task An_import_that_failed_leaves_nothing_in_the_cache()
    {
        var server = new ScriptedServer { ImportFails = true };
        var cached = OnlyTheNewFiles with { CacheDirectory = Path.Combine(_outDir, "cache") };

        await Assert.ThrowsAsync<GhidraException>(() => ExtractAsync(server, cached));

        var store = new AnalysisStore(cached.CacheDirectory);
        Assert.False(store.IsAnalyzed(Stem));
        Assert.False(Directory.Exists(Path.Combine(store.DirectoryFor(Stem), "prog.rep")));
        Assert.Empty(store.FinishedKeys());
    }

    // The run hashed the file before any server opened it. Analyzed as its new bytes and kept under the hash of the
    // old ones, it would be another binary's analysis to every later run over those old bytes, as a cache hit.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_binary_written_between_its_hash_and_its_import_fails_and_nothing_is_kept_under_the_old_hash(bool cache)
    {
        var path = _binary.Path;
        var server = new ScriptedServer { OnImport = () => File.WriteAllBytesAsync(path, [9, 9, 9]) };
        var options = OnlyTheNewFiles with { CacheDirectory = cache ? Path.Combine(_outDir, "cache") : null };

        var changed = await Assert.ThrowsAsync<IOException>(() => ExtractAsync(server, options));

        Assert.Contains(Stem, changed.Message, StringComparison.Ordinal);
        Assert.Contains(AnalysisStore.Sha256OfFile(path), changed.Message, StringComparison.Ordinal);
        Assert.Empty(Directory.GetFiles(_outDir));
        if (cache)
        {
            var store = new AnalysisStore(options.CacheDirectory!);
            Assert.False(store.IsAnalyzed(Stem));
            Assert.Empty(store.FinishedKeys());
        }
    }

    // Ghidra makes a project only at an absolute path, and a caller's `CacheDirectory = "analyses"` failed every binary.
    [Fact]
    public async Task A_relative_cache_directory_is_the_folder_of_that_name_in_the_current_directory()
    {
        var relative = "ghs_relative_cache_" + Guid.NewGuid().ToString("N");
        var absolute = Path.GetFullPath(relative);
        try
        {
            var server = new ScriptedServer();
            var cached = OnlyTheNewFiles with { CacheDirectory = relative };

            var first = await ExtractAsync(server, cached);
            var second = await ExtractAsync(server, cached);

            var store = new AnalysisStore(absolute);
            Assert.Equal([$"create {store.DirectoryFor(Stem)}", $"open scripted.bin in {store.GprPathFor(Stem)}"], server.Opens);
            Assert.False(first.FromCache);
            Assert.True(second.FromCache);
        }
        finally
        {
            if (Directory.Exists(absolute))
            {
                Directory.Delete(absolute, recursive: true);
            }
        }
    }

    // The holder's project is not read, so what was analyzed is the file as the server read it then, and it is hashed again.
    [Fact]
    public async Task A_held_projects_binary_written_while_it_is_analyzed_again_fails()
    {
        var path = _binary.Path;
        var cached = OnlyTheNewFiles with { CacheDirectory = Path.Combine(_outDir, "cache") };
        await ExtractAsync(new ScriptedServer(), cached);
        var server = new ScriptedServer { ProjectIsHeld = true, OnImport = () => File.WriteAllBytesAsync(path, [9, 9, 9]) };

        var changed = await Assert.ThrowsAsync<IOException>(() => ExtractAsync(server, cached));

        Assert.Equal($"open {path}", server.Opens[^1]);
        Assert.Contains(Stem, changed.Message, StringComparison.Ordinal);
        Assert.Contains(AnalysisStore.Sha256OfFile(path), changed.Message, StringComparison.Ordinal);
    }

    // The lock makes two openers of one new binary make one project, and while it is held every open of that binary that needs
    // it waits, the MCP server's cold opens among them. Analyzing a held project's binary again writes nothing into the store,
    // and it kept the lock for the whole length of an analysis.
    [Fact]
    public async Task The_import_lock_is_held_for_the_import_and_let_go_before_a_held_projects_binary_is_analyzed_again()
    {
        var cache = Path.Combine(_outDir, "cache");
        var store = new AnalysisStore(cache);
        List<bool> free = [];
        var server = new ScriptedServer { OnImport = async () => free.Add(await ImportLockIsFreeAsync(store)) };
        var cached = OnlyTheNewFiles with { CacheDirectory = cache };

        await ExtractAsync(server, cached);
        server.ProjectIsHeld = true;
        var held = await ExtractAsync(server, cached);

        Assert.False(held.FromCache);
        Assert.Equal([false, true], free);
    }

    // It may hold saved markup, so it is moved aside whole rather than deleted, and the binary is imported again.
    [Fact]
    public async Task A_damaged_project_in_the_cache_is_moved_aside_and_the_binary_imported_again()
    {
        var cache = Path.Combine(_outDir, "cache");
        var store = new AnalysisStore(cache);
        var database = MakeEntry(store, damaged: true);
        var server = new ScriptedServer();

        var summary = await ExtractAsync(server, OnlyTheNewFiles with { CacheDirectory = cache });

        Assert.False(summary.FromCache);
        Assert.Equal([$"create {store.DirectoryFor(Stem)}"], server.Opens);
        var aside = Assert.Single(Directory.GetDirectories(Path.Combine(cache, "quarantine")));
        Assert.Contains(aside, summary.CacheNote, StringComparison.Ordinal);
        Assert.True(File.Exists(Path.Combine(aside, Path.GetRelativePath(store.DirectoryFor(Stem), database))));
        Assert.Equal("GhidraSharp BatchExtractor", store.ReadImportedBy(Stem)?.Client);
    }

    // A batch writes no journal line, so an MCP server reading its journal alone took the project a batch made for the one its
    // saves went into: the rename read as in it, and replay_markup went unnamed.
    [Theory]
    [InlineData("damaged")]
    [InlineData("moved out")]
    [InlineData("wiped")]
    public async Task A_project_a_batch_made_reads_to_the_mcp_server_as_one_without_the_markup_saved_before(string how)
    {
        var cache = Path.Combine(_outDir, "cache");
        var store = new PersistStore(cache);
        using var journal = new MarkupJournal(Path.Combine(_outDir, "journal"));
        var byTheServer = AnalysisStore.ImportProvenance.OfThisProcess("an mcp client 1.0");
        var imported = new ImportOutcome(
            Analyzed: true, FunctionsBeforeAnalysis: 0, FunctionsAfterAnalysis: 2, Program: "scripted.bin",
            Processor: "x86:LE:64:default", Compiler: "gcc", Base: "0", Entry: null, EngineVersion: "12.2");
        await journal.AppendImportAsync(Stem, imported with { ImportedAt = byTheServer.At });
        MakeEntry(store, damaged: how == "damaged", byTheServer);
        await journal.AppendWritableOpenAsync(Stem);
        await journal.AppendRenameAsync(Stem, "1000", "FUN_1000", "parse");
        await journal.AppendSaveAsync(Stem, "12.2");
        // The server's own import, read from both records.
        Assert.Null(MarkupSummary.Of(await journal.ReadAsync(Stem, Ct), store, Stem).UnrecordedImport);
        if (how == "moved out")
        {
            Directory.Move(store.DirectoryFor(Stem), Path.Combine(_outDir, "moved"));
        }
        else if (how == "wiped")
        {
            Directory.Delete(cache, recursive: true);
        }

        await ExtractAsync(new ScriptedServer(), OnlyTheNewFiles with { CacheDirectory = cache });
        var prior = MarkupSummary.Of(await journal.ReadAsync(Stem, Ct), store, Stem);

        Assert.Equal((1, 1, true), (prior.Edits, prior.BeforeLastImport, prior.FreshlyImported));
        Assert.Equal("GhidraSharp BatchExtractor", prior.UnrecordedImport?.Client);
        Assert.Contains("replay_markup puts it back", prior.Note, StringComparison.Ordinal);
        string[] setAside = how == "damaged" ? [MarkupSummary.SetAsideElsewhere] : [];
        Assert.Equal(setAside, prior.Quarantined.Select(q => q.Reason));
    }

    private async Task<bool> ImportLockIsFreeAsync(AnalysisStore store)
    {
        using var give = new CancellationTokenSource(TimeSpan.FromMilliseconds(500));
        try
        {
            using var taken = await store.AcquireImportLockAsync(Stem, give.Token);
            return true;
        }
        catch (OperationCanceledException)
        {
            return false;
        }
    }

    // The entry another client's import left, with a program in its project. Damaged, its index is empty, which is what a
    // JVM killed mid-save leaves. Returns the program's database file.
    private string MakeEntry(AnalysisStore store, bool damaged, AnalysisStore.ImportProvenance? importedBy = null)
    {
        var dir = store.DirectoryFor(Stem);
        var rep = Path.Combine(dir, "prog.rep");
        Directory.CreateDirectory(Path.Combine(rep, "idata"));
        Directory.CreateDirectory(Path.Combine(rep, "data", "00"));
        File.WriteAllText(Path.Combine(rep, "project.prp"), "");
        File.WriteAllText(Path.Combine(rep, "idata", "~index.dat"), damaged ? "" : "index");
        var database = Path.Combine(rep, "data", "00", "~00000000.db.gbf");
        File.WriteAllBytes(database, [1, 2, 3]);
        File.WriteAllText(Path.Combine(dir, "prog.gpr"), "");
        store.SaveProgramName(Stem, "scripted.bin");
        store.SaveImportRecord(Stem, [], "0.8.0", null, importedBy ?? AnalysisStore.ImportProvenance.OfThisProcess("an mcp client 1.0"));
        return database;
    }

    private async Task<BinaryExtractSummary> ExtractAsync(ScriptedServer server, BatchExtractorOptions? options = null)
    {
        await using var host = await FakeServer.StartAsync(server);
        return await BatchExtractor.ExtractOneAsync(host.Client, _binary.Path, Stem, _outDir, options ?? OnlyTheNewFiles, [], Ct);
    }

    private Task<string[]> LinesAsync(string extension) => File.ReadAllLinesAsync(Path.Combine(_outDir, Stem + extension), Ct);

    private static string HashOfBytes(params byte[] instructionBytes) =>
        Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(instructionBytes))[..16];

    private static string HashOf(params string[] maskedLines) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join('\n', maskedLines))))[..16];

    /// <summary>Two functions, three instructions and two strings, and a project folder where a real server would make one.</summary>
    private sealed class ScriptedServer : CurrentWireFake
    {
        public string? ListingRefusedAt { get; init; }

        public bool ImportFails { get; init; }

        public bool SaysNothingOfOperands { get; init; }

        /// <summary>Operands with their text and flags only, as a server before the separators and masked texts sends them.</summary>
        public bool SaysNothingOfWhereOperandsPrint { get; init; }

        /// <summary>Strings with no charset and no length, as a server before those fields sends them.</summary>
        public bool SaysNothingOfStrings { get; init; }

        /// <summary>Instructions after the one of function <c>b</c>.</summary>
        public Protocol.Instruction[] AlsoInB { get; init; } = [];

        public bool ProjectIsHeld { get; set; }

        /// <summary>Run as the server reads the file, on either way in: what a writer of the file does in the meantime.</summary>
        public Func<Task>? OnImport { get; init; }

        public List<string> Opens { get; } = [];

        private static OpenProgramReply Opened => new()
        {
            Success = true,
            ProgramName = "scripted.bin",
            LanguageId = "x86:LE:64:default",
            ImageBase = 0x1000,
            FunctionCount = 2,
        };

        public override Task<PingReply> Ping(PingRequest request, ServerCallContext context) =>
            Task.FromResult(new PingReply { GhidraVersion = "12.2", ServerVersion = "0.8.0", WireRevision = GhidraClient.WireRevision });

        public override async Task<OpenProgramReply> OpenProgram(OpenProgramRequest request, ServerCallContext context)
        {
            Opens.Add(request.ProjectPath.Length == 0 ? $"open {request.ProgramPath}" : $"open {request.ProgramPath} in {request.ProjectPath}");
            if (request.ProjectPath.Length == 0 && OnImport is not null)
            {
                await OnImport();
            }
            return request.ProjectPath.Length > 0 && ProjectIsHeld
                ? new OpenProgramReply { Success = false, Error = "LockException: Unable to lock project! " + request.ProjectPath }
                : Opened;
        }

        // The files Ghidra leaves for a project that holds a program, as far as the store looks at them.
        public override async Task<OpenProgramReply> CreateProject(CreateProjectRequest request, ServerCallContext context)
        {
            Opens.Add($"create {request.ProjectLocation}");
            var rep = Path.Combine(request.ProjectLocation, request.ProjectName + ".rep");
            Directory.CreateDirectory(Path.Combine(rep, "data"));
            File.WriteAllText(Path.Combine(rep, "project.prp"), "");
            if (ImportFails)
            {
                return new OpenProgramReply { Success = false, Error = "LoadException: No load spec found" };
            }
            File.WriteAllText(Path.Combine(request.ProjectLocation, request.ProjectName + ".gpr"), "");
            if (OnImport is not null)
            {
                await OnImport();
            }
            return Opened;
        }

        public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context)
        {
            var reply = new ListFunctionsReply { Success = true };
            reply.Functions.Add(new FunctionInfo
            {
                Name = "a",
                EntryAddress = "00001000",
                Size = 7,
                Body = { new Protocol.AddressRange { Start = "00001000", End = "00001006" } },
            });
            reply.Functions.Add(new FunctionInfo
            {
                Name = "b",
                EntryAddress = "00002000",
                Size = 3,
                Body = { new Protocol.AddressRange { Start = "00002000", End = "00002002" } },
            });
            if (request.IncludeCalls)
            {
                reply.Functions[0].Calls.AddRange(["helper", "FUN_00402000"]);
                reply.Functions[0].CallEntries.AddRange(["00404000", "00402000"]);
            }
            return Task.FromResult(reply);
        }

        public override Task<InstructionsReply> GetInstructions(InstructionsRequest request, ServerCallContext context)
        {
            if (request.Address == ListingRefusedAt)
            {
                return Task.FromResult(new InstructionsReply { Success = false, Error = "no instructions here" });
            }
            var reply = new InstructionsReply { Success = true };
            if (request.Address == "00001000")
            {
                reply.Instructions.Add(new Protocol.Instruction
                {
                    Address = "00001000",
                    Mnemonic = "CALL",
                    Representation = "CALL 0x00402000",
                    MaskedRepresentation = "CALL ADDR",
                    RawBytes = Google.Protobuf.ByteString.CopyFrom(0xE8, 0xFB, 0x0F, 0x00, 0x00),
                    Length = 5,
                    Operands = { new ListingOperand { Text = "0x00402000", IsAddress = true, FlowTarget = true, MaskedText = "ADDR" } },
                });
                reply.Instructions.Add(new Protocol.Instruction
                {
                    Address = "00001005",
                    Mnemonic = "RET",
                    Representation = "RET",
                    MaskedRepresentation = "RET",
                    RawBytes = Google.Protobuf.ByteString.CopyFrom(0xC3),
                    Length = 1,
                });
            }
            else
            {
                reply.Instructions.Add(new Protocol.Instruction
                {
                    Address = "00002000",
                    Mnemonic = "mov.l",
                    Representation = "mov.l @(0x1028,pc),r1",
                    MaskedRepresentation = "mov.l @(ADDR,pc),r1",
                    RawBytes = Google.Protobuf.ByteString.CopyFrom(0xD1, 0x02),
                    Length = 2,
                    Operands =
                    {
                        new ListingOperand { Text = "@(0x1028,pc)", PcRelative = true, MaskedText = "@(ADDR,pc)" },
                        new ListingOperand { Text = "r1", SeparatorBefore = ",", MaskedText = "r1" },
                    },
                });
                reply.Instructions.Add(AlsoInB);
            }
            foreach (var instruction in reply.Instructions)
            {
                if (SaysNothingOfOperands)
                {
                    instruction.Operands.Clear();
                }
                if (SaysNothingOfWhereOperandsPrint)
                {
                    foreach (var operand in instruction.Operands)
                    {
                        operand.SeparatorBefore = "";
                        operand.MaskedText = "";
                    }
                }
            }
            return Task.FromResult(reply);
        }

        public override Task<FindStringsReply> FindStrings(FindStringsRequest request, ServerCallContext context)
        {
            var reply = new FindStringsReply { Success = true, SearchedStrings = 2 };
            if (request.Limit > 1)
            {
                reply.Strings.Add(new FoundStringInfo
                {
                    Address = "00003000",
                    Text = "config.ini",
                    Charset = "US-ASCII",
                    Length = 11,
                    XrefFrom = { "00001000", "00002000" },
                });
                reply.Strings.Add(new FoundStringInfo
                {
                    Address = "00003010",
                    Text = "a\tb\\n\nc\r\0\u001b\u2028d",
                    IsUnicode = true,
                    Charset = "UTF-16",
                    Length = 20,
                });
            }
            if (SaysNothingOfStrings)
            {
                foreach (var found in reply.Strings)
                {
                    found.Charset = "";
                    found.Length = 0;
                }
            }
            return Task.FromResult(reply);
        }

        public override Task<AckReply> CloseProgram(CloseProgramRequest request, ServerCallContext context) =>
            Task.FromResult(new AckReply { Success = true });
    }
}

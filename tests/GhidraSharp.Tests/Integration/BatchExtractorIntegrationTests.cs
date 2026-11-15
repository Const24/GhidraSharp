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
        Assert.Equal(
            [stem + ".failures.tsv", stem + ".functions.tsv", stem + ".listing.tsv", stem + ".strings.tsv"],
            Directory.GetFiles(outDir, stem + "*").Select(Path.GetFileName).Order(StringComparer.Ordinal));
        Assert.Equal(5, Directory.GetFiles(outDir).Length);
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
            Assert.Equal(masked.Length.ToString(System.Globalization.CultureInfo.InvariantCulture), function[3]);
            var hash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join('\n', masked))))[..16];
            Assert.Equal("v2:" + hash, function[4]);
        }

        // `use` calls three imports: each call's operand prints an address, a call goes there, and the mask took it.
        var use = Assert.Single(functions, row => row[1] == "use");
        var calls = listing.Where(row => row[0] == use[0] && row[3] == "CALL").ToList();
        Assert.Equal(3, calls.Count);
        Assert.All(calls, row => Assert.Equal("address+target", row[6]));
        Assert.All(calls, row => Assert.NotEqual(row[3] + " " + row[4], row[5]));
        Assert.Equal("3", use[5]);
        // A return has no operand, and so no word for one.
        Assert.Contains(listing, row => row[0] == use[0] && row[3] == "RET" && row[4].Length == 0 && row[6].Length == 0);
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

    private static async Task<List<string[]>> RowsAsync(string directory, string file, string header)
    {
        var lines = await File.ReadAllLinesAsync(Path.Combine(directory, file), Ct);
        Assert.Equal(header, lines[0]);
        return [.. lines.Skip(1).Select(line => line.Split('\t'))];
    }

    // Progress<T> posts its reports, and the last could land after the run returned.
    private sealed class LastProgress : IProgress<PoolProgress>
    {
        public PoolProgress Last { get; private set; }

        public void Report(PoolProgress value) => Last = value;
    }
}

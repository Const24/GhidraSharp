namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// What <see cref="BatchExtractor"/> writes for a real binary: one row for each reference to an import,
/// and a row for the function the decompiler refused beside the code of the others.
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
}

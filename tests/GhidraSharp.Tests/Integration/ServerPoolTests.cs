namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// Drives a real <see cref="GhidraServerPool"/> of spawned servers. Uses the <c>stub</c> engine
/// (GHIDRASHARP_ENGINE=stub) so no Ghidra is needed — only a JDK and the launch argfile
/// (run <c>server/gradlew writeServerArgs</c>). Skipped otherwise.
/// </summary>
// Serialize the server-spawning integration classes: ServerPoolTests sets the process-global
// GHIDRASHARP_ENGINE, which must not race with EngineIntegrationTests' real-Ghidra servers.
[CollectionDefinition("Ghidra servers", DisableParallelization = true)]
public sealed class GhidraServerCollection { }

[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class ServerPoolTests
{
    private sealed class Recorder : IProgress<PoolProgress>
    {
        private readonly Lock _lock = new();
        public PoolProgress Last { get; private set; }
        public int Reports { get; private set; }
        public void Report(PoolProgress value)
        {
            lock (_lock) { Last = value; Reports++; }
        }
    }

    [Fact]
    public async Task Pool_runs_every_item_across_servers_and_reports_progress()
    {
        var (ok, reason, argFile) = Gate();
        Prerequisite.Require(ok, reason);
        using var _ = StubEngine();

        await using var pool = await GhidraServerPool.StartAsync(
            2, new GhidraServerOptions { ArgFile = argFile }, TestContext.Current.CancellationToken);
        Assert.Equal(2, pool.Size);

        var progress = new Recorder();
        var results = await pool.ForEachAsync(
            Enumerable.Range(0, 6),
            async (client, _, ct) => await client.PingAsync(ct),
            progress,
            TestContext.Current.CancellationToken);

        Assert.Equal(6, results.Count);
        Assert.All(results, r => Assert.True(r.IsSuccess));
        Assert.Equal(new PoolProgress(6, 6, 0), progress.Last);
    }

    [Fact]
    public async Task Pool_captures_per_item_errors_and_keeps_going()
    {
        var (ok, reason, argFile) = Gate();
        Prerequisite.Require(ok, reason);
        using var _ = StubEngine();

        await using var pool = await GhidraServerPool.StartAsync(
            2, new GhidraServerOptions { ArgFile = argFile }, TestContext.Current.CancellationToken);

        var results = await pool.ForEachAsync(Enumerable.Range(0, 6), async (client, i, ct) =>
        {
            await client.PingAsync(ct);
            if (i % 2 == 0)
            {
                throw new InvalidOperationException($"boom {i}");
            }
        }, ct: TestContext.Current.CancellationToken);

        Assert.Equal(3, results.Count(r => r.IsSuccess));   // odd items
        Assert.Equal(3, results.Count(r => !r.IsSuccess));  // even items threw
        Assert.All(results.Where(r => !r.IsSuccess), r => Assert.IsType<InvalidOperationException>(r.Error));
    }

    [Fact]
    public async Task A_crashed_server_is_restarted_and_the_batch_finishes()
    {
        var (ok, reason, argFile) = Gate();
        Prerequisite.Require(ok, reason);
        using var _ = StubEngine();

        await using var pool = await GhidraServerPool.StartAsync(
            1, new GhidraServerOptions { ArgFile = argFile }, TestContext.Current.CancellationToken);
        var killed = false;

        var results = await pool.ForEachAsync(Enumerable.Range(0, 4), async (client, i, ct) =>
        {
            if (i == 1 && !killed)
            {
                killed = true;
                pool.Servers[0].Kill(); // crash the only server mid-batch
            }
            await client.PingAsync(ct); // fails on the dead server -> pool restarts + retries once
        }, ct: TestContext.Current.CancellationToken);

        Assert.True(killed);
        Assert.Equal(4, results.Count);
        Assert.All(results, r => Assert.True(r.IsSuccess)); // item 1 succeeds after restart
    }

    // The worker that meets the third failed restart rethrows it, so the batch's wait faulted with that exception rather
    // than a cancellation, and the count of finished items, which says whether to re-run or look at the host, was lost.
    [Fact]
    public async Task A_batch_ended_by_failed_restarts_says_how_many_items_had_completed()
    {
        var (ok, reason, argFile) = Gate();
        Prerequisite.Require(ok, reason);
        using var _ = StubEngine();
        var ct = TestContext.Current.CancellationToken;
        var folder = Directory.CreateTempSubdirectory("ghidrasharp-pool-").FullName;
        try
        {
            // A copy the pool starts from and cannot restart from once it is gone: an install unmounted under a batch.
            var copy = Path.Combine(folder, "ghidrasharp-java.args");
            File.Copy(argFile, copy);
            await using var pool = await GhidraServerPool.StartAsync(1, new GhidraServerOptions { ArgFile = copy }, ct);
            File.Delete(copy);
            var killed = false;

            // Item 0 finishes; items 1 and 2 fail on the first two failed restarts, and item 3 meets the third.
            var ended = await Assert.ThrowsAnyAsync<InvalidOperationException>(() => pool.ForEachAsync(Enumerable.Range(0, 5), async (client, i, token) =>
            {
                if (i == 1 && !killed)
                {
                    killed = true;
                    pool.Servers[0].Kill();
                }
                await client.PingAsync(token);
            }, ct: ct));

            Assert.Contains("3 times in a row", ended.Message, StringComparison.Ordinal);
            Assert.EndsWith("3 of 5 items had completed.", ended.Message, StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public async Task Canceling_a_batch_stops_it_instead_of_failing_every_remaining_item()
    {
        // Cancellation has to surface as OperationCanceledException, which the pool's filters match, not as
        // RpcException(Cancelled), or a canceled batch records every queued item as a failure. The cancel
        // goes through a real RPC, so this does not hold the drain loop's own check of the token.
        var (ok, reason, argFile) = Gate();
        Prerequisite.Require(ok, reason);
        using var _ = StubEngine();

        await using var pool = await GhidraServerPool.StartAsync(
            1, new GhidraServerOptions { ArgFile = argFile }, TestContext.Current.CancellationToken);
        using var cts = new CancellationTokenSource();
        var started = 0;

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pool.ForEachAsync(
            Enumerable.Range(0, 200),
            async (client, i, ct) =>
            {
                if (Interlocked.Increment(ref started) == 1)
                {
                    await cts.CancelAsync();
                }
                await client.PingAsync(ct);
            },
            ct: cts.Token));

        // The point is that it stopped, not that it stopped at any exact item.
        Assert.True(started < 200, $"the batch drained {started} of 200 items after cancellation");
    }

    [Fact]
    public async Task A_body_that_ignores_its_token_does_not_keep_the_batch_running()
    {
        // The sibling test above cancels through a real RPC, so the call itself throws and the worker
        // dies on that — it passes with or without the drain-loop check. This one is the drain-loop
        // check's own case: a body that never looks at its token. Without the check the queue is
        // already full, so all 200 items run to completion after cancellation.
        var (ok, reason, argFile) = Gate();
        Prerequisite.Require(ok, reason);
        using var _ = StubEngine();

        await using var pool = await GhidraServerPool.StartAsync(
            1, new GhidraServerOptions { ArgFile = argFile }, TestContext.Current.CancellationToken);
        using var cts = new CancellationTokenSource();
        var ran = 0;

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pool.ForEachAsync(
            Enumerable.Range(0, 200),
            async (client, i, token) =>
            {
                if (Interlocked.Increment(ref ran) == 1)
                {
                    await cts.CancelAsync();
                }
                // deliberately ignores `token`
            },
            ct: cts.Token));

        Assert.True(ran < 200, $"the batch ran {ran} of 200 token-ignoring items after cancellation");
    }

    [Fact]
    public async Task One_batch_at_a_time_per_pool()
    {
        // A second concurrent batch would put two items on one server, and a server holds ONE
        // program: the second open swaps the program under the first item, whose output is then
        // written from the wrong binary with no error anywhere.
        var (ok, reason, argFile) = Gate();
        Prerequisite.Require(ok, reason);
        using var _ = StubEngine();

        await using var pool = await GhidraServerPool.StartAsync(
            1, new GhidraServerOptions { ArgFile = argFile }, TestContext.Current.CancellationToken);
        var ct = TestContext.Current.CancellationToken;
        var firstBatchEntered = new TaskCompletionSource();
        var releaseFirstBatch = new TaskCompletionSource();

        var first = pool.ForEachAsync(Enumerable.Range(0, 1), async (client, i, token) =>
        {
            firstBatchEntered.SetResult();
            await releaseFirstBatch.Task;
        }, ct: ct);

        await firstBatchEntered.Task;
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => pool.ForEachAsync(Enumerable.Range(0, 1), (client, i, token) => Task.CompletedTask, ct: ct));

        releaseFirstBatch.SetResult();
        Assert.All(await first, r => Assert.True(r.IsSuccess));
    }

    [Fact]
    public async Task BatchExtractor_turns_pool_errors_into_failure_summaries_in_input_order()
    {
        var (ok, reason, argFile) = Gate();
        Prerequisite.Require(ok, reason);
        using var _ = StubEngine();

        // The stub engine fails OpenProgram, so every item takes the pool-error path:
        // RunAsync must still yield one summary per input, in input order, carrying the
        // error message the pool recorded.
        var outDir = Directory.CreateTempSubdirectory("ghs_batch_").FullName;
        try
        {
            string[] paths = [Binary(outDir, "first.bin", 1), Binary(outDir, "second.bin", 2), Binary(outDir, "third.bin", 3)];
            await using var pool = await GhidraServerPool.StartAsync(
                2, new GhidraServerOptions { ArgFile = argFile }, TestContext.Current.CancellationToken);
            var summaries = await BatchExtractor.RunAsync(
                pool, paths, outDir, ct: TestContext.Current.CancellationToken);

            Assert.Equal(paths, summaries.Select(s => s.Path));
            Assert.Equal(paths.Select(AnalysisStore.Sha256OfFile), summaries.Select(s => s.OutputStem));
            Assert.All(summaries, s =>
            {
                Assert.NotNull(s.Error);
                Assert.Contains("OpenProgram failed", s.Error, StringComparison.Ordinal);
                var row = Assert.Single(File.ReadAllLines(Path.Combine(outDir, s.OutputStem + ".failures.tsv")).Skip(1));
                Assert.StartsWith("binary\t\t\t", row, StringComparison.Ordinal);
                Assert.Contains("OpenProgram failed", row, StringComparison.Ordinal);
            });
        }
        finally
        {
            Directory.Delete(outDir, recursive: true);
        }
    }

    [Fact]
    public async Task BatchExtractor_gives_each_path_a_row_of_the_index_and_the_same_bytes_one_analysis()
    {
        var (ok, reason, argFile) = Gate();
        Prerequisite.Require(ok, reason);
        using var _ = StubEngine();

        var outDir = Directory.CreateTempSubdirectory("ghs_batch_").FullName;
        try
        {
            var first = Binary(outDir, "first.bin", 1);
            var missing = Path.Combine(outDir, "missing.bin");
            var copy = Binary(outDir, "copy.bin", 1);
            var sha = AnalysisStore.Sha256OfFile(first);
            var progress = new Recorder();
            await using var pool = await GhidraServerPool.StartAsync(
                1, new GhidraServerOptions { ArgFile = argFile }, TestContext.Current.CancellationToken);

            var summaries = await BatchExtractor.RunAsync(
                pool, [first, missing, copy], outDir, progress: progress, ct: TestContext.Current.CancellationToken);

            Assert.Equal([sha, "", sha], summaries.Select(s => s.OutputStem));
            Assert.Equal([first, missing, copy], summaries.Select(s => s.Path));
            // One binary went to a server, and it has the one failures file: the path that could not be read has no stem
            // to name a file by.
            Assert.Equal(new PoolProgress(1, 1, 1), progress.Last);
            Assert.Equal([sha + ".failures.tsv"], Directory.GetFiles(outDir, "*.failures.tsv").Select(Path.GetFileName));

            var index = File.ReadAllLines(Path.Combine(outDir, BatchExtractor.IndexFileName));
            Assert.Equal(4, index.Length);
            Assert.Equal(BatchExtractor.IndexHeader, index[0]);
            Assert.StartsWith($"{sha}\t{first}\t4\t\t\tfailed: ", index[1], StringComparison.Ordinal);
            Assert.Contains("OpenProgram failed", index[1], StringComparison.Ordinal);
            Assert.StartsWith($"\t{missing}\t\t\t\tfailed: could not read the binary: ", index[2], StringComparison.Ordinal);
            Assert.StartsWith($"{sha}\t{copy}\t4\t\t\tfailed: ", index[3], StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(outDir, recursive: true);
        }
    }

    [Fact]
    public async Task BatchExtractor_keeps_the_rows_of_the_index_an_earlier_run_wrote_for_other_paths()
    {
        var (ok, reason, argFile) = Gate();
        Prerequisite.Require(ok, reason);
        using var _ = StubEngine();

        var outDir = Directory.CreateTempSubdirectory("ghs_batch_").FullName;
        try
        {
            var first = Binary(outDir, "first.bin", 1);
            var second = Binary(outDir, "second.bin", 2);
            var ct = TestContext.Current.CancellationToken;
            await using var pool = await GhidraServerPool.StartAsync(1, new GhidraServerOptions { ArgFile = argFile }, ct);

            await BatchExtractor.RunAsync(pool, [first], outDir, ct: ct);
            await BatchExtractor.RunAsync(pool, [second], outDir, ct: ct);
            Assert.Equal([first, second], IndexedPaths(outDir));

            // A path run again has one row, the later one.
            await BatchExtractor.RunAsync(pool, [first], outDir, ct: ct);
            Assert.Equal([second, first], IndexedPaths(outDir));
        }
        finally
        {
            Directory.Delete(outDir, recursive: true);
        }
    }

    // Files named by their bytes let two output folders be merged without a clash, and their indexes by putting one after
    // the other: a path both folders had then has two rows, and a run not given that path kept both.
    [Fact]
    public async Task BatchExtractor_keeps_one_row_of_a_path_an_earlier_index_has_twice()
    {
        var (ok, reason, argFile) = Gate();
        Prerequisite.Require(ok, reason);
        using var _ = StubEngine();

        var outDir = Directory.CreateTempSubdirectory("ghs_batch_").FullName;
        try
        {
            var first = Binary(outDir, "first.bin", 1);
            var second = Binary(outDir, "second.bin", 2);
            string older = new('a', 64), newer = new('b', 64);
            File.WriteAllText(
                Path.Combine(outDir, BatchExtractor.IndexFileName),
                $"{BatchExtractor.IndexHeader}\n{older}\t{first}\t4\t\t\tok\n{newer}\t{first}\t4\t\t\tok\n");
            var ct = TestContext.Current.CancellationToken;
            await using var pool = await GhidraServerPool.StartAsync(1, new GhidraServerOptions { ArgFile = argFile }, ct);

            await BatchExtractor.RunAsync(pool, [second], outDir, ct: ct);

            Assert.Equal([first, second], IndexedPaths(outDir));
            Assert.StartsWith(newer + "\t", File.ReadAllLines(Path.Combine(outDir, BatchExtractor.IndexFileName))[1], StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(outDir, recursive: true);
        }
    }

    // A file system that folds case, as NTFS and APFS do by default, opens one file under either spelling: two rows would be
    // one file twice, and after an edit run under one spelling the other row would keep a hash and a size the file no longer has.
    [Fact]
    public async Task BatchExtractor_gives_a_file_one_row_of_the_index_under_two_spellings_of_its_path()
    {
        Assert.SkipWhen(OperatingSystem.IsLinux(), "ext4, Linux's usual file system, keeps paths differing in case apart");
        var (ok, reason, argFile) = Gate();
        Prerequisite.Require(ok, reason);
        using var _ = StubEngine();

        var outDir = Directory.CreateTempSubdirectory("ghs_batch_").FullName;
        try
        {
            var first = Binary(outDir, "first.bin", 1);
            var shouted = Path.Combine(outDir, "FIRST.BIN");
            var second = Binary(outDir, "second.bin", 2);
            var ct = TestContext.Current.CancellationToken;
            await using var pool = await GhidraServerPool.StartAsync(1, new GhidraServerOptions { ArgFile = argFile }, ct);

            await BatchExtractor.RunAsync(pool, [first, second], outDir, ct: ct);
            await BatchExtractor.RunAsync(pool, [shouted], outDir, ct: ct);
            Assert.Equal([second, shouted], IndexedPaths(outDir));

            // Within one run too.
            var oneRun = Path.Combine(outDir, "one run");
            await BatchExtractor.RunAsync(pool, [first, shouted], oneRun, ct: ct);
            Assert.Equal([shouted], IndexedPaths(oneRun));
        }
        finally
        {
            Directory.Delete(outDir, recursive: true);
        }
    }

    // A folder lists its entries, and no folder lists the drive it is on, so the stored names cannot spell a drive letter.
    [Fact]
    public async Task BatchExtractor_gives_a_file_one_row_of_the_index_under_either_case_of_its_drive_letter()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "only Windows names a volume by a drive letter");
        var (ok, reason, argFile) = Gate();
        Prerequisite.Require(ok, reason);
        using var _ = StubEngine();

        var outDir = Directory.CreateTempSubdirectory("ghs_batch_").FullName;
        try
        {
            var first = Binary(outDir, "first.bin", 1);
            var lowered = char.ToLowerInvariant(first[0]) + first[1..];
            var raised = char.ToUpperInvariant(first[0]) + first[1..];
            var ct = TestContext.Current.CancellationToken;
            await using var pool = await GhidraServerPool.StartAsync(1, new GhidraServerOptions { ArgFile = argFile }, ct);

            await BatchExtractor.RunAsync(pool, [raised, lowered], outDir, ct: ct);

            Assert.Equal([lowered], IndexedPaths(outDir));
        }
        finally
        {
            Directory.Delete(outDir, recursive: true);
        }
    }

    // Where the file system keeps case, first.bin and FIRST.BIN are two files, and the row of one is not the other's: on a
    // Linux disk, and in a folder Windows was told is case-sensitive. Chosen by the operating system, one replaced the other.
    [Fact]
    public async Task BatchExtractor_gives_two_files_whose_names_differ_in_case_alone_a_row_each()
    {
        Assert.SkipWhen(OperatingSystem.IsMacOS(), "APFS, macOS's usual file system, folds case, and no case-sensitive volume is made here");
        var (ok, reason, argFile) = Gate();
        Prerequisite.Require(ok, reason);
        using var _ = StubEngine();

        var outDir = Directory.CreateTempSubdirectory("ghs_batch_").FullName;
        try
        {
            var folder = Directory.CreateDirectory(Path.Combine(outDir, "case-sensitive")).FullName;
            if (OperatingSystem.IsWindows())
            {
                Prerequisite.Require(MarkCaseSensitive(folder), $"fsutil could not mark {folder} case-sensitive");
            }
            var lower = Binary(folder, "first.bin", 1);
            var upper = Binary(folder, "FIRST.BIN", 2);
            Assert.NotEqual(AnalysisStore.Sha256OfFile(lower), AnalysisStore.Sha256OfFile(upper));
            var index = Path.Combine(outDir, "out");
            var ct = TestContext.Current.CancellationToken;
            await using var pool = await GhidraServerPool.StartAsync(1, new GhidraServerOptions { ArgFile = argFile }, ct);

            await BatchExtractor.RunAsync(pool, [lower, upper], index, ct: ct);
            Assert.Equal([lower, upper], IndexedPaths(index));
            await BatchExtractor.RunAsync(pool, [upper], index, ct: ct);
            Assert.Equal([lower, upper], IndexedPaths(index));
        }
        finally
        {
            Directory.Delete(outDir, recursive: true);
        }
    }

    [Fact]
    public async Task BatchExtractor_gives_a_path_given_twice_in_one_run_one_row_of_the_index()
    {
        var (ok, reason, argFile) = Gate();
        Prerequisite.Require(ok, reason);
        using var _ = StubEngine();

        var outDir = Directory.CreateTempSubdirectory("ghs_batch_").FullName;
        try
        {
            var first = Binary(outDir, "first.bin", 1);
            var second = Binary(outDir, "second.bin", 2);
            var ct = TestContext.Current.CancellationToken;
            await using var pool = await GhidraServerPool.StartAsync(1, new GhidraServerOptions { ArgFile = argFile }, ct);

            var summaries = await BatchExtractor.RunAsync(pool, [first, second, first], outDir, ct: ct);

            Assert.Equal([first, second, first], summaries.Select(s => s.Path));
            Assert.Equal([second, first], IndexedPaths(outDir));
        }
        finally
        {
            Directory.Delete(outDir, recursive: true);
        }
    }

    // The pool is done when the cancel comes, and a Progress<T> posts its callback, so the cancel lands a moment after the
    // last binary: the writes after the pool then threw, outside the catch that writes the index, and left none.
    [Fact]
    public async Task BatchExtractor_leaves_the_index_of_a_run_canceled_as_its_last_binary_ends()
    {
        var (ok, reason, argFile) = Gate();
        Prerequisite.Require(ok, reason);
        using var _ = StubEngine();

        var work = Directory.CreateTempSubdirectory("ghs_batch_").FullName;
        try
        {
            string[] paths = [Binary(work, "first.bin", 1), .. Enumerable.Range(0, 300).Select(i => Path.Combine(work, $"missing{i}.bin"))];
            var ct = TestContext.Current.CancellationToken;
            await using var pool = await GhidraServerPool.StartAsync(1, new GhidraServerOptions { ArgFile = argFile }, ct);
            var withoutIndex = 0;
            for (var round = 0; round < 20; round++)
            {
                var outDir = Path.Combine(work, $"out{round}");
                using var cancel = new CancellationTokenSource();
                var progress = new Progress<PoolProgress>(p =>
                {
                    if (p.Done == p.Total)
                    {
                        try { cancel.Cancel(); } catch (ObjectDisposedException) { /* the round is over */ }
                    }
                });
                try
                {
                    await BatchExtractor.RunAsync(pool, paths, outDir, progress: progress, ct: cancel.Token);
                }
                catch (OperationCanceledException)
                {
                    // Not what this asserts: the test below holds the run to returning. Thrown or not, the index says which path
                    // each hash is.
                }
                withoutIndex += File.Exists(Path.Combine(outDir, BatchExtractor.IndexFileName)) ? 0 : 1;
            }
            Assert.Equal(0, withoutIndex);
        }
        finally
        {
            Directory.Delete(work, recursive: true);
        }
    }

    // A reporter that does not post cancels before the pool returns, and the pool checked the token again after its last
    // item: the run threw, with every binary done, and took all their summaries with it.
    [Fact]
    public async Task BatchExtractor_returns_the_summaries_of_a_run_canceled_on_its_last_report()
    {
        var (ok, reason, argFile) = Gate();
        Prerequisite.Require(ok, reason);
        using var _ = StubEngine();

        var work = Directory.CreateTempSubdirectory("ghs_batch_").FullName;
        try
        {
            var first = Binary(work, "first.bin", 1);
            var ct = TestContext.Current.CancellationToken;
            await using var pool = await GhidraServerPool.StartAsync(1, new GhidraServerOptions { ArgFile = argFile }, ct);
            using var cancel = new CancellationTokenSource();
            var onLast = new Calls(p =>
            {
                if (p.Done == p.Total)
                {
                    cancel.Cancel();
                }
            });

            var summaries = await BatchExtractor.RunAsync(pool, [first], Path.Combine(work, "out"), progress: onLast, ct: cancel.Token);

            Assert.True(cancel.IsCancellationRequested);
            Assert.Equal([first], summaries.Select(s => s.Path));
        }
        finally
        {
            Directory.Delete(work, recursive: true);
        }
    }

    // Found by the index writer, after every binary was done, a null threw away the summaries of all of them.
    [Fact]
    public async Task BatchExtractor_refuses_a_null_path_before_it_opens_any_binary()
    {
        var (ok, reason, argFile) = Gate();
        Prerequisite.Require(ok, reason);
        using var _ = StubEngine();

        var outDir = Directory.CreateTempSubdirectory("ghs_batch_").FullName;
        try
        {
            var first = Binary(outDir, "first.bin", 1);
            var ct = TestContext.Current.CancellationToken;
            await using var pool = await GhidraServerPool.StartAsync(1, new GhidraServerOptions { ArgFile = argFile }, ct);

            var refused = await Assert.ThrowsAsync<ArgumentException>(() => BatchExtractor.RunAsync(pool, [first, null!], outDir, ct: ct));

            Assert.Equal("binaryPaths", refused.ParamName);
            Assert.Empty(Directory.GetFiles(outDir, "*.tsv"));
        }
        finally
        {
            Directory.Delete(outDir, recursive: true);
        }
    }

    // A host may change its current directory while a run is on, and a relative folder taken against it again at each binary
    // put the later binaries' files and analyses somewhere else.
    [Fact]
    public async Task BatchExtractor_takes_a_relative_output_and_cache_folder_against_the_current_directory_once()
    {
        var (ok, reason, argFile) = Gate();
        Prerequisite.Require(ok, reason);
        using var _ = StubEngine();

        var work = Directory.CreateTempSubdirectory("ghs_batch_").FullName;
        var was = Directory.GetCurrentDirectory();
        try
        {
            var start = Directory.CreateDirectory(Path.Combine(work, "start")).FullName;
            var later = Directory.CreateDirectory(Path.Combine(work, "later")).FullName;
            string[] paths = [Binary(work, "first.bin", 1), Binary(work, "second.bin", 2)];
            var ct = TestContext.Current.CancellationToken;
            await using (var pool = await GhidraServerPool.StartAsync(1, new GhidraServerOptions { ArgFile = argFile }, ct))
            {
                Directory.SetCurrentDirectory(start);
                await BatchExtractor.RunAsync(
                    pool, paths, "out", new BatchExtractorOptions { CacheDirectory = "analyses" },
                    new Calls(p =>
                    {
                        if (p.Done == 1)
                        {
                            Directory.SetCurrentDirectory(later);
                        }
                    }),
                    ct);
                Directory.SetCurrentDirectory(was);
            }

            Assert.Empty(Directory.GetFileSystemEntries(later));
            Assert.Equal(2, Directory.GetFiles(Path.Combine(start, "out"), "*.failures.tsv").Length);
            Assert.Equal(2, Directory.GetDirectories(Path.Combine(start, "analyses")).Length);
        }
        finally
        {
            Directory.SetCurrentDirectory(was);
            Directory.Delete(work, recursive: true);
        }
    }

    // Two runs into one folder at once each read index.tsv, added their rows and wrote it back, so the rows of one went, and
    // both wrote index.tsv.partial, so one of them threw: of 30 rounds of two such runs, 10 lost rows, and 8 runs threw (B51).
    [Fact]
    public async Task BatchExtractor_refuses_a_second_run_into_a_folder_a_run_is_writing_into()
    {
        var (ok, reason, argFile) = Gate();
        Prerequisite.Require(ok, reason);
        using var _ = StubEngine();

        var outDir = Directory.CreateTempSubdirectory("ghs_batch_").FullName;
        try
        {
            var first = Binary(outDir, "first.bin", 1);
            var second = Binary(outDir, "second.bin", 2);
            var ct = TestContext.Current.CancellationToken;
            await using var one = await GhidraServerPool.StartAsync(1, new GhidraServerOptions { ArgFile = argFile }, ct);
            await using var other = await GhidraServerPool.StartAsync(1, new GhidraServerOptions { ArgFile = argFile }, ct);
            using var reached = new SemaphoreSlim(0);
            using var go = new SemaphoreSlim(0);
            // The first run stops in its progress callback, after its binary and before its index.
            var running = BatchExtractor.RunAsync(one, [first], outDir, progress: new Calls(_ =>
            {
                reached.Release();
                go.Wait(ct);
            }), ct: ct);
            await reached.WaitAsync(ct);
            try
            {
                var refused = await Assert.ThrowsAsync<IOException>(() => BatchExtractor.RunAsync(other, [second], outDir, ct: ct));
                Assert.Contains(outDir, refused.Message, StringComparison.Ordinal);
            }
            finally
            {
                go.Release();
            }
            await running;
            Assert.Equal([first], IndexedPaths(outDir));

            // Once it has ended, the folder takes the next run.
            await BatchExtractor.RunAsync(other, [second], outDir, ct: ct);
            Assert.Equal([first, second], IndexedPaths(outDir));
        }
        finally
        {
            Directory.Delete(outDir, recursive: true);
        }
    }

    private static bool MarkCaseSensitive(string folder)
    {
        try
        {
            using var fsutil = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("fsutil.exe")
            {
                ArgumentList = { "file", "setCaseSensitiveInfo", folder, "enable" },
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
            });
            if (fsutil is null)
            {
                return false;
            }
            fsutil.StandardOutput.ReadToEnd();
            fsutil.StandardError.ReadToEnd();
            fsutil.WaitForExit();
            return fsutil.ExitCode == 0;
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return false;
        }
    }

    private sealed class Calls(Action<PoolProgress> call) : IProgress<PoolProgress>
    {
        public void Report(PoolProgress value) => call(value);
    }

    private static string Binary(string directory, string name, byte content)
    {
        var path = Path.Combine(directory, name);
        File.WriteAllBytes(path, [content, content, content, content]);
        return path;
    }

    private static IEnumerable<string> IndexedPaths(string outDir) =>
        File.ReadAllLines(Path.Combine(outDir, BatchExtractor.IndexFileName)).Skip(1).Select(row => row.Split('\t')[1]);

    // --- gate + stub-engine scope ------------------------------------------------

    private static (bool ok, string reason, string argFile) Gate()
    {
        var javaHome = Environment.GetEnvironmentVariable("JAVA_HOME");
        var argFile = RepoLayout.ArgFile;
        if (string.IsNullOrEmpty(javaHome) || argFile is null || !File.Exists(argFile))
        {
            return (false, "set JAVA_HOME and run `server/gradlew writeServerArgs`", "");
        }
        return (true, "", argFile);
    }

    private static StubEngineScope StubEngine() => new();

    // Selects the stub engine and clears a developer's stale GHIDRASHARP_SERVER_DIR,
    // so the pool always launches the source-built argfile server.
    private sealed class StubEngineScope : IDisposable
    {
        private readonly EnvVarScope _engine = new("GHIDRASHARP_ENGINE", "stub");
        private readonly EnvVarScope _serverDir = new("GHIDRASHARP_SERVER_DIR", null);

        public void Dispose()
        {
            _serverDir.Dispose();
            _engine.Dispose();
        }
    }

}

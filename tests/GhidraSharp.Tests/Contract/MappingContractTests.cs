using Grpc.Net.Client;

namespace Const24.GhidraSharp.Tests.Contract;

/// <summary>
/// Drives the real <see cref="GhidraClient"/> against a <see cref="HappyFake"/>
/// server and asserts every RPC maps the wire reply to the right public record.
/// No Ghidra, no JVM — just the C# client + the proto contract.
/// </summary>
public sealed class MappingContractTests(HappyServerFixture fixture) : IClassFixture<HappyServerFixture>
{
    private GhidraClient Client => fixture.Client;

    [Fact]
    public async Task Ping_maps_version()
    {
        var info = await Client.PingAsync(TestContext.Current.CancellationToken);
        Assert.Equal("test-version", info.GhidraVersion);
        Assert.Equal("test-server", info.ServerVersion);
    }

    [Fact]
    public async Task FromChannel_talks_over_a_caller_supplied_channel()
    {
        using var channel = GrpcChannel.ForAddress(fixture.Url);
        await using var client = GhidraClient.FromChannel(channel);
        var info = await client.PingAsync(TestContext.Current.CancellationToken);
        Assert.Equal("test-version", info.GhidraVersion);
    }

    [Fact]
    public async Task OpenProgram_maps_program_info()
    {
        var p = await Client.OpenProgramAsync("x", ct: TestContext.Current.CancellationToken);
        Assert.Equal("prog.bin", p.Name);
        Assert.Equal("Toy:LE:32:default", p.LanguageId);
        Assert.Equal("1000", p.ImageBase);
        Assert.Equal(7, p.FunctionCount);
        // Reopening an existing project runs no analyzer, and then "before" is the count itself —
        // 0 would read as "analysis found nothing", the opposite of what happened.
        Assert.False(p.Analyzed);
        Assert.Equal(7, p.FunctionsBeforeAnalysis);
        Assert.Null(p.PathInProject);
        var displaced = Assert.Single(p.DisplacedBlocks);
        Assert.Equal(("STM0", "70000000", "f0000000"), (displaced.Name, displaced.Address, displaced.DefinedAddress));
        var moved = Assert.Single(p.DisplacedEntryPoints);
        Assert.Equal(("Reset", "00010000", "00000000"), (moved.Label, moved.Address, moved.DefinedAddress));
    }

    // The id goes as call metadata on every call of the pass's client and on no other's, and the end says which way it went.
    [Fact]
    public async Task A_pass_sends_its_id_with_each_call_of_its_client_and_ends_kept_or_rolled_back()
    {
        var ct = TestContext.Current.CancellationToken;
        var fake = new HappyFake();
        await using var server = await FakeServer.StartAsync(fake);

        await using (var pass = await server.Client.BeginPassAsync(ct))
        {
            await pass.Client.GetDataAtAsync("0x3000", ct);
            await foreach (var _ in pass.Client.DecompileManyAsync(all: true, ct: ct))
            {
            }
            // The fake refuses what the real server holds until the pass ends: another caller's call.
            await Assert.ThrowsAsync<GhidraException>(() => server.Client.GetDataAtAsync("0x3000", ct));
            await pass.KeepAsync(ct);
            await Assert.ThrowsAsync<GhidraException>(() => pass.Client.GetDataAtAsync("0x3000", ct));
        }
        Assert.Equal([FakePasses.Kept], fake.Passes.Ended);
        Assert.Equal(["GetDataAt", "DecompileFunctions"], fake.Passes.Calls);

        var second = await server.Client.BeginPassAsync(ct);
        await second.DisposeAsync();
        await second.DisposeAsync();
        Assert.Equal([FakePasses.Kept, FakePasses.RolledBack], fake.Passes.Ended);
        // The pass's client is disposed of with nothing closed: the channel is its owner's.
        await second.Client.DisposeAsync();
        await server.Client.GetDataAtAsync("0x3000", ct);
    }

    [Fact]
    public async Task OpenProgram_by_hash_sends_the_project_and_the_hash_and_maps_the_path_it_opened()
    {
        var fake = new HappyFake();
        await using var server = await FakeServer.StartAsync(fake);

        var p = await server.Client.OpenProgramBySha256Async("work/proj.gpr", new string('c', 64), writable: true, TestContext.Current.CancellationToken);

        Assert.Equal(("work/proj.gpr", "", new string('c', 64), true), (fake.Opened!.ProjectPath, fake.Opened.ProgramPath, fake.Opened.ProgramSha256, fake.Opened.Writable));
        Assert.Equal("/older/prog.bin", p.PathInProject);
    }

    // An older server skips the hash as an unknown field and opens the first program in the root folder, whatever it
    // records: the reply then looks like any open, except that it gives no path.
    [Fact]
    public async Task OpenProgram_by_hash_fails_when_the_server_opened_a_program_without_saying_where_it_sits()
    {
        await using var server = await FakeServer.StartAsync<OpenWithoutHashFake>();

        var refused = await Assert.ThrowsAsync<GhidraServerTooOldException>(
            () => server.Client.OpenProgramBySha256Async("work/proj.gpr", new string('c', 64), ct: TestContext.Current.CancellationToken));

        Assert.Contains("'first.bin'", refused.Message, StringComparison.Ordinal);
        Assert.Contains("older than this client", refused.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CreateProject_sends_the_plans_context_each_value_with_its_range_or_with_none()
    {
        var fake = new HappyFake();
        await using var server = await FakeServer.StartAsync(fake);
        var plan = new ImportPlan
        {
            Context = [new ContextValue { Register = "vle", Value = 1 }, new ContextValue { Register = "TMode", Value = 0, Start = "1000", End = "100f" }],
        };

        await server.Client.CreateProjectAsync("b", "loc", "name", plan: plan, ct: TestContext.Current.CancellationToken);

        Assert.Equal(
            [("vle", 1UL, "", ""), ("TMode", 0UL, "1000", "100f")],
            fake.Created!.Context.Select(value => (value.Register, value.Value, value.Start, value.End)));
        await server.Client.CreateProjectAsync("b", "loc", "name", ct: TestContext.Current.CancellationToken);
        Assert.Empty(fake.Created.Context);
    }

    [Fact]
    public async Task CreateProject_maps_program_info()
    {
        var p = await Client.CreateProjectAsync("b", "loc", "name", ct: TestContext.Current.CancellationToken);
        Assert.Equal("created.bin", p.Name);
        Assert.Equal("toycc", p.CompilerSpec);
        Assert.Equal(3, p.FunctionCount);
        Assert.True(p.Analyzed);
        Assert.Equal(1, p.FunctionsBeforeAnalysis);
    }

    [Fact]
    public async Task Decompile_maps_result()
    {
        var d = await Client.DecompileAtAsync("0x1000", ct: TestContext.Current.CancellationToken);
        Assert.True(d.IsSuccess);
        Assert.Equal("void fn(void)", d.Signature);
        Assert.Equal("00001000", d.EntryPoint);
        Assert.Contains("return", d.CCode);
    }

    [Fact]
    public async Task DecompileMany_streams_all_results()
    {
        var results = new List<Decompilation>();
        await foreach (var d in Client.DecompileManyAsync(all: true, ct: TestContext.Current.CancellationToken))
        {
            results.Add(d);
        }
        Assert.Equal(2, results.Count);
        Assert.Equal("00001000", results[0].EntryPoint);
        Assert.Equal("00002000", results[1].EntryPoint);
    }

    [Fact]
    public async Task ListFunctions_maps_functions_and_calls()
    {
        var fns = await Client.ListFunctionsAsync(includeCalls: true, ct: TestContext.Current.CancellationToken);
        var fn = Assert.Single(fns);
        Assert.Equal("fn1", fn.Name);
        Assert.Equal("00001000", fn.EntryPoint);
        Assert.Equal(20UL, fn.Size);
        Assert.Equal(2, fn.ParameterCount);
        Assert.Equal(["callee_a", "callee_b"], fn.Calls);
        Assert.Equal(["00002000", "EXTERNAL:00000001"], fn.CallEntries);
        Assert.Null(fn.ThunkTargetEntry);
    }

    [Fact]
    public async Task Not_asking_for_calls_leaves_their_entries_null_too()
    {
        var fn = Assert.Single(await Client.ListFunctionsAsync(ct: TestContext.Current.CancellationToken));

        Assert.Null(fn.CallEntries);
    }

    [Fact]
    public async Task DescribeAddress_maps_the_block_and_the_function()
    {
        var at = await Client.DescribeAddressAsync("0x1008", TestContext.Current.CancellationToken);

        Assert.Equal("00001008", at.Address);
        Assert.Equal(".text", at.MemoryBlock);
        Assert.Equal("fn1", at.FunctionName);
        Assert.Equal("00001000", at.FunctionEntry);
        Assert.Equal("instruction", at.CodeUnit);
        Assert.Equal("00001006", at.CodeUnitStart);
        Assert.Null(at.LastAddress);
        Assert.Equal("the last of 8", (await Client.DescribeAddressAsync("0x1008", 8, TestContext.Current.CancellationToken)).LastAddress);
    }

    [Fact]
    public async Task DecompileByName_maps_result()
    {
        var d = await Client.DecompileByNameAsync("fn", ct: TestContext.Current.CancellationToken);
        Assert.True(d.IsSuccess);
        Assert.Equal("void fn(void)", d.Signature);
        Assert.Equal("00001000", d.EntryPoint);
    }

    [Fact]
    public async Task GetFunctionByName_maps_detail()
    {
        var f = await Client.GetFunctionByNameAsync("fn1", ct: TestContext.Current.CancellationToken);
        Assert.Equal("int fn1(int p)", f.Signature);
        Assert.Equal("00001000", f.EntryPoint);
    }

    [Fact]
    public async Task GetFunction_maps_detail_params_locals_callers()
    {
        var f = await Client.GetFunctionAtAsync("0x1000", ct: TestContext.Current.CancellationToken);
        Assert.Equal("int fn1(int p)", f.Signature);
        Assert.Equal("int", f.ReturnType);
        Assert.Equal("__stdcall", f.CallingConvention);
        var param = Assert.Single(f.Parameters);
        Assert.Equal("p", param.Name);
        Assert.Equal("int", param.DataType);
        Assert.Equal("r4:4", param.Storage);
        Assert.Equal("x", Assert.Single(f.Locals).Name);
        Assert.Equal("caller_a", Assert.Single(f.Callers!));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task GetReferences_maps_xref(bool to)
    {
        var ct = TestContext.Current.CancellationToken;
        var refs = to
            ? await Client.GetReferencesToAsync("0x1000", ct)
            : await Client.GetReferencesFromAsync("0x1100", ct);
        var r = Assert.Single(refs);
        Assert.Equal("00001100", r.FromAddress);
        Assert.Equal("00001000", r.ToAddress);
        Assert.Equal("UNCONDITIONAL_CALL", r.ReferenceType);
        Assert.True(r.IsCall);
        Assert.False(r.IsData);
    }

    [Fact]
    public async Task GetFunctionReferences_maps_xrefs()
    {
        var refs = await Client.GetFunctionReferencesAsync("0x1000", TestContext.Current.CancellationToken);
        var r = Assert.Single(refs);
        Assert.Equal("00001100", r.FromAddress);
        Assert.True(r.IsCall);
        Assert.False(r.IsTailCall);
    }

    [Theory]
    [InlineData(ReferenceDirection.To, "to")]
    [InlineData(ReferenceDirection.From, "from")]
    public async Task ListReferences_sends_the_range_and_maps_the_page(ReferenceDirection direction, string wire)
    {
        var page = await Client.ListReferencesAsync(
            "00002000", "00002fff", direction, 50, 3, TestContext.Current.CancellationToken);
        Assert.Equal(2, page.References.Count);
        Assert.False(page.References[0].IsTailCall);
        var tail = page.References[1];
        Assert.Equal("00002000", tail.FromAddress);
        Assert.Equal("00002fff", tail.ToAddress);
        Assert.Equal("COMPUTED_CALL", tail.ReferenceType);
        Assert.True(tail.IsCall);
        Assert.True(tail.IsTailCall);
        Assert.Equal($"{wire}:50", page.NextStart);
        Assert.Equal(4, page.NextSkip);
    }

    [Theory]
    [InlineData(null, "pointer", true)]
    [InlineData("pointer", "pointer", false)]
    public async Task ListDataItems_sends_the_range_and_type_and_maps_the_items(string? asType, string type, bool defined)
    {
        var page = await Client.ListDataItemsAsync("00002038", "0000203f", asType, 7, TestContext.Current.CancellationToken);
        var item = Assert.Single(page.Items);
        Assert.Equal("00002038", item.Address);
        Assert.Equal(type, item.DataType);
        Assert.Equal("0000203f", item.Value);
        Assert.True(item.IsPointer);
        Assert.Equal("00001000", item.PointerTarget);
        Assert.Equal(defined, item.Defined);
        Assert.Equal("limit:7", page.NextStart);
    }

    [Fact]
    public async Task GetFlowGaps_sends_the_addresses_and_languages_and_maps_each_count_and_its_samples()
    {
        await using var server = await FakeServer.StartAsync<EveryFlowGapFake>();

        var gaps = await server.Client.GetFlowGapsAsync(["1000", "2000"], ["SuperH4:BE:32:default"], TestContext.Current.CancellationToken);

        Assert.Equal((1, 2, 3, 4), (gaps.UnresolvedComputedJumps, gaps.UnresolvedCallSites, gaps.UnattributedCallRefs, gaps.UndecodableFlowTargets));
        Assert.Equal(["00003000"], gaps.UnresolvedComputedJumpSamples);
        Assert.Equal(["00003010"], gaps.UnresolvedCallSiteSamples);
        Assert.Equal(["00001000", "00001010"], gaps.UndecodableFlowSamples);
        Assert.Equal(5, gaps.UndecodableFillTargets);
        Assert.Equal(("SuperH4:BE:32:default", 0), (gaps.DecodedByVariants[0].LanguageId, gaps.DecodedByVariants[0].FlowTargets));
        var context = Assert.Single(gaps.DecodedUnderContext);
        Assert.Equal(("TMode", 1UL, 6), (context.Field, context.Value, context.FlowTargets));
        Assert.Equal((7, 8, 2, 9), (gaps.FlowsIntoInstructions, gaps.MisalignedInstructions, gaps.InstructionAlignment, gaps.CallsIntoNoFunction));
        Assert.Equal(["00001021"], gaps.FlowsIntoInstructionSamples);
        Assert.Equal(["00002001"], gaps.MisalignedInstructionSamples);
        Assert.Equal(["00002012"], gaps.CallsIntoNoFunctionSamples);
        Assert.Equal(10, gaps.ContextTriedTargets);
        // Counted for the whole program alone: over functions what the server says of it is no count, and null says so.
        Assert.Equal((null, null, null), (gaps.InstructionsOutsideFunctions, gaps.RunsOutsideFunctions, gaps.RunsOutsideFunctionsSamples));

        var whole = await server.Client.GetFlowGapsAsync(ct: TestContext.Current.CancellationToken);
        Assert.Equal((11, 12), (whole.InstructionsOutsideFunctions, whole.RunsOutsideFunctions));
        Assert.Equal(["00002020", "00002040"], whole.RunsOutsideFunctionsSamples!);
    }

    [Fact]
    public async Task ListFlowGapSites_sends_the_kinds_range_and_limit_and_maps_the_rows()
    {
        var page = await Client.ListFlowGapSitesAsync(
            ["unresolved_call_site", "call_into_no_function"], "00002000", "000020ff", 7, TestContext.Current.CancellationToken);

        Assert.Equal(2, page.Sites.Count);
        var site = page.Sites[0];
        Assert.Equal("unresolved_call_site+call_into_no_function", site.Kind);
        Assert.Equal(("00002000", "00002000", "FUN_00002000", "000020ff"), (site.Address, site.FunctionEntry, site.FunctionName, site.Target));
        Assert.Equal(("00002080", "FUN_00002080"), (site.TargetFunctionEntry, site.TargetFunctionName));
        // Empty on the wire is no function and no target, which a caller tests as null.
        Assert.Equal((null, null, null), (page.Sites[1].FunctionEntry, page.Sites[1].FunctionName, page.Sites[1].Target));
        Assert.Equal((null, null), (page.Sites[1].TargetFunctionEntry, page.Sites[1].TargetFunctionName));
        Assert.Equal("limit:7", page.NextStart);

        Assert.Null((await Client.ListFlowGapSitesAsync(ct: TestContext.Current.CancellationToken)).NextStart);
    }

    [Fact]
    public async Task FindUndefinedCode_sends_the_range_floor_limit_and_count_and_maps_the_runs_the_total_and_both_addresses()
    {
        var page = await Client.FindUndefinedCodeAsync("00002300", "00002320", 4, 7, true, TestContext.Current.CancellationToken);

        Assert.Equal(
            ["00002300 4 7 return", "00002320 6 3 computed_jump"],
            page.Runs.Select(run => $"{run.Address} {run.Length} {run.Instructions} {run.EndsWith}"));
        Assert.Equal(("00002340", 3, true), (page.NextStart, page.Total, page.Complete));
        // Where the sweep stopped is not where the next page starts, and the fake sets it only when asked to count.
        Assert.Equal("00002400", page.StoppedAt);

        // Empty on the wire is no next page and no stop, which a caller tests as null.
        var whole = await Client.FindUndefinedCodeAsync(ct: TestContext.Current.CancellationToken);
        Assert.Equal((null, null, false), (whole.NextStart, whole.StoppedAt, whole.Complete));
    }

    [Fact]
    public async Task GetInstructionCensus_sends_every_field_asked_and_maps_each_count_and_row()
    {
        var census = await Client.GetInstructionCensusAsync(
            "00002000", "00002fff", "SuperH:BE:32:SH-2A", "bytes", 12, 9, TestContext.Current.CancellationToken);

        Assert.Equal(("SuperH:BE:32:SH-2A", "bytes", 2), (census.LanguageId, census.Walk, census.Alignment));
        Assert.Equal(
            (100L, 200L, 3L, 4L, 5L, 6L, 7),
            (census.Instructions, census.InstructionBytes, census.UndecodableBytes, census.FillBytes, census.DataBytes,
                census.MisalignedInstructions, census.MnemonicsTotal));
        var mnemonic = Assert.Single(census.Mnemonics);
        Assert.Equal(("00002000", 12L), (mnemonic.Mnemonic, mnemonic.Count));
        Assert.Empty(mnemonic.Samples);
        Assert.Equal((8L, 9), (census.VariantOnlyInstructions, census.VariantOnlyMnemonics));
        var only = Assert.Single(census.VariantOnly);
        Assert.Equal(("00002fff", 9L), (only.Mnemonic, only.Count));
        Assert.Equal(["00002100", "00002180"], only.Samples);
        Assert.Equal((10L, 11L, 12), (census.Loads, census.LoadsWithoutValue, census.ValueRangesTotal));
        var range = Assert.Single(census.ValueRanges);
        Assert.Equal((0xFFFF0000UL, 0xFFFFFFFFUL, 13L), (range.Start, range.End, range.Loads));
        var load = Assert.Single(range.Samples);
        Assert.Equal(("00002000", "0000200c", 0xFFFF8000UL, 4), (load.Address, load.ReadAddress, load.Value, load.Size));
        Assert.Equal("00003000", census.NextStart);

        Assert.Null((await Client.GetInstructionCensusAsync(ct: TestContext.Current.CancellationToken)).NextStart);
    }

    [Fact]
    public async Task FindValues_sends_the_search_and_maps_matches_and_coverage()
    {
        var r = await Client.FindValuesAsync(
            0x2000, 0xFFFF_FFFF_0000_2fff, 8, 2, "00001000", ".data", 9, ct: TestContext.Current.CancellationToken);
        Assert.Equal(2, r.Matches.Count);
        var m = r.Matches[0];
        Assert.Equal("00001000", m.Address);
        Assert.Equal(0xFFFF_FFFF_0000_2fffUL, m.Value);
        Assert.Equal(".data", m.Block);
        Assert.Equal("size8", m.FunctionName);
        Assert.Equal("align2", m.FunctionEntry);
        Assert.Equal("undefined", m.CodeUnit);
        Assert.Equal("00002000", m.CodeUnitStart);
        // Not asked for runs, a match stands for itself.
        Assert.Equal((1L, "00001000"), (m.RunCount, m.RunLast));
        Assert.Equal(40, m.ReferrerCount);
        Assert.Equal(
            [("00002004", "READ", "loader", "00002000"), ("00003000", "DATA", null, null)],
            m.Referrers.Select(f => (f.FromAddress, f.ReferenceType, f.FunctionName, f.FunctionEntry)));
        var second = r.Matches[1];
        Assert.Null(second.FunctionName);
        Assert.Null(second.FunctionEntry);
        Assert.Equal("instruction", second.CodeUnit);
        Assert.Empty(second.Referrers);
        var run = (await Client.FindValuesAsync(0x2000, 0x2fff, runs: true, ct: TestContext.Current.CancellationToken)).Matches[0];
        Assert.Equal((3L, "00001008"), (run.RunCount, run.RunLast));
        Assert.Equal("limit:9", r.NextStart);
        Assert.Equal(16UL, r.SearchedBytes);
        Assert.Equal(".text", Assert.Single(r.SearchedBlocks).Name);
        Assert.Equal(".bss", Assert.Single(r.SkippedUninitialized).Name);
        Assert.Equal(".comment", Assert.Single(r.SkippedNotLoaded).Name);
        Assert.Equal("view", Assert.Single(r.SkippedMapped).Name);
    }

    [Fact]
    public async Task Symbols_map()
    {
        var ct = TestContext.Current.CancellationToken;
        var s = Assert.Single(await Client.ListSymbolsAsync(ct: ct));
        Assert.Equal("main", s.Name);
        Assert.Equal("Function", s.SymbolType);
        Assert.Equal("USER_DEFINED", s.Source);
        Assert.True(s.IsPrimary);

        var at = Assert.Single(await Client.GetSymbolsAtAsync("0x1000", ct));
        Assert.Equal("main", at.Name);
    }

    [Fact]
    public async Task ReadDataAs_asks_for_the_bytes_read_as_the_type_it_names()
    {
        var d = await Client.ReadDataAsAsync("0x3000", "dword", TestContext.Current.CancellationToken);

        Assert.Equal("dword", d.DataType);
        Assert.Equal("3FC00000h", d.Value);
        Assert.False(d.Defined);
    }

    // An older server ignores the type and answers with the program's float, which would pass for a dword read.
    [Fact]
    public async Task ReadDataAs_refuses_an_answer_from_a_server_that_does_not_read_as_a_type()
    {
        await using var server = await FakeServer.StartAsync<DataAtWithoutReadingFake>();

        var refused = await Assert.ThrowsAsync<GhidraServerTooOldException>(
            () => server.Client.ReadDataAsAsync("0x3000", "dword", TestContext.Current.CancellationToken));

        Assert.Contains("predates reading as a type", refused.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Data_and_types_map()
    {
        var ct = TestContext.Current.CancellationToken;
        var d = await Client.GetDataAtAsync("0x3000", ct);
        Assert.True(d.Defined);
        Assert.Equal("float", d.DataType);
        Assert.Equal(4, d.Length);
        Assert.Equal("1.5", d.Value);

        var applied = await Client.ApplyDataTypeAsync("0x3000", "float", ct);
        Assert.Equal("float", applied.Data.DataType);
        // The type it displaced — analyzer-authored, so this reply is the only place it exists.
        Assert.Equal("undefined4", applied.Replaced);
        Assert.Equal("/MyStructs/Header", applied.ResolvedPath);
        Assert.Equal("instruction", applied.Displaced);

        var preview = await Client.PreviewDataTypeAsync("0x3000", "float", ct);
        Assert.Equal(("undefined4", "instruction", "00003002"), (preview.Replaced, preview.Displaced, preview.FirstInstruction));
        Assert.Equal(
            ["00003000 undefined4 4 ", "00003004 Hold[2] 24 /Hold,/Rec"],
            preview.Taken.Select(taken => $"{taken.Address} {taken.DataType} {taken.Length} {string.Join(',', taken.MadeOf)}"));
        var heldShort = await Assert.ThrowsAsync<DataHeldShortException>(() => Client.PreviewDataTypeAsync("0x3000", "held", ct));
        Assert.Equal(("00002ff8", "Rec", 8, "/Rec"), (heldShort.Held.Address, heldShort.Held.DataType, heldShort.Held.Length, Assert.Single(heldShort.Held.MadeOf)));
        Assert.Contains("holds 8 of its 12 bytes", heldShort.Message, StringComparison.Ordinal);

        // A type no name resolves is told apart from the engine's other refusals, which stay a plain GhidraException.
        var notApplied = await Assert.ThrowsAsync<UnknownDataTypeException>(() => Client.ApplyDataTypeAsync("0x3000", "missing", ct));
        var notPreviewed = await Assert.ThrowsAsync<UnknownDataTypeException>(() => Client.PreviewDataTypeAsync("0x3000", "missing", ct));
        Assert.Equal(("missing", "missing"), (notApplied.DataType, notPreviewed.DataType));
        Assert.Contains("unknown data type: missing", notApplied.Message, StringComparison.Ordinal);

        var t = Assert.Single(await Client.ListDataTypesAsync(ct: ct));
        Assert.Equal("int", t.Name);
        Assert.Equal("BuiltIn", t.Kind);
        Assert.Equal(4, t.Length);
    }

    [Fact]
    public async Task ReadBytes_maps_to_byte_array()
    {
        var bytes = await Client.ReadBytesAsync("0x1000", 2, TestContext.Current.CancellationToken);
#pragma warning disable IDE0230 // a u8 literal ("ޭ") would hide that the expected bytes are DE AD
        Assert.Equal(new byte[] { 0xDE, 0xAD }, bytes);
#pragma warning restore IDE0230
    }

    [Fact]
    public async Task Instructions_map()
    {
        var ins = Assert.Single(
            await Client.GetInstructionsAsync("0x1000", ct: TestContext.Current.CancellationToken));
        Assert.Equal("mov", ins.Mnemonic);
        Assert.Equal("mov r1,r2", ins.Representation);
        Assert.Equal(new byte[] { 0x12, 0x34 }, ins.Bytes);
        Assert.Equal(2, ins.Length);
    }

    // Null and zero differ: zero says an instruction starts at the address, null that nothing measured it.
    [Fact]
    public async Task ReadListing_says_how_far_a_read_in_address_order_went_before_its_first_instruction()
    {
        var counted = await Client.ReadListingAsync("0x0ffe", 5, TestContext.Current.CancellationToken);
        var whole = await Client.ReadListingAsync("0x0ffe", ct: TestContext.Current.CancellationToken);

        Assert.Equal(2UL, counted.SkippedBytes);
        Assert.Null(whole.SkippedBytes);
        Assert.Equal("00001000", Assert.Single(counted.Instructions).Address);
    }

    // The wire's empty name and storage are a place no variable holds, which reads as null rather than as a name "".
    [Fact]
    public async Task Instructions_give_each_stack_place_they_refer_to_with_the_variable_holding_it()
    {
        var row = Assert.Single(await Client.GetInstructionsAsync("0x1000", ct: TestContext.Current.CancellationToken));

        Assert.Equal(
            [new ListedStackVariable(-8, "local_8", "Stack[-0x8]:4"), new ListedStackVariable(-0x14, null, null)],
            row.StackVariables);
    }

    [Fact]
    public async Task Instructions_give_the_constants_their_operands_hold()
    {
        var row = Assert.Single(await Client.GetInstructionsAsync("0x1000", ct: TestContext.Current.CancellationToken));

        Assert.Equal(["0x10"], row.Constants);
    }

    // Each flag reads as false when dropped, which is the answer for a plain operand.
    [Fact]
    public async Task Instructions_say_of_each_operand_what_masks_it()
    {
        var row = Assert.Single(await Client.GetInstructionsAsync("0x1000", ct: TestContext.Current.CancellationToken));

        Assert.Equal(
            [
                new ListedOperand("r1", false, false, false) { MaskedText = "r1" },
                new ListedOperand("0x1028", true, true, true) { SeparatorBefore = ",", MaskedText = "ADDR" },
            ],
            row.Operands);
    }

    [Fact]
    public async Task InstructionDetail_maps_operands_and_pcode()
    {
        var d = await Client.GetInstructionDetailAsync("0x1000", TestContext.Current.CancellationToken);
        Assert.Equal(new byte[] { 0xAB, 0xCD }, d.Bytes);
        Assert.Equal(2, d.Operands.Count);
        var scalarOp = d.Operands[1];
        Assert.True(scalarOp.HasScalar);
        Assert.Equal(16, scalarOp.Scalar);
        Assert.Equal("register", d.Operands[0].Type);
        var pcode = Assert.Single(d.Pcode);
        Assert.Equal("COPY", pcode.Mnemonic);
        Assert.Single(pcode.Inputs);
    }

    [Fact]
    public async Task Comments_map()
    {
        var c = await Client.GetCommentsAsync("0x1000", TestContext.Current.CancellationToken);
        Assert.Equal("end of line", c.Eol);
        Assert.Equal("before", c.Pre);
        Assert.Equal("banner", c.Plate);
        Assert.Equal("", c.Post);
    }

    [Fact]
    public async Task A_page_of_comments_maps_with_where_the_next_starts()
    {
        var page = await Client.ListCommentsAsync(end: "00001fff", ct: TestContext.Current.CancellationToken);

        var row = Assert.Single(page.Addresses);
        Assert.Equal("00001000", row.Address);
        Assert.Equal("end of line", row.Comments.Eol);
        Assert.Equal("before", row.Comments.Pre);
        Assert.Equal("after 00001fff", row.Comments.Post);
        Assert.Equal("", row.Comments.Plate);
        Assert.Equal("00002000", page.NextStart);
    }

    [Fact]
    public async Task Every_page_of_comments_is_read_to_the_end()
    {
        var all = await Client.ListAllCommentsAsync(TestContext.Current.CancellationToken);

        Assert.Equal(["00001000", "00002000"], all.Select(c => c.Address));
        Assert.Equal("the second page", all[1].Comments.Plate);
    }

    [Fact]
    public async Task Bookmarks_map()
    {
        var b = Assert.Single(await Client.GetBookmarksAsync("0x1000", TestContext.Current.CancellationToken));
        Assert.Equal("Note", b.Type);
        Assert.Equal("interesting", b.Comment);
    }

    [Fact]
    public async Task RunScript_maps_output()
    {
        var output = await Client.RunScriptAsync("script.java", ct: TestContext.Current.CancellationToken);
        Assert.Equal("hello from script", output.Stdout);
    }

    // The control for ErrorContractTests: each of these reads its own reply's success flag, so a check that
    // takes an accepted write for a failure shows only here.
    public static TheoryData<string, Func<GhidraClient, Task>> AcceptedWrites => new()
    {
        { "SaveProgram", c => c.SaveProgramAsync() },
        { "CloseProgram", c => c.CloseProgramAsync() },
        { "RenameSymbol at an address", c => c.RenameSymbolAtAsync("0x1000", "newName") },
        { "RenameSymbol by name", c => c.RenameSymbolByNameAsync("oldName", "newName") },
        { "SetBookmark", c => c.SetBookmarkAsync("0x1000", comment: "n") },
    };

    [Theory]
    [MemberData(nameof(AcceptedWrites))]
    public async Task A_write_the_server_accepts_returns_without_throwing(string operation, Func<GhidraClient, Task> write)
    {
        var thrown = await Record.ExceptionAsync(() => write(Client));
        Assert.True(thrown is null, $"{operation} threw on an accepted write: {thrown?.Message}");
    }

    [Fact]
    public async Task DefineFunction_maps_the_function_and_what_it_was_carved_from()
    {
        var outcome = await Client.DefineFunctionAsync("0x2040", "Named", TestContext.Current.CancellationToken);

        Assert.Null(outcome.Refusal);
        Assert.Equal("00002040", outcome.Entry);
        Assert.Equal("Named", outcome.Name);
        Assert.Equal("00002045", Assert.Single(outcome.Body).End);
        Assert.Equal(3, outcome.InstructionCount);
        Assert.Equal("00002000", outcome.CarvedFrom);
    }

    [Fact]
    public async Task DefineFunction_maps_where_decoding_stopped()
    {
        var outcome = await Client.DefineFunctionAsync("0x2040", ct: TestContext.Current.CancellationToken);

        var stop = Assert.Single(outcome.DecodingStopped);
        Assert.Equal("00002046", stop.Address);
        Assert.Equal("Unable to resolve constructor at 00002046 (flow from 00002044)", stop.Reason);
    }

    // The entry a Thumb function reports is even, so the bit is all that says how it was decoded.
    [Fact]
    public async Task DefineFunction_maps_whether_the_code_stands_under_the_low_bits_instruction_set()
    {
        var ct = TestContext.Current.CancellationToken;

        Assert.True((await Client.DefineFunctionAsync("0x2041", ct: ct)).InstructionSetBit);
        Assert.False((await Client.DefineFunctionAsync("0x2040", ct: ct)).InstructionSetBit);
    }

    [Fact]
    public async Task DefineFunction_maps_each_function_made_with_it_in_the_servers_order()
    {
        var outcome = await Client.DefineFunctionAsync("0x2040", ct: TestContext.Current.CancellationToken);

        Assert.Equal(
            [("00002080", "thunk_FUN_00002090", true), ("00002090", "FUN_00002090", false)],
            outcome.AlsoMade.Select(made => (made.Entry, made.Name, made.InstructionSetBit)));
    }

    [Fact]
    public async Task DefineStruct_sends_either_form_and_maps_the_refusal_and_a_row_for_each_type()
    {
        var fake = new HappyFake();
        await using var server = await FakeServer.StartAsync(fake);
        var ct = TestContext.Current.CancellationToken;

        var refused = await server.Client.DefineStructAsync(
            "Rec", [new StructField(4, "short", "c"), new StructField(0, "int")], size: 8, checkOnly: true, ct: ct);

        var asked = fake.StructAsked!;
        Assert.Equal(("Rec", 8u, "", false, true), (asked.Name, asked.Size, asked.CSource, asked.Replace, asked.CheckOnly));
        Assert.Equal([(4u, "short", "c"), (0u, "int", "")], asked.Fields.Select(field => (field.Offset, field.Type, field.Name)));
        Assert.Equal(("differs", "a type of that name stands with another layout", false), (refused.Refusal, refused.Reason, refused.Changed));
        Assert.Equal("differs", Assert.Single(refused.Types).Outcome);

        var made = await server.Client.DefineTypesFromSourceAsync("struct Rec { short a; };", replace: true, keepStanding: ["/Rec"], ct: ct);

        asked = fake.StructAsked!;
        Assert.Equal(("", 0, 0u, "struct Rec { short a; };", true, false),
            (asked.Name, asked.Fields.Count, asked.Size, asked.CSource, asked.Replace, asked.CheckOnly));
        Assert.Equal(["/Rec"], asked.KeepStanding);
        Assert.Equal((null, null, true), (made.Refusal, made.Reason, made.Changed));
        Assert.Equal(
            [("Rec", "/Rec", "Structure", 6, "replaced", "Structure of 4 bytes: 0 int a"), ("RecT", "/RecT", "TypeDef", 6, "created", null)],
            made.Types.Select(type => (type.Name, type.Path, type.Kind, type.Size, type.Outcome, type.Stood)));
    }

    [Fact]
    public async Task DefinePointedFunctions_sends_the_table_and_maps_a_row_for_each_pointer()
    {
        var fake = new HappyFake();
        await using var server = await FakeServer.StartAsync(fake);
        var ct = TestContext.Current.CancellationToken;

        var made = await server.Client.DefinePointedFunctionsAsync("0x1000", 3, ct);

        Assert.Equal(("0x1000", 3u), (fake.PointedAsked!.Address, fake.PointedAsked.Count));
        Assert.True(made.Changed);
        Assert.Equal(
            [("00001000", "created", "00002040", true), ("00001004", "failed", null, false), ("00001008", "existing", "00003000", false)],
            made.Pointers.Select(row => (row.Address, row.Outcome, row.Target, row.InstructionSetBit)));
        Assert.All(made.Pointers, row => Assert.Equal("pointer", row.Kind));
        Assert.Equal(("FUN_00002040", "00002000"), (made.Pointers[0].Name, made.Pointers[0].CarvedFrom));
        var beside = Assert.Single(made.Pointers[0].AlsoMade);
        Assert.Equal(("00002090", "FUN_00002090", true), (beside.Entry, beside.Name, beside.InstructionSetBit));
        Assert.Empty(made.Pointers[1].AlsoMade);
        Assert.Equal(("null_pointer", "the pointer at 00001004 is 0, an unused slot"), (made.Pointers[1].Reason, made.Pointers[1].Detail));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => server.Client.DefinePointedFunctionsAsync("0x1000", 0, ct));
    }

    [Fact]
    public async Task Analyze_maps_the_analyzers_and_the_counts_either_side()
    {
        var run = await Client.AnalyzeAsync(
            new Dictionary<string, bool> { ["Aggressive Instruction Finder"] = true }, "0x2000", "0x20ff", TestContext.Current.CancellationToken);

        var analyzer = Assert.Single(run.Analyzers);
        Assert.Equal("Aggressive Instruction Finder", analyzer.Name);
        Assert.True(analyzer.Enabled);
        Assert.Equal("set", analyzer.Status);
        Assert.Equal(3, run.FunctionsBefore);
        Assert.Equal(5, run.FunctionsAfter);
        Assert.Equal(40, run.InstructionsBefore);
        Assert.Equal(52, run.InstructionsAfter);
        Assert.Equal(TimeSpan.FromMilliseconds(1234), run.Elapsed);
    }

    // find_bytes and find_values read one rule: 0 is the natural alignment of what is searched for. For bytes that is any
    // address, and the search left at its default was refused where 0 was written out (D145).
    [Fact]
    public async Task FindBytes_takes_alignment_0_as_any_address_and_refuses_a_negative_one()
    {
        var fake = new HappyFake();
        await using var server = await FakeServer.StartAsync(fake);
        var ct = TestContext.Current.CancellationToken;

        Assert.Single((await server.Client.FindBytesAsync([1, 2], alignment: 0, ct: ct)).Matches);
        Assert.Equal(0u, fake.AlignmentSearched);
        await server.Client.FindBytesAsync([1, 2], ct: ct);
        Assert.Equal(0u, fake.AlignmentSearched);
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => server.Client.FindBytesAsync([1, 2], alignment: -1, ct: ct));
    }

    [Fact]
    public async Task FindBytes_maps_matches_and_what_was_searched()
    {
        var fake = new HappyFake();
        await using var server = await FakeServer.StartAsync(fake);

        var found = await server.Client.FindBytesAsync([1, 2], alignment: 4, ct: TestContext.Current.CancellationToken);

        Assert.Equal(4u, fake.AlignmentSearched);
        var match = Assert.Single(found.Matches);
        Assert.Equal("main", match.FunctionName);
        Assert.Equal([1, 0xAB], match.Bytes);
        Assert.Equal((1L, "00001004"), (match.RunCount, match.RunLast));
        var run = Assert.Single((await server.Client.FindBytesAsync([1, 2], runs: true, ct: TestContext.Current.CancellationToken)).Matches);
        Assert.Equal((29L, "00001020"), (run.RunCount, run.RunLast));
        Assert.Equal("00001010", found.NextStart);
        Assert.Equal(16UL, found.SearchedBytes);
        Assert.Equal(".text", Assert.Single(found.SearchedBlocks).Name);
        Assert.Equal(".bss", Assert.Single(found.SkippedUninitialized).Name);
        Assert.Equal(".comment", Assert.Single(found.SkippedNotLoaded).Name);
        Assert.Equal("view", Assert.Single(found.SkippedMapped).Name);
    }

    [Fact]
    public async Task ListMemoryBlocks_maps_block_range_and_permissions()
    {
        var b = Assert.Single(await Client.ListMemoryBlocksAsync(TestContext.Current.CancellationToken));
        Assert.Equal(".text", b.Name);
        Assert.Equal("00001000", b.Start);
        Assert.Equal("00001fff", b.End);
        Assert.Equal(4096UL, b.Size);
        Assert.True(b.Initialized);
        Assert.True(b.Read);
        Assert.False(b.Write);
        Assert.True(b.Execute);
        Assert.True(b.Volatile);
    }

    [Fact]
    public async Task FindStrings_maps_text_and_xrefs()
    {
        var found = await Client.FindStringsAsync("config", ct: TestContext.Current.CancellationToken);
        Assert.True(found.Truncated);
        var s = Assert.Single(found.Matches);
        Assert.Equal("00002000", s.Address);
        Assert.Equal("config.ini", s.Text);
        Assert.False(s.IsUnicode);
        Assert.Equal("00001500", Assert.Single(s.XrefFrom));
        Assert.Equal("US-ASCII", s.Charset);
        Assert.Equal(11, s.Length);
    }

    // Dropped, both read as the answer for a program where Ghidra defined no string at all.
    [Fact]
    public async Task FindStrings_maps_what_was_searched()
    {
        var found = await Client.FindStringsAsync("config", ct: TestContext.Current.CancellationToken);

        Assert.Equal(7, found.SearchedStrings);
        var block = Assert.Single(found.BlocksWithoutStrings);
        Assert.Equal((".rsrc", "00005000", 512UL), (block.Name, block.Start, block.Size));
    }

    [Fact]
    public async Task Imports_map_name_library_and_external_address()
    {
        var imp = Assert.Single(await Client.ListImportsAsync(ct: TestContext.Current.CancellationToken));
        Assert.Equal("CryptDecrypt", imp.Name);
        Assert.Equal("KERNEL32.dll", imp.Library);
        Assert.Equal("EXTERNAL:00000001", imp.ExternalAddress);
        Assert.Equal("00002090", imp.ResolvedAddress);
        Assert.Equal("00402004", imp.SlotAddress);
        Assert.True(imp.IsFunction);
    }

    [Fact]
    public async Task Exports_map_address_and_name()
    {
        var exp = Assert.Single(await Client.ListExportsAsync(TestContext.Current.CancellationToken));
        Assert.Equal("00001000", exp.Address);
        Assert.Equal("start", exp.Name);
    }

    [Fact]
    public async Task Project_programs_send_the_project_and_map_each_program_with_its_path()
    {
        var fake = new HappyFake();
        await using var server = await FakeServer.StartAsync(fake);

        var programs = await server.Client.ListProjectProgramsAsync("work/proj.gpr", TestContext.Current.CancellationToken);

        Assert.Equal("work/proj.gpr", fake.ProjectListed);
        Assert.Equal<ProjectProgram>(
            [
                new ProjectProgram { Name = "tool.exe", Path = "/tool.exe", LanguageId = "x86:LE:32:default", Sha256 = new string('a', 64) },
                new ProjectProgram { Name = "tool.exe", Path = "/older/tool.exe", LanguageId = "x86:LE:32:default", Sha256 = "" },
            ],
            programs);
    }

    [Fact]
    public async Task DataType_maps_struct_members_and_enum_constants()
    {
        var ct = TestContext.Current.CancellationToken;

        var s = await Client.GetDataTypeAsync("Header", ct);
        Assert.Equal("struct", s.Kind);
        var member = s.Members[1];
        Assert.Equal(4, member.Offset);
        Assert.Equal("size", member.FieldName);

        var e = await Client.GetDataTypeAsync("Color", ct);
        Assert.Equal("enum", e.Kind);
        var green = Assert.Single(e.EnumConstants, c => c.Name == "GREEN");
        Assert.Equal(1L, green.Value);
    }
}

/// <summary>A server older than <c>DataAtRequest.data_type</c>: it answers with the program's item whatever it is asked.</summary>
internal sealed class DataAtWithoutReadingFake : CurrentWireFake
{
    public override Task<Protocol.DataReply> GetDataAt(Protocol.DataAtRequest request, Grpc.Core.ServerCallContext context) =>
        Task.FromResult(new Protocol.DataReply
        {
            Success = true,
            Data = new Protocol.DataItem { Address = "00003000", DataType = "float", Length = 4, Value = "1.5", Defined = true },
        });
}

/// <summary>
/// A server older than <c>OpenProgramRequest.program_sha256</c>: given a project and no program path, it opens the first
/// program in the root folder and gives no <c>path_in_project</c>.
/// </summary>
internal sealed class OpenWithoutHashFake : CurrentWireFake
{
    public override Task<Protocol.OpenProgramReply> OpenProgram(Protocol.OpenProgramRequest request, Grpc.Core.ServerCallContext context) =>
        Task.FromResult(new Protocol.OpenProgramReply { Success = true, ProgramName = "first.bin", LanguageId = "Toy:LE:32:default", FunctionCount = 5 });
}

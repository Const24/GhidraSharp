using Const24.GhidraSharp.Mcp.Tools;
using static Const24.GhidraSharp.Tests.Integration.X86Image;
using static Const24.GhidraSharp.Tests.ToolReply;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// How <c>anchors</c> and <c>call_graph</c> follow calls on a real engine: through an import's stub, through
/// a thunk that records no call, and past a name more than one function has.
/// </summary>
[Trait("Category", "Integration")]
public sealed class CallGraphRepliesTests : IEngineGated
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // An ELF import's calls reach its stub, whose symbol has the short name, and nothing refers to the address
    // imports gives for it. So the name imports hands out matched one row with nothing behind it, which reads
    // as "nothing calls this". Two of these imports end in the same word, so that word cannot be the way there.
    [Fact]
    public async Task Anchors_given_the_name_imports_hands_out_returns_the_calls_that_reach_its_stub()
    {
        var (image, calls) = ElfWithImports.Build();
        await using var bench = await ToolBench.OpenAsync(image, writable: false, baseAddress: null, language: null);

        var imports = await bench.ClientCallAsync(c => c.ListImportsAsync(null, Ct));
        var functions = await bench.ClientCallAsync(c => c.ListFunctionsAsync(ct: Ct));
        Assert.Equal(
            ["Foo::Bar::baz", "Foo::baz", "Foo::unused", "plain_import"],
            imports.Select(i => i.Name).Order(StringComparer.Ordinal));

        foreach (var import in imports.OrderBy(i => i.Name, StringComparer.Ordinal))
        {
            // The control is Foo::unused: it has a stub and no calls, and that answer is still empty.
            var expected = calls[import.Name]
                .Select(call => (call.Function, CallSite: AddressPlus(functions.Single(f => f.Name == call.Function).EntryPoint, call.Offset)))
                .OrderBy(call => call.CallSite, StringComparer.Ordinal)
                .ToList();

            var rows = ((IEnumerable<object>)ToolReply.Field(
                await GraphTools.Anchors(bench.Sessions, bench.ProgramId, [import.Name], ct: Ct), "matches")!).ToList();
            var callers = rows
                .Where(row => (string)ToolReply.Field(row, "reference_type")! == DirectCall)
                .Select(row => (Function: (string)ToolReply.Field(row, "containing_function")!, CallSite: (string)ToolReply.Field(row, "call_site")!))
                .OrderBy(call => call.CallSite, StringComparer.Ordinal)
                .ToList();
            Assert.Equal(expected, callers);

            // The address imports gives for this purpose answers the same. Nothing names that address, so each
            // row names what it does point at. A flat name also matches the symbols of its stub, and that finds
            // the same references again, which must not make a second row.
            var references = await bench.ClientCallAsync(c => c.GetReferencesToAsync(import.ExternalAddress, Ct));
            Assert.Equal(
                references.Select(r => (From: r.FromAddress, To: r.ToAddress)).Order(),
                rows.Select(row => (From: (string)ToolReply.Field(row, "call_site")!, To: (string)ToolReply.Field(row, "symbol_address")!)).Order());
            Assert.DoesNotContain(references, r => r.ToAddress == import.ExternalAddress);
        }
    }

    // A call reaches the stub, the stub reaches the loader's placeholder, and no list has that placeholder.
    // So the edge has to name the import, or a walk from the address imports gives finds nothing.
    [Fact]
    public async Task A_stubs_target_is_the_import_at_the_address_imports_gives_for_it()
    {
        var (image, _) = ElfWithImports.Build();
        await using var bench = await ToolBench.OpenAsync(image, writable: false, baseAddress: null, language: null);

        var import = (await bench.ClientCallAsync(c => c.ListImportsAsync(null, Ct))).Single(i => i.Name == "plain_import");
        var functions = await bench.ClientCallAsync(c => c.ListFunctionsAsync(includeCalls: true, Ct));
        var stub = functions.Single(f => f.IsThunk && f.Name == "plain_import");

        Assert.Equal(import.ExternalAddress, stub.ThunkTargetEntry);
        Assert.Equal(import.Name, stub.ThunkTargetName);
        Assert.Contains(stub.EntryPoint, functions.Single(f => f.Name == "use").CallEntries!);

        // The lookup still answers at the placeholder, and says what it stands for.
        var (_, _, placeholder) = await bench.FunctionShapesAsync();
        var detail = await bench.ClientCallAsync(c => c.GetFunctionAtAsync(placeholder, includeCallers: false, Ct));
        Assert.StartsWith("EXTERNAL:", detail.ThunkTargetEntry, StringComparison.Ordinal);
    }

    // A jump is not a call, so Ghidra's own list of callees has nothing for this: 35 of the 36 thunks of
    // decompile.exe, measured on 2026-11-01. Only the thunk's target says where the chain goes on.
    private const string ThunkAt = "00401020";
    private const string ThunkTarget = "00401040";

    private static byte[] CallThroughAThunk()
    {
        var image = new byte[0x1000];
        void Put(int at, params byte[] bytes) => bytes.CopyTo(image, at);
        Put(0x00, 0xE8, 0x1B, 0, 0, 0);       // CALL +0x20
        Put(0x05, 0xC3);                      // RET
        Put(0x20, 0xE9, 0x1B, 0, 0, 0);       // JMP +0x40
        Put(0x40, 0xB8, 7, 0, 0, 0, 0xC3);    // MOV EAX,7; RET
        return image;
    }

    [Fact]
    public async Task A_thunk_with_no_recorded_call_still_says_where_it_forwards()
    {
        await using var bench = await ToolBench.OpenAsync(CallThroughAThunk(), writable: false);

        var functions = await bench.ClientCallAsync(c => c.ListFunctionsAsync(includeCalls: true, Ct));
        var thunk = functions.Single(f => f.EntryPoint == ThunkAt);

        Assert.True(thunk.IsThunk);
        Assert.Empty(thunk.CallEntries!);
        Assert.Equal(ThunkTarget, thunk.ThunkTargetEntry);
        Assert.Equal(
            ThunkTarget,
            (await bench.ClientCallAsync(c => c.GetFunctionAtAsync(ThunkAt, includeCallers: false, Ct))).ThunkTargetEntry);
    }

    // Keyed on names, this graph has one same_name: its two edges collapse into one, and the callers of one
    // are the callers of the other.
    [Fact]
    public async Task Call_graph_keeps_two_functions_of_one_name_apart()
    {
        await using var bench = await ToolBench.OpenAsync(FiveFunctions(), writable: true);
        await bench.RunScriptAsync("ShareAName", ShareAName);

        var down = await GraphTools.CallGraph(bench.Sessions, bench.ProgramId, Entry, "down", ct: Ct);

        Assert.Equal(
            [LoadsFirstGlobal, LoadsSecondGlobal, ReturnsOne, ReturnsTwo],
            Items(down).Select(row => (string)ToolReply.Field(row, "to_entry")!));
        Assert.Equal("exhausted", ToolReply.Field(down, "stopped_by"));

        var up = await GraphTools.CallGraph(bench.Sessions, bench.ProgramId, ReturnsTwo, "up", ct: Ct);
        Assert.Equal(Entry, ToolReply.Field(Assert.Single(Items(up)), "from_entry"));
        Assert.Equal("same_name", ToolReply.Field(ToolReply.Field(up, "root")!, "name"));

        // By its entry, because its name no longer says which.
        var path = await GraphTools.CallGraph(bench.Sessions, bench.ProgramId, Entry, "path", target: ReturnsTwo, ct: Ct);
        Assert.Equal([Entry, ReturnsTwo], Entries(path));
    }

    // Every call to an import on an ELF goes through its stub, so a walk that stopped there, or could not
    // start from the address imports gives, would say nothing calls it.
    [Fact]
    public async Task Call_graph_reaches_an_import_through_its_stub_and_back()
    {
        var (image, _) = ElfWithImports.Build();
        await using var bench = await ToolBench.OpenAsync(image, writable: false, baseAddress: null, language: null);
        var imports = await bench.ClientCallAsync(c => c.ListImportsAsync(null, Ct));
        var functions = await bench.ClientCallAsync(c => c.ListFunctionsAsync(ct: Ct));
        var import = imports.Single(i => i.Name == "Foo::Bar::baz");
        var use = functions.Single(f => f.Name == "use").EntryPoint;

        var oneHop = await GraphTools.CallGraph(bench.Sessions, bench.ProgramId, import.ExternalAddress, "up", ct: Ct);
        var stubRow = Assert.Single(Items(oneHop));
        Assert.Equal(true, ToolReply.Field(stubRow, "thunk"));
        Assert.Equal(1, ToolReply.Field(stubRow, "edges_past_depth"));
        Assert.Equal("depth", ToolReply.Field(oneHop, "stopped_by"));

        var twoHops = await GraphTools.CallGraph(bench.Sessions, bench.ProgramId, import.ExternalAddress, "up", depth: 2, ct: Ct);
        Assert.Contains(Items(twoHops), row => (string)ToolReply.Field(row, "from_entry")! == use);
        Assert.Equal("exhausted", ToolReply.Field(twoHops, "stopped_by"));

        // By the name imports hands out, which no function has.
        var path = await GraphTools.CallGraph(bench.Sessions, bench.ProgramId, use, "path", target: import.Name, ct: Ct);
        Assert.Equal("reached", ToolReply.Field(path, "goal_status"));
        Assert.Equal([use, (string)ToolReply.Field(stubRow, "from_entry")!, import.ExternalAddress], Entries(path));

        // The control: this one has a stub and nothing calls it.
        var unused = await GraphTools.CallGraph(bench.Sessions, bench.ProgramId, use, "path", target: "Foo::unused", ct: Ct);
        Assert.Equal("not_reached", ToolReply.Field(unused, "goal_status"));

        // By a name its stub has too, as a plain import's has on every ELF: nothing here is a choice to refuse.
        var plain = imports.Single(i => i.Name == "plain_import");
        var byShared = await GraphTools.CallGraph(bench.Sessions, bench.ProgramId, use, "path", target: plain.Name, ct: Ct);
        Assert.Equal(plain.ExternalAddress, Entries(byShared).Last());
    }

    // A PE's shape: a call through the import table goes straight to the import, and a stub of it sits unused.
    // Beside it, a function that merely has the name of another import.
    private const string ImportsBesideFunctions = """
        import ghidra.app.script.GhidraScript;
        import ghidra.program.model.symbol.RefType;
        import ghidra.program.model.symbol.SourceType;

        public class ImportsBesideFunctions extends GhidraScript {
            @Override protected void run() throws Exception {
                var externals = currentProgram.getExternalManager();
                var functions = currentProgram.getFunctionManager();
                var forwarded = externals.addExtFunction("LIB.dll", "forwarded", null, SourceType.USER_DEFINED);
                functions.getFunctionAt(toAddr(0x401040L)).setThunkedFunction(forwarded.getFunction());
                currentProgram.getReferenceManager().addExternalReference(
                    toAddr(0x401020L), 0, forwarded, SourceType.USER_DEFINED, RefType.COMPUTED_CALL);

                externals.addExtFunction("LIB.dll", "clash", null, SourceType.USER_DEFINED);
                functions.getFunctionAt(toAddr(0x401050L)).setName("clash", SourceType.USER_DEFINED);
            }
        }
        """;

    [Fact]
    public async Task Call_graph_finds_a_direct_call_to_an_import_by_the_name_its_stub_has()
    {
        await using var bench = await ToolBench.OpenAsync(FiveFunctions(), writable: true);
        await bench.RunScriptAsync("ImportsBesideFunctions", ImportsBesideFunctions);
        var imports = await bench.ClientCallAsync(c => c.ListImportsAsync(null, Ct));
        var forwarded = imports.Single(i => i.Name == "forwarded").ExternalAddress;

        var path = await GraphTools.CallGraph(bench.Sessions, bench.ProgramId, LoadsFirstGlobal, "path", target: "forwarded", ct: Ct);

        Assert.Equal("reached", ToolReply.Field(path, "goal_status"));
        Assert.Equal([LoadsFirstGlobal, forwarded], Entries(path));
    }

    [Fact]
    public async Task Call_graph_refuses_a_target_name_a_function_and_an_unrelated_import_have()
    {
        await using var bench = await ToolBench.OpenAsync(FiveFunctions(), writable: true);
        await bench.RunScriptAsync("ImportsBesideFunctions", ImportsBesideFunctions);
        var imports = await bench.ClientCallAsync(c => c.ListImportsAsync(null, Ct));

        var refused = await Assert.ThrowsAsync<AmbiguousFunctionNameException>(
            () => GraphTools.CallGraph(bench.Sessions, bench.ProgramId, LoadsFirstGlobal, "path", target: "clash", ct: Ct));

        Assert.Equal([imports.Single(i => i.Name == "clash").ExternalAddress, ReturnsTwo], refused.Entries);
    }

    [Fact]
    public async Task Call_graph_goes_through_a_thunk_that_records_no_call()
    {
        await using var bench = await ToolBench.OpenAsync(CallThroughAThunk(), writable: false);

        var path = await GraphTools.CallGraph(bench.Sessions, bench.ProgramId, Entry, "path", target: ThunkTarget, ct: Ct);

        Assert.Equal("reached", ToolReply.Field(path, "goal_status"));
        Assert.Equal([Entry, ThunkAt, ThunkTarget], Entries(path));
    }

    [Fact]
    public async Task Call_graph_refuses_a_target_name_two_functions_have()
    {
        await using var bench = await ToolBench.OpenAsync(FiveFunctions(), writable: true);
        await bench.RunScriptAsync("ShareAName", ShareAName);

        var refused = await Assert.ThrowsAsync<AmbiguousFunctionNameException>(
            () => GraphTools.CallGraph(bench.Sessions, bench.ProgramId, Entry, "path", target: "same_name", ct: Ct));

        Assert.Equal([ReturnsOne, ReturnsTwo], refused.Entries);
    }

    // Ghidra makes a function where a call it resolved goes, whatever is there, so an edge to a word of data read as one to
    // code, and unresolved_call_sites, rightly 0, told nothing of it.
    [Fact]
    public async Task A_call_resolved_into_data_names_what_its_callee_holds()
    {
        await using var bench = await ToolBench.OpenAsync(FiveFunctionsAndTwoComputedCalls(), writable: true);
        await bench.RunScriptAsync("CallIntoData", CallIntoData);

        var down = await GraphTools.CallGraph(bench.Sessions, bench.ProgramId, Entry, "down", depth: 2, ct: Ct);

        Assert.Equal(
            [$"{LoadsFirstGlobal} ", $"{LoadsSecondGlobal} ", $"{ReturnsOne} ", $"{ReturnsTwo} ", $"{HeldData} data", $"{HeldNothing} undefined"],
            Items(down).Select(row => $"{ToolReply.Field(row, "to_entry")} {ToolReply.Field(row, "to_code_unit")}"));
        Assert.Equal(0, ToolReply.Field(down, "unresolved_call_sites"));

        var up = await GraphTools.CallGraph(bench.Sessions, bench.ProgramId, HeldData, "up", ct: Ct);
        Assert.Equal("data", ToolReply.Field(Assert.Single(Items(up)), "to_code_unit"));

        // And on the last step of a search that ends there.
        var path = await GraphTools.CallGraph(bench.Sessions, bench.ProgramId, Entry, "path", target: HeldData, ct: Ct);
        Assert.Equal(
            [$"{Entry} ", $"{ReturnsTwo} ", $"{HeldData} data"],
            ((IEnumerable<object>)ToolReply.Field(path, "path")!).Select(step => $"{ToolReply.Field(step, "entry")} {ToolReply.Field(step, "code_unit")}"));
    }

    // A walk goes on from each of these two, and was taken to mean code at the entry: the first instruction typed as data while
    // the rest of the body calls, and a thunk by record on bytes nothing defines.
    [Fact]
    public async Task A_callee_that_calls_on_and_starts_with_no_instruction_says_what_is_there()
    {
        var image = FiveFunctions();
        new byte[] { 0xB8, 2, 0, 0, 0, 0xE8, 0xE6, 0xFF, 0xFF, 0xFF, 0xFF, 0xD0, 0xC3 }.CopyTo(image, 0x50);   // MOV EAX,2; CALL 00401040; CALL EAX; RET
        await using var bench = await ToolBench.OpenAsync(image, writable: true);
        await bench.RunScriptAsync("StartWithNoCode", """
            import ghidra.app.script.GhidraScript;
            import ghidra.program.model.address.AddressSet;
            import ghidra.program.model.symbol.RefType;
            import ghidra.program.model.symbol.SourceType;

            public class StartWithNoCode extends GhidraScript {
                @Override protected void run() throws Exception {
                    clearListing(toAddr(0x401050L), toAddr(0x401054L));
                    createDWord(toAddr(0x401050L));
                    var functions = currentProgram.getFunctionManager();
                    var stub = toAddr(0x401a00L);
                    currentProgram.getReferenceManager().addMemoryReference(
                        toAddr(0x40105aL), stub, RefType.COMPUTED_CALL, SourceType.ANALYSIS, 0);
                    functions.createFunction("stub", stub, new AddressSet(stub), SourceType.USER_DEFINED)
                        .setThunkedFunction(functions.getFunctionAt(toAddr(0x401040L)));
                }
            }
            """);

        // Both ends of each edge, as a callee has one row for each function that calls it.
        var down = await GraphTools.CallGraph(bench.Sessions, bench.ProgramId, Entry, "down", depth: 3, ct: Ct);
        Assert.Equal(
            [
                $"{Entry}>{LoadsFirstGlobal} ", $"{Entry}>{LoadsSecondGlobal} ", $"{Entry}>{ReturnsOne} ", $"{Entry}>{ReturnsTwo} data",
                $"{ReturnsTwo}>{ReturnsOne} ", $"{ReturnsTwo}>{HeldNothing} undefined", $"{HeldNothing}>{ReturnsOne} ",
            ],
            Items(down).Select(row => $"{ToolReply.Field(row, "from_entry")}>{ToolReply.Field(row, "to_entry")} {ToolReply.Field(row, "to_code_unit")}"));

        var path = await GraphTools.CallGraph(bench.Sessions, bench.ProgramId, Entry, "path", target: HeldNothing, ct: Ct);
        Assert.Equal(
            [$"{Entry} ", $"{ReturnsTwo} data", $"{HeldNothing} undefined"],
            ((IEnumerable<object>)ToolReply.Field(path, "path")!).Select(step => $"{ToolReply.Field(step, "entry")} {ToolReply.Field(step, "code_unit")}"));
    }

    private const string DirectCall = "UNCONDITIONAL_CALL";

    private static string AddressPlus(string address, int offset) =>
        (Convert.ToUInt64(address, 16) + (ulong)offset).ToString("x8", System.Globalization.CultureInfo.InvariantCulture);
}

using System.Buffers.Binary;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Tests.Integration;

namespace Const24.GhidraSharp.Tests.Correctness;

/// <summary>
/// Code that only jumps away and that Ghidra takes for a stub, making a function of what it jumps to as well: every function
/// a call made is in its reply and in the journal and comes back by a replay, and a name given for the stub is the stub's own,
/// on images whose every instruction is written here.
/// </summary>
[Trait("Category", "Integration")]
[Trait("Tier", "Correctness")]
public sealed class StubFunctionsTests : IEngineGated
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // In FingerprintCases: a bra to the target, another to that stub, and a routine of its own.
    private const string Stub = "00002030";
    private const string Target = "00002040";
    private const string StubOfTheStub = "00002078";
    private const string Routine = "00002008";

    private const string ComputedName = "thunk_FUN_00002040";
    private const string TargetsName = "FUN_00002040";

    // Stubs that jump through a constant, of which Ghidra makes a stub only where what the constant names is decoded: one below its
    // target at 0x2040, two above it, and a stub of the second. A routine that jumps back to the stub that jumps to it. A table of
    // a stub and its target, an unused slot between, without which analysis reads the table and decodes both. And two targets that
    // jump on to a function between themselves and their stubs: one in one range at 0x2120, one in two at 0x2320 with a block of
    // the target's own between them. Beside them a stub that jumps to 0x2040 by itself, and a chain of two such stubs below its end. And a
    // stub that jumps by itself to the one at 0x2060, in a table with 0x2040.
    private static byte[] StubsThroughAConstant() => FlowImage.Of(
        0x400,
        (0x000, [0x000B, 0x0009]),                                  // rts; nop
        (0x010, [0xD001, 0x402B, 0x0009, 0xFFFF, 0x0000, 0x2040]),  // mov.l @(0x2018),r0; jmp @r0; nop
        (0x020, [0xD001, 0x402B, 0x0009, 0xFFFF, 0x0000, 0x2040]),
        (0x040, [0xE003, 0x000B, 0x0009]),                          // mov #3,r0; rts; nop
        (0x050, [0xAFF6, 0x0009]),                                  // bra 0x2040; nop
        (0x060, [0xD001, 0x402B, 0x0009, 0xFFFF, 0x0000, 0x2040]),
        (0x080, [0xD001, 0x402B, 0x0009, 0xFFFF, 0x0000, 0x2040]),
        (0x0A0, [0xD001, 0x402B, 0x0009, 0xFFFF, 0x0000, 0x2080]),
        (0x0C0, [0xE001, 0xA005, 0x0009]),                          // mov #1,r0; bra 0x20d0; nop
        (0x0D0, [0xAFF6, 0x0009]),                                  // bra 0x20c0; nop
        (0x0E0, [0x0000, 0x2080, 0x0000, 0x0000, 0x0000, 0x2040]),
        (0x100, [0xE004, 0xA00D, 0x0009]),                          // mov #4,r0; bra 0x2120; nop
        (0x120, [0xE005, 0x000B, 0x0009]),
        (0x140, [0xD001, 0x402B, 0x0009, 0xFFFF, 0x0000, 0x2100]),
        (0x150, [0xA006, 0x0009]),                                  // bra 0x2160; nop
        (0x160, [0xA00E, 0x0009]),                                  // bra 0x2180; nop
        (0x180, [0xE006, 0x000B, 0x0009]),
        (0x300, [0xE00C, 0x8B15, 0xA00C, 0x0009]),                  // mov #12,r0; bf 0x2330; bra 0x2320; nop
        (0x320, [0x8B0E, 0x000B, 0x0009]),                          // bf 0x2340; rts; nop
        (0x330, [0xE00D, 0x000B, 0x0009]),
        (0x340, [0xE00B, 0x000B, 0x0009]),
        (0x360, [0xD001, 0x402B, 0x0009, 0xFFFF, 0x0000, 0x2300]),
        (0x380, [0xAFBE, 0x0009]),                                  // bra 0x2300; nop
        (0x3A0, [0xAE5E, 0x0009]),                                  // bra 0x2060; nop
        (0x3B0, [0x0000, 0x23A0, 0x0000, 0x0000, 0x0000, 0x2040]));

    // Each call of a session, in its order: an address, with a name given after =, or the table.
    private static async Task DefineEachAsync(PlacedBench bench, string calls)
    {
        foreach (var call in calls.Split(' '))
        {
            if (call == "table")
            {
                // The stub's slot makes the target too, so the target's finds it existing.
                Assert.Equal((1, 1, 1), Counts(await AnnotationTools.DefinePointedFunctions(bench.Sessions, bench.Journal, bench.ProgramId, "0x20e0", 3, Ct)));
                continue;
            }
            var reply = await DefineAsync(bench, "0x" + call.Split('=')[0], call.Contains('=', StringComparison.Ordinal) ? call.Split('=')[1] : null);
            Assert.Equal(true, ToolReply.Field(reply, "defined"));
        }
    }

    // Every function of the program: its entry, name and the name's source, what it jumps to as a stub, and its body.
    private static async Task<List<string>> FunctionsAsync(PlacedBench bench)
    {
        var told = new List<string>();
        foreach (var function in await bench.WithClientAsync(c => c.ListFunctionsAsync(includeCalls: true, Ct)))
        {
            var (name, source) = await PrimaryAsync(bench, function.EntryPoint);
            told.Add($"{function.EntryPoint} {name} {source} -> {function.ThunkTargetEntry}: {string.Join(' ', function.Body.Select(range => $"{range.Start}-{range.End}"))}");
        }
        return told;
    }

    // The journal as a build before the field wrote it.
    private static async Task TakeTheFieldOutAsync(PlacedBench bench)
    {
        var path = bench.Journal.PathFor(bench.Sha);
        var lines = await File.ReadAllTextAsync(path, Ct);
        var without = System.Text.RegularExpressions.Regex.Replace(lines, ",\"stub_of\":\"[^\"]*\"", "");
        Assert.NotEqual(lines, without);
        await File.WriteAllTextAsync(path, without, Ct);
    }

    private static async Task<PlacedBench> OpenAsync(byte[]? image = null)
    {
        var bench = new PlacedBench(image ?? Sh2Image.FingerprintCases(), Sh2Image.Language, Sh2Image.Base);
        await bench.OpenAsync();
        return bench;
    }

    private static Task<object> DefineAsync(PlacedBench bench, string address, string? name = null) =>
        AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, address, name, Ct);

    private static List<(string? Entry, string? Name)> AlsoMade(object reply) =>
        [.. AlsoMadeRows(reply).Select(row => ((string?)ToolReply.Field(row, "entry"), (string?)ToolReply.Field(row, "name")))];

    private static IEnumerable<object> AlsoMadeRows(object reply) => (IEnumerable<object>?)ToolReply.Field(reply, "also_made") ?? [];

    // Every edit's line: where, what it wrote, and the stub it says the function was made with.
    private static async Task<List<(string? Kind, string? Address, string? New, string? Stub)>> LinesAsync(PlacedBench bench) =>
        [.. (await bench.EditLinesAsync()).Select(line => (line.Kind, line.Address, line.New, line.Detail("made_with_stub")))];

    [Fact]
    public async Task A_function_made_of_a_stubs_target_is_named_and_has_a_line_of_its_own()
    {
        await using var bench = await OpenAsync();
        var stood = await bench.FunctionEntriesAsync();

        var reply = await DefineAsync(bench, Stub);

        Assert.Equal((true, Stub, ComputedName), (ToolReply.Field(reply, "defined"), ToolReply.Field(reply, "entry"), ToolReply.Field(reply, "name")));
        Assert.Equal([(Target, TargetsName)], AlsoMade(reply));
        Assert.Equal([Stub, Target], (await bench.FunctionEntriesAsync()).Except(stood));
        Assert.Equal(
            [("define_function", "2030", ComputedName, null), ("define_function", "2040", TargetsName, "2030")],
            await LinesAsync(bench));
    }

    [Fact]
    public async Task A_stub_of_a_stub_names_every_link_that_was_made()
    {
        await using var bench = await OpenAsync();
        var stood = await bench.FunctionEntriesAsync();

        var reply = await DefineAsync(bench, StubOfTheStub);

        // Nearest to the stub first, and each came with the stub the call was given.
        Assert.Equal([(Stub, ComputedName), (Target, TargetsName)], AlsoMade(reply));
        Assert.Equal([Stub, Target, StubOfTheStub], (await bench.FunctionEntriesAsync()).Except(stood));
        Assert.Equal(
            [
                ("define_function", "2078", ComputedName, null), ("define_function", "2030", ComputedName, "2078"),
                ("define_function", "2040", TargetsName, "2078"),
            ],
            await LinesAsync(bench));
    }

    // The control: what stood before the call is nothing the call made, however far the chain goes on.
    [Fact]
    public async Task A_stub_of_a_function_that_stands_names_no_other()
    {
        await using var bench = await OpenAsync();
        Assert.Null(ToolReply.Field(await DefineAsync(bench, Target), "also_made"));

        var reply = await DefineAsync(bench, Stub);

        Assert.Equal((Stub, ComputedName), (ToolReply.Field(reply, "entry"), ToolReply.Field(reply, "name")));
        Assert.Null(ToolReply.Field(reply, "also_made"));
        Assert.Equal(
            [("define_function", "2040", TargetsName, null), ("define_function", "2030", ComputedName, null)],
            await LinesAsync(bench));
    }

    // Past the image's end there is no memory, and Ghidra makes an external function for what the stub jumps to, which no
    // count of a program's functions holds.
    [Fact]
    public async Task A_stub_that_jumps_out_of_memory_names_no_external_function()
    {
        var image = Sh2Image.FingerprintCases();
        BinaryPrimitives.WriteUInt32BigEndian(image.AsSpan(0x88), 0xA0BA0009);  // bra 0x2200; nop
        await using var bench = await OpenAsync(image);

        var reply = await DefineAsync(bench, "00002088");

        Assert.Equal("thunk_EXT_FUN_00002200", ToolReply.Field(reply, "name"));
        Assert.Null(ToolReply.Field(reply, "also_made"));
        Assert.Equal([("define_function", "2088", "thunk_EXT_FUN_00002200", null)], await LinesAsync(bench));
    }

    [Fact]
    public async Task A_table_tells_every_function_it_made_and_journals_each()
    {
        var image = Sh2Image.FingerprintCases();
        foreach (var (slot, pointer) in new[] { (0xA0, 0x2078u), (0xA4, 0x2040u), (0xA8, 0x2008u) })
        {
            BinaryPrimitives.WriteUInt32BigEndian(image.AsSpan(slot), pointer);
        }
        await using var bench = await OpenAsync(image);
        var stood = await bench.FunctionEntriesAsync();

        var reply = await PointedAsync(bench);

        // The second slot names what the first one's stub jumps to, a function by the time its turn came.
        Assert.Equal((2, 1, 0), Counts(reply));
        Assert.Equal(["created", "existing", "created"], ((IEnumerable<object>)ToolReply.Field(reply, "pointers")!).Select(row => ToolReply.Field(row, "outcome")));
        Assert.Equal([(Stub, ComputedName), (Target, TargetsName)], AlsoMade(reply));
        Assert.All(AlsoMadeRows(reply), row => Assert.Equal(StubOfTheStub, ToolReply.Field(row, "stub")));
        Assert.Null(ToolReply.Field(reply, "also_made_total"));
        Assert.Equal([Routine, Stub, Target, StubOfTheStub], (await bench.FunctionEntriesAsync()).Except(stood));
        List<(string?, string?, string?, string?)> lines =
        [
            ("define_function", "2078", ComputedName, null), ("define_function", "2030", ComputedName, "2078"),
            ("define_function", "2040", TargetsName, "2078"), ("define_function", "2008", "FUN_00002008", null),
        ];
        Assert.Equal(lines, await LinesAsync(bench));

        var again = await PointedAsync(bench);

        Assert.Equal((0, 3, 0), Counts(again));
        Assert.Null(ToolReply.Field(again, "also_made"));
        Assert.Equal(lines, await LinesAsync(bench));
    }

    // On a rebuilt store the highest function was made first, with nothing decoded yet where the stub's constant leads, and the
    // stub came back an ordinary function, counted applied. The last two rows held before, a stub below its target and one that
    // jumps by itself; and the routine a stub jumps back to holds the stub until that is made (D283).
    [Theory]
    [InlineData("2040 2060", 2)]
    [InlineData("2040 2060 2080", 3)]
    [InlineData("2040 2080 20a0", 3)]
    [InlineData("table", 2)]
    [InlineData("20c0 20d0", 2)]
    [InlineData("2040 2020", 2)]
    [InlineData("2030", 2)]
    public async Task A_stub_above_its_target_comes_back_a_stub_of_it(string calls, int made)
    {
        await using var bench = await OpenAsync(calls == "2030" ? null : StubsThroughAConstant());
        await DefineEachAsync(bench, calls);
        var live = await FunctionsAsync(bench);
        Assert.Contains(live, function => !function.Contains("-> :", StringComparison.Ordinal));

        await AssertComesBackAsync(bench, live, made);
    }

    private static async Task AssertComesBackAsync(PlacedBench bench, List<string> live, int made)
    {
        await bench.RebuildAsync();
        var dry = await ReplayAsync(bench, dryRun: true);
        var wet = await ReplayAsync(bench, dryRun: false);

        Assert.Equal(($"applied define_function {made}", $"applied define_function {made}"), (ToolReply.Replayed(dry), ToolReply.Replayed(wet)));
        Assert.Equal(live, await FunctionsAsync(bench));
        Assert.Equal($"existing define_function {made}", ToolReply.Replayed(await ReplayAsync(bench, dryRun: false)));
    }

    // The target made just before its stub takes in the function between them, and what carves that out again takes the target's own
    // block with it: right where the session made the target first, and wrong where the other stood by then. A stub that jumps by
    // itself brought its target so, whatever the session did, until its line said what it jumps to. The replay's own line tells of a
    // carving (D283).
    [Theory]
    [InlineData("2100 2120 2140", "2120 out of 00002100")]
    [InlineData("2120 2100 2140", "")]
    [InlineData("2300 2320 2360", "2320 out of 00002300")]
    [InlineData("2320 2300 2360", "")]
    [InlineData("2320 2300 2380", "")]
    public async Task A_function_between_a_target_and_its_stub_leaves_each_its_body(string calls, string carved)
    {
        await using var bench = await OpenAsync(StubsThroughAConstant());
        await DefineEachAsync(bench, calls);

        await AssertComesBackAsync(bench, await FunctionsAsync(bench), 3);

        Assert.Equal(
            carved,
            string.Join(", ", (await bench.EditLinesAsync()).Where(line => line.Actor == "replay").Select(line => $"{line.Address} out of {line.Old}")));
    }

    // A slot of a table brings a stub, a stub that one jumps to and what that jumps to: each line of a stub names its own, not the slot's
    // alone, and the chain is back on a rebuilt store.
    [Fact]
    public async Task A_table_whose_slot_brings_a_stub_of_a_stub_has_the_chain_on_its_lines_and_back()
    {
        await using var bench = await OpenAsync(StubsThroughAConstant());
        await AnnotationTools.DefinePointedFunctions(bench.Sessions, bench.Journal, bench.ProgramId, "0x23b0", 3, Ct);
        Assert.Equal(
            ["23a0 -> 2060 with ", "2060 -> 2040 with 23a0", "2040 ->  with 23a0"],
            (await bench.EditLinesAsync()).Select(line => $"{line.Address} -> {line.Detail("stub_of")} with {line.Detail("made_with_stub")}"));

        await AssertComesBackAsync(bench, await FunctionsAsync(bench), 3);
    }

    // What a stub jumps to stood in the second journal, and was made by the stub's own call in the first; the slots of a table name
    // each other's. A function that is no stub has no such field, and nor has a stub of what no address of the program holds.
    [Fact]
    public async Task The_line_of_a_stub_names_what_it_jumps_to_whoever_made_that()
    {
        static async Task<List<string>> NamedAsync(PlacedBench bench) =>
            [.. (await bench.EditLinesAsync()).Select(line => $"{line.Address} -> {line.Detail("stub_of")}")];
        await using (var chain = await OpenAsync())
        {
            await DefineAsync(chain, StubOfTheStub);
            await DefineAsync(chain, Routine);
            Assert.Equal(["2078 -> 2030", "2030 -> 2040", "2040 -> ", "2008 -> "], await NamedAsync(chain));
            var history = (Page<MarkupEntry>)await AnnotationTools.MarkupHistory(chain.Sessions, chain.Journal, chain.ProgramId, kinds: ["define_function"], ct: Ct);
            Assert.Equal(["2030", "2040", null, null], history.Items.Select(line => line.Detail("stub_of")));
        }
        await using (var stood = await OpenAsync())
        {
            await DefineAsync(stood, Target);
            await DefineAsync(stood, Stub);
            Assert.Equal(["2040 -> ", "2030 -> 2040"], await NamedAsync(stood));
        }
        await using (var table = await OpenAsync(StubsThroughAConstant()))
        {
            await DefineEachAsync(table, "table");
            Assert.Equal(["2080 -> 2040", "2040 -> "], await NamedAsync(table));
        }
        var image = Sh2Image.FingerprintCases();
        BinaryPrimitives.WriteUInt32BigEndian(image.AsSpan(0x88), 0xA0BA0009);  // bra 0x2200; nop
        await using var outside = await OpenAsync(image);
        await DefineAsync(outside, "00002088");
        Assert.Equal(["2088 -> "], await NamedAsync(outside));
    }

    // Each line has the body its function had when its call ended, a function a stub brought among them, and the lines of a table's call
    // the table; what a later line carved out of a body is in that body as its own line tells it (D288).
    [Theory]
    [InlineData("2050 2100 2120", new[] { "2050 [2050-2053]", "2040 [2040-2045]", "2100 [2100-2105 2120-2125]", "2120 [2120-2125]" })]
    [InlineData("table 2180", new[] { "2080 [2080-2085] of 20e0,3", "2040 [2040-2045] of 20e0,3", "2180 [2180-2185]" })]
    [InlineData("chain", new[] { "23a0 [23a0-23a3] of 23b0,3", "2060 [2060-2065] of 23b0,3", "2040 [2040-2045] of 23b0,3" })]
    public async Task Each_functions_line_holds_its_body_and_a_tables_line_the_table(string calls, string[] lines)
    {
        await using var bench = await OpenAsync(StubsThroughAConstant());
        if (calls == "chain")
        {
            await AnnotationTools.DefinePointedFunctions(bench.Sessions, bench.Journal, bench.ProgramId, "0x23b0", 3, Ct);
        }
        else
        {
            await DefineEachAsync(bench, calls);
        }

        var history = (Page<MarkupEntry>)await AnnotationTools.MarkupHistory(bench.Sessions, bench.Journal, bench.ProgramId, kinds: ["define_function"], ct: Ct);

        Assert.Equal(lines, history.Items.Select(line =>
            $"{line.Address} [{string.Join(' ', line.Details!["body"].EnumerateArray().Select(range => $"{range.GetProperty("start").GetString()}-{range.GetProperty("end").GetString()}"))}]"
            + (line.Details.TryGetValue("pointer_table", out var table) ? $" of {table.GetProperty("address").GetString()},{table.GetProperty("count").GetInt32()}" : "")));
    }

    // Defined before anything was decoded where its constant leads, it is an ordinary function with the name the caller gave. Its
    // target lies higher and was made first, so it came back a stub, which Ghidra makes without the name, and both lines were
    // counted applied (D285). Two of one target are found by one play, and one is made again before a target that a stub above
    // brings forward, or made with it.
    [Theory]
    [InlineData("2020=own 2040", 2)]
    [InlineData("2020 2040", 2)]
    [InlineData("2010=low 2020=own 2040", 3)]
    [InlineData("2020=own 2040 2060", 3)]
    [InlineData("2020=own 2050", 3)]
    public async Task A_function_made_before_what_it_jumps_to_was_decoded_comes_back_as_it_was(string calls, int made)
    {
        await using var bench = await OpenAsync(StubsThroughAConstant());
        await DefineEachAsync(bench, calls);
        var live = await FunctionsAsync(bench);
        Assert.Contains($"00002020 {(calls.Contains("=own", StringComparison.Ordinal) ? "own USER_DEFINED" : "FUN_00002020 DEFAULT")} -> : 00002020-00002025", live);

        await AssertComesBackAsync(bench, live, made);

        await bench.RebuildAsync();
        Assert.Equal(2, await PlaysAsync(bench));
    }

    // The control: each of these is a stub live and stays one, in one play. The first has the field; the lines of the others are of a
    // build before it, and tell that it was a stub by its target's line above its own, by the name Ghidra computed for it, or, where
    // that is its target's, by the call that made both, the stub's own or that of a stub before it.
    [Theory]
    [InlineData("2040=calc 2020", null, false, true)]
    [InlineData("2040=calc 2020", null, true, false)]
    [InlineData("2040 2020", null, true, true)]
    [InlineData("2160", "00002180", true, false)]
    [InlineData("2150", "00002180", true, false)]
    public async Task A_stub_whose_line_says_that_it_was_one_stays_one(string calls, string? labeled, bool beforeTheField, bool targetDefinedAgain)
    {
        await using var bench = await OpenAsync(StubsThroughAConstant());
        if (labeled is not null)
        {
            await LabelAsync(bench, labeled, Label);
        }
        await DefineEachAsync(bench, calls);
        var live = await FunctionsAsync(bench);
        if (beforeTheField)
        {
            await TakeTheFieldOutAsync(bench);
        }
        if (targetDefinedAgain)
        {
            // As the line of a target lost and defined again is written, below its stub's.
            await bench.Journal.AppendDefineFunctionAsync(bench.Sha, Target, null, calls.Contains("=calc", StringComparison.Ordinal) ? "calc" : TargetsName);
        }

        await bench.RebuildAsync();

        Assert.Equal(1, await PlaysAsync(bench));
        await bench.ReplayAsync();
        Assert.Equal(live, await FunctionsAsync(bench));
    }

    // The target waits for the clear that made its room, and the stub, which nothing refuses, for the target: made ahead of both, with
    // nothing decoded where its constant leads, it was no stub (D287).
    [Fact]
    public async Task A_stub_goes_behind_the_step_its_target_waits_for()
    {
        await using var bench = await OpenAsync(StubsThroughAConstant());
        await AnnotationTools.SetType(bench.Sessions, bench.Journal, bench.ProgramId, "0x2040", "int", Ct);
        await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
        await AnnotationTools.ClearData(bench.Sessions, bench.Journal, bench.ProgramId, "0x2040", ct: Ct);
        await DefineEachAsync(bench, "2040 2060");
        var live = await FunctionsAsync(bench);
        await bench.Sessions.CloseAsync(bench.ProgramId, force: true, Ct);
        await bench.OpenAsync();

        var plays = await PlaysAsync(bench);
        var wet = await ReplayAsync(bench, dryRun: false);

        Assert.Equal(live, await FunctionsAsync(bench));
        Assert.Equal("applied define_function 2, set_type 1; row applied set_type at 2040: value_replaced", ToolReply.Replayed(wet));
        Assert.Equal(2, plays);
    }

    // How many plays a dry pass takes.
    private static async Task<int> PlaysAsync(PlacedBench bench)
    {
        using var lease = await bench.Sessions.LeaseAsync(bench.ProgramId, Ct);
        var entries = await MarkupReplay.ResolvedAsync(lease.Session, await bench.Journal.ReadAsync(bench.Sha, Ct), Ct);
        return (await MarkupReplay.RunAsync(lease.Session, bench.Journal, MarkupFold.Of(entries), dryRun: true, keepJournal: true, Ct, Ct)).Plays;
    }

    private static Task<object> PointedAsync(PlacedBench bench) =>
        AnnotationTools.DefinePointedFunctions(bench.Sessions, bench.Journal, bench.ProgramId, "0x20a0", 3, Ct);

    private static (object? Created, object? Existing, object? Failed) Counts(object reply) =>
        (ToolReply.Field(reply, "created"), ToolReply.Field(reply, "existing"), ToolReply.Field(reply, "failed"));

    // The first stub lies above what it leads to, and a pass makes the highest function first: that one definition brings the
    // other two, whose own lines a wet pass then found existing where the dry run had counted them applied. Such a line holds
    // a label's name where one stood when the stub was made, which an import can bring back before the replay.
    // With the field, the innermost function goes first by its own line; the lines of a build before it have the first stub bring all.
    [Theory]
    [InlineData(null, false, false)]
    [InlineData(Stub, false, false)]
    [InlineData(Target, true, false)]
    [InlineData(null, false, true)]
    [InlineData(Stub, false, true)]
    [InlineData(Target, true, true)]
    public async Task A_rebuilt_store_gets_a_stubs_chain_back_and_the_dry_run_counts_as_the_wet_one(string? labeled, bool backWithTheImport, bool beforeTheField)
    {
        await using var bench = await OpenAsync();
        if (labeled is not null)
        {
            await LabelAsync(bench, labeled, Label);
        }
        await DefineAsync(bench, StubOfTheStub);
        var made = await bench.FunctionEntriesAsync();
        if (beforeTheField)
        {
            await TakeTheFieldOutAsync(bench);
        }
        await bench.RebuildAsync();
        if (backWithTheImport)
        {
            await LabelAsync(bench, labeled!, Label);
        }

        var dry = await ReplayAsync(bench, dryRun: true);
        var wet = await ReplayAsync(bench, dryRun: false);
        var again = await ReplayAsync(bench, dryRun: false);

        Assert.Equal(
            ("applied define_function 3", "applied define_function 3", "existing define_function 3"),
            (ToolReply.Replayed(dry), ToolReply.Replayed(wet), ToolReply.Replayed(again)));
        Assert.Equal(made, await bench.FunctionEntriesAsync());
        Assert.Equal(labeled == Target ? (Label, "USER_DEFINED") : (TargetsName, "DEFAULT"), await PrimaryAsync(bench, Target));
    }

    // The function a stub's definition makes takes the name of a label that stands there, and the line's name then takes that
    // name's place: with the line counted applied alone, nothing would say that it went. A dry run that made no stub found a label
    // there and no function whose name to compare, and counted the line applied (D281). So it is where the stub's line does not say
    // what it jumps to.
    [Fact]
    public async Task A_name_that_stood_where_a_stub_brings_its_target_is_a_conflict_with_its_row_and_its_line()
    {
        await using var bench = await OpenAsync();
        await LabelAsync(bench, Target, Label);
        await DefineAsync(bench, StubOfTheStub);
        await TakeTheFieldOutAsync(bench);
        await bench.RebuildAsync();
        await LabelAsync(bench, Target, "of_the_import");

        var dry = await ReplayAsync(bench, dryRun: true);
        var wet = await ReplayAsync(bench, dryRun: false);

        const string Both = "applied define_function 2; conflict define_function 1; row conflict define_function at 2040: value_differs";
        Assert.Equal((Both, Both), (ToolReply.Replayed(dry), ToolReply.Replayed(wet)));
        Assert.Equal((Label, "USER_DEFINED"), await PrimaryAsync(bench, Target));
        var displaced = Assert.Single(await bench.EditLinesAsync(), line => line.Actor == "replay");
        Assert.Equal(("2040", "of_the_import", Label), (displaced.Address, displaced.Old, displaced.New));
    }

    // Where it does, the target goes by its own line, as any function's over a label: it has the name its line holds, and the label
    // stands beside it (D283).
    [Fact]
    public async Task A_name_that_stood_at_what_a_stubs_line_names_stays_beside_the_functions_own()
    {
        await using var bench = await OpenAsync();
        await LabelAsync(bench, Target, Label);
        await DefineAsync(bench, StubOfTheStub);
        await bench.RebuildAsync();
        await LabelAsync(bench, Target, "of_the_import");

        var dry = await ReplayAsync(bench, dryRun: true);
        var wet = await ReplayAsync(bench, dryRun: false);

        Assert.Equal(("applied define_function 3", "applied define_function 3"), (ToolReply.Replayed(dry), ToolReply.Replayed(wet)));
        Assert.Equal(
            [("labeled", true), ("of_the_import", false)],
            (await bench.WithClientAsync(c => c.GetSymbolsAtAsync(Target, Ct))).Select(symbol => (symbol.Name, symbol.IsPrimary)).Order());
        Assert.DoesNotContain(await bench.EditLinesAsync(), line => line.Actor == "replay");
    }

    private const string Label = "labeled";

    private static Task<object> ReplayAsync(PlacedBench bench, bool dryRun) =>
        AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun, "keep_journal", ct: Ct);

    // Through the client, so that the journal has no line of it.
    private static async Task LabelAsync(PlacedBench bench, string address, string name, string source = "USER_DEFINED")
    {
        using var lease = await bench.Sessions.LeaseAsync(bench.ProgramId, Ct);
        if (source == "USER_DEFINED")
        {
            await lease.Session.Client.CreateLabelAsync(address, name, Ct);
            return;
        }
        var path = Path.Combine(Directory.CreateTempSubdirectory("ghs_label_").FullName, "PutLabel.java");
        await File.WriteAllTextAsync(path, $$"""
            import ghidra.app.script.GhidraScript;
            import ghidra.program.model.symbol.SourceType;

            public class PutLabel extends GhidraScript {
                @Override protected void run() throws Exception {
                    createLabel(toAddr(0x{{address}}), "{{name}}", true, SourceType.{{source}});
                }
            }
            """, Ct);
        await lease.Session.Client.RunScriptAsync(path, ct: Ct);
    }

    // The journals in use hold a stub's line alone, with no word of the function made with it, and it comes back all the same.
    [Fact]
    public async Task A_stubs_line_of_an_earlier_candidate_replays_as_it_did()
    {
        await using var bench = await OpenAsync();
        await File.AppendAllTextAsync(
            bench.Journal.PathFor(bench.Sha),
            """{"v":2,"ts":"2026-12-20T00:00:00.0000000Z","kind":"define_function","actor":"agent","address":"2030","old":null,"new":"thunk_FUN_00002040","source_revision":null}""" + "\n",
            Ct);

        var dry = await ReplayAsync(bench, dryRun: true);
        var wet = await ReplayAsync(bench, dryRun: false);
        var again = await ReplayAsync(bench, dryRun: false);

        Assert.Equal(
            ("applied define_function 1", "applied define_function 1", "existing define_function 1"),
            (ToolReply.Replayed(dry), ToolReply.Replayed(wet), ToolReply.Replayed(again)));
        Assert.Superset(new HashSet<string> { Stub, Target }, (await bench.FunctionEntriesAsync()).ToHashSet());
    }

    // Ghidra makes a stub without the name it is given, so the name comes by a rename, which a replay applies as any.
    [Fact]
    public async Task A_name_given_for_a_stub_is_its_own_and_comes_back_on_a_rebuilt_store()
    {
        await using var bench = await OpenAsync();

        var reply = await DefineAsync(bench, Stub, "own");

        Assert.Equal((true, "own", null), (ToolReply.Field(reply, "defined"), ToolReply.Field(reply, "name"), ToolReply.Field(reply, "notice")));
        Assert.Equal([(Target, TargetsName)], AlsoMade(reply));
        await AnnotationTools.Rename(bench.Sessions, bench.Journal, bench.ProgramId, Target, "calc", Ct);
        // It reads its target's name no more.
        Assert.Equal(("own", "USER_DEFINED"), await PrimaryAsync(bench, Stub));
        Assert.Equal(
            [
                ("define_function", "2030", ComputedName, null), ("define_function", "2040", TargetsName, "2030"),
                ("rename", "2030", "own", null), ("rename", "2040", "calc", null),
            ],
            await LinesAsync(bench));
        Assert.Equal(ComputedName, (await bench.EditLinesAsync())[2].Old);

        await bench.RebuildAsync();
        var first = await bench.ReplayAsync();
        var second = await bench.ReplayAsync();

        Assert.Equal("applied define_function 2, rename 2", ToolReply.Replayed(first));
        Assert.Equal("existing define_function 2, rename 2", ToolReply.Replayed(second));
        Assert.Equal(("own", "USER_DEFINED"), await PrimaryAsync(bench, Stub));
        Assert.Equal(("calc", "USER_DEFINED"), await PrimaryAsync(bench, Target));
    }

    // A label of the given name becomes the stub's before the call compares, so nothing differed and no line said that a caller gave
    // it: on a store built again without the label the stub had the name Ghidra computes. A label analysis put there becomes the
    // caller's as well (D284).
    [Theory]
    [InlineData("USER_DEFINED")]
    [InlineData("ANALYSIS")]
    public async Task A_name_given_that_a_label_on_the_stub_has_already_comes_back_on_a_rebuilt_store(string source)
    {
        await using var bench = await OpenAsync();
        await LabelAsync(bench, Stub, "own", source);

        var reply = await DefineAsync(bench, Stub, "own");

        Assert.Equal((true, "own", null), (ToolReply.Field(reply, "defined"), ToolReply.Field(reply, "name"), ToolReply.Field(reply, "notice")));
        Assert.Equal(("own", "USER_DEFINED"), await PrimaryAsync(bench, Stub));
        Assert.Equal(
            [("define_function", "2030", "own", null), ("define_function", "2040", TargetsName, "2030"), ("rename", "2030", "own", null)],
            await LinesAsync(bench));
        Assert.Equal("own", (await bench.EditLinesAsync())[2].Old);
        await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
        Assert.Equal("existing define_function 2, rename 1", ToolReply.Replayed(await ReplayAsync(bench, dryRun: false)));
        Assert.Equal(false, ToolReply.Field(((IEnumerable<object>)ProgramTools.ListPrograms(bench.Sessions)).Single(), "unsaved_changes"));

        await bench.RebuildAsync();
        var dry = await ReplayAsync(bench, dryRun: true);
        var wet = await ReplayAsync(bench, dryRun: false);

        const string All = "applied define_function 2, rename 1";
        Assert.Equal((All, All), (ToolReply.Replayed(dry), ToolReply.Replayed(wet)));
        Assert.Equal(("own", "USER_DEFINED"), await PrimaryAsync(bench, Stub));
        Assert.Equal("existing define_function 2, rename 1", ToolReply.Replayed(await ReplayAsync(bench, dryRun: false)));
    }

    // Its line holds the name, which a replay lays.
    [Fact]
    public async Task A_name_given_for_a_function_that_is_no_stub_has_its_one_line()
    {
        await using var bench = await OpenAsync();
        await LabelAsync(bench, Routine, "own");

        await DefineAsync(bench, Routine, "own");

        Assert.Equal([("define_function", "2008", "own", null)], await LinesAsync(bench));
    }

    // There is no name of its own to make the caller's, and Ghidra refuses the rename that would try.
    [Fact]
    public async Task A_name_given_that_the_stub_already_reads_is_no_refusal()
    {
        await using var bench = await OpenAsync();
        await DefineAsync(bench, Target, "calc");

        var reply = await DefineAsync(bench, Stub, "calc");

        Assert.Equal((true, "calc", null), (ToolReply.Field(reply, "defined"), ToolReply.Field(reply, "name"), ToolReply.Field(reply, "notice")));
        Assert.Equal(("calc", "DEFAULT"), await PrimaryAsync(bench, Stub));
        Assert.Equal([("define_function", "2040", "calc", null), ("define_function", "2030", "calc", null)], await LinesAsync(bench));
    }

    // A label that stood there becomes the thunk's name, so the name after the call is one somebody chose, and not the caller's.
    [Fact]
    public async Task A_name_given_for_a_stub_with_a_label_takes_the_labels_place()
    {
        await using var bench = await OpenAsync();
        await LabelAsync(bench, Stub, Label);

        var reply = await DefineAsync(bench, Stub, "own");

        Assert.Equal(("own", null), (ToolReply.Field(reply, "name"), ToolReply.Field(reply, "notice")));
        var symbol = Assert.Single(await bench.WithClientAsync(c => c.GetSymbolsAtAsync(Stub, Ct)));
        Assert.Equal(("own", "USER_DEFINED"), (symbol.Name, symbol.Source));
        Assert.Equal(
            [("define_function", "2030", Label, null), ("define_function", "2040", TargetsName, "2030"), ("rename", "2030", "own", null)],
            await LinesAsync(bench));
        Assert.Equal(Label, (await bench.EditLinesAsync())[2].Old);
    }

    // The stub takes the first label's name, and Ghidra refuses it the second one's while that label stands.
    [Fact]
    public async Task A_name_a_second_label_on_the_stub_has_is_refused_and_the_notice_says_what_the_stub_is_called()
    {
        await using var bench = await OpenAsync();
        await LabelAsync(bench, Stub, Label);
        await LabelAsync(bench, Stub, "own");

        var reply = await DefineAsync(bench, Stub, "own");

        Assert.Equal((true, Label), (ToolReply.Field(reply, "defined"), ToolReply.Field(reply, "name")));
        Assert.Equal(
            "The function was made, but the name own was refused (RenameSymbol failed: 'own' is already used in this namespace; pick " +
            "another name): it is called labeled.",
            ToolReply.Field(reply, "notice"));
        Assert.Equal([(Target, TargetsName)], AlsoMade(reply));
        Assert.Equal((Label, "USER_DEFINED"), await PrimaryAsync(bench, Stub));
        Assert.Equal([("define_function", "2030", Label, null), ("define_function", "2040", TargetsName, "2030")], await LinesAsync(bench));
    }

    // Analysis makes a function of each stub in a library's linkage table, so two are taken out first. One import stands in
    // its library itself and one in a namespace there, and the stub's name is stored where the import's is.
    [Fact]
    public async Task A_name_given_for_a_stub_of_an_import_is_kept_over_a_save_and_a_reopen()
    {
        var (image, _) = ElfWithImports.Build();
        await using var bench = await ToolBench.OpenAsync(image, writable: true, baseAddress: null, language: null);
        await bench.RunScriptAsync("TakeTheStubsOut", """
            import ghidra.app.script.GhidraScript;

            public class TakeTheStubsOut extends GhidraScript {
                @Override protected void run() throws Exception {
                    removeFunctionAt(toAddr(0x101010));
                    removeFunctionAt(toAddr(0x101030));
                }
            }
            """);
        (string Stub, string Own)[] stubs = [("00101010", "own_baz"), ("00101030", "own_plain")];

        foreach (var (stub, own) in stubs)
        {
            var reply = await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, stub, own, Ct);
            Assert.Equal((stub, own, null), (ToolReply.Field(reply, "entry"), ToolReply.Field(reply, "name"), ToolReply.Field(reply, "notice")));
        }
        Assert.Equal("saved", await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct));
        await bench.Sessions.CloseAsync(bench.ProgramId, force: false, Ct);
        await bench.OpenToolAsync();

        foreach (var (stub, own) in stubs)
        {
            var symbol = (await bench.ClientCallAsync(c => c.GetSymbolsAtAsync(stub, Ct))).Single(s => s.IsPrimary);
            Assert.Equal((own, "USER_DEFINED"), (symbol.Name, symbol.Source));
        }
        using var lease = await bench.Sessions.LeaseAsync(bench.ProgramId, Ct);
        // No address of the program holds an import's function, so no line names it as what the stub jumps to (D283).
        Assert.Equal(
            [
                ("define_function", null, "baz", null), ("rename", "baz", "own_baz", null),
                ("define_function", null, "plain_import", null), ("rename", "plain_import", "own_plain", null),
            ],
            (await bench.Journal.ReadAsync(lease.Session.StoreKey, Ct)).Where(line => line.IsEdit)
                .Select(line => (line.Kind, line.Old, line.New, line.Detail("stub_of"))));
    }

    private static async Task<(string Name, string Source)> PrimaryAsync(PlacedBench bench, string address)
    {
        var symbol = (await bench.WithClientAsync(c => c.GetSymbolsAtAsync(address, Ct))).Single(s => s.IsPrimary);
        return (symbol.Name, symbol.Source);
    }
}

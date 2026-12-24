using System.Buffers.Binary;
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

    private static Task<object> PointedAsync(PlacedBench bench) =>
        AnnotationTools.DefinePointedFunctions(bench.Sessions, bench.Journal, bench.ProgramId, "0x20a0", 3, Ct);

    private static (object? Created, object? Existing, object? Failed) Counts(object reply) =>
        (ToolReply.Field(reply, "created"), ToolReply.Field(reply, "existing"), ToolReply.Field(reply, "failed"));

    // The first stub lies above what it leads to, and a pass makes the highest function first: that one definition brings the
    // other two, whose own lines a wet pass then found existing where the dry run had counted them applied. Such a line holds
    // a label's name where one stood when the stub was made, which an import can bring back before the replay.
    [Theory]
    [InlineData(null, false)]
    [InlineData(Stub, false)]
    [InlineData(Target, true)]
    public async Task A_rebuilt_store_gets_a_stubs_chain_back_and_the_dry_run_counts_as_the_wet_one(string? labeled, bool backWithTheImport)
    {
        await using var bench = await OpenAsync();
        if (labeled is not null)
        {
            await LabelAsync(bench, labeled, Label);
        }
        await DefineAsync(bench, StubOfTheStub);
        var made = await bench.FunctionEntriesAsync();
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
    // there and no function whose name to compare, and counted the line applied (D281).
    [Fact]
    public async Task A_name_that_stood_where_a_stub_brings_its_target_is_a_conflict_with_its_row_and_its_line()
    {
        await using var bench = await OpenAsync();
        await LabelAsync(bench, Target, Label);
        await DefineAsync(bench, StubOfTheStub);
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

    private const string Label = "labeled";

    private static Task<object> ReplayAsync(PlacedBench bench, bool dryRun) =>
        AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun, "keep_journal", ct: Ct);

    private static async Task LabelAsync(PlacedBench bench, string address, string name)
    {
        using var lease = await bench.Sessions.LeaseAsync(bench.ProgramId, Ct);
        await lease.Session.Client.CreateLabelAsync(address, name, Ct);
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
        Assert.Equal(
            [
                ("define_function", null, "baz"), ("rename", "baz", "own_baz"),
                ("define_function", null, "plain_import"), ("rename", "plain_import", "own_plain"),
            ],
            (await bench.Journal.ReadAsync(lease.Session.StoreKey, Ct)).Where(line => line.IsEdit).Select(line => (line.Kind, line.Old, line.New)));
    }

    private static async Task<(string Name, string Source)> PrimaryAsync(PlacedBench bench, string address)
    {
        var symbol = (await bench.WithClientAsync(c => c.GetSymbolsAtAsync(address, Ct))).Single(s => s.IsPrimary);
        return (symbol.Name, symbol.Source);
    }
}

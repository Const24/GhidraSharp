using System.Buffers.Binary;
using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Tests.Integration;

namespace Const24.GhidraSharp.Tests.Correctness;

/// <summary>
/// Code that only jumps away, of which Ghidra makes a stub and a function of what it jumps to: every function a call made is
/// in its reply and in the journal, on an SH-2 image whose every instruction is written in the test.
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
}

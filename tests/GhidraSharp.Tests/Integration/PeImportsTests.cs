using System.Text.RegularExpressions;
using Const24.GhidraSharp.Mcp.Tools;
using ModelContextProtocol;
using static Const24.GhidraSharp.Tests.ToolReply;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// What the tools say of the imports of a PE on a real engine, each reached by the code in another way: called through its
/// slot, jumped to through it, called through a stub, read as data, or not reached at all.
/// </summary>
[Trait("Category", "Integration")]
public sealed class PeImportsTests : IEngineGated
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static Task<ToolBench> OpenAsync() =>
        ToolBench.OpenAsync(PeWithImports.Build(), writable: false, baseAddress: null, language: null);

    // The field held what the file has in the slot, which is no address of this program, and three texts said that the slot
    // answers nothing. The import by ordinal held its number there.
    [Fact]
    public async Task Iat_slot_is_the_address_of_the_slot_and_xrefs_on_it_gives_the_instructions_that_read_it()
    {
        await using var bench = await OpenAsync();

        var slots = Rows(await NavigationTools.Imports(bench.Sessions, bench.ProgramId, ct: Ct))
            .ToDictionary(row => (string)Field(row, "name")!, row => (string?)Field(row, "iat_slot"), StringComparer.Ordinal);

        // The stub reads its slot, and the function that calls the stub does not.
        (string Import, string[] Readers)[] read =
        [
            (PeWithImports.Called, [PeWithImports.CallsTheSlot]),
            (PeWithImports.Jumped, [PeWithImports.TheJump]),
            (PeWithImports.Stubbed, [PeWithImports.Stub]),
            (PeWithImports.Datum, [PeWithImports.ReadsTheDatum]),
            (PeWithImports.ByOrdinal, [PeWithImports.CallsTheOrdinal]),
            (PeWithImports.Unused, []),
        ];
        Assert.Equal(read.ToDictionary(r => r.Import, r => (string?)PeWithImports.SlotOf(r.Import)), slots);
        foreach (var (import, readers) in read)
        {
            // The first slot is where its section starts too, so fields of the file's header refer to it, from no function.
            var rows = Rows(await NavigationTools.Xrefs(bench.Sessions, bench.ProgramId, slots[import], ct: Ct));
            Assert.Equal(readers, rows.Where(row => Field(row, "from_function") is not null).Select(row => (string)Field(row, "from")!));
        }
    }

    // An instruction can refer to an import by a data reference too, from its start or from inside it, and it is no slot,
    // however low it sits.
    [Fact]
    public async Task An_import_with_two_slots_gives_the_lowest()
    {
        await using var bench = await ToolBench.OpenAsync(X86Image.FiveFunctions(), writable: true);
        await bench.RunScriptAsync("TwoSlots", """
            import ghidra.app.script.GhidraScript;
            import ghidra.program.model.symbol.RefType;
            import ghidra.program.model.symbol.SourceType;

            public class TwoSlots extends GhidraScript {
                @Override protected void run() throws Exception {
                    for (long from : new long[] { 0x401900L, 0x401800L, 0x401a00L, 0x401040L, 0x401052L }) {
                        currentProgram.getReferenceManager().addExternalReference(
                            toAddr(from), "LIB.dll", "twice", null, SourceType.USER_DEFINED, 0, RefType.DATA);
                    }
                }
            }
            """);

        var import = Assert.Single(Rows(await NavigationTools.Imports(bench.Sessions, bench.ProgramId, ct: Ct)));

        Assert.Equal("twice", Field(import, "name"));
        Assert.Equal("00401800", Field(import, "iat_slot"));
        // Each of the five is on record, so the lowest slot was picked and not the one there was.
        Assert.Equal(
            5, Field(await NavigationTools.Xrefs(bench.Sessions, bench.ProgramId, (string)Field(import, "xref_address")!, ct: Ct), "Total"));
    }

    [Fact]
    public async Task An_import_with_no_slot_leaves_iat_slot_out()
    {
        await using var bench = await ToolBench.OpenAsync(ElfWithImports.Build().Image, writable: false, baseAddress: null, language: null);

        var rows = Rows(await NavigationTools.Imports(bench.Sessions, bench.ProgramId, ct: Ct));

        Assert.Equal(4, rows.Count);
        Assert.All(rows, row => Assert.Null(Field(row, "iat_slot")));
    }

    // Ghidra types a jump inside the program that does not come back as a call, and one to an import as the jump it is, so
    // the row of a function that ends in the import said that control comes back.
    [Fact]
    public async Task A_jump_through_an_imports_slot_is_a_tail_call_and_a_call_or_a_read_of_it_is_none()
    {
        await using var bench = await OpenAsync();
        var imports = await bench.ClientCallAsync(c => c.ListImportsAsync(null, Ct));

        async Task<List<string>> ToAsync(string address) =>
            [.. Rows(await NavigationTools.Xrefs(bench.Sessions, bench.ProgramId, address, ct: Ct))
                .Select(row => $"{Field(row, "from")} {Field(row, "type")} is_call {Field(row, "is_call")}, is_jump {Field(row, "is_jump")}, tail_call {Field(row, "tail_call")}")];
        Task<List<string>> ToImportAsync(string name) => ToAsync(imports.Single(i => i.Name == name).ExternalAddress);

        Assert.Equal(
            [
                $"{PeWithImports.SlotOf(PeWithImports.Called)} DATA is_call False, is_jump False, tail_call False",
                $"{PeWithImports.CallsTheSlot} COMPUTED_CALL is_call True, is_jump False, tail_call False",
            ],
            await ToImportAsync(PeWithImports.Called));
        Assert.Equal(
            [
                $"{PeWithImports.SlotOf(PeWithImports.Jumped)} DATA is_call False, is_jump False, tail_call False",
                $"{PeWithImports.TheJump} COMPUTED_JUMP is_call False, is_jump True, tail_call True",
            ],
            await ToImportAsync(PeWithImports.Jumped));
        // The stub is one such jump and nothing else, and the call that reaches it comes back.
        Assert.Equal(
            [
                $"{PeWithImports.SlotOf(PeWithImports.Stubbed)} DATA is_call False, is_jump False, tail_call False",
                $"{PeWithImports.Stub} COMPUTED_JUMP is_call False, is_jump True, tail_call True",
                $"{PeWithImports.CallsTheStub} UNCONDITIONAL_CALL is_call True, is_jump False, tail_call False",
            ],
            await ToImportAsync(PeWithImports.Stubbed));
        // The jump's reference to the slot is no jump to the import, and neither is the load of a datum's slot.
        Assert.Equal(
            [$"{PeWithImports.TheJump} INDIRECTION is_call False, is_jump False, tail_call False"],
            await ToAsync(PeWithImports.SlotOf(PeWithImports.Jumped)));
        Assert.Equal(
            [$"{PeWithImports.ReadsTheDatum} READ is_call False, is_jump False, tail_call False"],
            await ToAsync(PeWithImports.SlotOf(PeWithImports.Datum)));
    }

    // The control on another format: an ELF's stub jumps to the placeholder its loader made in memory, which Ghidra types as a
    // call, so what the texts say of a jump to a PE's import is not said of every import.
    [Fact]
    public async Task An_elf_stubs_jump_through_its_slot_is_typed_as_a_call_and_is_a_tail_call()
    {
        await using var bench = await ToolBench.OpenAsync(ElfWithImports.Build().Image, writable: false, baseAddress: null, language: null);
        var stubs = (await bench.ClientCallAsync(c => c.ListFunctionsAsync(ct: Ct))).Where(f => f.IsThunk).ToList();

        Assert.Equal(4, stubs.Count);
        foreach (var stub in stubs)
        {
            // The stub reads its slot too, by a reference that is no call.
            var jump = Assert.Single(
                Rows(await NavigationTools.Xrefs(bench.Sessions, bench.ProgramId, stub.EntryPoint, "from", ct: Ct)),
                row => (string)Field(row, "type")! != "INDIRECTION");
            Assert.Equal(
                ("COMPUTED_CALL_TERMINATOR", true, false, true),
                (Field(jump, "type"), Field(jump, "is_call"), Field(jump, "is_jump"), Field(jump, "tail_call")));
        }
    }

    private static readonly string[] Counts = ["references", "calls", "tail_calls", "jumps", "data", "other"];

    // Counted as a jump, the one tail call of the function was in no count of its calls.
    [Fact]
    public async Task By_function_that_jump_counts_among_the_calls_and_the_tail_calls()
    {
        await using var bench = await OpenAsync();

        var groups = Items(await NavigationTools.Xrefs(
            bench.Sessions, bench.ProgramId, direction: "from", start: PeWithImports.CallsTheSlot, end: PeWithImports.ReadsTheDatum, byFunction: true, ct: Ct));

        Assert.Equal(
            [
                $"{PeWithImports.CallsTheSlot}: references 2, calls 1, tail_calls 0, jumps 0, data 1, other 0",
                $"{PeWithImports.JumpsThroughTheSlot}: references 3, calls 2, tail_calls 1, jumps 0, data 0, other 1",
                $"{PeWithImports.CallsTheStub}: references 1, calls 1, tail_calls 0, jumps 0, data 0, other 0",
                $"{PeWithImports.Stub}: references 2, calls 1, tail_calls 1, jumps 0, data 0, other 1",
                $"{PeWithImports.ReadsTheDatum}: references 1, calls 0, tail_calls 0, jumps 0, data 1, other 0",
            ],
            groups.Select(g => $"{Field(g, "function_entry")}: " + string.Join(
                ", ", Counts.Select(count => $"{count} {Field(g, count)}"))));
    }

    [Fact]
    public async Task Function_calls_lists_an_import_reached_by_a_jump()
    {
        await using var bench = await OpenAsync();
        var jumped = (await bench.ClientCallAsync(c => c.ListImportsAsync(null, Ct))).Single(i => i.Name == PeWithImports.Jumped);

        var calls = CallsOf(await CodeTools.Function(bench.Sessions, bench.ProgramId, PeWithImports.JumpsThroughTheSlot, "calls", ct: Ct));

        Assert.Equal(
            [
                $"{PeWithImports.CallsTheSlot} from {PeWithImports.JumpsThroughTheSlot}",
                $"{jumped.ExternalAddress} from {PeWithImports.TheJump}",
            ],
            calls.Select(call => $"{Field(call, "to")} from {string.Join(" ", (IEnumerable<string>)Field(call, "from")!)}"));
        Assert.Equal(PeWithImports.Jumped, Field(calls[1], "name"));
    }

    // By the reply's own words a call with no edge in call_graph was one the count holds, and this one is in neither.
    [Fact]
    public async Task An_import_only_jumped_to_is_among_the_calls_with_no_edge_and_no_count_and_the_reply_says_so()
    {
        await using var bench = await OpenAsync();
        var jumped = (await bench.ClientCallAsync(c => c.ListImportsAsync(null, Ct))).Single(i => i.Name == PeWithImports.Jumped);

        var function = await CodeTools.Function(bench.Sessions, bench.ProgramId, PeWithImports.JumpsThroughTheSlot, "calls", ct: Ct);

        Assert.Contains(jumped.ExternalAddress, CallsOf(function).Select(call => Field(call, "to")));
        Assert.Equal(0, Field(function, "calls_into_no_function"));
        var edge = Assert.Single(Items(await GraphTools.CallGraph(bench.Sessions, bench.ProgramId, PeWithImports.JumpsThroughTheSlot, "down", ct: Ct)));
        Assert.Equal(PeWithImports.CallsTheSlot, Field(edge, "to_entry"));
        Assert.Contains(
            "calls_into_no_function counts the calls here to an address in memory where no function starts, which call_graph has no edge for. " +
            "An import Ghidra made no function of, as one only jumped to through its slot, is in calls with no edge there either, and in no count.",
            (string)Field(function, "scope")!,
            StringComparison.Ordinal);
    }

    // The two counts read as one count off by some, and what a row without a function is was said nowhere.
    [Fact]
    public async Task External_functions_counts_the_rows_of_imports_that_are_functions_and_total_the_rest_too()
    {
        await using var bench = await OpenAsync();

        var page = await NavigationTools.Imports(bench.Sessions, bench.ProgramId, ct: Ct);

        Assert.Equal(6, Field(page, "Total"));
        // A datum, an import nothing uses, and one only jumped to: Ghidra made no function of any.
        Assert.Equal(
            [PeWithImports.Datum, PeWithImports.Jumped, PeWithImports.Unused],
            Rows(page).Where(row => !(bool)Field(row, "is_function")!).Select(row => (string)Field(row, "name")!).Order(StringComparer.Ordinal));
        Assert.Equal(3, Field(await bench.OpenToolAsync(), "external_functions"));
        Assert.Equal(3, Field(await GraphTools.SurveyProgram(bench.Sessions, bench.ProgramId, ct: Ct), "external_function_count"));
    }

    // The refusal is worth its words only if the next call, made with what it gives, answers. The guide said that a call
    // through the slot is on no record there, and it is.
    [Fact]
    public async Task The_address_a_refusal_gives_for_an_import_is_taken()
    {
        await using var bench = await OpenAsync();

        var refused = await Assert.ThrowsAsync<McpException>(
            () => GraphTools.CallGraph(bench.Sessions, bench.ProgramId, PeWithImports.Called, "up", ct: Ct));
        Assert.Contains($"from {PeWithImports.Library}, at ", refused.Message, StringComparison.Ordinal);
        var address = Regex.Match(refused.Message, @", at ([0-9A-Za-z:]+)\.").Groups[1].Value;

        var edge = Assert.Single(Items(await GraphTools.CallGraph(bench.Sessions, bench.ProgramId, address, "up", ct: Ct)));
        Assert.Equal(PeWithImports.CallsTheSlot, Field(edge, "from_entry"));
        var arguments = await GraphTools.CallArguments(bench.Sessions, bench.ProgramId, address, ct: Ct);
        Assert.Equal(PeWithImports.CallsTheSlot, Field(Assert.Single(Items(arguments)), "address"));
        Assert.Null(Field(arguments, "notice"));
    }

    // call_graph refuses such an import's address too, and said of it that no memory block holds it.
    [Theory]
    [InlineData(PeWithImports.Datum)]
    [InlineData(PeWithImports.Jumped)]
    [InlineData(PeWithImports.Unused)]
    public async Task An_import_that_is_no_function_is_refused_with_xrefs_and_anchors(string name)
    {
        await using var bench = await OpenAsync();
        var address = (await bench.ClientCallAsync(c => c.ListImportsAsync(null, Ct))).Single(i => i.Name == name).ExternalAddress;

        foreach (var (asked, opens) in new[]
        {
            (name, $"no function of this program is named '{name}', and an import is: from {PeWithImports.Library}, at {address}. "),
            (address, $"no function is named '{address}', and no function holds {address}, the import '{name}' from {PeWithImports.Library}. "),
        })
        {
            foreach (var read in new Func<Task<object>>[]
            {
                () => GraphTools.CallGraph(bench.Sessions, bench.ProgramId, asked, "up", ct: Ct),
                () => GraphTools.CallArguments(bench.Sessions, bench.ProgramId, asked, ct: Ct),
            })
            {
                var refused = await Assert.ThrowsAsync<McpException>(read);
                Assert.Equal(
                    opens + "Ghidra made no function of it, so no call edge reaches it: xrefs on that address, or anchors on the name, lists what refers to it.",
                    refused.Message);
            }
        }

        // Both ways on answer, with the slot at least.
        var slot = PeWithImports.SlotOf(name);
        Assert.Contains(slot, Rows(await NavigationTools.Xrefs(bench.Sessions, bench.ProgramId, address, ct: Ct)).Select(row => (string)Field(row, "from")!));
        var matches = (IEnumerable<object>)Field(await GraphTools.Anchors(bench.Sessions, bench.ProgramId, [name], ct: Ct), "matches")!;
        Assert.Contains(slot, matches.Select(row => (string)Field(row, "call_site")!));
    }

    // The shape as Ghidra makes it, with no script: it reads the pointer, and makes a function of the text it leads to.
    [Fact]
    public async Task A_call_through_a_table_that_holds_the_address_of_a_string_is_told_as_one_to_data()
    {
        await using var bench = await OpenAsync();

        var function = await CodeTools.Function(bench.Sessions, bench.ProgramId, PeWithImports.CallsThroughTheTable, "calls", ct: Ct);
        var call = Assert.Single(CallsOf(function));
        Assert.Equal((PeWithImports.TheString, "data"), (Field(call, "to"), Field(call, "code_unit")));
        Assert.Equal(0, Field(function, "unresolved_call_sites"));

        var edge = Assert.Single(Items(await GraphTools.CallGraph(bench.Sessions, bench.ProgramId, PeWithImports.CallsThroughTheTable, "down", ct: Ct)));
        Assert.Equal((PeWithImports.TheString, "data"), (Field(edge, "to_entry"), Field(edge, "to_code_unit")));

        // An import is no such target, called or jumped to.
        var jump = CallsOf(await CodeTools.Function(bench.Sessions, bench.ProgramId, PeWithImports.JumpsThroughTheSlot, "calls", ct: Ct));
        Assert.All(jump, row => Assert.Null(Field(row, "code_unit")));
    }

    private static List<object> CallsOf(object function) => [.. (IEnumerable<object>)Field(function, "calls")!];
}

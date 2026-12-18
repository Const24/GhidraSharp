using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Tests.Integration;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Tests.Correctness;

/// <summary>
/// An SH-2 image that reaches one function four ways: a call, a tail branch, a tail jump through a literal pool, and a
/// pointer in a table. What Ghidra 12.2 makes of it was measured before the tests were written: the pool and the first
/// two table slots become pointers, the third slot, which points into a function, and two stray copies stay undefined.
/// </summary>
internal static class ReferencesImage
{
    public const string Base = "0x2000";
    public const string Language = "SuperH:BE:32:SH-2";

    public const string Caller = "00002000";   // bsr Branches; bsr Thunk; bsr Target
    public const string CallsTarget = "0000200a";
    public const string Branches = "00002020"; // bra Target, which Ghidra types as a call
    public const string Bra = "00002022";
    public const string Thunk = "00002030";    // mov.l from Pool into r1; jmp @r1, typed as a computed call
    public const string JmpR1 = "00002032";
    public const string Pool = "00002038";
    public const string Target = "00002050";
    public const string Table = "00002060";    // Caller, Target, Bra
    public const string StrayAligned = "00002080";
    public const string StrayHalfAligned = "00002086";

    public static byte[] Build()
    {
        var image = new byte[0x100];
        void Words(int at, params ushort[] words)
        {
            foreach (var word in words)
            {
                image[at++] = (byte)(word >> 8);
                image[at++] = (byte)word;
            }
        }
        Words(0x00, 0x4F22, 0xB00D, 0x0009, 0xB013, 0x0009, 0xB021, 0x0009, 0x4F26, 0x000B, 0x0009);
        Words(0x20, 0xE001, 0xA015, 0x0009);
        Words(0x30, 0xD101, 0x412B, 0x0009, 0x0009, 0x0000, 0x2050);
        Words(0x50, 0xE002, 0x000B, 0x0009);
        Words(0x60, 0x0000, 0x2000, 0x0000, 0x2050, 0x0000, 0x2022);
        Words(0x80, 0x0000, 0x2050, 0x0000, 0x0000, 0x2050);
        return image;
    }
}

/// <summary>
/// One engine on <see cref="ReferencesImage"/> for the class: every test only reads it. It keeps its class's slot of the
/// engine gate from its open to its dispose, as its engine lives between the class's tests (D256).
/// </summary>
public sealed class ReferencesImageFixture : IAsyncLifetime
{
    private ToolBench? _bench;

    // Opened by the first test rather than here, so a machine without Ghidra skips the tests instead of failing them.
    internal async Task<ToolBench> BenchAsync()
    {
        if (_bench is null)
        {
            await EngineGate.Engines.EnterAsync(typeof(ReferencesImageTests), TestContext.Current.CancellationToken);
            try
            {
                _bench = await ToolBench.OpenAsync(ReferencesImage.Build(), false, ReferencesImage.Base, ReferencesImage.Language);
            }
            catch
            {
                EngineGate.Engines.Leave(typeof(ReferencesImageTests));
                throw;
            }
        }
        return _bench;
    }

    public ValueTask InitializeAsync() => ValueTask.CompletedTask;

    public async ValueTask DisposeAsync()
    {
        if (_bench is not null)
        {
            await _bench.DisposeAsync();
            EngineGate.Engines.Leave(typeof(ReferencesImageTests));
        }
    }
}

[Trait("Category", "Integration")]
[Trait("Tier", "Correctness")]
public sealed class ReferencesImageTests(ReferencesImageFixture fixture) : IClassFixture<ReferencesImageFixture>, IEngineGated
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // bra and jmp @r1 reach the target as bsr does, and Ghidra types all three as calls: only the flag says which
    // two do not come back.
    [Fact]
    public async Task A_call_made_by_a_jump_is_a_tail_call_and_one_made_by_a_call_is_not()
    {
        var bench = await fixture.BenchAsync();

        var page = await NavigationTools.Xrefs(bench.Sessions, bench.ProgramId, ReferencesImage.Target, ct: Ct);

        var rows = Rows(ToolReply.Field(page, "Items")!)
            .ToDictionary(r => (string)ToolReply.Field(r, "from")!, r => (bool)ToolReply.Field(r, "tail_call")!);
        Assert.Equal(
            new Dictionary<string, bool>
            {
                [ReferencesImage.CallsTarget] = false,
                [ReferencesImage.Bra] = true,
                [ReferencesImage.JmpR1] = true,
                [ReferencesImage.Pool] = false,
                ["00002064"] = false,
            },
            rows);
    }

    [Fact]
    public async Task A_range_to_gives_every_reference_into_it_in_target_order()
    {
        var bench = await fixture.BenchAsync();

        var page = await NavigationTools.Xrefs(
            bench.Sessions, bench.ProgramId, direction: "to", start: ReferencesImage.Branches, end: ReferencesImage.Target, ct: Ct);

        var rows = Edges(page);
        Assert.Equal(
            [
                "00002002>00002020", "00002006>00002030", "0000200a>00002050", "00002022>00002050",
                "00002030>00002038", "00002032>00002050", "00002038>00002050", "00002064>00002050",
            ],
            rows.Order(StringComparer.Ordinal));
        var targets = rows.Select(e => e[9..]).ToList();
        Assert.Equal(targets.Order(StringComparer.Ordinal), targets);
        Assert.Null(ToolReply.Field(page, "next_start"));
    }

    [Fact]
    public async Task A_range_from_gives_every_reference_made_in_it_with_its_function()
    {
        var bench = await fixture.BenchAsync();

        var page = await NavigationTools.Xrefs(
            bench.Sessions, bench.ProgramId, direction: "from", start: ReferencesImage.Caller, end: "00002013", ct: Ct);

        Assert.Equal(
            [
                "00002000>Stack[-0x4]", "00002002>00002020", "00002006>00002030", "0000200a>00002050",
                "0000200e>Stack[-0x4]",
            ],
            Edges(page));
        Assert.All(ToolReply.Items(page), r => Assert.Equal("FUN_00002000", ToolReply.Field(r, "from_function")));
    }

    // The target's five callers stand in for a function entry with thousands: a page of two holds two of them, and
    // next_offset carries the reader through the rest of that one address, each reference once.
    [Fact]
    public async Task A_range_page_holds_at_most_limit_and_goes_on_inside_an_address()
    {
        var bench = await fixture.BenchAsync();

        var first = await NavigationTools.Xrefs(
            bench.Sessions, bench.ProgramId, direction: "to", limit: 3, start: ReferencesImage.Branches, end: ReferencesImage.Target, ct: Ct);
        Assert.Equal(["00002002>00002020", "00002006>00002030", "00002030>00002038"], Edges(first));
        Assert.Equal(ReferencesImage.Target, ToolReply.Field(first, "next_start"));
        Assert.Equal(0, ToolReply.Field(first, "next_offset"));

        var pages = new List<List<string>>();
        var offsets = new List<int>();
        var next = first;
        // Bounded, so a cursor that stops moving fails the counts below rather than looping.
        while (ToolReply.Field(next, "next_start") is string start && pages.Count < 5)
        {
            var offset = (int)ToolReply.Field(next, "next_offset")!;
            offsets.Add(offset);
            next = await NavigationTools.Xrefs(
                bench.Sessions, bench.ProgramId, direction: "to", offset: offset, limit: 2, start: start, end: ReferencesImage.Target, ct: Ct);
            pages.Add(Edges(next));
        }

        Assert.Equal([0, 2, 4], offsets);
        Assert.Equal([2, 2, 1], pages.Select(p => p.Count));
        Assert.Equal(
            ["0000200a>00002050", "00002022>00002050", "00002032>00002050", "00002038>00002050", "00002064>00002050"],
            pages.SelectMany(p => p).Order(StringComparer.Ordinal));
        Assert.Null(ToolReply.Field(next, "next_offset"));
    }

    [Fact]
    public async Task List_data_gives_the_defined_items_in_a_range_with_the_function_each_pointer_reaches()
    {
        var bench = await fixture.BenchAsync();

        var reply = await NavigationTools.ListData(bench.Sessions, bench.ProgramId, ReferencesImage.Thunk, "0000208f", ct: Ct);

        Assert.Equal(
            [
                "00002038 pointer 00002050 FUN_00002050@00002050 defined",
                "00002060 undefined * 00002000 FUN_00002000@00002000 defined",
                "00002064 undefined * 00002050 FUN_00002050@00002050 defined",
            ],
            DataRows(reply));
    }

    // A method table: each slot read as a pointer names the method, and a slot pointing into a function names the
    // function with its entry, which is what says the slot does not point at one.
    [Fact]
    public async Task List_data_with_a_type_reads_a_table_and_names_the_function_in_each_slot()
    {
        var bench = await fixture.BenchAsync();

        var reply = await NavigationTools.ListData(
            bench.Sessions, bench.ProgramId, ReferencesImage.Table, "0000206b", "pointer", ct: Ct);

        Assert.Equal(
            [
                "00002060 pointer 00002000 FUN_00002000@00002000 read",
                "00002064 pointer 00002050 FUN_00002050@00002050 read",
                "00002068 pointer 00002022 FUN_00002020@00002020 read",
            ],
            DataRows(reply));
    }

    [Fact]
    public async Task List_data_goes_on_from_next_start()
    {
        var bench = await fixture.BenchAsync();

        var first = await NavigationTools.ListData(
            bench.Sessions, bench.ProgramId, ReferencesImage.Table, "0000206b", "pointer", limit: 2, ct: Ct);
        var next = (string)ToolReply.Field(first, "next_start")!;
        var rest = await NavigationTools.ListData(bench.Sessions, bench.ProgramId, next, "0000206b", "pointer", ct: Ct);

        Assert.Equal(2, DataRows(first).Count);
        Assert.Equal("00002068", next);
        Assert.Equal(["00002068 pointer 00002022 FUN_00002020@00002020 read"], DataRows(rest));
        Assert.Null(ToolReply.Field(rest, "next_start"));
    }

    [Fact]
    public async Task Data_at_names_the_function_a_slot_points_into()
    {
        var bench = await fixture.BenchAsync();

        var reply = await NavigationTools.DataAt(bench.Sessions, bench.ProgramId, "00002068", "pointer", Ct);

        Assert.Equal("00002022", ToolReply.Field(reply, "pointer_target"));
        Assert.Equal("FUN_00002020", ToolReply.Field(reply, "pointer_target_function"));
        Assert.Equal(ReferencesImage.Branches, ToolReply.Field(reply, "pointer_target_function_entry"));
    }

    // The stray copy at 2080 is bytes nothing decoded or defined, which find_bytes reaches only as a pattern.
    [Fact]
    public async Task Find_values_finds_a_value_wherever_its_bytes_lie_and_says_what_holds_them()
    {
        var bench = await fixture.BenchAsync();

        var reply = await NavigationTools.FindValues(bench.Sessions, bench.ProgramId, "0x2050", ct: Ct);

        Assert.Equal(
            ["00002038 0x00002050 data@00002038", "00002064 0x00002050 data@00002064", "00002080 0x00002050 undefined@00002080"],
            ValueRows(reply));
    }

    [Fact]
    public async Task Find_values_over_a_range_finds_every_pointer_into_a_region()
    {
        var bench = await fixture.BenchAsync();

        var reply = await NavigationTools.FindValues(bench.Sessions, bench.ProgramId, "0x2000", "0x2fff", ct: Ct);

        Assert.Equal(
            [ReferencesImage.Pool, ReferencesImage.Table, "00002064", "00002068", ReferencesImage.StrayAligned],
            ValueRows(reply).Select(r => r[..8]));
    }

    [Fact]
    public async Task Find_values_at_a_finer_alignment_finds_a_value_the_default_steps_over()
    {
        var bench = await fixture.BenchAsync();

        var reply = await NavigationTools.FindValues(bench.Sessions, bench.ProgramId, "0x2050", alignment: 2, ct: Ct);

        Assert.Equal(
            [ReferencesImage.Pool, "00002064", ReferencesImage.StrayAligned, ReferencesImage.StrayHalfAligned],
            ValueRows(reply).Select(r => r[..8]));
    }

    // The two 01 bytes are the second bytes of mov #1,r0 and of mov.l @(1,pc),r1: each match names the instruction it
    // lies inside, where that instruction starts, and its function.
    [Fact]
    public async Task Find_values_names_the_instruction_and_function_a_value_lies_inside()
    {
        var bench = await fixture.BenchAsync();

        var reply = await NavigationTools.FindValues(bench.Sessions, bench.ProgramId, "1", size: 1, ct: Ct);

        Assert.Equal(["00002021 0x01 instruction@00002020", "00002031 0x01 instruction@00002030"], ValueRows(reply));
        Assert.Equal(
            ["FUN_00002020", "thunk_FUN_00002050"],
            Rows(ToolReply.Field(reply, "matches")!).Select(m => (string)ToolReply.Field(m, "function")!));
    }

    [Fact]
    public async Task Find_values_goes_on_from_next_start()
    {
        var bench = await fixture.BenchAsync();

        var first = await NavigationTools.FindValues(bench.Sessions, bench.ProgramId, "0x2000", "0x2fff", limit: 2, ct: Ct);
        var next = (string)ToolReply.Field(first, "next_start")!;
        var rest = await NavigationTools.FindValues(bench.Sessions, bench.ProgramId, "0x2000", "0x2fff", start: next, ct: Ct);

        Assert.Equal([ReferencesImage.Pool, ReferencesImage.Table], ValueRows(first).Select(r => r[..8]));
        Assert.Equal("00002064", next);
        Assert.Equal(["00002064", "00002068", ReferencesImage.StrayAligned], ValueRows(rest).Select(r => r[..8]));
        Assert.Null(ToolReply.Field(rest, "next_start"));
    }

    // The same references the flat range gives, one row per function that holds a source.
    [Fact]
    public async Task A_range_by_function_counts_each_functions_references_by_kind_and_the_sources_no_function_holds_apart()
    {
        var bench = await fixture.BenchAsync();
        var flat = await NavigationTools.Xrefs(
            bench.Sessions, bench.ProgramId, direction: "to", start: ReferencesImage.Branches, end: ReferencesImage.Target, ct: Ct);

        var grouped = await NavigationTools.Xrefs(
            bench.Sessions, bench.ProgramId, direction: "to", start: ReferencesImage.Branches, end: ReferencesImage.Target, byFunction: true, ct: Ct);

        // In the order the walk, which goes by target, first meets each function.
        Assert.Equal(
            [
                "FUN_00002000@00002000 references=3 calls=3 tail_calls=0 jumps=0 data=0 other=0",
                "thunk_FUN_00002050@00002030 references=2 calls=1 tail_calls=1 jumps=0 data=1 other=0",
                "FUN_00002020@00002020 references=1 calls=1 tail_calls=1 jumps=0 data=0 other=0",
            ],
            ToolReply.Items(grouped).Select(Counts));
        // The pool and the table slot, which no function holds.
        Assert.Equal("@ references=2 calls=0 tail_calls=0 jumps=0 data=2 other=0", Counts(ToolReply.Field(grouped, "outside_functions")!));
        Assert.Equal(
            (3, ToolReply.Items(flat).Count, null, null),
            (ToolReply.Field(grouped, "total"), ToolReply.Field(grouped, "references"), ToolReply.Field(grouped, "partial"), ToolReply.Field(grouped, "next_start")));
        // Every row of the flat reply is in the group its from_function names, and nowhere else.
        Assert.Equal(
            ToolReply.Items(flat)
                .GroupBy(r => (string?)ToolReply.Field(r, "from_function_entry") ?? "")
                .ToDictionary(g => g.Key, g => (g.Count(), g.Count(r => (bool)ToolReply.Field(r, "is_call")!), g.Count(r => (bool)ToolReply.Field(r, "tail_call")!))),
            ToolReply.Items(grouped).Append(ToolReply.Field(grouped, "outside_functions")!).ToDictionary(
                g => (string?)ToolReply.Field(g, "function_entry") ?? "",
                g => ((int)ToolReply.Field(g, "references")!, (int)ToolReply.Field(g, "calls")!, (int)ToolReply.Field(g, "tail_calls")!)));
        var sites = Rows(ToolReply.Field(ToolReply.Items(grouped)[0], "sites")!)
            .Select(s => $"{ToolReply.Field(s, "from")}>{ToolReply.Field(s, "to")} {ToolReply.Field(s, "to_function")}@{ToolReply.Field(s, "to_function_entry")}");
        Assert.Equal(
            ["00002002>00002020 FUN_00002020@00002020", "00002006>00002030 thunk_FUN_00002050@00002030", "0000200a>00002050 FUN_00002050@00002050"],
            sites);
    }

    // The ceiling is passed in here, small: the tool's own is 50000 references, more than a hand-written image holds.
    [Fact]
    public async Task A_range_by_function_past_its_ceiling_counts_whole_addresses_and_the_rest_from_next_start()
    {
        var bench = await fixture.BenchAsync();
        Task<object> GroupedAsync(string start, int ceiling) => bench.ClientCallAsync(
            c => NavigationTools.XrefsByFunction(c, start, ReferencesImage.Target, "to", 0, 100, ceiling, Ct));

        // Four references are the three into the first three targets and the first of the five into Target, which goes back.
        var first = await GroupedAsync(ReferencesImage.Branches, 4);
        var rest = await GroupedAsync((string)ToolReply.Field(first, "next_start")!, 5);
        var tooMany = await Assert.ThrowsAsync<McpException>(() => GroupedAsync(ReferencesImage.Target, 4));

        Assert.Equal((3, true, ReferencesImage.Target), (ToolReply.Field(first, "references"), ToolReply.Field(first, "partial"), ToolReply.Field(first, "next_start")));
        Assert.Contains("before 00002050", (string)ToolReply.Field(first, "notice")!, StringComparison.Ordinal);
        // The call the notice sends a reader to is the one refused below, where one address holds more than a call reads.
        Assert.Contains("unless 00002050 alone has more than 4", (string)ToolReply.Field(first, "notice")!, StringComparison.Ordinal);
        Assert.Equal((5, null, null), (ToolReply.Field(rest, "references"), ToolReply.Field(rest, "partial"), ToolReply.Field(rest, "next_start")));
        Assert.Equal(
            ["FUN_00002000@00002000 references=2 calls=2 tail_calls=0 jumps=0 data=0 other=0", "thunk_FUN_00002050@00002030 references=1 calls=0 tail_calls=0 jumps=0 data=1 other=0"],
            ToolReply.Items(first).Select(Counts));
        Assert.Equal(
            [
                "FUN_00002000@00002000 references=1 calls=1 tail_calls=0 jumps=0 data=0 other=0",
                "FUN_00002020@00002020 references=1 calls=1 tail_calls=1 jumps=0 data=0 other=0",
                "thunk_FUN_00002050@00002030 references=1 calls=1 tail_calls=1 jumps=0 data=0 other=0",
            ],
            ToolReply.Items(rest).Select(Counts).Order(StringComparer.Ordinal));
        Assert.Contains("00002050 alone has more than 4 references to it", tooMany.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_row_names_the_function_that_holds_its_to_and_none_where_no_function_does()
    {
        var bench = await fixture.BenchAsync();

        var page = await NavigationTools.Xrefs(
            bench.Sessions, bench.ProgramId, direction: "from", start: ReferencesImage.Thunk, end: "0000206b", ct: Ct);

        var targets = ToolReply.Items(page).ToDictionary(
            r => $"{ToolReply.Field(r, "from")}>{ToolReply.Field(r, "to")}",
            r => $"{ToolReply.Field(r, "to_function")}@{ToolReply.Field(r, "to_function_entry")}");
        // The pool is outside the thunk's body; the table's first slot points at a function's entry.
        Assert.Equal("@", targets["00002030>00002038"]);
        Assert.Equal("FUN_00002050@00002050", targets["00002032>00002050"]);
        Assert.Equal("FUN_00002000@00002000", targets["00002060>00002000"]);
    }

    private static string Counts(object group) =>
        $"{ToolReply.Field(group, "function")}@{ToolReply.Field(group, "function_entry")} references={ToolReply.Field(group, "references")} " +
        $"calls={ToolReply.Field(group, "calls")} tail_calls={ToolReply.Field(group, "tail_calls")} jumps={ToolReply.Field(group, "jumps")} " +
        $"data={ToolReply.Field(group, "data")} other={ToolReply.Field(group, "other")}";

    private static List<object> Rows(object rows) => [.. (IEnumerable<object>)rows];

    private static List<string> Edges(object page) =>
        [.. ToolReply.Items(page).Select(r => $"{ToolReply.Field(r, "from")}>{ToolReply.Field(r, "to")}")];

    private static List<string> DataRows(object reply) =>
        [.. ToolReply.Items(reply).Select(r =>
            $"{ToolReply.Field(r, "address")} {ToolReply.Field(r, "data_type")} {ToolReply.Field(r, "pointer_target")} " +
            $"{ToolReply.Field(r, "pointer_target_function")}@{ToolReply.Field(r, "pointer_target_function_entry")} " +
            ((bool)ToolReply.Field(r, "defined")! ? "defined" : "read"))];

    private static List<string> ValueRows(object reply) =>
        [.. Rows(ToolReply.Field(reply, "matches")!).Select(m =>
            $"{ToolReply.Field(m, "address")} {ToolReply.Field(m, "value")} " +
            $"{ToolReply.Field(m, "code_unit")}@{ToolReply.Field(m, "code_unit_start")}")];
}

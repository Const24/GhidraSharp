using System.Globalization;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Tests.Correctness;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// Sessions that clear code and data and define functions there, each written as its calls, and their journals replayed: on the
/// program the session left, after a loss and on a project built again. The program comes back as the session had it, the dry pass
/// says what the wet one does, and a second pass finds nothing to write.
/// </summary>
/// <remarks>
/// The calls: <c>M:2040=name</c> defines a function, <c>P:23b0,3</c> those of a table; <c>T:2040=int</c> lays a type, <c>C:2040</c> or
/// <c>C:2040-2045</c> clears data, <c>CI:</c> code too; <c>S:Rec</c> defines a struct, whose line makes each type line a step; <c>D:2040</c>
/// decodes by a script, with no line. <c>SAVE</c>, <c>ATTEMPT</c>, a save that did not land and whose end no line tells, <c>REPLAY</c>,
/// <c>LOSS</c>, a close without a save and a new open, and <c>IMPORT</c>, a project built again.
/// </remarks>
[Trait("Category", "Integration")]
public sealed class SessionReplayTests : IEngineGated
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // A routine of six instructions at 0x2080 that two functions call, one at 0x2060 whose branch leads back to a block at 0x2050, and one
    // of eighteen at 0x2100.
    private static PlacedBench Routines() => Placed(FlowImage.Of(
        0x140,
        (0x00, [0x000B, 0x0009]),                                   // rts; nop
        (0x20, [0xB01E, 0x0009, 0x000B, 0x0009]),                   // bsr 0x2060; nop; rts; nop
        (0x50, [0xE005, 0x000B, 0x0009]),                           // mov #5,r0; rts; nop
        (0x60, [0xE003, 0x8BF5, 0x000B, 0x0009]),                   // mov #3,r0; bf 0x2050; rts; nop
        (0x80, [0xE001, 0xE002, 0xE003, 0xE004, 0x000B, 0x0009]),   // mov #1,r0 to mov #4,r0; rts; nop
        (0xA0, [0xBFEE, 0x0009, 0x000B, 0x0009]),                   // bsr 0x2080; nop; rts; nop
        (0xB0, [0xBFE6, 0x0009, 0x000B, 0x0009]),                   // bsr 0x2080; nop; rts; nop
        (0x100, [.. Enumerable.Repeat((ushort)0xE001, 16), 0x000B, 0x0009])));

    // A routine at 0x2040, a function that jumps to it through a constant and one that jumps to it by itself.
    private static PlacedBench Stubs() => Placed(FlowImage.Of(
        0x80,
        (0x00, [0x000B, 0x0009]),                                   // rts; nop
        (0x20, [0xD001, 0x402B, 0x0009, 0xFFFF, 0x0000, 0x2040]),   // mov.l @(0x2028),r0; jmp @r0; nop
        (0x40, [0xE003, 0x000B, 0x0009]),                           // mov #3,r0; rts; nop
        (0x50, [0xAFF6, 0x0009])));                                 // bra 0x2040; nop

    private static PlacedBench Placed(byte[] image) => new(image, Sh2Image.Language, Sh2Image.Base);

    private const string AStruct = "S:Rec ";

    // What came to a clear's place since the program holds the clear, whoever decoded it, stays: a block of the routine that its branch
    // reaches below the place the function calls; what lies behind an instruction cleared once more; the routine itself, cleared by its
    // first instruction or whole; and what a script decoded, which no line's function goes to. Asked of the engine alone, each but the
    // routine's first lines went with no row, on a program that had lost nothing (D286).
    [Theory]
    [InlineData("M:2060 CI:2050-2067 M:2020 SAVE", "existing define_function 2, set_type 5")]
    [InlineData("M:20a0 CI:2080-208b M:20b0 CI:2084 SAVE", "existing define_function 2, set_type 5")]
    [InlineData("D:2080 CI:2080-208b M:20a0 CI:2084", "existing define_function 1, set_type 5")]
    [InlineData("D:2080 CI:2080 M:20a0 SAVE", "existing define_function 1, set_type 1")]
    [InlineData("D:2080 CI:2080 M:20a0", "existing define_function 1, set_type 1")]
    [InlineData("D:2080 CI:2080-208b SAVE M:20a0 LOSS", "applied define_function 1; existing set_type 5")]
    [InlineData("D:2080 CI:2080-208b SAVE D:2080", "existing set_type 5")]
    [InlineData("D:2080 CI:2080-208b M:20a0 T:20b0=int C:20b0 M:20b0 SAVE", "existing define_function 2, set_type 6")]
    [InlineData(AStruct + "M:2060 CI:2050-2067 M:2020 SAVE", "existing define_function 2, define_struct 1, set_type 5")]
    [InlineData(AStruct + "M:20a0 CI:2080-208b M:20b0 CI:2084 SAVE", "existing define_function 2, define_struct 1, set_type 6")]
    [InlineData(AStruct + "D:2080 CI:2080-208b M:20a0 CI:2084 SAVE IMPORT D:2080", "applied define_function 1, define_struct 1, set_type 1; existing set_type 5")]
    [InlineData(AStruct + "D:2080 CI:2080 M:20a0 SAVE", "existing define_function 1, define_struct 1, set_type 1")]
    [InlineData(AStruct + "D:2080 CI:2080 M:20a0", "existing define_function 1, define_struct 1, set_type 1")]
    [InlineData(AStruct + "D:2080 CI:2080-208b SAVE M:20a0 LOSS", "applied define_function 1; existing define_struct 1, set_type 5")]
    [InlineData(AStruct + "D:2080 CI:2080-208b SAVE D:2080", "existing define_struct 1, set_type 5")]
    [InlineData(AStruct + "D:2050 CI:2050 D:2050 T:2080=int T:2082=short C:2082 M:2080 SAVE", "existing define_function 1, define_struct 1, set_type 4")]
    [InlineData(AStruct + "D:2080 CI:2080-208b M:20a0 T:20b0=int C:20b0 M:20b0 SAVE", "existing define_function 2, define_struct 1, set_type 7")]
    public async Task Code_that_came_to_a_clears_place_stays_where_the_program_holds_the_clear(string calls, string expected)
    {
        await using var bench = Routines();

        await ComesBackAsync(bench, calls, expected, plays: 1);
    }

    // The shape a store built again does not bring back whole (D286): the pass after it finds the clears it made done, and nothing to
    // write, where it had taken the rest of the routine from a program the first had left with it.
    [Theory]
    [InlineData("D:2080 CI:2080-208b M:20a0 CI:2084 SAVE IMPORT D:2080")]
    [InlineData(AStruct + "D:2080 CI:2080-208b M:20a0 CI:2084 SAVE IMPORT D:2080")]
    [InlineData("M:2060 CI:2050-2067 M:2020 SAVE IMPORT")]
    public async Task A_second_pass_takes_no_code_that_the_first_left(string calls)
    {
        await using var bench = Routines();
        await TakeAsync(bench, calls);
        await bench.ReplayAsync();
        await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
        var left = await ProgramAsync(bench);

        var second = await bench.ReplayAsync();

        Assert.DoesNotContain("applied", ToolReply.Replayed(second), StringComparison.Ordinal);
        Assert.Equal(left, await ProgramAsync(bench));
    }

    // The control: a type line the script's own data breaks the run of held lines at, behind which the program holds a type and the clear
    // that took it back. The type was laid again over the code a function has there since.
    [Fact]
    public async Task A_type_the_program_holds_with_its_clear_is_not_laid_again_over_code_that_came_since()
    {
        await using var bench = Routines();
        await TakeAsync(bench, AStruct + "T:20e0=short T:2080=int C:2080 M:2080 SAVE");
        await bench.WithClientAsync(client => client.ApplyDataTypeAsync("0x20e0", "int", Ct));

        var wet = await bench.ReplayAsync();

        Assert.Equal(
            "existing define_function 1, define_struct 1, set_type 2; conflict set_type 1; row conflict set_type at 20e0: value_differs",
            ToolReply.Replayed(wet));
        Assert.Contains("code 2080-208b", await ProgramAsync(bench));
    }

    private const string Cleared = "applied set_type 5";

    // Where the program may be another than the journal's account of it, a clear is asked about as one the program lacks: a save nobody
    // knows the end of, behind which the program was opened anew. The code its clear took live stands again, and is taken. A later save
    // tells nothing of it, and what a pass made of it goes with the loss of that pass.
    [Theory]
    [InlineData("", "", Cleared)]
    [InlineData(AStruct, "", Cleared + "; existing define_struct 1")]
    [InlineData("", "SAVE REPLAY LOSS", Cleared)]
    [InlineData("", "T:20e0=short SAVE REPLAY LOSS", Cleared + "; existing set_type 1")]
    [InlineData(AStruct, "SAVE REPLAY LOSS", Cleared + "; existing define_struct 1")]
    public async Task A_clear_above_a_save_whose_end_no_line_tells_is_made_again(string typeLine, string since, string expected)
    {
        await using var bench = Routines();
        await TakeAsync(bench, typeLine + "D:2080 SAVE CI:2080-208b ATTEMPT LOSS " + since);
        Assert.Contains("code 2080-208b", await ProgramAsync(bench));

        var wet = await bench.ReplayAsync();

        Assert.Equal(expected, ToolReply.Replayed(wet));
        Assert.DoesNotContain("code 2080-208b", await ProgramAsync(bench));
    }

    // A separate copy is the last save's, and a program opened to read holds what no line tells: a clear the session's own program has,
    // or had, says nothing of either.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_clear_is_asked_of_a_copy_and_of_a_program_opened_to_read_as_one_it_lacks(bool separateCopy)
    {
        await using var bench = Routines();
        await TakeAsync(bench, "D:2080 SAVE CI:2080-208b");
        if (!separateCopy)
        {
            await bench.Sessions.CloseAsync(bench.ProgramId, force: true, Ct);
        }
        var opened = await ProgramTools.OpenProgram(bench.Sessions, bench.Journal, bench.Sha, separateCopy: separateCopy, ct: Ct);

        var dry = await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, (string)ToolReply.Field(opened, "program_id")!, dryRun: true, ct: Ct);

        Assert.Equal(Cleared, ToolReply.Replayed(dry));
    }

    // A clear a pass did not lay is on its line, in a journal with no type line too: taken for held from then on, the next pass would find
    // it done over the code it is there to take, with no row. A line that has no word of what its pass left, as an earlier candidate wrote
    // it, says nothing of any line above it.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_clear_a_pass_kept_back_for_the_program_is_the_next_ones_conflict_again(bool byAnEarlierCandidate)
    {
        const string Conflict = "conflict set_type 1; row conflict set_type at 2080: instruction_in_range";
        await using var bench = Routines();
        await TakeAsync(bench, "D:2080 T:2080=short C:2080 SAVE IMPORT D:2080");

        var kept = await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, false, "keep_program", ct: Ct);
        if (byAnEarlierCandidate)
        {
            await TakeLeftOutAsync(bench);
        }
        var wet = await bench.ReplayAsync();

        Assert.Equal((Conflict, Conflict), (ToolReply.Replayed(kept), ToolReply.Replayed(wet)));
        Assert.Contains("code 2082-208b", await ProgramAsync(bench));
        // An empty one is a word of its own, and markup_history gives it as it gives the other.
        Assert.Equal(byAnEarlierCandidate ? ["none", "[]"] : ["[3]", "[]"], await LeftAsync(bench));
    }

    // A function the pass did not make is on its line; one that stands is not, whatever became of its name (D288).
    [Fact]
    public async Task A_function_a_pass_did_not_make_is_named_on_its_line()
    {
        await using var bench = Routines();
        await TakeAsync(bench, "M:2080 M:2060=own M:2100 SAVE IMPORT");
        await bench.WithClientAsync(client => client.ApplyDataTypeAsync("0x2080", "int", Ct));
        await bench.WithClientAsync(client => client.DefineFunctionAsync("0x2060", "other", Ct));

        var kept = await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, false, "keep_program", ct: Ct);

        Assert.Equal(
            "applied define_function 1; conflict define_function 1; failed define_function 1; "
            + "row failed define_function at 2080: defined_data; row conflict define_function at 2060: value_differs",
            ToolReply.Replayed(kept));
        Assert.Equal(["[2]"], await LeftAsync(bench));
    }

    // Read behind a line that does not say what its pass left, a program that holds its lines is found to hold them, and nothing is written.
    [Theory]
    [InlineData("T:20e0=short T:2080=int C:2080 M:2080 D:2050 CI:2050 SAVE", "existing define_function 1, set_type 3")]
    [InlineData(AStruct + "T:20e0=short T:2080=int C:2080 M:2080 D:2050 CI:2050 SAVE", "existing define_function 1, define_struct 1, set_type 4")]
    public async Task A_program_that_holds_its_lines_is_found_so_behind_a_pass_that_does_not_say_what_it_left(string calls, string expected)
    {
        await using var bench = Routines();
        await TakeAsync(bench, calls + " IMPORT D:2050 REPLAY SAVE");
        await TakeLeftOutAsync(bench);
        var held = await ProgramAsync(bench);

        var second = await bench.ReplayAsync();

        Assert.Equal((expected, false), (ToolReply.Replayed(second), await IsUnsavedAsync(bench)));
        Assert.Equal(held, await ProgramAsync(bench));
    }

    // With no type line a clear stands for the lines of its place, and for a type at another place that a line of its own took: that one's
    // code is gone live and its line superseded, so nothing else says that the code went. It is the clear's conflict, never silent.
    [Theory]
    [InlineData("D:2080 T:2080=int T:2082=short C:2082 SAVE IMPORT D:2080", "conflict set_type 1; row conflict set_type at 2082: instruction_in_range")]
    [InlineData("D:2080 T:2080=int[2] T:2084=short C:2084 SAVE IMPORT D:2080", "conflict set_type 1; row conflict set_type at 2084: instruction_in_range")]
    [InlineData("M:2080 T:2080=int T:2082=short C:2082 SAVE IMPORT", "applied define_function 1; conflict set_type 1; row conflict set_type at 2082: instruction_in_range")]
    public async Task Code_that_a_type_of_another_place_took_is_a_conflict_of_the_clear(string calls, string expected)
    {
        await using var bench = Routines();
        await TakeAsync(bench, calls);
        var at = calls[(calls.IndexOf("C:", StringComparison.Ordinal) + 2)..][..4];

        var wet = await bench.ReplayAsync();

        Assert.Equal(expected, ToolReply.Replayed(wet));
        Assert.Equal("undefined", await bench.WithClientAsync(async client => (await client.DescribeAddressAsync("0x" + at, Ct)).CodeUnit));
    }

    // Data inside the first instruction of a function has it refused in another word than data at its start, and it waits for the clear alike.
    [Fact]
    public async Task A_function_whose_first_instruction_a_clear_freed_is_made_behind_the_clear()
    {
        await using var bench = Routines();

        await ComesBackAsync(
            bench, "T:2081=char SAVE C:2081 M:2080 LOSS", "applied define_function 1, set_type 1; row applied set_type at 2081: value_replaced", plays: 2);
    }

    // A function made before its target, and behind a clear: the target waits with it, or it would be a stub again.
    [Fact]
    public async Task A_target_waits_with_the_function_made_before_it()
    {
        await using var bench = Stubs();

        await ComesBackAsync(
            bench, "T:2020=int SAVE C:2020 M:2020=own M:2040 LOSS", "applied define_function 2, set_type 1; row applied set_type at 2020: value_replaced", plays: 3);
    }

    // Code that a function goes to and no line makes a function of: the type laid over it before is laid before the function.
    [Fact]
    public async Task A_type_takes_no_code_that_a_function_of_a_later_line_goes_to()
    {
        await using var bench = Stubs();

        await ComesBackAsync(bench, "T:2040=short M:2050=own SAVE IMPORT", "applied define_function 1, set_type 1", plays: 2);
    }

    // Each item of data in a function's way is a play of its own, and the ninth looks for no more: the pass ends there, and the function
    // stays cut short at the ninth item (D287).
    [Fact]
    public async Task A_pass_looks_no_further_than_its_bound_for_what_stands_in_a_functions_way()
    {
        await using var bench = Routines();
        var items = Enumerable.Range(0, 10).Select(i => (0x2102 + (2 * i)).ToString("x", CultureInfo.InvariantCulture)).ToList();
        await TakeAsync(bench, string.Join(' ', items.Select(at => $"T:{at}=short")) + " SAVE C:2102-2115 M:2100 LOSS");

        Assert.Equal(9, await PlaysAsync(bench));
        await bench.ReplayAsync();

        Assert.Contains("function 2100 FUN_00002100 DEFAULT -> : 2100-2111", await ProgramAsync(bench));
    }

    private static async Task ComesBackAsync(PlacedBench bench, string calls, string expected, int plays)
    {
        var live = await TakeAsync(bench, calls);
        var unsaved = await IsUnsavedAsync(bench);

        var played = await PlaysAsync(bench);
        var dry = await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun: true, ct: Ct);
        var wet = await bench.ReplayAsync();

        Assert.Equal(live, await ProgramAsync(bench));
        Assert.Equal((expected, expected), (ToolReply.Replayed(dry), ToolReply.Replayed(wet)));
        Assert.Equal(plays, played);
        if (!expected.Contains("applied", StringComparison.Ordinal))
        {
            Assert.Equal(unsaved, await IsUnsavedAsync(bench));
        }
        await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
        Assert.DoesNotContain("applied", ToolReply.Replayed(await bench.ReplayAsync()), StringComparison.Ordinal);
        Assert.Equal((false, true), (await IsUnsavedAsync(bench), live.SequenceEqual(await ProgramAsync(bench))));
    }

    /// <summary>Takes a session's calls, the program opened by the first, and gives the program as the last call before a closing loss or rebuild left it.</summary>
    private static async Task<IReadOnlyList<string>> TakeAsync(PlacedBench bench, string calls)
    {
        if (bench.ProgramId.Length == 0)
        {
            await bench.OpenAsync();
        }
        IReadOnlyList<string>? live = null;
        foreach (var call in calls.Split(' ', StringSplitOptions.RemoveEmptyEntries))
        {
            var (sessions, journal, id) = (bench.Sessions, bench.Journal, bench.ProgramId);
            var (letter, at) = call.Split(':', 2) is [var named, var rest] ? (named, rest) : (call, "");
            var (place, given) = at.Split('=', 2) is [var left, var right] ? (left, right) : (at, null);
            switch (letter)
            {
                case "M":
                    Assert.Equal(true, ToolReply.Field(await AnnotationTools.DefineFunction(sessions, journal, id, "0x" + place, given, Ct), "defined"));
                    break;
                case "P":
                    await AnnotationTools.DefinePointedFunctions(sessions, journal, id, "0x" + at.Split(',')[0], int.Parse(at.Split(',')[1], CultureInfo.InvariantCulture), Ct);
                    break;
                case "T":
                    await AnnotationTools.SetType(sessions, journal, id, "0x" + place, given!, Ct);
                    break;
                case "C" or "CI":
                    await (at.Split('-') is [var from, var to]
                        ? AnnotationTools.ClearData(sessions, journal, id, start: "0x" + from, end: "0x" + to, includeInstructions: letter == "CI", ct: Ct)
                        : AnnotationTools.ClearData(sessions, journal, id, "0x" + at, includeInstructions: letter == "CI", ct: Ct));
                    break;
                case "S":
                    await AnnotationTools.DefineStruct(sessions, journal, id, at, [new(0, "int", "a")], ct: Ct);
                    break;
                case "D":
                    await DecodeAsync(bench, at);
                    break;
                case "SAVE":
                    await AnnotationTools.SaveProgram(sessions, journal, id, Ct);
                    break;
                case "ATTEMPT":
                    // Sent, and no line of its end: the program does not have it.
                    await journal.AppendSaveAttemptAsync(bench.Sha);
                    break;
                case "REPLAY":
                    await bench.ReplayAsync();
                    break;
                case "LOSS":
                    live = await ProgramAsync(bench);
                    await sessions.CloseAsync(id, force: true, Ct);
                    await bench.OpenAsync();
                    break;
                case "IMPORT":
                    live = await ProgramAsync(bench);
                    await bench.RebuildAsync();
                    break;
                default:
                    throw new ArgumentException($"no call is written '{call}'", nameof(calls));
            }
        }
        return live ?? await ProgramAsync(bench);
    }

    // The last pass's line as an earlier candidate wrote it.
    private static async Task TakeLeftOutAsync(PlacedBench bench)
    {
        var path = bench.Journal.PathFor(bench.Sha);
        var lines = await File.ReadAllTextAsync(path, Ct);
        var without = System.Text.RegularExpressions.Regex.Replace(lines, ",\"left\":\\[[0-9,]*\\]", "");
        Assert.NotEqual(lines, without);
        await File.WriteAllTextAsync(path, without, Ct);
    }

    // What markup_history gives of each pass's own line.
    private static async Task<IReadOnlyList<string>> LeftAsync(PlacedBench bench)
    {
        var history = await AnnotationTools.MarkupHistory(bench.Sessions, bench.Journal, bench.ProgramId, kinds: ["replay"], ct: Ct);
        return [.. ToolReply.Rows(history).Cast<MarkupEntry>().Where(line => line.Actor == MarkupEntry.Agent)
            .Select(line => line.Details!.TryGetValue("left", out var left) ? left.GetRawText() : "none")];
    }

    // As an import decodes code, with no line.
    private static async Task DecodeAsync(PlacedBench bench, string at)
    {
        var path = Path.Combine(Path.GetDirectoryName(bench.Image)!, "DecodeAt.java");
        await File.WriteAllTextAsync(path, """
            public class DecodeAt extends ghidra.app.script.GhidraScript {
                @Override protected void run() throws Exception { disassemble(toAddr(getScriptArgs()[0])); }
            }
            """, Ct);
        await bench.WithClientAsync(client => client.RunScriptAsync(path, [at], Ct));
    }

    /// <summary>The functions, each with its name and whose it is, what it jumps to as a stub and its body, and each run of code and item of data.</summary>
    private static Task<IReadOnlyList<string>> ProgramAsync(PlacedBench bench) => bench.WithClientAsync<IReadOnlyList<string>>(async client =>
    {
        static string Short(string address) => address.TrimStart('0');
        var told = new List<string>();
        foreach (var function in await client.ListFunctionsAsync(includeCalls: true, Ct))
        {
            var name = (await client.GetSymbolsAtAsync(function.EntryPoint, Ct)).Single(symbol => symbol.IsPrimary);
            told.Add($"function {Short(function.EntryPoint)} {name.Name} {name.Source} -> {function.ThunkTargetEntry}: "
                + string.Join(' ', function.Body.Select(range => $"{Short(range.Start)}-{Short(range.End)}")));
        }
        var last = 0x2000 + (int)new FileInfo(bench.Image).Length - 1;
        int? codeFrom = null;
        for (var at = 0x2000; at <= last + 1; at += 2)
        {
            var unit = at > last ? null : await client.DescribeAddressAsync($"0x{at:x}", Ct);
            if (unit?.CodeUnit == "instruction")
            {
                codeFrom ??= at;
                continue;
            }
            if (codeFrom is { } from)
            {
                told.Add($"code {from:x}-{at - 1:x}");
                codeFrom = null;
            }
            if (unit?.CodeUnit == "data" && (unit.CodeUnitStart ?? unit.Address) is var start && start == unit.Address)
            {
                var data = await client.GetDataAtAsync(start, Ct);
                told.Add($"data {at:x} {data.DataType} of {data.Length}");
            }
        }
        return told;
    });

    private static async Task<int> PlaysAsync(PlacedBench bench)
    {
        using var lease = await bench.Sessions.LeaseAsync(bench.ProgramId, Ct);
        var entries = await MarkupReplay.ResolvedAsync(lease.Session, await bench.Journal.ReadAsync(bench.Sha, Ct), Ct);
        return (await MarkupReplay.RunAsync(lease.Session, bench.Journal, MarkupFold.Of(entries), dryRun: true, keepJournal: true, Ct, Ct)).Plays;
    }

    private static async Task<bool> IsUnsavedAsync(PlacedBench bench)
    {
        using var lease = await bench.Sessions.LeaseAsync(bench.ProgramId, Ct);
        return lease.Session.IsDirty;
    }
}

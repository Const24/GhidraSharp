using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Tools;
using ModelContextProtocol;
using static Const24.GhidraSharp.Tests.Integration.StructBench;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// A struct made on an open program, on an image whose reader and table are written here: what set_type and the
/// decompiler make of it, what a second definition of the name meets, and what the journal keeps to make it again.
/// </summary>
[Trait("Category", "Integration")]
[Trait("Tier", "Correctness")]
public sealed class StructDefinitionIntegrationTests : IEngineGated
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private const string Reader = "0x2070";

    private static List<(object? Name, object? Kind, object? Size, object? Outcome)> Types(object reply) =>
        [.. ((IEnumerable<object>)ToolReply.Field(reply, "types")!).Select(row =>
            (ToolReply.Field(row, "name"), ToolReply.Field(row, "kind"), ToolReply.Field(row, "size"), ToolReply.Field(row, "outcome")))];

    private static async Task<List<MarkupEntry>> TypeLinesAsync(PlacedBench bench) =>
        [.. (await bench.Journal.ReadAsync(bench.Sha, Ct)).Where(line => line.Kind == "define_struct")];

    [Fact]
    public async Task A_struct_stated_by_its_fields_is_a_type_set_type_names_and_the_decompiler_reads_by_field()
    {
        await using var bench = Bench();
        await bench.OpenAsync();
        await bench.WithClientAsync(client => client.DefineFunctionAsync(Reader, ct: Ct));

        // The two ways there were to say it: a name the program does not have, and the struct written out in its place.
        await Assert.ThrowsAsync<UnknownDataTypeException>(() => SetTypeAsync(bench, TableAt, "Rec6[16]"));
        await Assert.ThrowsAsync<UnknownDataTypeException>(() => SetTypeAsync(bench, TableAt, "struct { short a; short b; short c; }[16]"));

        var made = await DefineAsync(bench, "Rec6", ThreeShorts);

        Assert.Equal((true, null), Said(made));
        Assert.Equal([("Rec6", "Structure", 6, "created")], Types(made));
        Assert.Equal([(0, "short", "a"), (2, "short", "b"), (4, "short", "c")], await MembersAsync(bench, "Rec6"));

        await SetTypeAsync(bench, TableAt, "Rec6[16]");
        var read = await bench.WithClientAsync(client => client.DecompileAtAsync(Reader, ct: Ct));

        Assert.Contains("Rec6_ARRAY_000020a0[1].b", read.CCode, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_same_layout_again_writes_nothing_and_another_is_refused_until_replace_is_asked_for()
    {
        await using var bench = Bench();
        await bench.OpenAsync();
        await DefineAsync(bench, "Rec6", ThreeShorts);
        await SetTypeAsync(bench, TableAt, "Rec6");

        var again = await DefineAsync(bench, "Rec6", [.. ThreeShorts.Reverse()]);

        Assert.Equal((true, null), Said(again));
        Assert.Equal([("Rec6", "Structure", 6, "unchanged")], Types(again));
        Assert.Single(await TypeLinesAsync(bench));

        var other = await DefineAsync(bench, "Rec6", AnIntAndAShort);

        Assert.Equal((false, "differs"), Said(other));
        var row = Assert.Single((IEnumerable<object>)ToolReply.Field(other, "types")!);
        Assert.Equal(("differs", "Structure of 6 bytes: 0 short a, 2 short b, 4 short c"), (ToolReply.Field(row, "outcome"), ToolReply.Field(row, "stood")));
        Assert.Equal([(0, "short", "a"), (2, "short", "b"), (4, "short", "c")], await MembersAsync(bench, "Rec6"));
        Assert.Single(await TypeLinesAsync(bench));

        var replaced = await DefineAsync(bench, "Rec6", AnIntAndAShort, replace: true);

        Assert.Equal((true, null), Said(replaced));
        Assert.Equal([("Rec6", "Structure", 6, "replaced")], Types(replaced));
        Assert.Equal([(0, "int", "id"), (4, "short", "c")], await MembersAsync(bench, "Rec6"));
        // The data that was of the type before is of it still, with the layout it has now.
        Assert.Equal("Rec6", await bench.WithClientAsync(async client => (await client.GetDataAtAsync(TableAt, Ct)).DataType));
        var lines = await TypeLinesAsync(bench);
        Assert.Equal(
            [(null, "Rec6"), ("Rec6: Structure of 6 bytes: 0 short a, 2 short b, 4 short c", "Rec6")],
            lines.Select(line => (line.Old, line.New)));
    }

    [Fact]
    public async Task A_wiped_store_gets_the_type_back_by_replay_before_the_set_type_line_that_names_it()
    {
        await using var bench = Bench();
        await bench.OpenAsync();
        await DefineAsync(bench, "Rec6", ThreeShorts);
        await SetTypeAsync(bench, TableAt, "Rec6[16]");

        await bench.RebuildAsync();
        await Assert.ThrowsAsync<GhidraException>(() => MembersAsync(bench, "Rec6"));

        // The dry run makes the type in its pass, so the set_type naming it is asked as the wet one asks, and takes it back.
        var dry = await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun: true, ct: Ct);
        Assert.Equal((1, 1), (Bucket(dry, "applied")["define_struct"], Bucket(dry, "applied")["set_type"]));
        Assert.Empty(Bucket(dry, "failed"));
        Assert.Equal("Nothing was written: the buckets say what writing would do.", (string)ToolReply.Field(dry, "note")!);
        await Assert.ThrowsAsync<GhidraException>(() => MembersAsync(bench, "Rec6"));

        var report = await bench.ReplayAsync();

        Assert.Equal((1, 1), (Bucket(report, "applied")["define_struct"], Bucket(report, "applied")["set_type"]));
        Assert.Empty(Bucket(report, "failed"));
        Assert.Equal([(0, "short", "a"), (2, "short", "b"), (4, "short", "c")], await MembersAsync(bench, "Rec6"));
        Assert.Equal("Rec6[16]", await bench.WithClientAsync(async client => (await client.GetDataAtAsync(TableAt, Ct)).DataType));

        var second = await bench.ReplayAsync();
        Assert.Equal((1, 1), (Bucket(second, "existing")["define_struct"], Bucket(second, "existing")["set_type"]));
        Assert.Empty(Bucket(second, "applied"));
    }

    [Fact]
    public async Task Replay_states_a_types_last_definition_and_tells_the_journals_own_past_from_a_layout_it_never_held()
    {
        await using var bench = Bench();
        await bench.OpenAsync();
        await DefineAsync(bench, "Rec6", ThreeShorts);
        await DefineAsync(bench, "Rec6", AnIntAndAShort, replace: true);

        // A rebuilt store that holds the first layout, as a project saved before the second was stated does.
        await bench.RebuildAsync();
        await bench.WithClientAsync(client => client.DefineStructAsync("Rec6", [.. ThreeShorts.Select(f => new StructField(f.Offset, f.Type, f.Name))], ct: Ct));

        var report = await bench.ReplayAsync();

        Assert.Equal(1, Bucket(report, "applied")["define_struct"]);
        Assert.Empty(Bucket(report, "conflict"));
        Assert.Equal(1, ToolReply.Field(ToolReply.Field(report, "journal")!, "superseded"));
        Assert.Equal([(0, "int", "id"), (4, "short", "c")], await MembersAsync(bench, "Rec6"));

        // And one that holds a layout no line stated: the journal never held it, so replacing it displaces something.
        await bench.WithClientAsync(client => client.DefineStructAsync("Rec6", [new StructField(0, "char[6]", "raw")], replace: true, ct: Ct));

        var kept = await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun: false, onConflict: "keep_program", ct: Ct);

        Assert.Equal(1, Bucket(kept, "conflict")["define_struct"]);
        Assert.Equal([(0, "char[6]", "raw")], await MembersAsync(bench, "Rec6"));

        var taken = await bench.ReplayAsync();

        Assert.Equal(1, Bucket(taken, "conflict")["define_struct"]);
        Assert.Equal([(0, "int", "id"), (4, "short", "c")], await MembersAsync(bench, "Rec6"));
        var displaced = Assert.Single(await bench.Journal.ReadAsync(bench.Sha, Ct), line => line.Kind == "define_struct" && line.Actor == "replay");
        Assert.Equal("Rec6: Structure of 6 bytes: 0 char[6] raw", displaced.Old);
    }

    [Fact]
    public async Task C_source_makes_every_type_it_declares_padded_as_the_program_pads_and_all_of_them_or_none()
    {
        await using var bench = Bench();
        await bench.OpenAsync();
        await DefineAsync(bench, "Rec6", ThreeShorts);

        var made = await DefineAsync(
            bench,
            cSource: "struct Pair { char tag; int value; };\nenum Mode { MODE_OFF, MODE_ON = 4 };\nstruct Holder { Rec6 first; struct Pair second; enum Mode mode; };");

        Assert.Equal((true, null), Said(made));
        // What the source declares, and not Rec6, which it only names.
        Assert.Equal(
            [("Holder", "Structure", "created"), ("Mode", "Enum", "created"), ("Pair", "Structure", "created")],
            Types(made).Select(type => (type.Name, type.Kind, type.Outcome)));
        Assert.Equal([(0, "char", "tag"), (4, "int", "value")], await MembersAsync(bench, "Pair"));
        Assert.Equal([(0, "Rec6", "first"), (8, "Pair", "second"), (16, "Mode", "mode")], await MembersAsync(bench, "Holder"));

        // One type that differs refuses the source whole: Extra is not made either.
        var differing = await DefineAsync(bench, cSource: "struct Pair { char tag; short value; };\nstruct Extra { struct Pair only; };");

        Assert.Equal((false, "differs"), Said(differing));
        await Assert.ThrowsAsync<GhidraException>(() => MembersAsync(bench, "Extra"));

        var broken = await DefineAsync(bench, cSource: "struct Broken { short a;");

        Assert.Equal((false, "parse_failed"), Said(broken));
        Assert.Empty(Types(broken));
        Assert.Equal(2, (await TypeLinesAsync(bench)).Count);

        // The source line states its types again on a rebuilt store, after the line it names a type of.
        await bench.RebuildAsync();
        var report = await bench.ReplayAsync();

        Assert.Equal(2, Bucket(report, "applied")["define_struct"]);
        Assert.Equal([(0, "Rec6", "first"), (8, "Pair", "second"), (16, "Mode", "mode")], await MembersAsync(bench, "Holder"));
    }

    // Each type's members, and the data at the table and after it.
    private static async Task<string> StandingAsync(PlacedBench bench, string[] types)
    {
        var standing = new List<string>();
        foreach (var type in types)
        {
            standing.Add($"{type}: {string.Join(", ", await MembersAsync(bench, type))}");
        }
        foreach (var at in new[] { TableAt, NextToTable, PastTable })
        {
            var data = await bench.WithClientAsync(client => client.GetDataAtAsync(at, Ct));
            standing.Add($"{at}: {data.DataType} of {data.Length}");
        }
        return string.Join("\n", standing);
    }

    // Each was taken live in the journal's order, so that order makes it again: type lines never move, and a set_type
    // line goes after the line that states its type only where it came before it.
    [Theory]
    [InlineData("held")] // a holder made before a replace of its type, a replace that keeps the type's length
    [InlineData("pointer")] // a replace naming its holder through a pointer
    [InlineData("comment")] // a replace naming its holder in a comment
    [InlineData("grown")] // data typed before a replace that grows its type, the bytes after the data taken
    [InlineData("shrunk")] // data typed after a replace that shrinks its type, and the bytes after it typed too
    [InlineData("unjournaled")] // a set_type line before any line that states its type
    [InlineData("retyped")] // a place typed before others and again after a replace grows the type the others hold
    [InlineData("named")] // a type line naming an earlier type through a pointer, before a replace of that type
    [InlineData("completed")] // a tag named through a pointer, then completed without replace, and data of it after
    [InlineData("completed_over_data")] // a tag named by a typedef set on data, then completed with replace
    public async Task A_sequence_taken_live_replays_whole_on_a_rebuilt_store_dry_and_wet_and_then_writes_nothing(string sequence)
    {
        await using var bench = Bench();
        await bench.OpenAsync();
        var types = await TakeLiveAsync(bench, sequence);
        var live = await StandingAsync(bench, types);

        await bench.RebuildAsync();
        var dry = await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun: true, ct: Ct);

        Assert.Empty(Bucket(dry, "failed"));
        Assert.Empty(Bucket(dry, "conflict"));

        var report = await bench.ReplayAsync();

        Assert.Empty(Bucket(report, "failed"));
        Assert.Empty(Bucket(report, "conflict"));
        // Nothing stood that a line replaces: what a step takes of the pass's own is no such value (D277).
        Assert.Empty(ToolReply.Rows(ToolReply.Field(dry, "rows")!));
        Assert.Empty(ToolReply.Rows(ToolReply.Field(report, "rows")!));
        Assert.Equal(Bucket(dry, "applied"), Bucket(report, "applied"));
        Assert.Equal(live, await StandingAsync(bench, types));
        Assert.Empty(Bucket(await bench.ReplayAsync(), "applied"));
    }

    // The struct stands in the way of the second lost line only until the first, by its own line's word, takes it, or in the
    // way of the first until the second does: taken for data the pass leaves, one of the two lines stayed out, counted
    // existing, and in the second journal no pass settled (D276).
    [Theory]
    [InlineData("R12 T0 [I4] [I8] IB", "20a4 int of 4, 20a8 int of 4, 20b4 int of 4", "applied set_type 2; existing define_struct 1, set_type 2; row applied set_type at 20a4: value_replaced", "Rec at 20a0")]
    [InlineData("R8 T0 [I8] [I4] R12", "20a4 int of 4, 20a8 int of 4", "applied set_type 2; existing define_struct 1, set_type 1; row applied set_type at 20a8: value_replaced", "Rec at 20a0")]
    // The line that had taken the struct is superseded since, by a short on its own first bytes.
    [InlineData("R12 T0 [209c=int[2]] [20a8=int] 209c=short", "20a8 int of 4", "applied set_type 1; existing define_struct 1, set_type 2; row applied set_type at 20a8: value_replaced", "Rec at 20a0")]
    // Stated again since and shorter, the struct is no more in the way than it was.
    [InlineData("R12 T0 [209c=int[2]] [I4] 209c=short R8", "20a4 int of 4", "applied set_type 1; existing define_struct 1, set_type 2; row applied set_type at 20a4: value_replaced", "Rec at 20a0")]
    public async Task Lines_lost_together_come_back_in_one_pass_where_one_of_them_takes_what_stands_in_the_others_way(string sequence, string stands, string pass, string replaced)
    {
        await using var bench = Bench();

        var replayed = await LostLineReplay.TakeAsync(bench, sequence);

        Assert.Equal((pass, pass), (ToolReply.Replayed(replayed.Dry), ToolReply.Replayed(replayed.Wet)));
        Assert.Equal(replaced, ((ReplayRow)Assert.Single(ToolReply.Rows(ToolReply.Field(replayed.Wet, "rows")!))).Current);
        Assert.Equal(stands, string.Join(", ", replayed.After.Where(place => place.Value != "nothing").Select(place => $"{place.Key} {place.Value}")));
        Assert.Empty(Bucket(replayed.SecondDry, "applied"));
    }

    // No line is lost here but with the project, and the one line typed before the replay puts every other behind it. What
    // analysis lays at each import stands in their way only until the struct takes it, as it did live; taken for data the pass
    // leaves, the last line stayed out of the first pass (D276).
    [Fact]
    public async Task A_project_imported_again_and_typed_on_before_the_replay_comes_back_whole_in_one_pass()
    {
        string[] typed = [TableAt, "0x20a4", NextToTable];
        await using var bench = Bench();
        await bench.OpenAsync();
        // By the client alone, as analysis lays data: no line of the journal is the pointers'.
        async Task AnalyzedAsync()
        {
            foreach (var at in typed)
            {
                await bench.WithClientAsync(client => client.ApplyDataTypeAsync(at, "pointer", Ct));
            }
        }
        await AnalyzedAsync();
        await DefineAsync(bench, "Rec", [new(0, "int", "a"), new(4, "int", "b"), new(8, "int", "c")]);
        await SetTypeAsync(bench, TableAt, "Rec");
        await SetTypeAsync(bench, TableAt, "int");
        await SetTypeAsync(bench, "0x20a4", "int[2]");
        await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
        await bench.RebuildAsync();
        await AnalyzedAsync();
        await SetTypeAsync(bench, "0x20c0", "int");

        var dry = await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun: true, ct: Ct);
        var wet = await bench.ReplayAsync();

        const string Whole = "applied define_struct 1, set_type 3; existing set_type 1; row applied set_type at 20a0: value_replaced";
        Assert.Equal((Whole, Whole), (ToolReply.Replayed(dry), ToolReply.Replayed(wet)));
        Assert.Equal("pointer, pointer at 20a4, pointer at 20a8", ((ReplayRow)Assert.Single(ToolReply.Rows(ToolReply.Field(wet, "rows")!))).Current);
        Assert.Equal(["int of 4", "int[2] of 8"], await bench.WithClientAsync(async client =>
        {
            var standing = new List<string>();
            foreach (var at in typed[..2])
            {
                var data = await client.GetDataAtAsync(at, Ct);
                standing.Add($"{data.DataType} of {data.Length}");
            }
            return standing;
        }));
        Assert.Equal("existing define_struct 1, set_type 4", ToolReply.Replayed(await bench.ReplayAsync()));
    }

    // The replay among the calls leaves the lost line, as Rec has grown over an int since, and Rec then shrinks again: the line's
    // bytes are bare, so the next pass lays it, and the one after it finds nothing to do. Nothing says that a program lacks a line
    // whose place is free (D276).
    [Theory]
    [InlineData("R8 [T0] R12 I8 replay R8", "applied set_type 1; existing define_struct 1, set_type 1", "20a0 Rec of 8, 20a8 int of 4")]
    [InlineData("R4 I4 IB TC [T0] R12 replay R4", "applied set_type 1; existing define_struct 1, set_type 3", "20a0 Rec of 4, 20a4 int of 4, 20ac Rec of 4, 20b4 int of 4")]
    [InlineData("R8 TD [Y0] R12 I8 replay R8", "applied set_type 1; existing define_struct 2, set_type 1", "20a0 RecT of 8, 20a8 int of 4")] // Rec through a typedef of it
    public async Task A_line_a_pass_left_is_laid_by_a_later_one_once_nothing_stands_in_its_bytes(string sequence, string pass, string stands)
    {
        await using var bench = Bench();

        var replayed = await LostLineReplay.TakeAsync(bench, sequence);

        Assert.Equal((pass, pass), (ToolReply.Replayed(replayed.Dry), ToolReply.Replayed(replayed.Wet)));
        Assert.Equal(stands, string.Join(", ", replayed.After.Where(place => place.Value != "nothing").Select(place => $"{place.Key} {place.Value}")));
        Assert.Empty(Bucket(replayed.SecondDry, "applied"));
    }

    // The line behind would take the int the first grew over, and is left itself for the int laid since, so the first is judged
    // alone in a second play and left too (D276).
    [Fact]
    public async Task A_line_a_pass_left_is_left_by_the_next_with_nothing_written()
    {
        await using var bench = Bench();

        var replayed = await LostLineReplay.TakeAsync(bench, "R4 Q4 I4 [T0] [W] I8 R8 Q8");

        const string Settled = "existing define_struct 2, set_type 4";
        Assert.Equal((Settled, Settled, Settled), (ToolReply.Replayed(replayed.Dry), ToolReply.Replayed(replayed.Wet), ToolReply.Replayed(replayed.SecondDry)));
        Assert.Equal(replayed.Before, replayed.After);
    }

    // Rec holds Own by value, and a project imported again has no Own until the pass makes it, so nothing says then how long
    // the grown Rec is that the lost line lays after it: the engine is asked at the line's turn, dry as wet, and what the later
    // line laid stays (D276).
    [Fact]
    public async Task A_lost_line_of_a_type_the_program_cannot_size_yet_is_asked_at_its_turn_and_takes_no_later_lines_data()
    {
        await using var bench = Bench();
        await bench.OpenAsync();
        await DefineAsync(bench, "Own", [new(0, "int", "x")]);
        await DefineAsync(bench, "Rec", [new(0, "Own", "a"), new(4, "int", "b")]);
        await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
        await SetTypeAsync(bench, TableAt, "Rec");
        await bench.Sessions.CloseAsync(bench.ProgramId, force: true, Ct);
        await bench.OpenAsync();
        await DefineAsync(bench, "Rec", [new(0, "Own", "a"), new(4, "int", "b"), new(8, "int", "c")], replace: true);
        await SetTypeAsync(bench, NextToTable, "int");
        await bench.RebuildAsync();

        var dry = await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun: true, ct: Ct);
        var wet = await bench.ReplayAsync();

        const string Said = "applied define_struct 2, set_type 1; existing set_type 1";
        Assert.Equal((Said, Said), (ToolReply.Replayed(dry), ToolReply.Replayed(wet)));
        Assert.Equal("0x20a0: undefined of 1\n0x20a8: int of 4\n0x20b0: undefined of 1", await StandingAsync(bench, []));
        Assert.Equal("existing define_struct 2, set_type 2", ToolReply.Replayed(await bench.ReplayAsync()));
    }

    // Two sessions lost one after the other: the pass makes the struct that holds Rec ahead of the line that makes Rec longer,
    // which Ghidra then refuses, in a dry run as in a wet one, since both make the struct. One with a pointer to Rec stops
    // nothing (D281).
    [Theory]
    [InlineData(null, true)] // Outer by its fields
    [InlineData("struct Outer { Rec r; int e; };", true)]
    [InlineData("typedef struct { Rec r[2]; } Outer;", true)]
    [InlineData("struct Outer { Rec *r; int e; };", false)]
    public async Task A_type_line_behind_a_struct_the_pass_makes_to_hold_its_type_is_refused_dry_as_wet(string? source, bool refused)
    {
        await using var bench = Bench();
        await bench.OpenAsync();
        async Task LoseAsync()
        {
            await bench.Sessions.CloseAsync(bench.ProgramId, force: true, Ct);
            await bench.OpenAsync();
        }
        await DefineAsync(bench, "Rec", [new(0, "int", "a")]);
        await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
        await DefineAsync(bench, "Rec", [new(0, "int", "a"), new(4, "int", "b")], replace: true);
        await LoseAsync();
        await SetTypeAsync(bench, TableAt, "int");
        await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
        await (source is null ? DefineAsync(bench, "Outer", [new(0, "Rec", "r"), new(4, "int", "e")]) : DefineAsync(bench, cSource: source));
        await LoseAsync();

        var dry = await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun: true, ct: Ct);
        var wet = await bench.ReplayAsync();

        var said = refused
            ? "applied define_struct 1; existing set_type 1; failed define_struct 1; row failed define_struct at : holder_not_stated"
            : "applied define_struct 2; existing set_type 1; row applied define_struct at : value_replaced";
        Assert.Equal((said, said), (ToolReply.Replayed(dry), ToolReply.Replayed(wet)));
    }

    // As above, and a layout no line explains stands on the project imported again: the first line of Rec replaces it, the last,
    // which tells it, is refused, and the refusal's row names it (D277).
    [Fact]
    public async Task A_refused_type_line_names_the_layout_a_line_ahead_of_it_replaced()
    {
        await using var bench = Bench();
        await bench.OpenAsync();
        await DefineAsync(bench, "Rec", [new(0, "int", "a")]);
        await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
        await DefineAsync(bench, "Rec", [new(0, "int", "a"), new(4, "int", "b")], replace: true);
        await bench.Sessions.CloseAsync(bench.ProgramId, force: true, Ct);
        await bench.OpenAsync();
        await DefineAsync(bench, "Outer", [new(0, "Rec", "r"), new(4, "int", "e")]);
        await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
        await bench.RebuildAsync();
        await bench.WithClientAsync(client => client.DefineTypesFromSourceAsync("struct Rec { char q; };", replace: false, checkOnly: false, [], Ct));

        var dry = await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun: true, ct: Ct);
        var wet = await bench.ReplayAsync();

        const string Refused = "applied define_struct 1; failed define_struct 1; row failed define_struct at : holder_not_stated";
        Assert.Equal((Refused, Refused), (ToolReply.Replayed(dry), ToolReply.Replayed(wet)));
        Assert.All([dry, wet], report => Assert.Equal(
            "Rec: Structure of 1 bytes: 0 char q", ((ReplayRow)Assert.Single(ToolReply.Rows(ToolReply.Field(report, "rows")!))).Current));
    }

    // The struct refused its shorter length keeps the longer, so the array laid of it since would reach an earlier line's int:
    // taken for the shorter, the pass laid the array over the int it had just brought back (D276).
    [Fact]
    public async Task A_refused_type_line_changes_no_length_the_lines_behind_it_are_laid_at()
    {
        await using var bench = Bench();

        var replayed = await LostLineReplay.TakeAsync(bench, "R4 R12 [IB] [R8] [A0] [R12] 20c0=int [H] Q4");

        Assert.Equal((ToolReply.Replayed(replayed.Wet), "int of 4"), (ToolReply.Replayed(replayed.Dry), replayed.After["20b4"]));
        Assert.Empty(Bucket(replayed.SecondDry, "applied"));
    }

    // One address under two bases is two places of the image. The line of the first base was superseded by the int taken since
    // at an address inside its bytes, and the report said nothing of it (D276).
    [Fact]
    public async Task A_line_written_under_another_base_keeps_its_row_beside_a_line_at_an_address_inside_its_bytes()
    {
        await using var bench = Bench();
        await bench.OpenAsync();
        await DefineAsync(bench, "Rec", [new(0, "int", "a"), new(4, "int", "b")]);
        await SetTypeAsync(bench, TableAt, "Rec");
        await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
        await bench.RebuildAsync();
        // The first import's line made to give another base, as of an image placed elsewhere then.
        var file = bench.Journal.PathFor(bench.Sha);
        var lines = await File.ReadAllLinesAsync(file, Ct);
        var import = Array.FindIndex(lines, line => line.Contains("\"kind\":\"import\"", StringComparison.Ordinal));
        lines[import] = lines[import].Replace("\"base\":\"2000\"", "\"base\":\"1000\"", StringComparison.Ordinal);
        Assert.Contains("\"base\":\"1000\"", lines[import], StringComparison.Ordinal);
        await File.WriteAllLinesAsync(file, lines, Ct);
        await SetTypeAsync(bench, "0x20a4", "int");

        var dry = await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun: true, ct: Ct);
        var wet = await bench.ReplayAsync();

        const string Said = "applied define_struct 1; existing set_type 1; failed set_type 1; row failed set_type at 20a0: other_base";
        Assert.Equal((Said, Said), (ToolReply.Replayed(dry), ToolReply.Replayed(wet)));
    }

    private static string Standing(Dictionary<string, string> places) =>
        string.Join(", ", places.Where(place => place.Value != "nothing").Select(place => $"{place.Key} {place.Value}"));

    // A lost line lays data of a type that reaches Rec, and Rec, or the struct the typedef names, has another length or alignment
    // since. Each was wrong where the length or the holder was worked out in the client, from a check of the line or the words of
    // C source: at the first an int typed since went with no row, and at others a line said applied dry was refused wet (D276).
    [Theory]
    // By value, by its fields: two sessions lost, one with a project built again, and that with every later line saved.
    [InlineData("R8 save Hold{0=Rec} 20a0=Hold loss R12 loss I8", "applied define_struct 2; existing set_type 2; row applied define_struct at : value_replaced", "20a8 int of 4")]
    [InlineData("R8 Hold{0=Rec} 20a0=Hold save import R12 loss I8", "applied define_struct 2; existing set_type 2", "20a8 int of 4")]
    [InlineData("R8 save Hold{0=Rec} 20a0=Hold loss R12 save import I8", "applied define_struct 2; existing set_type 2", "20a8 int of 4")]
    // By value in C source, in a union, and as an array.
    [InlineData("R8 save struct~Hold{struct~Rec~r;int~y;}; 20a0=Hold loss R12 loss 20ac=int", "applied define_struct 2; existing set_type 2; row applied define_struct at : value_replaced", "20ac int of 4")]
    [InlineData("R8 save union~U{struct~Rec~r;int~y;}; 20a0=U loss R12 loss I8", "applied define_struct 2; existing set_type 2; row applied define_struct at : value_replaced", "20a8 int of 4")]
    [InlineData("R8 save Hold{0=Rec[2]} 20a0=Hold loss R12 loss 20b0=int", "applied define_struct 2; existing set_type 2; row applied define_struct at : value_replaced", "20b0 int of 4")]
    // A typedef with a body, its tag stated again alone.
    [InlineData("typedef~struct~Tag{int~a;int~b;}Name; save 20a0=Name loss struct~Tag{int~a;int~b;int~c;}; I8", "existing define_struct 2, set_type 2", "20a8 int of 4")]
    // A line Ghidra refuses for the struct the pass made ahead of it: a change of alignment alone, a comment for the blank, a
    // typedef of an array, and the typedef with a body as a member.
    [InlineData("struct~Rec{int~a;int~b;}; save struct~Rec{short~a;short~b;short~c;short~d;}; loss struct~Hold{struct~Rec~r;int~y;}; loss", "applied define_struct 1; failed define_struct 1; row failed define_struct at : holder_not_stated", "")]
    [InlineData("R8 save R12 loss struct~Hold{struct~Rec/*x*/r;}; loss", "applied define_struct 1; failed define_struct 1; row failed define_struct at : holder_not_stated", "")]
    [InlineData("R8 typedef~struct~Rec~Pair[2]; save R12 loss struct~Hold{Pair~p;}; loss", "applied define_struct 1; existing define_struct 1; failed define_struct 1; row failed define_struct at : holder_not_stated", "")]
    [InlineData("typedef~struct~Tag{int~a;int~b;}Name; save struct~Tag{int~a;int~b;int~c;}; loss struct~Hold{Name~n;}; loss", "applied define_struct 1; existing define_struct 1; failed define_struct 1; row failed define_struct at : holder_not_stated", "")]
    // The parameter of a function pointer is no member, so Rec grows and the layout it had is told.
    [InlineData("R8 save T0 loss R12 loss struct~Hold{void~(*f)(struct~Rec~r,int~n);}; loss I8", "applied define_struct 2; existing set_type 2; row applied define_struct at : value_replaced", "20a8 int of 4")]
    [InlineData("R8 save R12 loss struct~Hold{void~(*f)(struct~Rec~r,int~n);}; loss", "applied define_struct 2; row applied define_struct at : value_replaced", "")]
    // The other way round: the lost data comes back longer than its line knew it, as what it is made of has grown since, and the
    // line lost behind it would take it. By value, in a union, through a typedef, as an array and in C source.
    [InlineData("R8 save Hold{0=Rec} 20a0=Hold I8 loss R12", "applied define_struct 1, set_type 1; existing define_struct 1, set_type 1", "20a0 Hold of 12")]
    [InlineData("R8 save union~U{struct~Rec~r;int~y;}; 20a0=U I8 loss R12", "applied define_struct 1, set_type 1; existing define_struct 1, set_type 1", "20a0 U of 12")]
    [InlineData("R8 save typedef~struct~Rec~RecT; 20a0=RecT I8 loss R12", "applied define_struct 1, set_type 1; existing define_struct 1, set_type 1", "20a0 RecT of 12")]
    [InlineData("R8 save 20a0=Rec[2] 20b0=int loss R12", "applied set_type 1; existing define_struct 1, set_type 1", "20a0 Rec[2] of 24")]
    [InlineData("R8 save struct~Hold{struct~Rec~r;int~y;}; 20a0=Hold 20ac=int loss R12", "applied define_struct 1, set_type 1; existing define_struct 1, set_type 1", "20a0 Hold of 16")]
    // A typedef in a comment, and one the last line of its name states: the type is shorter than the int is far, so it is laid.
    [InlineData("R8 /*typedef~struct~Rec~Small;*/struct~Small{short~a;}; save 20a0=Small loss R12 20a4=int", "applied set_type 1; existing define_struct 2, set_type 1", "20a0 Small of 2, 20a4 int of 4")]
    [InlineData("R8 Q4 typedef~struct~Rec~A; typedef~struct~Two~A; save 20a0=A loss R12 I8", "applied set_type 1; existing define_struct 3, set_type 1", "20a0 A of 4, 20a8 int of 4")]
    public async Task A_type_reached_through_another_takes_no_later_lines_data(string sequence, string pass, string stands)
    {
        await using var bench = Bench();

        var replayed = await LostLineReplay.TakeAsync(bench, sequence);

        Assert.True(!replayed.Broken().Any(), $"{string.Join("; ", replayed.Broken())}{Environment.NewLine}{replayed}");
        Assert.Equal((pass, pass), (ToolReply.Replayed(replayed.Dry), ToolReply.Replayed(replayed.Wet)));
        Assert.Equal(stands, Standing(replayed.After));
    }

    // The lost line of C source stated two structs, and the next session stated one of them again without it: that one stays as
    // it was stated last, and the other comes back (D276).
    [Fact]
    public async Task A_lost_line_of_two_types_leaves_the_one_a_later_line_states_again()
    {
        await using var bench = Bench();

        var replayed = await LostLineReplay.TakeAsync(
            bench,
            "struct~A{int~x;};struct~B{int~y;}; 20a0=A 20b0=B save struct~A{int~x;int~z;};struct~B{int~y;int~w;}; loss struct~A{short~q;};");

        const string Said = "applied define_struct 1; existing define_struct 1, set_type 2; row applied define_struct at : value_replaced";
        Assert.Equal((Said, Said), (ToolReply.Replayed(replayed.Dry), ToolReply.Replayed(replayed.Wet)));
        Assert.Equal("B: Structure of 4 bytes: 0 int y", ((ReplayRow)Assert.Single(ToolReply.Rows(ToolReply.Field(replayed.Wet, "rows")!))).Current);
        Assert.Equal("20a0 A of 2, 20b0 B of 8", Standing(replayed.After));
        Assert.Empty(Bucket(replayed.SecondDry, "applied"));
    }

    // The int was typed by a session that never saw the lost struct data, and saved: it is the later word on its bytes. Laid over
    // it with a row to say so, the struct would break no other rule of a replay (D276).
    [Fact]
    public async Task What_a_later_session_laid_stays_where_a_lost_line_would_take_it()
    {
        await using var bench = Bench();

        var replayed = await LostLineReplay.TakeAsync(bench, "R8 save T0 loss R12 I8");

        const string Left = "existing define_struct 1, set_type 2";
        Assert.Equal((Left, Left, Left), (ToolReply.Replayed(replayed.Dry), ToolReply.Replayed(replayed.Wet), ToolReply.Replayed(replayed.SecondDry)));
        Assert.Equal("20a8 int of 4", Standing(replayed.After));
        Assert.Equal(
            [Array.FindIndex([.. await bench.Journal.ReadAsync(bench.Sha, Ct)], line => line.Kind == MarkupEntry.SetTypeKind)],
            (await bench.Journal.ReadAsync(bench.Sha, Ct)).Single(line => line.Kind == MarkupEntry.ReplayKind).DetailLines("left"));
    }

    // The replay among the calls left the struct for the int. What a session then does with those bytes it does without the
    // struct, so the next pass asks again behind it: left for a short typed over the int, and laid where the int was cleared. Read
    // as brought back, the struct stood ahead of the later line, and every pass wrote both again (D276).
    [Theory]
    [InlineData("S8", "existing define_struct 1, set_type 3", "20a8 short of 2")]
    [InlineData("X8", "applied set_type 1; existing define_struct 1, set_type 2", "20a0 Rec of 12")]
    [InlineData("C8", "applied set_type 1; existing define_struct 1, set_type 2", "20a0 Rec of 12")]
    public async Task A_line_a_completed_replay_left_is_asked_again_behind_what_was_taken_since(string since, string pass, string stands)
    {
        await using var bench = Bench();

        var replayed = await LostLineReplay.TakeAsync(bench, $"R8 save T0 loss R12 I8 replay {since}");

        Assert.Equal((pass, pass), (ToolReply.Replayed(replayed.Dry), ToolReply.Replayed(replayed.Wet)));
        Assert.Equal(stands, Standing(replayed.After));
        Assert.Equal("existing define_struct 1, set_type 3", ToolReply.Replayed(replayed.SecondDry));
        Assert.Equal(ToolReply.Replayed(replayed.SecondDry), ToolReply.Replayed(await bench.ReplayAsync()));
    }

    // What each of these leaves was taken by a step whose own line does not name it: a line held, or one that waits for the line that
    // makes its type, or one behind a line that was refused or kept back, laid again at a length its type did not have when the line
    // was taken. The question was asked of a lost line alone, and of none that had come behind another since (D276).
    [Theory]
    // A line no pass can land, code or a type a script had made, broke the run of lines the program holds; the pass began at the
    // first and was refused Rec's first length, as Hold holds it since, and laid the data ahead of Hold at the last.
    [InlineData("R4 T0 I4 2020=int R8 Hold{0=Rec} save import", "keep_program", "applied define_struct 2, set_type 2; conflict set_type 1; row conflict set_type at 2020: instruction_in_range", "20a0 Rec of 4, 20a4 int of 4")]
    [InlineData("R8 T0 I8 !struct~Ghost{int~g;}; 20c0=Ghost R12 Hold{0=Rec} save import", "keep_journal", "applied define_struct 2, set_type 2; failed set_type 1; row failed set_type at 20c0: unresolved_type", "20a0 Rec of 8, 20a8 int of 4")]
    [InlineData("R8 T0 I8 save !struct~Ghost{int~g;}; 20c0=Ghost R12 Hold{0=Rec} loss", "keep_journal", "applied define_struct 2; existing set_type 2; failed set_type 1; row failed set_type at 20c0: unresolved_type; row applied define_struct at : value_replaced", "20a0 Rec of 8, 20a8 int of 4")]
    [InlineData("!struct~Ghost{int~g;}; 20c0=Ghost R8 T0 I8 R12 union~U{struct~Rec~r;int~y;}; save import", "keep_journal", "applied define_struct 2, set_type 2; failed set_type 1; row failed set_type at 20c0: unresolved_type", "20a0 Rec of 8, 20a8 int of 4")]
    // A value no line explains stands at a held line's place, in the first pass already.
    [InlineData("20c0=int save IB loss R8 T0 I8 R12 Hold{0=Rec} save !20c0=short", "keep_journal", "applied define_struct 2, set_type 1; existing set_type 2; conflict set_type 1; row conflict set_type at 20c0: value_differs", "20a0 Rec of 8, 20a8 int of 4, 20b4 int of 4, 20c0 int of 4")]
    [InlineData("20c0=int save IB loss R8 T0 I8 R12 Hold{0=Rec} save !20c0=short", "keep_program", "applied define_struct 2, set_type 1; existing set_type 2; conflict set_type 1; row conflict set_type at 20c0: value_differs", "20a0 Rec of 8, 20a8 int of 4, 20b4 int of 4, 20c0 short of 2")]
    // A pass among the calls kept the program's value in the lost line's place, which counted as held from then on.
    [InlineData("R8 save T0 loss !20a4=short kept 20b0=Rec 20b8=int R12 Hold{0=Rec}", "keep_journal", "existing define_struct 2, set_type 2; conflict set_type 1; row conflict set_type at 20a0: data_in_range", "20a0 Rec of 12, 20b0 Rec of 8, 20b8 int of 4")]
    // The layout of Rec that no line explains is kept, and longer than the data around it was laid by.
    [InlineData("IB loss R8 T0 I8 save !struct~Rec{float~a;float~b;float~c;};", "keep_program", "applied set_type 1; existing set_type 2; conflict define_struct 1; row conflict define_struct at : value_differs", "20a0 Rec of 8, 20a8 int of 4, 20b4 int of 4")]
    [InlineData("IB loss R8 T0 I8 R12 save !struct~Rec{float~a;float~b;float~c;};", "keep_program", "applied set_type 1; existing set_type 2; conflict define_struct 1; row conflict define_struct at : value_differs", "20a0 Rec of 8, 20a8 int of 4, 20b4 int of 4")]
    // The same layout under the data an earlier line laid, and a lost line behind it: no line states Rec since that one, and Rec is
    // longer all the same.
    [InlineData("R8 T0 save I8 loss !struct~Rec{float~a;float~b;float~c;};", "keep_program", "existing set_type 2; conflict define_struct 1; row conflict define_struct at : value_differs", "20a0 Rec of 12")]
    // A line of a type made by no line waits for the first that states the type, a lost one, and so stands behind the line typed since.
    [InlineData("IB loss !struct~Ghost{int~g;}; 20a0=Ghost I4 save struct~Ghost{int~g;int~h;}; loss", "keep_journal", "applied set_type 1; existing set_type 2; conflict define_struct 1; row conflict define_struct at : value_differs", "20a0 Ghost of 4, 20a4 int of 4, 20b4 int of 4")]
    [InlineData("!struct~Rec{int~a;int~b;}; T0 save Rec{0=int,4=int,8=int} loss I8", "keep_journal", "existing set_type 2; conflict define_struct 1; row conflict define_struct at : value_differs", "20a0 Rec of 8, 20a8 int of 4")]
    [InlineData("!struct~Rec{int~a;int~b;}; 20c0=int T0 save Rec{0=int,4=int,8=int} loss I8 save import", "keep_journal", "applied define_struct 1, set_type 2; existing set_type 1", "20a8 int of 4, 20c0 int of 4")]
    public async Task No_step_takes_what_its_own_line_does_not_name_whatever_brought_it_to_its_turn(string sequence, string onConflict, string pass, string stands)
    {
        await using var bench = Bench();

        var replayed = await LostLineReplay.TakeAsync(bench, sequence, onConflict: onConflict);

        Assert.True(!replayed.Broken().Any(), $"{string.Join("; ", replayed.Broken())}{Environment.NewLine}{replayed}");
        Assert.Equal((pass, pass), (ToolReply.Replayed(replayed.Dry), ToolReply.Replayed(replayed.Wet)));
        Assert.Equal(stands, Standing(replayed.After));
    }

    // The int was left for the data ahead of it, which a type line behind it then makes two bytes long, or which a step behind it
    // takes with no word of it in its line: its bytes were bare when the pass ended, and the next pass laid it (D276).
    [Theory]
    [InlineData("R4 typedef~struct~Rec~Name; 20a0=Name save I4 typedef~short~Name; loss R8", "applied define_struct 1, set_type 1; existing define_struct 1, set_type 1; row applied define_struct at : value_replaced", "20a0 Name of 2, 20a4 int of 4")]
    [InlineData("typedef~struct~Tag{int~a;}Name; 20a0=Name save I4 typedef~short~Name; loss struct~Tag{int~a;int~b;};", "applied define_struct 1, set_type 1; existing define_struct 1, set_type 1; row applied define_struct at : value_replaced", "20a0 Name of 2, 20a4 int of 4")]
    [InlineData("R4 typedef~struct~Rec~Pair[2]; 20a0=Pair save I8 typedef~short~Pair; loss R8", "applied define_struct 1, set_type 1; existing define_struct 1, set_type 1; row applied define_struct at : value_replaced", "20a0 Pair of 2, 20a8 int of 4")]
    [InlineData("R8 Q8 20a8=Two save T0 !struct~Ghost{int~g;}; 20a8=Ghost 20ac=int loss R12", "applied set_type 2; existing define_struct 2, set_type 1; failed set_type 1; row failed set_type at 20a8: unresolved_type; row applied set_type at 20ac: value_replaced", "20a0 Rec of 12, 20ac int of 4")]
    public async Task A_line_is_not_left_for_data_that_goes_in_the_same_pass(string sequence, string pass, string stands)
    {
        await using var bench = Bench();

        var replayed = await LostLineReplay.TakeAsync(bench, sequence);

        Assert.True(!replayed.Broken().Any(), $"{string.Join("; ", replayed.Broken())}{Environment.NewLine}{replayed}");
        Assert.Equal((pass, pass), (ToolReply.Replayed(replayed.Dry), ToolReply.Replayed(replayed.Wet)));
        Assert.Equal(stands, Standing(replayed.After));
    }

    // A later line of each journal took the short at 20aa, or the data at 20a8, by its own word, and that line is no step any more:
    // superseded, or named in left with its own data taken. The value came back where no line said so, at the second pass (D276).
    [Theory]
    [InlineData("R12 20aa=short 20a8=Rec 20a0=Rec 20ac=int R4 save import I4", "keep_journal", "20a4 int of 4, 20ac int of 4")]
    [InlineData("R12 20aa=short 20a8=Rec 20a0=Rec 20ac=int save import I4", "keep_journal", "20a4 int of 4, 20ac int of 4")]
    [InlineData("R4 20aa=short 20a4=int[2] N0 S8 save import 20a0=int", "keep_journal", "20a0 int of 4, 20a8 short of 2")]
    [InlineData("R4 save 20aa=short 20a4=int[2] N0 S8 loss 20a0=int", "keep_journal", "20a0 int of 4, 20a8 short of 2")]
    [InlineData("R4 save 20aa=short 20a4=int[2] N0 S8 loss 20a0=int", "keep_program", "20a0 int of 4, 20a8 short of 2")]
    // A save held the short, so the program does, and nothing takes it with the lines that had superseded.
    [InlineData("R4 20aa=short 20b0=int save 20a4=int[2] N0 S8 loss 20a0=int", "keep_journal", "20a0 int of 4, 20a8 short of 2, 20aa short of 2, 20b0 int of 4")]
    [InlineData("R12 20a8=Rec 20aa=short 20a8=Rec save 20a0=Rec 20ac=int struct~Rec{int~a;};struct~Hold{struct~Rec~r;}; save import I4", "keep_journal", "20a4 int of 4, 20ac int of 4")]
    // The line that took it is laid and loses its data to one that does not name it, with the line that did refused between them.
    [InlineData("R8 Q8 20aa=short 20a8=Two save T0 !struct~Ghost{int~g;}; 20a8=Ghost 20ac=int loss R12", "keep_journal", "20a0 Rec of 12, 20ac int of 4")]
    // And past the bytes its own line had, which grew since: nothing supersedes it.
    [InlineData("R4 save 20aa=short 20a8=Rec !struct~Ghost{int~g;}; 20a8=Ghost R12 20b0=int loss", "keep_journal", "20b0 int of 4")]
    // A value no line explains stands in its bytes since the pass that named it: it is no word on them any more.
    [InlineData("R4 save I4 !struct~Ghost{int~g;}; 20a4=Ghost loss !20a4=float kept", "keep_journal", "20a4 float of 4")]
    [InlineData("R4 save I4 !struct~Ghost{int~g;}; 20a4=Ghost loss !20a4=float kept", "keep_program", "20a4 float of 4")]
    [InlineData("R8 I8 save T0 !struct~Ghost{int~g;}; 20a0=Ghost loss R12 replay X8 !20a4=float", "keep_journal", "20a4 float of 4")]
    [InlineData("R8 I8 save T0 !struct~Ghost{int~g;}; 20a0=Ghost loss R12 replay X8 !20a4=float", "keep_program", "20a4 float of 4")]
    // Two lines kept back at one place: the later one alone speaks for it from then on, and its row alone tells the value.
    [InlineData("R4 I8 S8 save !20a8=float", "keep_program", "20a8 float of 4", "short")]
    // Superseded before any pass: it came back at the first.
    [InlineData("R4 20aa=short 20a4=int[2] save import 20a4=int", "keep_journal", "20a4 int of 4")]
    // Beside them, journals that were quiet: nothing taken twice over, no line lost, and none taken since the import.
    [InlineData("R4 20a4=int[2] N0 S8 save import 20a0=int", "keep_journal", "20a0 int of 4, 20a8 short of 2")]
    [InlineData("R4 20aa=short 20a4=int[2] N0 S8", "keep_journal", "20a0 int[2] of 8, 20a8 short of 2")]
    [InlineData("R4 20aa=short 20a4=int[2] N0 S8 save import", "keep_journal", "20a0 int[2] of 8, 20a8 short of 2")]
    public async Task What_the_journal_overwrote_comes_back_at_no_pass_whatever_became_of_the_line_that_took_it(string sequence, string onConflict, string stands, string? speaks = null)
    {
        await using var bench = Bench();

        var replayed = await LostLineReplay.TakeAsync(bench, sequence, onConflict: onConflict);
        List<string> after = [Standing(replayed.After)];
        List<object> later = [replayed.SecondDry];
        foreach (var dryRun in new[] { false, true, false })
        {
            later.Add(await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun, onConflict, ct: Ct));
            after.Add(Standing(await LostLineReplay.StandingAsync(bench)));
        }

        Assert.Equal([stands, stands, stands, stands], after);
        Assert.True(!replayed.Broken().Any(), $"{string.Join("; ", replayed.Broken())}{Environment.NewLine}{replayed}");
        Assert.All(later, pass => Assert.Empty((IReadOnlyDictionary<string, int>)ToolReply.Field(pass, "applied")!));
        Assert.Equal(ToolReply.Replayed(later[0]), Assert.Single(later.Select(ToolReply.Replayed).Distinct()));
        if (speaks is not null)
        {
            Assert.All(later, pass => Assert.Equal(speaks, ((ReplayRow)Assert.Single(ToolReply.Rows(ToolReply.Field(pass, "rows")!))).Wanted));
        }
        Assert.All([later[1], later[3]], pass => Assert.StartsWith("Nothing was written: the pass ended with the program as it was.", (string)ToolReply.Field(pass, "note")!, StringComparison.Ordinal));
    }

    // The lost source states Hold around Rec, and Rec is stated again since: the first pass lays Hold around that one. A pass that
    // comes to the line again, as a value changed by no line stands ahead of it, called the layout it had laid itself foreign (D276).
    [Theory]
    [InlineData("R8 Hold{0=int} save !struct~Ghost{int~g;}; 20c0=Ghost struct~Rec{int~a;int~b;int~c;};struct~Hold{struct~Rec~r;int~y;}; loss R4", "keep_journal", "applied define_struct 1; existing define_struct 1; failed set_type 1; row failed set_type at 20c0: unresolved_type; row applied define_struct at : value_replaced")]
    [InlineData("R8 Hold{0=int} 20c0=int save struct~Rec{int~a;int~b;int~c;};struct~Hold{struct~Rec~r;int~y;}; loss R4 save replay !20c0=short", "keep_journal", "applied define_struct 2; conflict set_type 1; row conflict set_type at 20c0: value_differs")]
    [InlineData("R8 Hold{0=int} 20c0=int save struct~Rec{int~a;int~b;int~c;};struct~Hold{struct~Rec~r;int~y;}; loss R4 save replay !20c0=short", "keep_program", "existing define_struct 2; conflict set_type 1; row conflict set_type at 20c0: value_differs")]
    public async Task A_layout_a_pass_laid_is_the_journals_own_to_the_next(string sequence, string onConflict, string pass)
    {
        await using var bench = Bench();

        var replayed = await LostLineReplay.TakeAsync(bench, sequence, onConflict: onConflict);

        Assert.True(!replayed.Broken().Any(), $"{string.Join("; ", replayed.Broken())}{Environment.NewLine}{replayed}");
        Assert.Equal((pass, pass), (ToolReply.Replayed(replayed.Dry), ToolReply.Replayed(replayed.Wet)));
        Assert.Equal([(0, "Rec", "r"), (4, "int", "y")], await MembersAsync(bench, "Hold"));
    }

    // Of two structs one lost line states, the one stated again since is kept as it stands: a row of that line said that its layout
    // went, at each pass that came to it, and each wrote both again (D277).
    [Theory]
    [InlineData("!struct~Ghost{int~g;}; 20c0=Ghost struct~A{int~x;}; save struct~A{char~c;};struct~B{int~y;}; loss struct~A{int~x;int~z;};", "keep_journal", "applied define_struct 2; failed set_type 1; row failed set_type at 20c0: unresolved_type", true)]
    [InlineData("!struct~Ghost{int~g;}; 20c0=Ghost struct~A{int~x;}; save struct~A{char~c;};struct~B{int~y;}; loss struct~A{int~x;int~z;}; save import", "keep_journal", "applied define_struct 2; failed set_type 1; row failed set_type at 20c0: unresolved_type", false)]
    [InlineData("I4 struct~A{int~x;}; save struct~A{char~c;};struct~B{int~y;}; loss struct~A{int~x;int~z;}; save !20a4=short", "keep_program", "applied define_struct 2; conflict set_type 1; row conflict set_type at 20a4: value_differs", false)]
    public async Task A_type_a_lost_line_keeps_as_it_stands_has_no_row_of_that_line(string sequence, string onConflict, string pass, bool ghostStands)
    {
        await using var bench = Bench();

        var replayed = await LostLineReplay.TakeAsync(bench, sequence, onConflict: onConflict);

        if (!ghostStands)
        {
            Assert.Equal((pass, pass), (ToolReply.Replayed(replayed.Dry), ToolReply.Replayed(replayed.Wet)));
        }
        Assert.True(!replayed.Broken().Any(), $"{string.Join("; ", replayed.Broken())}{Environment.NewLine}{replayed}");
        Assert.Equal([(0, "int", "x"), (4, "int", "z")], await MembersAsync(bench, "A"));
    }

    // The program's own layout of A is kept, so the line that states A and B is kept back whole. The line of B alone ahead of it
    // was laid all the same, though the kept one states B again: B's saved layout went, and no row said so (D277).
    [Fact]
    public async Task Where_a_type_line_is_kept_back_each_of_its_types_stands_as_it_was_saved()
    {
        await using var bench = Bench();

        var replayed = await LostLineReplay.TakeAsync(
            bench,
            "struct~B{int~y;}; save struct~A{int~x;};struct~B{int~y;int~w;}; save !struct~A{char~q;};",
            onConflict: "keep_program");

        const string Kept = "conflict define_struct 1; row conflict define_struct at : value_differs";
        Assert.Equal((Kept, Kept, Kept), (ToolReply.Replayed(replayed.Dry), ToolReply.Replayed(replayed.Wet), ToolReply.Replayed(replayed.SecondDry)));
        Assert.Equal("A: Structure of 1 bytes: 0 char q", ((ReplayRow)Assert.Single(ToolReply.Rows(ToolReply.Field(replayed.Wet, "rows")!))).Current);
        Assert.Equal([(0, "int", "y"), (4, "int", "w")], await MembersAsync(bench, "B"));
        Assert.Equal([(0, "char", "q")], await MembersAsync(bench, "A"));
    }

    // Whatever kept a line back, the program lacks what it says: left for another line's data, refused, or in conflict with a value
    // the program keeps, a type line's among them. Named by none, each counted as held from then on (D276).
    [Theory]
    [InlineData("R8 save T0 loss R12 I8", "keep_journal", "20a0=Rec")]
    [InlineData("R8 !struct~Ghost{int~g;}; 20c0=Ghost save import", "keep_journal", "20c0=Ghost")]
    [InlineData("R8 I8 save !20a8=short", "keep_program", "20a8=int")]
    [InlineData("R8 I8 save !20a8=short", "keep_journal", "")]
    // The int came back by no line, so the program lacks the line that had taken it alone.
    [InlineData("R4 save I4 !struct~Ghost{int~g;}; 20a4=Ghost loss !20a4=float kept !20a4=int save", "keep_journal", "20a4=int, 20a4=Ghost | 20a4=Ghost")]
    [InlineData("I8 R8 save !struct~Rec{float~a;};", "keep_program", "define_struct")]
    [InlineData("R8 save R12 loss Hold{0=Rec} loss", "keep_journal", "define_struct")]
    public async Task A_pass_names_each_type_line_and_set_type_line_it_did_not_lay(string sequence, string onConflict, string left)
    {
        await using var bench = Bench();

        await LostLineReplay.TakeAsync(bench, sequence, onConflict: onConflict);

        var lines = await bench.Journal.ReadAsync(bench.Sha, Ct);
        var passes = lines.Where(line => line.Kind == MarkupEntry.ReplayKind).ToList();
        Assert.NotEmpty(passes);
        Assert.Equal(left, string.Join(" | ", passes.Select(pass => string.Join(", ", pass.DetailLines("left").Order().Select(line =>
            lines[line].Address is { } at ? $"{at}={lines[line].New}" : lines[line].Kind)))));
        // A line without the field says nothing of what its pass left (D286).
        Assert.All(passes, pass => Assert.True(pass.Details!.ContainsKey("left")));
    }

    // n lost structs, each laid on trust for the one behind it, which takes the short in its way, and the last left for a short
    // typed since: every play judges one more of them alone.
    private static string Chain(int links)
    {
        var structs = Enumerable.Range(0, links).ToList();
        return string.Join(' ',
            [.. structs.Select(i => $"S{i}{{0=short,2=short}}"), .. structs.Skip(1).Select(i => $"{At(i + 1)}=short"), "save",
             .. structs.Select(i => $"{At(i)}=S{i}"), "loss", $"{At(links + 1)}=short", .. structs.Select(i => $"S{i}{{0=short,2=short,4=short}}")]);
    }

    private static string At(int link) => (0x20a0 + (2 * link)).ToString("x", System.Globalization.CultureInfo.InvariantCulture);

    // The bound is what the tool has, of eight plays on trust and one more: a chain of eight is settled by the eighth and has no row,
    // and one of nine has a row for each line but the last. No test held the number, which a pass's note gives (D276).
    [Theory]
    [InlineData(8, 0)]
    [InlineData(9, 8)]
    public async Task A_chain_of_lines_laid_on_trust_is_settled_in_eight_plays_and_a_longer_one_has_its_rows(int links, int rows)
    {
        await using var bench = Bench();
        await LostLineReplay.TakeAsync(bench, Chain(links), replayed: false);
        var before = await LostLineReplay.StandingAsync(bench);

        foreach (var dryRun in new[] { true, false, false })
        {
            var report = await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun, ct: Ct);

            Assert.Equal(new Dictionary<string, int> { ["define_struct"] = links, ["set_type"] = 2 * links }, Bucket(report, "existing"));
            Assert.Equal(
                Enumerable.Range(0, rows).Select(i => ("existing", "order_unsettled", At(i), $"short at {At(i + 2)}", $"S{i}")),
                ToolReply.Rows(ToolReply.Field(report, "rows")!).Cast<ReplayRow>().Select(row => (row.Outcome, row.Reason!, row.Address!, row.Current!, row.Wanted!)));
            var said = rows == 0
                ? ""
                : " 8 lines are left because each can be laid only if a line behind it is, which a pass asks 8 times and no more: each has a row of "
                    + "reason order_unsettled. A replay of the same journal on the same program gives the same rows; one after the program or the "
                    + "journal has changed can lay such a line.";
            Assert.Equal(
                (dryRun ? "Nothing was written: the buckets say what writing would do." : "Nothing was written: the pass ended with the program as it was.") + said,
                ToolReply.Field(report, "note"));
        }
        Assert.Equal(before, await LostLineReplay.StandingAsync(bench));
        if (rows > 0)
        {
            // What the sentence promises: with the short typed since gone, nothing holds the last struct back, nor so any before it.
            await AnnotationTools.ClearData(bench.Sessions, bench.Journal, bench.ProgramId, "0x" + At(links + 1), ct: Ct);
            Assert.DoesNotContain("order_unsettled", ToolReply.Replayed(await bench.ReplayAsync()), StringComparison.Ordinal);
            Assert.Equal($"{At(links - 1)} S{links - 1} of 6", Standing(await LostLineReplay.StandingAsync(bench)));
        }
    }

    // The replay itself, for what the tool does not say: how often the pass was played.
    private static async Task<MarkupReplay> PlayedAsync(PlacedBench bench, bool dryRun)
    {
        using var lease = await bench.Sessions.LeaseAsync(bench.ProgramId, Ct);
        var history = await MarkupReplay.ResolvedAsync(lease.Session, await bench.Journal.ReadAsync(bench.Sha, Ct), Ct);
        var replay = await MarkupReplay.RunAsync(lease.Session, bench.Journal, MarkupFold.Of(history), dryRun, keepJournal: true, Ct, Ct);
        if (!dryRun)
        {
            // As the tool does behind a wet pass: the next one reads there what came back and what was left.
            await bench.Journal.AppendReplayAsync(bench.Sha, "journal", "report", "keep_journal", completed: true, applied: 0, conflicts: 0, replay.Left);
        }
        return replay;
    }

    private static object ReportOf(MarkupReplay replay) => replay.Report("journal", "2000", "keep_journal", null, 0, 100).Reply;

    // The struct is laid over the int since the line behind it says it takes the int. Where that line is left for the int typed
    // since, or names a type nobody has any more, the struct was laid for nothing and the int is gone: the pass is taken back and
    // played again with the struct judged alone. Where the line behind is a clear, the struct did what it was there to do (D276).
    [Theory]
    [InlineData("R4 Q4 I4 [T0] [W] I8 R8 Q8", 2, "existing define_struct 2, set_type 4", "20a4 int of 4, 20a8 int of 4")]
    [InlineData("R8 I8 save !struct~Ghost{int~g;}; T0 20a8=Ghost loss R12", 2, "existing define_struct 1, set_type 2; failed set_type 1; row failed set_type at 20a8: unresolved_type", "20a8 int of 4")]
    [InlineData("I8 [R8] [T0] [X8] IB R12", 1, "applied set_type 1; existing define_struct 1, set_type 3; row applied set_type at 20a0: value_replaced", "20a0 Rec of 12, 20b4 int of 4")]
    public async Task A_pass_is_played_again_where_the_line_behind_a_moved_one_lays_nothing(string sequence, int plays, string pass, string stands)
    {
        await using var bench = Bench();
        await LostLineReplay.TakeAsync(bench, sequence, replayed: false);

        var dry = await PlayedAsync(bench, dryRun: true);
        var wet = await PlayedAsync(bench, dryRun: false);

        Assert.Equal((plays, plays), (dry.Plays, wet.Plays));
        Assert.Equal((pass, pass), (ToolReply.Replayed(ReportOf(dry)), ToolReply.Replayed(ReportOf(wet))));
        Assert.Equal(stands, Standing(await LostLineReplay.StandingAsync(bench)));
    }

    // The type and its clear stood ahead of the function live, and behind it in a replay, which made it first: where each line is a
    // step, the type was laid again over the function's code. One that was never cleared cuts the function short, as it did live,
    // with a type line in the journal and without; data another type took on its way is out of the function's way too; and a type
    // over two functions has both behind it by one play (D287).
    [Theory]
    [InlineData("2040=int clear:2040 2040 Rec", false, 2, "applied define_function 1, define_struct 1, set_type 2")]
    [InlineData("2040=int save clear:2040 2040 Rec", true, 2, "applied define_function 1, define_struct 1, set_type 1; existing set_type 1; row applied set_type at 2040: value_replaced")]
    [InlineData("2042=short 2040 Rec", false, 2, "applied define_function 1, define_struct 1, set_type 1")]
    [InlineData("2042=short 2040", false, 2, "applied define_function 1, set_type 1")]
    [InlineData("2042=short save 2040=int clear:2040 2040 Rec", true, 3, "applied define_function 1, define_struct 1, set_type 2; existing set_type 1; row applied set_type at 2040: value_replaced")]
    [InlineData("2040=short[25] clear:2040 2040 2070 Rec", false, 2, "applied define_function 2, define_struct 1, set_type 2")]
    public async Task A_type_laid_and_cleared_before_a_function_takes_none_of_its_code(string calls, bool loss, int plays, string pass)
    {
        await using var bench = Bench();
        await bench.OpenAsync();
        foreach (var call in calls.Split(' '))
        {
            await (call.Split('=', ':') switch
            {
                ["save"] => AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct),
                ["Rec"] => (Task)DefineAsync(bench, "Rec", [new(0, "int", "a")]),
                ["clear", var at] => AnnotationTools.ClearData(bench.Sessions, bench.Journal, bench.ProgramId, "0x" + at, ct: Ct),
                [var at, var type] => SetTypeAsync(bench, "0x" + at, type),
                [var at] => AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, "0x" + at, ct: Ct),
                _ => throw new ArgumentException(call, nameof(calls)),
            });
        }
        var live = await CodeAsync(bench);
        if (loss)
        {
            await bench.Sessions.CloseAsync(bench.ProgramId, force: true, Ct);
            await bench.OpenAsync();
        }
        else
        {
            await bench.RebuildAsync();
        }

        var dry = await PlayedAsync(bench, dryRun: true);
        var wet = await PlayedAsync(bench, dryRun: false);

        Assert.Equal(live, await CodeAsync(bench));
        Assert.Equal((pass, pass), (ToolReply.Replayed(ReportOf(dry)), ToolReply.Replayed(ReportOf(wet))));
        Assert.DoesNotContain("applied", ToolReply.Replayed(await bench.ReplayAsync()), StringComparison.Ordinal);
        Assert.Equal((plays, plays), (dry.Plays, wet.Plays));
    }

    // The functions from the island's on, each with its body, and what stands at each place around them.
    private static Task<string> CodeAsync(PlacedBench bench) => bench.WithClientAsync(async client =>
    {
        var functions = (await client.ListFunctionsAsync(false, Ct)).Where(f => string.CompareOrdinal(f.EntryPoint, "00002040") >= 0)
            .Select(f => $"{f.EntryPoint}: {string.Join(' ', f.Body.Select(range => $"{range.Start}-{range.End}"))}").ToList();
        for (var at = 0x2040; at < 0x2050; at += 2)
        {
            var unit = await client.DescribeAddressAsync(at.ToString("x", System.Globalization.CultureInfo.InvariantCulture), Ct);
            functions.Add($"{unit.Address} {unit.CodeUnit} from {unit.CodeUnitStart}");
        }
        return string.Join("; ", functions);
    });

    // A pass that comes to lines again that the program holds lays again what stands: behind a value the program keeps in place of
    // the first line's, or, the first time here, behind a longer length Ghidra refuses, as a struct made since holds the type. The
    // lines were counted applied at each pass, on a program that then said it had unsaved changes (D276).
    [Theory]
    [InlineData("20c0=int R8 T0 I8 save !20c0=short", "keep_program", "existing define_struct 1, set_type 2; conflict set_type 1; row conflict set_type at 20c0: value_differs", null)]
    [InlineData("R8 save R12 T0 I4 loss Hold{0=Rec} loss IB", "keep_journal", "existing define_struct 1, set_type 3; failed define_struct 1; row failed define_struct at : holder_not_stated", "applied define_struct 1, set_type 2; existing set_type 1; failed define_struct 1; row failed define_struct at : holder_not_stated")]
    public async Task A_pass_that_ends_as_it_began_writes_nothing_and_counts_what_it_laid_existing(string sequence, string onConflict, string again, string? first)
    {
        await using var bench = Bench();
        await LostLineReplay.TakeAsync(bench, sequence, replayed: false);
        Task<object> ReplayAsync(bool dryRun) => AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun, onConflict, ct: Ct);
        if (first is not null)
        {
            Assert.Equal(first, ToolReply.Replayed(await ReplayAsync(false)));
            await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
        }
        var before = await LostLineReplay.StandingAsync(bench);

        foreach (var dryRun in new[] { true, false, false })
        {
            var report = await ReplayAsync(dryRun);
            Assert.Equal(again, ToolReply.Replayed(report));
            Assert.Equal(
                dryRun ? "Nothing was written: the buckets say what writing would do." : "Nothing was written: the pass ended with the program as it was.",
                ToolReply.Field(report, "note"));
        }
        Assert.Equal(before, await LostLineReplay.StandingAsync(bench));
        Assert.Equal(false, ToolReply.Field(Assert.Single((IEnumerable<object>)ProgramTools.ListPrograms(bench.Sessions)), "unsaved_changes"));
        // A completed pass all the same, with nothing written: an open counts the journal's edits as in the project.
        Assert.Equal(first is null ? 2 : 3, (await bench.Journal.ReadAsync(bench.Sha, Ct)).Count(line => line.Kind == MarkupEntry.ReplayKind && line.DetailFlag("completed") == true));
    }

    // Beside data no line explains: the journal's own value that the conflict's line takes with it stands in that row, and
    // where the program keeps its value the line behind takes it and has a row of its own. A line a completed pass did not lay
    // and a later line repeats: the repeat lays nothing, so the value it stands for goes with the first, where the replay line
    // does not name that one, as an earlier version's does not. A type line of two types, one of them changed by no line: both
    // layouts go. Each went with no row, dry as wet (D277). Two have none now, as nothing goes: the replay line names the line kept
    // back, and the int typed on its bytes since is the last word there; and behind a struct kept for the program, longer than the
    // line of its data knew it, the data is left, as it would reach the int beside it (D276).
    [Theory]
    [InlineData("behind a conflict", "keep_journal", "conflict set_type 20a0: short, int at 20a4 -> int[2]")]
    [InlineData("behind a conflict", "keep_program", "conflict set_type 20a0: short -> int[2]; applied set_type 20a4: int -> short")]
    [InlineData("behind a conflict past the place", "keep_program", "conflict set_type 20a0: float at 20a8 -> int[4]; applied set_type 20a4: int -> short")]
    [InlineData("repeated since", "keep_journal", "")]
    [InlineData("repeated since, not named", "keep_journal", "applied set_type 20a0: int at 20a4 -> Rec")]
    [InlineData("two types", "keep_journal", "conflict define_struct : A: Structure of 1 bytes: 0 char q; B: Structure of 4 bytes: 0 int y -> A, B")]
    [InlineData("a struct kept", "keep_program", "conflict define_struct : Rec: Structure of 8 bytes: 0 double d -> Rec")]
    public async Task No_saved_value_goes_without_a_row_that_names_it(string how, string onConflict, string rows)
    {
        const string Beside = "0x20a4";
        var repeats = how.StartsWith("repeated since", StringComparison.Ordinal);
        await using var bench = Bench();
        await bench.OpenAsync();
        Task SaveAsync() => AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
        Task ByNoLineAsync(string type, string at = TableAt) => bench.WithClientAsync(client => client.ApplyDataTypeAsync(at, type, Ct));
        async Task LoseAsync()
        {
            await bench.Sessions.CloseAsync(bench.ProgramId, force: true, Ct);
            await bench.OpenAsync();
        }
        if (how == "two types")
        {
            await DefineAsync(bench, cSource: "struct A { int x; }; struct B { int y; };");
            await SaveAsync();
            await DefineAsync(bench, cSource: "struct A { int x; int z; }; struct B { int y; int w; };", replace: true);
            await LoseAsync();
            await bench.WithClientAsync(client => client.DefineTypesFromSourceAsync("struct A { char q; };", replace: true, checkOnly: false, [], Ct));
        }
        else if (how == "a struct kept")
        {
            await DefineAsync(bench, "Rec", [new(0, "int", "a")]);
            await SetTypeAsync(bench, Beside, "int");
            await SaveAsync();
            await SetTypeAsync(bench, TableAt, "Rec");
            await LoseAsync();
            await bench.WithClientAsync(client => client.DefineTypesFromSourceAsync("struct Rec { double d; };", replace: true, checkOnly: false, [], Ct));
        }
        else
        {
            await DefineAsync(bench, "Rec", [new(0, "int", "a"), new(4, "int", "b")]);
            await SetTypeAsync(bench, Beside, "int");
            await SaveAsync();
            var past = how == "behind a conflict past the place";
            await SetTypeAsync(bench, TableAt, repeats ? "Rec" : past ? "int[4]" : "int[2]");
            if (!repeats)
            {
                await SetTypeAsync(bench, Beside, "short");
            }
            await LoseAsync();
            await (past ? ByNoLineAsync("float", NextToTable) : ByNoLineAsync("short"));
        }
        if (repeats)
        {
            await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun: false, onConflict: "keep_program", ct: Ct);
            if (how.EndsWith("not named", StringComparison.Ordinal))
            {
                var file = bench.Journal.PathFor(bench.Sha);
                var written = await File.ReadAllTextAsync(file, Ct);
                Assert.Contains(",\"left\":[", written, StringComparison.Ordinal);
                await File.WriteAllTextAsync(file, System.Text.RegularExpressions.Regex.Replace(written, ",\"left\":\\[[0-9,]*\\]", ""), Ct);
            }
            await SetTypeAsync(bench, Beside, "int");
            await ByNoLineAsync("undefined");
            await SaveAsync();
        }

        foreach (var dryRun in new[] { true, false })
        {
            var report = await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun, onConflict, ct: Ct);
            Assert.Equal(rows, string.Join("; ", ToolReply.Rows(ToolReply.Field(report, "rows")!).Cast<ReplayRow>()
                .Select(row => $"{row.Outcome} {row.Kind} {row.Address}: {row.Current} -> {row.Wanted}")));
        }
    }

    // A step's row gives the values that stood before the pass and it takes, at its place and elsewhere, and a type line's the
    // layout, on the last line that states the type; what the pass laid itself and took again has none (D277). Where the
    // line names a type the pass makes, no check of it before the pass gives the layout that stands, and the engine's answer to it does.
    // With a line taken since the loss the lost ones come after it, and the store before the pass cannot say that Rec, once
    // it has grown again, reaches the short at 20a8, as its line says it did.
    [Theory]
    [InlineData(false, false, "Rec: Structure of 8 bytes: 0 int a, 4 int b")]
    [InlineData(false, true, "Rec: Structure of 8 bytes: 0 int a, 4 int b")]
    [InlineData(true, false, "Rec: Structure of 8 bytes: 0 int a, 4 int b")]
    public async Task A_step_names_what_stood_before_the_pass(bool namesATypeThePassMakes, bool aLineTakenSince, string layout)
    {
        await using var bench = Bench();
        await bench.OpenAsync();
        await DefineAsync(bench, "Rec", [new(0, "int", "a"), new(4, "int", "b")]);
        await SetTypeAsync(bench, PastTable, "int");
        await SetTypeAsync(bench, NextToTable, "short");
        await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
        await SetTypeAsync(bench, PastTable, "short");
        await DefineAsync(bench, "Rec", [new(0, "int", "a"), new(4, "short", "b"), new(8, "int", "c")], replace: true);
        await SetTypeAsync(bench, TableAt, "Rec");
        await SetTypeAsync(bench, TableAt, "int");
        await DefineAsync(bench, "Own", [new(0, "int", "x")]);
        await DefineAsync(bench, "Rec", [new(0, "int", "a"), new(4, namesATypeThePassMakes ? "Own" : "int", "b"), new(8, "int", "c")], replace: true);
        await bench.Sessions.CloseAsync(bench.ProgramId, force: true, Ct);
        await bench.OpenAsync();
        if (aLineTakenSince)
        {
            await SetTypeAsync(bench, "0x20c0", "int");
        }

        var dry = await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun: true, ct: Ct);
        var wet = await bench.ReplayAsync();

        foreach (var report in new[] { dry, wet })
        {
            Assert.Equal(
                [("set_type", PastTable[2..], "int", "short"), ("set_type", TableAt[2..], "short at 20a8", "Rec"), ("define_struct", null, layout, "Rec")],
                ToolReply.Rows(ToolReply.Field(report, "rows")!).Cast<ReplayRow>().Select(row =>
                {
                    Assert.Equal(("applied", "value_replaced", null), (row.Outcome, row.Reason, row.Kept));
                    return (row.Kind, row.Address, row.Current, row.Wanted);
                }));
        }
        Assert.Empty(ToolReply.Rows(ToolReply.Field(await bench.ReplayAsync(), "rows")!));
    }

    public static TheoryData<string> LiveSequences => [.. Sequences];

    // The store holds every line but the first, so all of them replay on what the last of them left. For `grown` a dry run
    // said failed for the int's line, which the store refuses while the struct before it has its last length, and which the
    // wet pass applies in its turn (D281).
    [Theory]
    [MemberData(nameof(LiveSequences))]
    public async Task A_dry_and_a_wet_replay_agree_where_the_store_lacks_an_edit_before_its_types(string sequence)
    {
        const string First = "0x20c0";
        await using var bench = Bench();
        await bench.OpenAsync();
        await SetTypeAsync(bench, First, "int");
        var types = await TakeLiveAsync(bench, sequence);
        var live = await StandingAsync(bench, types);
        Task<string> FirstAsync() => bench.WithClientAsync(async client => (await client.GetDataAtAsync(First, Ct)).DataType);
        await bench.WithClientAsync(client => client.ApplyDataTypeAsync(First, "undefined", Ct));
        Assert.Equal("undefined", await FirstAsync());

        var dry = await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun: true, ct: Ct);
        var wet = await bench.ReplayAsync();

        Assert.Equal(ToolReply.Replayed(dry), ToolReply.Replayed(wet));
        Assert.Equal(ToolReply.Rows(ToolReply.Field(dry, "rows")!), ToolReply.Rows(ToolReply.Field(wet, "rows")!));
        Assert.Empty(Bucket(wet, "failed"));
        Assert.Empty(Bucket(wet, "conflict"));
        Assert.Equal((live, "int"), (await StandingAsync(bench, types), await FirstAsync()));
    }

    private const string HeldShort = "0x20a0: Rec of 8\n0x20a8: int of 4\n0x20b0: undefined of 1";

    // A replace grows Rec while the int after it holds it to its old length, and a set_type at the int clears it. With no
    // read before, createData met Rec grown into the place and the int was gone, with no line; after a read, the length
    // the read cached let the call through. Decided before the clear, it is refused alike, the same type too.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_set_type_whose_clear_would_let_data_held_short_reach_it_is_refused_read_or_not_and_changes_nothing(bool readFirst)
    {
        await using var bench = Bench();
        await bench.OpenAsync();
        await DefineAsync(bench, "Rec", [new(0, "int", "a"), new(4, "int", "b")]);
        await SetTypeAsync(bench, NextToTable, "int");
        await SetTypeAsync(bench, TableAt, "Rec");
        await DefineAsync(bench, "Rec", [new(0, "int", "a"), new(4, "int", "b"), new(8, "int", "c")], replace: true);
        var lines = (await bench.Journal.ReadAsync(bench.Sha, Ct)).Count;
        if (readFirst)
        {
            Assert.Equal(HeldShort, await StandingAsync(bench, []));
        }

        var refused = await Assert.ThrowsAsync<GhidraException>(() => SetTypeAsync(bench, NextToTable, "short"));

        Assert.Equal(HeldShort, await StandingAsync(bench, []));
        Assert.Contains("Rec at 000020a0 holds 8 of its 12 bytes, cut short by what stands at 000020a8", refused.Message, StringComparison.Ordinal);
        await Assert.ThrowsAsync<GhidraException>(() => SetTypeAsync(bench, NextToTable, "int"));
        await Assert.ThrowsAsync<DataHeldShortException>(() => bench.WithClientAsync(client => client.PreviewDataTypeAsync(NextToTable, "short", Ct)));
        Assert.Equal(HeldShort, await StandingAsync(bench, []));
        Assert.Equal(lines, (await bench.Journal.ReadAsync(bench.Sha, Ct)).Count);

        // The way out it names: Rec typed again takes its twelve bytes, the int with them.
        Assert.StartsWith("type applied", await SetTypeAsync(bench, TableAt, "Rec"), StringComparison.Ordinal);
        Assert.StartsWith("0x20a0: Rec of 12\n", await StandingAsync(bench, []), StringComparison.Ordinal);
    }

    // The words name eight items and count the rest, and say nothing of a length or of what a type holds; a caller that decides
    // by what a type takes asks the rows. Each source is one a reader of C source by patterns gets wrong (B79).
    [Theory]
    [InlineData("struct Hold { struct Rec r; int y; };", "Hold", "/Hold /Rec")]
    [InlineData("union U { struct Rec r; int y; };", "U", "/Rec /U")]
    [InlineData("struct Hold { struct Rec r[2]; };", "Hold[2]", "/Hold /Rec")]
    [InlineData("typedef struct Tag { int a; int b; } Name;", "Name", "/Name /Tag")]
    [InlineData("typedef struct Rec Pair[2]; struct Hold { Pair p; };", "Hold", "/Hold /Pair /Rec")]
    [InlineData("struct Hold { struct Rec/*x*/r; };", "Hold", "/Hold /Rec")]
    [InlineData("enum Kind { One, Two }; struct Hold { enum Kind k; short s; };", "Hold", "/Hold /Kind")]
    [InlineData("struct Hold { struct Rec *p; int y; };", "Hold", "/Hold")]
    [InlineData("struct Hold { void (*f)(struct Rec r, int n); };", "Hold", "/Hold")]
    [InlineData("", "short", "")]
    public async Task A_preview_gives_every_item_it_would_take_with_its_length_and_what_it_is_made_of(string source, string laid, string madeOf)
    {
        await using var bench = Bench();
        await bench.OpenAsync();
        await DefineAsync(bench, "Rec", [new(0, "int", "a"), new(4, "int", "b")]);
        if (source.Length > 0)
        {
            Assert.Equal((true, null), Said(await DefineAsync(bench, cSource: source)));
        }
        // Twelve of a built-in type, where the words stop at eight, or one of the type stated.
        var places = Enumerable.Range(0, source.Length > 0 ? 1 : 12).Select(i => $"0000{0x20a0 + (2 * i):x}").ToList();
        foreach (var at in places)
        {
            await SetTypeAsync(bench, at, laid);
        }

        var (length, preview) = await bench.WithClientAsync(async client =>
            ((await client.GetDataAtAsync(TableAt, Ct)).Length, await client.PreviewDataTypeAsync(TableAt, "char[24]", Ct)));

        Assert.Equal(
            places.Select(at => $"{at} {laid} {length} {madeOf}"),
            preview.Taken.Select(taken => $"{taken.Address} {taken.DataType} {taken.Length} {string.Join(' ', taken.MadeOf)}"));
        Assert.Equal(source.Length == 0, preview.Replaced!.EndsWith(" and 4 more", StringComparison.Ordinal));
    }

    // The refusal of D215 with the data that causes it as an answer; any other refusal of a type the program has carries none.
    [Fact]
    public async Task A_preview_names_the_data_held_short_that_a_refused_type_meets()
    {
        await using var bench = Bench();
        await bench.OpenAsync();
        await DefineAsync(bench, "Rec", [new(0, "int", "a"), new(4, "int", "b")]);
        await DefineAsync(bench, "Hold", [new(0, "Rec", "r")]);
        await SetTypeAsync(bench, NextToTable, "int");
        await SetTypeAsync(bench, TableAt, "Hold");
        await DefineAsync(bench, cSource: "struct Rec { int a; int b; int c; }; struct Hold { struct Rec r; };", replace: true);

        var refused = await Assert.ThrowsAsync<DataHeldShortException>(
            () => bench.WithClientAsync(client => client.PreviewDataTypeAsync(NextToTable, "short", Ct)));

        Assert.Equal(
            ("000020a0", "Hold", 8, "/Hold /Rec"),
            (refused.Held.Address, refused.Held.DataType, refused.Held.Length, string.Join(' ', refused.Held.MadeOf)));
        Assert.Contains("holds 8 of its 12 bytes", refused.Message, StringComparison.Ordinal);
        await Assert.ThrowsAsync<GhidraException>(() => bench.WithClientAsync(client => client.PreviewDataTypeAsync("0x20fe", "int", Ct)));
    }

    // A step leaves undefined4 at a place, a size with no claim, or nothing, a clear, before a replace grows Rec and a later
    // step takes it. Compared as the place reads, the program carrying the journal holds every step, and so does a store
    // rebuilt and replayed once. Compared otherwise, the steps from Rec's first line replayed over what the later ones left,
    // where the grown Rec holds the int's place, and the int's line was refused (D214).
    [Theory]
    [InlineData("undefined4")]
    [InlineData("undefined")]
    public async Task A_step_leaving_a_size_with_no_claim_or_nothing_is_held_where_it_stands_and_a_replay_there_writes_nothing(string type)
    {
        const string Unclaimed = "0x20b4";
        await using var bench = Bench();
        await bench.OpenAsync();
        await DefineAsync(bench, "Rec", [new(0, "int", "a"), new(4, "int", "b")]);
        await SetTypeAsync(bench, TableAt, "Rec");
        await SetTypeAsync(bench, Unclaimed, type);
        await DefineAsync(bench, "Rec", [new(0, "int", "a"), new(4, "int", "b"), new(8, "int", "c")], replace: true);
        await SetTypeAsync(bench, NextToTable, "int");
        Task<string> PlacesAsync() => bench.WithClientAsync(async client =>
        {
            var standing = new List<string>();
            foreach (var at in new[] { TableAt, NextToTable, Unclaimed })
            {
                var data = await client.GetDataAtAsync(at, Ct);
                standing.Add($"{at}: {data.DataType} of {data.Length}");
            }
            return string.Join("\n", standing);
        });
        var live = await PlacesAsync();
        Assert.Equal($"0x20a0: undefined of 1\n0x20a8: int of 4\n0x20b4: {type} of {(type == "undefined4" ? 4 : 1)}", live);

        foreach (var dryRun in new[] { true, false })
        {
            var carried = await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun, ct: Ct);
            Assert.Empty(Bucket(carried, "failed"));
            Assert.Empty(Bucket(carried, "conflict"));
            Assert.Empty(Bucket(carried, "applied"));
        }
        Assert.Equal(live, await PlacesAsync());

        await bench.RebuildAsync();
        if (type == "undefined")
        {
            // A size laid outside the journal claims nothing, so the clear's line takes it with no conflict.
            await bench.WithClientAsync(client => client.ApplyDataTypeAsync(Unclaimed, "undefined4", Ct));
        }
        var first = await bench.ReplayAsync();

        Assert.Empty(Bucket(first, "failed"));
        Assert.Empty(Bucket(first, "conflict"));
        Assert.Equal(live, await PlacesAsync());
        var second = await bench.ReplayAsync();
        Assert.Empty(Bucket(second, "failed"));
        Assert.Empty(Bucket(second, "applied"));
        Assert.Equal(live, await PlacesAsync());
    }

    // The program took the lines after the lost one without it, and holds what they laid: replayed in the journal's order,
    // the lost line and what it changes came before them, and the pass took saved data off with nothing failed (D276).
    [Theory]
    [InlineData("R8 [R12] T0 I8")]
    [InlineData("R8 I4 [T0] I4")]
    [InlineData("[IB] R8 T0 R12 I8")]
    [InlineData("[IB] R8 T0 I8 R12 H")]
    // The struct the lost line lays, or the one before its place, has grown since over what the other holds.
    [InlineData("R8 I8 [T0] R12")]
    [InlineData("R8 TC [IB] R12")]
    public async Task Data_a_save_holds_stays_where_a_lost_line_stands_before_it(string sequence)
    {
        await using var bench = Bench();

        var replayed = await LostLineReplay.TakeAsync(bench, sequence);

        TestContext.Current.TestOutputHelper!.WriteLine(replayed.ToString());
        var others = replayed.Before.Where(place => !replayed.LostAt.Contains(place.Key));
        Assert.Equal(others, replayed.After.Where(place => !replayed.LostAt.Contains(place.Key)));
        Assert.Equal(ToolReply.Replayed(replayed.Dry), ToolReply.Replayed(replayed.Wet));
    }

    // A type no line makes, as one a script made, is the replay's unresolved_type where type lines replay in the journal's
    // order too, dry and wet alike: not the engine's refusal of a type it has, above.
    [Fact]
    public async Task A_set_type_line_naming_a_type_no_line_makes_is_unresolved_in_a_journal_holding_type_lines()
    {
        await using var bench = Bench();
        await bench.OpenAsync();
        await DefineAsync(bench, "Rec", [new(0, "int", "a"), new(4, "int", "b")]);
        await SetTypeAsync(bench, TableAt, "Rec");
        await bench.Journal.AppendSetTypeAsync(bench.Sha, PastTable, "/made_by_a_script", "none", null, "made_by_a_script", 1);

        await bench.RebuildAsync();
        var dry = await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun: true, ct: Ct);
        var wet = await bench.ReplayAsync();

        foreach (var report in new[] { dry, wet })
        {
            var row = Assert.Single(((Page<ReplayRow>)ToolReply.Field(report, "rows")!).Items);
            Assert.Equal(("failed", "unresolved_type", PastTable[2..]), (row.Outcome, row.Reason, row.Address));
        }
        Assert.Equal(1, Bucket(wet, "applied")["set_type"]);
    }

    [Fact]
    public async Task C_source_that_names_a_program_type_by_its_tag_holds_that_type_as_it_stands()
    {
        await using var bench = Bench();
        await bench.OpenAsync();
        await DefineAsync(bench, "Rec6", ThreeShorts);

        // By value and through a pointer, struct Rec6 is the program's Rec6, not an empty struct of that name.
        var made = await DefineAsync(bench, cSource: "struct Holder { struct Rec6 first; int tail; struct Rec6 *next; };");

        Assert.Equal((true, null), Said(made));
        Assert.Equal([("Holder", "Structure", 16, "created")], Types(made));
        Assert.Equal([(0, "Rec6", "first"), (8, "int", "tail"), (12, "Rec6 *", "next")], await MembersAsync(bench, "Holder"));
        Assert.Equal([(0, "short", "a"), (2, "short", "b"), (4, "short", "c")], await MembersAsync(bench, "Rec6"));

        // A tag of another kind than the program's type, and a struct held by value that no one defines, make nothing.
        Assert.Equal((false, "unknown_type"), Said(await DefineAsync(bench, cSource: "struct Other { union Rec6 u; };")));
        Assert.Equal((false, "unsized_type"), Said(await DefineAsync(bench, cSource: "struct Other { struct Missing m; int x; };")));
        Assert.Equal((false, "unsized_type"), Said(await DefineAsync(bench, cSource: "struct Other { struct Missing m[2]; int x; };")));
        await Assert.ThrowsAsync<GhidraException>(() => MembersAsync(bench, "Other"));
        Assert.Equal(2, (await TypeLinesAsync(bench)).Count);
    }

    // An enum named by its tag was read as an empty enum of the source's own, and a tag written with a brace in a comment
    // as a definition of it: each was refused as differs, and the replace that refusal named emptied the program's type.
    [Fact]
    public async Task C_source_names_a_program_enum_by_its_tag_and_a_tag_with_a_brace_in_a_comment_defines_nothing()
    {
        await using var bench = Bench();
        await bench.OpenAsync();
        await DefineAsync(bench, "Rec6", ThreeShorts);

        var commented = await DefineAsync(bench, cSource: "/* struct Rec6 { */ struct H5 { struct Rec6 *p; };");

        Assert.Equal((true, null), Said(commented));
        Assert.Equal([("H5", "Structure", 4, "created")], Types(commented));
        Assert.Equal([(0, "short", "a"), (2, "short", "b"), (4, "short", "c")], await MembersAsync(bench, "Rec6"));

        await DefineAsync(bench, cSource: "enum Mode { M_A = 1, M_B = 2 };");
        var byEnumTag = await DefineAsync(bench, cSource: "struct H2 { enum Mode m; int x; };");

        Assert.Equal((true, null), Said(byEnumTag));
        Assert.Equal([("H2", "Structure", 8, "created")], Types(byEnumTag));
        Assert.Equal([(0, "Mode", "m"), (4, "int", "x")], await MembersAsync(bench, "H2"));
        Assert.Equal(
            [("H2", "Structure", 8, "unchanged")],
            Types(await DefineAsync(bench, cSource: "struct H2 { enum Mode m; int x; };", replace: true)));
        // The enum stands with its constants, a replace that named it too: stated again, it is the same.
        Assert.Equal([("Mode", "Enum", 4, "unchanged")], Types(await DefineAsync(bench, cSource: "enum Mode { M_A = 1, M_B = 2 };")));
        // An enum tag over a program type of another kind makes nothing, as a struct tag does.
        Assert.Equal((false, "unknown_type"), Said(await DefineAsync(bench, cSource: "struct Other { enum Rec6 e; };")));
        // And an enum tag the program lacks, held by value, has no size of its own: the parser's empty enum took a default
        // one, and a definition of the enum after it was refused as differing.
        Assert.Equal((false, "unsized_type"), Said(await DefineAsync(bench, cSource: "struct H7 { enum Nope n; int x; };")));
        Assert.Equal((false, "unsized_type"), Said(await DefineAsync(bench, cSource: "struct H7 { enum Nope n[2]; int x; };")));
        await Assert.ThrowsAsync<GhidraException>(() => MembersAsync(bench, "Nope"));
        Assert.Equal((true, null), Said(await DefineAsync(bench, cSource: "enum Nope { N_A = 1 };")));
        // Held through a pointer only, a tag the program lacks is made empty, as C's incomplete type.
        Assert.Equal(
            [("Gone", "Structure", "created"), ("H8", "Structure", "created"), ("Nope2", "Enum", "created")],
            Types(await DefineAsync(bench, cSource: "struct H8 { struct Gone *g; enum Nope2 *e; };")).Select(type => (type.Name, type.Kind, type.Outcome)));
        // A typedef of a missing enum has no size, and one of an array of a missing struct no length: neither is made, and
        // the enum defined after it is no longer refused as differing from an empty one.
        Assert.Equal((false, "unsized_type"), Said(await DefineAsync(bench, cSource: "typedef enum Nope5 NT5;")));
        Assert.Equal((false, "unsized_type"), Said(await DefineAsync(bench, cSource: "typedef struct Missing6 MA6[2];")));
        await Assert.ThrowsAsync<GhidraException>(() => MembersAsync(bench, "MA6"));
        Assert.Equal((true, null), Said(await DefineAsync(bench, cSource: "enum Nope5 { Q = 1 };")));
        // A typedef of a missing struct is C's incomplete type, an opaque handle, made empty as a pointer makes it.
        Assert.Equal(
            [("Handle", "TypeDef", "created"), ("Opaque", "Structure", "created")],
            Types(await DefineAsync(bench, cSource: "typedef struct Opaque Handle;")).Select(type => (type.Name, type.Kind, type.Outcome)));
    }

    private static Task<string> DescriptionAsync(PlacedBench bench, string path) =>
        RunScriptAsync(bench, "Describe", $$"""
            import ghidra.app.script.GhidraScript;

            public class Describe extends GhidraScript {
                @Override protected void run() throws Exception {
                    print("[" + currentProgram.getDataTypeManager().getDataType("{{path}}").getDescription() + "]");
                }
            }
            """);

    private static async Task<string> RunScriptAsync(PlacedBench bench, string className, string source)
    {
        var folder = Directory.CreateDirectory(Path.Combine(Path.GetDirectoryName(bench.Image)!, "script-" + className + "-" + Guid.NewGuid().ToString("N"))).FullName;
        var path = Path.Combine(folder, className + ".java");
        await File.WriteAllTextAsync(path, source, Ct);
        return await bench.WithClientAsync(async client => (await client.RunScriptAsync(path, ct: Ct)).Stdout);
    }

    // A tag named through a pointer or a typedef before any definition was made empty, as C's incomplete type, and its
    // definition after was refused as differs unless replace was asked for, as if a layout stood that it would take.
    [Fact]
    public async Task A_type_made_empty_for_a_tag_named_before_its_definition_is_completed_by_it_without_replace()
    {
        await using var bench = Bench();
        await bench.OpenAsync();
        await DefineAsync(bench, cSource: "struct H8 { struct Gone *g; enum Nope2 *e; }; typedef struct Opaque Handle;");

        Assert.Equal("[C's incomplete type: named before any definition, which define_struct completes]", (await DescriptionAsync(bench, "/Gone")).Trim());

        var gone = await DefineAsync(bench, cSource: "struct Gone { int a; };");

        Assert.Equal((true, null), Said(gone));
        Assert.Equal([("Gone", "Structure", 4, "completed")], Types(gone));
        Assert.Equal([(0, "int", "a")], await MembersAsync(bench, "Gone"));
        Assert.Equal([(0, "Gone *", "g"), (4, "Nope2 *", "e")], await MembersAsync(bench, "H8"));
        Assert.Equal("[]", (await DescriptionAsync(bench, "/Gone")).Trim());
        // An enum, and a struct a typedef named, by its fields.
        Assert.Equal([("Nope2", "Enum", 4, "completed")], Types(await DefineAsync(bench, cSource: "enum Nope2 { Q = 1 };")));
        Assert.Equal(
            [("Q", 1L)],
            await bench.WithClientAsync(async client => (await client.GetDataTypeAsync("Nope2", Ct)).EnumConstants.Select(c => (c.Name, c.Value)).ToList()));
        Assert.Equal([("Opaque", "Structure", 6, "completed")], Types(await DefineAsync(bench, "Opaque", [new(0, "int", "a"), new(4, "short", "b")])));
        // Once it has a layout, another is a replace, as for any type.
        Assert.Equal((false, "differs"), Said(await DefineAsync(bench, cSource: "struct Gone { int a; int b; };")));
        Assert.Equal(4, (await TypeLinesAsync(bench)).Count);
    }

    // Completing a type is a change of its length: a struct that holds it by value is laid out again, as by a replace,
    // and data of it reads as something else.
    [Fact]
    public async Task A_type_completed_where_a_struct_or_data_holds_it_by_value_takes_its_holders_or_replace()
    {
        await using var bench = Bench();
        await bench.OpenAsync();
        await DefineAsync(bench, cSource: "typedef struct Opaque Handle; typedef struct Data7 D7;");
        await DefineAsync(bench, "Y", [new(0, "Opaque", "o"), new(4, "int", "n")]);

        var held = await DefineAsync(bench, cSource: "struct Opaque { int a; short b; };");

        Assert.Equal((false, "holder_not_stated"), Said(held));
        Assert.Contains("Opaque is completed from no length to 8 bytes, and Y holds Opaque as o at 0", (string)ToolReply.Field(held, "reason")!, StringComparison.Ordinal);
        var withHolder = await DefineAsync(bench, cSource: "struct Opaque { int a; short b; }; struct Y { struct Opaque o; int n; };", replace: true);
        Assert.Equal((true, null), Said(withHolder));
        Assert.Equal([("Opaque", "Structure", 8, "completed"), ("Y", "Structure", 12, "replaced")], Types(withHolder));

        await SetTypeAsync(bench, TableAt, "D7");
        var ofData = await DefineAsync(bench, cSource: "struct Data7 { int a; };");

        Assert.Equal((false, "differs"), Said(ofData));
        Assert.Contains("data is of it, D7 at 000020a0", (string)ToolReply.Field(ofData, "reason")!, StringComparison.Ordinal);
        Assert.Equal([("Data7", "Structure", 4, "completed")], Types(await DefineAsync(bench, cSource: "struct Data7 { int a; };", replace: true)));
        Assert.Equal("D7 of 4", await bench.WithClientAsync(async client => { var data = await client.GetDataAtAsync(TableAt, Ct); return $"{data.DataType} of {data.Length}"; }));

        // Ghidra gives an empty struct a length of 1, so a completion to one byte keeps that length, and its holder is
        // laid out again all the same: Y4 held Op1 as a field of no length.
        await DefineAsync(bench, cSource: "typedef struct Op1 O1T;");
        await DefineAsync(bench, "Y4", [new(0, "Op1", "o"), new(4, "int", "n")]);
        var oneByte = await DefineAsync(bench, cSource: "struct Op1 { char c; };");

        Assert.Equal((false, "holder_not_stated"), Said(oneByte));
        Assert.Contains("Op1 is completed from no length to 1 bytes, and Y4 holds Op1 as o at 0", (string)ToolReply.Field(oneByte, "reason")!, StringComparison.Ordinal);
    }

    // Only a type this tool made empty is completed so: an empty one the program had otherwise, and a type with fields or
    // constants, still take replace. A differs refusal named the two sizes alone, and said nothing where they were equal.
    [Fact]
    public async Task An_empty_type_made_otherwise_still_takes_replace_and_differs_names_what_differs()
    {
        await using var bench = Bench();
        await bench.OpenAsync();
        await RunScriptAsync(bench, "MakeEmpty", """
            import ghidra.app.script.GhidraScript;
            import ghidra.program.model.data.DataTypeConflictHandler;
            import ghidra.program.model.data.StructureDataType;

            public class MakeEmpty extends GhidraScript {
                @Override protected void run() throws Exception {
                    currentProgram.getDataTypeManager().addDataType(new StructureDataType("Pre", 0), DataTypeConflictHandler.DEFAULT_HANDLER);
                }
            }
            """);

        var pre = await DefineAsync(bench, cSource: "struct Pre { int a; };");

        Assert.Equal((false, "differs"), Said(pre));
        Assert.Contains("Pre (1 bytes as it stands, 4 as stated; no field as it stands, field 0 int a as stated)", (string)ToolReply.Field(pre, "reason")!, StringComparison.Ordinal);
        Assert.Equal([("Pre", "Structure", 4, "replaced")], Types(await DefineAsync(bench, cSource: "struct Pre { int a; };", replace: true)));

        await DefineAsync(bench, cSource: "enum Mode { M_A = 1, M_B = 2 };");
        var mode = await DefineAsync(bench, cSource: "enum Mode { M_A = 1, M_B = 3 };");

        Assert.Equal((false, "differs"), Said(mode));
        Assert.Contains("Mode (constant M_B=2 as it stands, constant M_B=3 as stated)", (string)ToolReply.Field(mode, "reason")!, StringComparison.Ordinal);
        Assert.Equal((true, null), Said(await DefineAsync(bench, "Rec", [new(0, "int", "a"), new(4, "int", "b")])));
        Assert.Contains(
            "Rec (8 bytes as it stands, 6 as stated; field 4 int b as it stands, field 4 short b as stated)",
            (string)ToolReply.Field(await DefineAsync(bench, "Rec", [new(0, "int", "a"), new(4, "short", "b")]), "reason")!,
            StringComparison.Ordinal);
    }

    // Each holder of Inner the test below takes: as it is first stated, and as C beside the grown Inner.
    private static Task<object> FirstHolderAsync(PlacedBench bench, string holder) => holder switch
    {
        "Outer" => DefineAsync(bench, "Outer", [new(0, "Inner", "inner"), new(4, "int", "y")]),
        "Last" => DefineAsync(bench, "Last", [new(0, "int", "a"), new(4, "Inner", "inner")], size: 8),
        _ => DefineAsync(bench, cSource: HolderInC(holder)),
    };

    private static string HolderInC(string holder) => holder switch
    {
        "Outer" => "struct Outer { struct Inner inner; int y; };",
        "Last" => "struct Last { int a; struct Inner inner; };",
        "Flex" => "struct Flex { struct Inner inner; int n; char d[]; };",
        "Arr" => "struct Arr { struct Inner r[2]; int n; };",
        "TD" => "typedef struct Inner InnerT;\nstruct TD { InnerT i; int n; };",
        _ => "struct Head { struct Inner inner; int n; };",
    };

    // How the refusal names the field that holds Inner.
    private static string HoldingOf(string holder) => holder switch
    {
        "Arr" => "Arr holds Inner[2] as r at 0",
        "TD" => "TD holds InnerT as i at 0",
        _ => $"{holder} holds Inner as inner at ",
    };

    private static Task<string> TypedAtTableAsync(PlacedBench bench) =>
        bench.WithClientAsync(async client => (await client.GetDataAtAsync(TableAt, Ct)).DataType);

    // A replace that changed a type a struct holds by value left Ghidra to lay the holder out again by itself: a field cut
    // at the next one, a struct grown past the size its line states, a packed struct laid out around the type. No line
    // states that layout, so a replay refused the holder, and the set_type of it after. Room is no longer asked: the holder
    // is stated in the call that changes the type, and that call's line makes both.
    [Theory]
    [InlineData("Outer")] // unpacked, the next field in the way
    [InlineData("Last")] // unpacked, the type its last field, and a size stated
    [InlineData("Flex")] // packed, a zero-length member after the type
    [InlineData("Head")] // packed, its name before the type's, so it is written first
    [InlineData("Arr")] // through an array of the type
    [InlineData("TD")] // through a typedef of the type
    public async Task A_replace_that_changes_a_held_types_length_is_refused_until_the_holder_is_stated_beside_it_and_then_replays_whole(string holder)
    {
        await using var bench = Bench();
        await bench.OpenAsync();
        await DefineAsync(bench, "Inner", [new(0, "int", "x")]);
        Assert.Equal((true, null), Said(await FirstHolderAsync(bench, holder)));
        await SetTypeAsync(bench, TableAt, holder);
        var stood = await MembersAsync(bench, holder);

        var alone = await DefineAsync(bench, "Inner", [new(0, "int", "x"), new(4, "int", "z")], replace: true);

        Assert.Equal((false, "holder_not_stated"), Said(alone));
        Assert.Contains(HoldingOf(holder), (string)ToolReply.Field(alone, "reason")!, StringComparison.Ordinal);
        Assert.Equal([(0, "int", "x")], await MembersAsync(bench, "Inner"));
        Assert.Equal(stood, await MembersAsync(bench, holder));
        Assert.Equal(2, (await TypeLinesAsync(bench)).Count);

        var both = await DefineAsync(bench, cSource: "struct Inner { int x; int z; };\n" + HolderInC(holder), replace: true);

        Assert.Equal((true, null), Said(both));
        Assert.Equal(["replaced", "replaced"], Types(both).Where(type => type.Name is "Inner" || Equals(type.Name, holder)).Select(type => type.Outcome));
        var live = await MembersAsync(bench, holder);
        var typed = await TypedAtTableAsync(bench);
        Assert.Equal(holder, typed);

        await bench.RebuildAsync();
        var dry = await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun: true, ct: Ct);
        Assert.Empty(Bucket(dry, "failed"));
        var report = await bench.ReplayAsync();

        Assert.Empty(Bucket(report, "failed"));
        Assert.Equal((1, 1), (Bucket(report, "applied")["define_struct"], Bucket(report, "applied")["set_type"]));
        Assert.Equal([(0, "int", "x"), (4, "int", "z")], await MembersAsync(bench, "Inner"));
        Assert.Equal(live, await MembersAsync(bench, holder));
        Assert.Equal(typed, await TypedAtTableAsync(bench));
    }

    // What a holder's layout is made of decides which replace reaches it: every holder's is made of the type's length, a
    // packed one's of its alignment too, and a pointer's of neither.
    [Fact]
    public async Task A_replace_no_holders_layout_reads_goes_on_and_one_names_each_holder_it_reaches_in_turn()
    {
        await using var bench = Bench();
        await bench.OpenAsync();
        static string Reason(object reply) => (string)ToolReply.Field(reply, "reason")!;

        // The same length: the packed holder lays out as it stood.
        await DefineAsync(bench, "Inner", [new(0, "int", "x")]);
        await DefineAsync(bench, cSource: "struct Flex { struct Inner inner; int n; char d[]; };");
        var flex = await MembersAsync(bench, "Flex");
        Assert.Equal((true, null), Said(await DefineAsync(bench, "Inner", [new(0, "short", "lo"), new(2, "short", "hi")], replace: true)));
        Assert.Equal(flex, await MembersAsync(bench, "Flex"));

        // Held through a pointer only, a type grows and nothing holding it changes.
        await DefineAsync(bench, "Lone", [new(0, "int", "x")]);
        await DefineAsync(bench, "Pointing", [new(0, "Lone *", "lone")]);
        Assert.Equal((true, null), Said(await DefineAsync(bench, "Lone", [new(0, "int", "x"), new(4, "int", "z")], replace: true)));

        // A flexible array of a type has no length for the type's to change, and the packed struct ending in it stands.
        await DefineAsync(bench, "Cell", [new(0, "int", "x")]);
        await DefineAsync(bench, cSource: "struct Z { int n; struct Cell d[]; };");
        var z = await MembersAsync(bench, "Z");
        Assert.Equal((true, null), Said(await DefineAsync(bench, "Cell", [new(0, "int", "x"), new(4, "int", "z")], replace: true)));
        Assert.Equal(z, await MembersAsync(bench, "Z"));

        // A bitfield holds its type by value, as any field does.
        await DefineAsync(bench, cSource: "typedef int Word;\nstruct Bits { Word v : 3; int n; };");
        var bits = await DefineAsync(bench, cSource: "typedef short Word;", replace: true);
        Assert.Equal((false, "holder_not_stated"), Said(bits));
        Assert.Contains("Bits holds Word:3 as v at 0", Reason(bits), StringComparison.Ordinal);

        // From C, Al takes an int's alignment; by fields, none. An unpacked holder keeps its fields where they stand, and a
        // packed one would move them.
        await DefineAsync(bench, cSource: "struct Al { int v; };");
        await DefineAsync(bench, "Unpacked", [new(0, "char", "c"), new(4, "Al", "al")]);
        Assert.Equal((true, null), Said(await DefineAsync(bench, "Al", [new(0, "char[4]", "raw")], replace: true)));
        Assert.Equal((true, null), Said(await DefineAsync(bench, cSource: "struct Al { int v; };", replace: true)));
        await DefineAsync(bench, cSource: "struct Packed { char c; struct Al al; };");
        var moved = await DefineAsync(bench, "Al", [new(0, "char[4]", "raw")], replace: true);
        Assert.Equal((false, "holder_not_stated"), Said(moved));
        Assert.Contains("Packed holds Al as al at 4", Reason(moved), StringComparison.Ordinal);
        Assert.DoesNotContain("Unpacked", Reason(moved), StringComparison.Ordinal);

        // A holder of a holder is named in turn, and once the first is stated the rule asks the same of it.
        await DefineAsync(bench, "Core", [new(0, "int", "x")]);
        await DefineAsync(bench, cSource: "struct Mid { struct Core core; int m; };");
        await DefineAsync(bench, "Big", [new(0, "Mid", "mid"), new(8, "int", "b")]);
        const string GrownCore = "struct Core { int x; int z; };\nstruct Mid { struct Core core; int m; };";
        var deep = await DefineAsync(bench, "Core", [new(0, "int", "x"), new(4, "int", "z")], replace: true);
        Assert.Equal((false, "holder_not_stated"), Said(deep));
        Assert.Contains("Mid holds Core as core at 0, and in turn Big holds Mid as mid at 0", Reason(deep), StringComparison.Ordinal);
        var twoOfThree = await DefineAsync(bench, cSource: GrownCore, replace: true);
        Assert.Equal((false, "holder_not_stated"), Said(twoOfThree));
        Assert.Contains("Mid goes from 8 bytes to 12, and Big holds Mid as mid at 0", Reason(twoOfThree), StringComparison.Ordinal);
        Assert.DoesNotContain("holds Core", Reason(twoOfThree), StringComparison.Ordinal);
        Assert.Equal(
            (true, null),
            Said(await DefineAsync(bench, cSource: GrownCore + "\nstruct Big { struct Mid mid; int b; };", replace: true)));
        Assert.Equal([(0, "Mid", "mid"), (12, "int", "b")], await MembersAsync(bench, "Big"));
    }

    [Fact]
    public async Task A_source_one_of_whose_types_a_later_line_replaced_is_stated_again_around_the_later_layout()
    {
        await using var bench = Bench();
        await bench.OpenAsync();
        await DefineAsync(bench, cSource: "struct Pair { char tag; int value; };\nstruct Holder { struct Pair first; short last; };");
        // Pair keeps its length and alignment, so Holder, which holds it and is not stated here, stands as it did.
        var replaced = await DefineAsync(bench, cSource: "struct Pair { short tag; int value; };\nstruct Extra { struct Pair only; };", replace: true);
        Assert.Equal([("Extra", "Structure", 8, "created"), ("Pair", "Structure", 8, "replaced")], Types(replaced));
        // Extra holds the one Pair there is: the stated layout did not come in beside the standing one under another name.
        Assert.Equal(["Pair"], await bench.WithClientAsync(async client => (await client.ListDataTypesAsync("Pair", Ct)).Select(type => type.Name).ToList()));
        var holder = await MembersAsync(bench, "Holder");
        Assert.Equal([(0, "Pair", "first"), (8, "short", "last")], holder);

        // The program holds what the two lines made together, which the first line's own text no longer says.
        var standing = await bench.ReplayAsync();

        Assert.Equal(2, Bucket(standing, "existing")["define_struct"]);
        Assert.Empty(Bucket(standing, "conflict"));
        Assert.Empty(Bucket(standing, "applied"));

        await bench.RebuildAsync();
        var rebuilt = await bench.ReplayAsync();

        Assert.Equal(2, Bucket(rebuilt, "applied")["define_struct"]);
        Assert.Empty(Bucket(rebuilt, "conflict"));
        Assert.Equal([(0, "short", "tag"), (4, "int", "value")], await MembersAsync(bench, "Pair"));
        Assert.Equal(holder, await MembersAsync(bench, "Holder"));
        Assert.Equal(2, Bucket(await bench.ReplayAsync(), "existing")["define_struct"]);
    }

    [Fact]
    public async Task A_definition_that_cannot_be_made_is_refused_by_name_and_leaves_no_type_and_no_line()
    {
        await using var bench = Bench();
        await bench.OpenAsync();

        async Task<object?> RefusalAsync(string name, StructFieldEntry[] fields, int size = 0) =>
            ToolReply.Field(await DefineAsync(bench, name, fields, size), "refusal");

        Assert.Equal("unknown_type", await RefusalAsync("Rec6", [new(0, "no_such_type", "a")]));
        Assert.Equal("fields_overlap", await RefusalAsync("Rec6", [new(0, "int", "a"), new(2, "short", "b")]));
        Assert.Equal("past_size", await RefusalAsync("Rec6", ThreeShorts, size: 4));
        Assert.Equal("name_refused", await RefusalAsync("Rec 6", ThreeShorts));
        Assert.Equal("empty", await RefusalAsync("Rec6", []));
        await Assert.ThrowsAsync<McpException>(() => DefineAsync(bench, "Rec6", ThreeShorts, cSource: "struct Rec6 { short a; };"));
        await Assert.ThrowsAsync<McpException>(() => DefineAsync(bench));

        await Assert.ThrowsAsync<GhidraException>(() => MembersAsync(bench, "Rec6"));
        Assert.Empty(await TypeLinesAsync(bench));

        // A gap between fields and a tail past the last one are stated, not refused: the bytes stay undefined.
        var sparse = await DefineAsync(bench, "Sparse", [new(4, "short", "late")], size: 12);
        Assert.Equal([("Sparse", "Structure", 12, "created")], Types(sparse));
        Assert.Equal([(4, "short", "late")], (await MembersAsync(bench, "Sparse")).Where(member => member.Type != "undefined"));
    }

    [Fact]
    public async Task A_struct_on_a_program_opened_read_only_is_refused_and_makes_nothing()
    {
        await using var bench = Bench();
        await bench.OpenAsync(writable: false);

        await Assert.ThrowsAsync<McpException>(() => DefineAsync(bench, "Rec6", ThreeShorts));

        await Assert.ThrowsAsync<GhidraException>(() => MembersAsync(bench, "Rec6"));
    }
}

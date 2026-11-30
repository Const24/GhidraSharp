using System.Buffers.Binary;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Tests.Correctness;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// A struct made on an open program, on an image whose reader and table are written here: what set_type and the
/// decompiler make of it, what a second definition of the name meets, and what the journal keeps to make it again.
/// </summary>
[Trait("Category", "Integration")]
[Trait("Tier", "Correctness")]
[Collection("Ghidra servers")]
public sealed class StructDefinitionIntegrationTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private const string Reader = "0x2070";
    private const string TableAt = "0x20a0";

    private static readonly StructFieldEntry[] ThreeShorts = [new(0, "short", "a"), new(2, "short", "b"), new(4, "short", "c")];
    private static readonly StructFieldEntry[] AnIntAndAShort = [new(0, "int", "id"), new(4, "short", "c")];

    // The SH-2 image with a reader of the second record's middle word, and sixteen records of three words at 0x20a0.
    private static PlacedBench Bench()
    {
        var image = Sh2Image.Build();
        // The table's address is built from immediates: one read from a pool in writable memory is no constant to the decompiler.
        foreach (var (at, word) in new[] { (0x70, 0xE121), (0x72, 0x4118), (0x74, 0x71A0), (0x76, 0x8514), (0x78, 0x000B), (0x7A, 0x0009) })
        {
            // mov #0x21,r1; shll8 r1; add #-0x60,r1; mov.w @(8,r1),r0; rts; nop
            BinaryPrimitives.WriteUInt16BigEndian(image.AsSpan(at), (ushort)word);
        }
        for (var record = 0; record < 16; record++)
        {
            BinaryPrimitives.WriteUInt16BigEndian(image.AsSpan(0xA0 + (6 * record)), (ushort)record);
            BinaryPrimitives.WriteUInt16BigEndian(image.AsSpan(0xA2 + (6 * record)), (ushort)(0x100 + record));
            BinaryPrimitives.WriteUInt16BigEndian(image.AsSpan(0xA4 + (6 * record)), (ushort)(0x200 + record));
        }
        return new PlacedBench(image, Sh2Image.Language, Sh2Image.Base);
    }

    private static Task<object> DefineAsync(
        PlacedBench bench, string? name = null, StructFieldEntry[]? fields = null, int size = 0, string? cSource = null, bool replace = false) =>
        AnnotationTools.DefineStruct(bench.Sessions, bench.Journal, bench.ProgramId, name, fields, size, cSource, replace, Ct);

    private static Task<string> SetTypeAsync(PlacedBench bench, string address, string type) =>
        AnnotationTools.SetType(bench.Sessions, bench.Journal, bench.ProgramId, address, type, Ct);

    private static List<(object? Name, object? Kind, object? Size, object? Outcome)> Types(object reply) =>
        [.. ((IEnumerable<object>)ToolReply.Field(reply, "types")!).Select(row =>
            (ToolReply.Field(row, "name"), ToolReply.Field(row, "kind"), ToolReply.Field(row, "size"), ToolReply.Field(row, "outcome")))];

    private static (object? Defined, object? Refusal) Said(object reply) => (ToolReply.Field(reply, "defined"), ToolReply.Field(reply, "refusal"));

    private static Task<List<(int Offset, string Type, string Name)>> MembersAsync(PlacedBench bench, string type) =>
        bench.WithClientAsync(async client =>
            (await client.GetDataTypeAsync(type, Ct)).Members.Select(member => (member.Offset, member.DataType, member.FieldName)).ToList());

    private static async Task<List<MarkupEntry>> TypeLinesAsync(PlacedBench bench) =>
        [.. (await bench.Journal.ReadAsync(bench.Sha, Ct)).Where(line => line.Kind == "define_struct")];

    private static Dictionary<string, int> Bucket(object report, string bucket) =>
        new((IDictionary<string, int>)ToolReply.Field(report, bucket)!);

    [Fact]
    public async Task A_struct_stated_by_its_fields_is_a_type_set_type_names_and_the_decompiler_reads_by_field()
    {
        await using var bench = Bench();
        await bench.OpenAsync();
        await bench.WithClientAsync(client => client.DefineFunctionAsync(Reader, ct: Ct));

        // The two ways there were to say it: a name the program does not have, and the struct written out in its place.
        await Assert.ThrowsAsync<GhidraException>(() => SetTypeAsync(bench, TableAt, "Rec6[16]"));
        await Assert.ThrowsAsync<GhidraException>(() => SetTypeAsync(bench, TableAt, "struct { short a; short b; short c; }[16]"));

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

        // The dry run makes no type, and the set_type naming it is still what writing would apply.
        var dry = await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun: true, ct: Ct);
        Assert.Equal((1, 1), (Bucket(dry, "applied")["define_struct"], Bucket(dry, "applied")["set_type"]));
        Assert.Empty(Bucket(dry, "failed"));
        Assert.Contains("Counted as applied unchecked: 1,", (string)ToolReply.Field(dry, "note")!, StringComparison.Ordinal);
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

    private const string NextToTable = "0x20a8";
    private const string PastTable = "0x20b0";

    // The calls of a sequence, each taken live, and the types it leaves. Each round that ordered type lines by the types
    // they name met a sequence like one of these that it could not replay.
    private static async Task<string[]> TakeLiveAsync(PlacedBench bench, string sequence)
    {
        static async Task AcceptedAsync(Task<object> call) => Assert.Equal((true, null), Said(await call));
        switch (sequence)
        {
            case "held":
                await AcceptedAsync(DefineAsync(bench, "Inner", [new(0, "int", "x")]));
                await AcceptedAsync(DefineAsync(bench, "Outer", [new(0, "Inner", "inner"), new(8, "int", "y")]));
                await SetTypeAsync(bench, TableAt, "Outer");
                await AcceptedAsync(DefineAsync(bench, "Inner", [new(0, "short", "lo"), new(2, "short", "hi")], replace: true));
                return ["Inner", "Outer"];
            case "pointer":
            case "comment":
                await AcceptedAsync(DefineAsync(bench, "Inner", [new(0, "int", "x"), new(4, "int", "y")]));
                await AcceptedAsync(DefineAsync(bench, "Outer", [new(0, "Inner", "inner"), new(8, "int", "n")]));
                await SetTypeAsync(bench, TableAt, "Outer");
                // The same length, and Outer unpacked, so the alignment C gives Inner reaches no holder.
                await AcceptedAsync(DefineAsync(
                    bench,
                    cSource: sequence == "pointer"
                        ? "struct Inner { int x; struct Outer *o; };"
                        : "struct Inner { int x; unsigned int y; }; /* held by Outer */",
                    replace: true));
                return ["Inner", "Outer"];
            case "grown":
                await AcceptedAsync(DefineAsync(bench, "Rec", [new(0, "int", "a"), new(4, "int", "b")]));
                await SetTypeAsync(bench, TableAt, "Rec");
                await SetTypeAsync(bench, NextToTable, "int");
                await AcceptedAsync(DefineAsync(bench, "Rec", [new(0, "int", "a"), new(4, "int", "b"), new(8, "int", "c")], replace: true));
                return ["Rec"];
            case "retyped":
                await AcceptedAsync(DefineAsync(bench, "Rec", [new(0, "int", "a"), new(4, "int", "b")]));
                await SetTypeAsync(bench, PastTable, "int");
                await SetTypeAsync(bench, TableAt, "Rec");
                await SetTypeAsync(bench, NextToTable, "int");
                await AcceptedAsync(DefineAsync(bench, "Rec", [new(0, "int", "a"), new(4, "int", "b"), new(8, "int", "c")], replace: true));
                await SetTypeAsync(bench, PastTable, "Rec");
                return ["Rec"];
            case "named":
                await AcceptedAsync(DefineAsync(bench, "A", [new(0, "int", "a"), new(4, "int", "b")]));
                await AcceptedAsync(DefineAsync(bench, "B", [new(0, "A *", "p")]));
                await SetTypeAsync(bench, TableAt, "A");
                await SetTypeAsync(bench, NextToTable, "int");
                await AcceptedAsync(DefineAsync(bench, "A", [new(0, "int", "a"), new(4, "int", "b"), new(8, "int", "c")], replace: true));
                return ["A", "B"];
            case "completed":
                await AcceptedAsync(DefineAsync(bench, cSource: "struct H8 { struct Gone *g; int n; };"));
                await SetTypeAsync(bench, TableAt, "H8");
                await AcceptedAsync(DefineAsync(bench, cSource: "struct Gone { int a; short b; };"));
                await SetTypeAsync(bench, NextToTable, "Gone");
                return ["Gone", "H8"];
            case "completed_over_data":
                await AcceptedAsync(DefineAsync(bench, cSource: "typedef struct Opaque Handle;"));
                await SetTypeAsync(bench, TableAt, "Handle");
                await AcceptedAsync(DefineAsync(bench, cSource: "struct Opaque { int a; short b; };", replace: true));
                return ["Opaque"];
            case "shrunk":
                await AcceptedAsync(DefineAsync(bench, "Rec", [new(0, "int", "a"), new(4, "int", "b"), new(8, "int", "c")]));
                await AcceptedAsync(DefineAsync(bench, "Rec", [new(0, "int", "a"), new(4, "int", "b")], replace: true));
                await SetTypeAsync(bench, TableAt, "Rec");
                await SetTypeAsync(bench, NextToTable, "int");
                return ["Rec"];
            default:
                // Made with no line, as a script makes a type, so the set_type line naming it comes before any type line.
                await bench.WithClientAsync(client => client.DefineStructAsync("Rec6", [.. ThreeShorts.Select(f => new StructField(f.Offset, f.Type, f.Name))], ct: Ct));
                await SetTypeAsync(bench, TableAt, "Rec6");
                await AcceptedAsync(DefineAsync(bench, "Rec6", AnIntAndAShort, replace: true));
                return ["Rec6"];
        }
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
        Assert.Equal(Bucket(dry, "applied"), Bucket(report, "applied"));
        Assert.Equal(live, await StandingAsync(bench, types));
        Assert.Empty(Bucket(await bench.ReplayAsync(), "applied"));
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
        await Assert.ThrowsAsync<GhidraException>(() => bench.WithClientAsync(client => client.PreviewDataTypeAsync(NextToTable, "short", Ct)));
        Assert.Equal(HeldShort, await StandingAsync(bench, []));
        Assert.Equal(lines, (await bench.Journal.ReadAsync(bench.Sha, Ct)).Count);

        // The way out it names: Rec typed again takes its twelve bytes, the int with them.
        Assert.StartsWith("type applied", await SetTypeAsync(bench, TableAt, "Rec"), StringComparison.Ordinal);
        Assert.StartsWith("0x20a0: Rec of 12\n", await StandingAsync(bench, []), StringComparison.Ordinal);
    }

    // The place at 0x20a8 is typed before a replace that grows the type of the data before it, and again after, as a server
    // before the refusal above let a caller do after a read. Folded to its last line, the place stood empty when the replace
    // came, Rec took the int's bytes, and the later line cleared Rec with nothing failed.
    [Theory]
    [InlineData("int")]
    [InlineData("short")]
    public async Task A_place_typed_on_both_sides_of_a_replace_replays_its_line_before_the_replace_and_loses_no_data(string later)
    {
        await using var bench = Bench();
        await bench.OpenAsync();
        await DefineAsync(bench, "Rec", [new(0, "int", "a"), new(4, "int", "b")]);
        await SetTypeAsync(bench, TableAt, "Rec");
        await SetTypeAsync(bench, NextToTable, "int");
        await DefineAsync(bench, "Rec", [new(0, "int", "a"), new(4, "int", "b"), new(8, "int", "c")], replace: true);
        // The line such a server wrote for the call.
        await bench.Journal.AppendSetTypeAsync(bench.Sha, NextToTable, "/" + later, "data", "int", later);

        await bench.RebuildAsync();
        var report = await bench.ReplayAsync();

        Assert.Equal(HeldShort, await StandingAsync(bench, []));
        Assert.Empty(Bucket(report, "conflict"));
        if (later == "int")
        {
            Assert.Empty(Bucket(report, "failed"));
            Assert.Equal(1, Bucket(report, "existing")["set_type"]);
        }
        else
        {
            Assert.Equal(1, Bucket(report, "failed")["set_type"]);
            var row = Assert.Single(((Page<ReplayRow>)ToolReply.Field(report, "rows")!).Items);
            Assert.Contains("Rec at 000020a0 holds 8 of its 12 bytes", row.Detail, StringComparison.Ordinal);
        }
        Assert.Empty(Bucket(await bench.ReplayAsync(), "applied"));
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

using System.Buffers.Binary;
using Const24.GhidraSharp.Mcp.Markup;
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

    [Fact]
    public async Task A_struct_holding_a_type_replaced_after_it_gets_both_back_in_one_replay_of_a_rebuilt_store()
    {
        await using var bench = Bench();
        await bench.OpenAsync();
        await DefineAsync(bench, "Inner", [new(0, "int", "x")]);
        await DefineAsync(bench, "Outer", [new(0, "Inner", "inner"), new(8, "int", "y")]);
        await SetTypeAsync(bench, TableAt, "Outer");
        // The replace drops Inner's first line, and its last stands after the line of Outer, which holds it.
        await DefineAsync(bench, "Inner", [new(0, "int", "x"), new(4, "int", "z")], replace: true);
        var outer = await MembersAsync(bench, "Outer");

        await bench.RebuildAsync();
        var dry = await AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun: true, ct: Ct);

        Assert.Equal((2, 1), (Bucket(dry, "applied")["define_struct"], Bucket(dry, "applied")["set_type"]));
        Assert.Empty(Bucket(dry, "failed"));

        var report = await bench.ReplayAsync();

        Assert.Equal((2, 1), (Bucket(report, "applied")["define_struct"], Bucket(report, "applied")["set_type"]));
        Assert.Empty(Bucket(report, "failed"));
        Assert.Equal([(0, "int", "x"), (4, "int", "z")], await MembersAsync(bench, "Inner"));
        Assert.Equal(outer, await MembersAsync(bench, "Outer"));
        Assert.Equal("Outer", await bench.WithClientAsync(async client => (await client.GetDataAtAsync(TableAt, Ct)).DataType));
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
    }

    // A replace that grew a type a struct holds by value, the next field in the way, left the field cut to its old room: a
    // layout no definition states, so a replay of the journal refused the holder as overlapping and its set_type after it.
    [Fact]
    public async Task A_replace_that_leaves_a_holder_no_room_is_refused_and_the_way_round_it_replays_whole()
    {
        await using var bench = Bench();
        await bench.OpenAsync();
        await DefineAsync(bench, "Inner", [new(0, "int", "x")]);
        await DefineAsync(bench, "Outer", [new(0, "Inner", "inner"), new(4, "int", "y")]);
        await SetTypeAsync(bench, TableAt, "Outer");
        StructFieldEntry[] grown = [new(0, "int", "x"), new(4, "int", "z")];

        var tight = await DefineAsync(bench, "Inner", grown, replace: true);

        Assert.Equal((false, "no_room"), Said(tight));
        Assert.Contains("Outer holds Inner inner at 0 in 4 bytes, and it would be 8", (string)ToolReply.Field(tight, "reason")!, StringComparison.Ordinal);
        Assert.Equal([(0, "int", "x")], await MembersAsync(bench, "Inner"));
        Assert.Equal([(0, "Inner", "inner"), (4, "int", "y")], await MembersAsync(bench, "Outer"));
        Assert.Equal(2, (await TypeLinesAsync(bench)).Count);

        // The way round in one call: the holder stated again with room, beside the type. The other, the holder first, is the
        // journal of the test above.
        var both = await DefineAsync(bench, cSource: "struct Inner { int x; int z; };\nstruct Outer { struct Inner inner; int y; };", replace: true);

        Assert.Equal((true, null), Said(both));
        Assert.Equal([("Inner", "Structure", 8, "replaced"), ("Outer", "Structure", 12, "replaced")], Types(both));
        Assert.Equal([(0, "Inner", "inner"), (8, "int", "y")], await MembersAsync(bench, "Outer"));

        // Outer now stands packed, as C source lays a struct out: a type it holds grows, and it lays itself out again, as its
        // line does on a replay.
        StructFieldEntry[] grownAgain = [.. grown, new(8, "int", "w")];
        Assert.Equal((true, null), Said(await DefineAsync(bench, "Inner", grownAgain, replace: true)));
        var outer = await MembersAsync(bench, "Outer");
        Assert.Equal([(0, "Inner", "inner"), (12, "int", "y")], outer);

        await bench.RebuildAsync();
        var report = await bench.ReplayAsync();

        Assert.Empty(Bucket(report, "failed"));
        Assert.Equal((2, 1), (Bucket(report, "applied")["define_struct"], Bucket(report, "applied")["set_type"]));
        Assert.Equal([(0, "int", "x"), (4, "int", "z"), (8, "int", "w")], await MembersAsync(bench, "Inner"));
        Assert.Equal(outer, await MembersAsync(bench, "Outer"));
        Assert.Equal("Outer", await bench.WithClientAsync(async client => (await client.GetDataAtAsync(TableAt, Ct)).DataType));
    }

    [Fact]
    public async Task A_source_one_of_whose_types_a_later_line_replaced_is_stated_again_around_the_later_layout()
    {
        await using var bench = Bench();
        await bench.OpenAsync();
        await DefineAsync(bench, cSource: "struct Pair { char tag; int value; };\nstruct Holder { struct Pair first; short last; };");
        var replaced = await DefineAsync(bench, cSource: "struct Pair { char tag; short value; };\nstruct Extra { struct Pair only; };", replace: true);
        Assert.Equal([("Extra", "Structure", 4, "created"), ("Pair", "Structure", 4, "replaced")], Types(replaced));
        // Extra holds the one Pair there is: the stated layout did not come in beside the standing one under another name.
        Assert.Equal(["Pair"], await bench.WithClientAsync(async client => (await client.ListDataTypesAsync("Pair", Ct)).Select(type => type.Name).ToList()));
        var holder = await MembersAsync(bench, "Holder");
        Assert.Equal([(0, "Pair", "first"), (4, "short", "last")], holder);

        // The program holds what the two lines made together, which the first line's own text no longer says.
        var standing = await bench.ReplayAsync();

        Assert.Equal(2, Bucket(standing, "existing")["define_struct"]);
        Assert.Empty(Bucket(standing, "conflict"));
        Assert.Empty(Bucket(standing, "applied"));

        await bench.RebuildAsync();
        var rebuilt = await bench.ReplayAsync();

        Assert.Equal(2, Bucket(rebuilt, "applied")["define_struct"]);
        Assert.Empty(Bucket(rebuilt, "conflict"));
        Assert.Equal([(0, "char", "tag"), (2, "short", "value")], await MembersAsync(bench, "Pair"));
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

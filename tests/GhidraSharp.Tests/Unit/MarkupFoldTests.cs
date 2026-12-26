using Const24.GhidraSharp.Mcp.Markup;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>The journal as intent, read through the reader that real files go through.</summary>
public sealed class MarkupFoldTests : IDisposable
{
    private const string Sha = "0000000000000000000000000000000000000000000000000000000000000000";

    private readonly string _root = Directory.CreateTempSubdirectory("ghs_fold_").FullName;

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private async Task<JournalFold> FoldAsync(params string[] lines)
    {
        using var journal = new MarkupJournal(_root);
        await File.WriteAllLinesAsync(journal.PathFor(Sha), lines, TestContext.Current.CancellationToken);
        return MarkupFold.Of([.. (await journal.ReadAsync(Sha, TestContext.Current.CancellationToken)).Select(WithItsEnd)]);

        // The engine's word for where a line's bytes end, which a replay asks before it folds: these addresses count bytes.
        static MarkupEntry WithItsEnd(MarkupEntry line) => line.DetailCount("length") is > 0 and var length && line.Address is { } address
            ? line with { LastAddress = (MarkupFold.Offset(address) + (ulong)length - 1).ToString("x", System.Globalization.CultureInfo.InvariantCulture) }
            : line;
    }

    private static string Rename(string address, string? old, string name, string actor = "agent") =>
        $$"""{"v":2,"ts":"t","kind":"rename","actor":"{{actor}}","address":"{{address}}","old":{{Quoted(old)}},"new":"{{name}}"}""";

    private static string Comment(string address, string slot, string? old, string text) =>
        $$"""{"v":2,"ts":"t","kind":"comment","actor":"agent","address":"{{address}}","slot":"{{slot}}","old":{{Quoted(old)}},"new":"{{text}}"}""";

    private static string Bookmark(string address, string category, string note, string? old = null, string type = "Note") =>
        $$"""{"v":2,"ts":"t","kind":"bookmark","actor":"agent","address":"{{address}}","type":"{{type}}","category":"{{category}}","old":{{Quoted(old)}},"new":"{{note}}"}""";

    private static string SetType(string address, string name, int length = 1) =>
        $$"""{"v":2,"ts":"t","kind":"set_type","actor":"agent","address":"{{address}}","resolved":"/{{name}}","displaced":"none","old":null,"new":"{{name}}","length":{{length}}}""";

    private static string SetTypeOver(string address, string name, string displaced, string? old, int length) =>
        $$"""{"v":2,"ts":"t","kind":"set_type","actor":"agent","address":"{{address}}","resolved":"/{{name}}","displaced":"{{displaced}}","old":{{Quoted(old)}},"new":"{{name}}","length":{{length}}}""";

    private static string Define(string address, string name) =>
        $$"""{"v":2,"ts":"t","kind":"define_function","actor":"agent","address":"{{address}}","old":null,"new":"{{name}}"}""";

    private static string DefineStub(string address, string target) =>
        $$"""{"v":2,"ts":"t","kind":"define_function","actor":"agent","address":"{{address}}","old":null,"new":"thunk_FUN_{{target}}","stub_of":"{{target}}"}""";

    private static string Struct(string name, string field) =>
        $$"""{"v":2,"ts":"t","kind":"define_struct","actor":"agent","name":"{{name}}","fields":[{"offset":0,"type":"{{field}}","name":"a"}],"size":0,"source":null,"types":["/{{name}}"],"old":null,"new":"{{name}}"}""";

    private static string Source(string source, params string[] types) =>
        $$"""{"v":2,"ts":"t","kind":"define_struct","actor":"agent","name":null,"fields":null,"size":null,"source":"{{source}}","types":[{{string.Join(",", types.Select(Quoted))}}],"old":null,"new":"n"}""";

    private static string Mark(string kind) => $$"""{"v":2,"ts":"t","kind":"{{kind}}","actor":"agent"}""";

    private static string Replayed(bool completed) =>
        $$"""{"v":2,"ts":"t","kind":"replay","actor":"agent","completed":{{(completed ? "true" : "false")}},"applied":1}""";

    private static string Quoted(string? value) => value is null ? "null" : $"\"{value}\"";

    [Fact]
    public async Task The_last_line_at_a_place_wins_and_the_values_before_it_are_its_past()
    {
        var fold = await FoldAsync(Rename("10", "FUN_00000010", "first"), Rename("10", "first", "second"));

        var edit = Assert.Single(fold.Edits);
        Assert.Equal("second", edit.Wanted);
        Assert.Equal(["FUN_00000010", "first"], edit.HeldEarlier);
        Assert.Equal(1, fold.Superseded);
    }

    [Fact]
    public async Task An_empty_comment_means_cleared_rather_than_nothing_to_do()
    {
        var fold = await FoldAsync(Comment("10", "Pre", null, "words"), Comment("10", "Pre", "words", ""));

        var edit = Assert.Single(fold.Edits);
        Assert.Equal("", edit.Wanted);
        Assert.Contains("words", edit.HeldEarlier);
    }

    [Fact]
    public async Task A_comment_type_and_a_bookmark_category_are_part_of_the_place()
    {
        var fold = await FoldAsync(
            Comment("10", "Pre", null, "a"), Comment("10", "Post", null, "b"),
            Bookmark("10", "one", "c"), Bookmark("10", "two", "d"));

        Assert.Equal(4, fold.Edits.Count);
        Assert.Equal(0, fold.Superseded);
    }

    [Fact]
    public async Task Two_spellings_of_an_address_are_one_place()
    {
        var fold = await FoldAsync(Rename("0x00D7030", null, "first"), Rename("d7030", "first", "second"));

        Assert.Equal("second", Assert.Single(fold.Edits).Wanted);
    }

    // A line in a form this version does not write says nothing a replay reads: it is named by its kind, its place in the
    // journal and its address, and folds into no edit (D219).
    [Theory]
    [InlineData("""{"ts":"t","sha256":"x","actor":"agent","tool":"comment","action":"comment","address":"0x10","old":null,"new":"words"}""", "comment", "format_1", null)]
    [InlineData("""{"ts":"t","sha256":"x","actor":"agent","tool":"bookmark","action":"bookmark","address":"0x10","old":null,"new":"note"}""", "bookmark", "format_1", null)]
    // 0.7.0's second bookmark at a place, which replaced the note there.
    [InlineData("""{"ts":"t","sha256":"x","actor":"agent","tool":"bookmark","action":"bookmark","address":"0x10","old":"note","new":"other note"}""", "bookmark", "format_1", null)]
    [InlineData("""{"ts":"t","sha256":"x","actor":"agent","tool":"set_type","action":"set_type","address":"0x10","old":"undefined","new":"int"}""", "set_type", "format_1", null)]
    [InlineData("""{"ts":"t","sha256":"x","actor":"agent","tool":"rename","action":"rename","address":"0x10","old":null,"new":"name"}""", "rename", "format_1", null)]
    [InlineData("""{"v":3,"ts":"t","kind":"rename","actor":"agent","address":"10","old":null,"new":"name"}""", "rename", "other_format", null)]
    // The correction rc.1 and rc.2 documented, with no text and with text, from a person and under this server's actor.
    [InlineData("""{"v":2,"ts":"t","kind":"correction","actor":"you","of":"comment","address":"10","slot":"Pre"}""", "correction", "other_kind", null)]
    [InlineData("""{"v":2,"ts":"t","kind":"correction","actor":"agent","of":"comment","address":"10","slot":"Pre","text":"words"}""", "correction", "other_kind", null)]
    // A release candidate's set_type line and rc.2's clear_data line, neither of which wrote a length.
    [InlineData("""{"v":2,"ts":"t","kind":"set_type","actor":"agent","address":"10","resolved":"/int","displaced":"none","old":null,"new":"int","source_revision":"9d99ba9f3f0148c6014dbd514e0f21d5cf52a134"}""", "set_type", "missing_field", "length")]
    [InlineData("""{"v":2,"ts":"t","kind":"set_type","actor":"agent","address":"10","resolved":"/undefined","displaced":"data","old":"int","new":"undefined"}""", "set_type", "missing_field", "length")]
    [InlineData("""{"v":2,"ts":"t","kind":"comment","actor":"agent","address":"10","old":null,"new":"words"}""", "comment", "missing_field", "slot")]
    [InlineData("""{"v":2,"ts":"t","kind":"bookmark","actor":"agent","address":"10","type":"Note","old":null,"new":"note"}""", "bookmark", "missing_field", "category")]
    public async Task A_line_in_a_form_this_version_does_not_write_is_named_and_folds_into_no_edit(string line, string kind, string reason, string? field)
    {
        var fold = await FoldAsync(Rename("20", null, "kept"), line);

        Assert.Equal([new OtherFormLine(kind, "10", 1, reason, field)], fold.InOtherForm!);
        Assert.Equal("20", Assert.Single(fold.Edits).Address);
        Assert.Equal((2, 0, 0, 0), (fold.Entries, fold.Records, fold.Damaged, fold.Superseded));
    }

    [Fact]
    public async Task A_line_by_another_actor_is_not_intent()
    {
        var fold = await FoldAsync(Rename("10", null, "chosen"), Rename("10", "displaced", "chosen", actor: "replay"));

        Assert.Equal("chosen", Assert.Single(fold.Edits).Wanted);
        Assert.Empty(fold.Edits[0].HeldEarlier);
        Assert.Equal(1, fold.Records);
    }

    [Fact]
    public async Task A_run_of_analyze_is_counted_apart_and_holds_no_intent()
    {
        var fold = await FoldAsync(
            Rename("10", null, "first"),
            """{"v":2,"ts":"t","kind":"analyze","actor":"agent","start":null,"end":null,"functions_before":1,"functions_after":2}""");

        Assert.Equal("first", Assert.Single(fold.Edits).Wanted);
        Assert.Equal((1, 1), (fold.Records, fold.Analyses));
    }

    [Fact]
    public async Task Every_line_is_accounted_for()
    {
        var fold = await FoldAsync(
            """{"v":2,"ts":"t","kind":"import","actor":"agent","base":"1000"}""",
            Rename("10", null, "first"),
            Rename("10", "first", "second"),
            """{"v":2,"ts":"t","kind":"run_script","actor":"agent","source":"scripts/a.java","args":[]}""",
            """{"v":2,"ts":"t","kind":"script_result","actor":"agent","source":"scripts/a.java","outcome":"ok"}""",
            """{"v":2,"ts":"t","kind":"save","actor":"agent"}""",
            "not json",
            """{"v":2,"ts":"t","kind":"rename","actor":"agent","new":"nowhere"}""",
            Comment("20", "Eol", null, "words"),
            Struct("Rec", "short"),
            Struct("Rec", "int"),
            Struct("Other", "int"),
            """{"v":2,"ts":"t","kind":"define_struct","actor":"agent","types":["/Nothing"],"new":"Nothing"}""",
            """{"ts":"t","sha256":"x","actor":"agent","tool":"run_script","action":"run_script","new":"a.java"}""",
            """{"v":2,"ts":"t","kind":"correction","actor":"you","of":"comment","address":"20","slot":"Eol"}""");

        Assert.Equal(15, fold.Entries);
        // A superseded type line stays among the types, where a replay states it, and is counted as superseded alone.
        Assert.Equal(
            fold.Entries,
            fold.Edits.Count + fold.Types.Count(type => !type.Superseded) + fold.Scripts.Count + fold.InOtherForm!.Count
            + fold.Records + fold.Damaged + fold.Superseded);
        Assert.Equal([13, 14], fold.InOtherForm!.Select(line => line.Line));
        Assert.Equal(3, fold.Damaged);
        Assert.Equal(2, fold.Superseded);
    }

    [Fact]
    public async Task A_type_is_decided_by_its_last_line_with_the_lines_before_as_its_past_and_every_line_stays_where_it_stands()
    {
        var fold = await FoldAsync(Struct("Rec", "short"), SetType("20", "Rec"), Struct("Other", "char"), Struct("Rec", "int"));

        Assert.Equal(
            [("Rec", "short", true, 0), ("Other", "char", false, 2), ("Rec", "int", false, 3)],
            fold.Types.Select(type => (type.Definition.Name, type.Definition.Fields[0].Type, type.Superseded, type.Line)));
        var rec = fold.Types[2];
        Assert.Equal((new StructField(0, "int", "a"), 0, null), (Assert.Single(rec.Definition.Fields), rec.Definition.Size, rec.Definition.Source));
        Assert.Equal(["/Rec"], rec.Types);
        Assert.Equal("short", Assert.Single(Assert.Single(rec.HeldEarlier).Fields).Type);
        Assert.Equal(["/Rec"], fold.Types[0].StatedLater);
        Assert.Empty(fold.Types[1].HeldEarlier);
        Assert.Equal(1, fold.Superseded);
        // The type line is no edit at a place: the set_type line alone is, with its place in the journal between them.
        var setType = Assert.Single(fold.Edits);
        Assert.Equal(("set_type", 1), (setType.Kind, setType.Line));
    }

    // Each line was taken live in the journal's order. A line holding a type whose first line a replace superseded, and
    // a replace naming that holder, name each other: no order computed from the names replays them, and the journal's does.
    [Fact]
    public async Task Type_lines_keep_the_journals_order_where_they_name_each_other()
    {
        var fold = await FoldAsync(
            Struct("Inner", "int"),
            Struct("Outer", "Inner"),
            SetType("20", "Outer"),
            Source("struct Inner { int x; struct Outer *o; };", "/Inner"));

        Assert.Equal(
            [("/Inner", true, 0), ("/Outer", false, 1), ("/Inner", false, 3)],
            fold.Types.Select(type => (type.Types.Single(), type.Superseded, type.Line)));
        Assert.Equal(2, Assert.Single(fold.Edits).Line);
    }

    // A type line can change a length, and data it lays out again grows as far as what stands after it then lets it, so in
    // a journal holding a type line each set_type line is a step of its own, in the journal's order, and none is superseded.
    [Fact]
    public async Task In_a_journal_holding_a_type_line_each_set_type_line_is_a_step_of_its_own()
    {
        var fold = await FoldAsync(
            Struct("Rec", "int"),
            SetType("20", "Rec"),
            SetType("28", "int"),
            SetType("28", "short"),
            Struct("Rec", "short"),
            SetType("28", "int"),
            SetType("30", "int"),
            SetType("30", "short"),
            Rename("20", null, "a"),
            Rename("20", "a", "b"));

        Assert.True(fold.InJournalOrder);
        Assert.Equal(
            [("set_type", "20", "Rec", 1), ("set_type", "28", "int", 2), ("set_type", "28", "short", 3), ("set_type", "28", "int", 5),
             ("set_type", "30", "int", 6), ("set_type", "30", "short", 7), ("rename", "20", "b", 9)],
            fold.Edits.Select(edit => (edit.Kind, edit.Address, edit.Wanted, edit.Line)));
        // The rename at 8, and the type line at 0, whose one type the line at 4 states again.
        Assert.Equal(2, fold.Superseded);
        Assert.Equal(
            fold.Entries,
            fold.Edits.Count + fold.Types.Count(type => !type.Superseded) + fold.Scripts.Count + fold.InOtherForm!.Count
            + fold.Records + fold.Damaged + fold.Superseded);
        Assert.Equal(["int", "short"], fold.Edits[3].HeldEarlier);

        // With no type line a place folds to its last line, as journals before type lines were read.
        var untyped = await FoldAsync(SetType("28", "int"), SetType("28", "short"), SetType("30", "int"));

        Assert.False(untyped.InJournalOrder);
        Assert.Equal([("28", "short"), ("30", "int")], untyped.Edits.Select(edit => (edit.Address, edit.Wanted)));
        Assert.Equal(1, untyped.Superseded);
    }

    // What a step's clear took, which a replay compares the store with: the places its old names, the unit straddling the
    // place among them, and each place the journal types inside the bytes its length gives, past the names the old stops at.
    [Fact]
    public async Task A_set_type_step_says_which_places_its_clear_took_and_whether_it_only_laid_its_place_again()
    {
        var fold = await FoldAsync(
            Struct("Rec", "int"),
            SetTypeOver("40", "int", "none", null, 4),
            SetTypeOver("1e", "int", "none", null, 4),
            SetTypeOver("24", "short", "none", null, 2),
            SetTypeOver("20", "Rec", "data", "int at 1e, short at 24 and 1 more", 0x24),
            SetTypeOver("40", "int", "data", "int", 4),
            SetTypeOver("40", "short", "data", "int", 2));

        Assert.Equal(
            [("40", "", false), ("1e", "20", false), ("24", "", false), ("20", "1e 24 40", false), ("40", "", true), ("40", "", false)],
            fold.Edits.Select(edit => (edit.Address, string.Join(' ', edit.ClearedAt!), edit.Repeated)));
    }

    // Every line of the journal is one of the edits, of the types not superseded, of the scripts or in a count.
    private static void AssertAccountedFor(JournalFold fold) => Assert.Equal(
        fold.Entries,
        fold.Edits.Count + fold.Types.Count(type => !type.Superseded) + fold.Scripts.Count + fold.InOtherForm!.Count
        + fold.Records + fold.Damaged + fold.Superseded);

    // The program took the lines after the lost one without it, so that is the order they meet what they met live in (D276).
    [Fact]
    public async Task A_line_no_save_reached_goes_after_the_lines_taken_without_it()
    {
        string[] lost =
        [
            Struct("Rec", "int"), Mark("save_attempt"), Mark("save"), SetType("30", "int", 4), Mark("writable_open"), SetType("20", "Rec", 4), Mark("save"),
        ];

        var fold = await FoldAsync(lost);

        Assert.Equal([0, 5, 3], fold.Steps!);
        Assert.Equal(0, fold.Superseded);
        AssertAccountedFor(fold);

        // A second loss: the line it took was taken without the first lost one too, and goes ahead of it.
        Assert.Equal([0, 5, 7, 3], (await FoldAsync([.. lost, SetType("40", "int", 4), Mark("writable_open")])).Steps!);
        // A project built again holds none of them, and gets them in the order the last one took them.
        Assert.Equal([0, 5, 3], (await FoldAsync([.. lost, Mark("import"), Mark("writable_open")])).Steps!);
        // Nobody knows how a save ended that no line says ended, so what it was sent after counts as held.
        Assert.Equal(
            [0, 1, 4],
            (await FoldAsync(Struct("Rec", "int"), SetType("30", "int", 4), Mark("save_attempt"), Mark("writable_open"), SetType("20", "Rec", 4))).Steps!);
    }

    // The later line is the journal's last word on those bytes, or on that type: replayed after it, the lost one would take
    // what the program holds.
    [Fact]
    public async Task A_lost_line_whose_bytes_or_type_a_line_taken_without_it_took_is_superseded()
    {
        var fold = await FoldAsync(
            Struct("Rec", "int"),
            Mark("save"),
            SetType("20", "int[2]", 8), // the short at 26 is laid on its last bytes
            SetType("28", "int", 4), // and beside this one
            SetTypeOver("20", "int[2]", "data", "int[2]", 8), // a repeat of the first, as far
            Struct("Rec", "short"),
            Source("struct Rec { int x; }; struct Own { int y; };", "/Rec", "/Own"),
            Mark("writable_open"),
            SetType("26", "short", 2),
            Struct("Rec", "char"));

        Assert.Equal([0, 8, 9, 3, 6], fold.Steps!);
        Assert.Equal([2, 4], fold.Overtaken!.Select(edit => edit.Line));
        // The two set_type lines, and the two type lines whose every type the last one states again.
        Assert.Equal(4, fold.Superseded);
        AssertAccountedFor(fold);
        // The source states Own alone, around Rec as the line taken without it left it.
        Assert.Equal((6, "/Rec", false), fold.Types.Where(type => type.Line == 6).Select(type => (type.Line, Assert.Single(type.StatedWithoutIt!), type.Superseded)).Single());

        // Where the line that reached those bytes is a repeat's first, the repeat lays them itself.
        var again = await FoldAsync(
            Struct("Rec", "int"), Mark("save"), SetType("20", "Rec", 8), Struct("Rec", "short"), SetTypeOver("20", "Rec", "data", "Rec", 2),
            Mark("writable_open"), SetType("24", "int", 4));

        Assert.Equal([0, 6, 3, 4], again.Steps!);
        Assert.False(again.Edits.Single(edit => edit.Line == 4).Repeated);
    }

    // A journal with no line lost between lines that were not replays as it always did, a type line's steps in its order,
    // and so does one whose lost lines a replay brought back: from there on the program held them.
    [Fact]
    public async Task Lines_keep_their_order_where_nothing_was_taken_after_the_loss_and_where_a_completed_replay_brought_them_back()
    {
        string[] taken = [Struct("Rec", "int"), SetType("20", "Rec", 4), SetType("20", "int[2]", 8), SetType("24", "short", 2), Struct("Rec", "short")];

        Assert.Equal([0, 1, 2, 3, 4], (await FoldAsync(taken)).Steps!);
        foreach (var end in new[] { new[] { Mark("writable_open") }, [Mark("save"), Mark("import"), Mark("writable_open")], [Mark("import"), Mark("writable_open")] })
        {
            var fold = await FoldAsync([.. taken, .. end]);
            Assert.Equal([0, 1, 2, 3, 4], fold.Steps!);
            Assert.Empty(fold.Overtaken!);
        }

        string[] lost = [Struct("Rec", "int"), Mark("save"), SetType("30", "int", 4), Mark("writable_open"), SetType("20", "Rec", 4)];
        var back = await FoldAsync([.. lost, Replayed(completed: true), SetType("30", "short", 2)]);

        Assert.Equal([0, 4, 2, 6], back.Steps!);
        Assert.Equal(0, back.Superseded);
        // A pass cut off may have left it out, so the short was taken without it for all the journal says.
        Assert.Equal([0, 4, 6], (await FoldAsync([.. lost, Replayed(completed: false), SetType("30", "short", 2)])).Steps!);
        // What a replay brought back is as unsaved as any edit.
        Assert.Equal([0, 7, 4, 2], (await FoldAsync([.. lost, Replayed(completed: true), Mark("writable_open"), SetType("40", "int", 4)])).Steps!);
    }

    // A line the pass left is still not in the program, so what a session takes from there on is taken without it: read as brought
    // back, the line stood ahead of a short typed since, and every pass laid both again (D276).
    [Fact]
    public async Task Lines_a_completed_replay_left_stay_behind_the_lines_taken_since()
    {
        string[] lost =
        [
            Struct("Rec", "int"), Mark("save"), SetType("20", "Rec", 4), SetType("40", "int", 4), Mark("writable_open"), SetType("30", "int", 4),
        ];
        const string LeftTheFirst = """{"v":2,"ts":"t","kind":"replay","actor":"agent","completed":true,"applied":1,"left":[2]}""";

        var fold = await FoldAsync([.. lost, LeftTheFirst, SetType("50", "short", 2)]);

        Assert.Equal([0, 5, 3, 7, 2], fold.Steps!);
        Assert.Equal(4, fold.HeldSteps);
        Assert.DoesNotContain("50", fold.Edits.Single(edit => edit.Line == 2).ClearedAt!);
        AssertAccountedFor(fold);
        // A later pass that lays it brings it back, behind what was taken without it.
        Assert.Equal([0, 5, 3, 7, 2], (await FoldAsync([.. lost, LeftTheFirst, SetType("50", "short", 2), Replayed(completed: true)])).Steps!);
        Assert.Equal(5, (await FoldAsync([.. lost, LeftTheFirst, SetType("50", "short", 2), Replayed(completed: true)])).HeldSteps);
        // One laid on its bytes since is the journal's last word there.
        Assert.Equal([0, 5, 3, 7], (await FoldAsync([.. lost, LeftTheFirst, SetType("20", "short", 2)])).Steps!);
    }

    // The int[2] at 24 took the short at 2a, and the one at 20 took it: superseded by the int at 20, that one takes both with it.
    [Fact]
    public async Task A_superseded_line_takes_with_it_those_whose_data_its_word_had_taken()
    {
        string[] taken =
        [
            Struct("Rec", "int"), SetType("2a", "short", 2), Mark("save"),
            SetTypeOver("24", "int[2]", "data", "short at 0000002a", 8), SetTypeOver("20", "int[2]", "data", "int[2] at 00000024", 8), SetType("28", "short", 2),
        ];

        // The program holds the short a save reached, and lacks it on a project built again.
        Assert.Equal([0, 1, 7, 5], (await FoldAsync([.. taken, Mark("writable_open"), SetType("20", "int", 4)])).Steps!);
        Assert.Equal([8, 0, 5], (await FoldAsync([.. taken, Mark("save"), Mark("import"), SetType("20", "int", 4)])).Steps!);
        // A repeat had taken nothing, so the line it repeats stays where the longer data of the two is superseded.
        Assert.Equal(
            [0, 5, 2],
            (await FoldAsync(
                Struct("Rec", "int"), Mark("save"), SetType("20", "Rec", 4), SetTypeOver("20", "Rec", "data", "Rec", 8), Mark("writable_open"), SetType("24", "int", 4))).Steps!);
    }

    // What keeps a line back need not be data in its way: refused, or in conflict with a value the program keeps, it counted as held
    // from then on, one a save had reached before the pass among them, and broke the run of held lines at every pass (D276).
    [Fact]
    public async Task A_line_a_completed_replay_did_not_lay_is_held_no_more_though_a_save_had_reached_it()
    {
        string[] saved = [Struct("Rec", "int"), SetType("20", "int", 4), SetType("40", "int", 4), SetType("60", "int", 4), Mark("save")];
        static string Lacking(string left) => $$"""{"v":2,"ts":"t","kind":"replay","actor":"agent","completed":true,"applied":0,"left":{{left}}}""";

        var fold = await FoldAsync([.. saved, Lacking("[1]")]);

        Assert.Equal([0, 2, 3, 1], fold.Steps!);
        Assert.Equal(3, fold.HeldSteps);
        AssertAccountedFor(fold);
        // A later line laid on its bytes stands without it, so it is the last word there, whether it was taken before the pass or since.
        Assert.Equal([0, 2, 3, 4], (await FoldAsync([.. saved[..4], SetType("22", "short", 2), Mark("save"), Lacking("[1]")])).Steps!);
        Assert.Equal([0, 2, 3, 6], (await FoldAsync([.. saved, Lacking("[1]"), SetType("22", "short", 2)])).Steps!);
        // An element that is no line's number names none, and the journal still folds.
        Assert.Equal([0, 2, 3, 1], (await FoldAsync([.. saved, Lacking("""["x",1,null,2.5,-7,99,{"line":2}]""")])).Steps!);
    }

    // Data a type took that started elsewhere is gone, and the line says where: the places its old names, the first eight,
    // and the journal's places inside the bytes its length gives. With no type line, the journal's line at such a place is
    // no longer its word there: kept, it came back on a rebuild once a later line laid a type there that does not reach it.
    [Fact]
    public async Task With_no_type_line_a_place_whose_data_a_later_type_took_is_no_longer_the_journals_word_on_it()
    {
        string[] lines =
        [
            SetType("2054", "word"), SetType("2058", "byte"), SetType("ram:2054", "word"), SetType("206c", "byte"),
            // Its old names two places and stops; its length reaches the third.
            SetTypeOver("2050", "dword[8]", "data", "word at 00002054, byte at 2058 and 7 more", 0x20),
        ];

        var taken = await FoldAsync(lines);
        var shorter = await FoldAsync([.. lines, SetTypeOver("2050", "dword", "data", "dword[8]", 4)]);
        var again = await FoldAsync([.. lines, SetTypeOver("2054", "word", "data", "dword[8] at 2050", 2)]);
        var spaced = await FoldAsync(SetType("2054", "word"), SetType("ram:2054", "word"), SetTypeOver("ram:2050", "dword[2]", "data", "word at 2054", 8));
        var stepped = await FoldAsync([Struct("Rec", "int"), .. lines]);

        // The line in another space is not the place a line with no space names.
        Assert.Equal(["ram:2054:word", "2050:dword[8]"], taken.Edits.Select(edit => $"{edit.Address}:{edit.Wanted}"));
        Assert.Equal(3, taken.Superseded);
        Assert.Equal(["ram:2054:word", "2050:dword"], shorter.Edits.Select(edit => $"{edit.Address}:{edit.Wanted}"));
        Assert.Equal(4, shorter.Superseded);
        // Typed again after it was taken, the place has a word of its own, and the type that took it has gone in turn.
        Assert.Equal(["ram:2054:word", "2054:word"], again.Edits.Select(edit => $"{edit.Address}:{edit.Wanted}"));
        // A line in a space names the places it took without it.
        Assert.Equal(["2054:word", "ram:2050:dword[2]"], spaced.Edits.Select(edit => $"{edit.Address}:{edit.Wanted}"));
        // Where each line is a step, none is superseded: the step's own clear takes the place again.
        Assert.Equal((5, 0), (stepped.Edits.Count, stepped.Superseded));
    }

    [Fact]
    public async Task A_source_line_stays_while_a_type_of_it_has_no_later_line_and_says_which_of_them_have()
    {
        var fold = await FoldAsync(
            Source("struct A { int a; }; struct B { struct A a; };", "/A", "/B"),
            Source("struct A { short a; };", "/A"));

        Assert.Equal(2, fold.Types.Count);
        Assert.Equal(["/A"], fold.Types[0].StatedLater);
        Assert.Empty(fold.Types[1].StatedLater);
        Assert.Equal("struct A { int a; }; struct B { struct A a; };", Assert.Single(fold.Types[1].HeldEarlier).Source);
        Assert.Equal(0, fold.Superseded);

        var covered = await FoldAsync(
            Source("struct A { int a; }; struct B { struct A a; };", "/A", "/B"),
            Source("struct A { short a; };", "/A"),
            Source("struct B { int b; };", "/B"));

        Assert.Equal(
            [("struct A { int a; }; struct B { struct A a; };", true), ("struct A { short a; };", false), ("struct B { int b; };", false)],
            covered.Types.Select(type => (type.Definition.Source, type.Superseded)));
        Assert.Equal(1, covered.Superseded);
    }

    // Each function is written as its entry, a stub as its entry and what it jumps to, in the journal's order, and the places as a
    // replay makes them (D283).
    [Theory]
    // The function between was made after the target, and before it.
    [InlineData("10 50 100>10", "10 100 50")]
    [InlineData("50 10 100>10", "50 10 100")]
    [InlineData("50 10 60 100>10", "50 10 100 60")]
    [InlineData("50 60 10 100>10", "60 50 10 100")]
    // The rule at each link of a chain, and only of those between the two.
    [InlineData("10 50>10 100>50", "10 50 100")]
    [InlineData("30 10 70 50>10 100>50", "70 30 10 50 100")]
    [InlineData("200 5 10 100>10", "200 10 100 5")]
    // Two stubs of one target, a stub below it, and a target no line holds.
    [InlineData("10 100>10 200>10", "10 200 100")]
    [InlineData("100 10>100 50", "100 50 10")]
    [InlineData("50 100>10", "100 50")]
    // Lines that name each other, and one that names itself.
    [InlineData("10>100 100>10", "10 100")]
    [InlineData("10>50 50>100 100>10", "50 10 100")]
    [InlineData("10>10 100", "100 10")]
    // An offset between the two in another space is no place between them.
    [InlineData("other:50 10 100>10", "10 100 other:50")]
    public async Task What_a_stub_jumps_to_goes_just_before_it_and_every_other_function_highest_first(string journal, string made)
    {
        var fold = await FoldAsync([.. journal.Split(' ').Select(function =>
            function.Split('>') is [var stub, var target] ? DefineStub(stub, target) : Define(function, "n"))]);

        Assert.Equal(made, string.Join(' ', fold.Edits.Select(edit => edit.Address)));
    }

    // A pass finds the first line made before what it jumps to was decoded, whose own line is the second: it goes just before that
    // one, wherever that goes, and what the journal has above it among those between goes first (D285).
    [Theory]
    [InlineData("10 30", 0, 1, "10 30")]
    [InlineData("10 30 20", 0, 1, "10 30 20")]
    [InlineData("20 10 30", 1, 2, "20 10 30")]
    [InlineData("10 30 40>30", 0, 1, "10 30 40")]
    public async Task A_function_made_before_what_it_jumps_to_goes_just_before_it(string journal, int line, int target, string made)
    {
        var fold = await FoldAsync([.. journal.Split(' ').Select(function =>
            function.Split('>') is [var stub, var jumpsTo] ? DefineStub(stub, jumpsTo) : Define(function, "n"))]);

        var order = MarkupFold.InTheOrderMade(fold.Edits, new Dictionary<int, int> { [line] = target });

        Assert.Equal(made, string.Join(' ', order.Select(edit => edit.Address)));
    }

    [Fact]
    public async Task Functions_come_first_highest_first_and_then_types_names_comments_and_bookmarks()
    {
        var fold = await FoldAsync(
            Bookmark("50", "c", "n"),
            Comment("40", "Eol", null, "t"),
            Rename("30", null, "n"),
            SetType("20", "dword"),
            Define("10", "low"),
            Define("100", "high"));

        Assert.Equal(
            ["define_function:100", "define_function:10", "set_type:20", "rename:30", "comment:40", "bookmark:50"],
            fold.Edits.Select(e => $"{e.Kind}:{e.Address}"));
    }

    [Fact]
    public async Task A_function_keeps_a_name_it_was_given_but_not_one_Ghidra_chose_or_one_a_rename_replaced()
    {
        var given = await FoldAsync(Define("10", "chosen"));
        Assert.Equal("chosen", Assert.Single(given.Edits).Wanted);

        var defaulted = await FoldAsync(Define("10", "FUN_00000010"));
        Assert.Null(Assert.Single(defaulted.Edits).Wanted);

        var renamed = await FoldAsync(Define("10", "chosen"), Rename("10", "chosen", "better"));
        Assert.Null(renamed.Edits.Single(e => e.Kind == "define_function").Wanted);
        Assert.Equal("better", renamed.Edits.Single(e => e.Kind == "rename").Wanted);
    }

    // The first seven are Ghidra's own name for the place, however its space is spelled, or for a thunk, whose name holds
    // its target's address and not the place's; the rest only look like one.
    [Theory]
    [InlineData("10", "FUN_00000010", false)]
    [InlineData("code:0020", "FUN_code_0020", false)]
    [InlineData("20", "FUN_code_0020", false)]
    [InlineData("ram:10", "FUN_00000010", false)]
    [InlineData("over::1000", "FUN_over__00001000", false)]
    [InlineData("10", "thunk_FUN_00002040", false)]
    [InlineData("code:0020", "thunk_FUN_code_0040", false)]
    [InlineData("10", "FUN_my_thing", true)]
    [InlineData("10", "FUN_beef", true)]
    [InlineData("code:0020", "FUN_other_0020", true)]
    [InlineData("10", "thunk_main", true)]
    [InlineData("10", "thunk_FUN_my_thing", true)]
    [InlineData("10", "thunk_FUN_add", true)]
    public async Task A_defined_name_is_wanted_unless_it_is_the_one_Ghidra_gives_that_place(string address, string name, bool wanted)
    {
        var fold = await FoldAsync(Define(address, name));

        Assert.Equal(wanted ? name : null, Assert.Single(fold.Edits).Wanted);
    }

    [Fact]
    public async Task A_type_line_says_whether_its_bytes_held_an_instruction()
    {
        var fold = await FoldAsync(
            """{"v":2,"ts":"t","kind":"set_type","actor":"agent","address":"10","resolved":"/undefined","displaced":"instruction","old":null,"new":"undefined","length":1}""",
            SetType("20", "undefined"));

        Assert.Equal([true, false], fold.Edits.Select(e => e.TookCode));
    }

    // One line stands for its place's earlier ones, however many, unless each line is a step and replays itself.
    [Theory]
    [InlineData(false, "False True")]
    [InlineData(true, "True False, False False, False False")]
    public async Task A_type_line_says_whether_an_earlier_line_of_its_place_took_code(bool typeLine, string expected)
    {
        var fold = await FoldAsync(
            [.. typeLine ? [Struct("Rec", "int")] : Array.Empty<string>(),
            SetTypeOver("10", "int", "instruction", null, 4),
            SetTypeOver("10", "short", "data", "int", 2),
            SetTypeOver("10", "undefined", "data", "short", 1)]);

        Assert.Equal(expected, string.Join(", ", fold.Edits.Select(e => $"{e.TookCode} {e.EarlierTookCode}")));
    }

    // A type that took a type of another place took what the code of that one had gone for, and that line is out of the journal.
    [Fact]
    public async Task A_type_line_says_whether_a_line_of_another_place_whose_data_it_took_had_taken_code()
    {
        var fold = await FoldAsync(
            SetTypeOver("20", "int", "instruction", null, 4), SetTypeOver("22", "short", "data", "int at 20", 2), SetTypeOver("22", "undefined", "data", "short", 1),
            SetTypeOver("30", "int", "none", null, 4), SetTypeOver("32", "short", "data", "int at 30", 2), SetTypeOver("32", "undefined", "data", "short", 1));

        Assert.Equal(["22 False True", "32 False False"], fold.Edits.Select(e => $"{e.Address} {e.TookCode} {e.EarlierTookCode}"));
    }

    // The program holds what a save reached and what the JVM that has it open took since, and a pass that completed brings back all but the
    // lines it names. A save no line says landed leaves it open once the program was opened anew, and so does a later save: it landed what
    // the program held, which nobody knew. What a pass laid since is unsaved until a save comes after the pass. A pass whose line names no
    // lines it left, as an earlier candidate's, may have left any.
    [Theory]
    [InlineData("", true)]
    [InlineData("save_attempt", true)]
    [InlineData("save_attempt save writable_open", true)]
    [InlineData("writable_open", false)]
    [InlineData("save_attempt writable_open", false)]
    [InlineData("save_attempt writable_open save writable_open", false)]
    [InlineData("save_attempt writable_open replay", true)]
    [InlineData("save_attempt writable_open save replay writable_open", false)]
    [InlineData("save_attempt writable_open save replay save writable_open", true)]
    [InlineData("save writable_open import", false)]
    [InlineData("save import replay", true)]
    [InlineData("save import replay writable_open", false)]
    [InlineData("save import replay save_attempt writable_open", false)]
    [InlineData("save import left", false)]
    [InlineData("save import replay save old", false)]
    [InlineData("save import old save writable_open", false)]
    [InlineData("save import old replay", true)]
    [InlineData("save cut", false)]
    public async Task A_type_line_says_whether_the_program_holds_it_for_sure(string since, bool held)
    {
        const string LeftIt = """{"v":2,"ts":"t","kind":"replay","actor":"agent","completed":true,"applied":0,"left":[1]}""";
        const string LeftNone = """{"v":2,"ts":"t","kind":"replay","actor":"agent","completed":true,"applied":0,"left":[]}""";
        string[] journal = [SetType("20", "int", 4), SetTypeOver("20", "undefined", "data", "int", 1)];

        var fold = await FoldAsync(
            [.. journal, .. since.Split(' ', StringSplitOptions.RemoveEmptyEntries).Select(line => line switch { "replay" => LeftNone, "left" => LeftIt, "old" => Replayed(completed: true), "cut" => Mark("replay"), _ => Mark(line) })]);

        Assert.Equal(held, Assert.Single(fold.Edits).HeldByProgram);
    }

    // What a loss took is what no save reached, an import takes all, and a replay that completed brings back what it does not name.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_functions_line_says_which_types_the_program_lacked_when_it_was_made(bool typeLine)
    {
        string[] journal =
        [
            SetType("20", "word"), Mark("save"), SetType("30", "word"), Mark("writable_open"), Define("1", "after_a_loss"),
            Mark("import"), Define("2", "after_an_import"), Replayed(completed: true), Define("3", "after_a_replay"),
        ];

        var fold = await FoldAsync([.. journal, .. typeLine ? [Struct("Rec", "int")] : Array.Empty<string>()]);

        Assert.Equal(
            ["after_a_replay: ", "after_an_import: 0 2", "after_a_loss: 2"],
            fold.Edits.Where(edit => edit.Kind == "define_function").Select(edit => $"{edit.Wanted}: {string.Join(' ', edit.TakenWithout!.Order())}"));
    }

    [Fact]
    public async Task An_edit_remembers_the_base_of_the_import_it_was_written_under()
    {
        var fold = await FoldAsync(
            Rename("10", null, "before"),
            """{"v":2,"ts":"t","kind":"import","actor":"agent","base":"1000"}""",
            Rename("20", null, "under_one"),
            """{"v":2,"ts":"t","kind":"import","actor":"agent","base":"2000"}""",
            Rename("30", null, "under_two"));

        Assert.Equal(["10:", "20:1000", "30:2000"], fold.Edits.Select(e => $"{e.Address}:{e.ImportBase}"));
    }

    [Fact]
    public async Task A_script_run_keeps_how_it_ended_and_a_run_with_no_result_says_nothing()
    {
        var fold = await FoldAsync(
            """{"v":2,"ts":"t1","kind":"run_script","actor":"agent","source":"scripts/a.java","args":[]}""",
            """{"v":2,"ts":"t2","kind":"run_script","actor":"agent","source":"scripts/a.java","args":[]}""",
            """{"v":2,"ts":"t3","kind":"script_result","actor":"agent","source":"scripts/a.java","outcome":"error"}""");

        Assert.Equal([null, "error"], fold.Scripts.Select(s => s.Outcome));
    }

    [Theory]
    [InlineData("same", "same", false, nameof(Standing.Existing))]
    [InlineData("", "", false, nameof(Standing.Existing))]
    [InlineData("", "wanted", false, nameof(Standing.Apply))]
    [InlineData("FUN_00000010", "wanted", true, nameof(Standing.Apply))]
    [InlineData("earlier", "wanted", false, nameof(Standing.Apply))]
    [InlineData("other", "wanted", false, nameof(Standing.Conflict))]
    [InlineData("other", "", false, nameof(Standing.Conflict))]
    public void A_place_stands_by_what_it_holds(string current, string wanted, bool placeholder, string expected) =>
        Assert.Equal(expected, ReplayRule.Of(current, wanted, ["earlier"], placeholder).ToString());

    [Fact]
    public void A_script_is_said_to_mention_what_its_text_names_and_nothing_more()
    {
        Assert.Equal(
            ["createFunction", "disassemble"],
            ScriptMentions.Of("var f = 1;\ndisassemble(a);\ncreateFunction(a, null);\ndisassemble(b);"));
        Assert.Empty(ScriptMentions.Of("println(getFunctionAt(a));"));
        Assert.Empty(ScriptMentions.Of(null));
    }
}

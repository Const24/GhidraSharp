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
        return MarkupFold.Of(await journal.ReadAsync(Sha, TestContext.Current.CancellationToken));
    }

    private static string Rename(string address, string? old, string name, string actor = "agent") =>
        $$"""{"v":2,"ts":"t","kind":"rename","actor":"{{actor}}","address":"{{address}}","old":{{Quoted(old)}},"new":"{{name}}"}""";

    private static string Comment(string address, string slot, string? old, string text) =>
        $$"""{"v":2,"ts":"t","kind":"comment","actor":"agent","address":"{{address}}","slot":"{{slot}}","old":{{Quoted(old)}},"new":"{{text}}"}""";

    private static string FormatOneComment(string address, string text, string? old = null) =>
        $$"""{"ts":"t","sha256":"{{Sha}}","actor":"agent","tool":"comment","action":"comment","address":"{{address}}","old":{{Quoted(old)}},"new":"{{text}}"}""";

    // As 0.7.0 wrote one: a Note, with no type or category on its line.
    private static string FormatOneBookmark(string address, string? note, string? old = null) =>
        $$"""{"ts":"t","sha256":"{{Sha}}","actor":"agent","tool":"bookmark","action":"bookmark","address":"{{address}}","old":{{Quoted(old)}},"new":{{Quoted(note)}}}""";

    private static string Bookmark(string address, string category, string note, string? old = null, string type = "Note") =>
        $$"""{"v":2,"ts":"t","kind":"bookmark","actor":"agent","address":"{{address}}","type":"{{type}}","category":"{{category}}","old":{{Quoted(old)}},"new":"{{note}}"}""";

    private static string SetType(string address, string name) =>
        $$"""{"v":2,"ts":"t","kind":"set_type","actor":"agent","address":"{{address}}","resolved":"/{{name}}","displaced":"none","old":null,"new":"{{name}}"}""";

    private static string SetTypeOver(string address, string name, string displaced, string? old, int? length = null) =>
        $$"""{"v":2,"ts":"t","kind":"set_type","actor":"agent","address":"{{address}}","resolved":"/{{name}}","displaced":"{{displaced}}","old":{{Quoted(old)}},"new":"{{name}}"{{(length is null ? "" : ",\"length\":" + length)}}}""";

    private static string Define(string address, string name) =>
        $$"""{"v":2,"ts":"t","kind":"define_function","actor":"agent","address":"{{address}}","old":null,"new":"{{name}}"}""";

    private static string Struct(string name, string field) =>
        $$"""{"v":2,"ts":"t","kind":"define_struct","actor":"agent","name":"{{name}}","fields":[{"offset":0,"type":"{{field}}","name":"a"}],"size":0,"source":null,"types":["/{{name}}"],"old":null,"new":"{{name}}"}""";

    private static string Source(string source, params string[] types) =>
        $$"""{"v":2,"ts":"t","kind":"define_struct","actor":"agent","name":null,"fields":null,"size":null,"source":"{{source}}","types":[{{string.Join(",", types.Select(Quoted))}}],"old":null,"new":"n"}""";

    private static string Correction(string address, string slot, string? text = null) =>
        $$"""{"v":2,"ts":"t","kind":"correction","actor":"migration","of":"comment","address":"{{address}}","slot":"{{slot}}"{{(text is null ? "" : $",\"text\":\"{text}\"")}}}""";

    private static (string Address, string? Slot, string? Text, string Reason) Named(UnsettledCorrection correction) =>
        (correction.Address, correction.Slot, correction.Text, correction.Reason);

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
        var fold = await FoldAsync(
            """{"ts":"t","sha256":"x","actor":"agent","tool":"rename","action":"rename","address":"0x00D7030","old":null,"new":"first"}""",
            Rename("d7030", null, "second"));

        Assert.Equal("second", Assert.Single(fold.Edits).Wanted);
    }

    [Fact]
    public async Task A_format_1_comment_has_no_slot_to_key_on()
    {
        var fold = await FoldAsync(
            """{"ts":"t","sha256":"x","actor":"agent","tool":"comment","action":"comment","address":"10","old":null,"new":"words"}""");

        var edit = Assert.Single(fold.Edits);
        Assert.Null(edit.Slot);
        Assert.Equal("words", edit.Wanted);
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
            """{"v":2,"ts":"t","kind":"define_struct","actor":"agent","types":["/Nothing"],"new":"Nothing"}""");

        Assert.Equal(13, fold.Entries);
        // A superseded type line stays among the types, where a replay states it, and is counted as superseded alone.
        Assert.Equal(
            fold.Entries,
            fold.Edits.Count + fold.Types.Count(type => !type.Superseded) + fold.Scripts.Count + fold.Records + fold.Damaged + fold.Superseded);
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
            fold.Edits.Count + fold.Types.Count(type => !type.Superseded) + fold.Scripts.Count + fold.Records + fold.Damaged + fold.Superseded);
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
            SetTypeOver("40", "short", "data", "int", 2),
            // A line from before set_type wrote a length: its old alone says what it took.
            SetTypeOver("1e", "int", "data", "Rec at 20"));

        Assert.Equal(
            [("40", "", false), ("1e", "20", false), ("24", "", false), ("20", "1e 24 40", false), ("40", "", true), ("40", "", false), ("1e", "20", false)],
            fold.Edits.Select(edit => (edit.Address, string.Join(' ', edit.ClearedAt!), edit.Repeated)));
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
        var spaced = await FoldAsync(SetType("2054", "word"), SetType("ram:2054", "word"), SetTypeOver("ram:2050", "dword[2]", "data", "word at 2054"));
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

    // The first five are Ghidra's own name for the place, however its space is spelled; the rest only look like one.
    [Theory]
    [InlineData("10", "FUN_00000010", false)]
    [InlineData("code:0020", "FUN_code_0020", false)]
    [InlineData("20", "FUN_code_0020", false)]
    [InlineData("ram:10", "FUN_00000010", false)]
    [InlineData("over::1000", "FUN_over__00001000", false)]
    [InlineData("10", "FUN_my_thing", true)]
    [InlineData("10", "FUN_beef", true)]
    [InlineData("code:0020", "FUN_other_0020", true)]
    public async Task A_defined_name_is_wanted_unless_it_is_the_one_Ghidra_gives_that_place(string address, string name, bool wanted)
    {
        var fold = await FoldAsync(Define(address, name));

        Assert.Equal(wanted ? name : null, Assert.Single(fold.Edits).Wanted);
    }

    [Fact]
    public async Task A_format_1_comment_goes_when_a_later_line_says_it_replaced_that_text()
    {
        var fold = await FoldAsync(
            FormatOneComment("10", "first"), FormatOneComment("10", "second", old: "first"), Comment("10", "Pre", "second", "new words"));

        var edit = Assert.Single(fold.Edits);
        Assert.Equal(("Pre", "new words"), (edit.Slot, edit.Wanted));
        Assert.Equal(["second", "first"], edit.HeldEarlier);
        Assert.Equal(2, fold.Superseded);
    }

    // A format 1 line records no slot, so a line saying it replaced nothing wrote another slot, which a replay of the two
    // brings back as live held them.
    [Fact]
    public async Task A_format_1_comment_stays_beside_a_later_line_that_does_not_say_it_replaced_it()
    {
        var fold = await FoldAsync(
            FormatOneComment("10", "first"), FormatOneComment("10", "second"), Comment("10", "Pre", null, "new words"),
            FormatOneComment("20", "words"), FormatOneComment("20", "words"));

        Assert.Equal(0, fold.Superseded);
        Assert.Equal(
            [("10", null, "first"), ("10", null, "second"), ("10", "Pre", "new words"), ("20", null, "words"), ("20", null, "words")],
            fold.Edits.Select(e => (e.Address, e.Slot, e.Wanted)));
    }

    // The line before it in its own slot held those words, so it replaced that line and not the format 1 one.
    [Fact]
    public async Task A_line_whose_old_its_own_slots_line_holds_leaves_a_format_1_comment_of_those_words()
    {
        var fold = await FoldAsync(FormatOneComment("10", "words"), Comment("10", "Pre", null, "words"), Comment("10", "Pre", "words", "new words"));

        Assert.Equal([(null, "words"), ("Pre", "new words")], fold.Edits.Select(e => (e.Slot, e.Wanted)));
        Assert.Equal(1, fold.Superseded);
    }

    // Its old names the bookmark it replaced by type and category, which a format 1 line did not record: words alone tie
    // the two, and a bookmark of another type is another place.
    [Fact]
    public async Task A_format_1_bookmark_goes_when_a_later_line_of_its_type_says_it_replaced_its_words()
    {
        var fold = await FoldAsync(
            FormatOneBookmark("10", "a"), FormatOneBookmark("10", "b"), FormatOneBookmark("10", "c", old: "a"),
            Bookmark("10", "x", "d", old: "b"), FormatOneBookmark("20", "e"), Bookmark("20", "x", "f", old: "e", type: "Warning"));

        Assert.Equal(
            [("10", null, "c"), ("10", "x", "d"), ("20", null, "e"), ("20", "x", "f")],
            fold.Edits.Select(e => (e.Address, e.Category, e.Wanted)));
        Assert.Equal(["b"], fold.Edits[1].HeldEarlier);
        Assert.Equal(2, fold.Superseded);
    }

    // A bookmark line says it replaced nothing over a bookmark with no note too.
    [Fact]
    public async Task A_format_1_bookmark_with_no_note_a_later_line_may_have_replaced_says_so()
    {
        var fold = await FoldAsync(
            FormatOneBookmark("10", null), FormatOneBookmark("10", "a"),
            FormatOneBookmark("20", null), Bookmark("20", "x", "b", type: "Warning"),
            FormatOneBookmark("30", null), Bookmark("30", "x", "c"),
            FormatOneBookmark("40", null), FormatOneBookmark("40", "d", old: "z"));

        Assert.Equal(
            [("10", null, true), ("10", "a", false), ("20", null, false), ("20", "b", false), ("30", null, true), ("30", "c", false), ("40", null, false), ("40", "d", false)],
            fold.Edits.Select(e => (e.Address, e.Wanted, e.MayBeReplaced)));
    }

    // A type that took a type starting elsewhere left nothing of it, and its line says where. Kept in the fold, the type
    // taken comes back on a rebuild once a later line replaces the taker with one that does not reach it, as a clear does.
    [Fact]
    public async Task A_type_another_types_line_says_it_took_is_no_longer_the_journals_word_on_its_place()
    {
        static string Typed(string address, string name, string? old, string displaced = "data") =>
            $$"""{"v":2,"ts":"t","kind":"set_type","actor":"agent","address":"{{address}}","resolved":"/{{name}}","displaced":"{{displaced}}","old":{{Quoted(old)}},"new":"{{name}}"}""";
        string[] lines =
        [
            SetType("2054", "word"), SetType("2058", "byte"), SetType("ram:2054", "word"),
            Typed("2050", "dword[4]", "word at 00002054, byte at 2058 and 3 more"),
        ];

        var taken = await FoldAsync(lines);
        var cleared = await FoldAsync([.. lines, Typed("2050", "undefined", "dword[4]")]);
        var again = await FoldAsync([.. lines, Typed("2054", "word", "dword[4] at 2050")]);

        // The line in another space is not the place a line with no space names.
        Assert.Equal(["ram:2054:word", "2050:dword[4]"], taken.Edits.Select(e => $"{e.Address}:{e.Wanted}"));
        Assert.Equal(2, taken.Superseded);
        Assert.Equal(["ram:2054:word", "2050:undefined"], cleared.Edits.Select(e => $"{e.Address}:{e.Wanted}"));
        Assert.Equal(["word at 00002054, byte at 2058 and 3 more", "dword[4]"], cleared.Edits[^1].HeldEarlier);
        // Typed again after it was taken, the place has a word of its own, and the type that took it has gone in turn. The
        // set_type pass goes by each place's last line, so the place typed again comes after the one in the other space.
        Assert.Equal(["ram:2054:word", "2054:word"], again.Edits.Select(e => $"{e.Address}:{e.Wanted}"));
    }

    [Fact]
    public async Task A_type_line_says_whether_its_bytes_held_an_instruction()
    {
        var fold = await FoldAsync(
            """{"v":2,"ts":"t","kind":"set_type","actor":"agent","address":"10","resolved":"/undefined","displaced":"instruction","old":null,"new":"undefined"}""",
            SetType("20", "undefined"));

        Assert.Equal([true, false], fold.Edits.Select(e => e.TookCode));
    }

    [Fact]
    public async Task A_correction_line_puts_a_format_1_comment_in_the_slot_it_names()
    {
        // Without it a replay guesses Eol, or with Eol another line's refuses, for a slot the store once showed.
        // A settled comment stands where the journal wrote it, so it is placed before the line after it. One settling
        // nothing is named apart, and counted by the replay's row rather than among the records.
        var fold = await FoldAsync(
            FormatOneComment("10", "old words"),
            Comment("10", "Pre", null, "new words"),
            Correction("10", "Post"),
            Correction("20", "Post"));

        Assert.Equal([("Post", "old words", true), ("Pre", "new words", false)], fold.Edits.Select(e => (e.Slot, e.Wanted, e.Settled)));
        Assert.Equal((1, 0), (fold.Records, fold.Superseded));
        Assert.Equal(("20", "Post", null, ReplayReason.NothingToSettle), Named(Assert.Single(fold.Unsettled!)));
    }

    // Each with no text settles one, the latest first, as each format 1 line is a comment of its own; one past them
    // settles nothing, and names the words a text could.
    [Fact]
    public async Task Corrections_settle_the_format_1_comments_at_an_address_from_the_latest()
    {
        var fold = await FoldAsync(
            FormatOneComment("10", "first"),
            FormatOneComment("10", "second"),
            Correction("10", "Pre"),
            Correction("10", "Plate"),
            Correction("10", "Post"));

        Assert.Equal([("Plate", "first"), ("Pre", "second")], fold.Edits.Select(e => (e.Slot, e.Wanted)));
        var unsettled = Assert.Single(fold.Unsettled!);
        Assert.Equal(("10", "Post", null, ReplayReason.NothingToSettle), Named(unsettled));
        Assert.Equal(["first", "second"], unsettled.Standing);
    }

    // A2's third check, F1: a clear has no words to settle, so the correction settles the latest comment that has them.
    [Fact]
    public async Task A_correction_with_no_text_never_settles_a_clear()
    {
        var fold = await FoldAsync(
            FormatOneComment("10", "eol first"),
            FormatOneComment("10", "pre second"),
            FormatOneComment("10", ""),
            Correction("10", "Pre"));

        Assert.Equal([(null, "eol first"), ("Pre", "pre second"), (null, "")], fold.Edits.Select(e => (e.Slot, e.Wanted)));
    }

    // The text names the words whole and in their case, and the latest comment holding them that no line replaced.
    [Fact]
    public async Task A_correction_with_text_settles_the_comment_holding_exactly_those_words()
    {
        var fold = await FoldAsync(
            FormatOneComment("10", "eol first"),
            FormatOneComment("10", "pre second"),
            FormatOneComment("10", "plate words"),
            Correction("10", "Pre", "pre second"),
            Correction("10", "Plate", "Plate words"),
            Correction("10", "Post", "pre"),
            Correction("10", "Eol", ""));

        Assert.Equal([(null, "eol first"), ("Pre", "pre second"), (null, "plate words")], fold.Edits.Select(e => (e.Slot, e.Wanted)));
        Assert.Equal(
            [("10", "Plate", "Plate words", ReplayReason.NothingToSettle), ("10", "Post", "pre", ReplayReason.NothingToSettle), ("10", "Eol", "", ReplayReason.NothingToSettle)],
            fold.Unsettled!.Select(Named));
        Assert.Equal(1, fold.Records);
    }

    // A2's third check, cm10: a later correction of a comment moves it, so only the last of them says where it stood.
    [Fact]
    public async Task A_later_correction_of_a_comment_replaces_the_earlier()
    {
        var fold = await FoldAsync(
            FormatOneComment("10", "eol first"),
            FormatOneComment("10", "pre second"),
            FormatOneComment("10", "plate words"),
            Correction("10", "Pre"),
            Correction("10", "Pre", "pre second"),
            Correction("10", "Plate", "plate words"));

        Assert.Equal([(null, "eol first"), ("Pre", "pre second"), ("Plate", "plate words")], fold.Edits.Select(e => (e.Slot, e.Wanted)));
        Assert.Empty(fold.Unsettled!);
        Assert.Equal((3, 0), (fold.Records, fold.Superseded));
    }

    // Folded together, one would be the other's past, which no line says: a person's two guesses put them there.
    [Fact]
    public async Task Two_corrections_putting_two_comments_in_one_slot_settle_neither()
    {
        var fold = await FoldAsync(
            FormatOneComment("10", "first"),
            FormatOneComment("10", "second"),
            Correction("10", "Pre", "first"),
            Correction("10", "Pre", "second"));

        Assert.Equal([(null, "first"), (null, "second")], fold.Edits.Select(e => (e.Slot, e.Wanted)));
        Assert.Equal(
            [("10", "Pre", "first", ReplayReason.SlotContested), ("10", "Pre", "second", ReplayReason.SlotContested)],
            fold.Unsettled!.Select(Named));
        Assert.All(fold.Unsettled!, unsettled => Assert.Equal(["first", "second"], unsettled.Standing));
        Assert.Equal((0, 0), (fold.Records, fold.Superseded));
    }

    [Fact]
    public async Task A_correction_naming_words_a_line_replaced_settles_nothing()
    {
        var fold = await FoldAsync(
            FormatOneComment("10", "old words"),
            Comment("10", "Pre", "old words", "new words"),
            Correction("10", "Plate", "old words"));

        Assert.Equal([("Pre", "new words")], fold.Edits.Select(e => (e.Slot, e.Wanted)));
        Assert.Equal(("10", "Plate", "old words", ReplayReason.NothingToSettle), Named(Assert.Single(fold.Unsettled!)));
        Assert.Empty(fold.Unsettled![0].Standing);
    }

    [Fact]
    public async Task A_format_1_comment_put_in_a_slot_a_later_line_wrote_is_that_lines_past()
    {
        var fold = await FoldAsync(FormatOneComment("10", "old words"), Comment("10", "Pre", null, "new words"), Correction("10", "Pre"));

        var edit = Assert.Single(fold.Edits);
        Assert.Equal(("Pre", "new words"), (edit.Slot, edit.Wanted));
        Assert.Equal(["old words"], edit.HeldEarlier);
        Assert.Equal(1, fold.Superseded);
    }

    // The fold meets addresses by their text alone, in AddressForm's form: whether ram:20 is 20 only the program can say,
    // so a replay gives the fold each address as the program prints it (D-A2-15).
    [Fact]
    public async Task The_fold_meets_addresses_by_their_text_alone()
    {
        var fold = await FoldAsync(
            FormatOneComment("0010", "old words"),
            Correction("0x10", "Post"),
            FormatOneComment("20", "other words"),
            Correction("ram:20", "Post"));

        Assert.Equal([("10", "Post"), ("20", null)], fold.Edits.Select(e => (e.Address, e.Slot)));
        Assert.Equal(("ram:20", "Post", null, ReplayReason.NothingToSettle), Named(Assert.Single(fold.Unsettled!)));
    }

    [Fact]
    public async Task A_correction_names_a_slot_as_the_comment_tool_reads_one()
    {
        // A replay reads "plate" as Plate, so kept as spelled it is a second edit of that slot, and by default its older
        // text is written over the newer. "1" is no slot's name, though Enum.Parse would take it.
        var fold = await FoldAsync(
            FormatOneComment("10", "old words"),
            Comment("10", "Plate", null, "new words"),
            Correction("10", "plate"),
            FormatOneComment("20", "other words"),
            Correction("20", "1"));

        Assert.Equal(
            [("10", "Plate", "new words"), ("20", null, "other words")],
            fold.Edits.Select(e => (e.Address, e.Slot, e.Wanted)));
        Assert.Equal(["old words"], fold.Edits[0].HeldEarlier);
        Assert.Equal((1, 1), (fold.Records, fold.Superseded));
        Assert.Equal(("20", "1", null, ReplayReason.UnknownSlot), Named(Assert.Single(fold.Unsettled!)));
    }

    [Fact]
    public async Task Taking_a_format_1_comment_out_keeps_the_order_of_what_came_after_it()
    {
        var fold = await FoldAsync(
            FormatOneComment("10", "old words"),
            SetType("20", "first"),
            Comment("10", "Pre", null, "words"),
            Comment("10", "Pre", "old words", "new words"),
            SetType("30", "second"),
            SetType("40", "third"));

        Assert.Equal(["20", "30", "40", "10"], fold.Edits.Select(e => e.Address));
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

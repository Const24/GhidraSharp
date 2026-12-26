using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Const24.GhidraSharp.Mcp;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>
/// The journal's file format: what a new line says, and what a reader makes of lines already on disk
/// in the earlier format. Those lines are never rewritten, so the reader has to take them as they are.
/// </summary>
public sealed class MarkupJournalTests : IDisposable
{
    private const string Sha = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

    private static readonly ImportOutcome Imported = new(
        Analyzed: true,
        FunctionsBeforeAnalysis: 1,
        FunctionsAfterAnalysis: 12,
        Program: "image.bin",
        Processor: "SuperH:BE:32:SH-2",
        Compiler: "default",
        Base: "abcd0000",
        Entry: "0xABCD0100",
        EngineVersion: "12.2");

    private readonly string _root = Directory.CreateTempSubdirectory("ghs_journal_unit_").FullName;

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch (IOException) { /* best effort */ }
    }

    private MarkupJournal NewJournal() => new(_root);

    private string FlatFile => Path.Combine(_root, Sha + ".jsonl");

    private JsonElement OnlyLine()
    {
        var line = Assert.Single(File.ReadAllLines(FlatFile, new UTF8Encoding(false)));
        return JsonElement.Parse(line);
    }

    // Each kind's own fields, and after them the one every line ends with.
    private static void AssertFields(JsonElement line, params string[] expected) =>
        Assert.Equal([.. expected, "source_revision"], line.EnumerateObject().Select(p => p.Name));

    // A release and each of its candidates' builds state one version, and a line outlives the build that wrote it: the
    // commit says which build's reading of the program a line records.
    [Fact]
    public async Task Every_line_ends_with_the_commit_the_server_that_wrote_it_was_built_from()
    {
        using var journal = NewJournal();
        await journal.AppendRenameAsync(Sha, "1000", "FUN_00001000", "named");
        await journal.AppendWritableOpenAsync(Sha);
        await journal.AppendImportAsync(Sha, Imported);
        await journal.AppendSaveAsync(Sha, "12.2");

        var lines = File.ReadAllLines(FlatFile, new UTF8Encoding(false)).Select(l => JsonElement.Parse(l)).ToList();
        Assert.Equal(4, lines.Count);
        Assert.All(lines, line =>
        {
            Assert.Equal(["v", "ts", "kind", "actor"], line.EnumerateObject().Take(4).Select(p => p.Name));
            var last = line.EnumerateObject().Last();
            Assert.Equal("source_revision", last.Name);
            Assert.Equal(ThisBuild.SourceRevision, last.Value.GetString());
        });

        // A reader has it among the common fields, and not as one of a kind's own.
        var entries = await journal.ReadAsync(Sha, TestContext.Current.CancellationToken);
        Assert.All(entries, entry =>
        {
            Assert.Equal(ThisBuild.SourceRevision, entry.SourceRevision);
            Assert.DoesNotContain("source_revision", entry.Details?.Keys ?? Enumerable.Empty<string>());
        });
    }

    [Fact]
    public async Task A_new_journal_sits_flat_in_its_root_with_no_byte_order_mark()
    {
        using var journal = NewJournal();
        await journal.AppendRenameAsync(Sha, "1000", "FUN_00001000", "named");

        Assert.Equal(FlatFile, journal.PathFor(Sha));
        Assert.True(File.Exists(FlatFile));
        // A parser reading it as plain UTF-8 stops at a BOM: json.loads refused the first byte of this
        // file the one time something needed to read it.
        Assert.Equal((byte)'{', File.ReadAllBytes(FlatFile)[0]);
        Assert.Empty(Directory.GetDirectories(_root));
    }

    [Fact]
    public async Task A_rename_says_where_it_landed_and_what_it_replaced()
    {
        using var journal = NewJournal();
        await journal.AppendRenameAsync(Sha, "0x00ABCD0000", "FUN_abcd0000", "named");

        var line = OnlyLine();
        AssertFields(line, "v", "ts", "kind", "actor", "address", "old", "new");
        Assert.Equal(2, line.GetProperty("v").GetInt32());
        Assert.Equal("rename", line.GetProperty("kind").GetString());
        Assert.Equal("agent", line.GetProperty("actor").GetString());
        Assert.Equal("abcd0000", line.GetProperty("address").GetString());
        Assert.Equal("FUN_abcd0000", line.GetProperty("old").GetString());
        Assert.Equal("named", line.GetProperty("new").GetString());
    }

    [Fact]
    public async Task A_comment_names_its_slot_and_writes_nothing_there_as_null()
    {
        using var journal = NewJournal();
        await journal.AppendCommentAsync(Sha, "0x1000", "Plate", null, "text");

        var line = OnlyLine();
        AssertFields(line, "v", "ts", "kind", "actor", "address", "slot", "old", "new");
        Assert.Equal("comment", line.GetProperty("kind").GetString());
        Assert.Equal("Plate", line.GetProperty("slot").GetString());
        Assert.Equal(JsonValueKind.Null, line.GetProperty("old").ValueKind);
    }

    [Fact]
    public async Task A_bookmark_names_the_type_and_category_the_engine_keys_it_on()
    {
        using var journal = NewJournal();
        await journal.AppendBookmarkAsync(Sha, "1000", "Note", "crypto", "older note", "note");

        var line = OnlyLine();
        AssertFields(line, "v", "ts", "kind", "actor", "address", "type", "category", "old", "new");
        Assert.Equal("Note", line.GetProperty("type").GetString());
        Assert.Equal("crypto", line.GetProperty("category").GetString());
        Assert.Equal("older note", line.GetProperty("old").GetString());
    }

    // The old names what the clear took only up to a count, and the bytes the data took cover every place it took.
    [Fact]
    public async Task A_type_says_what_the_name_resolved_to_what_it_displaced_and_how_many_bytes_its_data_took()
    {
        using var journal = NewJournal();
        await journal.AppendSetTypeAsync(Sha, "1000", "/MyStructs/Header", "data", "undefined4", "Header", 24);

        var line = OnlyLine();
        AssertFields(line, "v", "ts", "kind", "actor", "address", "resolved", "displaced", "old", "new", "length");
        Assert.Equal("/MyStructs/Header", line.GetProperty("resolved").GetString());
        Assert.Equal("data", line.GetProperty("displaced").GetString());
        Assert.Equal(24, line.GetProperty("length").GetInt32());
    }

    // A line with nothing to say of a field lacks it, as every line did before the field: a null would read as a stub
    // the server could not name.
    [Fact]
    public async Task A_function_made_with_a_stub_names_the_stub_a_stub_what_it_jumps_to_and_any_other_line_has_neither_field()
    {
        using var journal = NewJournal();
        await journal.AppendDefineFunctionAsync(Sha, "00002040", null, "FUN_00002040", instructionSetBit: true, madeWithStub: "0x00002030");
        await journal.AppendDefineFunctionAsync(Sha, "00002030", "00002000", "FUN_00002030");
        await journal.AppendDefineFunctionAsync(Sha, "00002050", null, "thunk_FUN_00002040", stubOf: "0x00002040");

        var lines = File.ReadAllLines(FlatFile, new UTF8Encoding(false)).Select(line => JsonElement.Parse(line)).ToList();
        Assert.Equal(3, lines.Count);
        AssertFields(lines[0], "v", "ts", "kind", "actor", "address", "old", "new", "instruction_set_bit", "made_with_stub");
        Assert.Equal("2030", lines[0].GetProperty("made_with_stub").GetString());
        Assert.Equal(JsonValueKind.Null, lines[0].GetProperty("old").ValueKind);
        AssertFields(lines[1], "v", "ts", "kind", "actor", "address", "old", "new");
        Assert.Equal(("define_function", "2030", "00002000"), (
            lines[1].GetProperty("kind").GetString(), lines[1].GetProperty("address").GetString(), lines[1].GetProperty("old").GetString()));
        AssertFields(lines[2], "v", "ts", "kind", "actor", "address", "old", "new", "stub_of");
        Assert.Equal("2040", lines[2].GetProperty("stub_of").GetString());
    }

    // The table is on each line its call wrote, that of a function a slot's stub brought among them, and on no other; the body on every
    // line, but past the bound, where the line has no word of it.
    [Fact]
    public async Task A_functions_line_holds_the_table_whose_call_made_it_and_the_ranges_of_its_body_up_to_a_bound()
    {
        static AddressRange Range(int at) => new() { Start = $"{at:x8}", End = $"{at + 1:x8}" };
        using var journal = NewJournal();
        await journal.AppendDefineFunctionAsync(Sha, "00002080", null, "FUN_00002080", pointerTable: ("0x000020E0", 3), body: [Range(0x2080), Range(0x20C0)]);
        await journal.AppendDefineFunctionAsync(Sha, "00002040", null, "FUN_00002040", body: [.. Enumerable.Range(0, 64).Select(i => Range(0x2040 + (4 * i)))]);
        await journal.AppendDefineFunctionAsync(Sha, "00002050", null, "FUN_00002050", body: [.. Enumerable.Range(0, 65).Select(i => Range(0x2050 + (4 * i)))]);

        var lines = File.ReadAllLines(FlatFile, new UTF8Encoding(false)).Select(line => JsonElement.Parse(line)).ToList();
        AssertFields(lines[0], "v", "ts", "kind", "actor", "address", "old", "new", "pointer_table", "body");
        Assert.Equal("""{"address":"20e0","count":3}""", lines[0].GetProperty("pointer_table").GetRawText());
        Assert.Equal("""[{"start":"2080","end":"2081"},{"start":"20c0","end":"20c1"}]""", lines[0].GetProperty("body").GetRawText());
        AssertFields(lines[1], "v", "ts", "kind", "actor", "address", "old", "new", "body");
        Assert.Equal(64, lines[1].GetProperty("body").GetArrayLength());
        AssertFields(lines[2], "v", "ts", "kind", "actor", "address", "old", "new");
    }

    [Fact]
    public async Task A_save_marks_the_boundary_of_what_reached_the_project()
    {
        using var journal = NewJournal();
        await journal.AppendSaveAsync(Sha, "12.2");

        var line = OnlyLine();
        AssertFields(line, "v", "ts", "kind", "actor", "engineVersion");
        Assert.Equal("save", line.GetProperty("kind").GetString());
        Assert.Equal("12.2", line.GetProperty("engineVersion").GetString());
    }

    [Fact]
    public async Task A_writable_open_is_a_line_with_nothing_to_add()
    {
        using var journal = NewJournal();
        await journal.AppendWritableOpenAsync(Sha);

        var line = OnlyLine();
        AssertFields(line, "v", "ts", "kind", "actor");
        Assert.Equal("writable_open", line.GetProperty("kind").GetString());
    }

    [Fact]
    public async Task An_import_records_the_placement_a_wiped_store_would_otherwise_take_with_it()
    {
        using var journal = NewJournal();
        await journal.AppendImportAsync(Sha, Imported with { ImportedAt = new DateTime(2026, 11, 15, 17, 23, 46, 186, DateTimeKind.Utc) });

        var line = OnlyLine();
        // No engine key: one directory per engine is set from outside, and the path says it already.
        AssertFields(line, "v", "ts", "kind", "actor", "engineVersion", "sha256", "program", "processor", "compiler", "base", "entry", "functions", "instructions", "function_entries", "placement", "imported_at");
        // The instant the store's record of the import gives, to the tick, which is what joins the two (D158).
        Assert.Equal("2026-11-15T17:23:46.1860000Z", line.GetProperty("imported_at").GetString());
        Assert.Equal("import", line.GetProperty("kind").GetString());
        Assert.Equal("12.2", line.GetProperty("engineVersion").GetString());
        Assert.Equal(Sha, line.GetProperty("sha256").GetString());
        Assert.Equal("image.bin", line.GetProperty("program").GetString());
        Assert.Equal("SuperH:BE:32:SH-2", line.GetProperty("processor").GetString());
        Assert.Equal("default", line.GetProperty("compiler").GetString());
        Assert.Equal("abcd0000", line.GetProperty("base").GetString());
        Assert.Equal("abcd0100", line.GetProperty("entry").GetString());
        Assert.Equal(12, line.GetProperty("functions").GetInt32());
    }

    [Fact]
    public async Task A_wiped_store_takes_the_last_placement_any_actor_wrote_and_never_the_fields_beside_one()
    {
        // A journal older than placement gets it back by an appended line. A container's base is where the loader put it, and stating it would change the import.
        using var journal = NewJournal();
        await File.WriteAllLinesAsync(
            journal.PathFor(Sha),
            [
                """{"v":2,"ts":"2026-01-01T00:00:00Z","kind":"import","actor":"agent","placement":{"language":"x86:LE:32:default","base":"0x400000"}}""",
                """{"v":2,"ts":"2026-01-02T00:00:00Z","kind":"import","actor":"you","placement":{"language":"SuperH:BE:32:SH-2","base":"0xabcd0000","entry":"0xabcd0100"}}""",
                """{"v":2,"ts":"2026-01-03T00:00:00Z","kind":"import","actor":"migration","processor":"ARM:LE:32:v7","base":"8000"}""",
            ],
            TestContext.Current.CancellationToken);

        var placement = ImportLines.LastPlacement(await journal.ReadAsync(Sha, TestContext.Current.CancellationToken));

        Assert.NotNull(placement);
        Assert.Equal(("SuperH:BE:32:SH-2", "0xabcd0000", "0xabcd0100"), (placement.Language, placement.Base, placement.Entry));
    }

    [Fact]
    public async Task A_placement_line_keeps_the_context_and_one_written_before_the_field_states_none()
    {
        using var journal = NewJournal();
        const string Before = """{"v":2,"ts":"2026-01-01T00:00:00Z","kind":"import","actor":"agent","placement":{"language":"PowerPC:BE:64:VLE-32addr","base":"0"}}""";
        await File.WriteAllLinesAsync(journal.PathFor(Sha), [Before], TestContext.Current.CancellationToken);

        var before = ImportLines.LastPlacement(await journal.ReadAsync(Sha, TestContext.Current.CancellationToken))!.ToSpec();

        Assert.Null(before.Context);
        Assert.Equal(PersistStore.ImportTagFor(new PersistStore.ImportSpec("PowerPC:BE:64:VLE-32addr", "0", null), null), PersistStore.ImportTagFor(before, null));

        const string With = """{"v":2,"ts":"2026-01-02T00:00:00Z","kind":"import","actor":"agent","placement":{"language":"PowerPC:BE:64:VLE-32addr","base":"0","context":[{"register":"vle","value":1,"start":"0","end":"ff"},{"register":"vle","value":0}]}}""";
        await File.AppendAllLinesAsync(journal.PathFor(Sha), [With], TestContext.Current.CancellationToken);

        var stated = ImportLines.LastPlacement(await journal.ReadAsync(Sha, TestContext.Current.CancellationToken))!;

        Assert.Equal([new ContextEntry("vle", 1, "0", "ff"), new ContextEntry("vle", 0)], stated.ToSpec().Context);
        // What a line written from that placement holds, so that the next reader gets the same.
        Assert.Equal(stated.Context, ImportPlacement.Of(stated.ToSpec())!.Context);
    }

    [Fact]
    public async Task A_script_line_points_at_its_source_and_says_what_it_was_given()
    {
        using var journal = NewJournal();
        var source = await journal.StoreScriptSourceAsync("println(1);"u8.ToArray(), ".java", TestContext.Current.CancellationToken);

        await journal.AppendRunScriptAsync(Sha, source, scriptPath: null, ["0xABCD0000", "two"]);

        var line = OnlyLine();
        AssertFields(line, "v", "ts", "kind", "actor", "source", "scriptPath", "args");
        Assert.Equal("run_script", line.GetProperty("kind").GetString());
        Assert.Equal(source, line.GetProperty("source").GetString());
        Assert.Equal(["0xABCD0000", "two"], line.GetProperty("args").EnumerateArray().Select(a => a.GetString()!));
        Assert.DoesNotContain("println", File.ReadAllText(FlatFile), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_script_with_no_args_writes_an_empty_list()
    {
        using var journal = NewJournal();
        await journal.AppendRunScriptAsync(Sha, null, "C:\\scripts\\Gone.java", null);

        var line = OnlyLine();
        Assert.Equal(JsonValueKind.Null, line.GetProperty("source").ValueKind);
        Assert.Equal("C:\\scripts\\Gone.java", line.GetProperty("scriptPath").GetString());
        Assert.Equal(0, line.GetProperty("args").GetArrayLength());
    }

    [Fact]
    public async Task A_script_result_is_its_own_line_with_the_outcome()
    {
        using var journal = NewJournal();
        await journal.AppendScriptResultAsync(Sha, "scripts/x.java", "ok", 412, "warned", error: null);

        var line = OnlyLine();
        AssertFields(line, "v", "ts", "kind", "actor", "source", "outcome", "changed", "effects_complete", "effects", "stdoutBytes", "stderr", "error");
        Assert.Equal("script_result", line.GetProperty("kind").GetString());
        Assert.Equal("ok", line.GetProperty("outcome").GetString());
        // With no effects to go by, nothing can say whether it changed the program. Null means not known, not "no".
        Assert.Equal(JsonValueKind.Null, line.GetProperty("changed").ValueKind);
        Assert.Equal(412, line.GetProperty("stdoutBytes").GetInt32());
    }

    [Fact]
    public async Task Text_stays_readable_in_the_file()
    {
        // The default encoder writes ' < > & + as \uXXXX, so a grep for what an edit said misses it.
        using var journal = NewJournal();
        const string Text = "it's <a> & b+c, texte accentué, 日本語, \"quoted\"\nsecond line";
        await journal.AppendCommentAsync(Sha, "1000", "Plate", null, Text);

        var raw = File.ReadAllText(FlatFile, new UTF8Encoding(false));
        Assert.Contains("it's <a> & b+c, texte accentué, 日本語", raw, StringComparison.Ordinal);
        Assert.DoesNotContain("\\u", raw, StringComparison.Ordinal);
        // One line per entry still holds, and the text comes back whole.
        Assert.Single(raw.TrimEnd('\n').Split('\n'));
        var entry = Assert.Single(await journal.ReadAsync(Sha, TestContext.Current.CancellationToken));
        Assert.Equal(Text, entry.New);
    }

    private const string Format1Comment =
        """{"ts":"2026-01-02T03:04:05.0000000Z","sha256":"abcdef","actor":"agent","tool":"comment","action":"comment","address":"0x00001000","old":null,"new":"first reading"}""";

    private const string Format1Rename =
        """{"ts":"2026-01-02T03:04:06.0000000Z","sha256":"abcdef","actor":"agent","tool":"rename","action":"rename","address":"1000","old":"FUN_00001000","new":"named"}""";

    private const string Format1Script =
        """{"ts":"2026-01-02T03:04:07.0000000Z","sha256":"abcdef","actor":"agent","tool":"run_script","action":"run","address":"","old":null,"new":"println(1);"}""";

    [Fact]
    public async Task A_line_in_the_earlier_format_reads_as_what_it_was()
    {
        await File.WriteAllLinesAsync(FlatFile, [Format1Comment, Format1Rename, Format1Script], new UTF8Encoding(true), TestContext.Current.CancellationToken);

        using var journal = NewJournal();
        var entries = await journal.ReadAsync(Sha, TestContext.Current.CancellationToken);

        Assert.Equal(3, entries.Count);
        Assert.All(entries, e => Assert.Equal(1, e.Version));
        Assert.All(entries, e => Assert.Equal("agent", e.Actor));
        Assert.Equal(["comment", "rename", "run_script"], entries.Select(e => e.Kind));

        // One spelling of an address, whichever a call site once echoed; an empty one is no address.
        Assert.Equal("1000", entries[0].Address);
        Assert.Equal("1000", entries[1].Address);
        Assert.Null(entries[2].Address);

        // An inline script from that format stays where it was written.
        Assert.Equal("println(1);", entries[2].New);

        // What the format's keys said twice over adds nothing to a row: action repeats the tool,
        // and sha256 repeats the file name.
        Assert.All(entries, e => Assert.Null(e.Detail("tool")));
        Assert.All(entries, e => Assert.Null(e.Detail("action")));
        Assert.All(entries, e => Assert.Null(e.Detail("sha256")));
    }

    [Theory]
    [InlineData("Loop_Start", "Loop_Start")]
    [InlineData("FUN_00001000", "FUN_00001000")]
    [InlineData("0x00001000", "1000")]
    [InlineData("ram:0000ABCD", "ram:abcd")]
    [InlineData("code:0002.1", "code:2.1")]
    public async Task A_format_1_address_is_put_in_the_one_spelling_only_when_it_is_an_address(string written, string read)
    {
        // A writer of that format logged what the caller passed, which could be a symbol's name, and a name
        // lowercased is another symbol's.
        var line = $$"""{"ts":"2026-01-02T03:04:06.0000000Z","sha256":"abcdef","actor":"agent","tool":"rename","action":"rename","address":"{{written}}","old":null,"new":"named"}""";
        await File.WriteAllLinesAsync(FlatFile, [line], TestContext.Current.CancellationToken);

        using var journal = NewJournal();
        var entry = Assert.Single(await journal.ReadAsync(Sha, TestContext.Current.CancellationToken));

        Assert.Equal(read, entry.Address);
    }

    [Fact]
    public async Task Appending_to_a_file_with_a_byte_order_mark_adds_no_second_one_and_touches_nothing_before_it()
    {
        await File.WriteAllLinesAsync(FlatFile, [Format1Comment], new UTF8Encoding(true), TestContext.Current.CancellationToken);
        var before = await File.ReadAllBytesAsync(FlatFile, TestContext.Current.CancellationToken);
        Assert.Equal(0xEF, before[0]);

        using var journal = NewJournal();
        await journal.AppendCommentAsync(Sha, "2000", "Plate", null, "new");

        var after = await File.ReadAllBytesAsync(FlatFile, TestContext.Current.CancellationToken);
        Assert.Equal(before, after[..before.Length]);
        Assert.Equal((byte)'{', after[before.Length]);

        var entries = await journal.ReadAsync(Sha, TestContext.Current.CancellationToken);
        Assert.Equal([1, 2], entries.Select(e => e.Version));
    }

    [Fact]
    public async Task A_byte_order_mark_inside_a_concatenated_file_does_not_cost_the_line()
    {
        await File.WriteAllTextAsync(
            FlatFile,
            "\uFEFF" + Format1Comment + "\n\uFEFF" + Format1Rename + "\n",
            new UTF8Encoding(false),
            TestContext.Current.CancellationToken);

        using var journal = NewJournal();
        var entries = await journal.ReadAsync(Sha, TestContext.Current.CancellationToken);

        Assert.Equal(["comment", "rename"], entries.Select(e => e.Kind));
    }

    [Fact]
    public async Task A_journal_under_the_old_fan_out_is_still_read_and_is_never_written()
    {
        // The old layout put files under a folder named for the sha's first two characters. Silently
        // not finding them would read as a program nobody marked up.
        var legacy = Path.Combine(_root, Sha[..2], Sha + ".jsonl");
        Directory.CreateDirectory(Path.GetDirectoryName(legacy)!);
        await File.WriteAllLinesAsync(legacy, [Format1Comment], new UTF8Encoding(true), TestContext.Current.CancellationToken);
        var untouched = await File.ReadAllBytesAsync(legacy, TestContext.Current.CancellationToken);

        using var journal = NewJournal();
        await journal.AppendCommentAsync(Sha, "2000", "Plate", null, "new");

        Assert.True(File.Exists(FlatFile));
        Assert.Equal(untouched, await File.ReadAllBytesAsync(legacy, TestContext.Current.CancellationToken));

        var entries = await journal.ReadAsync(Sha, TestContext.Current.CancellationToken);
        Assert.Equal(["first reading", "new"], entries.Select(e => e.New));
    }

    [Fact]
    public async Task Lines_an_earlier_version_still_writes_under_the_old_fan_out_read_in_time_among_the_flat_ones()
    {
        // Taken whole and first, an edit an earlier version's session made after this version's import read as
        // made before it, and an open said a saved edit was not in the project.
        var legacy = Path.Combine(_root, Sha[..2], Sha + ".jsonl");
        Directory.CreateDirectory(Path.GetDirectoryName(legacy)!);
        await File.WriteAllLinesAsync(
            legacy,
            [Format1Comment, "{torn", Format1Rename.Replace("2026-01-02T03:04:06", "2026-01-02T03:04:09", StringComparison.Ordinal)],
            TestContext.Current.CancellationToken);
        await File.WriteAllLinesAsync(
            FlatFile,
            [
                """{"v":2,"ts":"2026-01-02T03:04:05.5Z","kind":"import","actor":"agent","base":"1000"}""",
                """{"v":2,"ts":"2026-01-02T03:04:08.5Z","kind":"writable_open","actor":"agent"}""",
                """{"v":2,"ts":"2026-01-02T03:04:10.0000000Z","kind":"save","actor":"agent"}""",
            ],
            TestContext.Current.CancellationToken);

        using var journal = NewJournal();
        var entries = await journal.ReadAsync(Sha, TestContext.Current.CancellationToken);

        Assert.Equal(["comment", MarkupEntry.DamagedKind, "import", "writable_open", "rename", "save"], entries.Select(e => e.Kind));
    }

    // The order D40 gave the two files, kept where time cannot tell them apart; the flat file's times are spelled
    // otherwise, so only the instant can make them equal.
    [Fact]
    public async Task Lines_of_the_two_layouts_at_one_time_read_the_earlier_layouts_first()
    {
        var legacy = Path.Combine(_root, Sha[..2], Sha + ".jsonl");
        Directory.CreateDirectory(Path.GetDirectoryName(legacy)!);
        await File.WriteAllLinesAsync(legacy, [Format1Comment, Format1Rename], TestContext.Current.CancellationToken);
        await File.WriteAllLinesAsync(
            FlatFile,
            [
                """{"v":2,"ts":"2026-01-02T03:04:05Z","kind":"import","actor":"agent","base":"1000"}""",
                """{"v":2,"ts":"2026-01-02T03:04:06+00:00","kind":"save","actor":"agent"}""",
            ],
            TestContext.Current.CancellationToken);

        using var journal = NewJournal();
        var entries = await journal.ReadAsync(Sha, TestContext.Current.CancellationToken);

        Assert.Equal(["comment", "import", "rename", "save"], entries.Select(e => e.Kind));
    }

    [Fact]
    public async Task A_line_written_by_a_later_format_keeps_the_fields_this_build_does_not_know()
    {
        await File.WriteAllTextAsync(
            FlatFile,
            """{"v":2,"ts":"t","kind":"replay","actor":"replay","applied":3,"reportSha256":"abc"}""" + "\n",
            TestContext.Current.CancellationToken);

        using var journal = NewJournal();
        var entry = Assert.Single(await journal.ReadAsync(Sha, TestContext.Current.CancellationToken));

        Assert.Equal("replay", entry.Kind);
        Assert.Equal("abc", entry.Detail("reportSha256"));
    }

    [Theory]
    [InlineData("{torn")]
    [InlineData("[1,2]")]
    [InlineData("""{"v":2,"ts":"t","actor":"agent"}""")]   // parses, and says nothing of what it is
    public async Task A_damaged_line_is_surfaced_and_the_rest_still_read(string damaged)
    {
        await File.WriteAllLinesAsync(FlatFile, [Format1Comment, damaged, Format1Rename], TestContext.Current.CancellationToken);

        using var journal = NewJournal();
        var entries = await journal.ReadAsync(Sha, TestContext.Current.CancellationToken);

        Assert.Equal(3, entries.Count);
        Assert.Equal(MarkupEntry.DamagedKind, entries[1].Kind);
        Assert.Equal(MarkupEntry.DamagedActor, entries[1].Actor);
        Assert.Equal(damaged, entries[1].New);
        Assert.Equal("rename", entries[2].Kind);
    }

    [Fact]
    public async Task An_append_is_not_refused_by_a_read_running_beside_it()
    {
        // An edit is journaled after it landed, so a refused append is an edit with no line. The size
        // matters: a read holds the file for as long as it takes, and the file only grows.
        var ct = TestContext.Current.CancellationToken;
        const int Prefilled = 3000, Rounds = 10, PerRound = 6;
        await File.WriteAllLinesAsync(FlatFile, Enumerable.Repeat(Format1Comment, Prefilled), ct);
        using var journal = NewJournal();

        for (var round = 0; round < Rounds; round++)
        {
            var work = new List<Task>();
            for (var i = 0; i < PerRound; i++)
            {
                work.Add(Task.Run(() => journal.AppendCommentAsync(Sha, "2000", "Plate", null, "edit"), ct));
                work.Add(Task.Run(() => journal.ReadAsync(Sha, ct), ct));
            }
            await Task.WhenAll(work);
        }

        Assert.Equal(Prefilled + (Rounds * PerRound), (await journal.ReadAsync(Sha, ct)).Count);
    }

    [Fact]
    public async Task An_append_waits_out_another_process_reading_the_file_and_a_read_here_waits_for_the_append()
    {
        // Sharing nothing but reads is how .NET's own File.ReadAllLines opens a file, so any other tool
        // reading a journal can hold this up for a moment. The edit has landed by then.
        var ct = TestContext.Current.CancellationToken;
        using var journal = NewJournal();
        await journal.AppendCommentAsync(Sha, "1000", "Plate", null, "first");

        Task appended;
        Task<IReadOnlyList<MarkupEntry>> readMeanwhile;
        await using (new FileStream(FlatFile, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            appended = journal.AppendCommentAsync(Sha, "2000", "Plate", null, "second");
            // A read here waits for the append it began behind, so it never holds part of that line.
            readMeanwhile = journal.ReadAsync(Sha, ct);
            await Task.Delay(150, ct);
        }
        await appended;

        Assert.Equal(["first", "second"], (await readMeanwhile).Select(e => e.New));
    }

    [Fact]
    public async Task A_read_is_not_refused_by_another_server_appending_to_the_file()
    {
        var ct = TestContext.Current.CancellationToken;
        using var journal = NewJournal();
        await journal.AppendCommentAsync(Sha, "1000", "Plate", null, "first");

        await using var otherServer = new FileStream(FlatFile, FileMode.Append, FileAccess.Write, FileShare.Read);

        Assert.Single(await journal.ReadAsync(Sha, ct));
    }

    [Fact]
    public async Task Two_servers_on_one_directory_lose_no_line_to_each_other()
    {
        // The lock is per instance, so the file itself is what serializes them.
        var ct = TestContext.Current.CancellationToken;
        const int Each = 200;
        using var one = NewJournal();
        using var other = NewJournal();

        await Task.WhenAll(
            Task.Run(() => AppendMany(one), ct),
            Task.Run(() => AppendMany(other), ct));

        var lines = await one.ReadAsync(Sha, ct);
        Assert.Equal(Each * 2, lines.Count);
        Assert.DoesNotContain(lines, e => e.Kind == MarkupEntry.DamagedKind);

        static async Task AppendMany(MarkupJournal journal)
        {
            for (var i = 0; i < Each; i++)
            {
                await journal.AppendCommentAsync(Sha, "1000", "Plate", null, "edit");
            }
        }
    }

    [Fact]
    public async Task A_script_source_is_kept_once_under_the_hash_of_its_bytes()
    {
        var ct = TestContext.Current.CancellationToken;
        var bytes = Encoding.UTF8.GetBytes("println(\"日本語のテキスト\");\n");
        var hash = Convert.ToHexStringLower(SHA256.HashData(bytes));

        using var journal = NewJournal();
        var first = await journal.StoreScriptSourceAsync(bytes, ".java", ct);
        var again = await journal.StoreScriptSourceAsync(bytes, ".java", ct);

        Assert.Equal($"scripts/{hash}.java", first);
        Assert.Equal(first, again);
        var file = Path.Combine(_root, "scripts", hash + ".java");
        Assert.Equal(bytes, await File.ReadAllBytesAsync(file, ct));
        // No temp file left behind, and nothing beside the journal but the folder itself.
        Assert.Single(Directory.GetFiles(Path.Combine(_root, "scripts")));
        Assert.Equal("println(\"日本語のテキスト\");\n", await journal.ReadScriptSourceAsync(first, ct));
    }

    [Theory]
    [InlineData("Script.py", ".py")]
    [InlineData("Script.java", ".java")]
    [InlineData("NoExtension", "")]
    [InlineData("odd.ja:va", "")]    // an alternate stream on NTFS, not a file type
    public void A_script_keeps_the_type_its_path_names(string path, string expected) =>
        Assert.Equal(expected, MarkupJournal.ScriptExtension(path));

    [Theory]
    [InlineData("scripts/../secret.txt")]
    [InlineData("scripts/abc.java")]
    public async Task A_path_from_a_journal_line_is_only_read_if_it_is_a_stored_source(string source)
    {
        // A line is a file on disk that anything could have edited, and this reply goes to the agent.
        // Both of these name a file that exists, so only the check can be what refuses them.
        var ct = TestContext.Current.CancellationToken;
        await File.WriteAllTextAsync(Path.Combine(_root, "secret.txt"), "secret", ct);
        Directory.CreateDirectory(Path.Combine(_root, "scripts"));
        await File.WriteAllTextAsync(Path.Combine(_root, "scripts", "abc.java"), "not under its hash", ct);

        using var journal = NewJournal();
        Assert.Null(await journal.ReadScriptSourceAsync(source, ct));
    }

    [Fact]
    public async Task A_stored_source_gone_from_disk_reads_as_nothing_rather_than_failing_the_page()
    {
        using var journal = NewJournal();
        var missing = "scripts/" + new string('a', 64) + ".java";

        Assert.Null(await journal.ReadScriptSourceAsync(missing, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_row_reaches_the_agent_flat_with_its_details_beside_the_common_fields()
    {
        // Through the options the transport really uses: a row nesting "Details" would make every
        // reader of markup_history learn this class's shape.
        using var journal = NewJournal();
        await journal.AppendCommentAsync(Sha, "1000", "Plate", null, "text");
        await File.AppendAllLinesAsync(FlatFile, [Format1Comment], TestContext.Current.CancellationToken);
        var entries = await journal.ReadAsync(Sha, TestContext.Current.CancellationToken);

        var page = JsonSerializer.SerializeToElement(Paginate.Of(entries, 0, 10), McpJsonUtilities.DefaultOptions);
        var rows = page.GetProperty("items").EnumerateArray().ToList();

        Assert.Equal("Plate", rows[0].GetProperty("slot").GetString());
        Assert.Equal(2, rows[0].GetProperty("v").GetInt32());
        Assert.False(rows[0].TryGetProperty("details", out _));
        Assert.False(rows[0].TryGetProperty("old_captured", out _));

        // 0.7.0's null old is a read, of an empty slot here, as a later line's is.
        Assert.Equal(1, rows[1].GetProperty("v").GetInt32());
        Assert.Equal("comment", rows[1].GetProperty("kind").GetString());
        Assert.False(rows[1].TryGetProperty("old", out _));
        Assert.False(rows[1].TryGetProperty("old_captured", out _));
    }
}

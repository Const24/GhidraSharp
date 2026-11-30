using System.Security.Cryptography;
using System.Text;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using static Const24.GhidraSharp.Tests.Integration.JournalBench;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// What the journal records of each edit and script run the tools make against real Ghidra: enough for a
/// later reader to place it, and what a type cleared to make room.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class JournalEditLinesTests
{
    [Fact]
    public async Task Each_edit_records_what_a_later_reader_needs_to_place_it()
    {
        var options = ToolBench.RealEngine();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_edits_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Sessions(root, "store", options, journal);

        var opened = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, languageId: Sh2, baseAddress: Base, ct: ct);
        var id = (string)Field(opened, "program_id")!;
        var sha = (string)Field(opened, "sha")!;

        // The first open of a binary reports the import, and has no earlier markup to report.
        Assert.NotNull(Field(opened, "import"));
        Assert.Null(Field(opened, "prior_markup"));

        var firstLines = await journal.ReadAsync(sha, ct);
        Assert.Equal(["import", "writable_open"], firstLines.Select(l => l.Kind));
        var import = firstLines[0];
        Assert.Equal(2, import.Version);
        Assert.Equal("agent", import.Actor);
        Assert.Equal(sha, import.Detail("sha256"));
        Assert.Equal("image.bin", import.Detail("program"));
        Assert.Equal(Sh2, import.Detail("processor"));
        Assert.Equal("default", import.Detail("compiler"));
        Assert.Equal("1000", import.Detail("base"));
        Assert.Null(import.Detail("entry"));
        Assert.False(string.IsNullOrEmpty(import.Detail("engineVersion")));
        Assert.True(import.Details!["functions"].GetInt32() >= 1);

        // Opening it again is not another import, and starts no JVM: nothing new, and no claim in the reply.
        var again = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, ct: ct);
        Assert.Null(Field(again, "import"));
        Assert.Equal(2, (await journal.ReadAsync(sha, ct)).Count);

        // A comment names its slot, and reaches the journal in one spelling whichever reached the tool.
        await AnnotationTools.Comment(sessions, journal, id, "0x00001000", "first reading", "plate", ct);
        await AnnotationTools.Comment(sessions, journal, id, "1000", "second reading", "Plate", ct);
        await AnnotationTools.Comment(sessions, journal, id, "1000", "another slot", "Eol", ct);

        // A bookmark's type and category are the key the engine finds it by.
        await AnnotationTools.Bookmark(sessions, journal, id, "0x1002", "a note", "crypto", ct);
        await AnnotationTools.Bookmark(sessions, journal, id, "1002", "the note replaced", "crypto", ct);
        await AnnotationTools.Bookmark(sessions, journal, id, "1002", "no category", null, ct);

        // A type displaces different things, and the reply names each.
        Assert.Equal("type applied (was an instruction)", await AnnotationTools.SetType(sessions, journal, id, "0x1004", "int", ct));
        await AnnotationTools.SetType(sessions, journal, id, "1004", "float", ct);
        await AnnotationTools.SetType(sessions, journal, id, "0x1100", "int", ct);

        await AnnotationTools.Rename(sessions, journal, id, "0x00001000", "named_entry", ct);

        var lines = (await journal.ReadAsync(sha, ct)).Skip(2).ToList();
        Assert.All(lines, l => Assert.Equal(2, l.Version));
        Assert.All(lines, l => Assert.Equal("agent", l.Actor));
        Assert.All(lines, l => Assert.False(string.IsNullOrEmpty(l.Timestamp)));

        var comments = lines.Where(l => l.Kind == "comment").ToList();
        Assert.Equal(["1000", "1000", "1000"], comments.Select(c => c.Address));
        Assert.Equal(["Plate", "Plate", "Eol"], comments.Select(c => c.Detail("slot")));
        Assert.Null(comments[0].Old);
        Assert.Equal("first reading", comments[1].Old);
        Assert.Null(comments[2].Old);

        var bookmarks = lines.Where(l => l.Kind == "bookmark").ToList();
        Assert.Equal(["1002", "1002", "1002"], bookmarks.Select(b => b.Address));
        Assert.All(bookmarks, b => Assert.Equal("Note", b.Detail("type")));
        Assert.Equal(["crypto", "crypto", ""], bookmarks.Select(b => b.Detail("category")));
        Assert.Null(bookmarks[0].Old);
        Assert.Equal("a note", bookmarks[1].Old);

        var types = lines.Where(l => l.Kind == "set_type").ToList();
        Assert.Equal(["1004", "1004", "1100"], types.Select(t => t.Address));
        Assert.Equal(["int", "float", "int"], types.Select(t => t.New));
        Assert.Equal(["/int", "/float", "/int"], types.Select(t => t.Detail("resolved")));
        Assert.Equal(["instruction", "data", "none"], types.Select(t => t.Detail("displaced")));
        Assert.Null(types[0].Old);
        Assert.Equal("int", types[1].Old);
        Assert.Null(types[2].Old);    // undefined bytes held no type, whatever the listing calls them

        var rename = Assert.Single(lines, l => l.Kind == "rename");
        Assert.Equal("1000", rename.Address);
        Assert.Equal("named_entry", rename.New);
        Assert.False(string.IsNullOrEmpty(rename.Old));

        await AnnotationTools.SaveProgram(sessions, journal, id, ct);
        var save = (await journal.ReadAsync(sha, ct))[^1];
        Assert.Equal("save", save.Kind);
        Assert.Equal(import.Detail("engineVersion"), save.Detail("engineVersion"));

        Assert.Equal((byte)'{', File.ReadAllBytes(journal.PathFor(sha))[0]);
        Assert.Equal(root, Path.GetDirectoryName(Path.GetDirectoryName(journal.PathFor(sha))));
    }

    [Fact]
    public async Task A_type_over_more_than_it_starts_on_reports_the_instruction_it_ran_over()
    {
        // The clear takes everything the type's length covers. Started at the return, disassembly leaves
        // the nops before it undefined, so an int at the last of them starts on nothing and ends on code.
        var options = ToolBench.RealEngine();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_span_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Sessions(root, "store", options, journal);

        var session = await sessions.OpenAsync(
            image, writable: true, new PersistStore.ImportSpec(Sh2, Base, "0x1010"), ct);

        var applied = await session.Client.ApplyDataTypeAsync("0x100e", "int", ct);

        Assert.Equal("instruction", applied.Displaced);
        Assert.Equal("/int", applied.ResolvedPath);
        Assert.Null(applied.Replaced);
    }

    [Fact]
    public async Task A_type_over_data_and_an_instruction_says_it_displaced_the_instruction()
    {
        var options = ToolBench.RealEngine();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_mixed_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Sessions(root, "store", options, journal);

        var opened = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, languageId: Sh2, baseAddress: Base, ct: ct);
        var id = (string)Field(opened, "program_id")!;
        var sha = (string)Field(opened, "sha")!;
        await AnnotationTools.SetType(sessions, journal, id, "1004", "short", ct);

        var reply = await AnnotationTools.SetType(sessions, journal, id, "1004", "int", ct);

        var line = (await journal.ReadAsync(sha, ct))[^1];
        Assert.Equal("short", line.Old);
        Assert.Equal("instruction", line.Detail("displaced"));
        // The reply names the code beside the data: without it, only markup_history says the code is gone.
        Assert.Equal("type applied (was short, and an instruction)", reply);
    }

    [Fact]
    public async Task A_type_that_cannot_be_placed_is_refused_before_anything_is_cleared()
    {
        // createData refuses these only after the clear has run, and a failed edit keeps what it did. That
        // read as an error on a clean session, with code gone from the listing and no line anywhere.
        var options = ToolBench.RealEngine();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_refused_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Sessions(root, "store", options, journal);

        var opened = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, languageId: Sh2, baseAddress: Base, ct: ct);
        var id = (string)Field(opened, "program_id")!;
        var sha = (string)Field(opened, "sha")!;

        var tooLong = await Assert.ThrowsAsync<GhidraException>(
            () => AnnotationTools.SetType(sessions, journal, id, "1000", "char[4096]", ct));
        Assert.Contains("past", tooLong.Message, StringComparison.Ordinal);
        var noLength = await Assert.ThrowsAsync<GhidraException>(
            () => AnnotationTools.SetType(sessions, journal, id, "1006", "void", ct));
        Assert.Contains("no length", noLength.Message, StringComparison.Ordinal);

        using var lease = await sessions.LeaseAsync(id, ct);
        Assert.NotNull(await lease.Session.Client.GetInstructionDetailAsync("1000", ct));
        Assert.NotNull(await lease.Session.Client.GetInstructionDetailAsync("1006", ct));
        Assert.False(lease.Session.IsDirty);
        Assert.DoesNotContain(await journal.ReadAsync(sha, ct), l => l.Kind == "set_type");
    }

    [Fact]
    public async Task A_type_whose_length_the_bytes_decide_clears_all_of_it()
    {
        // At 1001 the image holds 09 00, a two-byte string that runs into the instruction at 1002. Sized
        // from the type alone the clear took one byte, took the instruction at 1000 with it, and the
        // create then failed on the one at 1002.
        var options = ToolBench.RealEngine();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_dynamic_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Sessions(root, "store", options, journal);

        var session = await sessions.OpenAsync(image, writable: true, new PersistStore.ImportSpec(Sh2, Base, null), ct);

        var applied = await session.Client.ApplyDataTypeAsync("1001", "string", ct);

        Assert.Equal(2, applied.Data.Length);
        Assert.Equal("instruction", applied.Displaced);
    }

    [Fact]
    public async Task A_type_names_what_its_clear_took_wherever_that_started()
    {
        // The clear widens to a unit straddling the start and runs the type's whole length, and the name
        // of what it took is gone after this. A bare name would say it sat at the address asked about.
        var options = ToolBench.RealEngine();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_replaced_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Sessions(root, "store", options, journal);

        var opened = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, languageId: Sh2, baseAddress: Base, ct: ct);
        var id = (string)Field(opened, "program_id")!;
        var sha = (string)Field(opened, "sha")!;

        var reply = "";
        async Task<MarkupEntry> Apply(string address, string type)
        {
            reply = await AnnotationTools.SetType(sessions, journal, id, address, type, ct);
            return (await journal.ReadAsync(sha, ct))[^1];
        }

        // Started before the address.
        await Apply("1100", "int");
        var inside = await Apply("1102", "byte");
        Assert.Equal("int at 1100", inside.Old);
        Assert.Equal("data", inside.Detail("displaced"));
        Assert.Equal("type applied (was int at 1100)", reply);

        // Overrun by the type's length.
        await Apply("1200", "int");
        var overrun = await Apply("11fe", "longlong");
        Assert.Equal("int at 1200", overrun.Old);

        // At the address itself it needs no address, and several are all named.
        await Apply("1300", "int");
        await Apply("1304", "int");
        await Apply("1308", "short");
        var several = await Apply("1300", "char[12]");
        Assert.Equal("int, int at 1304, short at 1308", several.Old);

        // A long table laid over is counted past the names.
        for (var address = 0x1380; address < 0x138a; address++)
        {
            await Apply(address.ToString("x", System.Globalization.CultureInfo.InvariantCulture), "byte");
        }
        var table = await Apply("1380", "byte[10]");
        Assert.Equal(
            "byte, byte at 1381, byte at 1382, byte at 1383, byte at 1384, byte at 1385, byte at 1386, byte at 1387 and 2 more",
            table.Old);
        // The bytes the data took reach the two the names stop short of, for a replay to read what the line left there.
        Assert.Equal(10, table.DetailCount("length"));

        // Over bytes that held nothing, it is still nothing.
        var nothing = await Apply("13c0", "int");
        Assert.Null(nothing.Old);
        Assert.Equal("none", nothing.Detail("displaced"));
        Assert.Equal("type applied", reply);
    }

    [Fact]
    public async Task A_script_run_keeps_its_source_beside_the_journal_and_then_its_outcome()
    {
        var options = ToolBench.RealEngine();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_script_").FullName;
        var image = WriteRawImage(root);
        var journalDir = Path.Combine(root, "journal");
        using var journal = new MarkupJournal(journalDir);
        await using var sessions = Sessions(root, "store", options, journal);

        var opened = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, languageId: Sh2, baseAddress: Base, ct: ct);
        var id = (string)Field(opened, "program_id")!;
        var sha = (string)Field(opened, "sha")!;

        const string Snippet = "println(\"args: \" + getScriptArgs().length);";
        var hash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(Snippet)));

        var reply = await ScriptTools.RunScript(sessions, journal, id, inlineText: Snippet, args: ["one", "two"], ct: ct);
        Assert.Contains("args: 2", (string)Field(reply, "stdout")!, StringComparison.Ordinal);

        var lines = await journal.ReadAsync(sha, ct);
        var run = lines[^2];
        Assert.Equal("run_script", run.Kind);
        Assert.Equal($"scripts/{hash}.java", run.Detail("source"));
        Assert.Equal(["one", "two"], run.Details!["args"].EnumerateArray().Select(a => a.GetString()));
        Assert.Null(run.New);
        Assert.Equal(Snippet, await File.ReadAllTextAsync(Path.Combine(journalDir, "scripts", hash + ".java"), ct));

        var outcome = lines[^1];
        Assert.Equal("script_result", outcome.Kind);
        Assert.Equal(run.Detail("source"), outcome.Detail("source"));
        Assert.Equal("ok", outcome.Detail("outcome"));
        Assert.True(outcome.Details!["stdoutBytes"].GetInt32() > 0);

        var journalFile = journal.PathFor(sha).Replace('\\', '/');
        var during = await ScriptTools.RunScript(sessions, journal, id,
            inlineText: $"println(\"lines: \" + java.nio.file.Files.readAllLines(java.nio.file.Path.of(\"{journalFile}\")).size());", ct: ct);
        Assert.Contains($"lines: {lines.Count + 1}", (string)Field(during, "stdout")!, StringComparison.Ordinal);

        // A failed run is exactly what the log is for: both lines, and why.
        const string Throwing = "throw new RuntimeException(\"deliberate failure\");";
        await Assert.ThrowsAsync<ModelContextProtocol.McpException>(
            () => ScriptTools.RunScript(sessions, journal, id, inlineText: Throwing, ct: ct));
        lines = await journal.ReadAsync(sha, ct);
        Assert.Equal("run_script", lines[^2].Kind);
        Assert.Equal("error", lines[^1].Detail("outcome"));
        Assert.Contains("deliberate failure", lines[^1].Detail("error"), StringComparison.Ordinal);

        // From a file, the bytes are kept too: this was the one way a source got lost outright.
        var scriptFile = Path.Combine(root, "FromAFile.java");
        const string FileSource =
            "import ghidra.app.script.GhidraScript;\n" +
            "public class FromAFile extends GhidraScript {\n" +
            "    @Override public void run() { println(\"from a file\"); }\n" +
            "}\n";
        await File.WriteAllTextAsync(scriptFile, FileSource, ct);
        await ScriptTools.RunScript(sessions, journal, id, scriptPath: scriptFile, ct: ct);
        lines = await journal.ReadAsync(sha, ct);
        Assert.Equal(scriptFile, lines[^2].Detail("scriptPath"));
        Assert.EndsWith(".java", lines[^2].Detail("source"), StringComparison.Ordinal);
        Assert.Equal(FileSource, await journal.ReadScriptSourceAsync(lines[^2].Detail("source")!, ct));
        File.Delete(scriptFile);

        // A path that holds nothing is still an attempt worth recording, and the engine says why it failed.
        var missing = Path.Combine(root, "Missing.java");
        await Assert.ThrowsAsync<ModelContextProtocol.McpException>(
            () => ScriptTools.RunScript(sessions, journal, id, scriptPath: missing, ct: ct));
        lines = await journal.ReadAsync(sha, ct);
        Assert.Null(lines[^2].Detail("source"));
        Assert.Equal(missing, lines[^2].Detail("scriptPath"));
        Assert.Equal("error", lines[^1].Detail("outcome"));

        // The source stays reachable through the tool for a client with no way to the file.
        var plain = (Page<MarkupEntry>)await AnnotationTools.MarkupHistory(sessions, journal, id, ct: ct);
        Assert.All(plain.Items, row => Assert.Null(row.ScriptSource));
        // The journal writes engineVersion and scriptPath as they always were, and a reply spells every field one way (D55).
        var fields = plain.Items.SelectMany(row => row.Details?.Keys ?? Enumerable.Empty<string>()).Distinct().ToList();
        Assert.Contains("engine_version", fields);
        Assert.Contains("script_path", fields);
        Assert.All(fields, field => Assert.Matches("^[a-z0-9_]+$", field));

        var withSource = (Page<MarkupEntry>)await AnnotationTools.MarkupHistory(sessions, journal, id, includeScriptSource: true, ct: ct);
        Assert.Equal(Snippet, withSource.Items.First(r => r.Kind == "run_script").ScriptSource);
        Assert.All(withSource.Items.Where(r => r.Kind != "run_script"), row => Assert.Null(row.ScriptSource));
    }

    [Fact]
    public async Task An_edit_whose_line_the_journal_refuses_answers_as_made_and_says_what_is_missing()
    {
        // The edit had landed and its reply was an I/O error, so a caller took it for one that had not and made it
        // again. A missing line only omits, and the reply is where that is said.
        var options = ToolBench.RealEngine();
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_journal_refused_edit_").FullName;
        var image = WriteRawImage(root);
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Sessions(root, "store", options, journal);
        var opened = await ProgramTools.OpenProgram(sessions, journal, image, writable: true, languageId: Sh2, baseAddress: Base, ct: ct);
        var id = (string)Field(opened, "program_id")!;
        var sha = (string)Field(opened, "sha")!;

        var file = new FileInfo(journal.PathFor(sha)) { IsReadOnly = true };
        string commented;
        object defined;
        try
        {
            commented = await AnnotationTools.Comment(sessions, journal, id, "1000", "landed", "Plate", ct);
            defined = await AnnotationTools.DefineFunction(sessions, journal, id, "0x1004", ct: ct);
        }
        finally
        {
            file.IsReadOnly = false;
        }

        Assert.StartsWith("comment set. The journal did not take its line", commented, StringComparison.Ordinal);
        Assert.Equal(true, Field(defined, "defined"));
        Assert.Contains("replay_markup will not put it back", (string)Field(defined, "notice")!, StringComparison.Ordinal);
        using var lease = await sessions.LeaseAsync(id, ct);
        Assert.Equal("landed", (await lease.Session.Client.GetCommentsAsync("1000", ct)).Plate);
        Assert.True(lease.Session.IsDirty);
        Assert.DoesNotContain(await journal.ReadAsync(sha, ct), line => line.IsEdit);
    }
}

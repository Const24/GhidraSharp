using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// One program_id serves every caller of a server, so what one caller's open does to its writability is said to all of
/// them, and a script's caller can state what it expects of the program (D-B1-1).
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class SharedWritabilityTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed class Shared : IAsyncDisposable
    {
        public required string JournalDir { get; init; }
        public required string Image { get; init; }
        public required MarkupJournal Journal { get; init; }
        public required SessionManager Sessions { get; init; }

        public static async Task<Shared> StartAsync()
        {
            var engine = ToolBench.RealEngine();
            var root = Directory.CreateTempSubdirectory("ghs_shared_id_").FullName;
            var image = Path.Combine(root, "image.bin");
            await File.WriteAllBytesAsync(image, X86Image.FiveFunctions(), Ct);
            var journalDir = Path.Combine(root, "journal");
            var journal = new MarkupJournal(journalDir);
            return new Shared
            {
                JournalDir = journalDir,
                Image = image,
                Journal = journal,
                Sessions = new SessionManager(
                    2, engine, new PersistStore(Path.Combine(root, "store")), new DirectoryProgramResolver(Path.GetTempPath()), journal),
            };
        }

        public Task<object> OpenAsync(bool writable = false) =>
            ProgramTools.OpenProgram(Sessions, Journal, Image, writable, X86Image.Language, X86Image.Base, ct: Ct);

        public Task<object> ScriptAsync(string id, string inlineText, bool expectReadOnly = false) =>
            ScriptTools.RunScript(Sessions, Journal, id, inlineText, expectReadOnly: expectReadOnly, ct: Ct);

        public object Listed(string id) =>
            ((IEnumerable<object>)ProgramTools.ListPrograms(Sessions)).Single(row => (string)ToolReply.Field(row, "program_id")! == id);

        public async ValueTask DisposeAsync()
        {
            await Sessions.DisposeAsync();
            Journal.Dispose();
        }
    }

    private static string IdOf(object opened) => (string)ToolReply.Field(opened, "program_id")!;

    [Fact]
    public async Task An_open_that_makes_a_read_only_program_writable_says_so_and_a_guarded_script_is_refused_with_nothing_stored()
    {
        await using var shared = await Shared.StartAsync();
        var reader = await shared.OpenAsync();
        Assert.False((bool)ToolReply.Field(reader, "writable")!);
        Assert.Null(ToolReply.Field(reader, "made_writable"));

        var editor = await shared.OpenAsync(writable: true);

        Assert.Equal(IdOf(reader), IdOf(editor));
        Assert.True((bool)ToolReply.Field(editor, "writable")!);
        var made = ToolReply.Field(editor, "made_writable")!;
        Assert.True((bool)ToolReply.Field(made, "by_this_open")!);
        Assert.NotNull(ToolReply.Field(shared.Listed(IdOf(reader)), "made_writable_at"));

        // The reader's own open answered writable false, and it runs what it means as a throwaway.
        var refused = await Assert.ThrowsAsync<McpException>(
            () => shared.ScriptAsync(IdOf(reader), "println(\"throwaway\");", expectReadOnly: true));

        Assert.Contains("separateCopy", refused.Message, StringComparison.Ordinal);
        Assert.Contains("made it writable at", refused.Message, StringComparison.Ordinal);
        var lines = await shared.Journal.ReadAsync((string)ToolReply.Field(reader, "sha")!, Ct);
        Assert.DoesNotContain(lines, l => l.Kind is "run_script" or "script_result");
        Assert.False(Directory.Exists(Path.Combine(shared.JournalDir, "scripts")));
        Assert.False((bool)ToolReply.Field(shared.Listed(IdOf(reader)), "unsaved_changes")!);
    }

    [Fact]
    public async Task An_unguarded_script_on_a_program_made_writable_is_journaled_and_its_notice_names_the_change()
    {
        await using var shared = await Shared.StartAsync();
        var reader = await shared.OpenAsync();
        await shared.OpenAsync(writable: true);

        var reply = await shared.ScriptAsync(IdOf(reader), "println(\"throwaway\");");

        Assert.True((bool)ToolReply.Field(reply, "writable")!);
        var notice = (string)ToolReply.Field(reply, "notice")!;
        Assert.Contains("made it writable at", notice, StringComparison.Ordinal);
        Assert.Contains("expectReadOnly", notice, StringComparison.Ordinal);
        var lines = await shared.Journal.ReadAsync((string)ToolReply.Field(reader, "sha")!, Ct);
        Assert.Contains(lines, l => l.Kind == "run_script");

        // One that never compiled is journaled too, and its error alone told this caller nothing of the change.
        var neverStarted = await Assert.ThrowsAsync<McpException>(() => shared.ScriptAsync(IdOf(reader), "int n = notDeclaredAnywhere;"));
        Assert.Contains("made it writable at", neverStarted.Message, StringComparison.Ordinal);
        Assert.Contains("never started and changed nothing", neverStarted.Message, StringComparison.Ordinal);
        Assert.Equal(2, (await shared.Journal.ReadAsync((string)ToolReply.Field(reader, "sha")!, Ct)).Count(l => l.Kind == "run_script"));
    }

    [Fact]
    public async Task A_program_opened_writable_from_the_start_gives_a_script_no_notice_and_a_later_open_no_made_writable()
    {
        await using var shared = await Shared.StartAsync();
        var editor = await shared.OpenAsync(writable: true);

        var reply = await shared.ScriptAsync(IdOf(editor), "println(\"kept\");");

        Assert.Null(ToolReply.Field(reply, "notice"));
        Assert.Null(ToolReply.Field(editor, "made_writable"));
        Assert.Null(ToolReply.Field(await shared.OpenAsync(writable: true), "made_writable"));
    }

    [Fact]
    public async Task A_default_open_returns_a_writable_program_as_it_is_with_its_unsaved_edit()
    {
        await using var shared = await Shared.StartAsync();
        var editor = await shared.OpenAsync(writable: true);
        var id = IdOf(editor);
        await AnnotationTools.Rename(shared.Sessions, shared.Journal, id, "0x" + X86Image.ReturnsOne, "held_unsaved", Ct);

        // It was refused with "has unsaved changes; save_program before reopening it read-only", which told a reader to
        // save another caller's work; on a clean program it took the id read-only under its editor.
        var reader = await shared.OpenAsync();

        Assert.Equal(id, IdOf(reader));
        Assert.True((bool)ToolReply.Field(reader, "writable")!);
        Assert.Null(ToolReply.Field(reader, "made_writable"));
        Assert.True((bool)ToolReply.Field(shared.Listed(id), "unsaved_changes")!);
        await AnnotationTools.Rename(shared.Sessions, shared.Journal, id, "0x" + X86Image.ReturnsTwo, "still_lands", Ct);
        var named = await shared.Sessions.LeaseAsync(id, Ct);
        using (named)
        {
            var functions = await named.Session.Client.ListFunctionsAsync(false, Ct);
            Assert.Contains(functions, f => f.Name == "held_unsaved");
            Assert.Contains(functions, f => f.Name == "still_lands");
        }
    }

    [Fact]
    public async Task A_script_that_never_compiled_leaves_a_writable_program_clean_and_its_attempt_on_record()
    {
        await using var shared = await Shared.StartAsync();
        var id = IdOf(await shared.OpenAsync(writable: true));

        await Assert.ThrowsAsync<McpException>(() => shared.ScriptAsync(id, "int n = notDeclaredAnywhere;"));

        Assert.False((bool)ToolReply.Field(shared.Listed(id), "unsaved_changes")!);
        var lines = await shared.Journal.ReadAsync(PersistStore.Sha256OfFile(shared.Image), Ct);
        Assert.Contains(lines, l => l.Kind == "run_script");
        Assert.Contains(lines, l => l.Kind == "script_result");

        // The control: one that started and threw may have changed the program, and still asks for a save.
        await Assert.ThrowsAsync<McpException>(() => shared.ScriptAsync(id, "throw new RuntimeException(\"started\");"));
        Assert.True((bool)ToolReply.Field(shared.Listed(id), "unsaved_changes")!);
    }
}

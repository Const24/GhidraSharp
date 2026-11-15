using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Tests.Correctness;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>What <c>run_script</c> compiles, leaves behind and reports, on a program opened through the tools.</summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class ScriptRunTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed class Run : IAsyncDisposable
    {
        public required string Root { get; init; }
        public required string JournalDir { get; init; }
        public required MarkupJournal Journal { get; init; }
        public required SessionManager Sessions { get; init; }
        public required string Id { get; init; }
        public required string Sha { get; init; }

        public static async Task<Run> OpenAsync(bool writable)
        {
            var engine = ToolBench.RealEngine();
            var root = Directory.CreateTempSubdirectory("ghs_script_run_").FullName;
            var image = Path.Combine(root, "image.bin");
            await File.WriteAllBytesAsync(image, Sh2Image.Build(), Ct);
            var journalDir = Path.Combine(root, "journal");
            var journal = new MarkupJournal(journalDir);
            var sessions = new SessionManager(
                1, engine, new PersistStore(Path.Combine(root, "store")), new DirectoryProgramResolver(Path.GetTempPath()), journal);
            var opened = await ProgramTools.OpenProgram(sessions, journal, image, writable, Sh2Image.Language, Sh2Image.Base, ct: Ct);
            return new Run
            {
                Root = root,
                JournalDir = journalDir,
                Journal = journal,
                Sessions = sessions,
                Id = (string)ToolReply.Field(opened, "program_id")!,
                Sha = (string)ToolReply.Field(opened, "sha")!,
            };
        }

        public Task<object> ScriptAsync(string? inlineText = null, string? scriptPath = null) =>
            ScriptTools.RunScript(Sessions, Journal, Id, inlineText, scriptPath, ct: Ct);

        public async ValueTask DisposeAsync()
        {
            await Sessions.DisposeAsync();
            Journal.Dispose();
        }
    }

    [Fact]
    public async Task A_script_beside_a_file_that_does_not_compile_runs()
    {
        // Ghidra builds the script's whole folder as one bundle, so a caller's folder of scripts in progress made
        // every script in it hostage to the worst one.
        await using var run = await Run.OpenAsync(writable: false);
        var folder = Directory.CreateDirectory(Path.Combine(run.Root, "scripts")).FullName;
        await File.WriteAllTextAsync(Path.Combine(folder, "Broken.java"), """
            import ghidra.app.script.GhidraScript;

            public class Broken extends GhidraScript {
                @Override protected void run() throws Exception {
                    int n = notDeclaredAnywhere;
                }
            }
            """, Ct);
        var good = Path.Combine(folder, "Good.java");
        await File.WriteAllTextAsync(good, """
            import ghidra.app.script.GhidraScript;

            public class Good extends GhidraScript {
                @Override protected void run() throws Exception {
                    println("good ran");
                }
            }
            """, Ct);

        var reply = await run.ScriptAsync(scriptPath: good);

        Assert.Contains("good ran", (string)ToolReply.Field(reply, "stdout")!, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_script_is_compiled_alone_so_a_neighbors_class_of_the_same_name_does_not_refuse_it()
    {
        // A helper class two scripts in one folder both declare is a duplicate class to javac, which drops the
        // second file it meets: the script failed for a file it never named.
        await using var run = await Run.OpenAsync(writable: false);
        var folder = Directory.CreateDirectory(Path.Combine(run.Root, "scripts")).FullName;
        await File.WriteAllTextAsync(Path.Combine(folder, "AaNeighbor.java"), """
            import ghidra.app.script.GhidraScript;

            public class AaNeighbor extends GhidraScript {
                @Override protected void run() throws Exception {
                    println(new Row().toString());
                }
            }

            class Row {}
            """, Ct);
        var mine = Path.Combine(folder, "Mine.java");
        await File.WriteAllTextAsync(mine, """
            import ghidra.app.script.GhidraScript;

            public class Mine extends GhidraScript {
                @Override protected void run() throws Exception {
                    println("mine ran " + new Row().name);
                }
            }

            class Row { String name = "row"; }
            """, Ct);

        var reply = await run.ScriptAsync(scriptPath: mine);

        Assert.Contains("mine ran row", (string)ToolReply.Field(reply, "stdout")!, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_script_that_does_not_compile_is_told_only_its_own_errors()
    {
        // Every error in the folder came back under "the script does not compile", the neighbor's first.
        await using var run = await Run.OpenAsync(writable: false);
        var folder = Directory.CreateDirectory(Path.Combine(run.Root, "scripts")).FullName;
        await File.WriteAllTextAsync(Path.Combine(folder, "AaBroken.java"), """
            import ghidra.app.script.GhidraScript;

            public class AaBroken extends GhidraScript {
                @Override protected void run() throws Exception {
                    int n = neighborsUndeclaredName;
                }
            }
            """, Ct);
        var mine = Path.Combine(folder, "Mine.java");
        await File.WriteAllTextAsync(mine, """
            import ghidra.app.script.GhidraScript;

            public class Mine extends GhidraScript {
                @Override protected void run() throws Exception {
                    int n = myUndeclaredName;
                }
            }
            """, Ct);

        var refused = await Assert.ThrowsAsync<ModelContextProtocol.McpException>(() => run.ScriptAsync(scriptPath: mine));

        Assert.Contains("myUndeclaredName", refused.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("neighborsUndeclaredName", refused.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_script_leaves_no_compiled_bundle_behind()
    {
        // Each run compiled into a folder of its own under Ghidra's user settings and nothing took it away: 9,060 of
        // them had built up on one machine.
        await using var run = await Run.OpenAsync(writable: false);

        var reply = await run.ScriptAsync(inlineText: """
            println("folder " + getSourceFile().getParentFile().getAbsolutePath());
            println("settings " + ghidra.framework.Application.getUserSettingsDirectory().getAbsolutePath());
            """);

        var stdout = (string)ToolReply.Field(reply, "stdout")!;
        var folder = Printed(stdout, "folder ");
        var compiled = Path.Combine(Printed(stdout, "settings "), "osgi", "compiled-bundles", JavaHash(folder));
        Assert.True(Directory.Exists(Path.GetDirectoryName(compiled)), stdout);
        Assert.False(Directory.Exists(compiled), $"{compiled} is still there");
    }

    [Fact]
    public async Task A_script_on_a_read_only_program_leaves_nothing_in_the_journal()
    {
        // Its lines counted as script runs that might have changed the program, though nothing it changed can be saved,
        // and its copies filled the consumer's own folder. A run on a writable program is journaled as before.
        await using var readOnly = await Run.OpenAsync(writable: false);
        await using var writable = await Run.OpenAsync(writable: true);
        const string Script = "println(\"looked\");";

        await readOnly.ScriptAsync(inlineText: Script);
        await Assert.ThrowsAsync<ModelContextProtocol.McpException>(() => readOnly.ScriptAsync(inlineText: "throw new RuntimeException(\"x\");"));
        await writable.ScriptAsync(inlineText: Script);

        var unjournaled = await readOnly.Journal.ReadAsync(readOnly.Sha, Ct);
        Assert.DoesNotContain(unjournaled, l => l.Kind is "run_script" or "script_result");
        Assert.False(Directory.Exists(Path.Combine(readOnly.JournalDir, "scripts")));
        var journaled = await writable.Journal.ReadAsync(writable.Sha, Ct);
        Assert.Contains(journaled, l => l.Kind == "run_script");
        Assert.True(Directory.Exists(Path.Combine(writable.JournalDir, "scripts")));
    }

    [Fact]
    public async Task A_script_on_a_read_only_program_cannot_save_through_the_project()
    {
        // What D129 stands on: a read-only open hands a script no way into the project but its own I/O, which no
        // journal line ever vouched for. Through Ghidra, the save is refused and the file has no folder to write beside.
        await using var run = await Run.OpenAsync(writable: false);

        var reply = await run.ScriptAsync(inlineText: """
            var file = currentProgram.getDomainFile();
            try {
                var again = (ghidra.program.model.listing.Program) file.getDomainObject(this, false, false, monitor);
                again.save("from a read-only script", monitor);
                println("saved through the project");
            } catch (Exception e) {
                println("save refused: " + e.getClass().getSimpleName());
            }
            println("folder " + file.getParent());
            """);

        var stdout = (string)ToolReply.Field(reply, "stdout")!;
        Assert.Contains("save refused: ReadOnlyException", stdout, StringComparison.Ordinal);
        Assert.Contains("folder null", stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_script_that_threw_says_where_in_its_own_lines_and_what_it_printed_first()
    {
        // The failure was the throw's one line: no frame, and nothing of what the script had printed, which is often the
        // one clue to how far it got.
        await using var run = await Run.OpenAsync(writable: true);

        var refused = await Assert.ThrowsAsync<ModelContextProtocol.McpException>(() => run.ScriptAsync(inlineText: """
            // line 1
            println("got as far as the table");
            class Walker {
                void walk() {
                    throw new IllegalStateException("bad row");
                }
            }
            new Walker().walk();
            """));

        Assert.Contains("bad row", refused.Message, StringComparison.Ordinal);
        Assert.Contains("got as far as the table", refused.Message, StringComparison.Ordinal);
        // The snippet's own line numbers, not ones shifted by the class wrapped around it.
        Assert.Matches(@"Walker\.walk\(GhsInline_\w+\.java:5\)", refused.Message);
        Assert.Matches(@"\.run\(GhsInline_\w+\.java:8\)", refused.Message);
        Assert.DoesNotContain("GhidraLibraryEngine", refused.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("io.grpc", refused.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_stack_overflow_is_told_in_a_few_lines()
    {
        // The JVM keeps 1,024 frames of the recursion, each the same line.
        await using var run = await Run.OpenAsync(writable: true);

        var refused = await Assert.ThrowsAsync<ModelContextProtocol.McpException>(() => run.ScriptAsync(inlineText: """
            class Deep { int down(int n) { return down(n + 1) + 1; } }
            println("" + new Deep().down(0));
            """));

        Assert.Contains("StackOverflowError", refused.Message, StringComparison.Ordinal);
        Assert.Contains("more times", refused.Message, StringComparison.Ordinal);
        Assert.InRange(refused.Message.Split('\n').Length, 2, 12);
    }

    [Fact]
    public async Task A_long_output_goes_whole_to_a_file_and_the_reply_says_where()
    {
        // A reply past the host's ceiling reached the agent as a pointer to the host's own copy of the JSON, or not at all.
        await using var run = await Run.OpenAsync(writable: false);

        var reply = await run.ScriptAsync(inlineText: """
            for (int i = 0; i < 4000; i++) { println(String.format("row %05d of the export", i)); }
            """);

        var stdout = (string)ToolReply.Field(reply, "stdout")!;
        var file = (string?)ToolReply.Field(reply, "stdout_file");
        Assert.NotNull(file);
        var whole = await File.ReadAllTextAsync(file, Ct);
        Assert.InRange(stdout.Length, 1, ScriptTools.PrintedCap);
        Assert.StartsWith(stdout, whole, StringComparison.Ordinal);
        Assert.Contains("row 03999 of the export", whole, StringComparison.Ordinal);
        Assert.Equal(whole.Length, ToolReply.Field(reply, "stdout_chars"));
        Assert.Null(ToolReply.Field(reply, "stderr_file"));
    }

    private static string Printed(string stdout, string label)
    {
        var line = stdout.Split('\n').First(l => l.Contains(label, StringComparison.Ordinal));
        return line[(line.IndexOf(label, StringComparison.Ordinal) + label.Length)..].Trim();
    }

    // Java's String.hashCode, which names a source bundle's compiled folder.
    private static string JavaHash(string text)
    {
        var hash = 0;
        foreach (var c in text)
        {
            hash = unchecked((31 * hash) + c);
        }
        return ((uint)hash).ToString("x", System.Globalization.CultureInfo.InvariantCulture);
    }
}

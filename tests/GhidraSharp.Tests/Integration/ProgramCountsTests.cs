using Const24.GhidraSharp.Mcp.Tools;
using ModelContextProtocol;
using static Const24.GhidraSharp.Tests.Integration.X86Image;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// The function count <c>open_program</c>, <c>survey_program</c> and <c>list_functions</c> give on a real
/// engine, and what it leaves out: imported functions, their placeholders, and a loader's stubs.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class ProgramCountsTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_raw_image_is_surveyed_by_what_its_block_holds_and_not_by_its_name()
    {
        var image = FiveFunctions();
        await using var bench = await ToolBench.OpenAsync(image, writable: false);

        var memory = ToolReply.Field(await GraphTools.SurveyProgram(bench.Sessions, bench.ProgramId, ct: Ct), "memory")!;

        Assert.Equal((ulong)image.Length, ToolReply.Field(memory, "initialized_bytes"));
        Assert.Equal((ulong)image.Length, ToolReply.Field(memory, "executable_bytes"));
        Assert.Null(ToolReply.Field(memory, "text_bytes"));
        Assert.Null(ToolReply.Field(memory, "data_bytes"));
    }

    // A language's own default blocks are mapped and empty, and a project imported before D67 has them flagged
    // execute, so an image could report far more executable bytes than it has bytes.
    [Fact]
    public async Task A_language_default_block_with_nothing_in_it_is_not_executable_bytes()
    {
        var image = new byte[512];
        await using var bench = await ToolBench.OpenAsync(image, writable: true, "0x0", "avr8:LE:16:default");
        await bench.RunScriptAsync("MarkEveryBlockExecutable", """
            import ghidra.app.script.GhidraScript;
            import ghidra.program.model.mem.MemoryBlock;

            public class MarkEveryBlockExecutable extends GhidraScript {
                @Override protected void run() throws Exception {
                    for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
                        block.setExecute(true);
                    }
                }
            }
            """);

        var memory = ToolReply.Field(await GraphTools.SurveyProgram(bench.Sessions, bench.ProgramId, ct: Ct), "memory")!;
        var blocks = await bench.ClientCallAsync(c => c.ListMemoryBlocksAsync(Ct));

        // The control: the shape is really there on this language.
        Assert.Contains(blocks, b => b.Execute && !b.Initialized);
        Assert.Equal((ulong)image.Length, ToolReply.Field(memory, "initialized_bytes"));
        Assert.Equal((ulong)image.Length, ToolReply.Field(memory, "executable_bytes"));
    }

    private const string AddImportAndFunction = """
        import ghidra.app.script.GhidraScript;
        import ghidra.program.model.symbol.SourceType;

        public class AddImportAndFunction extends GhidraScript {
            @Override protected void run() throws Exception {
                currentProgram.getExternalManager().addExtFunction("LIB.dll", "imported_fn", null, SourceType.USER_DEFINED);
                createFunction(toAddr(0x401100L), "added_by_script");
            }
        }
        """;

    [Fact]
    public async Task Open_survey_and_list_give_one_count_and_keep_it_as_the_program_changes()
    {
        await using var bench = await ToolBench.OpenAsync(FiveFunctions(), writable: true);

        var first = await bench.OpenToolAsync();
        Assert.Equal(5, ToolReply.Field(first, "functions"));
        Assert.Equal(0, ToolReply.Field(first, "external_functions"));

        await bench.RunScriptAsync("AddImportAndFunction", AddImportAndFunction);

        // The open again, which hands back the session it already has: it must not answer from the first.
        var again = await bench.OpenToolAsync();
        Assert.Equal(6, ToolReply.Field(again, "functions"));
        Assert.Equal(1, ToolReply.Field(again, "external_functions"));

        var survey = await GraphTools.SurveyProgram(bench.Sessions, bench.ProgramId, ct: Ct);
        Assert.Equal(6, ToolReply.Field(survey, "function_count"));
        Assert.Equal(1, ToolReply.Field(survey, "external_function_count"));

        Assert.Equal(6, ToolReply.Field(await NavigationTools.ListFunctions(bench.Sessions, bench.ProgramId, ct: Ct), "Total"));

        // Ghidra's own count is the two together, so nothing falls between them.
        Assert.Equal(7, await bench.RecordedFunctionCountAsync());
    }

    [Fact]
    public async Task An_open_of_a_program_a_script_is_running_on_answers_without_the_counts_and_without_waiting()
    {
        // The count waited for the engine, which the script held, so the open came back only when the script did.
        await using var bench = await ToolBench.OpenAsync(FiveFunctions(), writable: false);
        var started = Path.Combine(bench.Work, "started").Replace('\\', '/');
        var release = Path.Combine(bench.Work, "release").Replace('\\', '/');
        var script = bench.RunScriptToolAsync($$"""
            new java.io.File("{{started}}").createNewFile();
            while (!new java.io.File("{{release}}").exists()) { Thread.sleep(50); }
            """);
        object open;
        try
        {
            while (!File.Exists(started))
            {
                await Task.Delay(50, Ct);
            }
            open = await bench.OpenToolAsync().WaitAsync(TimeSpan.FromSeconds(30), Ct);
        }
        finally
        {
            await File.WriteAllTextAsync(release, "", Ct);
        }
        await script.WaitAsync(TimeSpan.FromMinutes(1), Ct);

        Assert.Null(ToolReply.Field(open, "functions"));
        Assert.Null(ToolReply.Field(open, "external_functions"));
        Assert.Contains("script is running", (string?)ToolReply.Field(open, "not_counted") ?? "", StringComparison.Ordinal);
        Assert.Equal(5, ToolReply.Field(await bench.OpenToolAsync(), "functions"));
    }

    // Where demangling puts a C++ import: in namespaces under its library, which is most of the imports of
    // any C++ binary. Two share a last name, which is why the name in a reply has to carry the namespaces.
    private const string AddNamespacedImports = """
        import ghidra.app.script.GhidraScript;
        import ghidra.program.model.symbol.SourceType;

        public class AddNamespacedImports extends GhidraScript {
            @Override protected void run() throws Exception {
                var externals = currentProgram.getExternalManager();
                var symbols = currentProgram.getSymbolTable();
                var library = externals.addExternalLibraryName("LIB.dll", SourceType.USER_DEFINED);
                var foo = symbols.createNameSpace(library, "Foo", SourceType.USER_DEFINED);
                var bar = symbols.createClass(foo, "Bar", SourceType.USER_DEFINED);
                externals.addExtFunction("LIB.dll", "plain_import", null, SourceType.USER_DEFINED);
                externals.addExtFunction(foo, "free_fn", null, SourceType.USER_DEFINED);
                externals.addExtFunction(foo, "baz", null, SourceType.USER_DEFINED);
                externals.addExtFunction(bar, "baz", null, SourceType.USER_DEFINED);
                externals.addExtLocation(bar, "a_global", null, SourceType.USER_DEFINED);
            }
        }
        """;

    [Fact]
    public async Task An_import_in_a_namespace_is_listed_and_counted_like_any_other()
    {
        await using var bench = await ToolBench.OpenAsync(FiveFunctions(), writable: true);
        await bench.RunScriptAsync("AddNamespacedImports", AddNamespacedImports);

        var imports = await bench.ClientCallAsync(c => c.ListImportsAsync(null, Ct));

        Assert.Equal(
            ["Foo::Bar::a_global", "Foo::Bar::baz", "Foo::baz", "Foo::free_fn", "plain_import"],
            imports.Select(i => i.Name).Order(StringComparer.Ordinal));
        Assert.All(imports, i => Assert.Equal("LIB.dll", i.Library));
        Assert.DoesNotContain(imports, i => i.Name == "Foo::Bar::a_global" && i.IsFunction);

        // Each is its own row, though two end in the same word.
        Assert.Equal(5, imports.Select(i => i.ExternalAddress).Distinct().Count());
        Assert.All(imports, i => Assert.StartsWith("EXTERNAL:", i.ExternalAddress, StringComparison.Ordinal));
        Assert.Equal(5, (await bench.ClientCallAsync(c => c.ListImportsAsync("lib", Ct))).Count);
        Assert.Empty(await bench.ClientCallAsync(c => c.ListImportsAsync("other", Ct)));

        var opened = await bench.OpenToolAsync();
        Assert.Equal(4, ToolReply.Field(opened, "external_functions"));
        var survey = await GraphTools.SurveyProgram(bench.Sessions, bench.ProgramId, ct: Ct);
        Assert.Equal(4, ToolReply.Field(survey, "external_function_count"));

        Assert.Equal(5 + 4, await bench.RecordedFunctionCountAsync());
    }

    [Fact]
    public async Task An_imports_placeholder_is_not_a_function_of_this_program()
    {
        await using var bench = await ToolBench.OpenAsync(FiveFunctions(), writable: true);
        await bench.RunScriptAsync("AddPlaceholderAndUnbackedFunction", AddPlaceholderAndUnbackedFunction);

        var listed = await bench.ClientCallAsync(c => c.ListFunctionsAsync(ct: Ct));
        Assert.DoesNotContain(listed, f => f.EntryPoint == Placeholder);
        Assert.Contains(listed, f => f.EntryPoint == Unbacked);

        // One set, wherever the program's functions are counted or walked.
        Assert.Equal(6, listed.Count);
        var opened = await bench.OpenToolAsync();
        Assert.Equal(6, ToolReply.Field(opened, "functions"));
        Assert.Equal(1, ToolReply.Field(opened, "external_functions"));
        var sweep = await bench.ClientCallAsync(async c =>
        {
            var seen = new List<string>();
            await foreach (var d in c.DecompileManyAsync(all: true, ct: Ct))
            {
                seen.Add(d.EntryPoint);
            }
            return seen;
        });
        Assert.Equal(6, sweep.Count);
        Assert.DoesNotContain(Placeholder, sweep);

        // Ghidra's own count is those, the import, and its placeholder.
        Assert.Equal(6 + 1 + 1, await bench.RecordedFunctionCountAsync());

        // Nothing is lost: the address still answers, and says what it is.
        var function = await CodeTools.Function(bench.Sessions, bench.ProgramId, "0x" + Placeholder, ct: Ct);
        Assert.Equal("imported_fn", ToolReply.Field(function, "name"));
        var byName = await CodeTools.Function(bench.Sessions, bench.ProgramId, "imported_fn", ct: Ct);
        Assert.Equal(Placeholder, ToolReply.Field(byName, "entry"));
        var refused = await Assert.ThrowsAsync<McpException>(() => bench.FingerprintAsync(Placeholder));
        Assert.Contains("imported function", refused.Message, StringComparison.Ordinal);
    }

    // Ghidra's own Linux decompile is dynamically linked C++, the shape a fixture written here only imitates.
    private static string LinuxDecompile()
    {
        var path = Path.Combine(
            Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR") ?? "",
            "Ghidra", "Features", "Decompiler", "os", "linux_x86_64", "decompile");
        Prerequisite.Require(File.Exists(path), "needs the Linux decompile a Ghidra release carries");
        return path;
    }

    [Fact]
    public async Task A_dynamically_linked_binary_counts_each_import_once()
    {
        var image = await File.ReadAllBytesAsync(LinuxDecompile(), Ct);
        await using var bench = await ToolBench.OpenAsync(image, writable: true, baseAddress: null, language: null);

        var opened = await bench.OpenToolAsync();
        var survey = await GraphTools.SurveyProgram(bench.Sessions, bench.ProgramId, ct: Ct);
        var listed = await bench.ClientCallAsync(c => c.ListFunctionsAsync(ct: Ct));
        var imports = await bench.ClientCallAsync(c => c.ListImportsAsync(null, Ct));
        var (records, inEmptyBlocks, firstInEmptyBlock) = await bench.FunctionShapesAsync();

        var functions = (int)ToolReply.Field(opened, "functions")!;
        var externals = (int)ToolReply.Field(opened, "external_functions")!;
        Assert.Equal(listed.Count, functions);
        Assert.Equal(listed.Count, ToolReply.Field(survey, "function_count"));
        Assert.Equal(imports.Count(i => i.IsFunction), externals);
        Assert.Equal(externals, ToolReply.Field(survey, "external_function_count"));

        // Demangled by analysis into the namespaces D35 reads below.
        Assert.Contains(imports, i => i.IsFunction && i.Name.StartsWith("std::", StringComparison.Ordinal));

        // One placeholder per import, none of them a row, so Ghidra's own count comes out exact.
        Assert.Equal(externals, inEmptyBlocks);
        Assert.Equal(records, functions + externals + inEmptyBlocks);
        Assert.DoesNotContain(listed, f => f.EntryPoint == firstInEmptyBlock);

        // A stub with code that jumps to an import does stay: it is what the program's calls reach.
        Assert.Contains(listed, f => f.IsThunk && f.Size > 1);

        // And the address imports gives for an import leads there. None of these has a reference of its own.
        foreach (var import in imports.Where(i => i.IsFunction))
        {
            var references = await bench.ClientCallAsync(c => c.GetReferencesToAsync(import.ExternalAddress, Ct));
            Assert.True(references.Count > 0, $"no references to {import.Name}");
        }
    }

    [Fact]
    public async Task A_loaders_placeholders_are_left_out_before_analysis_too()
    {
        await using var bench = await ToolBench.OpenAsync(FiveFunctions(), writable: false);

        var info = await bench.ClientCallAsync(c => c.OpenProgramAsync(LinuxDecompile(), analyze: false, ct: Ct));
        var listed = await bench.ClientCallAsync(c => c.ListFunctionsAsync(ct: Ct));
        var (_, inEmptyBlocks, firstInEmptyBlock) = await bench.FunctionShapesAsync();

        Assert.True(inEmptyBlocks > 0);
        Assert.DoesNotContain(listed, f => f.EntryPoint == firstInEmptyBlock);
        Assert.Equal(listed.Count, info.FunctionCount);
    }

    // The count taken before analysis, on the path that analyzes. Unanalyzed, the engine reports its one
    // count in both fields, so a test there compares it with itself.
    [Fact]
    public async Task Functions_before_analysis_leaves_out_what_a_loader_made_for_its_imports()
    {
        var (image, _) = ElfWithImports.Build();
        await using var bench = await ToolBench.OpenAsync(image, writable: false, baseAddress: null, language: null);

        using var lease = await bench.Sessions.LeaseAsync(bench.ProgramId, Ct);

        Assert.True(lease.Session.Imported!.Analyzed);
        Assert.Equal(ElfWithImports.DefinedFunctions, lease.Session.Imported.FunctionsBeforeAnalysis);
        // The control: analysis has more to find here, so the two numbers are not one number twice.
        Assert.True(lease.Session.Imported.FunctionsAfterAnalysis > ElfWithImports.DefinedFunctions);

        // The engine has a second way in, with no project, which a library caller and a batch take.
        var opened = await lease.Session.Client.OpenProgramAsync(Path.Combine(bench.Work, "image.bin"), analyze: true, ct: Ct);

        Assert.True(opened.Analyzed);
        Assert.Equal(ElfWithImports.DefinedFunctions, opened.FunctionsBeforeAnalysis);
    }

    // Analysis is what turns a PE's imports into functions, and McpSessionTests holds the count against that
    // on a real one. This is the other path to the count, the one that opens a saved project.
    [Fact]
    public async Task The_engine_leaves_imported_functions_out_of_the_count_a_reopen_reports()
    {
        await using var bench = await ToolBench.OpenAsync(FiveFunctions(), writable: true);
        await bench.RunScriptAsync("AddImport", AddImport);

        using var lease = await bench.Sessions.LeaseAsync(bench.ProgramId, Ct);
        var client = lease.Session.Client;
        await client.SaveProgramAsync(Ct);
        var reopened = await client.OpenProgramAsync(lease.Session.ProgramName, lease.Session.GprPath, writable: true, ct: Ct);

        Assert.Equal(1, (await client.ListImportsAsync(null, Ct)).Count(i => i.IsFunction));
        Assert.Equal(5, reopened.FunctionCount);
        Assert.Equal(5, reopened.FunctionsBeforeAnalysis);
    }
}

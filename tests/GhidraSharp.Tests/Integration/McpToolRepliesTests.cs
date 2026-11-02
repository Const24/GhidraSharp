using System.Security.Cryptography;
using System.Text;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// What the tools answer on a real engine, over a raw x86 image written here: its function set and
/// their exact instructions are known, it imports and analyses in seconds, and a script can give it the
/// shapes a tool has to tell apart, such as two functions sharing a name and an imported function.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class McpToolRepliesTests
{
    private const string Language = "x86:LE:32:default";
    private const string Base = "0x401000";

    private const string Entry = "00401000";
    private const string LoadsFirstGlobal = "00401020";
    private const string LoadsSecondGlobal = "00401030";
    private const string ReturnsOne = "00401040";
    private const string ReturnsTwo = "00401050";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // An entry that calls four leaves, so analysis finds exactly five functions. Each leaf is a load and a
    // RET: the first two differ only in which global they read, the last two only in a constant.
    private static byte[] FiveFunctions()
    {
        var image = new byte[0x1000];
        void Put(int at, params byte[] bytes) => bytes.CopyTo(image, at);
        Put(0x00, 0xE8, 0x1B, 0, 0, 0);                  // CALL +0x20
        Put(0x05, 0xE8, 0x26, 0, 0, 0);                  // CALL +0x30
        Put(0x0A, 0xE8, 0x31, 0, 0, 0);                  // CALL +0x40
        Put(0x0F, 0xE8, 0x3C, 0, 0, 0);                  // CALL +0x50
        Put(0x14, 0xC3);                                 // RET
        Put(0x20, 0xA1, 0x00, 0x40, 0x40, 0x00, 0xC3);   // MOV EAX,[0x00404000]; RET
        Put(0x30, 0xA1, 0x44, 0x44, 0x40, 0x00, 0xC3);   // MOV EAX,[0x00404444]; RET
        Put(0x40, 0xB8, 1, 0, 0, 0, 0xC3);               // MOV EAX,1; RET
        Put(0x50, 0xB8, 2, 0, 0, 0, 0xC3);               // MOV EAX,2; RET
        return image;
    }

    // In one namespace Ghidra refuses a duplicate, so the second moves into its own, which is also how a
    // real program gets one: C++ methods and thunks.
    private const string ShareAName = """
        import ghidra.app.script.GhidraScript;
        import ghidra.program.model.symbol.SourceType;

        public class ShareAName extends GhidraScript {
            @Override protected void run() throws Exception {
                var functions = currentProgram.getFunctionManager();
                var first = functions.getFunctionAt(toAddr(0x401040L));
                var second = functions.getFunctionAt(toAddr(0x401050L));
                second.setParentNamespace(currentProgram.getSymbolTable().createNameSpace(null, "second", SourceType.USER_DEFINED));
                first.setName("same_name", SourceType.USER_DEFINED);
                second.setName("same_name", SourceType.USER_DEFINED);
            }
        }
        """;

    [Fact]
    public async Task Full_detail_shows_the_code_of_the_function_it_resolved_when_a_name_is_shared()
    {
        await using var bench = await Bench.OpenAsync(FiveFunctions(), writable: true);
        await bench.RunScriptAsync("ShareAName", ShareAName);

        var reply = await CodeTools.Function(bench.Sessions, bench.ProgramId, "0x" + ReturnsTwo, "full", ct: Ct);

        Assert.Equal("same_name", ToolReply.Field(reply, "name"));
        Assert.Equal(ReturnsTwo, ToolReply.Field(reply, "entry"));
        var code = Assert.IsType<TextBlock>(ToolReply.Field(reply, "decompilation"));
        Assert.Contains("return 2", code.Text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_name_two_functions_have_is_refused_and_each_entry_given()
    {
        await using var bench = await Bench.OpenAsync(FiveFunctions(), writable: true);
        await bench.RunScriptAsync("ShareAName", ShareAName);
        string[] both = [ReturnsOne, ReturnsTwo];

        var function = await Assert.ThrowsAsync<AmbiguousFunctionNameException>(
            () => CodeTools.Function(bench.Sessions, bench.ProgramId, "same_name", ct: Ct));
        var decompile = await Assert.ThrowsAsync<AmbiguousFunctionNameException>(
            () => CodeTools.Decompile(bench.Sessions, bench.ProgramId, "same_name", ct: Ct));
        var library = await Assert.ThrowsAsync<AmbiguousFunctionNameException>(
            () => bench.ClientCallAsync(c => c.DecompileByNameAsync("same_name", ct: Ct)));

        Assert.Equal(both, function.Entries);
        Assert.Equal(both, decompile.Entries);
        Assert.Equal(both, library.Entries);
        Assert.All(both, entry => Assert.Contains(entry, function.Message, StringComparison.Ordinal));

        // Each entry it gave does answer, and with its own function.
        var second = await CodeTools.Decompile(bench.Sessions, bench.ProgramId, ReturnsTwo, ct: Ct);
        Assert.Contains("return 2", ((TextBlock)ToolReply.Field(second, "code")!).Text, StringComparison.Ordinal);
    }

    // A stub and the loader's placeholder behind it have one name, on every import of every ELF. Counting the
    // placeholder would refuse them all.
    [Fact]
    public async Task An_imports_stub_answers_to_its_name_though_its_placeholder_has_it_too()
    {
        var (image, _) = ElfWithImports.Build();
        await using var bench = await Bench.OpenAsync(image, writable: false, baseAddress: null, language: null);

        var stub = (await bench.ClientCallAsync(c => c.ListFunctionsAsync(ct: Ct))).Single(f => f.IsThunk && f.Name == "plain_import");

        var answer = await CodeTools.Function(bench.Sessions, bench.ProgramId, "plain_import", ct: Ct);

        Assert.Equal(stub.EntryPoint, ToolReply.Field(answer, "entry"));
    }

    [Fact]
    public async Task Full_detail_says_why_when_the_real_decompiler_gives_up()
    {
        // Past the engine's cap of 50,000 instructions the decompiler returns a failure, not code.
        var tooLong = new byte[60_001];
        Array.Fill(tooLong, (byte)0x90);   // NOP
        tooLong[^1] = 0xC3;                // RET
        await using var bench = await Bench.OpenAsync(tooLong, writable: false);

        var reply = await CodeTools.Function(bench.Sessions, bench.ProgramId, Base, "full", ct: Ct);

        Assert.Equal("FUN_00401000", ToolReply.Field(reply, "name"));
        Assert.False(string.IsNullOrWhiteSpace((string?)ToolReply.Field(reply, "decompile_error")));
        Assert.Null(ToolReply.Field(reply, "decompilation"));
    }

    private const string AddImport = """
        import ghidra.app.script.GhidraScript;
        import ghidra.program.model.symbol.SourceType;

        public class AddImport extends GhidraScript {
            @Override protected void run() throws Exception {
                currentProgram.getExternalManager().addExtFunction("LIB.dll", "imported_fn", null, SourceType.USER_DEFINED);
            }
        }
        """;

    [Fact]
    public async Task A_fingerprint_of_an_imported_function_says_there_is_no_code_to_read()
    {
        await using var bench = await Bench.OpenAsync(FiveFunctions(), writable: true);
        await bench.RunScriptAsync("AddImport", AddImport);
        var imports = await bench.ClientCallAsync(c => c.ListImportsAsync(null, Ct));

        var refused = await Assert.ThrowsAsync<McpException>(() => GraphTools.FunctionFingerprint(
            bench.Sessions, bench.ProgramId, Assert.Single(imports).ExternalAddress, Ct));

        Assert.Contains("imported_fn", refused.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_raw_image_is_surveyed_by_what_its_block_holds_and_not_by_its_name()
    {
        var image = FiveFunctions();
        await using var bench = await Bench.OpenAsync(image, writable: false);

        var memory = ToolReply.Field(await GraphTools.SurveyProgram(bench.Sessions, bench.ProgramId, Ct), "memory")!;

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
        await using var bench = await Bench.OpenAsync(image, writable: true, "0x0", "avr8:LE:16:default");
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

        var memory = ToolReply.Field(await GraphTools.SurveyProgram(bench.Sessions, bench.ProgramId, Ct), "memory")!;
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
        await using var bench = await Bench.OpenAsync(FiveFunctions(), writable: true);

        var first = await bench.OpenToolAsync();
        Assert.Equal(5, ToolReply.Field(first, "functions"));
        Assert.Equal(0, ToolReply.Field(first, "external_functions"));

        await bench.RunScriptAsync("AddImportAndFunction", AddImportAndFunction);

        // The open again, which hands back the session it already has: it must not answer from the first.
        var again = await bench.OpenToolAsync();
        Assert.Equal(6, ToolReply.Field(again, "functions"));
        Assert.Equal(1, ToolReply.Field(again, "external_functions"));

        var survey = await GraphTools.SurveyProgram(bench.Sessions, bench.ProgramId, Ct);
        Assert.Equal(6, ToolReply.Field(survey, "function_count"));
        Assert.Equal(1, ToolReply.Field(survey, "external_function_count"));

        Assert.Equal(6, ToolReply.Field(await NavigationTools.ListFunctions(bench.Sessions, bench.ProgramId, ct: Ct), "Total"));

        // Ghidra's own count is the two together, so nothing falls between them.
        Assert.Equal(7, await bench.RecordedFunctionCountAsync());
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
        await using var bench = await Bench.OpenAsync(FiveFunctions(), writable: true);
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
        var survey = await GraphTools.SurveyProgram(bench.Sessions, bench.ProgramId, Ct);
        Assert.Equal(4, ToolReply.Field(survey, "external_function_count"));

        Assert.Equal(5 + 4, await bench.RecordedFunctionCountAsync());
    }

    // What an ELF loader leaves for an import, beside the shape it must not be taken for: a function someone
    // defined at an address the image does not cover, which is theirs and stays.
    private const string AddPlaceholderAndUnbackedFunction = """
        import ghidra.app.script.GhidraScript;
        import ghidra.program.model.address.AddressSet;
        import ghidra.program.model.symbol.SourceType;

        public class AddPlaceholderAndUnbackedFunction extends GhidraScript {
            @Override protected void run() throws Exception {
                var imported = currentProgram.getExternalManager().addExtFunction("LIB.dll", "imported_fn", null, SourceType.USER_DEFINED);
                currentProgram.getMemory().createUninitializedBlock("EXTERNAL", toAddr(0x500000L), 16, false);
                var functions = currentProgram.getFunctionManager();
                var placeholder = toAddr(0x500000L);
                functions.createThunkFunction("imported_fn", currentProgram.getGlobalNamespace(), placeholder,
                    new AddressSet(placeholder), imported.getFunction(), SourceType.USER_DEFINED);
                var unbacked = toAddr(0x500008L);
                functions.createFunction("in_unmapped_memory", unbacked, new AddressSet(unbacked), SourceType.USER_DEFINED);
            }
        }
        """;

    private const string Placeholder = "00500000";
    private const string Unbacked = "00500008";

    [Fact]
    public async Task An_imports_placeholder_is_not_a_function_of_this_program()
    {
        await using var bench = await Bench.OpenAsync(FiveFunctions(), writable: true);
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
        var refused = await Assert.ThrowsAsync<McpException>(() => bench.FingerprintAsync(Placeholder));
        Assert.Contains("imported function", refused.Message, StringComparison.Ordinal);
    }

    // A hash of no text looks like any other hash, and two such functions look like one.
    [Fact]
    public async Task A_fingerprint_of_a_function_with_no_instructions_is_refused()
    {
        await using var bench = await Bench.OpenAsync(FiveFunctions(), writable: true);
        await bench.RunScriptAsync("AddPlaceholderAndUnbackedFunction", AddPlaceholderAndUnbackedFunction);

        var refused = await Assert.ThrowsAsync<McpException>(() => bench.FingerprintAsync(Unbacked));

        Assert.Contains("in_unmapped_memory", refused.Message, StringComparison.Ordinal);
        Assert.Contains("no instructions", refused.Message, StringComparison.Ordinal);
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
        await using var bench = await Bench.OpenAsync(image, writable: true, baseAddress: null, language: null);

        var opened = await bench.OpenToolAsync();
        var survey = await GraphTools.SurveyProgram(bench.Sessions, bench.ProgramId, Ct);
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
        await using var bench = await Bench.OpenAsync(FiveFunctions(), writable: false);

        var info = await bench.ClientCallAsync(c => c.OpenProgramAsync(LinuxDecompile(), analyze: false, ct: Ct));
        var listed = await bench.ClientCallAsync(c => c.ListFunctionsAsync(ct: Ct));
        var (_, inEmptyBlocks, firstInEmptyBlock) = await bench.FunctionShapesAsync();

        Assert.True(inEmptyBlocks > 0);
        Assert.DoesNotContain(listed, f => f.EntryPoint == firstInEmptyBlock);
        Assert.Equal(listed.Count, info.FunctionCount);
    }

    // The count taken before analysis, on the path that analyses. Unanalysed, the engine reports its one
    // count in both fields, so a test there compares it with itself.
    [Fact]
    public async Task Functions_before_analysis_leaves_out_what_a_loader_made_for_its_imports()
    {
        var (image, _) = ElfWithImports.Build();
        await using var bench = await Bench.OpenAsync(image, writable: false, baseAddress: null, language: null);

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

    // BatchExtractor walks symbols, and an import and its stub each have one under the same short name.
    [Fact]
    public async Task A_batch_writes_each_reference_to_an_import_once()
    {
        var work = Directory.CreateTempSubdirectory("ghs_batch_anchors_").FullName;
        var path = Path.Combine(work, "library.so");
        await File.WriteAllBytesAsync(path, ElfWithImports.Build().Image, Ct);
        await using var pool = await GhidraServerPool.StartAsync(1, RealEngine(), Ct);

        var summaries = await BatchExtractor.RunAsync(
            pool,
            [path],
            work,
            new BatchExtractorOptions
            {
                Decompile = new DecompileOptions { Enabled = false },
                Symbols = false,
                Anchors = new AnchorOptions { Apis = ["plain_import"] },
            },
            ct: Ct);

        Assert.Null(summaries.Single().Error);
        Assert.Empty(summaries.Single().Failures);
        var rows = (await File.ReadAllLinesAsync(Path.Combine(work, summaries.Single().OutputStem + ".anchors.tsv"), Ct))
            .Skip(1)
            .Select(line => line.Split('\t'))
            .ToList();
        // The call, the stub's jump and the table entry.
        Assert.Equal(3, rows.Count);
        Assert.Equal(summaries.Single().AnchorHits, rows.Count);
        Assert.Contains(rows, row => row[3] == "use");
        Assert.All(rows, row => Assert.Equal("plain_import", row[0]));
        // Not the import's own address, which no reference names.
        Assert.DoesNotContain(rows, row => row[1].StartsWith("EXTERNAL:", StringComparison.Ordinal));
    }

    // Past the instruction limit the server sets, the real decompiler refuses and the sweep goes on.
    [Fact]
    public async Task A_batch_gives_the_function_the_decompiler_refused_a_row_and_writes_the_others()
    {
        var work = Directory.CreateTempSubdirectory("ghs_batch_refused_").FullName;
        var path = Path.Combine(work, "long.bin");
        await File.WriteAllBytesAsync(path, ElfWithLongFunction.Build(), Ct);
        await using var pool = await GhidraServerPool.StartAsync(1, RealEngine(), Ct);

        var summary = (await BatchExtractor.RunAsync(
            pool,
            [path],
            work,
            new BatchExtractorOptions { Symbols = false, Anchors = new AnchorOptions { Enabled = false } },
            ct: Ct)).Single();

        Assert.Null(summary.Error);
        Assert.Equal(1, summary.DecompiledOk);
        Assert.Equal(1, summary.DecompiledFailed);
        var row = (await File.ReadAllLinesAsync(Path.Combine(work, summary.OutputStem + ".failures.tsv"), Ct)).Skip(1).Single().Split('\t');
        Assert.Equal(["function", ElfWithLongFunction.LongFunctionAddress], row[..2]);
        Assert.Equal(summary.Failures.Single().Name, row[2]);
        Assert.Contains("instructions", row[3], StringComparison.OrdinalIgnoreCase);
        var decompiled = await File.ReadAllTextAsync(Path.Combine(work, summary.OutputStem + ".c"), Ct);
        Assert.Contains("fn @" + ElfWithLongFunction.ShortFunctionAddress, decompiled, StringComparison.Ordinal);
        Assert.DoesNotContain("fn @" + ElfWithLongFunction.LongFunctionAddress, decompiled, StringComparison.Ordinal);
    }

    // An ELF import's calls reach its stub, whose symbol has the short name, and nothing refers to the address
    // imports gives for it. So the name imports hands out matched one row with nothing behind it, which reads
    // as "nothing calls this". Two of these imports end in the same word, so that word cannot be the way there.
    [Fact]
    public async Task Anchors_given_the_name_imports_hands_out_returns_the_calls_that_reach_its_stub()
    {
        var (image, calls) = ElfWithImports.Build();
        await using var bench = await Bench.OpenAsync(image, writable: false, baseAddress: null, language: null);

        var imports = await bench.ClientCallAsync(c => c.ListImportsAsync(null, Ct));
        var functions = await bench.ClientCallAsync(c => c.ListFunctionsAsync(ct: Ct));
        Assert.Equal(
            ["Foo::Bar::baz", "Foo::baz", "Foo::unused", "plain_import"],
            imports.Select(i => i.Name).Order(StringComparer.Ordinal));

        foreach (var import in imports.OrderBy(i => i.Name, StringComparer.Ordinal))
        {
            // The control is Foo::unused: it has a stub and no calls, and that answer is still empty.
            var expected = calls[import.Name]
                .Select(call => (call.Function, CallSite: AddressPlus(functions.Single(f => f.Name == call.Function).EntryPoint, call.Offset)))
                .OrderBy(call => call.CallSite, StringComparer.Ordinal)
                .ToList();

            var rows = ((IEnumerable<object>)ToolReply.Field(
                await GraphTools.Anchors(bench.Sessions, bench.ProgramId, [import.Name], ct: Ct), "matches")!).ToList();
            var callers = rows
                .Where(row => (string)ToolReply.Field(row, "reference_type")! == DirectCall)
                .Select(row => (Function: (string)ToolReply.Field(row, "containing_function")!, CallSite: (string)ToolReply.Field(row, "call_site")!))
                .OrderBy(call => call.CallSite, StringComparer.Ordinal)
                .ToList();
            Assert.Equal(expected, callers);

            // The address imports gives for this purpose answers the same. Nothing names that address, so each
            // row names what it does point at. A flat name also matches the symbols of its stub, and that finds
            // the same references again, which must not make a second row.
            var references = await bench.ClientCallAsync(c => c.GetReferencesToAsync(import.ExternalAddress, Ct));
            Assert.Equal(
                references.Select(r => (From: r.FromAddress, To: r.ToAddress)).Order(),
                rows.Select(row => (From: (string)ToolReply.Field(row, "call_site")!, To: (string)ToolReply.Field(row, "symbol_address")!)).Order());
            Assert.DoesNotContain(references, r => r.ToAddress == import.ExternalAddress);
        }
    }

    // A call reaches the stub, the stub reaches the loader's placeholder, and no list has that placeholder.
    // So the edge has to name the import, or a walk from the address imports gives finds nothing.
    [Fact]
    public async Task A_stubs_target_is_the_import_at_the_address_imports_gives_for_it()
    {
        var (image, _) = ElfWithImports.Build();
        await using var bench = await Bench.OpenAsync(image, writable: false, baseAddress: null, language: null);

        var import = (await bench.ClientCallAsync(c => c.ListImportsAsync(null, Ct))).Single(i => i.Name == "plain_import");
        var functions = await bench.ClientCallAsync(c => c.ListFunctionsAsync(includeCalls: true, Ct));
        var stub = functions.Single(f => f.IsThunk && f.Name == "plain_import");

        Assert.Equal(import.ExternalAddress, stub.ThunkTargetEntry);
        Assert.Equal(import.Name, stub.ThunkTargetName);
        Assert.Contains(stub.EntryPoint, functions.Single(f => f.Name == "use").CallEntries!);

        // The lookup still answers at the placeholder, and says what it stands for.
        var (_, _, placeholder) = await bench.FunctionShapesAsync();
        var detail = await bench.ClientCallAsync(c => c.GetFunctionAtAsync(placeholder, includeCallers: false, Ct));
        Assert.StartsWith("EXTERNAL:", detail.ThunkTargetEntry, StringComparison.Ordinal);
    }

    // A jump is not a call, so Ghidra's own list of callees has nothing for this: 35 of the 36 thunks of
    // decompile.exe, measured on 2026-11-01. Only the thunk's target says where the chain goes on.
    private const string ThunkAt = "00401020";
    private const string ThunkTarget = "00401040";

    private static byte[] CallThroughAThunk()
    {
        var image = new byte[0x1000];
        void Put(int at, params byte[] bytes) => bytes.CopyTo(image, at);
        Put(0x00, 0xE8, 0x1B, 0, 0, 0);       // CALL +0x20
        Put(0x05, 0xC3);                      // RET
        Put(0x20, 0xE9, 0x1B, 0, 0, 0);       // JMP +0x40
        Put(0x40, 0xB8, 7, 0, 0, 0, 0xC3);    // MOV EAX,7; RET
        return image;
    }

    [Fact]
    public async Task A_thunk_with_no_recorded_call_still_says_where_it_forwards()
    {
        await using var bench = await Bench.OpenAsync(CallThroughAThunk(), writable: false);

        var functions = await bench.ClientCallAsync(c => c.ListFunctionsAsync(includeCalls: true, Ct));
        var thunk = functions.Single(f => f.EntryPoint == ThunkAt);

        Assert.True(thunk.IsThunk);
        Assert.Empty(thunk.CallEntries!);
        Assert.Equal(ThunkTarget, thunk.ThunkTargetEntry);
        Assert.Equal(
            ThunkTarget,
            (await bench.ClientCallAsync(c => c.GetFunctionAtAsync(ThunkAt, includeCallers: false, Ct))).ThunkTargetEntry);
    }

    private static List<object> Items(object reply) => [.. (IEnumerable<object>)ToolReply.Field(reply, "items")!];

    private static IEnumerable<string> Entries(object reply) =>
        ((System.Collections.IEnumerable)ToolReply.Field(reply, "path")!).Cast<object>().Select(step => (string)ToolReply.Field(step, "entry")!);

    // Keyed on names, this graph has one same_name: its two edges collapse into one, and the callers of one
    // are the callers of the other.
    [Fact]
    public async Task Call_graph_keeps_two_functions_of_one_name_apart()
    {
        await using var bench = await Bench.OpenAsync(FiveFunctions(), writable: true);
        await bench.RunScriptAsync("ShareAName", ShareAName);

        var down = await GraphTools.CallGraph(bench.Sessions, bench.ProgramId, Entry, "down", ct: Ct);

        Assert.Equal(
            [LoadsFirstGlobal, LoadsSecondGlobal, ReturnsOne, ReturnsTwo],
            Items(down).Select(row => (string)ToolReply.Field(row, "to_entry")!));
        Assert.Equal("exhausted", ToolReply.Field(down, "stopped_by"));

        var up = await GraphTools.CallGraph(bench.Sessions, bench.ProgramId, ReturnsTwo, "up", ct: Ct);
        Assert.Equal(Entry, ToolReply.Field(Assert.Single(Items(up)), "from_entry"));
        Assert.Equal("same_name", ToolReply.Field(ToolReply.Field(up, "root")!, "name"));

        // By its entry, because its name no longer says which.
        var path = await GraphTools.CallGraph(bench.Sessions, bench.ProgramId, Entry, "path", target: ReturnsTwo, ct: Ct);
        Assert.Equal([Entry, ReturnsTwo], Entries(path));
    }

    // Every call to an import on an ELF goes through its stub, so a walk that stopped there, or could not
    // start from the address imports gives, would say nothing calls it.
    [Fact]
    public async Task Call_graph_reaches_an_import_through_its_stub_and_back()
    {
        var (image, _) = ElfWithImports.Build();
        await using var bench = await Bench.OpenAsync(image, writable: false, baseAddress: null, language: null);
        var imports = await bench.ClientCallAsync(c => c.ListImportsAsync(null, Ct));
        var functions = await bench.ClientCallAsync(c => c.ListFunctionsAsync(ct: Ct));
        var import = imports.Single(i => i.Name == "Foo::Bar::baz");
        var use = functions.Single(f => f.Name == "use").EntryPoint;

        var oneHop = await GraphTools.CallGraph(bench.Sessions, bench.ProgramId, import.ExternalAddress, "up", ct: Ct);
        var stubRow = Assert.Single(Items(oneHop));
        Assert.Equal(true, ToolReply.Field(stubRow, "thunk"));
        Assert.Equal(1, ToolReply.Field(stubRow, "edges_past_depth"));
        Assert.Equal("depth", ToolReply.Field(oneHop, "stopped_by"));

        var twoHops = await GraphTools.CallGraph(bench.Sessions, bench.ProgramId, import.ExternalAddress, "up", depth: 2, ct: Ct);
        Assert.Contains(Items(twoHops), row => (string)ToolReply.Field(row, "from_entry")! == use);
        Assert.Equal("exhausted", ToolReply.Field(twoHops, "stopped_by"));

        // By the name imports hands out, which no function has.
        var path = await GraphTools.CallGraph(bench.Sessions, bench.ProgramId, use, "path", target: import.Name, ct: Ct);
        Assert.Equal("reached", ToolReply.Field(path, "goal_status"));
        Assert.Equal([use, (string)ToolReply.Field(stubRow, "from_entry")!, import.ExternalAddress], Entries(path));

        // The control: this one has a stub and nothing calls it.
        var unused = await GraphTools.CallGraph(bench.Sessions, bench.ProgramId, use, "path", target: "Foo::unused", ct: Ct);
        Assert.Equal("not_reached", ToolReply.Field(unused, "goal_status"));

        // By a name its stub has too, as a plain import's has on every ELF: nothing here is a choice to refuse.
        var plain = imports.Single(i => i.Name == "plain_import");
        var byShared = await GraphTools.CallGraph(bench.Sessions, bench.ProgramId, use, "path", target: plain.Name, ct: Ct);
        Assert.Equal(plain.ExternalAddress, Entries(byShared).Last());
    }

    // A PE's shape: a call through the import table goes straight to the import, and a stub of it sits unused.
    // Beside it, a function that merely has the name of another import.
    private const string ImportsBesideFunctions = """
        import ghidra.app.script.GhidraScript;
        import ghidra.program.model.symbol.RefType;
        import ghidra.program.model.symbol.SourceType;

        public class ImportsBesideFunctions extends GhidraScript {
            @Override protected void run() throws Exception {
                var externals = currentProgram.getExternalManager();
                var functions = currentProgram.getFunctionManager();
                var forwarded = externals.addExtFunction("LIB.dll", "forwarded", null, SourceType.USER_DEFINED);
                functions.getFunctionAt(toAddr(0x401040L)).setThunkedFunction(forwarded.getFunction());
                currentProgram.getReferenceManager().addExternalReference(
                    toAddr(0x401020L), 0, forwarded, SourceType.USER_DEFINED, RefType.COMPUTED_CALL);

                externals.addExtFunction("LIB.dll", "clash", null, SourceType.USER_DEFINED);
                functions.getFunctionAt(toAddr(0x401050L)).setName("clash", SourceType.USER_DEFINED);
            }
        }
        """;

    [Fact]
    public async Task Call_graph_finds_a_direct_call_to_an_import_by_the_name_its_stub_has()
    {
        await using var bench = await Bench.OpenAsync(FiveFunctions(), writable: true);
        await bench.RunScriptAsync("ImportsBesideFunctions", ImportsBesideFunctions);
        var imports = await bench.ClientCallAsync(c => c.ListImportsAsync(null, Ct));
        var forwarded = imports.Single(i => i.Name == "forwarded").ExternalAddress;

        var path = await GraphTools.CallGraph(bench.Sessions, bench.ProgramId, LoadsFirstGlobal, "path", target: "forwarded", ct: Ct);

        Assert.Equal("reached", ToolReply.Field(path, "goal_status"));
        Assert.Equal([LoadsFirstGlobal, forwarded], Entries(path));
    }

    [Fact]
    public async Task Call_graph_refuses_a_target_name_a_function_and_an_unrelated_import_have()
    {
        await using var bench = await Bench.OpenAsync(FiveFunctions(), writable: true);
        await bench.RunScriptAsync("ImportsBesideFunctions", ImportsBesideFunctions);
        var imports = await bench.ClientCallAsync(c => c.ListImportsAsync(null, Ct));

        var refused = await Assert.ThrowsAsync<AmbiguousFunctionNameException>(
            () => GraphTools.CallGraph(bench.Sessions, bench.ProgramId, LoadsFirstGlobal, "path", target: "clash", ct: Ct));

        Assert.Equal([imports.Single(i => i.Name == "clash").ExternalAddress, ReturnsTwo], refused.Entries);
    }

    [Fact]
    public async Task Call_graph_goes_through_a_thunk_that_records_no_call()
    {
        await using var bench = await Bench.OpenAsync(CallThroughAThunk(), writable: false);

        var path = await GraphTools.CallGraph(bench.Sessions, bench.ProgramId, Entry, "path", target: ThunkTarget, ct: Ct);

        Assert.Equal("reached", ToolReply.Field(path, "goal_status"));
        Assert.Equal([Entry, ThunkAt, ThunkTarget], Entries(path));
    }

    [Fact]
    public async Task Call_graph_refuses_a_target_name_two_functions_have()
    {
        await using var bench = await Bench.OpenAsync(FiveFunctions(), writable: true);
        await bench.RunScriptAsync("ShareAName", ShareAName);

        var refused = await Assert.ThrowsAsync<AmbiguousFunctionNameException>(
            () => GraphTools.CallGraph(bench.Sessions, bench.ProgramId, Entry, "path", target: "same_name", ct: Ct));

        Assert.Equal([ReturnsOne, ReturnsTwo], refused.Entries);
    }

    private const string DirectCall = "UNCONDITIONAL_CALL";

    private static string AddressPlus(string address, int offset) =>
        (Convert.ToUInt64(address, 16) + (ulong)offset).ToString("x8", System.Globalization.CultureInfo.InvariantCulture);

    // Analysis is what turns a PE's imports into functions, and McpSessionTests holds the count against that
    // on a real one. This is the other path to the count, the one that opens a saved project.
    [Fact]
    public async Task The_engine_leaves_imported_functions_out_of_the_count_a_reopen_reports()
    {
        await using var bench = await Bench.OpenAsync(FiveFunctions(), writable: true);
        await bench.RunScriptAsync("AddImport", AddImport);

        using var lease = await bench.Sessions.LeaseAsync(bench.ProgramId, Ct);
        var client = lease.Session.Client;
        await client.SaveProgramAsync(Ct);
        var reopened = await client.OpenProgramAsync(lease.Session.ProgramName, lease.Session.GprPath, writable: true, ct: Ct);

        Assert.Equal(1, (await client.ListImportsAsync(null, Ct)).Count(i => i.IsFunction));
        Assert.Equal(5, reopened.FunctionCount);
        Assert.Equal(5, reopened.FunctionsBeforeAnalysis);
    }

    [Fact]
    public async Task Code_hash_compares_instruction_text_with_what_moves_masked()
    {
        await using var bench = await Bench.OpenAsync(FiveFunctions(), writable: false);

        var firstGlobal = await bench.FingerprintAsync(LoadsFirstGlobal);
        var secondGlobal = await bench.FingerprintAsync(LoadsSecondGlobal);
        var one = await bench.FingerprintAsync(ReturnsOne);
        var two = await bench.FingerprintAsync(ReturnsTwo);

        // Different globals, one text after the mask: equal does not mean the same object.
        Assert.Equal(CodeHash(firstGlobal), CodeHash(secondGlobal));
        Assert.Equal(1, ToolReply.Field(firstGlobal, "masked_operands"));
        // Constants stay in, which is the point of hashing operands at all.
        Assert.NotEqual(CodeHash(one), CodeHash(two));
        Assert.Equal(0, ToolReply.Field(one, "masked_operands"));
        // What is hashed, spelled out: a recorded hash has to stay comparable, so this may not move.
        Assert.Equal(HashOf("MOV EAX,0x1\nRET"), CodeHash(one));
        Assert.Equal(HashOf("MOV EAX,[ADDR]\nRET"), CodeHash(firstGlobal));
    }

    [Fact]
    public async Task Code_hash_stays_the_same_when_the_code_moves()
    {
        await using var here = await Bench.OpenAsync(FiveFunctions(), writable: false);
        await using var moved = await Bench.OpenAsync(FiveFunctions(), writable: false, "0x501000");

        Assert.Equal(CodeHash(await here.FingerprintAsync(Entry)), CodeHash(await moved.FingerprintAsync("00501000")));
    }

    // SH-2 prints a literal load with the pool's resolved address, outside any brackets, and a branch with its
    // target. So before the operands were masked, equal hashes survived on 26 of 1,205 moved functions of a
    // real pair of images. One function three times over in one image: at two places, and at a third with one
    // constant changed. Each copy has its own pool and a different distance to the helper they all call.
    private const string Sh2Original = "00001100";
    private const string Sh2Moved = "00001300";
    private const string Sh2OtherConstant = "00001500";

    private static byte[] OneSh2FunctionMoved()
    {
        var image = new byte[0x1000];
        void Words(int at, params ushort[] words)
        {
            foreach (var word in words)
            {
                image[at++] = (byte)(word >> 8);
                image[at++] = (byte)word;
            }
        }

        void Copy(int at, ushort loadConstant, ushort callHelper) => Words(
            at,
            0x4F22,         // sts.l pr,@-r15
            0xD105,         // mov.l @(pool,pc),r1
            0x6012,         // mov.l @r1,r0
            0x8801,         // cmp/eq #1,r0
            0x8B01,         // bf .+6
            loadConstant,   // mov #c,r0
            callHelper,     // bsr helper
            0x0009,         // nop
            0x4F26,         // lds.l @r15+,pr
            0x000B,         // rts
            0x0009,         // nop
            0x0009,         // nop, padding up to the pool
            0x0000, 0x4000);

        Words(0x000, 0xB07E, 0x0009, 0xB17C, 0x0009, 0xB27A, 0x0009, 0x000B, 0x0009);  // bsr each copy; rts
        Copy(0x100, 0xE002, 0xB2F8);
        Copy(0x300, 0xE002, 0xB1F8);
        Copy(0x500, 0xE003, 0xB0F8);
        Words(0x700, 0x000B, 0x0009);                                                  // helper: rts
        return image;
    }

    [Fact]
    public async Task Code_hash_of_an_sh2_function_survives_a_move_and_still_tells_a_constant_apart()
    {
        await using var bench = await Bench.OpenAsync(OneSh2FunctionMoved(), writable: false, "0x1000", "SuperH:BE:32:SH-2");

        var original = await bench.FingerprintAsync(Sh2Original);

        Assert.Equal(CodeHash(original), CodeHash(await bench.FingerprintAsync(Sh2Moved)));
        Assert.NotEqual(CodeHash(original), CodeHash(await bench.FingerprintAsync(Sh2OtherConstant)));
        // The literal load, the branch and the call.
        Assert.Equal(3, ToolReply.Field(original, "masked_operands"));
    }

    // A function whose cold path sits below its entry, which analysis finds with no help: 310 of the 9,504
    // functions of Ghidra's own Linux decompile have this shape.
    private const string SplitEntry = "00401280";
    private const string SplitBelowEntry = "00401200";

    private static byte[] ColdPathBelowEntry(byte coldConstant)
    {
        var image = new byte[0x1000];
        void Put(int at, params byte[] bytes) => bytes.CopyTo(image, at);
        Put(0x000, 0xE8, 0x7B, 0x02, 0, 0);                  // CALL +0x280
        Put(0x005, 0xC3);                                    // RET
        Put(0x200, 0xB8, coldConstant, 0, 0, 0);             // MOV EAX,c
        Put(0x205, 0xE9, 0x83, 0, 0, 0);                     // JMP +0x28D
        Put(0x280, 0x85, 0xC0);                              // TEST EAX,EAX
        Put(0x282, 0x0F, 0x84, 0x78, 0xFF, 0xFF, 0xFF);      // JZ +0x200
        Put(0x288, 0xB8, 1, 0, 0, 0);                        // MOV EAX,1
        Put(0x28D, 0xC3);                                    // RET
        return image;
    }

    [Fact]
    public async Task Code_hash_covers_code_below_the_functions_entry()
    {
        await using var bench = await Bench.OpenAsync(ColdPathBelowEntry(0x11), writable: false);
        await using var other = await Bench.OpenAsync(ColdPathBelowEntry(0x99), writable: false);

        var fingerprint = await bench.FingerprintAsync(SplitEntry);

        Assert.Equal(SplitEntry, ToolReply.Field(fingerprint, "entry"));
        Assert.Equal(6, ToolReply.Field(fingerprint, "instruction_count"));
        // One byte apart, in the part of the body below the entry.
        Assert.NotEqual(CodeHash(fingerprint), CodeHash(await other.FingerprintAsync(SplitEntry)));
        // What is hashed, spelled out: the body in address order, so the cold path comes first.
        Assert.Equal(
            HashOf("MOV EAX,0x11\nJMP ADDR\nTEST EAX,EAX\nJZ ADDR\nMOV EAX,0x1\nRET"),
            CodeHash(fingerprint));
    }

    [Theory]
    [InlineData(SplitEntry)]
    [InlineData("00401288")]
    [InlineData(SplitBelowEntry)]
    public async Task Listing_with_no_count_reads_the_whole_function_whichever_address_names_it(string address)
    {
        await using var bench = await Bench.OpenAsync(ColdPathBelowEntry(0x11), writable: false);

        var page = await CodeTools.Listing(bench.Sessions, bench.ProgramId, "0x" + address, ct: Ct);

        Assert.Equal(6, ToolReply.Field(page, "Total"));
        var first = ((System.Collections.IEnumerable)ToolReply.Field(page, "Items")!).Cast<object>().First();
        Assert.Equal(SplitBelowEntry, ToolReply.Field(first, "address"));
        Assert.Equal("function_end", ToolReply.Field(page, "StoppedBy"));
    }

    private const string LooseCode = "00401800";
    private const int LooseCodeInstructions = 101;

    // Instructions no function holds, the shape of code analysis did not reach, up to the end of the listing.
    private static async Task<Bench> OpenWithLooseCodeAsync()
    {
        var image = FiveFunctions();
        for (var at = 0x800; at < 0x864; at += 2)
        {
            image[at] = 0x40;       // INC EAX
            image[at + 1] = 0x48;   // DEC EAX
        }
        image[0x864] = 0xC3;        // RET
        var bench = await Bench.OpenAsync(image, writable: true);
        await bench.RunScriptAsync("DisassembleLooseCode", """
            import ghidra.app.script.GhidraScript;

            public class DisassembleLooseCode extends GhidraScript {
                @Override protected void run() throws Exception {
                    disassemble(toAddr(0x401800L));
                }
            }
            """);
        return bench;
    }

    // The silent 64: hasMore false and a total of what was read, so it read as all there is.
    [Fact]
    public async Task Listing_outside_any_function_says_it_stopped_at_a_window_and_a_count_reads_further()
    {
        await using var bench = await OpenWithLooseCodeAsync();

        var window = await CodeTools.Listing(bench.Sessions, bench.ProgramId, LooseCode, ct: Ct);

        Assert.Equal(64, ToolReply.Field(window, "Total"));
        Assert.Equal("default_window", ToolReply.Field(window, "StoppedBy"));
        Assert.NotNull(ToolReply.Field(window, "Notice"));

        var further = await CodeTools.Listing(bench.Sessions, bench.ProgramId, LooseCode, count: 65, ct: Ct);
        Assert.Equal(65, ToolReply.Field(further, "Total"));
    }

    [Fact]
    public async Task Listing_outside_any_function_that_runs_out_first_does_not_blame_the_window()
    {
        await using var bench = await OpenWithLooseCodeAsync();

        // 80 of the 100 alternating bytes in, so 21 instructions are left.
        var page = await CodeTools.Listing(bench.Sessions, bench.ProgramId, "00401850", ct: Ct);

        Assert.Equal(21, ToolReply.Field(page, "Total"));
        Assert.Equal("end_of_listing", ToolReply.Field(page, "StoppedBy"));
    }

    // A count equal to what is left is the case the reply cannot see without looking one past it.
    [Theory]
    [InlineData(LooseCodeInstructions - 1, LooseCodeInstructions - 1, "count")]
    [InlineData(LooseCodeInstructions, LooseCodeInstructions, "end_of_listing")]
    [InlineData(LooseCodeInstructions + 1, LooseCodeInstructions, "end_of_listing")]
    [InlineData(int.MaxValue, LooseCodeInstructions, "end_of_listing")]
    public async Task Listing_with_a_count_tells_stopping_at_it_from_running_out(int count, int rows, string stoppedBy)
    {
        await using var bench = await OpenWithLooseCodeAsync();

        var page = await CodeTools.Listing(bench.Sessions, bench.ProgramId, LooseCode, count: count, limit: 1000, ct: Ct);

        Assert.Equal(rows, ToolReply.Field(page, "Total"));
        Assert.Equal(stoppedBy, ToolReply.Field(page, "StoppedBy"));
    }

    // An empty read of a function reads as a function with no code, which is a different thing.
    [Fact]
    public async Task Listing_a_function_with_nothing_disassembled_says_so()
    {
        await using var bench = await Bench.OpenAsync(FiveFunctions(), writable: true);
        await bench.RunScriptAsync("AddPlaceholderAndUnbackedFunction", AddPlaceholderAndUnbackedFunction);

        var page = await CodeTools.Listing(bench.Sessions, bench.ProgramId, Unbacked, ct: Ct);

        Assert.Equal(0, ToolReply.Field(page, "Total"));
        Assert.Equal("not_disassembled", ToolReply.Field(page, "StoppedBy"));
    }

    // Nothing could be disassembled in either, and saying that it is not reads as something to fix.
    [Fact]
    public async Task Listing_an_import_or_its_placeholder_says_it_is_imported()
    {
        await using var bench = await Bench.OpenAsync(FiveFunctions(), writable: true);
        await bench.RunScriptAsync("AddPlaceholderAndUnbackedFunction", AddPlaceholderAndUnbackedFunction);
        var import = Assert.Single(await bench.ClientCallAsync(c => c.ListImportsAsync(null, Ct)));

        foreach (var address in new[] { import.ExternalAddress, Placeholder })
        {
            var page = await CodeTools.Listing(bench.Sessions, bench.ProgramId, address, ct: Ct);

            Assert.Equal(0, ToolReply.Field(page, "Total"));
            Assert.Equal("imported", ToolReply.Field(page, "StoppedBy"));
        }
    }

    // total 0 was one answer for an address off the map, one inside a function that nothing names, and one
    // nothing refers to. address_in_memory and the function tell them apart, and the entry is where to ask next.
    // The address comes back as the server read it, which is what shows a bare number went to the default space.
    [Theory]
    [InlineData("0x900000", "00900000", false, null, null)]
    [InlineData(LooseCode, LooseCode, true, null, null)]
    [InlineData("00401041", "00401041", true, "FUN_00401040", ReturnsOne)]
    [InlineData(Entry, Entry, true, "FUN_00401000", Entry)]
    public async Task Xrefs_with_no_rows_says_what_the_address_is(string address, string read, bool inMemory, string? function, string? entry)
    {
        await using var bench = await OpenWithLooseCodeAsync();

        var page = await NavigationTools.Xrefs(bench.Sessions, bench.ProgramId, address, ct: Ct);

        Assert.Equal(0, ToolReply.Field(page, "Total"));
        var absence = ToolReply.Field(page, "Absence")!;
        Assert.Equal(read, ToolReply.Field(absence, "address"));
        Assert.Equal(inMemory, ToolReply.Field(absence, "address_in_memory"));
        Assert.Equal(function, ToolReply.Field(absence, "containing_function"));
        Assert.Equal(entry, ToolReply.Field(absence, "function_entry"));
        Assert.NotNull(ToolReply.Field(absence, "scope"));
    }

    // On a reply with rows the same block is noise a reader learns to skip (D31).
    [Fact]
    public async Task Xrefs_with_rows_carries_no_absence()
    {
        await using var bench = await Bench.OpenAsync(FiveFunctions(), writable: false);

        var page = await NavigationTools.Xrefs(bench.Sessions, bench.ProgramId, ReturnsOne, ct: Ct);

        Assert.Equal(1, ToolReply.Field(page, "Total"));
        Assert.Null(ToolReply.Field(page, "Absence"));
    }

    // What imports gives for one nobody calls: not in memory, which alone would read as a bad address.
    [Fact]
    public async Task Xrefs_on_an_import_nothing_calls_names_the_import()
    {
        await using var bench = await Bench.OpenAsync(FiveFunctions(), writable: true);
        await bench.RunScriptAsync("AddImport", AddImport);
        var import = Assert.Single(await bench.ClientCallAsync(c => c.ListImportsAsync(null, Ct)));

        var page = await NavigationTools.Xrefs(bench.Sessions, bench.ProgramId, import.ExternalAddress, ct: Ct);

        var absence = ToolReply.Field(page, "Absence")!;
        Assert.Equal(false, ToolReply.Field(absence, "address_in_memory"));
        Assert.Equal("imported_fn", ToolReply.Field(absence, "containing_function"));
    }

    // Four defined strings, and the last of them does not match "match": the shape that made a search say it
    // was cut short when nothing else would have matched.
    private static async Task<Bench> OpenWithStringsAsync()
    {
        var image = FiveFunctions();
        foreach (var (at, text) in new[] { (0x800, "match one"), (0x820, "other"), (0x840, "match two"), (0x860, "last") })
        {
            Encoding.ASCII.GetBytes(text).CopyTo(image, at);
        }
        var bench = await Bench.OpenAsync(image, writable: true);
        await bench.RunScriptAsync("DefineStrings", """
            import ghidra.app.script.GhidraScript;

            public class DefineStrings extends GhidraScript {
                @Override protected void run() throws Exception {
                    for (long at : new long[] { 0x401800L, 0x401820L, 0x401840L, 0x401860L }) {
                        clearListing(toAddr(at), toAddr(at + 0x1F));
                        createAsciiString(toAddr(at));
                    }
                }
            }
            """);
        return bench;
    }

    [Theory]
    [InlineData(1, true)]
    [InlineData(2, false)]
    [InlineData(3, false)]
    public async Task A_string_search_is_cut_short_only_when_another_match_exists(int limit, bool truncated)
    {
        await using var bench = await OpenWithStringsAsync();

        var found = await bench.ClientCallAsync(c => c.FindStringsAsync("match", limit, Ct));

        Assert.Equal(truncated, found.Truncated);
    }

    // Anything past the ceiling used to be out of reach, whatever the caller did but guess a narrower substring.
    [Fact]
    public async Task Find_strings_reaches_every_match_by_paging()
    {
        await using var bench = await OpenWithStringsAsync();

        var seen = new List<string>();
        int? next = 0;
        while (next is { } offset)
        {
            var page = await NavigationTools.FindStrings(bench.Sessions, bench.ProgramId, offset: offset, limit: 3, ct: Ct);
            seen.AddRange(((IEnumerable<object>)ToolReply.Field(page, "strings")!).Select(s => (string)ToolReply.Field(s, "text")!));
            next = (int?)ToolReply.Field(page, "next_offset");
            Assert.Equal(next is not null, ToolReply.Field(page, "has_more"));
        }

        Assert.Equal(["match one", "other", "match two", "last"], seen);
    }

    // "Not found" reads as "not in the program", and only what Ghidra defined as a string was looked at. Past
    // the end of what did match, that would be a false thing to say.
    [Theory]
    [InlineData("absent", 0, true)]
    [InlineData("match", 0, false)]
    [InlineData("match", 5, false)]
    public async Task Find_strings_says_what_it_searched_only_when_nothing_matched(string substring, int offset, bool scoped)
    {
        await using var bench = await OpenWithStringsAsync();

        var page = await NavigationTools.FindStrings(bench.Sessions, bench.ProgramId, substring, offset: offset, ct: Ct);

        Assert.Equal(scoped, ToolReply.Field(page, "absence") is not null);
        Assert.Equal(offset > 0, ToolReply.Field(page, "notice") is not null);
    }

    // Three functions whose cold paths lie apart from their entries, and a call to one function from each of those
    // paths. FUN_00401100's far run makes its size reach past 0x180, where FUN_00401300's cold path is, so entry
    // plus size names the wrong function there. At 0x600 it finds none. Its own call is in the run above its lowest,
    // so a body cut down to one run loses it, and the other two are below their entries, where entry and size miss.
    private static byte[] CallsFromColdPaths()
    {
        var image = new byte[0x1000];
        void Put(int at, params byte[] bytes) => bytes.CopyTo(image, at);
        void Rel32(int at, byte opcode, int target)
        {
            image[at] = opcode;
            BitConverter.TryWriteBytes(image.AsSpan(at + 1), target - (at + 5));
        }
        void HotPath(int entry, int cold)
        {
            Put(entry, 0x85, 0xC0);                              // TEST EAX,EAX
            Put(entry + 2, 0x0F, 0x84);                          // JZ cold
            BitConverter.TryWriteBytes(image.AsSpan(entry + 4), cold - (entry + 8));
            Put(entry + 8, 0xB8, 1, 0, 0, 0);                    // MOV EAX,1
            Put(entry + 13, 0xC3);                               // RET
        }

        Rel32(0x000, 0xE8, 0x100);
        Rel32(0x005, 0xE8, 0x300);
        Rel32(0x00A, 0xE8, 0x680);
        Put(0x00F, 0xC3);

        HotPath(0x100, 0x500);
        for (var at = 0x500; at < 0x590; at += 2)
        {
            // INC EAX; DEC EAX, as a run of one byte stops the disassembler.
            image[at] = 0x40;
            image[at + 1] = 0x48;
        }
        Rel32(0x590, 0xE8, 0x400);
        Rel32(0x595, 0xE9, 0x10D);

        HotPath(0x300, 0x180);
        Rel32(0x180, 0xE8, 0x400);
        Rel32(0x185, 0xE9, 0x30D);

        Put(0x400, 0xB8, 1, 0, 0, 0, 0xC3);                      // the function both call

        HotPath(0x680, 0x600);
        Rel32(0x600, 0xE8, 0x400);
        Rel32(0x605, 0xE9, 0x68D);
        return image;
    }

    [Fact]
    public async Task Anchors_names_the_function_a_call_in_a_split_body_belongs_to()
    {
        await using var bench = await Bench.OpenAsync(CallsFromColdPaths(), writable: true);
        await bench.RunScriptAsync("NameTheCallee", """
            import ghidra.app.script.GhidraScript;
            import ghidra.program.model.symbol.SourceType;

            public class NameTheCallee extends GhidraScript {
                @Override protected void run() throws Exception {
                    currentProgram.getFunctionManager().getFunctionAt(toAddr(0x401400L)).setName("called_api", SourceType.USER_DEFINED);
                }
            }
            """);

        var rows = (IEnumerable<object>)ToolReply.Field(
            await GraphTools.Anchors(bench.Sessions, bench.ProgramId, ["called_api"], ct: Ct), "matches")!;

        Assert.Equal(
            [("00401180", "FUN_00401300"), ("00401590", "FUN_00401100"), ("00401600", "FUN_00401680")],
            rows.Select(row => ((string)ToolReply.Field(row, "call_site")!, (string?)ToolReply.Field(row, "containing_function")))
                .OrderBy(row => row.Item1, StringComparer.Ordinal));
    }

    private const string WordAddressed = "avr8:LE:16:default";

    // RET in every word, so the vectors the language defines each stop at once, and two functions calling a third.
    private static byte[] CallsWhereAddressesCountWords()
    {
        var image = new byte[0x100];
        void Word(int at, int value) => BitConverter.TryWriteBytes(image.AsSpan(at * 2), (ushort)value);
        for (var at = 0; at < image.Length / 2; at++)
        {
            Word(at, 0x9508);
        }
        void RelativeCall(int at, int target) => Word(at, 0xD000 | (target - at - 1));
        RelativeCall(0x40, 0x60);
        RelativeCall(0x50, 0x60);
        return image;
    }

    // Every body here ends in a word's last byte, which the server prints as code:0041.1. The index could not read
    // that, so it held no function at all, and every caller read as code no function covers.
    [Fact]
    public async Task Anchors_names_the_caller_where_addresses_count_words()
    {
        await using var bench = await Bench.OpenAsync(CallsWhereAddressesCountWords(), writable: true, "0x0", WordAddressed);
        await bench.RunScriptAsync("DefineThreeFunctions", """
            import ghidra.app.script.GhidraScript;

            public class DefineThreeFunctions extends GhidraScript {
                @Override protected void run() throws Exception {
                    String[][] functions = { { "code:0060", "called_api" }, { "code:0040", "first_caller" }, { "code:0050", "second_caller" } };
                    for (String[] function : functions) {
                        disassemble(toAddr(function[0]));
                        createFunction(toAddr(function[0]), function[1]);
                    }
                }
            }
            """);

        var rows = (IEnumerable<object>)ToolReply.Field(
            await GraphTools.Anchors(bench.Sessions, bench.ProgramId, ["called_api"], ct: Ct), "matches")!;

        Assert.Equal(
            [("code:0040", "first_caller"), ("code:0050", "second_caller")],
            rows.Select(row => ((string)ToolReply.Field(row, "call_site")!, (string?)ToolReply.Field(row, "containing_function")))
                .OrderBy(row => row.Item1, StringComparer.Ordinal));
    }

    // 128 bytes on from word 0 is word 0x40, which is the gap. A client adding 128 to the word's number landed on
    // the block at word 0x80, spliced it on and called the two contiguous.
    [Fact]
    public async Task A_read_where_addresses_count_words_ends_at_a_gap()
    {
        var image = new byte[128];
        Array.Fill(image, (byte)0x11);
        await using var bench = await Bench.OpenAsync(image, writable: true, "0x0", WordAddressed);
        await bench.RunScriptAsync("AddBlockPastAGap", """
            import ghidra.app.script.GhidraScript;

            public class AddBlockPastAGap extends GhidraScript {
                @Override protected void run() throws Exception {
                    currentProgram.getMemory().createInitializedBlock("past_the_gap", toAddr("code:0080"), 64, (byte) 0xAA, monitor, false);
                }
            }
            """);

        var reply = await NavigationTools.ReadBytes(bench.Sessions, bench.ProgramId, "code:0000", 200, Ct);

        Assert.Equal(NavigationTools.HexDump(image), ToolReply.Field(reply, "dump"));
        Assert.Equal("end_of_memory", ToolReply.Field(reply, "stopped_by"));
    }

    // 16,384 bytes on is word 0x2000. A caller told to add that count to the word's number lands past this image.
    [Fact]
    public async Task Next_address_is_where_the_bytes_go_on_where_addresses_count_words()
    {
        var image = new byte[0x8000];
        for (var at = 0; at < image.Length; at++)
        {
            image[at] = (byte)((at % 251) + 1);   // no terminator, so a string read stops at its ceiling too
        }
        await using var bench = await Bench.OpenAsync(image, writable: false, "0x0", WordAddressed);

        var first = await NavigationTools.ReadBytes(bench.Sessions, bench.ProgramId, "code:0000", 20000, Ct);

        Assert.Equal("length_ceiling", ToolReply.Field(first, "stopped_by"));
        var next = (string)ToolReply.Field(first, "next_address")!;
        var second = await NavigationTools.ReadBytes(bench.Sessions, bench.ProgramId, next, 16, Ct);
        Assert.Equal(NavigationTools.HexDump(image[16384..16400]), ToolReply.Field(second, "dump"));

        var text = await NavigationTools.ReadString(bench.Sessions, bench.ProgramId, "code:0000", maxBytes: 16384, ct: Ct);
        Assert.Equal("scan_limit", ToolReply.Field(text, "stopped_by"));
        Assert.Equal(next, ToolReply.Field(text, "next_address"));
    }

    // Nothing lies past the top of a space: a read reaching it keeps its bytes, and does not wrap to the block at 0.
    [Fact]
    public async Task A_read_reaching_the_top_of_the_address_space_keeps_its_bytes_and_goes_no_further()
    {
        var image = new byte[0x100];
        Array.Fill(image, (byte)0xC3);
        await using var bench = await Bench.OpenAsync(image, writable: true, "0xffffffffffffff00", "x86:LE:64:default");
        await bench.RunScriptAsync("AddBlockAtZero", """
            import ghidra.app.script.GhidraScript;

            public class AddBlockAtZero extends GhidraScript {
                @Override protected void run() throws Exception {
                    currentProgram.getMemory().createInitializedBlock("at_zero", toAddr(0L), 64, (byte) 0xAA, monitor, false);
                }
            }
            """);

        var reply = await NavigationTools.ReadBytes(bench.Sessions, bench.ProgramId, "ffffffffffffff00", 0x200, Ct);

        Assert.Equal(NavigationTools.HexDump(image), ToolReply.Field(reply, "dump"));
        Assert.Equal("end_of_memory", ToolReply.Field(reply, "stopped_by"));
    }

    private static string CodeHash(object fingerprint) => (string)ToolReply.Field(fingerprint, "code_hash")!;

    private static string HashOf(string text) =>
        "v2:" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)))[..16];

    internal static GhidraServerOptions RealEngine()
    {
        var argFile = RepoLayout.ArgFile;
        var ghidra = Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR");
        Prerequisite.Require(
            !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("JAVA_HOME"))
                && !string.IsNullOrEmpty(ghidra)
                && argFile is not null
                && File.Exists(argFile),
            "set GHIDRA_INSTALL_DIR + JAVA_HOME and run `server/gradlew writeServerArgs`");
        return new GhidraServerOptions { ArgFile = argFile, GhidraInstallDir = ghidra };
    }

    private sealed class Bench : IAsyncDisposable
    {
        private readonly string _imagePath;
        private readonly string? _baseAddress;
        private readonly string? _language;
        private readonly bool _writable;
        private readonly MarkupJournal _journal;

        private Bench(SessionManager sessions, string work, string imagePath, string? baseAddress, string? language, bool writable, string programId)
        {
            Sessions = sessions;
            Work = work;
            _imagePath = imagePath;
            _baseAddress = baseAddress;
            _language = language;
            _writable = writable;
            ProgramId = programId;
            _journal = new MarkupJournal(Path.Combine(work, "markup"));
        }

        public SessionManager Sessions { get; }

        public string Work { get; }

        public string ProgramId { get; }

        public static async Task<Bench> OpenAsync(byte[] image, bool writable, string? baseAddress = Base, string? language = Language)
        {
            var engine = RealEngine();

            var work = Directory.CreateTempSubdirectory("ghs_replies_").FullName;
            var path = Path.Combine(work, "image.bin");
            await File.WriteAllBytesAsync(path, image, Ct);

            var sessions = new SessionManager(
                2,
                engine,
                new PersistStore(Path.Combine(work, "store")),
                new DirectoryProgramResolver(Path.GetTempPath()),
                new MarkupJournal(Path.Combine(work, "markup")));
            var session = await sessions.OpenAsync(
                path, writable, new PersistStore.ImportSpec(language, baseAddress, null), Ct);
            return new Bench(sessions, work, path, baseAddress, language, writable, session.ProgramId);
        }

        // Each from a folder of its own, named for the class, as Ghidra's script loader requires.
        public async Task RunScriptAsync(string className, string source)
        {
            var folder = Directory.CreateDirectory(Path.Combine(Work, "script-" + className)).FullName;
            var path = Path.Combine(folder, className + ".java");
            await File.WriteAllTextAsync(path, source, Ct);
            using var lease = await Sessions.LeaseAsync(ProgramId, Ct);
            await lease.Session.Client.RunScriptAsync(path, ct: Ct);
        }

        public Task<object> FingerprintAsync(string address) =>
            GraphTools.FunctionFingerprint(Sessions, ProgramId, address, Ct);

        public Task<object> OpenToolAsync() =>
            ProgramTools.OpenProgram(Sessions, _journal, _imagePath, _writable, _language, _baseAddress, ct: Ct);

        public async Task<int> RecordedFunctionCountAsync()
        {
            var folder = Directory.CreateDirectory(Path.Combine(Work, "script-count")).FullName;
            var path = Path.Combine(folder, "CountRecords.java");
            await File.WriteAllTextAsync(path, """
                import ghidra.app.script.GhidraScript;

                public class CountRecords extends GhidraScript {
                    @Override protected void run() throws Exception {
                        println("" + currentProgram.getFunctionManager().getFunctionCount());
                    }
                }
                """, Ct);
            var output = await ClientCallAsync(c => c.RunScriptAsync(path, ct: Ct));
            return int.Parse(output.Stdout.Split(' ', '>')[^1].Trim(), System.Globalization.CultureInfo.InvariantCulture);
        }

        // Counted by a script, so that a mistake in what the engine reports cannot also move the expectation.
        public async Task<(int Records, int InEmptyBlocks, string FirstInEmptyBlock)> FunctionShapesAsync()
        {
            var folder = Directory.CreateDirectory(Path.Combine(Work, "script-shapes")).FullName;
            var path = Path.Combine(folder, "CountShapes.java");
            await File.WriteAllTextAsync(path, """
                import ghidra.app.script.GhidraScript;

                public class CountShapes extends GhidraScript {
                    @Override protected void run() throws Exception {
                        var functions = currentProgram.getFunctionManager();
                        var memory = currentProgram.getMemory();
                        int inEmptyBlocks = 0;
                        String first = "none";
                        for (var f : functions.getFunctions(true)) {
                            var block = memory.getBlock(f.getEntryPoint());
                            if (block != null && !block.isInitialized() && inEmptyBlocks++ == 0) {
                                first = f.getEntryPoint().toString();
                            }
                        }
                        println("shapes " + functions.getFunctionCount() + " " + inEmptyBlocks + " " + first);
                    }
                }
                """, Ct);
            var output = await ClientCallAsync(c => c.RunScriptAsync(path, ct: Ct));
            var words = output.Stdout.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            var at = Array.LastIndexOf(words, "shapes");
            return (
                int.Parse(words[at + 1], System.Globalization.CultureInfo.InvariantCulture),
                int.Parse(words[at + 2], System.Globalization.CultureInfo.InvariantCulture),
                words[at + 3]);
        }

        public async Task<T> ClientCallAsync<T>(Func<GhidraClient, Task<T>> call)
        {
            using var lease = await Sessions.LeaseAsync(ProgramId, Ct);
            return await call(lease.Session.Client);
        }

        public ValueTask DisposeAsync() => Sessions.DisposeAsync();
    }
}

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

        // The control: asked by that name, the engine does answer with the other function.
        var byName = await bench.ClientCallAsync(c => c.DecompileByNameAsync("same_name", ct: Ct));
        Assert.Contains("return 1", byName.CCode, StringComparison.Ordinal);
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

    // A language's own default blocks come mapped, empty and flagged execute, so an image could report far
    // more executable bytes than it has bytes.
    [Fact]
    public async Task A_language_default_block_with_nothing_in_it_is_not_executable_bytes()
    {
        var image = new byte[512];
        await using var bench = await Bench.OpenAsync(image, writable: false, "0x0", "avr8:LE:16:default");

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

        // Each still reaches its call sites, and each is its own row, though two end in the same word.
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
    public async Task Code_hash_compares_instruction_text_with_only_bracketed_addresses_masked()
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
    public async Task Code_hash_changes_when_a_direct_call_moves_because_its_target_prints_bare()
    {
        await using var here = await Bench.OpenAsync(FiveFunctions(), writable: false);
        await using var moved = await Bench.OpenAsync(FiveFunctions(), writable: false, "0x501000");

        Assert.NotEqual(CodeHash(await here.FingerprintAsync(Entry)), CodeHash(await moved.FingerprintAsync("00501000")));
        // Identical shape, which is what the hash's own note says to compare across releases.
        Assert.Equal(
            ToolReply.Field(await here.FingerprintAsync(Entry), "instruction_count"),
            ToolReply.Field(await moved.FingerprintAsync("00501000"), "instruction_count"));
        // The control: a leaf with no address in its text does not move.
        Assert.Equal(CodeHash(await here.FingerprintAsync(ReturnsOne)), CodeHash(await moved.FingerprintAsync("00501040")));
    }

    [Fact]
    public async Task Code_hash_masks_nothing_on_a_processor_that_prints_no_brackets()
    {
        // SH-2, big-endian: an entry calling two leaves. The first leaf loads a literal from a pool, which
        // this language prints with the pool's absolute address.
        var image = new byte[0x1000];
        void Put(int at, params byte[] bytes) => bytes.CopyTo(image, at);
        Put(0x00, 0xB0, 0x0E, 0x00, 0x09, 0xB0, 0x1C, 0x00, 0x09, 0x00, 0x0B, 0x00, 0x09);   // bsr; nop; bsr; nop; rts; nop
        Put(0x20, 0xD1, 0x01, 0x60, 0x12, 0x00, 0x0B, 0x00, 0x09, 0x00, 0x00, 0x40, 0x00);   // mov.l @(pool,pc),r1; mov.l @r1,r0; rts; nop; pool
        Put(0x40, 0xE0, 0x02, 0x00, 0x0B, 0x00, 0x09);                                       // mov #2,r0; rts; nop
        const string Sh2 = "SuperH:BE:32:SH-2";

        await using var here = await Bench.OpenAsync(image, writable: false, "0x1000", Sh2);
        await using var moved = await Bench.OpenAsync(image, writable: false, "0x2000", Sh2);

        var loads = await here.FingerprintAsync("00001020");
        Assert.Equal(0, ToolReply.Field(loads, "masked_operands"));
        Assert.NotEqual(CodeHash(loads), CodeHash(await moved.FingerprintAsync("00002020")));
        Assert.Equal(CodeHash(await here.FingerprintAsync("00001040")), CodeHash(await moved.FingerprintAsync("00002040")));
    }

    private static string CodeHash(object fingerprint) => (string)ToolReply.Field(fingerprint, "code_hash")!;

    private static string HashOf(string text) =>
        "v1:" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)))[..16];

    private sealed class Bench : IAsyncDisposable
    {
        private readonly string _imagePath;
        private readonly string _baseAddress;
        private readonly bool _writable;
        private readonly MarkupJournal _journal;

        private Bench(SessionManager sessions, string work, string imagePath, string baseAddress, bool writable, string programId)
        {
            Sessions = sessions;
            Work = work;
            _imagePath = imagePath;
            _baseAddress = baseAddress;
            _writable = writable;
            ProgramId = programId;
            _journal = new MarkupJournal(Path.Combine(work, "markup"));
        }

        public SessionManager Sessions { get; }

        public string Work { get; }

        public string ProgramId { get; }

        public static async Task<Bench> OpenAsync(byte[] image, bool writable, string baseAddress = Base, string language = Language)
        {
            var argFile = RepoLayout.ArgFile;
            var ghidra = Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR");
            Prerequisite.Require(
                !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("JAVA_HOME"))
                    && !string.IsNullOrEmpty(ghidra)
                    && argFile is not null
                    && File.Exists(argFile),
                "set GHIDRA_INSTALL_DIR + JAVA_HOME and run `server/gradlew writeServerArgs`");

            var work = Directory.CreateTempSubdirectory("ghs_replies_").FullName;
            var path = Path.Combine(work, "image.bin");
            await File.WriteAllBytesAsync(path, image, Ct);

            var sessions = new SessionManager(
                2,
                new GhidraServerOptions { ArgFile = argFile, GhidraInstallDir = ghidra },
                new PersistStore(Path.Combine(work, "store")),
                new DirectoryProgramResolver(Path.GetTempPath()));
            var session = await sessions.OpenAsync(
                path, writable, new PersistStore.ImportSpec(language, baseAddress, null), Ct);
            return new Bench(sessions, work, path, baseAddress, writable, session.ProgramId);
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
            ProgramTools.OpenProgram(Sessions, _journal, _imagePath, _writable, Language, _baseAddress, ct: Ct);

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

        public async Task<T> ClientCallAsync<T>(Func<GhidraClient, Task<T>> call)
        {
            using var lease = await Sessions.LeaseAsync(ProgramId, Ct);
            return await call(lease.Session.Client);
        }

        public ValueTask DisposeAsync() => Sessions.DisposeAsync();
    }
}

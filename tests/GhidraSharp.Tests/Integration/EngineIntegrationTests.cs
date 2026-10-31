using System.Diagnostics;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// Real end-to-end tests against a spawned Ghidra server, on a JVM target generated
/// at test time with <c>javac</c> (no committed binary, no private data). Skipped unless
/// <c>GHIDRA_INSTALL_DIR</c> is set and the server argfile exists (run
/// <c>server/gradlew writeServerArgs</c> first). JVM is a deliberate choice: its
/// <c>ram:</c>-prefixed addresses exercise the address-parsing regression.
/// </summary>
public sealed class IntegrationFixture : IAsyncLifetime
{
    public bool Available { get; private set; }
    public string SkipReason { get; private set; } = "";
    public GhidraClient Client => _server!.Client;
    public string GprPath { get; private set; } = "";
    public string ClassFile { get; private set; } = "";

    /// <summary>The program's name inside the project — what OpenProgram matches on, not the project name.</summary>
    public string ProgramName { get; private set; } = "";

    private GhidraServer? _server;
    private string? _staleServerDir;
    private string? _work;
    private string? _proj;

    public async ValueTask InitializeAsync()
    {
        // A developer's stale GHIDRASHARP_SERVER_DIR must never hijack the launch:
        // this suite always tests the source-built argfile server. Restored on dispose.
        _staleServerDir = Environment.GetEnvironmentVariable("GHIDRASHARP_SERVER_DIR");
        Environment.SetEnvironmentVariable("GHIDRASHARP_SERVER_DIR", null);

        var ghidra = Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR");
        var javaHome = Environment.GetEnvironmentVariable("JAVA_HOME");
        var argfile = RepoLayout.ArgFile;
        var javac = javaHome is null ? null
            : Path.Combine(javaHome, "bin", OperatingSystem.IsWindows() ? "javac.exe" : "javac");

        if (string.IsNullOrEmpty(ghidra) || argfile is null || !File.Exists(argfile) || javac is null || !File.Exists(javac))
        {
            SkipReason = "set GHIDRA_INSTALL_DIR + JAVA_HOME and run `server/gradlew writeServerArgs`";
            return;
        }

        // 1) build a tiny JVM target with javac
        _work = Directory.CreateTempSubdirectory("ghs_it_").FullName;
        var javaSrc = Path.Combine(_work, "Hello.java");
        await File.WriteAllTextAsync(javaSrc,
            "public class Hello {\n" +
            "  static int add(int a, int b) { return a + b; }\n" +
            "  public static void main(String[] x) { System.out.println(add(2, 3)); }\n" +
            "}\n");
        if (!await RunAsync(javac, ["-d", _work, javaSrc]) || !File.Exists(Path.Combine(_work, "Hello.class")))
        {
            SkipReason = "javac failed to build the JVM test target";
            return;
        }

        // 2) spawn the real server and create a persistent project from the .class
        _server = await GhidraServer.StartAsync(new GhidraServerOptions { ArgFile = argfile, GhidraInstallDir = ghidra });
        _proj = Directory.CreateTempSubdirectory("ghs_itproj_").FullName;
        var created = await Client.CreateProjectAsync(Path.Combine(_work, "Hello.class"), _proj, "IT");
        ProgramName = created.Name;
        GprPath = Path.Combine(_proj, "IT.gpr");
        ClassFile = Path.Combine(_work, "Hello.class");
        Available = true;
    }

    public async ValueTask DisposeAsync()
    {
        if (_server is not null)
        {
            await _server.DisposeAsync();
        }
        Environment.SetEnvironmentVariable("GHIDRASHARP_SERVER_DIR", _staleServerDir);
        TryDelete(_proj);
        TryDelete(_work);
        GC.SuppressFinalize(this);
    }

    private static async Task<bool> RunAsync(string exe, string[] args)
    {
        var psi = new ProcessStartInfo(exe) { UseShellExecute = false, RedirectStandardError = true };
        foreach (var a in args)
        {
            psi.ArgumentList.Add(a);
        }

        using var p = Process.Start(psi)!;
        await p.WaitForExitAsync();
        return p.ExitCode == 0;
    }

    private static void TryDelete(string? dir)
    {
        try
        {
            if (dir is not null && Directory.Exists(dir))
            {
                Directory.Delete(dir, recursive: true);
            }
        }
        catch
        {
            // best effort
        }
    }
}

// All tests share one server (the fixture) but NOT one program: several tests switch the
// server's current program (OpenProgram / transient import). The invariant is that no test
// assumes which program is current, and each leaves a program with functions open for the
// next. xUnit runs a class's tests sequentially, so the switches never interleave.
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class EngineIntegrationTests(IntegrationFixture fixture) : IClassFixture<IntegrationFixture>
{
    private GhidraClient Client => fixture.Client;

    private async Task<string> FirstFunctionEntryAsync()
    {
        var fns = await Client.ListFunctionsAsync(ct: TestContext.Current.CancellationToken);
        Assert.NotEmpty(fns);
        return fns[0].EntryPoint;
    }

    [Fact]
    public async Task Opening_a_created_project_yields_functions()
    {
        Prerequisite.Require(fixture.Available, fixture.SkipReason);
        var fns = await Client.ListFunctionsAsync(includeCalls: true, ct: TestContext.Current.CancellationToken);
        Assert.NotEmpty(fns);
    }

    [Fact]
    public async Task A_function_decompiles_to_nonempty_C()
    {
        Prerequisite.Require(fixture.Available, fixture.SkipReason);
        var entry = await FirstFunctionEntryAsync();
        var dec = await Client.DecompileAtAsync(entry, ct: TestContext.Current.CancellationToken);
        Assert.True(dec.IsSuccess);
        Assert.False(string.IsNullOrWhiteSpace(dec.CCode));
    }

    [Fact]
    public async Task GetFunction_works_for_a_space_qualified_address()
    {
        // Regression: JVM entry points are "ram:...." — the address parser must handle them.
        Prerequisite.Require(fixture.Available, fixture.SkipReason);
        var entry = await FirstFunctionEntryAsync();
        Assert.StartsWith("ram:", entry);
        var detail = await Client.GetFunctionAtAsync(entry, ct: TestContext.Current.CancellationToken);
        Assert.Equal(entry, detail.EntryPoint);
    }

    [Fact]
    public async Task Instruction_detail_is_readable()
    {
        Prerequisite.Require(fixture.Available, fixture.SkipReason);
        var entry = await FirstFunctionEntryAsync();
        var detail = await Client.GetInstructionDetailAsync(entry, TestContext.Current.CancellationToken);
        Assert.Equal(entry, detail.Address);
        Assert.False(string.IsNullOrWhiteSpace(detail.Mnemonic));
    }

    [Fact]
    public async Task Rename_then_save_then_reopen_persists_the_name()
    {
        // Regression: edits must survive SaveProgram + a fresh read-only reopen.
        Prerequisite.Require(fixture.Available, fixture.SkipReason);

        // Self-sufficient on purpose: the class shares one client, and a sibling test may
        // have left a transiently-imported program on it (which SaveProgram rightly rejects).
        // Test order is not guaranteed, so open the persistent project writable here.
        var ct = TestContext.Current.CancellationToken;
        await Client.OpenProgramAsync(fixture.ProgramName, projectPath: fixture.GprPath, writable: true, ct: ct);
        var entry = await FirstFunctionEntryAsync();

        await Client.RenameSymbolAtAsync(entry, "IntegrationRenamed", ct);
        await Client.SaveProgramAsync(ct);

        await Client.OpenProgramAsync(fixture.ProgramName, projectPath: fixture.GprPath, writable: false, ct: ct);
        var symbols = await Client.GetSymbolsAtAsync(entry, ct);
        Assert.Contains(symbols, s => s.Name == "IntegrationRenamed");
    }

    [Fact]
    public async Task A_failed_edit_does_not_take_the_session_down_with_it()
    {
        // The regression this exists for: a program opened writable through GhidraProject carries an
        // outer transaction for its whole lifetime, so every edit is a NESTED entry — and ending one
        // as aborted marks the whole transaction ABORTED. Save then rolled everything back to the
        // last save and persisted the empty result, reporting success at every step. One routine
        // failure between two good edits used to erase both.
        Prerequisite.Require(fixture.Available, fixture.SkipReason);
        var ct = TestContext.Current.CancellationToken;
        await Client.OpenProgramAsync(fixture.ProgramName, projectPath: fixture.GprPath, writable: true, ct: ct);
        var entry = await FirstFunctionEntryAsync();

        await Client.SetCommentAsync(entry, CommentType.Plate, "before the failure", ct);

        // A failure of the ordinary kind: a type name that does not exist.
        await Assert.ThrowsAsync<GhidraException>(
            () => Client.ApplyDataTypeAsync(entry, "NoSuchTypeExists_zzz", ct));

        await Client.SetCommentAsync(entry, CommentType.Pre, "after the failure", ct);
        await Client.SaveProgramAsync(ct);

        await Client.OpenProgramAsync(fixture.ProgramName, projectPath: fixture.GprPath, writable: false, ct: ct);
        var comments = await Client.GetCommentsAsync(entry, ct);
        Assert.Equal("before the failure", comments.Plate);
        Assert.Equal("after the failure", comments.Pre);
    }

    [Fact]
    public async Task A_rename_that_would_say_nothing_is_refused_rather_than_applied()
    {
        // Ghidra accepts FUN_00001000 as a user-applied name. The symbol then reads as named while
        // carrying no more information than the placeholder it replaced, and every downstream "has
        // this been named yet" test starts answering yes.
        Prerequisite.Require(fixture.Available, fixture.SkipReason);
        var ct = TestContext.Current.CancellationToken;
        await Client.OpenProgramAsync(fixture.ProgramName, projectPath: fixture.GprPath, writable: true, ct: ct);
        var entry = await FirstFunctionEntryAsync();

        var placeholder = await Assert.ThrowsAsync<GhidraException>(
            () => Client.RenameSymbolAtAsync(entry, "FUN_00001000", ct));
        Assert.Contains("placeholder", placeholder.Message, StringComparison.Ordinal);

        var illegal = await Assert.ThrowsAsync<GhidraException>(
            () => Client.RenameSymbolAtAsync(entry, "two words", ct));
        Assert.Contains("legal symbol name", illegal.Message, StringComparison.Ordinal);

        // Refused, not half-applied: the symbol still answers to whatever it was called.
        var symbols = await Client.GetSymbolsAtAsync(entry, ct);
        Assert.DoesNotContain(symbols, s => s.Name == "FUN_00001000");
    }

    [Fact]
    public async Task Opening_a_program_name_the_project_does_not_have_fails_instead_of_opening_another()
    {
        // It used to fall back to the first program in the project and report success, so a caller
        // keying on success analysed the wrong binary. Our own fixture lived off that fallback: it
        // passed the PROJECT name and got the program anyway.
        Prerequisite.Require(fixture.Available, fixture.SkipReason);
        var ct = TestContext.Current.CancellationToken;

        var ex = await Assert.ThrowsAsync<GhidraException>(
            () => Client.OpenProgramAsync("NoSuchProgram", projectPath: fixture.GprPath, ct: ct));
        Assert.Contains("NoSuchProgram", ex.Message, StringComparison.Ordinal);

        // And the failed open left nothing half-open behind it.
        var stillOpen = await Assert.ThrowsAsync<GhidraException>(() => Client.ListFunctionsAsync(ct: ct));
        Assert.Contains("no program open", stillOpen.Message, StringComparison.Ordinal);

        // This is the one test that ends with nothing open, so it is the one that has to put the
        // class invariant back — whichever test runs next inherits this server's current program.
        await Client.OpenProgramAsync(fixture.ProgramName, projectPath: fixture.GprPath, ct: ct);
    }

    [Fact]
    public async Task ListLanguages_returns_the_processor_catalog()
    {
        Prerequisite.Require(fixture.Available, fixture.SkipReason);
        var langs = await Client.ListLanguagesAsync(ct: TestContext.Current.CancellationToken);
        Assert.NotEmpty(langs);
        Assert.Contains(langs, l => l.Id == "x86:LE:64:default"); // always present in Ghidra
    }

    [Fact]
    public async Task Importing_a_binary_transiently_needs_no_project()
    {
        // OpenProgram with a binary and no project path imports into a scratch program —
        // the "just show me the functions" path, no projectLocation/name.
        Prerequisite.Require(fixture.Available, fixture.SkipReason);
        var ct = TestContext.Current.CancellationToken;
        var info = await Client.OpenProgramAsync(fixture.ClassFile, ct: ct); // JVM .class auto-detects the language
        Assert.True(info.FunctionCount > 0);

        var fns = await Client.ListFunctionsAsync(ct: ct);
        Assert.NotEmpty(fns);
        var dec = await Client.DecompileAtAsync(fns[0].EntryPoint, ct: ct);
        Assert.True(dec.IsSuccess);
    }

    [Fact]
    public async Task GetFunctionReferences_returns_a_functions_outgoing_refs()
    {
        Prerequisite.Require(fixture.Available, fixture.SkipReason);
        var ct = TestContext.Current.CancellationToken;
        var fns = await Client.ListFunctionsAsync(ct: ct);

        var anyWithRefs = false;
        foreach (var fn in fns)
        {
            if ((await Client.GetFunctionReferencesAsync(fn.EntryPoint, ct)).Count > 0)
            {
                anyWithRefs = true;
                break;
            }
        }
        Assert.True(anyWithRefs); // e.g. main() references add()/println -> outgoing refs
    }

    [Fact]
    public async Task ListMemoryBlocks_returns_the_programs_sections()
    {
        Prerequisite.Require(fixture.Available, fixture.SkipReason);
        var ct = TestContext.Current.CancellationToken;
        await Client.OpenProgramAsync(fixture.ClassFile, ct: ct);
        var blocks = await Client.ListMemoryBlocksAsync(ct);
        Assert.NotEmpty(blocks); // every loaded program has at least one memory block
        Assert.All(blocks, b => Assert.False(string.IsNullOrEmpty(b.Name)));
    }

    [Fact]
    public async Task FindStrings_runs_and_returns_a_list()
    {
        // Lenient smoke: a JVM .class may expose few or no Ghidra-defined strings, so we only
        // assert the RPC round-trips a well-formed list. Precise field mapping is covered by the
        // contract test against the fake server.
        Prerequisite.Require(fixture.Available, fixture.SkipReason);
        var ct = TestContext.Current.CancellationToken;
        await Client.OpenProgramAsync(fixture.ClassFile, ct: ct);
        var all = await Client.FindStringsAsync(ct: ct); // null substring = every defined string
        Assert.NotNull(all);
        Assert.All(all.Matches, s => Assert.False(string.IsNullOrEmpty(s.Address)));
    }
}

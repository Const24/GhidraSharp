using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Tools;
using ModelContextProtocol;
using static Const24.GhidraSharp.Tests.Integration.X86Image;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// What <c>function</c> and <c>function_fingerprint</c> answer on a real engine for a name more than one
/// function has, an import, and a function with no code to read.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class FunctionRepliesTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Full_detail_shows_the_code_of_the_function_it_resolved_when_a_name_is_shared()
    {
        await using var bench = await ToolBench.OpenAsync(FiveFunctions(), writable: true);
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
        await using var bench = await ToolBench.OpenAsync(FiveFunctions(), writable: true);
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
        await using var bench = await ToolBench.OpenAsync(image, writable: false, baseAddress: null, language: null);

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
        await using var bench = await ToolBench.OpenAsync(tooLong, writable: false);

        var reply = await CodeTools.Function(bench.Sessions, bench.ProgramId, Base, "full", ct: Ct);

        Assert.Equal("FUN_00401000", ToolReply.Field(reply, "name"));
        Assert.False(string.IsNullOrWhiteSpace((string?)ToolReply.Field(reply, "decompile_error")));
        Assert.Null(ToolReply.Field(reply, "decompilation"));
    }

    [Fact]
    public async Task A_fingerprint_of_an_imported_function_says_there_is_no_code_to_read()
    {
        await using var bench = await ToolBench.OpenAsync(FiveFunctions(), writable: true);
        await bench.RunScriptAsync("AddImport", AddImport);
        var imports = await bench.ClientCallAsync(c => c.ListImportsAsync(null, Ct));

        var refused = await Assert.ThrowsAsync<McpException>(() => GraphTools.FunctionFingerprint(
            bench.Sessions, bench.ProgramId, Assert.Single(imports).ExternalAddress, Ct));

        Assert.Contains("imported_fn", refused.Message, StringComparison.Ordinal);
    }

    // "no function found" said nothing of the code there, which on a raw image is the usual find.
    [Fact]
    public async Task An_address_no_function_holds_is_refused_with_what_is_there()
    {
        await using var bench = await OpenWithLooseCodeAsync();
        await bench.RunScriptAsync("DefineADword", """
            import ghidra.app.script.GhidraScript;

            public class DefineADword extends GhidraScript {
                @Override protected void run() throws Exception {
                    createDWord(toAddr(0x401900L));
                }
            }
            """);

        foreach (var (address, says) in new[]
        {
            ("0x" + LooseCode, "an instruction is there"),
            ("0x401902", "defined data is there, in the item at 00401900"),
            ("0x401700", "are undefined"),
            ("0x900000", "no memory block holds"),
        })
        {
            var function = await Assert.ThrowsAsync<McpException>(
                () => CodeTools.Function(bench.Sessions, bench.ProgramId, address, ct: Ct));
            var fingerprint = await Assert.ThrowsAsync<McpException>(
                () => GraphTools.FunctionFingerprint(bench.Sessions, bench.ProgramId, address, Ct));

            Assert.Contains(says, function.Message, StringComparison.Ordinal);
            Assert.Equal(function.Message, fingerprint.Message);
        }
    }

    // A hash of no text looks like any other hash, and two such functions look like one.
    [Fact]
    public async Task A_fingerprint_of_a_function_with_no_instructions_is_refused()
    {
        await using var bench = await ToolBench.OpenAsync(FiveFunctions(), writable: true);
        await bench.RunScriptAsync("AddPlaceholderAndUnbackedFunction", AddPlaceholderAndUnbackedFunction);

        var refused = await Assert.ThrowsAsync<McpException>(() => bench.FingerprintAsync(Unbacked));

        Assert.Contains("in_unmapped_memory", refused.Message, StringComparison.Ordinal);
        Assert.Contains("no instructions", refused.Message, StringComparison.Ordinal);
    }
}

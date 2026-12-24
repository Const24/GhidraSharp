using System.Text.Json;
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
public sealed class FunctionRepliesTests : IEngineGated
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
            bench.Sessions, bench.ProgramId, Assert.Single(imports).ExternalAddress, ct: Ct));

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
                () => GraphTools.FunctionFingerprint(bench.Sessions, bench.ProgramId, address, ct: Ct));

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

    // A function that keeps a local, reads a string, compares against a constant, calls a leaf and reads a field.
    // calls gives the leaf, the string and the constants without decompiling. The local is neither data nor a
    // constant, and the listing names it already; the field's offset has a register beside it and no reference.
    [Fact]
    public async Task Calls_detail_gives_what_the_code_calls_reads_and_compares_against()
    {
        var image = FiveFunctions();
        new byte[] { 0xE8, 0xE7, 0x05, 0, 0, 0xC3 }.CopyTo(image, 0x14);   // CALL 00401600, RET in place of the RET
        new byte[]
        {
            0x55,                           // PUSH EBP
            0x8B, 0xEC,                     // MOV EBP,ESP
            0x8B, 0x45, 0xFC,               // MOV EAX,dword ptr [EBP + -0x4]
            0xA1, 0x00, 0x17, 0x40, 0x00,   // MOV EAX,[0x00401700]
            0x83, 0xF8, 0x2A,               // CMP EAX,0x2a
            0xE8, 0x2D, 0xFA, 0xFF, 0xFF,   // CALL 00401040
            0x8B, 0x51, 0x08,               // MOV EDX,dword ptr [ECX + 0x8], with ECX unknown after the call
            0xB9, 0x34, 0x12, 0x00, 0x00,   // MOV ECX,0x1234
            0x5D,                           // POP EBP
            0xC3,                           // RET
        }.CopyTo(image, 0x600);
        "hello\0"u8.ToArray().CopyTo(image, 0x700);
        await using var bench = await ToolBench.OpenAsync(image, writable: true);
        await bench.RunScriptAsync("DefineAString", """
            import ghidra.app.script.GhidraScript;

            public class DefineAString extends GhidraScript {
                @Override protected void run() throws Exception {
                    clearListing(toAddr(0x401700L), toAddr(0x401705L));
                    createAsciiString(toAddr(0x401700L));
                }
            }
            """);

        var reply = JsonSerializer.SerializeToElement(
            await CodeTools.Function(bench.Sessions, bench.ProgramId, "0x401600", "calls", ct: Ct));

        var call = Assert.Single(reply.GetProperty("calls").EnumerateArray());
        Assert.Equal(ReturnsOne, call.GetProperty("to").GetString());
        Assert.Equal("FUN_00401040", call.GetProperty("name").GetString());
        Assert.Equal(["0040160e"], Strings(call.GetProperty("from")));
        var read = Assert.Single(reply.GetProperty("data").EnumerateArray());
        Assert.Equal("00401700", read.GetProperty("to").GetString());
        Assert.Equal("TerminatedCString", read.GetProperty("data_type").GetString());
        Assert.Equal("\"hello\"", read.GetProperty("value").GetString());
        Assert.Equal(["00401606"], Strings(read.GetProperty("from")));
        Assert.Equal(
            ["0x2a 0040160b", "0x1234 00401616"],
            reply.GetProperty("constants").EnumerateArray()
                .Select(c => $"{c.GetProperty("value").GetString()} {string.Join(",", Strings(c.GetProperty("at")))}"));
        Assert.False(reply.TryGetProperty("decompilation", out _));
    }

    [Fact]
    public async Task Function_calls_says_which_callee_holds_no_instruction()
    {
        await using var bench = await ToolBench.OpenAsync(FiveFunctionsAndTwoComputedCalls(), writable: true);
        await bench.RunScriptAsync("CallIntoData", CallIntoData);

        var entry = await CodeTools.Function(bench.Sessions, bench.ProgramId, Entry, "calls", ct: Ct);
        Assert.Equal([$"{LoadsFirstGlobal} ", $"{LoadsSecondGlobal} ", $"{ReturnsOne} ", $"{ReturnsTwo} "], CalleesOf(entry));

        var made = await CodeTools.Function(bench.Sessions, bench.ProgramId, ReturnsTwo, "calls", ct: Ct);
        Assert.Equal([$"{HeldData} data", $"{HeldNothing} undefined"], CalleesOf(made));
        Assert.Equal((0, 0), (ToolReply.Field(made, "unresolved_call_sites"), ToolReply.Field(made, "calls_into_no_function")));

        // With no function there the calls are the same, each on record and into no function.
        await bench.RunScriptAsync("RemoveBoth", $$"""
            import ghidra.app.script.GhidraScript;

            public class RemoveBoth extends GhidraScript {
                @Override protected void run() throws Exception {
                    removeFunctionAt(toAddr("{{HeldData}}"));
                    removeFunctionAt(toAddr("{{HeldNothing}}"));
                }
            }
            """);
        var none = await CodeTools.Function(bench.Sessions, bench.ProgramId, ReturnsTwo, "calls", ct: Ct);
        Assert.Equal([$"{HeldData} data", $"{HeldNothing} undefined"], CalleesOf(none));
        Assert.Equal((0, 2), (ToolReply.Field(none, "unresolved_call_sites"), ToolReply.Field(none, "calls_into_no_function")));

        // The walk that is empty for it named define_function as the way on, which the data refuses.
        var walk = await GraphTools.CallGraph(bench.Sessions, bench.ProgramId, ReturnsTwo, "down", ct: Ct);
        Assert.EndsWith("a target that holds data makes no function.", (string)ToolReply.Field(walk, "notice")!, StringComparison.Ordinal);
        var refused = await bench.ClientCallAsync(c => c.DefineFunctionAsync(HeldData, ct: Ct));
        Assert.Equal("defined_data", refused.Refusal);
    }

    // An ELF's stub jumps to the placeholder the loader made for the import, whose bytes nothing defines, and that is no
    // target read out of a table.
    [Fact]
    public async Task An_imports_placeholder_among_the_calls_has_no_code_unit()
    {
        await using var bench = await ToolBench.OpenAsync(ElfWithImports.Build().Image, writable: false, baseAddress: null, language: null);
        var (_, _, placeholder) = await bench.FunctionShapesAsync();

        var calls = await Task.WhenAll((await bench.ClientCallAsync(c => c.ListFunctionsAsync(ct: Ct)))
            .Where(f => f.IsThunk)
            .Select(async stub => CalleesOf(await CodeTools.Function(bench.Sessions, bench.ProgramId, stub.EntryPoint, "calls", ct: Ct))));

        Assert.Contains($"{placeholder} ", calls.SelectMany(c => c));
        Assert.All(calls.SelectMany(c => c), callee => Assert.EndsWith(" ", callee, StringComparison.Ordinal));
    }

    private static List<string> CalleesOf(object function) =>
        [.. ((IEnumerable<object>)ToolReply.Field(function, "calls")!).Select(call => $"{ToolReply.Field(call, "to")} {ToolReply.Field(call, "code_unit")}")];

    private static List<string> Strings(JsonElement array) => [.. array.EnumerateArray().Select(e => e.GetString()!)];
}

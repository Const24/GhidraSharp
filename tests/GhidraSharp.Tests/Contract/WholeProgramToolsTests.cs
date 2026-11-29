using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Protocol;
using Grpc.Core;

namespace Const24.GhidraSharp.Tests.Contract;

/// <summary><c>function_fingerprints</c> and <c>decompile_all</c>: a row for every function, and a file that says what it lacks.</summary>
public sealed class WholeProgramToolsTests : IDisposable
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private readonly string _folder = Directory.CreateTempSubdirectory("ghidrasharp-exports-").FullName;

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    // Two releases are matched on these rows, so a row has to be what function_fingerprint gives for that function.
    [Fact]
    public async Task A_fingerprint_row_is_what_function_fingerprint_gives()
    {
        await using var server = await FakeServer.StartAsync<ListedFunctionFake>();

        var one = await GraphTools.FingerprintOf(server.Client, "0x1000", Ct);
        var page = (Page<object>)await GraphTools.FingerprintsOf(server.Client, 0, 100, Ct);

        var row = Assert.Single(page.Items);
        foreach (var field in new[] { "entry", "code_hash", "instruction_bytes_hash", "instruction_count", "masked_operands", "callee_count" })
        {
            Assert.Equal(ToolReply.Field(one, field), ToolReply.Field(row, field));
        }
        Assert.Equal((IEnumerable<string>)ToolReply.Field(one, "named_callees")!, (IEnumerable<string>)ToolReply.Field(row, "named_callees")!);
    }

    // function_fingerprint refuses such a function; in a list of all of them it is a row with no hash, so a count of
    // rows is a count of functions, and no two undisassembled functions share a hash.
    [Fact]
    public async Task A_function_with_no_instructions_is_a_row_with_no_code_hash()
    {
        await using var server = await FakeServer.StartAsync<UndisassembledFunctionFake>();

        var page = (Page<object>)await GraphTools.FingerprintsOf(server.Client, 0, 100, Ct);

        var row = Assert.Single(page.Items);
        Assert.Null(ToolReply.Field(row, "code_hash"));
        Assert.Null(ToolReply.Field(row, "instruction_bytes_hash"));
        Assert.Equal(0, ToolReply.Field(row, "instruction_count"));
    }

    [Fact]
    public async Task The_fingerprint_file_holds_the_header_and_a_row_per_function()
    {
        await using var server = await FakeServer.StartAsync<ListedFunctionFake>();
        var path = Path.Combine(_folder, "fingerprints.tsv");

        var one = await GraphTools.FingerprintOf(server.Client, "0x1000", Ct);
        var reply = await GraphTools.FingerprintsToFileAsync(server.Client, path, Ct);

        var lines = await File.ReadAllLinesAsync(path, Ct);
        Assert.Equal(GraphTools.FingerprintsHeader, lines[0]);
        var fields = Assert.Single(lines[1..]).Split('\t');
        Assert.Equal(["00001000", "fn"], fields[..2]);
        Assert.Equal(ToolReply.Field(one, "code_hash"), fields[4]);
        Assert.Equal(ToolReply.Field(one, "instruction_bytes_hash"), fields[5]);
        Assert.Equal("helper", fields[8]);
        Assert.Equal(1, ToolReply.Field(reply, "functions"));
        Assert.Empty(Directory.GetFiles(_folder, "*.partial"));
    }

    // Rows are split back into names to match two releases, and a C++ name has commas of its own. No Ghidra name holds a space.
    [Fact]
    public async Task The_fingerprint_file_joins_named_callees_so_that_a_name_with_commas_splits_back()
    {
        await using var server = await FakeServer.StartAsync<TemplateCalleesFake>();
        var path = Path.Combine(_folder, "fingerprints.tsv");

        await GraphTools.FingerprintsToFileAsync(server.Client, path, Ct);

        var fields = (await File.ReadAllLinesAsync(path, Ct))[1].Split('\t');
        Assert.Equal(["helper", "pair<int,int>::first"], fields[8].Split(' '));
    }

    // The page's own notice was replaced by the note on reading a hash, so an offset past the end read as an empty program.
    [Fact]
    public async Task A_fingerprint_page_past_the_end_still_says_so()
    {
        await using var server = await FakeServer.StartAsync<ListedFunctionFake>();

        var page = (Page<object>)await GraphTools.FingerprintsOf(server.Client, 5, 100, Ct);

        Assert.Empty(page.Items);
        Assert.StartsWith("offset is past the end", page.Notice, StringComparison.Ordinal);
        Assert.Contains("code_hash", page.Notice, StringComparison.Ordinal);
    }

    // A sweep whose decompiler could not be brought back ends early, after one failure with no address, and every function
    // it did not reach is missing from the C with nothing in the stream about it. The failures file names each one.
    [Fact]
    public async Task Decompile_all_names_every_function_it_did_not_decompile()
    {
        await using var server = await FakeServer.StartAsync<SweepEndedEarlyFake>();
        var path = Path.Combine(_folder, "decompiled.c");
        var failuresPath = Path.Combine(_folder, "decompiled.failures.tsv");

        var reply = await CodeTools.DecompileAllOf(server.Client, new ProgramStamp("x86:LE:32:default", "windows"), path, failuresPath, Ct);

        var code = await File.ReadAllTextAsync(path, Ct);
        Assert.Contains("// -- fn @00001000  void a(void) --\na();", code, StringComparison.Ordinal);
        Assert.DoesNotContain("@00002000", code, StringComparison.Ordinal);
        var failures = (await File.ReadAllLinesAsync(failuresPath, Ct))[1..].Select(l => l.Split('\t')).ToList();
        Assert.Equal(["00002000", "00003000"], failures.Select(f => f[0]));
        Assert.Equal(SweepEndedEarlyFake.Refusal, failures[0][2]);
        Assert.Equal(SweepEndedEarlyFake.EndedEarly, failures[1][2]);
        Assert.Equal(1, ToolReply.Field(reply, "decompiled"));
        Assert.Equal(2, ToolReply.Field(reply, "failed"));
    }
}

internal sealed class TemplateCalleesFake : CurrentWireFake
{
    public override Task<InstructionsReply> GetInstructions(InstructionsRequest request, ServerCallContext context) =>
        Task.FromResult(new InstructionsReply
        {
            Success = true,
            Instructions = { new Protocol.Instruction { Representation = "RET", MaskedRepresentation = "RET" } },
        });

    public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListFunctionsReply
        {
            Success = true,
            Functions =
            {
                new FunctionInfo
                {
                    Name = "fn", EntryAddress = "00001000",
                    Calls = { "pair<int,int>::first", "helper" }, CallEntries = { "00002000", "00003000" },
                },
            },
        });
}

// Three functions: the sweep decompiles the first, fails the second, and ends before the third, as a sweep does when its
// decompiler cannot be brought back.
internal sealed class SweepEndedEarlyFake : CurrentWireFake
{
    public const string Refusal = "decompiler timed out";
    public const string EndedEarly = "decompiler recycle failed; ended decompile sweep early with partial results";

    public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListFunctionsReply
        {
            Success = true,
            Functions =
            {
                new FunctionInfo { Name = "a", EntryAddress = "00001000" },
                new FunctionInfo { Name = "b", EntryAddress = "00002000" },
                new FunctionInfo { Name = "c", EntryAddress = "00003000" },
            },
        });

    public override async Task DecompileFunctions(DecompileFunctionsRequest request,
        IServerStreamWriter<DecompileReply> responseStream, ServerCallContext context)
    {
        await responseStream.WriteAsync(new DecompileReply { Success = true, CCode = "a();\n", Signature = "void a(void)", EntryAddress = "00001000" });
        await responseStream.WriteAsync(new DecompileReply { Success = false, Error = Refusal, EntryAddress = "00002000" });
        await responseStream.WriteAsync(new DecompileReply { Success = false, Error = EndedEarly });
    }
}

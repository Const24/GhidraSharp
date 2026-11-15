using Const24.GhidraSharp.Protocol;
using Grpc.Core;
using ProtoSvc = Const24.GhidraSharp.Protocol.GhidraSharpService;

namespace Const24.GhidraSharp.Tests.Contract;

/// <summary>What a batch records of a binary that partly failed, on a server scripted to fail that way.</summary>
public sealed class BatchFailureRowsTests : IDisposable
{
    private readonly HashedBinary _binary = new();
    private const string Header = "kind\taddress\tname\treason";
    private const string SweepEnded = "decompiler recycle failed; ended decompile sweep early with partial results";

    private static readonly DecompileReply AnsweredA = new()
    { Success = true, CCode = "a\n", Signature = "void a(void)", EntryAddress = "00001000" };

    private readonly string _outDir = Directory.CreateTempSubdirectory("ghs_batch_rows_").FullName;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private string FailuresFile => Path.Combine(_outDir, Stem + ".failures.tsv");

    private string Stem => _binary.Sha256;

    public void Dispose()
    {
        Directory.Delete(_outDir, recursive: true);
        _binary.Dispose();
    }

    [Fact]
    public async Task A_function_the_decompiler_refused_is_a_row_with_its_address_name_and_reason()
    {
        var summary = await ExtractAsync(new ScriptedServer
        {
            Sweep =
            [
                AnsweredA,
                new DecompileReply { EntryAddress = "00002000", Error = "too many instructions" },
                new DecompileReply { Success = true, CCode = "c\n", Signature = "void c(void)", EntryAddress = "00003000" },
            ],
        });

        Assert.Equal(2, summary.DecompiledOk);
        Assert.Equal(1, summary.DecompiledFailed);
        Assert.Equal(new ExtractFailure(ExtractFailureKind.Function, "00002000", "b", "too many instructions"), Assert.Single(summary.Failures));
        Assert.Equal(["function\t00002000\tb\ttoo many instructions"], await RowsAsync());
    }

    // The server says why once, with no address, and then stops: the reason belongs to every function left.
    [Fact]
    public async Task A_sweep_that_ends_early_leaves_a_row_for_each_function_it_did_not_reach()
    {
        var summary = await ExtractAsync(new ScriptedServer
        {
            Sweep = [AnsweredA, new DecompileReply { Error = SweepEnded }],
        });

        Assert.Equal(summary.FunctionCount, summary.DecompiledOk + summary.DecompiledFailed);
        Assert.Equal(
            [$"function\t00002000\tb\t{SweepEnded}", $"function\t00003000\tc\t{SweepEnded}"],
            await RowsAsync());
    }

    [Fact]
    public async Task A_sweep_that_stops_without_a_word_still_leaves_those_rows()
    {
        var summary = await ExtractAsync(new ScriptedServer { Sweep = [AnsweredA] });

        Assert.Equal(summary.FunctionCount, summary.DecompiledOk + summary.DecompiledFailed);
        Assert.Equal(["00002000", "00003000"], summary.Failures.Select(f => f.Address));
        Assert.All(summary.Failures, f => Assert.Contains("without answering", f.Reason, StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_symbol_whose_references_the_server_refused_is_a_row_and_the_scan_goes_on()
    {
        var summary = await ExtractAsync(
            new ScriptedServer
            {
                Symbols = [("CreateFileA", "EXTERNAL:00000001"), ("ReadFile", "00001000")],
                ReferencesRefusedAt = "EXTERNAL:00000001",
            },
            new BatchExtractorOptions { Decompile = new DecompileOptions { Enabled = false } });

        var failure = Assert.Single(summary.Failures);
        Assert.Equal(ExtractFailureKind.Symbol, failure.Kind);
        Assert.Equal("EXTERNAL:00000001", failure.Address);
        Assert.Equal("CreateFileA", failure.Name);
        Assert.Contains("bad address", failure.Reason, StringComparison.Ordinal);
        Assert.Equal(1, summary.AnchorHits);
    }

    // Absent would say this run did not finish the binary, and a row from an earlier run must not outlive it.
    [Fact]
    public async Task A_binary_with_nothing_failed_writes_the_header_over_what_an_earlier_run_left()
    {
        await File.WriteAllTextAsync(FailuresFile, $"{Header}\nfunction\t00002000\tb\tan earlier run\n", Ct);

        var summary = await ExtractAsync(new ScriptedServer
        {
            Sweep = [.. ScriptedServer.Listed.Select(f => new DecompileReply { Success = true, CCode = "x\n", EntryAddress = f.Entry })],
        });

        Assert.Empty(summary.Failures);
        Assert.Equal([Header], await File.ReadAllLinesAsync(FailuresFile, Ct));
    }

    [Fact]
    public async Task A_reason_of_several_lines_stays_one_row_in_the_file_and_whole_in_the_summary()
    {
        const string Reason = "Low-level Error:\r\n\ttoo many instructions\n";

        var summary = await ExtractAsync(new ScriptedServer
        {
            Sweep = [AnsweredA, new DecompileReply { EntryAddress = "00002000", Error = Reason }],
        });

        Assert.Equal(Reason, summary.Failures[0].Reason);
        Assert.Equal("function\t00002000\tb\tLow-level Error: too many instructions", (await RowsAsync())[0]);
    }

    // The transport failing escapes to the pool, and the .c written before it still has its holes.
    [Fact]
    public async Task What_a_binary_recorded_before_it_failed_stays_beside_the_row_that_says_why()
    {
        var server = new ScriptedServer
        {
            Sweep = [AnsweredA],
            Symbols = [("ReadFile", "00001000")],
            ReferencesDropTheCall = true,
        };
        await using var host = await FakeServer.StartAsync(server);
        var recorded = new List<ExtractFailure>();

        await Assert.ThrowsAsync<GhidraException>(() => BatchExtractor.ExtractOneAsync(
            host.Client, _binary.Path, Stem, _outDir, new BatchExtractorOptions(), recorded, Ct));
        var summary = await BatchExtractor.FailedBinaryAsync(Stem, Stem, _outDir, recorded, "the server went away", Ct);

        Assert.Equal("the server went away", summary.Error);
        Assert.Equal(
            [ExtractFailureKind.Function, ExtractFailureKind.Function, ExtractFailureKind.Binary],
            summary.Failures.Select(f => f.Kind));
        var rows = await RowsAsync();
        Assert.Equal(3, rows.Length);
        Assert.Equal("binary\t\t\tthe server went away", rows[2]);
    }

    // The directory may be why the binary failed, and a batch's summaries are worth more than this row.
    [Fact]
    public async Task A_row_that_cannot_be_written_still_gives_the_summary_and_says_so()
    {
        Directory.CreateDirectory(FailuresFile);

        var summary = await BatchExtractor.FailedBinaryAsync(Stem, Stem, _outDir, [], "the open failed", Ct);

        Assert.StartsWith("the open failed", summary.Error, StringComparison.Ordinal);
        Assert.Contains("could not be written", summary.Error, StringComparison.Ordinal);
        Assert.Equal(ExtractFailureKind.Binary, Assert.Single(summary.Failures).Kind);
    }

    private async Task<BinaryExtractSummary> ExtractAsync(ScriptedServer server, BatchExtractorOptions? options = null)
    {
        await using var host = await FakeServer.StartAsync(server);
        return await BatchExtractor.ExtractOneAsync(host.Client, _binary.Path, Stem, _outDir, options ?? new BatchExtractorOptions(), [], Ct);
    }

    private async Task<string[]> RowsAsync()
    {
        var lines = await File.ReadAllLinesAsync(FailuresFile, Ct);
        Assert.Equal(Header, lines[0]);
        return lines[1..];
    }

    /// <summary>Lists three functions, then answers a sweep and each reference query as the test says.</summary>
    private sealed class ScriptedServer : ProtoSvc.GhidraSharpServiceBase
    {
        public static readonly (string Name, string Entry)[] Listed = [("a", "00001000"), ("b", "00002000"), ("c", "00003000")];

        public IReadOnlyList<DecompileReply> Sweep { get; init; } = [];

        public IReadOnlyList<(string Name, string Address)> Symbols { get; init; } = [];

        public string? ReferencesRefusedAt { get; init; }

        public bool ReferencesDropTheCall { get; init; }

        public override Task<OpenProgramReply> OpenProgram(OpenProgramRequest request, ServerCallContext context) =>
            Task.FromResult(new OpenProgramReply { Success = true, LanguageId = "x86:LE:64:default", FunctionCount = 3 });

        public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context)
        {
            var reply = new ListFunctionsReply { Success = true };
            reply.Functions.AddRange(Listed.Select(f => new FunctionInfo
            {
                Name = f.Name,
                EntryAddress = f.Entry,
                Body = { new Protocol.AddressRange { Start = f.Entry, End = f.Entry } },
            }));
            return Task.FromResult(reply);
        }

        public override Task<ListSymbolsReply> ListSymbols(ListSymbolsRequest request, ServerCallContext context)
        {
            var reply = new ListSymbolsReply { Success = true };
            reply.Symbols.AddRange(Symbols.Select(s => new Protocol.GhidraSymbol { Name = s.Name, Address = s.Address }));
            return Task.FromResult(reply);
        }

        public override Task<ListImportsReply> ListImports(ListImportsRequest request, ServerCallContext context) =>
            Task.FromResult(new ListImportsReply { Success = true });

        public override async Task DecompileFunctions(
            DecompileFunctionsRequest request, IServerStreamWriter<DecompileReply> responseStream, ServerCallContext context)
        {
            foreach (var reply in Sweep)
            {
                await responseStream.WriteAsync(reply);
            }
        }

        public override Task<ReferencesReply> GetReferencesTo(ReferencesRequest request, ServerCallContext context)
        {
            if (ReferencesDropTheCall)
            {
                throw new RpcException(new Status(StatusCode.Unavailable, "gone"));
            }
            return Task.FromResult(request.Address == ReferencesRefusedAt
                ? new ReferencesReply { Success = false, Error = "bad address: " + request.Address }
                : new ReferencesReply { Success = true, References = { new Reference { FromAddress = "00001100", ToAddress = request.Address } } });
        }

        public override Task<AckReply> CloseProgram(CloseProgramRequest request, ServerCallContext context) =>
            Task.FromResult(new AckReply { Success = true });
    }
}

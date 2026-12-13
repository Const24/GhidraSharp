using Const24.GhidraSharp.Protocol;
using Grpc.Core;

namespace Const24.GhidraSharp.Tests.Contract;

/// <summary>Which names a batch's anchor scan matches its fragments against, and under which name a row goes.</summary>
public sealed class BatchAnchorRowsTests : IDisposable
{
    private readonly HashedBinary _binary = new();

    private readonly string _outDir = Directory.CreateTempSubdirectory("ghs_batch_anchors_").FullName;

    private string Stem => _binary.Sha256;

    public void Dispose()
    {
        Directory.Delete(_outDir, recursive: true);
        _binary.Dispose();
    }

    // A C++ import has its namespaces only in the import list: a symbol carries the short name, so the name a
    // caller copies from imports found nothing. The short name finds the import and its symbol, one address and
    // one row.
    [Theory]
    [InlineData("ostream::put")]
    [InlineData("put")]
    public async Task An_import_is_matched_by_the_name_the_import_list_gives_it(string fragment)
    {
        await using var host = await FakeServer.StartAsync<ImportedMethodFake>();
        var options = new BatchExtractorOptions
        {
            Decompile = new DecompileOptions { Enabled = false },
            Symbols = false,
            Anchors = new AnchorOptions { Apis = [fragment] },
        };

        var summary = await BatchExtractor.ExtractOneAsync(host.Client, _binary.Path, Stem, _outDir, options, [], TestContext.Current.CancellationToken);

        var rows = (await File.ReadAllLinesAsync(Path.Combine(_outDir, Stem + ".anchors.tsv"), TestContext.Current.CancellationToken))[1..];
        Assert.Equal([$"std::ostream::put\t{ImportedMethodFake.Import}\t00001004\tcaller"], rows);
        Assert.Equal(1, summary.AnchorHits);
    }

    // The default set names the data paths a Windows binary has in common, each fragment under its family. A device
    // family's own API prefix stood in it until B64: a fragment here is matched inside every name, so an entry that
    // names no common path fills every batch's anchors with one family's calls.
    [Fact]
    public void The_default_set_names_file_crypto_registry_and_socket_calls_and_nothing_else()
    {
        string[] file = ["CreateFile", "ReadFile", "WriteFile", "fopen", "fread", "fwrite", "_read", "MapViewOfFile", "GetModuleFileName"];
        string[] crypto =
        [
            "CryptDecrypt", "CryptEncrypt", "CryptDeriveKey", "CryptAcquireContext", "CryptCreateHash", "CryptHashData",
            "CryptImportKey", "CryptGenKey", "CryptGenRandom",
        ];
        string[] registry = ["RegOpenKey", "RegQueryValue", "RegCreateKey", "RegSetValue"];
        string[] sockets = ["socket", "connect", "send", "recv", "WSAStartup"];

        Assert.Equal([.. file, .. crypto, .. registry, .. sockets], AnchorOptions.DefaultApis);
        Assert.Same(AnchorOptions.DefaultApis, new AnchorOptions().Apis);
    }

    /// <summary>One function that calls one import, whose symbol has the import's address under its short name.</summary>
    private sealed class ImportedMethodFake : CurrentWireFake
    {
        public const string Import = "EXTERNAL:00000001";

        public override Task<OpenProgramReply> OpenProgram(OpenProgramRequest request, ServerCallContext context) =>
            Task.FromResult(new OpenProgramReply { Success = true, LanguageId = "x86:LE:64:default", FunctionCount = 1 });

        public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context) =>
            Task.FromResult(new ListFunctionsReply
            {
                Success = true,
                Functions = { new FunctionInfo { Name = "caller", EntryAddress = "00001000", Body = { new Protocol.AddressRange { Start = "00001000", End = "0000100f" } } } },
            });

        public override Task<ListSymbolsReply> ListSymbols(ListSymbolsRequest request, ServerCallContext context) =>
            Task.FromResult(new ListSymbolsReply { Success = true, Symbols = { new Protocol.GhidraSymbol { Name = "put", Address = Import } } });

        public override Task<ListImportsReply> ListImports(ListImportsRequest request, ServerCallContext context) =>
            Task.FromResult(new ListImportsReply
            {
                Success = true,
                Imports = { new ImportInfo { Name = "std::ostream::put", Library = "a.so", ExternalAddress = Import, IsFunction = true } },
            });

        public override Task<ReferencesReply> GetReferencesTo(ReferencesRequest request, ServerCallContext context) =>
            Task.FromResult(new ReferencesReply
            {
                Success = true,
                References = { new Reference { FromAddress = "00001004", ToAddress = request.Address, ReferenceType = "UNCONDITIONAL_CALL", IsCall = true } },
            });

        public override Task<AckReply> CloseProgram(CloseProgramRequest request, ServerCallContext context) =>
            Task.FromResult(new AckReply { Success = true });
    }
}

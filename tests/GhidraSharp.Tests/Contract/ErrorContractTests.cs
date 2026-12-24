using Const24.GhidraSharp.Protocol;
using Grpc.Core;

namespace Const24.GhidraSharp.Tests.Contract;

/// <summary>A failing server surfaces as <see cref="GhidraException"/> naming the operation
/// on the throwing methods, and as <c>IsSuccess=false</c> on the single/streaming decompile.</summary>
public sealed class ErrorContractTests(FailingServerFixture fixture) : IClassFixture<FailingServerFixture>
{
    private GhidraClient Client => fixture.Client;

    public static TheoryData<string, Func<GhidraClient, Task>> ThrowingCalls => new()
    {
        { "OpenProgram", c => c.OpenProgramAsync("x") },
        { "CreateProject", c => c.CreateProjectAsync("bin", "loc", "name") },
        { "SaveProgram", c => c.SaveProgramAsync() },
        { "CloseProgram", c => c.CloseProgramAsync() },
        { "ListFunctions", c => c.ListFunctionsAsync() },
        { "GetFunction", c => c.GetFunctionAtAsync("0x1000") },
        { "DescribeAddress", c => c.DescribeAddressAsync("0x1000") },
        { "GetReferencesTo", c => c.GetReferencesToAsync("0x1000") },
        { "GetReferencesFrom", c => c.GetReferencesFromAsync("0x1000") },
        { "GetFunctionReferences", c => c.GetFunctionReferencesAsync("0x1000") },
        { "ListSymbols", c => c.ListSymbolsAsync() },
        { "GetSymbolsAt", c => c.GetSymbolsAtAsync("0x1000") },
        { "RenameSymbol", c => c.RenameSymbolAtAsync("0x1000", "n") },
        { "FindStrings", c => c.FindStringsAsync("cfg") },
        { "ReadBytes", c => c.ReadBytesAsync("0x1000", 4) },
        { "GetInstructions", c => c.GetInstructionsAsync("0x1000") },
        { "DecodeInstructions", c => c.DecodeInstructionsAsync("0x1000") },
        { "GetFlowBody", c => c.GetFlowBodyAsync("0x1000") },
        { "GetInstructionDetail", c => c.GetInstructionDetailAsync("0x1000") },
        { "GetDataAt", c => c.GetDataAtAsync("0x1000") },
        { "ApplyDataType", c => c.ApplyDataTypeAsync("0x1000", "int") },
        { "PreviewDataType", c => c.PreviewDataTypeAsync("0x1000", "int") },
        { "BeginPass", c => c.BeginPassAsync() },
        { "ListDataTypes", c => c.ListDataTypesAsync() },
        { "GetComments", c => c.GetCommentsAsync("0x1000") },
        { "ListComments", c => c.ListCommentsAsync() },
        { "SetComment", c => c.SetCommentAsync("0x1000", CommentType.Eol, "n") },
        { "GetBookmarks", c => c.GetBookmarksAsync("0x1000") },
        { "SetBookmark", c => c.SetBookmarkAsync("0x1000", "n") },
        { "ListMemoryBlocks", c => c.ListMemoryBlocksAsync() },
        { "DefineFunction", c => c.DefineFunctionAsync("0x2040") },
        { "DefinePointedFunctions", c => c.DefinePointedFunctionsAsync("0x1000", 4) },
        { "DefineStruct", c => c.DefineStructAsync("Rec", [new StructField(0, "short")]) },
        { "FindBytes", c => c.FindBytesAsync([1, 2]) },
        { "ListLanguages", c => c.ListLanguagesAsync() },
        { "RunScript", c => c.RunScriptAsync("s.java") },
        { "ListImports", c => c.ListImportsAsync() },
        { "ListExports", c => c.ListExportsAsync() },
        { "GetDataType", c => c.GetDataTypeAsync("Header") },
        { "ListProjectPrograms", c => c.ListProjectProgramsAsync("p.gpr") },
        { "ListReferences", c => c.ListReferencesAsync("0x1000", "0x1fff", ReferenceDirection.To) },
        { "ListDataItems", c => c.ListDataItemsAsync("0x1000", "0x1fff") },
        { "FindValues", c => c.FindValuesAsync(0, 0xFFFF) },
        { "Analyze", c => c.AnalyzeAsync() },
        { "CallArguments", c => c.GetCallArgumentsAsync("0x1000") },
        { "FieldAccess", c => c.GetFieldAccessesAsync() },
        { "GetFlowGaps", c => c.GetFlowGapsAsync() },
        { "ListFlowGapSites", c => c.ListFlowGapSitesAsync() },
        { "FindUndefinedCode", c => c.FindUndefinedCodeAsync() },
        { "GetInstructionCensus", c => c.GetInstructionCensusAsync() },
    };

    [Theory]
    [MemberData(nameof(ThrowingCalls))]
    public async Task Every_throwing_RPC_names_its_operation_and_carries_the_server_error(
        string operation, Func<GhidraClient, Task> call) =>
        await NamesItsOperationAsync(operation, call);

    // A second method over the same RPC, kept out of the rows above, where a failure is told apart by the operation alone.
    [Fact]
    public async Task OpenProgram_by_hash_names_its_operation_and_carries_the_server_error() =>
        await NamesItsOperationAsync("OpenProgram", c => c.OpenProgramBySha256Async("p.gpr", "ab"));

    private async Task NamesItsOperationAsync(string operation, Func<GhidraClient, Task> call)
    {
        var ex = await Assert.ThrowsAnyAsync<GhidraException>(() => call(Client));
        Assert.StartsWith($"{operation} failed: ", ex.Message, StringComparison.Ordinal);
        Assert.Contains("boom", ex.Message, StringComparison.Ordinal);
    }

    // A roll back the engine could not make leaves the program with what the pass wrote, so a dispose may not pass it over.
    [Fact]
    public async Task A_pass_the_engine_could_not_end_says_so_kept_or_disposed()
    {
        await using var fake = await FakeServer.StartAsync(new UnendingPassFake());

        await using (var kept = await fake.Client.BeginPassAsync(TestContext.Current.CancellationToken))
        {
            var refused = await Assert.ThrowsAsync<GhidraException>(() => kept.KeepAsync(TestContext.Current.CancellationToken));
            Assert.Equal("EndPass failed: the engine could not", refused.Message);
        }
        var disposed = await fake.Client.BeginPassAsync(TestContext.Current.CancellationToken);
        Assert.Equal("EndPass failed: the engine could not", (await Assert.ThrowsAsync<GhidraException>(() => disposed.DisposeAsync().AsTask())).Message);
    }

    private sealed class UnendingPassFake : CurrentWireFake
    {
        private int _ends;

        // The dispose that follows a keep the engine failed finds the pass over, as on the real server.
        public override Task<EndPassReply> EndPass(EndPassRequest request, ServerCallContext context)
        {
            if (++_ends == 2)
            {
                throw new RpcException(new Status(StatusCode.FailedPrecondition, "the pass has ended"));
            }
            Passes.End(request.Pass, FakePasses.RolledBack);
            return Task.FromResult(new EndPassReply { Error = "the engine could not" });
        }
    }

    [Fact]
    public async Task Decompile_reports_failure_without_throwing()
    {
        var d = await Client.DecompileAtAsync("0x1000", ct: TestContext.Current.CancellationToken);
        Assert.False(d.IsSuccess);
        Assert.Contains("boom", d.Error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task DecompileMany_surfaces_a_streamed_failure_without_throwing()
    {
        var results = new List<Decompilation>();
        await foreach (var d in Client.DecompileManyAsync(all: true, ct: TestContext.Current.CancellationToken))
        {
            results.Add(d);
        }
        var r = Assert.Single(results);
        Assert.False(r.IsSuccess);
        Assert.Contains("boom", r.Error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task SetComment_sends_the_CommentType_as_its_wire_name()
    {
        // CapturingFake echoes the received type back as the error.
        await using var fake = await FakeServer.StartAsync<CapturingFake>();
        var ex = await Assert.ThrowsAsync<GhidraException>(
            () => fake.Client.SetCommentAsync("0x1000", CommentType.Plate, "note", TestContext.Current.CancellationToken));
        Assert.Contains("Plate", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_canceled_call_throws_OperationCanceledException_not_RpcException()
    {
        // On a single call, deliberately: the pool's cancellation test passes on its own token check
        // and so does not prove this one. Without ThrowOperationCanceledOnCancellation, grpc-dotnet
        // reports a fired token as RpcException and every `catch (OperationCanceledException)` misses.
        //
        // Canceled mid-flight, not before the call: an already-canceled token races the transport's
        // own cancellation and the exception type is then whichever side notices first.
        BlockingFake.Reset();
        await using var fake = await FakeServer.StartAsync<BlockingFake>();
        using var cts = new CancellationTokenSource();

        var call = fake.Client.ListFunctionsAsync(ct: cts.Token);
        await BlockingFake.CallArrived;
        await cts.CancelAsync();

        var ex = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => call);
        Assert.IsNotType<Grpc.Core.RpcException>(ex);
    }

    [Fact]
    public async Task SetBookmark_puts_the_text_in_the_comment_and_the_kind_in_the_type()
    {
        // Ghidra creates an unknown bookmark type on demand, so text that lands in the type slot succeeds
        // silently, as a bookmark of type "table pointer" with an empty comment.
        await using var fake = await FakeServer.StartAsync<CapturingFake>();
        var ex = await Assert.ThrowsAsync<GhidraException>(
            () => fake.Client.SetBookmarkAsync("0x1000", "table pointer", ct: TestContext.Current.CancellationToken));
        Assert.Contains("type=Note category= comment=table pointer", ex.Message, StringComparison.Ordinal);
    }
}

using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Tests.Correctness;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// Analysis run again after the import (D138), and a copy of a program as saved beside the session this server has of it
/// (D139), on an image whose every instruction is written here.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class AnalyzeIntegrationTests
{
    // Nothing reaches Caller. It calls Callee, which define_function at Caller decodes and makes no function of.
    private const string Caller = "00002070";
    private const string Callee = "00002080";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static byte[] Image()
    {
        var image = Sh2Image.Build();
        void Words(int at, params ushort[] words)
        {
            foreach (var word in words)
            {
                image[at++] = (byte)(word >> 8);
                image[at++] = (byte)word;
            }
        }
        Words(0x70, 0xB006, 0x0009, 0x000B, 0x0009);    // Caller: bsr Callee; nop; rts; nop
        Words(0x80, 0xE004, 0x000B, 0x0009);            // Callee: mov #4,r0; rts; nop
        return image;
    }

    private sealed class Bench : IAsyncDisposable
    {
        private readonly string _work = Directory.CreateTempSubdirectory("ghs_analyze_").FullName;
        private readonly PersistStore _store;
        private readonly string _image;

        public Bench()
        {
            _store = new PersistStore(Path.Combine(_work, "store"));
            _image = Path.Combine(_work, "image.bin");
            File.WriteAllBytes(_image, Image());
            Sha = PersistStore.Sha256OfFile(_image);
            Directory.CreateDirectory(Path.Combine(_work, "journal"));
            Journal = new MarkupJournal(Path.Combine(_work, "journal"));
            Sessions = new SessionManager(3, ToolBench.RealEngine(), _store, new DirectoryProgramResolver(Path.GetTempPath()), Journal);
        }

        public MarkupJournal Journal { get; }

        public SessionManager Sessions { get; }

        public string Sha { get; }

        public string SnapshotsDirectory => _store.SnapshotsDirectory;

        public async Task<string> OpenAsync(bool writable = true)
        {
            var opened = await ProgramTools.OpenProgram(
                Sessions, Journal, _image, writable, languageId: Sh2Image.Language, baseAddress: Sh2Image.Base, entryPoint: Sh2Image.Base, ct: Ct);
            return (string)ToolReply.Field(opened, "program_id")!;
        }

        public async Task<object> OpenSeparateCopyAsync() =>
            await ProgramTools.OpenProgram(Sessions, Journal, Sha, separateCopy: true, ct: Ct);

        // The same image under SH-2A: another placement, so another import beside the SH-2 one (D123).
        public Task<object> OpenSecondImportAsync(bool writable = true, bool snapshot = false, bool separateCopy = false) =>
            ProgramTools.OpenProgram(
                Sessions, Journal, _image, writable, languageId: SecondImportLanguage, baseAddress: Sh2Image.Base, entryPoint: Sh2Image.Base,
                snapshot: snapshot, separateCopy: separateCopy, ct: Ct);

        public async Task<(string Key, string? Language)> StoreKeyAndLanguageAsync(string programId)
        {
            using var lease = await Sessions.LeaseAsync(programId, Ct);
            return (lease.Session.StoreKey, lease.Session.Language);
        }

        public Task<object> DefineFunctionAsync(string programId, string address) =>
            AnnotationTools.DefineFunction(Sessions, Journal, programId, "0x" + address, ct: Ct);

        public Task<object> AnalyzeAsync(
            string programId, IReadOnlyDictionary<string, bool>? analyzers = null, string? start = null, string? end = null) =>
            AnnotationTools.Analyze(Sessions, Journal, programId, analyzers, start, end, Ct);

        public async Task<IReadOnlyList<string>> FunctionEntriesAsync(string programId)
        {
            using var lease = await Sessions.LeaseAsync(programId, Ct);
            return [.. (await lease.Session.Client.ListFunctionsAsync(false, Ct)).Select(f => f.EntryPoint).Order(StringComparer.Ordinal)];
        }

        public bool IsDirty(string programId) => Sessions.OpenSessions().Single(s => s.ProgramId == programId).IsDirty;

        public async ValueTask DisposeAsync()
        {
            await Sessions.DisposeAsync();
            Journal.Dispose();
            try
            {
                Directory.Delete(_work, recursive: true);
            }
            catch (IOException)
            {
                // A JVM on its way out can hold a lock file for a moment, and a temp folder can wait.
            }
        }
    }

    private static int Count(object reply, string field, string side) => (int)ToolReply.Field(ToolReply.Field(reply, field)!, side)!;

    [Fact]
    public async Task Analysis_after_define_function_makes_a_function_of_the_code_it_calls()
    {
        await using var bench = new Bench();
        var id = await bench.OpenAsync();
        var imported = await bench.FunctionEntriesAsync(id);
        Assert.DoesNotContain(Caller, imported);
        await bench.DefineFunctionAsync(id, Caller);
        Assert.DoesNotContain(Callee, await bench.FunctionEntriesAsync(id));

        var run = await bench.AnalyzeAsync(id);

        Assert.Equal(imported.Count + 1, Count(run, "functions", "before"));
        Assert.Equal(imported.Count + 2, Count(run, "functions", "after"));
        Assert.Contains(Callee, await bench.FunctionEntriesAsync(id));
        Assert.True(bench.IsDirty(id), "what analysis made is an unsaved change");
        var line = Assert.Single(await bench.Journal.ReadAsync(bench.Sha, Ct), e => e.Kind == MarkupEntry.AnalyzeKind);
        Assert.Equal((imported.Count + 1, imported.Count + 2), (line.DetailCount("functions_before"), line.DetailCount("functions_after")));
        Assert.Null(line.Detail("start"));
    }

    [Fact]
    public async Task A_range_bounds_what_analysis_looks_at_again_whatever_an_earlier_edit_queued()
    {
        await using var bench = new Bench();
        var id = await bench.OpenAsync();
        await bench.DefineFunctionAsync(id, Caller);

        var elsewhere = await bench.AnalyzeAsync(id, start: "0x2000", end: "0x201f");
        Assert.Equal(Count(elsewhere, "functions", "before"), Count(elsewhere, "functions", "after"));
        Assert.DoesNotContain(Callee, await bench.FunctionEntriesAsync(id));

        await bench.AnalyzeAsync(id, start: "0x" + Caller, end: "0x2077");
        Assert.Contains(Callee, await bench.FunctionEntriesAsync(id));
        var line = (await bench.Journal.ReadAsync(bench.Sha, Ct)).Last(e => e.Kind == MarkupEntry.AnalyzeKind);
        Assert.Equal(("2070", "2077"), (line.Detail("start"), line.Detail("end")));
    }

    [Fact]
    public async Task An_analyzer_switched_off_for_a_run_is_back_on_for_the_next()
    {
        await using var bench = new Bench();
        var id = await bench.OpenAsync();
        await bench.DefineFunctionAsync(id, Caller);

        var off = await bench.AnalyzeAsync(id, new Dictionary<string, bool> { [MakesFunctionsAtCalls] = false });
        var row = Assert.Single((IEnumerable<object>)ToolReply.Field(off, "analyzers")!);
        Assert.Equal((MakesFunctionsAtCalls, false, "set"), ((string)ToolReply.Field(row, "name")!, (bool)ToolReply.Field(row, "enabled")!, (string)ToolReply.Field(row, "status")!));
        Assert.DoesNotContain(Callee, await bench.FunctionEntriesAsync(id));

        await bench.AnalyzeAsync(id);
        Assert.Contains(Callee, await bench.FunctionEntriesAsync(id));
    }

    // The analyzer that makes a function at a call's target, as Ghidra 12.2 registers it.
    private const string MakesFunctionsAtCalls = "Subroutine References";

    [Fact]
    public async Task An_unknown_analyzer_and_a_read_only_program_are_refused()
    {
        await using var bench = new Bench();
        var id = await bench.OpenAsync();

        var unknown = await Assert.ThrowsAnyAsync<Exception>(() => bench.AnalyzeAsync(id, new Dictionary<string, bool> { ["No Such Analyzer"] = true }));
        Assert.Contains("registered: ", unknown.Message, StringComparison.Ordinal);
        Assert.False(bench.IsDirty(id), "a refused run changed nothing");
        Assert.DoesNotContain(await bench.Journal.ReadAsync(bench.Sha, Ct), e => e.Kind == MarkupEntry.AnalyzeKind);

        await ProgramTools.CloseProgram(bench.Sessions, id, ct: Ct);
        var readOnly = await bench.OpenAsync(writable: false);
        var refused = await Assert.ThrowsAsync<McpException>(() => bench.AnalyzeAsync(readOnly));
        Assert.Contains("writable:true", refused.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_separate_copy_holds_the_program_as_saved_and_leaves_the_open_one_as_it_is()
    {
        await using var bench = new Bench();
        var id = await bench.OpenAsync();
        await bench.DefineFunctionAsync(id, Caller);

        var copy = await bench.OpenSeparateCopyAsync();

        var copyId = (string)ToolReply.Field(copy, "program_id")!;
        Assert.Equal(id + "_copy1", copyId);
        Assert.False((bool)ToolReply.Field(copy, "writable")!);
        Assert.True(ToolReply.Field(ToolReply.Field(copy, "snapshot")!, "separate_copy") is true);
        Assert.DoesNotContain(Caller, await bench.FunctionEntriesAsync(copyId));
        Assert.Contains(Caller, await bench.FunctionEntriesAsync(id));
        Assert.True(bench.IsDirty(id), "the open program keeps what it holds unsaved");
        Assert.Equal(id, await bench.OpenAsync());

        var second = (string)ToolReply.Field(await bench.OpenSeparateCopyAsync(), "program_id")!;
        Assert.Equal(id + "_copy2", second);

        await ProgramTools.CloseProgram(bench.Sessions, copyId, ct: Ct);
        await ProgramTools.CloseProgram(bench.Sessions, second, ct: Ct);
        Assert.Equal([id], bench.Sessions.OpenSessions().Select(s => s.ProgramId));
        Assert.Contains(Caller, await bench.FunctionEntriesAsync(id));
        Assert.Empty(Directory.Exists(bench.SnapshotsDirectory) ? Directory.EnumerateFileSystemEntries(bench.SnapshotsDirectory) : []);
    }

    private const string SecondImportLanguage = "SuperH:BE:32:SH-2A";

    [Fact]
    public async Task A_second_imports_analysis_goes_in_its_own_journal_and_its_copies_are_of_it()
    {
        await using var bench = new Bench();
        var first = await bench.OpenAsync();
        var second = (string)ToolReply.Field(await bench.OpenSecondImportAsync(), "program_id")!;
        Assert.StartsWith(first + "-", second, StringComparison.Ordinal);
        var (key, _) = await bench.StoreKeyAndLanguageAsync(second);
        await ProgramTools.CloseProgram(bench.Sessions, second, ct: Ct);

        // A copy under the second import's own id is the project itself, read-only, and not a separate copy.
        var snapshot = await bench.OpenSecondImportAsync(writable: false, snapshot: true);
        Assert.Equal(second, (string)ToolReply.Field(snapshot, "program_id")!);
        Assert.Null(ToolReply.Field(ToolReply.Field(snapshot, "snapshot")!, "separate_copy"));
        await ProgramTools.CloseProgram(bench.Sessions, second, ct: Ct);

        Assert.Equal(second, (string)ToolReply.Field(await bench.OpenSecondImportAsync(), "program_id")!);
        await bench.DefineFunctionAsync(second, Caller);
        await bench.AnalyzeAsync(second);
        Assert.Single(await bench.Journal.ReadAsync(key, Ct), e => e.Kind == MarkupEntry.AnalyzeKind);
        Assert.DoesNotContain(await bench.Journal.ReadAsync(bench.Sha, Ct), e => e.Kind == MarkupEntry.AnalyzeKind);

        var copy = (string)ToolReply.Field(await bench.OpenSecondImportAsync(writable: false, separateCopy: true), "program_id")!;
        Assert.Equal(second + "_copy1", copy);
        Assert.Equal((key, SecondImportLanguage), await bench.StoreKeyAndLanguageAsync(copy));
    }
}

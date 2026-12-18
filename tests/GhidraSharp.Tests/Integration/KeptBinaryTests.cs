using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// The store keeps the binary an import read, so another placement of a sha it holds is opened by the sha alone, and where
/// it holds no binary the refusal says which of the two is missing, the placement or the sha (D168).
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class KeptBinaryTests
{
    private const string AnotherBase = "0x501000";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed class Bench : IAsyncDisposable
    {
        private readonly string _work = Directory.CreateTempSubdirectory("ghs_kept_binary_").FullName;

        public Bench()
        {
            Store = new PersistStore(Path.Combine(_work, "store"));
            Image = Path.Combine(_work, "image.bin");
            File.WriteAllBytes(Image, X86Image.FiveFunctions());
            Sha = PersistStore.Sha256OfFile(Image);
            Journal = new MarkupJournal(Path.Combine(_work, "journal"));
            // A resolver that finds nothing, as a server started with no --source-dir has.
            Sessions = ToolBench.NewSessions(
                TestEngine.Real(), Store, Journal, maxOpen: 2, resolver: new DirectoryProgramResolver(Path.Combine(_work, "no-sources")));
        }

        public PersistStore Store { get; }

        public MarkupJournal Journal { get; }

        public SessionManager Sessions { get; }

        public string Image { get; }

        public string Sha { get; }

        public Task<object> OpenByPathAsync() =>
            ProgramTools.OpenProgram(Sessions, Journal, Image, languageId: X86Image.Language, baseAddress: X86Image.Base, ct: Ct);

        public Task<object> OpenByShaAsync(string sha, string baseAddress) =>
            ProgramTools.OpenProgram(Sessions, Journal, sha, languageId: X86Image.Language, baseAddress: baseAddress, ct: Ct);

        public bool StoreSaysBinaryKept() =>
            ToolReply.Rows(ProgramTools.ListStore(Sessions)).All(row => (bool)ToolReply.Field(row, "binary_kept")!);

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

    private static string Id(object opened) => (string)ToolReply.Field(opened, "program_id")!;

    [Fact]
    public async Task Another_placement_of_a_stored_sha_imports_from_the_binary_the_store_kept_with_its_source_gone()
    {
        await using var bench = new Bench();
        var first = Id(await bench.OpenByPathAsync());
        Assert.True(bench.StoreSaysBinaryKept());
        File.Delete(bench.Image);

        // It was refused: "<sha> is not cached and its source binary could not be located", for a sha list_store listed.
        var second = await bench.OpenByShaAsync(bench.Sha, AnotherBase);

        Assert.StartsWith(first + "-", Id(second), StringComparison.Ordinal);
        Assert.NotNull(ToolReply.Field(second, "import_tag"));
        Assert.NotNull(ToolReply.Field(second, "import"));
        Assert.Equal("501000", (string)ToolReply.Field(second, "base_address")!);
        var source = bench.Sessions.OpenSessions().Single(s => s.ProgramId == Id(second)).SourcePath;
        Assert.Equal(bench.Store.KeptBinaryPath(bench.Sha), source);
        Assert.Equal("image.bin", Path.GetFileName(source));
    }

    [Fact]
    public async Task With_no_binary_kept_the_refusal_names_the_placement_and_the_imports_and_a_sha_never_stored_reads_otherwise()
    {
        await using var bench = new Bench();
        var first = Id(await bench.OpenByPathAsync());
        var image = await File.ReadAllBytesAsync(bench.Image, Ct);
        File.Delete(bench.Image);
        // A kept copy that changed is not the bytes the sha names: it is not imported, and it goes.
        var kept = bench.Store.KeptBinaryPath(bench.Sha)!;
        await File.WriteAllBytesAsync(kept, [.. image.Select(b => (byte)~b)], Ct);

        var tampered = await Assert.ThrowsAsync<McpException>(() => bench.OpenByShaAsync(bench.Sha, AnotherBase));
        Assert.Contains("could not be read as the bytes of that sha", tampered.Message, StringComparison.Ordinal);
        Assert.False(File.Exists(kept));

        // As an entry stored before the store kept binaries is: an import, and no binary.
        var refused = await Assert.ThrowsAsync<McpException>(() => bench.OpenByShaAsync(bench.Sha, AnotherBase));

        Assert.Contains($"the store holds 1 import of {bench.Sha[..12]} ({first})", refused.Message, StringComparison.Ordinal);
        Assert.Contains("none placed as this open states", refused.Message, StringComparison.Ordinal);
        Assert.Contains("--source-dir", refused.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("is not cached", refused.Message, StringComparison.Ordinal);
        // Builds of 0.8.0 ran before the store kept binaries too, and "from 0.8.0 on" read as a store that should have one.
        Assert.Contains("made before it kept binaries, or its copy went", refused.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("0.8.0", refused.Message, StringComparison.Ordinal);
        Assert.False(bench.StoreSaysBinaryKept());

        var unknown = await Assert.ThrowsAsync<McpException>(() => bench.OpenByShaAsync(new string('0', 64), AnotherBase));
        Assert.Contains("000000000000 is not in the store", unknown.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("none placed as this open states", unknown.Message, StringComparison.Ordinal);

        // The first open with the file in hand keeps it, of a program open already too.
        await File.WriteAllBytesAsync(bench.Image, image, Ct);
        Assert.Equal(first, Id(await bench.OpenByPathAsync()));
        Assert.True(bench.StoreSaysBinaryKept());
    }
}

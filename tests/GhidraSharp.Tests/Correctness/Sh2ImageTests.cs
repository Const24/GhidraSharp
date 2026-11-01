using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Tests.Integration;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Tests.Correctness;

/// <summary>
/// Exact answers on an image whose every instruction is known, and controls that must be refused. A wrong
/// answer here is a wrong answer about a real image, with no count or threshold to hide in.
/// </summary>
[Trait("Category", "Integration")]
[Trait("Tier", "Correctness")]
[Collection("Ghidra servers")]
public sealed class Sh2ImageTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task The_function_set_is_exactly_what_the_instructions_reach()
    {
        await using var bench = Bench.Create();
        var opened = await bench.OpenAsync(Sh2Image.Build(), Sh2Image.Base);

        using var lease = await bench.Sessions.LeaseAsync((string)ToolReply.Field(opened, "program_id")!, Ct);
        var functions = await lease.Session.Client.ListFunctionsAsync(ct: Ct);

        string[] entries = [.. functions.Select(f => f.EntryPoint).Order(StringComparer.Ordinal)];
        Assert.Equal([Sh2Image.Entry, Sh2Image.LeafOne, Sh2Image.LeafTwo], entries);
    }

    // A wrong stated entry used to import and analyse to nothing, which reads as a poor image.
    [Theory]
    [InlineData(Sh2Image.Undecodable)]
    [InlineData("0x2041")]
    [InlineData("0x9000")]
    public async Task A_stated_entry_with_no_instruction_refuses_the_import_and_the_image_stays_openable(string entry)
    {
        await using var bench = Bench.Create();
        var image = Sh2Image.Build();

        await Assert.ThrowsAsync<McpException>(() => bench.OpenAsync(image, entry));

        var entryReport = EntryReport(await bench.OpenAsync(image, Sh2Image.Base));
        Assert.Equal(true, ToolReply.Field(entryReport, "decoded"));
    }

    // A first look at an image of unknown layout has to stay possible (D19).
    [Fact]
    public async Task A_defaulted_entry_with_no_instruction_imports_and_says_so()
    {
        await using var bench = Bench.Create();

        var entry = EntryReport(await bench.OpenAsync(Sh2Image.OpeningWithNoCode(), entry: null));

        Assert.Equal(Sh2Image.Entry, ToolReply.Field(entry, "address"));
        Assert.Equal(false, ToolReply.Field(entry, "stated"));
        Assert.Equal(false, ToolReply.Field(entry, "decoded"));
        Assert.Equal(false, ToolReply.Field(entry, "function_created"));
    }

    [Fact]
    public async Task A_stated_entry_is_reported_and_exported()
    {
        await using var bench = Bench.Create();
        var opened = await bench.OpenAsync(Sh2Image.Build(), Sh2Image.Base);

        var entry = EntryReport(opened);
        Assert.Equal(Sh2Image.Entry, ToolReply.Field(entry, "address"));
        Assert.Equal(true, ToolReply.Field(entry, "stated"));
        Assert.Equal(true, ToolReply.Field(entry, "decoded"));
        Assert.Equal(true, ToolReply.Field(entry, "function_created"));

        using var lease = await bench.Sessions.LeaseAsync((string)ToolReply.Field(opened, "program_id")!, Ct);
        var exports = await lease.Session.Client.ListExportsAsync(Ct);
        Assert.Equal(Sh2Image.Entry, Assert.Single(exports).Address);
    }

    // A default is a guess about where code starts, and exports reads as what the image says of itself.
    [Fact]
    public async Task A_defaulted_entry_is_not_exported()
    {
        await using var bench = Bench.Create();
        var opened = await bench.OpenAsync(Sh2Image.Build(), entry: null);

        using var lease = await bench.Sessions.LeaseAsync((string)ToolReply.Field(opened, "program_id")!, Ct);
        Assert.Empty(await lease.Session.Client.ListExportsAsync(Ct));
    }

    // A block a processor definition adds is no code, and marked executable it reads as if it were.
    [Fact]
    public async Task Only_the_blocks_holding_the_file_are_marked_executable()
    {
        await using var bench = Bench.Create();
        var opened = await bench.OpenAsync(new byte[0x100], entry: null, "avr8:LE:16:default", "0x0");

        using var lease = await bench.Sessions.LeaseAsync((string)ToolReply.Field(opened, "program_id")!, Ct);
        var blocks = await lease.Session.Client.ListMemoryBlocksAsync(Ct);

        Assert.All(blocks.Where(b => b.FileBacked), b => Assert.True(b.Execute, b.Name));
        Assert.Contains(blocks, b => !b.FileBacked);
        Assert.All(blocks.Where(b => !b.FileBacked), b => Assert.False(b.Execute, b.Name));
    }

    // Read from the record beside the project, so it outlives the session that did the import.
    [Fact]
    public async Task The_compiler_spec_is_read_back_and_survives_a_reopen()
    {
        await using var bench = Bench.Create();
        var image = Sh2Image.Build();
        var first = await bench.OpenAsync(image, Sh2Image.Base);
        Assert.Equal("default", ToolReply.Field(first, "compiler_spec"));

        await ProgramTools.CloseProgram(bench.Sessions, (string)ToolReply.Field(first, "program_id")!, ct: Ct);

        var again = await bench.OpenAsync(image, Sh2Image.Base);
        Assert.Null(ToolReply.Field(again, "import"));
        Assert.Equal("default", ToolReply.Field(again, "compiler_spec"));
    }

    private static object EntryReport(object opened) =>
        ToolReply.Field(ToolReply.Field(opened, "import")!, "entry")!;

    private sealed class Bench(SessionManager sessions, MarkupJournal journal, string work) : IAsyncDisposable
    {
        public SessionManager Sessions { get; } = sessions;

        public static Bench Create()
        {
            var options = McpToolRepliesTests.RealEngine();
            var work = Directory.CreateTempSubdirectory("ghs_correct_").FullName;
            return new Bench(
                new SessionManager(
                    2,
                    options,
                    new PersistStore(Path.Combine(work, "store")),
                    new DirectoryProgramResolver(Path.GetTempPath())),
                new MarkupJournal(Path.Combine(work, "markup")),
                work);
        }

        public async Task<object> OpenAsync(
            byte[] image, string? entry, string language = Sh2Image.Language, string? baseAddress = Sh2Image.Base)
        {
            var path = Path.Combine(work, "image.bin");
            await File.WriteAllBytesAsync(path, image, Ct);
            return await ProgramTools.OpenProgram(Sessions, journal, path, false, language, baseAddress, entry, Ct);
        }

        public async ValueTask DisposeAsync()
        {
            await Sessions.DisposeAsync();
            journal.Dispose();
        }
    }
}

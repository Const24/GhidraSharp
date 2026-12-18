using System.Text.Json;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Tests.Correctness;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// One image under two placements side by side: the first import keeps its id and its folder, and another placement is
/// another import beside it, with an id of its own (D123).
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class SecondImportTests
{
    private const string Sh2A = "SuperH:BE:32:SH-2A";
    private const string Client = "second-import-test-client 1.0";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed class Bench : IAsyncDisposable
    {
        private readonly string _work = Directory.CreateTempSubdirectory("ghs_second_import_").FullName;
        private readonly GhidraServerOptions _options = ToolBench.RealEngine();

        public Bench(byte[]? image = null)
        {
            Store = new PersistStore(Path.Combine(_work, "store"));
            Image = Path.Combine(_work, "image.bin");
            File.WriteAllBytes(Image, image ?? Sh2Image.Build());
            Sha = PersistStore.Sha256OfFile(Image);
            Journal = new MarkupJournal(Path.Combine(_work, "journal"));
            Sessions = NewSessions();
        }

        public PersistStore Store { get; private set; }

        public MarkupJournal Journal { get; }

        public SessionManager Sessions { get; private set; }

        public string Image { get; }

        public string Sha { get; }

        private SessionManager NewSessions() =>
            new(2, _options, Store, new DirectoryProgramResolver(Path.GetTempPath()), Journal, client: () => Client);

        public Task<object> OpenAsync(string? language, string? baseAddress = Sh2Image.Base, bool writable = false) =>
            ProgramTools.OpenProgram(Sessions, Journal, Image, writable, language, baseAddress, language is null ? null : Sh2Image.Base, ct: Ct);

        // Only what is named here is stated, so the loader picks the rest.
        public Task<object> OpenStatingAsync(string? language, string? baseAddress = null, string? entryPoint = null) =>
            ProgramTools.OpenProgram(Sessions, Journal, Image, writable: false, language, baseAddress, entryPoint, ct: Ct);

        public List<object> StoreRows() => ToolReply.Rows(ProgramTools.ListStore(Sessions));

        public async Task RestartAsync()
        {
            await Sessions.DisposeAsync();
            Sessions = NewSessions();
        }

        // As a store deleted by hand is, with the journal kept: a store of its own, as nothing here is in it.
        public async Task WipeStoreAsync()
        {
            await Sessions.DisposeAsync();
            Store = new PersistStore(Path.Combine(_work, "wiped"));
            Sessions = NewSessions();
        }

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
    public async Task Another_language_opens_beside_the_first_import_under_an_id_of_its_own_and_keeps_it()
    {
        await using var bench = new Bench();
        var first = await bench.OpenAsync(Sh2Image.Language);

        var other = await bench.OpenAsync(Sh2A);

        Assert.Equal("prog_" + bench.Sha[..16], Id(first));
        Assert.Null(ToolReply.Field(first, "import_tag"));
        Assert.StartsWith(Id(first) + "-", Id(other), StringComparison.Ordinal);
        Assert.Equal(Id(other)[(Id(first).Length + 1)..], ToolReply.Field(other, "import_tag"));
        Assert.Equal(Sh2A, ToolReply.Field(other, "language"));
        // Both at once, each under its own language, and the first import's project where every store has kept it.
        var open = bench.Sessions.OpenSessions();
        Assert.Equal(Sh2Image.Language, Assert.Single(open, s => s.ProgramId == Id(first)).Language);
        Assert.Equal(Sh2A, Assert.Single(open, s => s.ProgramId == Id(other)).Language);
        Assert.True(File.Exists(bench.Store.GprPathFor(bench.Sha)));

        // Each placement reopens its own program, and stating nothing opens the first import.
        Assert.Equal(Id(other), Id(await bench.OpenAsync(Sh2A.ToLowerInvariant(), "2000")));
        Assert.Equal(Id(first), Id(await bench.OpenAsync(language: null, baseAddress: null)));

        // A kept id means the same program after a restart, and nothing is imported again.
        await bench.RestartAsync();
        var again = await bench.OpenAsync(Sh2A);
        Assert.Equal(Id(other), Id(again));
        Assert.Null(ToolReply.Field(again, "import"));
    }

    [Fact]
    public async Task A_second_imports_markup_is_journaled_apart_from_the_first_imports()
    {
        // One journal for both would replay an edit made under one language onto the other, and count each as the other's.
        await using var bench = new Bench();
        var first = await bench.OpenAsync(Sh2Image.Language, writable: true);
        var other = await bench.OpenAsync(Sh2A, writable: true);

        await AnnotationTools.Rename(bench.Sessions, bench.Journal, Id(other), Sh2Image.Entry, "only_in_the_second_import", Ct);
        await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, Id(other), Ct);

        var history = (Page<MarkupEntry>)await AnnotationTools.MarkupHistory(bench.Sessions, bench.Journal, Id(first), ct: Ct);
        Assert.DoesNotContain(history.Items, row => row.Kind == "rename");
        var mine = (Page<MarkupEntry>)await AnnotationTools.MarkupHistory(bench.Sessions, bench.Journal, Id(other), ct: Ct);
        Assert.Single(mine.Items, row => row.Kind == "rename");
        Assert.True(File.Exists(bench.Journal.PathFor(bench.Sha + "-" + ToolReply.Field(other, "import_tag"))));
    }

    // A wiped store has no folder to find a second import by, and its journal holds that import's edits: the open stating its
    // placement again went to the first import's key, under the first import's id, with the first import's journal.
    [Fact]
    public async Task A_store_wiped_by_hand_gives_a_second_import_its_id_and_its_journal_back()
    {
        await using var bench = new Bench();
        var first = await bench.OpenAsync(Sh2Image.Language);
        var other = await bench.OpenAsync(Sh2A, writable: true);
        await AnnotationTools.Rename(bench.Sessions, bench.Journal, Id(other), Sh2Image.Entry, "only_in_the_second_import", Ct);

        await bench.WipeStoreAsync();
        var again = await bench.OpenAsync(Sh2A);

        Assert.Equal(Id(other), Id(again));
        Assert.NotNull(ToolReply.Field(again, "import"));
        var history = (Page<MarkupEntry>)await AnnotationTools.MarkupHistory(bench.Sessions, bench.Journal, Id(again), ct: Ct);
        Assert.Single(history.Items, row => row.Kind == "rename");
        Assert.Equal(Id(first), Id(await bench.OpenAsync(Sh2Image.Language)));
    }

    [Fact]
    public async Task List_store_says_what_each_placement_was_imported_as_and_by_whom()
    {
        await using var bench = new Bench();
        await bench.OpenAsync(Sh2Image.Language);
        var other = await bench.OpenAsync(Sh2A);

        var rows = ToolReply.Rows(ProgramTools.ListStore(bench.Sessions));

        Assert.Equal(2, rows.Count);
        var second = Assert.Single(rows, row => ToolReply.Field(row, "import_tag") is not null);
        Assert.Equal(Id(other), ToolReply.Field(second, "program_id"));
        Assert.Equal(Sh2A, ToolReply.Field(second, "language"));
        Assert.Equal(Sh2Image.Entry, ToolReply.Field(second, "entry_point"));
        var by = ToolReply.Field(second, "imported_by")!;
        Assert.Equal(Client, ToolReply.Field(by, "client"));
        Assert.Equal(Environment.ProcessId, ToolReply.Field(by, "process"));
        Assert.Equal(true, ToolReply.Field(by, "this_process"));
        Assert.NotNull(ToolReply.Field(second, "imported_at"));
    }

    // list_store gives the base and entry the loader chose, and an agent states back what it read there. Compared with
    // what the caller stated alone, each such open imported a copy beside the program it named, with none of its markup.
    [Fact]
    public async Task Stating_what_list_store_shows_reopens_that_program_rather_than_importing_a_copy()
    {
        await using var bench = new Bench();
        // The language alone: the raw loader puts the image at 0 and starts at its base.
        var first = await bench.OpenStatingAsync(Sh2Image.Language);
        var other = await bench.OpenStatingAsync(Sh2A);
        var rows = bench.StoreRows();
        Assert.All(rows, row => Assert.Equal(0UL, Convert.ToUInt64((string)ToolReply.Field(row, "base_address")!, 16)));

        foreach (var row in rows)
        {
            var again = await bench.OpenStatingAsync(
                (string?)ToolReply.Field(row, "language"), (string?)ToolReply.Field(row, "base_address"), (string?)ToolReply.Field(row, "entry_point"));

            Assert.Equal(ToolReply.Field(row, "program_id"), Id(again));
            Assert.Null(ToolReply.Field(again, "import"));
        }
        // A padded id is the id: the import and the tag trim it, so the reopen does too.
        Assert.Equal(Id(first), Id(await bench.OpenStatingAsync($" {Sh2Image.Language} ")));
        Assert.Equal<string?>([Id(first), Id(other)], bench.StoreRows().Select(row => (string?)ToolReply.Field(row, "program_id")));
    }

    // The container names the language, so no caller stated it, and stating it is no other placement.
    [Fact]
    public async Task Stating_the_language_and_base_a_container_gave_reopens_its_import()
    {
        await using var bench = new Bench(ElfWithImports.Build().Image);
        var first = await bench.OpenStatingAsync(language: null);
        var row = Assert.Single(bench.StoreRows());
        Assert.NotNull(ToolReply.Field(row, "language"));

        var again = await bench.OpenStatingAsync((string?)ToolReply.Field(row, "language"), (string?)ToolReply.Field(row, "base_address"));

        Assert.Equal(Id(first), Id(again));
        Assert.Null(ToolReply.Field(again, "import"));
        Assert.Single(bench.StoreRows());
    }

    // The server reads the client's name from the handshake, which no test of the manager alone makes: only a real
    // process shows that the name an import records is the one its client gave.
    [Fact]
    public async Task The_client_list_store_names_is_the_one_that_said_its_name_in_the_handshake()
    {
        var options = ToolBench.RealEngine();
        var dll = RepoLayout.McpServerDll;
        Prerequisite.Require(File.Exists(dll), "needs the MCP server built in this checkout, which --artifacts-path moves");
        var work = Directory.CreateTempSubdirectory("ghs_second_import_client_").FullName;
        var image = Path.Combine(work, "image.bin");
        await File.WriteAllBytesAsync(image, Sh2Image.Build(), Ct);
        var transport = new StdioClientTransport(new StdioClientTransportOptions
        {
            Command = "dotnet",
            Arguments = SuiteTemp.McpServerArguments(dll!, "--data-dir", Path.Combine(work, "data"), "--argfile", options.ArgFile!, "--ghidra", options.GhidraInstallDir!),
        });
        var named = new McpClientOptions { ClientInfo = new Implementation { Name = "handshake-client", Version = "2.0" } };

        JsonElement row;
        await using (var client = await McpClient.CreateAsync(transport, named, cancellationToken: Ct))
        {
            await CallAsync(client, "open_program", new() { ["program"] = image, ["languageId"] = Sh2Image.Language, ["baseAddress"] = Sh2Image.Base });
            row = Assert.Single(JsonSerializer.Deserialize<JsonElement>(await CallAsync(client, "list_store", [])).GetProperty("items").EnumerateArray());
        }

        Assert.Equal("handshake-client 2.0", row.GetProperty("imported_by").GetProperty("client").GetString());
        Assert.True(row.GetProperty("imported_by").GetProperty("this_process").GetBoolean());
        Assert.Equal(Sh2Image.Entry, row.GetProperty("entry_point").GetString());
    }

    private static async Task<string> CallAsync(McpClient client, string tool, Dictionary<string, object?> arguments)
    {
        var reply = await client.CallToolAsync(tool, arguments, cancellationToken: Ct);
        var text = Assert.IsType<TextContentBlock>(reply.Content[0]).Text;
        Assert.True(reply.IsError != true, text);
        return text;
    }
}

using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// One hand-built image under a stated language and base, opened through the tools over a store and a journal of its own,
/// which a test can wipe the store of and open again as a later session would.
/// </summary>
internal sealed class PlacedBench : IAsyncDisposable
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private readonly string _work = Directory.CreateTempSubdirectory("ghs_placed_").FullName;
    private readonly GhidraServerOptions _options = ToolBench.RealEngine();
    private readonly PersistStore _store;
    private readonly string _language;
    private readonly string _placedAt;

    public PlacedBench(byte[] image, string language, string placedAt)
    {
        _language = language;
        _placedAt = placedAt;
        _store = new PersistStore(Path.Combine(_work, "store"));
        Image = Path.Combine(_work, "image.bin");
        File.WriteAllBytes(Image, image);
        Sha = PersistStore.Sha256OfFile(Image);
        Journal = new MarkupJournal(Path.Combine(_work, "journal"));
        Directory.CreateDirectory(Path.Combine(_work, "journal"));
        Sessions = NewSessions();
    }

    public MarkupJournal Journal { get; }

    public SessionManager Sessions { get; private set; }

    public string Image { get; }

    public string Sha { get; }

    public string ProgramId { get; private set; } = "";

    private SessionManager NewSessions() =>
        new(2, _options, _store, new DirectoryProgramResolver(Path.GetTempPath()), Journal);

    /// <summary>Opens the image where the bench places it; <paramref name="open"/> states anything more an import takes.</summary>
    public async Task<object> OpenAsync(bool writable = true, string? seeds = null, Func<string, string, string, Task<object>>? open = null)
    {
        string? seedFile = null;
        if (seeds is not null)
        {
            seedFile = Path.Combine(_work, "named.seeds.tsv");
            await File.WriteAllTextAsync(seedFile, seeds, Ct);
        }
        var opened = open is not null
            ? await open(Image, _language, _placedAt)
            : await ProgramTools.OpenProgram(Sessions, Journal, Image, writable, _language, _placedAt, _placedAt, seedFile: seedFile, ct: Ct);
        ProgramId = (string)ToolReply.Field(opened, "program_id")!;
        return opened;
    }

    /// <summary>The store entry deleted by hand, as a store goes, and the image opened again from what the journal kept.</summary>
    public async Task<object> RebuildAsync()
    {
        await Sessions.DisposeAsync();
        Directory.Delete(_store.DirectoryFor(Sha), recursive: true);
        Sessions = NewSessions();
        var opened = await ProgramTools.OpenProgram(Sessions, Journal, Image, writable: true, ct: Ct);
        ProgramId = (string)ToolReply.Field(opened, "program_id")!;
        return opened;
    }

    public Task<object> ReplayAsync() => AnnotationTools.ReplayMarkup(Sessions, Journal, ProgramId, false, "keep_journal", ct: Ct);

    public async Task<T> WithClientAsync<T>(Func<GhidraClient, Task<T>> read)
    {
        using var lease = await Sessions.LeaseAsync(ProgramId, Ct);
        return await read(lease.Session.Client);
    }

    public Task<IReadOnlyList<string>> FunctionEntriesAsync() =>
        WithClientAsync<IReadOnlyList<string>>(async client =>
            [.. (await client.ListFunctionsAsync(false, Ct)).Select(f => f.EntryPoint).Order(StringComparer.Ordinal)]);

    public async Task<IReadOnlyList<MarkupEntry>> EditLinesAsync() => [.. (await Journal.ReadAsync(Sha, Ct)).Where(line => line.IsEdit)];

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

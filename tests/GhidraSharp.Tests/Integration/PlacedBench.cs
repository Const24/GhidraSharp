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
    private readonly Func<GhidraServerOptions> _options;
    private readonly PersistStore _store;
    private readonly string _language;
    private readonly string _placedAt;
    private readonly Lock _ending = new();
    private readonly Dictionary<SessionManager, Lazy<Task>> _ends = [];

    // The options are each session manager's, the first's and each rebuild's, so that each half can run on servers of its
    // own: a real engine started for each unless given.
    public PlacedBench(byte[] image, string language, string placedAt, Func<GhidraServerOptions>? options = null)
    {
        _options = options ?? ToolBench.RealEngine;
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
        new(2, _options(), _store, new DirectoryProgramResolver(Path.GetTempPath()), Journal);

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
    /// <param name="released">Called once the sessions that held the program are gone and before the entry is deleted.</param>
    public async Task<object> RebuildAsync(Func<Task>? released = null)
    {
        // The next sessions first, so that whatever fails from here, the last ones' end included, leaves a bench its dispose can end.
        var last = Sessions;
        Sessions = NewSessions();
        await EndAsync(last);
        if (released is not null)
        {
            await released();
        }
        Directory.Delete(_store.DirectoryFor(Sha), recursive: true);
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

    /// <summary>Ends the current sessions, as the bench's dispose does: whichever of the two asks second joins the first.</summary>
    public Task EndSessionsAsync() => EndAsync(Sessions);

    // A session manager's second dispose throws ObjectDisposedException on the gate its first one disposed, and would stand
    // in for the error that ended a take: each is disposed once, whoever asks first.
    private Task EndAsync(SessionManager sessions)
    {
        Lazy<Task> end;
        lock (_ending)
        {
            if (!_ends.TryGetValue(sessions, out var asked))
            {
                asked = new Lazy<Task>(() => sessions.DisposeAsync().AsTask());
                _ends.Add(sessions, asked);
            }
            end = asked;
        }
        return end.Value;
    }

    public async ValueTask DisposeAsync()
    {
        await EndSessionsAsync();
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

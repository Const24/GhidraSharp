using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>A session manager's end, which needs no JVM when no program is open.</summary>
public sealed class SessionManagerDisposalTests : IDisposable
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private readonly string _root;
    private readonly MarkupJournal _journal;

    public SessionManagerDisposalTests()
    {
        _root = Directory.CreateTempSubdirectory("ghs_disposal_").FullName;
        _journal = new MarkupJournal(Path.Combine(_root, "journal"));
    }

    private SessionManager NewSessions() =>
        Integration.ToolBench.NewSessions(
            new GhidraServerOptions(), new PersistStore(Path.Combine(_root, "store")), _journal, maxOpen: 1, resolver: new DirectoryProgramResolver(_root));

    // The second dispose threw ObjectDisposedException on the gate the first had disposed, and in a bench whose take had
    // failed that exception took the failure's place.
    [Fact]
    public async Task Disposed_twice_it_ends_once_and_the_second_call_returns()
    {
        var sessions = NewSessions();

        await sessions.DisposeAsync();
        await sessions.DisposeAsync();
    }

    [Fact]
    public async Task Disposed_by_several_callers_at_once_each_call_returns_the_one_end()
    {
        var sessions = NewSessions();

        await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(() => sessions.DisposeAsync().AsTask(), Ct)));
        await sessions.DisposeAsync();
    }

    // Each refusal names the manager, not a gate or a token that went with it, LanguagesAsync's among them, which read
    // its stop's token with no look at the manager's state.
    [Fact]
    public async Task Every_entry_point_after_the_end_is_refused_naming_the_session_manager()
    {
        var sessions = NewSessions();
        await sessions.DisposeAsync();
        var sha = new string('a', 64);

        var refusals = new List<(string Call, ObjectDisposedException Refused)>
        {
            ("LeaseAsync", await Assert.ThrowsAsync<ObjectDisposedException>(() => sessions.LeaseAsync("prog_0", Ct))),
            ("CloseAsync", await Assert.ThrowsAsync<ObjectDisposedException>(() => sessions.CloseAsync("prog_0", force: false, Ct))),
            ("OpenSessions", Assert.Throws<ObjectDisposedException>(sessions.OpenSessions)),
            ("PlacementOf", Assert.Throws<ObjectDisposedException>(() => sessions.PlacementOf("prog_0"))),
            ("LanguagesAsync", await Assert.ThrowsAsync<ObjectDisposedException>(() => sessions.LanguagesAsync(Ct))),
            ("LanguagesAsync(filter)", await Assert.ThrowsAsync<ObjectDisposedException>(() => sessions.LanguagesAsync("SuperH", Ct))),
            ("OpenAsync", await Assert.ThrowsAsync<ObjectDisposedException>(() => sessions.OpenAsync(sha, writable: false, ct: Ct))),
            ("OpenSnapshotAsync", await Assert.ThrowsAsync<ObjectDisposedException>(() => sessions.OpenSnapshotAsync(sha, ct: Ct))),
            ("OpenSeparateCopyAsync", await Assert.ThrowsAsync<ObjectDisposedException>(() => sessions.OpenSeparateCopyAsync(sha, ct: Ct))),
            ("OpenAsImportedAsync", await Assert.ThrowsAsync<ObjectDisposedException>(() => sessions.OpenAsImportedAsync(sha, ct: Ct))),
        };

        Assert.All(refusals, r => Assert.True(r.Refused.ObjectName == typeof(SessionManager).FullName, $"{r.Call}: {r.Refused.ObjectName}"));
    }

    public void Dispose()
    {
        _journal.Dispose();
        Directory.Delete(_root, recursive: true);
    }
}

using Const24.GhidraSharp.Mcp.Session;

namespace Const24.GhidraSharp.Tests.Contract;

/// <summary>Which failures of a cached open the MCP server lays on the entry's folder, which it then says to move out.</summary>
public sealed class CachedOpenRefusalTests
{
    // Told to move the folder out, the caller re-imported, and the older server failed that open the same way.
    [Fact]
    public async Task A_server_older_than_the_client_is_not_laid_on_the_cached_project()
    {
        await using var server = await FakeServer.StartAsync<OpenWithoutHashFake>();
        var refused = await Assert.ThrowsAnyAsync<GhidraException>(
            () => server.Client.OpenProgramBySha256Async("work/proj.gpr", new string('c', 64), ct: TestContext.Current.CancellationToken));

        Assert.False(SessionManager.CouldBeTheCachedProject(refused));
    }

    [Fact]
    public void Ghidra_refusing_the_project_is_laid_on_it() =>
        Assert.True(SessionManager.CouldBeTheCachedProject(new GhidraException("OpenProgram failed: Unrecognized file format")));
}

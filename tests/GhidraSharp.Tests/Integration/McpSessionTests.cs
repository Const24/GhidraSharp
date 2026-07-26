using Const24.GhidraSharp.Mcp.Session;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// End-to-end over the MCP session layer against real Ghidra. This is where the three new RPCs
/// (imports/exports/data_type) and the SessionManager are exercised on a real PE — the runtime
/// check the fast contract tests (canned fakes) can't give. Target: Ghidra's own bundled
/// <c>decompile</c> binary, which is present whenever Ghidra is and links real imports (kernel32,
/// libc, …). Gated: skipped unless GHIDRA_INSTALL_DIR + JAVA_HOME + the argfile are all present.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class McpSessionTests
{
    [Fact]
    public async Task SessionManager_opens_a_real_PE_and_the_new_import_export_type_RPCs_work()
    {
        var (ok, reason, argFile, binary) = Gate();
        Assert.SkipUnless(ok, reason);
        var ct = TestContext.Current.CancellationToken;

        var store = new PersistStore(Directory.CreateTempSubdirectory("ghs_mcp_store_").FullName);
        var options = new GhidraServerOptions
        {
            ArgFile = argFile,
            GhidraInstallDir = Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR"),
        };
        // Opens are by path here, so the sha->source resolver is never consulted; any dir suffices.
        await using var sessions = new SessionManager(2, options, store, new DirectoryProgramResolver(Path.GetTempPath()));

        // First open imports+analyzes (blocking); it is cached in the store afterwards.
        var session = await sessions.OpenAsync(binary, writable: false, ct);
        Assert.NotEmpty(session.ProgramId);
        Assert.Equal(64, session.Sha256.Length);

        // Opening the same binary again is idempotent — same session, no re-analysis.
        var again = await sessions.OpenAsync(binary, writable: false, ct);
        Assert.Equal(session.ProgramId, again.ProgramId);

        // IMPORTS — the whole point: a PE has imports, each attributed to a library, each carrying
        // the EXTERNAL-space placeholder address that GetReferencesTo resolves to its call sites.
        var imports = await session.Client.ListImportsAsync(ct: ct);
        Assert.NotEmpty(imports);
        Assert.All(imports, i =>
        {
            Assert.False(string.IsNullOrEmpty(i.Name));
            Assert.False(string.IsNullOrEmpty(i.Library));
            Assert.False(string.IsNullOrEmpty(i.ExternalAddress));
        });

        // EXPORTS — the RPC round-trips a well-formed list (an .exe may export nothing; don't require any).
        var exports = await session.Client.ListExportsAsync(ct);
        Assert.All(exports, e => Assert.False(string.IsNullOrEmpty(e.Address)));

        // TYPE LAYOUT — a PE import table gives Ghidra IMAGE_* structures after analysis. Lenient:
        // assert the RPC either returns a composite layout or fails cleanly, never crashes the session.
        try
        {
            var layout = await session.Client.GetDataTypeAsync("IMAGE_DOS_HEADER", ct);
            // Same word ListDataTypes uses — the two used to disagree ("Structure" vs "struct"), so a
            // caller filtering a list and checking a layout with one literal never matched.
            Assert.Equal("Structure", layout.Kind);
            Assert.NotEmpty(layout.Members);
        }
        catch (GhidraException)
        {
            // The type wasn't applied on this binary/analysis — acceptable; the failure path is typed.
        }
    }

    private static (bool ok, string reason, string argFile, string binary) Gate()
    {
        var javaHome = Environment.GetEnvironmentVariable("JAVA_HOME");
        var ghidra = Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR");
        var argFile = RepoLayout.ArgFile;
        var binary = DecompileBinary(ghidra);
        if (string.IsNullOrEmpty(javaHome) || string.IsNullOrEmpty(ghidra) || argFile is null || !File.Exists(argFile) || binary is null)
        {
            return (false, "set GHIDRA_INSTALL_DIR + JAVA_HOME and run `server/gradlew writeServerArgs`", "", "");
        }
        return (true, "", argFile, binary);
    }

    [Fact]
    public async Task An_evicted_program_keeps_its_id_and_comes_back_by_itself()
    {
        // The failure this pins, reported from a real cross-binary session: with more binaries than
        // slots, LRU eviction used to delete the session, so every program_id the agent had written
        // down went permanently invalid mid-investigation. Eviction now suspends — the JVM goes, the
        // handle stays, and the next call through it resumes from the content-addressed cache.
        var (ok, reason, argFile, binary) = Gate();
        var second = SleighBinary(Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR"));
        Assert.SkipUnless(ok && second is not null, ok ? "Ghidra's sleigh binary was not found" : reason);
        var ct = TestContext.Current.CancellationToken;

        var store = new PersistStore(Directory.CreateTempSubdirectory("ghs_mcp_evict_").FullName);
        var options = new GhidraServerOptions
        {
            ArgFile = argFile,
            GhidraInstallDir = Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR"),
        };
        // One slot, two binaries: opening the second must push the first out.
        await using var sessions = new SessionManager(1, options, store, new DirectoryProgramResolver(Path.GetTempPath()));

        var first = await sessions.OpenAsync(binary, writable: false, ct);
        var firstId = first.ProgramId;
        Assert.True(first.IsResident);

        await sessions.OpenAsync(second!, writable: false, ct);
        Assert.False(first.IsResident);                       // evicted to make room...
        Assert.Contains(sessions.OpenSessions(), s => s.ProgramId == firstId);   // ...but still known
        AssertWithinBudget(sessions, 1);

        // The id an agent wrote down hours ago still works, and using it brings the program back.
        using (var lease = await sessions.LeaseAsync(firstId, ct))
        {
            Assert.True(lease.Session.IsResident);
            Assert.Equal(1, lease.Session.ResumeCount);
            var functions = await lease.Session.Client.ListFunctionsAsync(ct: ct);
            Assert.NotEmpty(functions);
            AssertWithinBudget(sessions, 1);   // coming back must have cost the other program its slot
        }

        // And re-opening the same binary hands back the same handle rather than minting a new one.
        var reopened = await sessions.OpenAsync(binary, writable: false, ct);
        Assert.Equal(firstId, reopened.ProgramId);
        AssertWithinBudget(sessions, 1);
    }

    // maxOpen bounds JVMs, and a JVM is ~1.1 GB — overshooting it is the failure the knob exists to
    // prevent, so every state change in the test above is checked against it.
    private static void AssertWithinBudget(SessionManager sessions, int maxOpen)
    {
        var resident = sessions.OpenSessions().Count(s => s.IsResident);
        Assert.True(resident <= maxOpen, $"{resident} programs hold a JVM with maxOpen={maxOpen}");
    }

    // Ghidra's bundled decompiler executable — a real native PE/ELF with imports, present per-OS.
    private static string? DecompileBinary(string? ghidra) => BundledNative(ghidra, "decompile");

    // A second real binary next to it, for the tests that need two distinct programs.
    private static string? SleighBinary(string? ghidra) => BundledNative(ghidra, "sleigh");

    private static string? BundledNative(string? ghidra, string stem)
    {
        if (string.IsNullOrEmpty(ghidra))
        {
            return null;
        }
        var osDir = OperatingSystem.IsWindows() ? "win_x86_64"
            : OperatingSystem.IsMacOS() ? "mac_x86_64"
            : "linux_x86_64";
        var exe = OperatingSystem.IsWindows() ? stem + ".exe" : stem;
        var path = Path.Combine(ghidra, "Ghidra", "Features", "Decompiler", "os", osDir, exe);
        return File.Exists(path) ? path : null;
    }
}

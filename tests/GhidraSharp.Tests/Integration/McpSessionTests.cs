using Const24.GhidraSharp.Mcp;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using ModelContextProtocol;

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
        Prerequisite.Require(ok, reason);
        var ct = TestContext.Current.CancellationToken;

        var store = new PersistStore(Directory.CreateTempSubdirectory("ghs_mcp_store_").FullName);
        var options = new GhidraServerOptions
        {
            ArgFile = argFile,
            GhidraInstallDir = Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR"),
        };
        using var journal = new MarkupJournal(Directory.CreateTempSubdirectory("ghs_mcp_journal_").FullName);
        // Opens are by path here, so the sha->source resolver is never consulted; any dir suffices.
        await using var sessions = new SessionManager(2, options, store, new DirectoryProgramResolver(Path.GetTempPath()), journal);

        // First open imports+analyzes (blocking); it is cached in the store afterwards.
        var session = await sessions.OpenAsync(binary, writable: false, ct: ct);
        Assert.NotEmpty(session.ProgramId);
        Assert.Equal(64, session.Sha256.Length);

        // Opening the same binary again is idempotent — same session, no re-analysis.
        var again = await sessions.OpenAsync(binary, writable: false, ct: ct);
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

        // Analysis made functions of those imports, and they have no body here. A count holding them
        // disagreed with the list by exactly their number (D33).
        Assert.Contains(imports, i => i.IsFunction);
        var listed = (await session.Client.ListFunctionsAsync(ct: ct)).Count;
        Assert.Equal(listed, session.Functions);
        Assert.Equal(listed, session.Imported?.FunctionsAfterAnalysis);

        // This binary imports data too, which is no function: the tool's count is not the size of the list.
        Assert.Contains(imports, i => !i.IsFunction);
        var opened = await ProgramTools.OpenProgram(sessions, journal, binary, ct: ct);
        Assert.Equal(imports.Count(i => i.IsFunction), ToolReply.Field(opened, "external_functions"));

        // An import's call sites are reachable from the address the import reports for that purpose —
        // and NOT from its IAT slot, which is what a reader naturally tries first. Reported as a gap
        // ("no path from an import to its callers") when the wrong one of the two was fed to xrefs.
        var withRefs = imports.First(i => !string.IsNullOrEmpty(i.ExternalAddress));
        var viaExternal = await session.Client.GetReferencesToAsync(withRefs.ExternalAddress, ct);
        Assert.NotEmpty(viaExternal);
        if (!string.IsNullOrEmpty(withRefs.ResolvedAddress))
        {
            Assert.Empty(await session.Client.GetReferencesToAsync(withRefs.ResolvedAddress, ct));
        }

        // EXPORTS — the RPC round-trips a well-formed list (an .exe may export nothing; don't require any).
        var exports = await session.Client.ListExportsAsync(ct);
        Assert.All(exports, e => Assert.False(string.IsNullOrEmpty(e.Address)));

        // TYPE LAYOUT — a PE import table gives Ghidra IMAGE_* structures after analysis. Lenient:
        // assert the RPC either returns a composite layout or fails cleanly, never crashes the session.
        try
        {
            var layout = await session.Client.GetDataTypeAsync("IMAGE_DOS_HEADER", ct);
            // The word ListDataTypes uses, so a caller can filter a list and check a layout with one literal.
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
    public async Task An_overwritten_comment_is_recoverable_from_the_journal()
    {
        // The property that matters is not "the field is populated" but "a value that was overwritten
        // can be got back". The prior value was once never recorded, so nothing could give it back.
        var (ok, reason, argFile, binary) = Gate();
        Prerequisite.Require(ok, reason);
        var ct = TestContext.Current.CancellationToken;

        var root = Directory.CreateTempSubdirectory("ghs_journal_").FullName;
        var store = new PersistStore(Path.Combine(root, "store"));
        var journal = new MarkupJournal(Path.Combine(root, "markup"));
        var options = new GhidraServerOptions
        {
            ArgFile = argFile,
            GhidraInstallDir = Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR"),
        };
        await using var sessions = new SessionManager(2, options, store, new DirectoryProgramResolver(Path.GetTempPath()), journal);

        var session = await sessions.OpenAsync(binary, writable: true, ct: ct);
        var entry = (await session.Client.ListFunctionsAsync(ct: ct))[0].EntryPoint;

        const string First = "first reading of this routine";
        const string Second = "second reading, which replaces the first";
        await AnnotationTools.Comment(sessions, journal, session.ProgramId, entry, First, "Plate", ct);
        await AnnotationTools.Comment(sessions, journal, session.ProgramId, entry, Second, "Plate", ct);

        // The program itself now holds only the second: the first exists nowhere but the journal.
        var comments = await session.Client.GetCommentsAsync(entry, ct);
        Assert.Equal(Second, comments.Plate);

        var history = await journal.ReadAsync(session.Sha256, ct);
        var overwrite = Assert.Single(history, e => e.New == Second);
        Assert.Equal(First, overwrite.Old);
    }

    [Fact]
    public async Task Opening_a_program_that_was_marked_up_before_says_so()
    {
        // The consumer's own finding: they had never read markup_history, and resolved to make reading
        // it a habit. D13 says the opposite — a discipline the caller has to remember belongs in the
        // return shape. The program shows the names a previous session chose but nothing about their
        // being chosen, so the open is the only place that can raise it.
        var (ok, reason, argFile, binary) = Gate();
        Prerequisite.Require(ok, reason);
        var ct = TestContext.Current.CancellationToken;

        var root = Directory.CreateTempSubdirectory("ghs_prior_").FullName;
        var store = new PersistStore(Path.Combine(root, "store"));
        var journal = new MarkupJournal(Path.Combine(root, "markup"));
        var options = new GhidraServerOptions
        {
            ArgFile = argFile,
            GhidraInstallDir = Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR"),
        };
        await using var sessions = new SessionManager(2, options, store, new DirectoryProgramResolver(Path.GetTempPath()), journal);

        var first = await ProgramTools.OpenProgram(sessions, journal, binary, writable: true, ct: ct);
        Assert.Null(Field(first, "prior_markup"));

        var entry = (await sessions.OpenSessions()[0].Client.ListFunctionsAsync(ct: ct))[0].EntryPoint;
        await AnnotationTools.Comment(sessions, journal, (string)Field(first, "program_id")!, entry, "an earlier session's reading", "Plate", ct);
        await ProgramTools.CloseProgram(sessions, (string)Field(first, "program_id")!, force: true, ct: ct);

        var prior = Field(await ProgramTools.OpenProgram(sessions, journal, binary, ct: ct), "prior_markup");
        Assert.NotNull(prior);
        Assert.Equal(1, Field(prior, "edits"));
        // The reader has to be told where to go, not merely that something happened.
        Assert.Contains("markup_history", (string)Field(prior, "note")!, StringComparison.Ordinal);
    }

    // On the anonymous reply object, not its JSON: whether a null field is dropped on the wire is the
    // SDK serializer's business, and asserting on text would pin that instead of this tool's contract.
    private static object? Field(object value, string name) =>
        value.GetType().GetProperty(name)?.GetValue(value);

    [Fact]
    public async Task Rename_takes_an_address_in_the_form_every_other_tool_returns_it()
    {
        // The regression: rename decided address-versus-name on a "0x" prefix, and no tool here emits
        // one — list_functions returns "abcd0000", a space-qualified entry returns "ram:00401000".
        // Both went to the name lookup and came back "no symbol named ...", so the natural sequence of
        // reading an address from one tool and passing it to this one could not work at all.
        var (ok, reason, argFile, binary) = Gate();
        Prerequisite.Require(ok, reason);
        var ct = TestContext.Current.CancellationToken;

        var root = Directory.CreateTempSubdirectory("ghs_rename_").FullName;
        var store = new PersistStore(Path.Combine(root, "store"));
        var journal = new MarkupJournal(Path.Combine(root, "markup"));
        var options = new GhidraServerOptions
        {
            ArgFile = argFile,
            GhidraInstallDir = Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR"),
        };
        await using var sessions = new SessionManager(2, options, store, new DirectoryProgramResolver(Path.GetTempPath()), journal);

        var session = await sessions.OpenAsync(binary, writable: true, ct: ct);
        var entry = (await session.Client.ListFunctionsAsync(ct: ct))[0].EntryPoint;

        await AnnotationTools.Rename(sessions, journal, session.ProgramId, entry, "renamed_by_address", ct);
        Assert.Contains(
            await session.Client.GetSymbolsAtAsync(entry, ct),
            s => s.Name == "renamed_by_address");

        // And the journal records WHERE the edit landed, not the spelling that reached the tool — a
        // history keyed on a name cannot be replayed against the program.
        var history = await journal.ReadAsync(session.Sha256, ct);
        var renamed = Assert.Single(history, e => e.New == "renamed_by_address");
        Assert.Equal(AddressForm.Normalize(entry), renamed.Address);

        // A name still works, and resolves to the same symbol.
        await AnnotationTools.Rename(sessions, journal, session.ProgramId, "renamed_by_address", "renamed_by_name", ct);
        Assert.Contains(
            await session.Client.GetSymbolsAtAsync(entry, ct),
            s => s.Name == "renamed_by_name");
    }

    [Fact]
    public async Task Rename_refuses_a_name_several_symbols_have_and_lists_their_addresses()
    {
        var (ok, reason, argFile, binary) = Gate();
        Prerequisite.Require(ok, reason);
        var ct = TestContext.Current.CancellationToken;

        var root = Directory.CreateTempSubdirectory("ghs_rename_shared_").FullName;
        var journal = new MarkupJournal(Path.Combine(root, "markup"));
        var options = new GhidraServerOptions
        {
            ArgFile = argFile,
            GhidraInstallDir = Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR"),
        };
        await using var sessions = new SessionManager(2, options, new PersistStore(Path.Combine(root, "store")), new DirectoryProgramResolver(Path.GetTempPath()), journal);
        var session = await sessions.OpenAsync(binary, writable: true, ct: ct);
        var functions = await session.Client.ListFunctionsAsync(ct: ct);
        var (first, second) = (functions[0].EntryPoint, functions[1].EntryPoint);
        await AnnotationTools.Rename(sessions, journal, session.ProgramId, "0x" + first, "shared_name", ct);
        await AnnotationTools.Rename(sessions, journal, session.ProgramId, "0x" + second, "shared_name", ct);

        var refused = await Assert.ThrowsAsync<McpException>(
            () => AnnotationTools.Rename(sessions, journal, session.ProgramId, "shared_name", "either", ct));

        Assert.Contains(first, refused.Message, StringComparison.Ordinal);
        Assert.Contains(second, refused.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(await session.Client.ListSymbolsAsync(exactName: "either", ct: ct), _ => true);
    }

    [Fact]
    public async Task An_evicted_program_keeps_its_id_and_comes_back_by_itself()
    {
        // With more binaries than slots, an eviction that dropped the session would void every program_id a
        // caller had written down. The JVM goes, the handle stays, and the next call resumes from the store.
        var (ok, reason, argFile, binary) = Gate();
        var second = SleighBinary(Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR"));
        Prerequisite.Require(ok && second is not null, ok ? "Ghidra's sleigh binary was not found" : reason);
        var ct = TestContext.Current.CancellationToken;

        var store = new PersistStore(Directory.CreateTempSubdirectory("ghs_mcp_evict_").FullName);
        var options = new GhidraServerOptions
        {
            ArgFile = argFile,
            GhidraInstallDir = Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR"),
        };
        using var journal = new MarkupJournal(Directory.CreateTempSubdirectory("ghs_mcp_journal_").FullName);
        // One slot, two binaries: opening the second must push the first out.
        await using var sessions = new SessionManager(1, options, store, new DirectoryProgramResolver(Path.GetTempPath()), journal);

        var first = await sessions.OpenAsync(binary, writable: false, ct: ct);
        var firstId = first.ProgramId;
        Assert.True(first.IsResident);

        await sessions.OpenAsync(second!, writable: false, ct: ct);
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
        var reopened = await sessions.OpenAsync(binary, writable: false, ct: ct);
        Assert.Equal(firstId, reopened.ProgramId);
        AssertWithinBudget(sessions, 1);
    }

    [Fact]
    public async Task A_headerless_binary_opens_when_told_its_processor_and_says_so_when_not()
    {
        // Ghidra has no container to read a raw image's processor from, so without languageId reaching the
        // import, no headerless input opens at all.
        var (ok, reason, argFile, _) = Gate();
        Prerequisite.Require(ok, reason);
        var ct = TestContext.Current.CancellationToken;

        // A raw image with no header, built here: SH-2 big-endian instruction words, nothing more.
        var work = Directory.CreateTempSubdirectory("ghs_raw_").FullName;
        var raw = Path.Combine(work, "kernel.bin");
        var bytes = new byte[4096];
        for (var i = 0; i < bytes.Length; i += 2)
        {
            bytes[i] = 0x00;
            bytes[i + 1] = 0x09;   // SH-2 NOP
        }
        await File.WriteAllBytesAsync(raw, bytes, ct);

        var store = new PersistStore(Directory.CreateTempSubdirectory("ghs_raw_store_").FullName);
        var options = new GhidraServerOptions
        {
            ArgFile = argFile,
            GhidraInstallDir = Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR"),
        };
        using var journal = new MarkupJournal(Directory.CreateTempSubdirectory("ghs_mcp_journal_").FullName);
        await using var sessions = new SessionManager(2, options, store, new DirectoryProgramResolver(Path.GetTempPath()), journal);

        // The id has to be discoverable, or naming it is guesswork against a minutes-long import.
        var languages = await sessions.LanguagesAsync(ct);
        var superH = languages.Where(l => l.Processor.Contains("SuperH", StringComparison.OrdinalIgnoreCase)).ToList();
        Assert.NotEmpty(superH);
        var sh2 = Assert.Single(superH, l => l.Id == "SuperH:BE:32:SH-2");

        // Without it: refused, and the message has to name the way out rather than Ghidra's LoadException.
        var blind = await Assert.ThrowsAsync<ModelContextProtocol.McpException>(
            () => sessions.OpenAsync(raw, writable: false, null, ct));
        Assert.Contains("languageId", blind.Message, StringComparison.Ordinal);
        Assert.Contains("list_languages", blind.Message, StringComparison.Ordinal);

        // With processor AND placement: the image lands where it runs, and gets disassembled from
        // there. A correct language at the loader's base 0 leaves every internal pointer resolving to
        // nothing and auto-analysis with no entry point to follow — the reported "0 functions".
        const string Base = "0xABCD0000";
        var session = await sessions.OpenAsync(
            raw, writable: false, new PersistStore.ImportSpec(sh2.Id, Base, null), ct);
        Assert.Equal(sh2.Id, session.Import?.LanguageId);
        Assert.Equal(Base, session.Import?.BaseAddress);

        var block = Assert.Single(await session.Client.ListMemoryBlocksAsync(ct));
        Assert.Equal("abcd0000", block.Start);
        Assert.True(block.Execute, "a raw image's block must be executable or nothing looks for code in it");
        // Dense instruction words with an entry point produce functions; at base 0 with no entry, none.
        var functions = await session.Client.ListFunctionsAsync(ct: ct);
        Assert.NotEmpty(functions);

        // And the import says what it did. A bare count cannot be told from a project someone
        // analyzed last week; the pair separates the one function the placement itself made at the
        // entry point from whatever the analyzer went on to find.
        Assert.NotNull(session.Imported);
        Assert.True(session.Imported.Analyzed);
        Assert.Equal(1, session.Imported.FunctionsBeforeAnalysis);
        Assert.Equal(functions.Count, session.Imported.FunctionsAfterAnalysis);
        Assert.Equal(functions.Count, session.Functions);

        // Naming a different placement for an already-imported binary is refused: language, base and
        // entry are all baked in, and quietly answering with the original would let the caller believe
        // an import happened that did not.
        var wrongLanguage = await Assert.ThrowsAsync<ModelContextProtocol.McpException>(
            () => sessions.OpenAsync(raw, writable: false, new PersistStore.ImportSpec("ARM:LE:32:v7", Base, null), ct));
        Assert.Contains(sh2.Id, wrongLanguage.Message, StringComparison.Ordinal);

        var wrongBase = await Assert.ThrowsAsync<ModelContextProtocol.McpException>(
            () => sessions.OpenAsync(raw, writable: false, new PersistStore.ImportSpec(sh2.Id, "0x1000", null), ct));
        Assert.Contains("baseAddress", wrongBase.Message, StringComparison.Ordinal);

        // The same placement spelled differently is the same request, not a conflict.
        var again = await sessions.OpenAsync(
            raw, writable: false, new PersistStore.ImportSpec(sh2.Id, "abcd0000", null), ct);
        Assert.Equal(session.ProgramId, again.ProgramId);
        // A base is always in the default space, so naming that space changes nothing.
        var spaced = await sessions.OpenAsync(
            raw, writable: false, new PersistStore.ImportSpec(sh2.Id, "ram:abcd0000", null), ct);
        Assert.Equal(session.ProgramId, spaced.ProgramId);

        // A misspelled id fails on the spelling, before paying for an import.
        var fresh = Path.Combine(work, "other.bin");
        await File.WriteAllBytesAsync(fresh, [.. bytes, 0x00, 0x09], ct);
        var typo = await Assert.ThrowsAsync<ModelContextProtocol.McpException>(
            () => sessions.OpenAsync(fresh, writable: false, new PersistStore.ImportSpec("superh:be:32:sh2", null, null), ct));
        Assert.Contains("not a Ghidra language id", typo.Message, StringComparison.Ordinal);
    }

    // A caller told to name the processor of a container states one, and the import then reads it as raw bytes.
    [Fact]
    public async Task A_wrong_stated_entry_on_a_container_is_refused_without_the_headerless_advice()
    {
        var (ok, reason, argFile, binary) = Gate();
        Prerequisite.Require(ok, reason);
        var ct = TestContext.Current.CancellationToken;
        var store = new PersistStore(Directory.CreateTempSubdirectory("ghs_entry_store_").FullName);
        var options = new GhidraServerOptions
        {
            ArgFile = argFile,
            GhidraInstallDir = Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR"),
        };
        using var journal = new MarkupJournal(Directory.CreateTempSubdirectory("ghs_entry_journal_").FullName);
        await using var sessions = new SessionManager(1, options, store, new DirectoryProgramResolver(Path.GetTempPath()), journal);

        var refused = await Assert.ThrowsAsync<ModelContextProtocol.McpException>(
            () => sessions.OpenAsync(binary, writable: false, new PersistStore.ImportSpec(null, null, "0"), ct));

        Assert.Contains("entry_point", refused.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("languageId", refused.Message, StringComparison.Ordinal);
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

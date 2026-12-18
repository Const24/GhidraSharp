using System.Security.Cryptography;
using System.Text;
using Const24.GhidraSharp.Mcp.Markup;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Mcp.Session;

public sealed partial class SessionManager
{
    private async Task<(GhidraServer Server, string ProgramName, ProgramInfo Opened, ImportOutcome? Imported, string SourcePath)> OpenOrCreateAsync(
        string key, string sourcePath, bool writable, PersistStore.ImportSpec spec, CancellationToken ct)
    {
        // Before trusting the cache: clear a lock whose owner is gone and clear away an entry a
        // killed import left half-written, so a previous crash can't make this open fail forever.
        PersistStore.QuarantinedEntry? quarantined;
        try
        {
            quarantined = store.Heal(key);
        }
        catch (PersistStore.PartlySetAsideException partly)
        {
            await journal.AppendQuarantineAsync(key, partly.Entry.Path, partly.Entry.Reason).ConfigureAwait(false);
            throw;
        }
        if (quarantined is not null)
        {
            await journal.AppendQuarantineAsync(key, quarantined.Path, quarantined.Reason).ConfigureAwait(false);
        }

        var server = await StartServerAsync(ct).ConfigureAwait(false);
        var importUnfinished = false;
        try
        {
            ImportOutcome? imported = null;
            if (!store.IsAnalyzed(key))
            {
                if (string.IsNullOrEmpty(sourcePath))
                {
                    // A sha with no path, and a placement the store has no import of: the binary it kept (D168).
                    sourcePath = store.KeptBinary(PersistStore.Sha256OfKey(key), out var keptDamaged) ?? throw NoBinaryFor(key, keptDamaged);
                }
                // A store wiped by hand leaves its placement on the journal's import line and nowhere else.
                var placementFromJournal = false;
                string? seedsLastTime = null;
                if (spec.IsEmpty && ImportLines.LastPlacement(await journal.ReadAsync(key, ct).ConfigureAwait(false)) is { } placement)
                {
                    RequireSeedFileUnchanged(placement);
                    spec = placement.ToSpec();
                    placementFromJournal = true;
                    seedsLastTime = placement.Seeds;
                }
                var defaultSeeds = journal.SeedFilePathFor(key);
                var seedPath = spec.SeedFile ?? (File.Exists(defaultSeeds) ? defaultSeeds : null);
                var seeds = seedPath is null ? null : SeedList.Read(seedPath);
                spec = spec with { SeedsSha256 = seeds?.Sha256 };
                var language = spec.LanguageId?.Trim() ?? "";
                if (language.Length > 0)
                {
                    // Checked here, against the server that is about to do the import, so a misspelled
                    // id fails here, with the spelling in hand, rather than inside the loader.
                    await RequireKnownLanguageAsync(server.Client, language, ct).ConfigureAwait(false);
                }
                importUnfinished = true;
                var created = await ImportAsync(server, sourcePath, store.DirectoryFor(key), spec, seeds, ct)
                    .ConfigureAwait(false);
                var functions = await server.Client.ListFunctionsAsync(false, ct).ConfigureAwait(false);
                var importedBy = PersistStore.ImportProvenance.OfThisProcess(client?.Invoke());
                imported = new ImportOutcome(
                    created.Analyzed,
                    created.FunctionsBeforeAnalysis,
                    created.FunctionCount,
                    created.Name,
                    created.LanguageId,
                    created.CompilerSpec,
                    created.ImageBase,
                    spec.EntryPoint,
                    server.Info.GhidraVersion,
                    created.Entry)
                {
                    Instructions = created.InstructionCount,
                    FunctionEntries = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(
                        string.Join('\n', functions.Select(f => f.EntryPoint).Order(StringComparer.Ordinal))))),
                    Report = placementFromJournal && seedsLastTime != seeds?.Sha256
                        ? WithSeedsWarning(created.ImportReport, seedsLastTime, seeds?.Sha256)
                        : created.ImportReport,
                    Stated = spec,
                    PlacementFromJournal = placementFromJournal,
                    ImportedAt = importedBy.At,
                };
                // Before the marker, which is what makes the project count: later opens are cached and
                // write nothing, so a project with no line would read as if old edits could be in it. A
                // kill in between leaves a spare line, beside the re-import Heal then forces.
                await journal.AppendImportAsync(key, imported).ConfigureAwait(false);
                store.FinishImport(
                    key,
                    created.Name,
                    spec with { CompilerSpec = created.CompilerSpec },
                    server.Info.ServerVersion,
                    new PersistStore.ImportedPlacement(created.LanguageId, created.ImageBase, created.Entry?.Address),
                    importedBy);
                importUnfinished = false;
            }

            var marked = store.ReadProgramName(key);
            ProgramInfo opened;
            try
            {
                opened = marked is null
                    ? await OpenProjectBySha256Async(server, PersistStore.Sha256OfKey(key), store.GprPathFor(key), writable, ct, store.DirectoryFor(key)).ConfigureAwait(false)
                    : await OpenProjectAsync(server, marked, store.GprPathFor(key), writable, ct, store.DirectoryFor(key)).ConfigureAwait(false);
            }
            catch (GhidraException ex) when (imported is null && CouldBeTheCachedProject(ex))
            {
                throw CachedOpenFailed(key, ex);
            }
            var name = marked ?? NameInProject(opened);
            if (marked is null)
            {
                // Once this server holds the project, as nothing goes into an entry another process holds. It is written
                // back for a server that reads only the marker (D114).
                store.SaveProgramName(key, name);
            }
            await RecordOpenAsync(key, writable).ConfigureAwait(false);
            // The binary beside its imports, so a later placement of this sha needs no path (D168).
            if (imported is not null && store.KeepBinary(PersistStore.Sha256OfKey(key), sourcePath) is { } notKept)
            {
                imported = imported with
                {
                    Report = WithWarning(
                        imported.Report,
                        $"The store could not keep a copy of the binary ({notKept}), so another placement of this sha needs its path again."),
                };
            }
            return (server, name, opened, imported, sourcePath);
        }
        catch
        {
            await SafeDisposeAsync(server).ConfigureAwait(false);
            // After the JVM, which holds the project. Left there, the next open could not tell it from a project whose marker went (D81).
            if (importUnfinished)
            {
                store.DiscardUnfinishedImport(key);
            }
            throw;
        }
    }

    // A server that died, or one older than this client, fails every open alike too, and moving the folder out would
    // cost a re-import and cure neither (B34).
    internal static bool CouldBeTheCachedProject(GhidraException failure) =>
        failure is not (GhidraServerDiedException or GhidraServerTooOldException);

    // Heal moves a project aside only when its structure is broken. One whose structure is whole and whose
    // database Ghidra cannot read stays, so every open fails alike, and Ghidra's words name neither the folder nor the way out.
    private McpException CachedOpenFailed(string key, GhidraException ex) =>
        new($"{ex.Message.TrimEnd('.')}. This binary's project is cached in {store.DirectoryFor(key)}: unless another " +
            "process has it open, every open fails this way until that folder leaves the store. Move it out rather " +
            "than delete it, since it may hold saved markup: the next open imports the binary again, and " +
            "replay_markup puts the journal's edits back.",
            ex);

    // The form the name marker takes: the bare name at the project's root, and the path, which no bare name reaches, in a folder.
    private static string NameInProject(ProgramInfo opened) =>
        opened.PathInProject is { } path && path != "/" + opened.Name ? path : opened.Name;

    // The import is where a headerless binary fails, and Ghidra's own words for it —
    // "LoadException: No load spec found" — name neither the cause nor the cure.
    private static async Task<ProgramInfo> ImportAsync(
        GhidraServer server, string sourcePath, string projectDir, PersistStore.ImportSpec spec, SeedList? seeds, CancellationToken ct)
    {
        var languageId = spec.LanguageId?.Trim() ?? "";
        try
        {
            return await server.Client
                .CreateProjectAsync(
                    sourcePath,
                    projectDir,
                    PersistStore.ProjectName,
                    languageId,
                    baseAddress: spec.BaseAddress ?? "",
                    entryPoint: spec.EntryPoint ?? "",
                    plan: new ImportPlan
                    {
                        MemoryPlan = spec.MemoryPlan?.Select(entry => entry.ToRange()).ToList() ?? [],
                        AnalyzerOptions = spec.AnalyzerOptions ?? new Dictionary<string, bool>(),
                        CodeSeeds = seeds?.Code ?? [],
                        FunctionSeeds = seeds?.Functions ?? [],
                        PointerTables = seeds?.Pointers ?? [],
                        Context = ContextEntry.ToValues(spec.Context),
                    },
                    ct: ct)
                .ConfigureAwait(false);
        }
        catch (GhidraException ex) when (ex is not GhidraServerDiedException)
        {
            // Past that point a loader has read the container, and naming a processor would make it raw bytes.
            var noLoaderReadIt = ex.Message.Contains("No load spec found", StringComparison.Ordinal);
            throw new McpException(
                languageId.Length == 0 && noLoaderReadIt
                    ? $"could not import {Path.GetFileName(sourcePath)}: {ex.Message}. If it is headerless — a raw " +
                      "image, a decrypted payload, a memory dump — Ghidra has no container to read the processor " +
                      "from and needs it named: pass languageId (list_languages finds the spelling, e.g. " +
                      "list_languages('superh') -> SuperH:BE:32:SH-2)."
                    : $"could not import {Path.GetFileName(sourcePath)} as '{languageId}': {ex.Message}",
                ex);
        }
    }

    // Ghidra has ~600 language ids and they are spelled exactly: "SuperH:BE:32:SH-2", not "sh2".
    private static async Task RequireKnownLanguageAsync(GhidraClient client, string languageId, CancellationToken ct)
    {
        var candidates = await client.ListLanguagesAsync(languageId, ct).ConfigureAwait(false);
        if (candidates.Any(l => string.Equals(l.Id, languageId, StringComparison.OrdinalIgnoreCase)))
        {
            return;
        }
        var near = candidates.Take(5).Select(l => l.Id).ToList();
        throw new McpException(
            $"'{languageId}' is not a Ghidra language id. " +
            (near.Count > 0
                ? $"Close matches: {string.Join(", ", near)}."
                : "Use list_languages with a processor name (e.g. 'superh') to find the right spelling."));
    }

    // Which program of this binary an open stating `wanted` is about (D123). The placement is chosen once, at import, and
    // baked into the project, so a caller naming another one for a cached binary asks for another program: answered with
    // the first, it would go on believing it had what it named, since everything afterwards succeeds. What a caller leaves
    // unstated is "don't care", so the first import answers every open it agrees with, as it always has, and an agent
    // replaying its own recorded call after a restart reaches the program it had. A placement the first import does not
    // agree with is another import beside it, found again by the same rule, and made when none agrees.
    private string KeyFor(string sha, PersistStore.ImportSpec wanted)
    {
        if (wanted.IsEmpty)
        {
            return sha;
        }
        // Only a file the caller named: the default one grows as a caller learns, and must not move an old store's opens.
        var seeds = new Lazy<string?>(() => wanted.SeedFile is null ? null : SeedList.Read(wanted.SeedFile).Sha256);
        // Keyed on the import's markers, not on the .gpr: a FAILED import leaves the project behind, so the .gpr exists
        // and IsAnalyzed says yes until Heal runs under the import lock. Counting that as taken would put the corrected
        // import of a headerless binary beside its first blind attempt, under an id the caller never sees again.
        var firstTaken = store.IsImportFinished(sha);
        if (firstTaken && Disagreement(sha, wanted, seeds.Value) is null)
        {
            return sha;
        }
        var agreeing = store.OtherImportKeys(sha)
            .Where(key => store.IsImportFinished(key) && Disagreement(key, wanted, seeds.Value) is null)
            .ToList();
        if (agreeing.Count == 1)
        {
            return agreeing[0];
        }
        var own = new Lazy<string>(() => PersistStore.KeyFor(sha, PersistStore.ImportTagFor(wanted, seeds.Value)));
        if (agreeing.Count > 1)
        {
            // The one made with exactly this, of several that leave something unstated.
            return agreeing.Contains(own.Value)
                ? own.Value
                : throw new McpException(
                    $"{agreeing.Count} imports of {Short(sha)} agree with what this open states: " +
                    string.Join("; ", agreeing.Select(key => $"{ProgramSession.IdFor(key)} ({Placement(PlacedAs(key))})")) +
                    ". State what tells the one you mean apart; list_store lists how each was placed.");
        }
        // A store wiped by hand keeps an import after the first only in its journal (D86), and the placement stated again reaches that
        // import's id and edits rather than the first import's.
        return firstTaken || File.Exists(journal.PathFor(own.Value)) ? own.Value : sha;
    }

    // KeyFor chose this key for what the caller stated, so a disagreement here is two placements whose tags are the same,
    // or a record edited by hand. Either way the program is not the one the caller named, and answering with it would be a lie.
    private void RefuseImportChange(string key, PersistStore.ImportSpec wanted)
    {
        if (wanted.IsEmpty || !store.IsImportFinished(key))
        {
            return;
        }
        var differs = Disagreement(key, wanted, wanted.SeedFile is null ? null : SeedList.Read(wanted.SeedFile).Sha256);
        if (differs is null)
        {
            return;
        }
        throw new McpException(
            $"{ProgramSession.IdFor(key)} is already imported {differs}, and it is where this placement's import goes, as the " +
            $"two placements' tags are the same. The processor, the base address, the entry point, the memory plan, the " +
            $"analyzer options, the seeds and the context are all fixed by the import, so reopening cannot change any of them. Whether the " +
            $"program in {store.DirectoryFor(key)} may leave the store is for whoever owns it to decide: it may hold saved markup.");
    }

    // The first field the caller stated that the import at key was not placed with, or null when it agrees with them all.
    private string? Disagreement(string key, PersistStore.ImportSpec wanted, string? wantedSeeds)
    {
        var imported = PlacedAs(key);
        return Conflict("languageId", wanted.LanguageId, imported.LanguageId, "left to its container", SameLiteral)
            ?? Conflict("baseAddress", wanted.BaseAddress, imported.BaseAddress, "left where the loader put it", SameBase)
            ?? Conflict("entryPoint", wanted.EntryPoint, imported.EntryPoint, "taken from the image base", SameAddress)
            ?? Conflict("memoryPlan", MemoryPlanEntry.Canonical(wanted.MemoryPlan), MemoryPlanEntry.Canonical(imported.MemoryPlan), "absent", SameLiteral)
            ?? Conflict("analyzerOptions", MemoryPlanEntry.CanonicalAnalyzers(wanted.AnalyzerOptions), MemoryPlanEntry.CanonicalAnalyzers(imported.AnalyzerOptions), "absent", SameLiteral)
            ?? Conflict("seedFile", wantedSeeds, imported.SeedsSha256, "absent", SameLiteral)
            ?? Conflict("context", ContextEntry.Canonical(wanted.Context), ContextEntry.Canonical(imported.Context), "absent", SameCase);
    }

    // Where the import at key stands: as its caller stated, and where it left the language, base or entry to the container
    // or the loader, what the import came to. That is what list_store shows, and an agent that states it back asks for this
    // program, not for a copy of it beside it (D125). An import from before D124 recorded only what was stated.
    private PersistStore.ImportSpec PlacedAs(string key)
    {
        var stated = store.ReadImport(key);
        return store.ReadImportedAs(key) is not { } came
            ? stated
            : stated with
            {
                LanguageId = stated.LanguageId ?? came.LanguageId,
                BaseAddress = stated.BaseAddress ?? came.ImageBase,
                EntryPoint = stated.EntryPoint ?? came.EntryPoint,
            };
    }

    // How an import was placed, in the names open_program takes, for a caller choosing between imports.
    private static string Placement(PersistStore.ImportSpec imported)
    {
        var fields = new (string Name, string? Value)[]
        {
            ("languageId", imported.LanguageId),
            ("baseAddress", imported.BaseAddress),
            ("entryPoint", imported.EntryPoint),
            ("memoryPlan", MemoryPlanEntry.Canonical(imported.MemoryPlan)),
            ("analyzerOptions", MemoryPlanEntry.CanonicalAnalyzers(imported.AnalyzerOptions)),
            ("seeds", imported.SeedsSha256),
            ("context", ContextEntry.Canonical(imported.Context)),
        };
        return string.Join(", ", fields.Where(f => f.Value is not null).Select(f => $"{f.Name} '{f.Value}'"));
    }

    // A value the caller did not supply is "don't care", not a conflict.
    private static string? Conflict(string name, string? wanted, string? imported, string whenAbsent, Func<string?, string, bool> same) =>
        string.IsNullOrWhiteSpace(wanted) || same(imported, wanted)
            ? null
            : $"with {name} {(imported is null ? whenAbsent : $"'{imported}'")}, not '{wanted.Trim()}'";

    // A language id is a literal and compares as one. Trimmed, as the import and the tag trim it: untrimmed, a padded id
    // named an import whose own record then disagreed with it, and every open of it was refused.
    private static bool SameLiteral(string? imported, string wanted) =>
        string.Equals(imported?.Trim(), wanted.Trim(), StringComparison.OrdinalIgnoreCase);

    // A context names its fields in the language's own case, which the import takes and no other, so a field in another
    // case is another request: matched without case, it was answered with the import of the field it is not.
    private static bool SameCase(string? imported, string wanted) =>
        string.Equals(imported?.Trim(), wanted.Trim(), StringComparison.Ordinal);

    // Addresses compare by the number they denote, so "0xABCD0000" and "abcd0000" are the same request. An entry
    // can be in any space, and only the program knows which one a bare address means, so the spaces compare too.
    private static bool SameAddress(string? imported, string wanted) =>
        string.Equals(AddressForm.Normalize(imported), AddressForm.Normalize(wanted), StringComparison.Ordinal);

    // Ghidra refuses an image base outside the default space, so the space of a base that imported is the one a
    // bare base means, and "ram:1000" asks for what "1000" did. Two spaces that differ name two places, and one of
    // them is not the default.
    private static bool SameBase(string? imported, string wanted)
    {
        var (before, now) = (AddressForm.Normalize(imported), AddressForm.Normalize(wanted)!);
        if (before is null || before.Contains(':', StringComparison.Ordinal) == now.Contains(':', StringComparison.Ordinal))
        {
            return string.Equals(before, now, StringComparison.Ordinal);
        }
        return string.Equals(before[(before.LastIndexOf(':') + 1)..], now[(now.LastIndexOf(':') + 1)..], StringComparison.Ordinal);
    }

    // Nobody stated anything at this open, so nobody asked for another program: without the file its journal names,
    // what got built would not be the program the journal's edits were made on, and every call after it would succeed.
    private static void RequireSeedFileUnchanged(ImportPlacement placement)
    {
        if (placement.SeedFile is not { } path)
        {
            return;
        }
        var now = File.Exists(path) ? SeedList.Read(path).Sha256 : null;
        if (now != placement.Seeds)
        {
            throw new McpException(
                $"the last import of this program applied seedFile '{path}' (sha256 {placement.Seeds}), and that file " +
                (now is null ? "is gone" : "now holds something else") +
                ". Put it back to rebuild the same program, or state the placement with whatever seedFile it should have now.");
        }
    }

    // The default file may change between imports, as adding to it is how a later one gets better. The open still has to
    // say so, as it can leave out functions the journal's edits were made on and otherwise reads as a faithful rebuild.
    private static ImportReport WithSeedsWarning(ImportReport? report, string? before, string? now) =>
        WithWarning(
            report,
            $"The last import applied seeds {before ?? "none"} and this one applied {now ?? "none"}, so this program can differ from the one the journal's edits were made on. replay_markup's baseline compares the two.");

    private static ImportReport WithWarning(ImportReport? report, string warning) =>
        (report ?? new ImportReport { Warnings = [], Analyzers = [], Seeds = [] }) with { Warnings = [.. report?.Warnings ?? [], warning] };

    /// <summary>
    /// What another import was placed with, named by its program_id: a program open here, a copy of one, or an entry of
    /// the store that this process never opened (D171). Only what that import's caller stated: a container's own
    /// placement is nothing a second image could take.
    /// </summary>
    /// <param name="programId">The program whose import is asked about.</param>
    /// <returns>
    /// The store key of that import, whose sha says whether it is of the same binary, its placement, and the language it
    /// was made in, stated or its container's, which is the language its context is of (<c>null</c> where not recorded).
    /// </returns>
    /// <exception cref="McpException">The id names nothing here, or its import stated no language, base, memory plan or context.</exception>
    public (string Key, PersistStore.ImportSpec Placement, string? Language) PlacementOf(string programId)
    {
        var key = OpenSessions().FirstOrDefault(s => s.ProgramId == programId)?.StoreKey
            ?? store.FinishedKeys().FirstOrDefault(k => ProgramSession.IdFor(k) == programId)
            ?? throw new McpException(
                $"placementFrom names {programId}, which is no program open here and no entry of the store: list_programs " +
                "and list_store give the ids there are");
        var placement = store.ReadImport(key);
        return placement is { LanguageId: null, BaseAddress: null, MemoryPlan: null or { Count: 0 }, Context: null or { Count: 0 } }
            ? throw new McpException(
                $"placementFrom names {programId}, whose import stated no languageId, baseAddress, memoryPlan or context: the " +
                "loader placed it by what its file says, as it does a container, so there is nothing to take. State this " +
                "image's own placement.")
            : (key, placement, placement.LanguageId ?? store.ReadImportedAs(key)?.LanguageId);
    }

    // An import needs the binary, and a sha alone names it only where something holds the bytes: the resolver's tree, or
    // the copy the store keeps. The refusal used to say the sha "is not cached" for a sha list_store listed, the
    // missing thing being the placement stated, and read the same for a sha the store never saw.
    private McpException NoBinaryFor(string key, string? keptDamaged)
    {
        var sha = PersistStore.Sha256OfKey(key);
        var imports = new[] { sha }.Concat(store.OtherImportKeys(sha)).Where(k => store.IsAnalyzed(k) && store.IsImportFinished(k)).ToList();
        var damaged = keptDamaged is null ? "" : $" The copy the store kept, {keptDamaged}, could not be read as the bytes of that sha and was not used.";
        var cure = "Pass the binary's path to open_program once, or start the server with --source-dir.";
        if (imports.Count == 0)
        {
            return new McpException(
                $"{Short(sha)} is not in the store, and a sha alone opens only what the store holds: no import of it is there, " +
                $"and no binary to import.{damaged} {cure}");
        }
        return new McpException(
            $"the store holds {imports.Count} import{(imports.Count == 1 ? "" : "s")} of {Short(sha)} " +
            $"({string.Join(", ", imports.Select(ProgramSession.IdFor))}) and none placed as this open states, so this is a new " +
            "import, which reads the binary again, and the store holds no copy of it: it keeps one at an " +
            "import, and at an open by path once that open has its program, so these imports were made before it kept " +
            "binaries, or its copy went." +
            $"{damaged} {cure} list_store shows each import's placement " +
            "and, under binary_kept, whether the binary is there.");
    }
}

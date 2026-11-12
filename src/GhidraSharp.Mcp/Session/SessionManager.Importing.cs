using System.Security.Cryptography;
using System.Text;
using Const24.GhidraSharp.Mcp.Markup;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Mcp.Session;

public sealed partial class SessionManager
{
    private async Task<(GhidraServer Server, string ProgramName, ProgramInfo Opened, ImportOutcome? Imported)> OpenOrCreateAsync(
        string sha, string sourcePath, bool writable, PersistStore.ImportSpec spec, CancellationToken ct)
    {
        // Before trusting the cache: clear a lock whose owner is gone and clear away an entry a
        // killed import left half-written, so a previous crash can't make this open fail forever.
        PersistStore.QuarantinedEntry? quarantined;
        try
        {
            quarantined = store.Heal(sha);
        }
        catch (PersistStore.PartlySetAsideException partly)
        {
            await journal.AppendQuarantineAsync(sha, partly.Entry.Path, partly.Entry.Reason).ConfigureAwait(false);
            throw;
        }
        if (quarantined is not null)
        {
            await journal.AppendQuarantineAsync(sha, quarantined.Path, quarantined.Reason).ConfigureAwait(false);
        }

        var server = await StartServerAsync(ct).ConfigureAwait(false);
        var importUnfinished = false;
        try
        {
            ImportOutcome? imported = null;
            if (!store.IsAnalyzed(sha))
            {
                if (string.IsNullOrEmpty(sourcePath))
                {
                    throw new McpException(
                        $"{Short(sha)} is not cached and its source binary could not be located; open_program with a path");
                }
                // A store wiped by hand leaves its placement on the journal's import line and nowhere else.
                var placementFromJournal = false;
                string? seedsLastTime = null;
                if (spec.IsEmpty && ImportLines.LastPlacement(await journal.ReadAsync(sha, ct).ConfigureAwait(false)) is { } placement)
                {
                    RequireSeedFileUnchanged(placement);
                    spec = placement.ToSpec();
                    placementFromJournal = true;
                    seedsLastTime = placement.Seeds;
                }
                var defaultSeeds = journal.SeedFilePathFor(sha);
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
                var created = await ImportAsync(server, sourcePath, store.DirectoryFor(sha), spec, seeds, ct)
                    .ConfigureAwait(false);
                var functions = await server.Client.ListFunctionsAsync(false, ct).ConfigureAwait(false);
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
                };
                // Before the marker, which is what makes the project count: later opens are cached and
                // write nothing, so a project with no line would read as if old edits could be in it. A
                // kill in between leaves a spare line, beside the re-import Heal then forces.
                await journal.AppendImportAsync(sha, imported).ConfigureAwait(false);
                store.SaveProgramName(sha, created.Name);
                store.SaveImport(sha, spec with { CompilerSpec = created.CompilerSpec }, server.Info.ServerVersion);
                importUnfinished = false;
            }

            var name = store.ReadProgramName(sha) ?? await NameFromProjectAsync(server.Client, sha, ct).ConfigureAwait(false);
            ProgramInfo opened;
            try
            {
                opened = await OpenProjectAsync(server, name, store.GprPathFor(sha), writable, ct).ConfigureAwait(false);
            }
            catch (GhidraException ex) when (imported is null && ex is not GhidraServerDiedException)
            {
                throw CachedOpenFailed(sha, ex);
            }
            await RecordOpenAsync(sha, writable).ConfigureAwait(false);
            return (server, name, opened, imported);
        }
        catch
        {
            await SafeDisposeAsync(server).ConfigureAwait(false);
            // After the JVM, which holds the project. Left there, the next open could not tell it from a project whose marker went (D81).
            if (importUnfinished)
            {
                store.DiscardUnfinishedImport(sha);
            }
            throw;
        }
    }

    // Heal moves a project aside only when its structure is broken. One whose structure is whole and whose
    // database Ghidra cannot read stays, so every open fails alike, and Ghidra's words name neither the folder nor the way out.
    private McpException CachedOpenFailed(string sha, GhidraException ex) =>
        new($"{ex.Message.TrimEnd('.')}. This binary's project is cached in {store.DirectoryFor(sha)}: unless another " +
            "process has it open, every open fails this way until that folder leaves the store. Move it out rather " +
            "than delete it, since it may hold saved markup: the next open imports the binary again, and " +
            "replay_markup puts the journal's edits back.",
            ex);

    // The name marker is a copy of what the project holds, so with it gone the project says: the program imported
    // from this binary is the one whose hash is its sha. It is written back for a server that reads only the marker
    // (decision pending: an import counts as finished by either marker, and the program's name comes from its project).
    private async Task<string> NameFromProjectAsync(GhidraClient client, string sha, CancellationToken ct)
    {
        var name = await NameInProjectAsync(client, store.GprPathFor(sha), sha, ct).ConfigureAwait(false);
        store.SaveProgramName(sha, name);
        return name;
    }

    // A snapshot asks its copy, which holds what the cached project does, and writes no marker into an entry it does not hold.
    private static async Task<string> NameInProjectAsync(GhidraClient client, string gprPath, string sha, CancellationToken ct)
    {
        var programs = await client.ListProjectProgramsAsync(gprPath, ct).ConfigureAwait(false);
        var imported = programs.Where(p => string.Equals(p.Sha256, sha, StringComparison.OrdinalIgnoreCase)).ToList();
        var chosen = (imported.Count == 1 ? imported[0] : programs.Count == 1 ? programs[0] : null)
            ?? throw new McpException(
                $"cached project for {Short(sha)} has no program-name marker, and nothing tells which of its " +
                $"{programs.Count} programs was imported from this binary");
        return chosen.Path == "/" + chosen.Name ? chosen.Name : chosen.Path;
    }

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

    // The language is chosen once, at import, and baked into the project. A caller who names a
    // different one for a cached binary is asking for something that will not happen — and would go on
    // believing it had, since everything afterwards succeeds. Naming the SAME id is the ordinary case
    // (an agent replaying its own recorded call after a restart) and passes silently.
    private void RefuseImportChange(string sha, PersistStore.ImportSpec wanted)
    {
        // Keyed on the import's markers, not on the .gpr: a FAILED import leaves the project
        // behind, so the .gpr exists and IsAnalyzed says yes until Heal runs under the import lock.
        // Refusing on that would mean the first blind attempt at a headerless binary permanently
        // blocked the corrected one — which is exactly the sequence a caller walks.
        if (wanted.IsEmpty || !store.IsImportFinished(sha))
        {
            return;
        }
        var imported = store.ReadImport(sha);
        var differs =
            Conflict("languageId", wanted.LanguageId, imported.LanguageId, "left to its container", SameLiteral)
            ?? Conflict("baseAddress", wanted.BaseAddress, imported.BaseAddress, "left where the loader put it", SameBase)
            ?? Conflict("entryPoint", wanted.EntryPoint, imported.EntryPoint, "taken from the image base", SameAddress)
            ?? Conflict("memoryPlan", MemoryPlanEntry.Canonical(wanted.MemoryPlan), MemoryPlanEntry.Canonical(imported.MemoryPlan), "absent", SameLiteral)
            ?? Conflict("analyzerOptions", MemoryPlanEntry.CanonicalAnalyzers(wanted.AnalyzerOptions), MemoryPlanEntry.CanonicalAnalyzers(imported.AnalyzerOptions), "absent", SameLiteral)
            // Only a file the caller named: the default one grows as a caller learns, and must not lock an old store.
            ?? Conflict("seedFile", wanted.SeedFile is null ? null : SeedList.Read(wanted.SeedFile).Sha256, imported.SeedsSha256, "absent", SameLiteral);
        if (differs is null)
        {
            return;
        }
        throw new McpException(
            $"{Short(sha)} is already imported {differs}. The processor, the base address, the entry point, the memory " +
            "plan, the analyzer options and the seeds are all fixed by the import — analysis follows from them, so " +
            "reopening cannot change any of them. Drop the " +
            "argument to open what is cached. Another placement is another project, and whether this one may go is for " +
            "whoever owns this store to decide: it may hold saved markup.");
    }

    // A value the caller did not supply is "don't care", not a conflict.
    private static string? Conflict(string name, string? wanted, string? imported, string whenAbsent, Func<string?, string, bool> same) =>
        string.IsNullOrWhiteSpace(wanted) || same(imported, wanted)
            ? null
            : $"with {name} {(imported is null ? whenAbsent : $"'{imported}'")}, not '{wanted.Trim()}'";

    // A language id is a literal and compares as one.
    private static bool SameLiteral(string? imported, string wanted) =>
        string.Equals(imported, wanted, StringComparison.OrdinalIgnoreCase);

    // Addresses compare by the number they denote, so "0xFFFF3000" and "ffff3000" are the same request. An entry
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
        (report ?? new ImportReport { Warnings = [], Analyzers = [], Seeds = [] }) with
        {
            Warnings =
            [
                .. report?.Warnings ?? [],
                $"The last import applied seeds {before ?? "none"} and this one applied {now ?? "none"}, so this program can differ from the one the journal's edits were made on. replay_markup's baseline compares the two.",
            ],
        };
}

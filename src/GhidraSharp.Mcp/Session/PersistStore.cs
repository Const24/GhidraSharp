using System.Security.Cryptography;

namespace Const24.GhidraSharp.Mcp.Session;

/// <summary>
/// The MCP server's <see cref="AnalysisStore"/>: the store's layout, locks and repair are the library's, and what this adds
/// is the placement a caller states for an import (D123), which names the import's folder and is checked on every reopen.
/// </summary>
public sealed partial class PersistStore(string baseDir) : AnalysisStore(baseDir)
{
    /// <summary>
    /// The tag of an import placed as <paramref name="stated"/> says: eight hex digits of the hash of what was stated, in
    /// the one spelling each field compares in, so two spellings of one placement name one import.
    /// </summary>
    /// <param name="stated">The placement a caller stated.</param>
    /// <param name="statedSeeds">The sha256 of the seed file the caller named, or <c>null</c> if it named none.</param>
    public static string ImportTagFor(ImportSpec stated, string? statedSeeds)
    {
        ArgumentNullException.ThrowIfNull(stated);
        var baseAddress = AddressForm.Normalize(stated.BaseAddress);
        var fields = new (string Name, string? Value)[]
        {
            ("language", stated.LanguageId?.Trim().ToLowerInvariant()),
            // A base is always in the default space, so "ram:1000" states what "1000" does.
            ("base", baseAddress?[(baseAddress.LastIndexOf(':') + 1)..]),
            ("entry", AddressForm.Normalize(stated.EntryPoint)),
            ("memory_plan", MemoryPlanEntry.Canonical(stated.MemoryPlan)),
            ("analyzers", MemoryPlanEntry.CanonicalAnalyzers(stated.AnalyzerOptions)),
            ("seeds", statedSeeds),
            // Absent when none is stated, as every field is, so an import made before the field existed keeps its tag.
            ("context", ContextEntry.Canonical(stated.Context)),
        };
        var text = string.Join('\n', fields.Where(f => !string.IsNullOrEmpty(f.Value)).Select(f => $"{f.Name}={f.Value}"));
        return Convert.ToHexStringLower(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(text)))[..ImportTagLength];
    }

    private const int ImportTagLength = 8;

    // Its name is no two-letter fan-out folder, so Entries never takes it for one.
    internal string SnapshotsDirectory => Path.Combine(BaseDirectory, ProjectSnapshot.FolderName);

    /// <summary>
    /// How a headerless binary was placed at import: the processor, where it runs, and where its code
    /// starts. All three are fixed by the import and cannot be changed by reopening, so this record is
    /// the only surviving answer to "what was this disassembled as, and where" — and what lets a later
    /// open naming something *different* be refused instead of silently ignored. Every field is null
    /// for a binary whose container stated its own.
    /// </summary>
    public sealed record ImportSpec(string? LanguageId, string? BaseAddress, string? EntryPoint, string? CompilerSpec = null)
    {
        /// <summary>The ranges a raw image was told about, or <c>null</c>.</summary>
        public IReadOnlyList<MemoryPlanEntry>? MemoryPlan { get; init; }

        /// <summary>Analyzers turned on or off for this import, or <c>null</c>.</summary>
        public IReadOnlyDictionary<string, bool>? AnalyzerOptions { get; init; }

        /// <summary>Values the context register's fields were given before anything was decoded, or <c>null</c>.</summary>
        public IReadOnlyList<ContextEntry>? Context { get; init; }

        /// <summary>A seed file the caller named. A request and a journal's import line say this: the store keeps its digest.</summary>
        public string? SeedFile { get; init; }

        /// <summary>The sha256 of the seed file an import applied, or <c>null</c>.</summary>
        public string? SeedsSha256 { get; init; }

        /// <summary>Nothing was specified — the loader knew everything it needed.</summary>
        public bool IsEmpty =>
            LanguageId is null && BaseAddress is null && EntryPoint is null
            && MemoryPlan is null or { Count: 0 } && AnalyzerOptions is null or { Count: 0 }
            && SeedFile is null && SeedsSha256 is null && Context is null or { Count: 0 };
    }

    /// <summary>
    /// Mark the import of <paramref name="key"/> finished, each file before the one that makes it count: a process
    /// killed at any point leaves an entry that is not finished, which the next open imports again, or one that is, with
    /// its placement on record (D172).
    /// </summary>
    /// <param name="key">The program's store key.</param>
    /// <param name="programName">The name Ghidra gave the program in its project.</param>
    /// <param name="spec">How it was placed.</param>
    /// <param name="analyzedByServer">The server version doing the import; <c>null</c> or empty if it does not know its own.</param>
    /// <param name="importedAs">What the import came to, or <c>null</c> if that is not known.</param>
    /// <param name="importedBy">Who made the import, or <c>null</c> if that is not known.</param>
    public void FinishImport(
        string key, string programName, ImportSpec spec, string? analyzedByServer = null, ImportedPlacement? importedAs = null, ImportProvenance? importedBy = null)
    {
        // What a later look compares the project with, to tell one nothing has saved since (D167).
        NoteImported(key, importedBy?.At);
        // The record makes the entry count. With the name first, a kill between the two left an entry that stated no
        // placement, and the same open_program then made a second import beside it.
        SaveImport(key, spec, analyzedByServer, importedAs, importedBy);
        // An entry with its record and no name has the name read back from its project (D114).
        SaveProgramName(key, programName);
    }

    /// <summary>Record how this key was imported, next to the project it produced.</summary>
    /// <param name="key">The program's store key.</param>
    /// <param name="spec">How it was placed.</param>
    /// <param name="analyzedByServer">The server version doing the import; <c>null</c> or empty if it does not know its own.</param>
    /// <param name="importedAs">What the import came to, or <c>null</c> if that is not known.</param>
    /// <param name="importedBy">Who made the import, or <c>null</c> if that is not known.</param>
    public void SaveImport(
        string key, ImportSpec spec, string? analyzedByServer = null, ImportedPlacement? importedAs = null, ImportProvenance? importedBy = null)
    {
        ArgumentNullException.ThrowIfNull(spec);
        SaveImportRecord(
            key,
            [
                new("language", spec.LanguageId),
                new("base", spec.BaseAddress),
                new("entry", spec.EntryPoint),
                new("compiler", spec.CompilerSpec),
                new("memory_plan", MemoryPlanEntry.Canonical(spec.MemoryPlan)),
                new("analyzers", MemoryPlanEntry.CanonicalAnalyzers(spec.AnalyzerOptions)),
                new("seeds", spec.SeedsSha256),
                new("context", ContextEntry.Canonical(spec.Context)),
            ],
            analyzedByServer,
            importedAs,
            importedBy);
    }

    /// <summary>How a cached key was imported; every field null when nothing was specified.</summary>
    public ImportSpec ReadImport(string key)
    {
        // The record's other fields are not part of the placement: who imported it, with which server, and what it came to.
        if (ReadImportRecord(key) is not { } record)
        {
            // Entries written before this record kept the language alone in its own file.
            var legacy = Path.Combine(DirectoryFor(key), ".language");
            var id = File.Exists(legacy) ? File.ReadAllText(legacy).Trim() : "";
            return new ImportSpec(id.Length == 0 ? null : id, null, null);
        }
        return new ImportSpec(record.GetValueOrDefault("language"), record.GetValueOrDefault("base"), record.GetValueOrDefault("entry"), record.GetValueOrDefault("compiler"))
        {
            MemoryPlan = MemoryPlanEntry.ParseCanonical(record.GetValueOrDefault("memory_plan")),
            AnalyzerOptions = MemoryPlanEntry.ParseCanonicalAnalyzers(record.GetValueOrDefault("analyzers")),
            SeedsSha256 = record.GetValueOrDefault("seeds"),
            Context = ContextEntry.ParseCanonical(record.GetValueOrDefault("context")),
        };
    }

    /// <summary>One placement of a binary in the cache, open or not.</summary>
    /// <param name="Sha256">Its binary's content address, what <c>open_program(sha)</c> takes.</param>
    /// <param name="ProgramName">Its name in the project, or <c>null</c> when its marker went; opening it finds the program by the binary's hash.</param>
    /// <param name="Import">How it was placed, every field null if its container said.</param>
    /// <param name="AnalyzedByServer">The GhidraSharp server version that imported it, or <c>null</c> if that was not recorded.</param>
    public sealed record StoreEntry(string Sha256, string? ProgramName, ImportSpec Import, string? AnalyzedByServer)
    {
        /// <summary>The import's tag, or <c>null</c> for the binary's first import.</summary>
        public string? ImportTag { get; init; }

        /// <summary>What the import came to, or <c>null</c> for an entry from before this was recorded.</summary>
        public ImportedPlacement? ImportedAs { get; init; }

        /// <summary>Who made the import, or <c>null</c> for an entry from before this was recorded.</summary>
        public ImportProvenance? ImportedBy { get; init; }

        /// <summary>The entry's store key.</summary>
        public string Key => KeyFor(Sha256, ImportTag);
    }

    /// <summary>Every placement of every binary in the cache. Nothing else can say: a session only knows what it opened.</summary>
    public IReadOnlyList<StoreEntry> Entries() =>
        [.. FinishedKeys().Select(key => new StoreEntry(Sha256OfKey(key), ReadProgramName(key), ReadImport(key), ReadAnalyzedByServer(key))
        {
            ImportTag = ImportTagOfKey(key),
            ImportedAs = ReadImportedAs(key),
            ImportedBy = ReadImportedBy(key),
        })];
}

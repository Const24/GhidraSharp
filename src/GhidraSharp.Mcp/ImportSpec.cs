namespace Const24.GhidraSharp.Mcp;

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

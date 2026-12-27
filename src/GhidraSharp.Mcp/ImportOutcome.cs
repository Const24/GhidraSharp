namespace Const24.GhidraSharp.Mcp;

/// <summary>
/// What an import produced. For a headerless image the two numbers are the answer to "is this base
/// right": a wrong one imports and analyzes successfully, into almost no code.
/// </summary>
/// <param name="Analyzed">Whether Ghidra's analyzers were run.</param>
/// <param name="FunctionsBeforeAnalysis">Functions the loader defined on its own.</param>
/// <param name="FunctionsAfterAnalysis">Functions once analysis finished.</param>
/// <param name="Program">The program's name in the project.</param>
/// <param name="Processor">The language id it was imported with.</param>
/// <param name="Compiler">The compiler spec it carries.</param>
/// <param name="Base">Its image base, hex.</param>
/// <param name="Entry">The entry point the caller named, or <c>null</c> when none was.</param>
/// <param name="EngineVersion">The Ghidra version that imported it.</param>
/// <param name="Placed">What the entry came to, on an image the import placed.</param>
public sealed record ImportOutcome(
    bool Analyzed,
    int FunctionsBeforeAnalysis,
    int FunctionsAfterAnalysis,
    string Program,
    string Processor,
    string Compiler,
    string Base,
    string? Entry,
    string EngineVersion,
    PlacedEntry? Placed = null)
{
    /// <summary>Instructions in the listing once the import was done.</summary>
    public long Instructions { get; init; }

    /// <summary>The sha256 of the sorted function entries once the import was done.</summary>
    public string? FunctionEntries { get; init; }

    /// <summary>What the plan came to.</summary>
    public ImportReport? Report { get; init; }

    /// <summary>What the caller stated, or a journal stated for them.</summary>
    public ImportSpec? Stated { get; init; }

    /// <summary>Nobody stated a placement at this import, and an earlier import's journal line supplied it.</summary>
    public bool PlacementFromJournal { get; init; }

    /// <summary>When the import finished, UTC, as the store's record of it says: what joins the journal's line to that record.</summary>
    public DateTime? ImportedAt { get; init; }
}

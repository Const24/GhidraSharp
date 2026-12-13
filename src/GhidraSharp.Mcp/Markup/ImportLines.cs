using System.Text.Json;
using System.Text.Json.Serialization;
using Const24.GhidraSharp.Mcp.Session;

namespace Const24.GhidraSharp.Mcp.Markup;

/// <summary>What a caller stated at an import, kept on its journal line because a wiped store leaves nothing else that says.</summary>
/// <param name="Language">The language named, or <c>null</c> when the container said.</param>
/// <param name="Base">The base named.</param>
/// <param name="Entry">The entry named.</param>
/// <param name="MemoryPlan">The memory plan.</param>
/// <param name="Analyzers">The analyzer options.</param>
/// <param name="Seeds">The sha256 of the seed file applied.</param>
/// <param name="SeedFile">Its full path, when the caller named it rather than leaving it to the default.</param>
/// <param name="Context">The context register values.</param>
internal sealed record ImportPlacement(
    [property: JsonPropertyName("language")] string? Language,
    [property: JsonPropertyName("base")] string? Base,
    [property: JsonPropertyName("entry")] string? Entry,
    [property: JsonPropertyName("memory_plan")] IReadOnlyList<MemoryPlanEntry>? MemoryPlan,
    [property: JsonPropertyName("analyzers")] IReadOnlyDictionary<string, bool>? Analyzers,
    [property: JsonPropertyName("seeds")] string? Seeds,
    [property: JsonPropertyName("seed_file")] string? SeedFile = null,
    [property: JsonPropertyName("context")] IReadOnlyList<ContextEntry>? Context = null)
{
    /// <summary>What <paramref name="spec"/> states, or <c>null</c> when it left everything to the container.</summary>
    public static ImportPlacement? Of(PersistStore.ImportSpec spec) =>
        spec.IsEmpty
            ? null
            : new ImportPlacement(
                spec.LanguageId,
                spec.BaseAddress,
                spec.EntryPoint,
                spec.MemoryPlan,
                spec.AnalyzerOptions,
                spec.SeedsSha256,
                spec.SeedFile is null ? null : Path.GetFullPath(spec.SeedFile),
                spec.Context is null or { Count: 0 } ? null : spec.Context);

    /// <summary>The same as a request.</summary>
    public PersistStore.ImportSpec ToSpec() =>
        new(Language, Base, Entry)
        {
            MemoryPlan = MemoryPlan,
            AnalyzerOptions = Analyzers,
            SeedFile = SeedFile,
            SeedsSha256 = Seeds,
            Context = Context,
        };
}

/// <summary>Reads a journal's import lines, which say what a project was built from and what came of it.</summary>
internal static class ImportLines
{
    private const string PlacementField = "placement";
    private const string InstructionsField = "instructions";
    private const string FunctionsField = "functions";
    private const string FunctionEntriesField = "function_entries";

    /// <summary>What the last import line that stated anything stated, or <c>null</c> when none did.</summary>
    public static ImportPlacement? LastPlacement(IReadOnlyList<MarkupEntry> entries) =>
        Imports(entries).Select(PlacementOf).LastOrDefault(placement => placement is not null);

    private static IEnumerable<MarkupEntry> Imports(IReadOnlyList<MarkupEntry> entries) =>
        entries.Where(e => e.Kind == MarkupEntry.ImportKind);

    private static ImportPlacement? PlacementOf(MarkupEntry line) =>
        line.Details is not null
        && line.Details.TryGetValue(PlacementField, out var value)
        && value.ValueKind == JsonValueKind.Object
            ? value.Deserialize<ImportPlacement>()
            : null;

    /// <summary>
    /// The last two imports side by side, for whoever is about to believe a journal fits a rebuilt project. Functions
    /// and instructions are repeatable and compared exactly. References are not compared, since two imports of one
    /// image differ by a row or two of them. Null with fewer than two imports that counted both.
    /// </summary>
    public static object? Compare(IReadOnlyList<MarkupEntry> entries)
    {
        var counted = Imports(entries).Where(e => e.Details?.ContainsKey(InstructionsField) == true).TakeLast(2).ToList();
        if (counted is not [var earlier, var later])
        {
            return null;
        }
        var sameFunctions = earlier.DetailCount(FunctionsField) == later.DetailCount(FunctionsField)
            && earlier.Detail(FunctionEntriesField) == later.Detail(FunctionEntriesField);
        var sameInstructions = earlier.DetailCount(InstructionsField) == later.DetailCount(InstructionsField);
        var samePlacement = Stated(earlier) == Stated(later);
        return new
        {
            earlier = Row(earlier),
            later = Row(later),
            same_functions = sameFunctions,
            same_instructions = sameInstructions,
            same_placement = samePlacement,
            note = sameFunctions && sameInstructions
                ? null
                : samePlacement
                    ? "The same image under the same placement analyzed differently, so this Ghidra or server is not the one that made the earlier project; addresses in the journal may no longer fall where they did."
                    : "The two imports were placed differently, so the program under this replay is not the one its edits were made on.",
        };
    }

    private static object Row(MarkupEntry line) => new
    {
        ts = line.Timestamp,
        functions = line.DetailCount(FunctionsField),
        instructions = line.DetailCount(InstructionsField),
        function_entries = line.Detail(FunctionEntriesField),
    };

    private static string Stated(MarkupEntry line) =>
        PlacementOf(line) is { } placement
            ? JsonSerializer.Serialize(new
            {
                placement.Language,
                @base = AddressForm.Normalize(placement.Base),
                entry = AddressForm.Normalize(placement.Entry),
                plan = MemoryPlanEntry.Canonical(placement.MemoryPlan),
                analyzers = MemoryPlanEntry.CanonicalAnalyzers(placement.Analyzers),
                placement.Seeds,
                context = ContextEntry.Canonical(placement.Context),
            })
            : "";
}

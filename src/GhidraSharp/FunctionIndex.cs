namespace Const24.GhidraSharp;

/// <summary>
/// Answers "which function is this address inside" from one <see cref="GhidraClient.ListFunctionsAsync"/>,
/// so a result with many addresses in it does not cost a round trip per address.
/// </summary>
public sealed class FunctionIndex
{
    // Ascending, and one run per array slot rather than one function: a body can be split, so neither its
    // entry nor its size says where it lies.
    private readonly Dictionary<string, (ulong Start, ulong End, GhidraFunction Function)[]> _runsBySpace;

    private FunctionIndex(Dictionary<string, (ulong Start, ulong End, GhidraFunction Function)[]> runsBySpace)
    {
        _runsBySpace = runsBySpace;
    }

    /// <summary>Index <paramref name="functions"/> by the addresses of their bodies.</summary>
    /// <param name="functions">The list <see cref="GhidraClient.ListFunctionsAsync"/> returned.</param>
    /// <exception cref="GhidraException">The list came from a server older than this client, which gives no bodies.</exception>
    public static FunctionIndex Of(IReadOnlyList<GhidraFunction> functions)
    {
        ArgumentNullException.ThrowIfNull(functions);

        var runs = new List<(string Space, ulong Start, ulong End, GhidraFunction Function)>();
        foreach (var function in functions)
        {
            // Every function holds at least its entry. Indexing none would answer "in no function" for every address.
            if (function.Body.Count == 0)
            {
                throw new GhidraException(
                    $"the server gave '{function.Name}' no body: it is older than this client; update your server");
            }
            foreach (var range in function.Body)
            {
                if (AddressText.Offset(range.Start) is { } start && AddressText.Offset(range.End) is { } end)
                {
                    runs.Add((AddressText.Space(range.Start), start, end, function));
                }
            }
        }
        return new FunctionIndex(runs
            .GroupBy(run => run.Space, StringComparer.Ordinal)
            .ToDictionary(
                group => group.Key,
                group => group.OrderBy(run => run.Start).Select(run => (run.Start, run.End, run.Function)).ToArray(),
                StringComparer.Ordinal));
    }

    /// <summary>The function whose body holds <paramref name="address"/>, or <c>null</c> if none does.</summary>
    /// <param name="address">An address as the server prints it.</param>
    public GhidraFunction? Containing(string? address)
    {
        // Offsets from different address spaces are not comparable: on a Harvard target a data-space address
        // can fall numerically inside a code-space function and name it wrongly.
        if (AddressText.Offset(address) is not { } offset
            || !_runsBySpace.TryGetValue(AddressText.Space(address), out var runs))
        {
            return null;
        }

        // Ghidra refuses overlapping bodies, so the candidate is the run with the greatest start <= address,
        // and it either holds the address or nothing does.
        int lo = 0, hi = runs.Length - 1, candidate = -1;
        while (lo <= hi)
        {
            var mid = lo + ((hi - lo) >> 1);
            if (runs[mid].Start <= offset)
            {
                candidate = mid;
                lo = mid + 1;
            }
            else
            {
                hi = mid - 1;
            }
        }
        return candidate >= 0 && offset <= runs[candidate].End ? runs[candidate].Function : null;
    }
}

using Position = (ulong Offset, ulong ByteInWord);

namespace Const24.GhidraSharp;

/// <summary>
/// Answers "which function is this address inside" from one <see cref="GhidraClient.ListFunctionsAsync"/>,
/// so a result with many addresses in it does not cost a round trip per address.
/// </summary>
public sealed class FunctionIndex
{
    // Ascending, and one run per array slot rather than one function: a body can be split, so neither its
    // entry nor its size says where it lies.
    private readonly Dictionary<string, (Position Start, Position End, GhidraFunction Function)[]> _runsBySpace;

    private FunctionIndex(Dictionary<string, (Position Start, Position End, GhidraFunction Function)[]> runsBySpace)
    {
        _runsBySpace = runsBySpace;
    }

    /// <summary>Index <paramref name="functions"/> by the addresses of their bodies.</summary>
    /// <param name="functions">The list <see cref="GhidraClient.ListFunctionsAsync"/> returned.</param>
    /// <exception cref="GhidraServerTooOldException">The list came from a server older than this client, which gives no bodies.</exception>
    /// <exception cref="GhidraException">The list holds an address this client cannot read.</exception>
    public static FunctionIndex Of(IReadOnlyList<GhidraFunction> functions)
    {
        ArgumentNullException.ThrowIfNull(functions);

        var runs = new List<(string Space, Position Start, Position End, GhidraFunction Function)>();
        foreach (var function in functions)
        {
            // Every function holds at least its entry. Indexing none would answer "in no function" for every address.
            if (function.Body.Count == 0)
            {
                throw new GhidraServerTooOldException(
                    $"the server gave '{function.Name}' no body: it is older than this client; update your server");
            }
            foreach (var range in function.Body)
            {
                // Skipping it would answer "in no function" for its addresses in the same way, one run at a time.
                if (AddressText.Position(range.Start) is not { } start || AddressText.Position(range.End) is not { } end)
                {
                    throw new GhidraException(
                        $"the server gave '{function.Name}' a body of {range.Start} to {range.End}, and this client cannot read those as addresses");
                }
                runs.Add((AddressText.Space(range.Start), start, end, function));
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
        if (AddressText.Position(address) is not { } position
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
            if (runs[mid].Start.CompareTo(position) <= 0)
            {
                candidate = mid;
                lo = mid + 1;
            }
            else
            {
                hi = mid - 1;
            }
        }
        return candidate >= 0 && position.CompareTo(runs[candidate].End) <= 0 ? runs[candidate].Function : null;
    }
}

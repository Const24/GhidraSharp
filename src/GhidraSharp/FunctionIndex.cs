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
                    $"the server gave '{function.Name}' no body: it is older than this client; {GhidraServerTooOldException.Remedy}");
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

    /// <summary>
    /// The functions whose bodies hold any address from <paramref name="start"/> to <paramref name="end"/>, both
    /// included, each once, by the lowest such address. A function that starts below the range and runs into it is
    /// among them.
    /// </summary>
    /// <remarks>
    /// A bound's address space is matched by the name the bodies are printed with. The server reads other spellings of
    /// an address too, such as bare hex on a program whose bodies name their space, and one of those matches nothing here:
    /// <see cref="GhidraClient.DescribeAddressAsync(string, CancellationToken)"/> gives the printed form of any address the server reads.
    /// </remarks>
    /// <param name="start">The lowest address, as the server prints it, or <c>null</c> for the lowest in the space <paramref name="end"/> names.</param>
    /// <param name="end">The highest address, or <c>null</c> for the highest in the space <paramref name="start"/> names.</param>
    /// <exception cref="ArgumentException">Neither is given, one is not an address, the two name different address spaces, or start lies past end.</exception>
    public IReadOnlyList<GhidraFunction> Holding(string? start, string? end)
    {
        if (start is null && end is null)
        {
            throw new ArgumentException("a range needs a start, an end or both");
        }
        var low = start is null ? (0UL, 0UL) : AddressText.Position(start)
            ?? throw new ArgumentException($"'{start}' is not an address", nameof(start));
        var high = end is null ? (ulong.MaxValue, ulong.MaxValue) : AddressText.Position(end)
            ?? throw new ArgumentException($"'{end}' is not an address", nameof(end));
        var space = AddressText.Space(start ?? end);
        // The same number in two spaces is two unrelated places, so a range across spaces has no meaning.
        if (start is not null && end is not null && AddressText.Space(end) != space)
        {
            throw new ArgumentException($"'{start}' and '{end}' name different address spaces");
        }
        if (low.CompareTo(high) > 0)
        {
            throw new ArgumentException($"'{start}' lies past '{end}'");
        }
        if (!_runsBySpace.TryGetValue(space, out var runs))
        {
            return [];
        }
        var seen = new HashSet<GhidraFunction>(ReferenceEqualityComparer.Instance);
        return [.. runs
            .Where(run => run.End.CompareTo(low) >= 0 && run.Start.CompareTo(high) <= 0)
            .Select(run => run.Function)
            .Where(seen.Add)];
    }
}

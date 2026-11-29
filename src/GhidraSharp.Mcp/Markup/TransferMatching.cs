namespace Const24.GhidraSharp.Mcp.Markup;

/// <summary>One function of a program a transfer reads, with its fingerprint.</summary>
internal sealed record TransferFunction(GhidraFunction Function, CodeFingerprint Print)
{
    public string Entry => Function.EntryPoint;
}

/// <summary>One program of a transfer as the pass read it: its functions, by code hash and by entry, and its comments.</summary>
internal sealed record TransferSide(
    IReadOnlyList<TransferFunction> Functions,
    IReadOnlyDictionary<string, List<TransferFunction>> ByHash,
    IReadOnlyDictionary<string, TransferFunction> ByEntry,
    IReadOnlyDictionary<string, GhidraComments> Comments,
    int WithoutCodeHash);

/// <summary>What the pass decided about one source function: its match, or why it has none.</summary>
/// <param name="Outcome"><see cref="MarkupTransfer.Matched"/>, or a reason from <see cref="TransferReason"/>.</param>
/// <param name="To">The target function, on a match, and where one function on each side holds the hash.</param>
/// <param name="SourceSharing">The source functions that share the hash, where the hash alone did not decide.</param>
/// <param name="TargetHolding">The target functions that hold the hash, where the function is not matched.</param>
internal sealed record TransferMatch(
    string Outcome, TransferFunction? To, List<TransferFunction>? SourceSharing, List<TransferFunction>? TargetHolding)
{
    /// <summary>The second evidence that made the match, where equal text alone did not: callees or call sites.</summary>
    public string? By { get; init; }

    /// <summary>Where in the source that evidence is: the callees' entries, or the call sites' addresses, the first few.</summary>
    public IReadOnlyList<string>? Through { get; init; }

    public bool IsMatch => Outcome == MarkupTransfer.Matched;

    /// <summary>The count under <c>source_functions</c> this function goes to.</summary>
    public string CountedUnder => By is null ? Outcome : "matched_by_" + By;
}

/// <summary>
/// The match of every source function, computed once before anything is carried: by a code hash one function holds on
/// each side (D147), and among functions that share a hash, or are too short for their text to say enough, by the
/// matches of what they call (D-B3-1).
/// </summary>
internal sealed class TransferMatching
{
    internal const string ByCallees = "callees";
    internal const string MatchedByCallees = "matched_by_" + ByCallees;

    private const string Self = "self";
    private const string External = "ext:";
    private const string ThunkOf = "thunk>";
    private const int ThroughAtMost = 4;

    private readonly TransferSide _source;
    private readonly TransferSide _target;
    private readonly int _minInstructions;

    // What equal text alone says of each source function, which no later evidence changes for the others.
    private readonly Dictionary<string, TransferMatch> _byText = new(StringComparer.Ordinal);
    private readonly List<Group> _groups = [];

    private readonly Dictionary<string, TransferMatch> _matches = new(StringComparer.Ordinal);

    // The source function each matched target function is the match of: a match is one to one.
    private readonly Dictionary<string, string> _sourceOf = new(StringComparer.Ordinal);

    // A function among those that share its hash, with what it calls as a set: Unique where no other member calls the same.
    private sealed record Member(TransferFunction Function, IReadOnlyList<string> Calls, string Key)
    {
        public bool Unique { get; set; }
    }

    private sealed record Group(List<Member> Source, List<Member> Target);

    private TransferMatching(TransferSide source, TransferSide target, int minInstructions)
    {
        _source = source;
        _target = target;
        _minInstructions = minInstructions;
        foreach (var from in source.Functions)
        {
            _byText[from.Entry] = ByText(from);
        }
        foreach (var (hash, sharing) in source.ByHash)
        {
            // Every function of one hash has one outcome by text, and only these two leave a pair that more evidence can make.
            if (_byText[sharing[0].Entry].Outcome is TransferReason.Ambiguous or TransferReason.TooShort)
            {
                _groups.Add(new Group(Members(sharing), Members(target.ByHash[hash])));
            }
        }
    }

    /// <summary>Match every function of <paramref name="source"/> to at most one of <paramref name="target"/>.</summary>
    public static Task<TransferMatching> ComputeAsync(TransferSide source, TransferSide target, int minInstructions, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var matching = new TransferMatching(source, target, minInstructions);
        matching.Run();
        return Task.FromResult(matching);
    }

    /// <summary>What the pass decided about <paramref name="from"/>, a function of the source.</summary>
    public TransferMatch Of(TransferFunction from) => _matches[from.Entry];

    /// <summary>The match of the source function at <paramref name="sourceEntry"/>, or null where it has none.</summary>
    public TransferFunction? ImageOf(string sourceEntry) =>
        _matches.TryGetValue(sourceEntry, out var match) && match.IsMatch ? match.To : null;

    private void Run()
    {
        foreach (var (entry, match) in _byText)
        {
            _matches[entry] = match;
            if (match.IsMatch)
            {
                _sourceOf[match.To!.Entry] = entry;
            }
        }
        // A pair made is a callee matched for the functions that call it, so a stub of a stub follows in a later round.
        while (PairByCallees() > 0)
        {
        }
    }

    // One function on each side holding the hash is the whole of a match by text (D147): a hash more than one function
    // has says nothing of which is which, and a short or differently shaped pair is too little to write on.
    private TransferMatch ByText(TransferFunction from)
    {
        if (from.Print.CodeHash is not { } hash)
        {
            return new TransferMatch(TransferReason.NoCodeHash, null, null, null);
        }
        var sourceSharing = _source.ByHash[hash];
        if (!_target.ByHash.TryGetValue(hash, out var targetHolding))
        {
            return new TransferMatch(TransferReason.Unmatched, null, null, null);
        }
        if (sourceSharing.Count > 1 || targetHolding.Count > 1)
        {
            return new TransferMatch(TransferReason.Ambiguous, null, sourceSharing, targetHolding);
        }
        var to = targetHolding[0];
        if (from.Print.CalleeCount != to.Print.CalleeCount)
        {
            return new TransferMatch(TransferReason.ShapeDiffers, to, null, targetHolding);
        }
        return from.Print.InstructionCount < _minInstructions
            ? new TransferMatch(TransferReason.TooShort, to, null, targetHolding)
            : new TransferMatch(MarkupTransfer.Matched, to, null, null);
    }

    private static List<Member> Members(List<TransferFunction> sharing)
    {
        var members = sharing.Select(function =>
        {
            var calls = Calls(function);
            return new Member(function, calls, string.Join('\n', calls));
        }).ToList();
        foreach (var member in members)
        {
            member.Unique = members.Count(other => other.Key == member.Key) == 1;
        }
        return members;
    }

    // What a function calls, and what it forwards to as a thunk, each once and in one order: an imported function by its
    // name, since its address is the loader's, and the function itself as itself, since its own match is what is asked.
    private static List<string> Calls(TransferFunction function)
    {
        var calls = new SortedSet<string>(StringComparer.Ordinal);
        var entries = function.Function.CallEntries ?? [];
        var names = function.Function.Calls ?? [];
        for (var n = 0; n < entries.Count; n++)
        {
            calls.Add(Callee(function, entries[n], n < names.Count ? names[n] : entries[n]));
        }
        if (function.Function.ThunkTargetEntry is { } forwardsTo)
        {
            calls.Add(ThunkOf + Callee(function, forwardsTo, function.Function.ThunkTargetName ?? forwardsTo));
        }
        return [.. calls];
    }

    private static string Callee(TransferFunction caller, string entry, string name) =>
        entry == caller.Entry ? Self
        : entry.StartsWith("EXTERNAL:", StringComparison.Ordinal) ? External + name
        : entry;

    // A source member's calls as the target would hold them: each callee replaced by its match. Null while a callee has
    // no match yet, and where nothing but the function itself is called, which no match made elsewhere speaks for.
    private string? CallsInTarget(Member member)
    {
        var mapped = new SortedSet<string>(StringComparer.Ordinal);
        var evidence = false;
        foreach (var call in member.Calls)
        {
            var thunk = call.StartsWith(ThunkOf, StringComparison.Ordinal);
            var callee = thunk ? call[ThunkOf.Length..] : call;
            if (callee != Self)
            {
                if (!callee.StartsWith(External, StringComparison.Ordinal))
                {
                    if (ImageOf(callee) is not { } image)
                    {
                        return null;
                    }
                    callee = image.Entry;
                }
                evidence = true;
            }
            mapped.Add(thunk ? ThunkOf + callee : callee);
        }
        return evidence ? string.Join('\n', mapped) : null;
    }

    // Two functions of one text are a pair where every callee of the source's is matched, the target's calls exactly the
    // matches, and no other function of that text on either side calls the same (D-B3-1). The matches are one to one, so
    // two members call the same in the target only where they call the same in the source: which member is the only one
    // of its calls does not change as pairs are made, and a pair made in one round stands in the next.
    private int PairByCallees()
    {
        var paired = 0;
        foreach (var group in _groups)
        {
            Dictionary<string, Member>? open = null;
            foreach (var from in group.Source)
            {
                if (!from.Unique || _matches[from.Function.Entry].IsMatch || CallsInTarget(from) is not { } calls)
                {
                    continue;
                }
                open ??= group.Target
                    .Where(to => to.Unique && !_sourceOf.ContainsKey(to.Function.Entry))
                    .ToDictionary(to => to.Key, StringComparer.Ordinal);
                if (open.Remove(calls, out var to))
                {
                    Pair(from.Function, to.Function, ByCallees, [.. CalleeEntries(from.Function).Take(ThroughAtMost)]);
                    paired++;
                }
            }
        }
        return paired;
    }

    private static IEnumerable<string> CalleeEntries(TransferFunction function) =>
        (function.Function.CallEntries ?? [])
            .Concat(function.Function.ThunkTargetEntry is { } forwardsTo ? [forwardsTo] : [])
            .Where(entry => entry != function.Entry)
            .Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal);

    private void Pair(TransferFunction from, TransferFunction to, string by, IReadOnlyList<string> through)
    {
        _matches[from.Entry] = new TransferMatch(MarkupTransfer.Matched, to, null, null) { By = by, Through = through };
        _sourceOf[to.Entry] = from.Entry;
    }
}

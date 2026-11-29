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
/// <param name="SourceSharing">The source functions that share the hash and have no match, where the hash alone did not decide.</param>
/// <param name="TargetHolding">The target functions that hold the hash and are no function's match, where the function is not matched.</param>
internal sealed record TransferMatch(
    string Outcome, TransferFunction? To, List<TransferFunction>? SourceSharing, List<TransferFunction>? TargetHolding)
{
    /// <summary>The second evidence that made the match, where equal text alone did not: <c>callees</c> or <c>call_sites</c>.</summary>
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
/// matches of what they call (D-B3-1), then by the call sites of matched callers that reach them (D-B3-2).
/// </summary>
internal sealed class TransferMatching
{
    internal const string ByCallees = "callees";
    internal const string MatchedByCallees = "matched_by_" + ByCallees;
    internal const string ByCallSites = "call_sites";
    internal const string MatchedByCallSites = "matched_by_" + ByCallSites;

    private const string Self = "self";
    private const string External = "ext:";
    private const string ThunkOf = "thunk>";
    private const int ThroughAtMost = 4;

    private readonly TransferSide _source;
    private readonly TransferSide _target;
    private readonly GhidraClient _sourceClient;
    private readonly GhidraClient _targetClient;
    private readonly int _minInstructions;

    // What equal text alone says of each source function, which no later evidence changes for the others.
    private readonly Dictionary<string, TransferMatch> _byText = new(StringComparer.Ordinal);
    private readonly List<Group> _groups = [];

    // The members of those groups, by entry: the functions a later tier may still pair.
    private readonly HashSet<string> _sourceOpen = new(StringComparer.Ordinal);
    private readonly HashSet<string> _targetOpen = new(StringComparer.Ordinal);

    // The calls a matched caller makes, instruction for instruction beside its match's, read once per pair of callers.
    private readonly Dictionary<string, CallerSites> _sites = new(StringComparer.Ordinal);

    // What a run found it could not trust, kept for the run that starts over: a caller one of whose calls disagrees with
    // a match made on stronger evidence, and a function two callers place differently.
    private readonly HashSet<string> _silencedCallers = new(StringComparer.Ordinal);
    private readonly HashSet<string> _disputedSource = new(StringComparer.Ordinal);
    private readonly HashSet<string> _disputedTarget = new(StringComparer.Ordinal);

    // The callers whose call sites made a pair in this run.
    private readonly HashSet<string> _witnessing = new(StringComparer.Ordinal);

    private readonly Dictionary<string, TransferMatch> _matches = new(StringComparer.Ordinal);

    // The source function each matched target function is the match of: a match is one to one.
    private readonly Dictionary<string, string> _sourceOf = new(StringComparer.Ordinal);

    // A function among those that share its hash, with what it calls as a set: Unique where no other member calls the same.
    private sealed record Member(TransferFunction Function, IReadOnlyList<string> Calls, string Key)
    {
        public bool Unique { get; set; }
    }

    private sealed record Group(List<Member> Source, List<Member> Target);

    // One call of a caller and the call its match makes from the same instruction: where, and the two callees' entries.
    private readonly record struct CallSite(string At, string From, string To);

    private sealed record CallerSites(string Target, IReadOnlyList<CallSite> Calls);

    private TransferMatching(TransferSide source, TransferSide target, GhidraClient sourceClient, GhidraClient targetClient, int minInstructions)
    {
        _source = source;
        _target = target;
        _sourceClient = sourceClient;
        _targetClient = targetClient;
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
                var group = new Group(Members(sharing), Members(target.ByHash[hash]));
                _groups.Add(group);
                _sourceOpen.UnionWith(group.Source.Select(member => member.Function.Entry));
                _targetOpen.UnionWith(group.Target.Select(member => member.Function.Entry));
            }
        }
    }

    /// <summary>
    /// Match every function of <paramref name="source"/> to at most one of <paramref name="target"/>. The two clients
    /// are asked for the call sites of matched callers, and only where a caller reaches a function still unpaired.
    /// </summary>
    public static async Task<TransferMatching> ComputeAsync(
        TransferSide source, TransferSide target, GhidraClient sourceClient, GhidraClient targetClient, int minInstructions, CancellationToken ct)
    {
        var matching = new TransferMatching(source, target, sourceClient, targetClient, minInstructions);
        await matching.RunAsync(ct).ConfigureAwait(false);
        return matching;
    }

    /// <summary>What the pass decided about <paramref name="from"/>, a function of the source.</summary>
    public TransferMatch Of(TransferFunction from) => _matches[from.Entry];

    /// <summary>The match of the source function at <paramref name="sourceEntry"/>, or null where it has none.</summary>
    public TransferFunction? ImageOf(string sourceEntry) =>
        _matches.TryGetValue(sourceEntry, out var match) && match.IsMatch ? match.To : null;

    private async Task RunAsync(CancellationToken ct)
    {
        // A pair by call sites that later evidence disputes is undone with everything made through it: the table is
        // made again from the matches by text, without the caller or the function the dispute named. Each such run
        // names at least one more, so there is a last one.
        for (var again = true; again;)
        {
            again = false;
            _matches.Clear();
            _sourceOf.Clear();
            _witnessing.Clear();
            foreach (var (entry, match) in _byText)
            {
                _matches[entry] = match;
                if (match.IsMatch)
                {
                    _sourceOf[match.To!.Entry] = entry;
                }
            }
            if (_groups.Count == 0)
            {
                return;
            }
            for (var paired = true; paired && !again;)
            {
                // A pair made is a callee matched for the functions that call it, so a stub of a stub follows in a later round.
                while (PairByCallees() > 0)
                {
                }
                await ReadCallSitesAsync(ct).ConfigureAwait(false);
                (paired, again) = PairByCallSites();
            }
        }
        LeaveCandidates();
    }

    // A function of a shared text that no evidence paired names the functions of that text still unpaired on each side:
    // one the pass gave to another function is no candidate for this one. One left alone on each side is not a pair for
    // that: being what is left says nothing of a function that was added or removed.
    private void LeaveCandidates()
    {
        foreach (var group in _groups)
        {
            var sources = group.Source.Select(member => member.Function).Where(function => !_matches[function.Entry].IsMatch).ToList();
            if (sources.Count == group.Source.Count)
            {
                continue;
            }
            var targets = group.Target.Select(member => member.Function).Where(function => !_sourceOf.ContainsKey(function.Entry)).ToList();
            foreach (var left in sources)
            {
                _matches[left.Entry] = _matches[left.Entry] with { SourceSharing = sources, TargetHolding = targets };
            }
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

    // Only a matched caller that reaches a function still open on each side is read: two calls for it and two for its match.
    private async Task ReadCallSitesAsync(CancellationToken ct)
    {
        foreach (var caller in _source.Functions)
        {
            if (_matches[caller.Entry] is not { IsMatch: true, To: { } to }
                || _silencedCallers.Contains(caller.Entry)
                || (_sites.TryGetValue(caller.Entry, out var read) && read.Target == to.Entry)
                || caller.Function.CallEntries?.Any(_sourceOpen.Contains) != true
                || to.Function.CallEntries?.Any(_targetOpen.Contains) != true)
            {
                continue;
            }
            ct.ThrowIfCancellationRequested();
            var from = await CallsByInstructionAsync(_sourceClient, caller.Entry, ct).ConfigureAwait(false);
            var into = await CallsByInstructionAsync(_targetClient, to.Entry, ct).ConfigureAwait(false);
            _sites[caller.Entry] = new CallerSites(
                to.Entry,
                [.. from.Where(call => into.ContainsKey(call.Key)).OrderBy(call => call.Key).Select(call => new CallSite(call.Value.At, call.Value.To, into[call.Key].To))]);
        }
    }

    // The one function each instruction of a function calls, by the instruction's place in the body: equal hashes are
    // equal instruction texts in the same order, so the nth instruction of a caller is the nth of its match. An
    // instruction with calls to more than one place, as a computed call can have, says nothing here.
    private static async Task<Dictionary<int, (string At, string To)>> CallsByInstructionAsync(GhidraClient client, string entry, CancellationToken ct)
    {
        var instructions = await client.GetInstructionsAsync(entry, 0, ct).ConfigureAwait(false);
        var nth = new Dictionary<string, int>(StringComparer.Ordinal);
        for (var n = 0; n < instructions.Count; n++)
        {
            nth[instructions[n].Address] = n;
        }
        var calls = new Dictionary<int, (string At, string To)>();
        var several = new HashSet<int>();
        foreach (var reference in (await client.GetFunctionReferencesAsync(entry, ct).ConfigureAwait(false)).Where(r => r.IsCall))
        {
            if (!nth.TryGetValue(reference.FromAddress, out var n) || several.Contains(n))
            {
                continue;
            }
            if (calls.TryGetValue(n, out var held) && held.To != reference.ToAddress)
            {
                calls.Remove(n);
                several.Add(n);
                continue;
            }
            calls[n] = (reference.FromAddress, reference.ToAddress);
        }
        return calls;
    }

    // Two functions of one text are a pair where a matched caller calls one from the instruction its match calls the
    // other from, and no matched caller says otherwise of either (D-B3-2). Paired tells whether a pair was made; Again
    // that a pair made earlier in this run no longer holds, and the run starts over without what the dispute named.
    private (bool Paired, bool Again) PairByCallSites()
    {
        var again = false;
        var named = new Dictionary<string, Dictionary<string, List<(string At, string Caller)>>>(StringComparer.Ordinal);
        var namedBy = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        foreach (var caller in _source.Functions)
        {
            if (!_sites.TryGetValue(caller.Entry, out var sites)
                || _silencedCallers.Contains(caller.Entry)
                || _matches[caller.Entry] is not { IsMatch: true, To: { } to }
                || to.Entry != sites.Target)
            {
                continue;
            }
            // Where a masked operand points is not compared, so a caller's own match can be wrong, or one of its calls can
            // have changed: one call that disagrees with a match made on stronger evidence, and none of its calls is a witness.
            if (sites.Calls.Any(Disagrees))
            {
                _silencedCallers.Add(caller.Entry);
                again |= _witnessing.Contains(caller.Entry);
                continue;
            }
            foreach (var site in sites.Calls.Where(Witnesses))
            {
                if (!named.TryGetValue(site.From, out var places))
                {
                    named[site.From] = places = new Dictionary<string, List<(string At, string Caller)>>(StringComparer.Ordinal);
                }
                if (!places.TryGetValue(site.To, out var at))
                {
                    places[site.To] = at = [];
                }
                at.Add((site.At, caller.Entry));
                if (!namedBy.TryGetValue(site.To, out var sources))
                {
                    namedBy[site.To] = sources = new HashSet<string>(StringComparer.Ordinal);
                }
                sources.Add(site.From);
            }
        }
        foreach (var (from, match) in _matches.Where(m => m.Value.By == ByCallSites).ToList())
        {
            var to = match.To!.Entry;
            if (!named.TryGetValue(from, out var places) || places.Count != 1 || !places.ContainsKey(to) || namedBy[to].Count != 1)
            {
                _disputedSource.Add(from);
                _disputedTarget.Add(to);
                again = true;
            }
        }
        if (again)
        {
            return (false, true);
        }
        var paired = false;
        foreach (var from in _source.Functions)
        {
            if (_matches[from.Entry].IsMatch || !named.TryGetValue(from.Entry, out var places) || places.Count != 1)
            {
                continue;
            }
            var (to, at) = places.Single();
            if (namedBy[to].Count != 1 || _sourceOf.ContainsKey(to))
            {
                continue;
            }
            Pair(from, _target.ByEntry[to], ByCallSites, [.. at.Select(site => site.At).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).Take(ThroughAtMost)]);
            _witnessing.UnionWith(at.Select(site => site.Caller));
            paired = true;
        }
        return (paired, false);
    }

    // A call from a function matched by text or by callees to anything but that function's match, or into a match of
    // another function: a pair by call sites is weighed against its other witnesses instead.
    private bool Disagrees(CallSite site) =>
        (_matches.TryGetValue(site.From, out var match) && match.IsMatch && match.By != ByCallSites && match.To!.Entry != site.To)
        || (_sourceOf.TryGetValue(site.To, out var source) && _matches[source].By != ByCallSites && source != site.From);

    // A call site speaks for a pair of functions of one text that call as many functions, neither of them matched on
    // stronger evidence, and neither one that callers have disagreed about.
    private bool Witnesses(CallSite site) =>
        _sourceOpen.Contains(site.From) && _targetOpen.Contains(site.To)
        && !_disputedSource.Contains(site.From) && !_disputedTarget.Contains(site.To)
        && _source.ByEntry[site.From].Print is var from && _target.ByEntry[site.To].Print is var to
        && from.CodeHash == to.CodeHash && from.CalleeCount == to.CalleeCount
        && (!_matches[site.From].IsMatch || _matches[site.From].By == ByCallSites)
        && (!_sourceOf.TryGetValue(site.To, out var source) || _matches[source].By == ByCallSites);

    private void Pair(TransferFunction from, TransferFunction to, string by, IReadOnlyList<string> through)
    {
        _matches[from.Entry] = new TransferMatch(MarkupTransfer.Matched, to, null, null) { By = by, Through = through };
        _sourceOf[to.Entry] = from.Entry;
    }
}

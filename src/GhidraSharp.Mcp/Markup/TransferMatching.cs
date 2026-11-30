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
    private readonly Dictionary<string, Member> _sourceOpen = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Member> _targetOpen = new(StringComparer.Ordinal);

    // The calls a matched caller makes, instruction for instruction beside its match's, read once per pair of callers.
    private readonly Dictionary<string, CallerSites> _sites = new(StringComparer.Ordinal);

    // What a run found it could not build on, kept for the run that starts over: a function whose pair by call sites
    // did not hold, which no call site pairs again, and a caller whose word made a pair and then turned out to disagree
    // with a match made on stronger evidence, which makes no pair again. The word of both still counts against a pair.
    private readonly HashSet<string> _disputedSource = new(StringComparer.Ordinal);
    private readonly HashSet<string> _disputedTarget = new(StringComparer.Ordinal);
    private readonly HashSet<string> _distrustedCallers = new(StringComparer.Ordinal);

    // The calls of each pair by call sites that did not hold, the one's beside the other's, by its source function. The
    // evidence against the pair may itself be undone, so the pair may yet be right: while that function has no match,
    // its calls make no pair and still count against one, as the word of a caller does.
    private readonly Dictionary<string, CallerSites> _doubted = new(StringComparer.Ordinal);

    // The callers whose call sites made each pair by call sites of this run, by the pair's source function.
    private readonly Dictionary<string, List<string>> _witnesses = new(StringComparer.Ordinal);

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
                group.Source.ForEach(member => _sourceOpen[member.Function.Entry] = member);
                group.Target.ForEach(member => _targetOpen[member.Function.Entry] = member);
            }
        }
    }

    /// <summary>
    /// Match every function of <paramref name="source"/> to at most one of <paramref name="target"/>. The two clients
    /// are asked for the call sites of matched callers, and only where a caller or its match calls a function of a
    /// shared or short text.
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
        // A pair by call sites that later evidence does not bear out is undone with everything made through it: the
        // table is made again from the matches by text, and what the run learned stays out of pairing. Each such run
        // names at least one more function or caller, so there is a last one.
        for (var again = true; again;)
        {
            again = false;
            _matches.Clear();
            _sourceOf.Clear();
            _witnesses.Clear();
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
    // that: being what is left says nothing of a function that was added or removed. Where the pass gave every function
    // of the text in the target to another, the target has none left for this one, which is what unmatched says.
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
                _matches[left.Entry] = targets.Count == 0
                    ? new TransferMatch(TransferReason.Unmatched, null, null, null)
                    : _matches[left.Entry] with { SourceSharing = sources, TargetHolding = targets };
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

    // Only a matched caller whose calls can say something of a function of a shared or short text is read, two calls
    // for it and two for its match: one that calls such a function, or whose match does. A call to one from where the
    // other side calls a function of another text is its caller's word too.
    private async Task ReadCallSitesAsync(CancellationToken ct)
    {
        foreach (var caller in _source.Functions)
        {
            if (_matches[caller.Entry] is not { IsMatch: true, To: { } to }
                || (_sites.TryGetValue(caller.Entry, out var read) && read.Target == to.Entry)
                || (caller.Function.CallEntries?.Any(_sourceOpen.ContainsKey) != true && to.Function.CallEntries?.Any(_targetOpen.ContainsKey) != true))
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
    // other from, and no matched caller places either elsewhere (D-B3-2). Paired tells whether a pair was made; Again
    // that a pair made earlier in this run does not hold, and the run starts over with what that taught.
    private (bool Paired, bool Again) PairByCallSites()
    {
        // Every call of a matched caller is its word on where the function it calls is in the target, whatever the two
        // functions are: a pair needs every word on either of its two to name the other.
        var named = new Dictionary<string, Dictionary<string, List<(string At, string Caller)>>>(StringComparer.Ordinal);
        var namedBy = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        var speaking = new HashSet<string>(StringComparer.Ordinal);
        var doubted = new HashSet<string>(StringComparer.Ordinal);
        foreach (var caller in _source.Functions)
        {
            // Where a masked operand points is not compared, so a caller's own match can be wrong, or one of its calls can
            // have changed: one call that disagrees with a match made on stronger evidence, and none of its calls counts.
            // The matches of this round decide that, not those of a run that was undone. A function with no match speaks
            // through the pair it once had, where it had one.
            var matched = _matches[caller.Entry] is { IsMatch: true, To: { } to } ? to.Entry : null;
            if (!(matched is null ? _doubted : _sites).TryGetValue(caller.Entry, out var sites)
                || (matched is not null && matched != sites.Target)
                || sites.Calls.Any(Disagrees))
            {
                continue;
            }
            _ = (matched is null ? doubted : speaking).Add(caller.Entry);
            foreach (var site in sites.Calls)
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
        var again = false;
        foreach (var (from, match) in _matches.Where(m => m.Value.By == ByCallSites).ToList())
        {
            var to = match.To!.Entry;
            var elsewhere = (named.TryGetValue(from, out var places) && places.Keys.Any(place => place != to))
                || (namedBy.TryGetValue(to, out var sources) && sources.Any(source => source != from));
            if (elsewhere || !CanBePaired(from, to))
            {
                _disputedSource.Add(from);
                _disputedTarget.Add(to);
                if (_sites.TryGetValue(from, out var calls) && calls.Target == to)
                {
                    _doubted[from] = calls;
                }
                again = true;
            }
            else if (!_witnesses[from].Any(speaking.Contains))
            {
                // A caller matched since may be matched through this very pair, so its word does not hold the pair up:
                // only the callers that made it do, and each of them has a call that disagrees with a stronger match now.
                _distrustedCallers.UnionWith(_witnesses[from]);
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
            var witnesses = at.Where(site => !_distrustedCallers.Contains(site.Caller) && !doubted.Contains(site.Caller)).ToList();
            if (namedBy[to].Count != 1 || witnesses.Count == 0 || !CanBePaired(from.Entry, to))
            {
                continue;
            }
            Pair(from, _target.ByEntry[to], ByCallSites, [.. witnesses.Select(site => site.At).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).Take(ThroughAtMost)]);
            _witnesses[from.Entry] = [.. witnesses.Select(site => site.Caller).Distinct(StringComparer.Ordinal)];
            paired = true;
        }
        return (paired, false);
    }

    // A call from a function matched by text or by callees to anything but that function's match, or into a match of
    // another function: a pair by call sites is weighed against the other words on it instead.
    private bool Disagrees(CallSite site) =>
        (_matches.TryGetValue(site.From, out var match) && match.IsMatch && match.By != ByCallSites && match.To!.Entry != site.To)
        || (_sourceOf.TryGetValue(site.To, out var source) && _matches[source].By != ByCallSites && source != site.From);

    // What call sites may pair: two functions of one text that call as many functions, neither one whose pair by call
    // sites did not hold before, and whose callees, where stronger evidence places them, are the same in the target.
    private bool CanBePaired(string from, string to) =>
        _sourceOpen.TryGetValue(from, out var source) && _targetOpen.TryGetValue(to, out var target)
        && !_disputedSource.Contains(from) && !_disputedTarget.Contains(to)
        && source.Function.Print.CodeHash == target.Function.Print.CodeHash
        && source.Function.Print.CalleeCount == target.Function.Print.CalleeCount
        && PlacedCalls(source, inSource: true).SetEquals(PlacedCalls(target, inSource: false));

    // What a function calls, or forwards to, that evidence stronger than a call site places, as the target holds it: the
    // function itself, an imported function by its name, and the match of a callee matched by text or by callees. A
    // callee matched by call sites is weighed by the words on it, and one with no match says nothing yet.
    private HashSet<string> PlacedCalls(Member member, bool inSource)
    {
        var placed = new HashSet<string>(StringComparer.Ordinal);
        foreach (var call in member.Calls)
        {
            var thunk = call.StartsWith(ThunkOf, StringComparison.Ordinal);
            var callee = thunk ? call[ThunkOf.Length..] : call;
            if (callee != Self && !callee.StartsWith(External, StringComparison.Ordinal))
            {
                if (inSource)
                {
                    if (!_matches.TryGetValue(callee, out var match) || !match.IsMatch || match.By == ByCallSites)
                    {
                        continue;
                    }
                    callee = match.To!.Entry;
                }
                else if (!_sourceOf.TryGetValue(callee, out var source) || _matches[source].By == ByCallSites)
                {
                    continue;
                }
            }
            placed.Add(thunk ? ThunkOf + callee : callee);
        }
        return placed;
    }

    private void Pair(TransferFunction from, TransferFunction to, string by, IReadOnlyList<string> through)
    {
        _matches[from.Entry] = new TransferMatch(MarkupTransfer.Matched, to, null, null) { By = by, Through = through };
        _sourceOf[to.Entry] = from.Entry;
    }
}

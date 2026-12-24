using System.Text.Json.Serialization;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Tools;

namespace Const24.GhidraSharp.Mcp.Markup;

/// <summary>One name or comment a transfer has something to say about, or one function whose markup stayed behind.</summary>
internal sealed record TransferRow
{
    /// <summary>
    /// <c>rename</c>, <c>comment</c>, or <c>function</c>: one none of whose markup was carried, or a matched one no other
    /// row is of, where the caller asked for those (D270).
    /// </summary>
    [JsonPropertyName("kind")] public required string Kind { get; init; }

    /// <summary>The bucket this row is counted under; <c>matched</c>, which is none, on a matched function's own row.</summary>
    [JsonPropertyName("outcome")] public required string Outcome { get; init; }

    /// <summary>Why, from the closed set in <see cref="TransferReason"/>, where the outcome alone does not say.</summary>
    [JsonPropertyName("reason")] public string? Reason { get; init; }

    /// <summary>The address in the source program: a function's entry, or where a comment is.</summary>
    [JsonPropertyName("source")] public required string Source { get; init; }

    /// <summary>The address in the target program, where the match gave one.</summary>
    [JsonPropertyName("target")] public string? Target { get; init; }

    /// <summary>The source function's name.</summary>
    [JsonPropertyName("function")] public string? Function { get; init; }

    /// <summary>A comment's type.</summary>
    [JsonPropertyName("slot")] public string? Slot { get; init; }

    /// <summary>The name, or the comment's text as the pass writes it: the source's, with the cited addresses it placed.</summary>
    [JsonPropertyName("value")] public string? Value { get; init; }

    /// <summary>The comment's text as the source holds it, where the pass writes another.</summary>
    [JsonPropertyName("source_value")] public string? SourceValue { get; init; }

    /// <summary>The addresses of the source program the comment's text cites, in the order they stand in it (D194).</summary>
    [JsonPropertyName("cited_addresses")] public IReadOnlyList<CitedAddress>? CitedAddresses { get; init; }

    /// <summary>What the target holds there, where the pass writes over it, would, or leaves it.</summary>
    [JsonPropertyName("target_holds")] public string? TargetHolds { get; init; }

    /// <summary>On a function row, how many names and comments stayed behind with it.</summary>
    [JsonPropertyName("left_behind")] public int? LeftBehind { get; init; }

    /// <summary>The entries of the source functions that share the code hash and are still unpaired, the row's own among them, when more than one is.</summary>
    [JsonPropertyName("source_candidates")] public IReadOnlyList<string>? SourceCandidates { get; init; }

    /// <summary>The entries of the target functions that hold the code hash and are no function's match.</summary>
    [JsonPropertyName("target_candidates")] public IReadOnlyList<string>? TargetCandidates { get; init; }

    /// <summary>The entries of the other target functions that hold the name already, where that kept it from being written.</summary>
    [JsonPropertyName("name_held_by")] public IReadOnlyList<string>? NameHeldBy { get; init; }

    /// <summary>
    /// What paired the function where its text alone did not: <c>callees</c> or <c>call_sites</c>. Absent on a match by
    /// the code hash alone.
    /// </summary>
    [JsonPropertyName("matched_by")] public string? MatchedBy { get; init; }

    /// <summary>
    /// Where in the source that evidence is, the first few: the entries of the callees whose matches decided, or the
    /// addresses of the calls from matched callers.
    /// </summary>
    [JsonPropertyName("matched_through")] public IReadOnlyList<string>? MatchedThrough { get; init; }

    /// <summary>What the engine said, on a failure.</summary>
    [JsonPropertyName("error")] public string? Error { get; init; }
}

/// <summary>Why a function was not matched, or a comment not placed.</summary>
internal static class TransferReason
{
    /// <summary>No function of the target has the source function's code hash, or each that has it is matched to another.</summary>
    public const string Unmatched = "unmatched";

    /// <summary>More than one function has the code hash, in the source, the target or both.</summary>
    public const string Ambiguous = "ambiguous";

    /// <summary>One function on each side has the hash, and they call a different number of functions.</summary>
    public const string ShapeDiffers = "shape_differs";

    /// <summary>One function on each side has the hash, over fewer instructions than the caller asked a match to have.</summary>
    public const string TooShort = "too_short";

    /// <summary>The source function has no instructions disassembled, so no hash.</summary>
    public const string NoCodeHash = "no_code_hash";

    /// <summary>The function is matched, and another function of the target holds the name already (D156).</summary>
    public const string NameTaken = "name_taken";

    /// <summary>
    /// The function is matched, its name waited for the end of the pass to see whether a write would free it, and a journal
    /// that refused a line stopped the pass first (D156).
    /// </summary>
    public const string PassStopped = "pass_stopped";

    /// <summary>The comment is in a matched function's body, at an address none of its instructions starts at.</summary>
    public const string NotAnInstruction = "not_an_instruction";

    /// <summary>The comment names a default label of the source that the pass has no place for in the target (D194).</summary>
    public const string CitesUnplacedLabel = "cites_unplaced_label";
}

/// <summary>
/// Carries function names and the comments in function bodies from one program to another build of it, to the
/// functions <see cref="TransferMatching"/> matched, and says of everything else why it stayed. A comment's text goes
/// with the addresses it cites placed in the target (<see cref="CommentCitations"/>).
/// </summary>
internal sealed class MarkupTransfer(
    GhidraClient source,
    GhidraClient target,
    bool dryRun,
    bool keepSource,
    int minInstructions,
    bool translateNumbers,
    Func<TransferWrite, Task<string?>>? record,
    CancellationToken writing)
{
    internal const string Matched = "matched";
    internal const string Applied = "applied";
    internal const string Existing = "existing";
    internal const string Conflict = "conflict";
    internal const string Failed = "failed";
    internal const string Unmapped = "unmapped";
    internal const string NotCarried = "not_carried";

    internal const string RenameKind = MarkupEntry.RenameKind;
    internal const string CommentKind = MarkupEntry.CommentKind;
    internal const string FunctionKind = "function";

    private static readonly string[] Buckets = [Applied, Existing, Conflict, Failed, Unmapped, NotCarried];
    private static readonly string[] Matches =
    [
        Matched, TransferMatching.MatchedByCallees, TransferMatching.MatchedByCallSites, TransferReason.Ambiguous, TransferReason.Unmatched,
        TransferReason.ShapeDiffers, TransferReason.TooShort, TransferReason.NoCodeHash,
    ];

    private readonly Dictionary<string, Dictionary<string, int>> _counts = Buckets.ToDictionary(b => b, _ => new Dictionary<string, int>());
    private readonly Dictionary<string, int> _functions = Matches.ToDictionary(m => m, _ => 0);
    private readonly List<TransferRow> _rows = [];

    // The matched functions the pass made no row for: nothing to carry, or all of it in the target already.
    private readonly List<(TransferFunction From, TransferFunction To)> _rowless = [];

    // Which functions of the target hold each name, kept up to date with what the pass writes, or in a dry run would.
    private readonly Dictionary<string, HashSet<string>> _holders = new(StringComparer.Ordinal);

    // Names found taken, each with the row that holds its place: a later write of the pass can free one (D156).
    private readonly List<(TransferFunction From, TransferFunction To, int Row)> _taken = [];
    private TransferSide? _source;
    private TransferSide? _target;
    private TransferMatching? _matching;
    private CommentCitations? _citations;

    // The instruction addresses of a matched function and of its match, by the source's entry.
    private readonly Dictionary<string, (List<string> Source, List<string> Target)> _instructionsOf = new(StringComparer.Ordinal);
    private int _citingComments;
    private int _citedTranslated;
    private int _citedFlagged;

    // The comments in the target that a transfer wrote and nobody has written since, by address and slot: read from the
    // target's journal the first time a comment there looks like an earlier pass's.
    private Dictionary<string, Dictionary<string, string>>? _transferred;
    private int _carrying;
    private int _reached;
    private int _commentsOutsideFunctions;

    /// <summary>Whether anything was written to the target.</summary>
    public bool Wrote { get; private set; }

    /// <summary>Whether the pass reached its end; a journal that refuses a line stops it.</summary>
    public bool Completed { get; private set; }

    /// <summary>What the note says first of a pair whose languages Ghidra names two processors.</summary>
    public string? TwoProcessors { get; init; }

    /// <summary>
    /// Reads the target's journal, which says whether a comment the target holds is one a transfer wrote. Without it no
    /// comment is taken for an earlier pass's.
    /// </summary>
    public Func<CancellationToken, Task<IReadOnlyList<MarkupEntry>>>? TargetJournal { get; init; }

    /// <summary>Whether each matched function no other row is of gets a row of its own, after the others (D270).</summary>
    public bool IncludeMatched { get; init; }

    /// <summary>What the journal lacks, when it refused a line.</summary>
    public string? Unrecorded { get; private set; }

    public int Total(string bucket) => _counts[bucket].Values.Sum();

    private static async Task<TransferSide> ReadAsync(GhidraClient client, CancellationToken ct)
    {
        var functions = await client.ListFunctionsAsync(includeCalls: true, ct).ConfigureAwait(false);
        var printed = new List<TransferFunction>(functions.Count);
        var byEntry = new Dictionary<string, TransferFunction>(StringComparer.Ordinal);
        var byHash = new Dictionary<string, List<TransferFunction>>(StringComparer.Ordinal);
        foreach (var function in functions)
        {
            var print = GraphTools.Fingerprint(function, await client.GetInstructionsAsync(function.EntryPoint, 0, ct).ConfigureAwait(false));
            var one = new TransferFunction(function, print);
            printed.Add(one);
            byEntry[function.EntryPoint] = one;
            if (print.CodeHash is { } hash)
            {
                if (!byHash.TryGetValue(hash, out var sharing))
                {
                    byHash[hash] = sharing = [];
                }
                sharing.Add(one);
            }
        }
        var comments = (await client.ListAllCommentsAsync(ct).ConfigureAwait(false)).ToDictionary(c => c.Address, c => c.Comments, StringComparer.Ordinal);
        return new TransferSide(printed, byHash, byEntry, comments, printed.Count(p => p.Print.CodeHash is null));
    }

    /// <summary>Compare, and unless this is a dry run, write. False when the journal refused a line and the pass stopped there.</summary>
    public async Task<bool> RunAsync(CancellationToken ct)
    {
        _source = await ReadAsync(source, ct).ConfigureAwait(false);
        _target = await ReadAsync(target, ct).ConfigureAwait(false);
        // Every match is made before anything is carried: the names waiting at a stop and the comments ask for the same table.
        _matching = await TransferMatching.ComputeAsync(_source, _target, source, target, minInstructions, ct).ConfigureAwait(false);
        foreach (var held in _target.Functions)
        {
            HoldersOf(held.Function.Name).Add(held.Function.EntryPoint);
        }
        Completed = await CarryAsync(ct).ConfigureAwait(false) && await CarryFreedNamesAsync().ConfigureAwait(false);
        var unwritten = Completed ? [] : Unwritten();
        foreach (var (from, to, at) in _taken)
        {
            Count(NotCarried, RenameKind);
            var taken = TakenRow(from, to);
            // A stopped pass may have made the write that freed the name, and did not make some that could have: the
            // name is taken at the stop only where a function holds it that none of those would rename (D156).
            _rows[at] = Completed || (taken.NameHeldBy is { } holders && holders.Any(holder => !unwritten.Contains(holder)))
                ? taken
                : taken with { Reason = TransferReason.PassStopped, NameHeldBy = null };
        }
        if (IncludeMatched)
        {
            _rows.AddRange(_rowless.Select(pair => MatchedRow(pair.From, pair.To)));
        }
        return Completed;
    }

    // The target functions a write the stopped pass did not make could have renamed. Under keep_target none would lose a
    // name a source function is waiting for, since that is a real name, and a write over one is a conflict the target keeps.
    private HashSet<string> Unwritten()
    {
        var entries = new HashSet<string>(StringComparer.Ordinal);
        if (!keepSource)
        {
            return entries;
        }
        foreach (var from in _source!.Functions.Skip(_reached))
        {
            if (GraphTools.IsRealName(from.Function.Name) && _matching!.Of(from) is { IsMatch: true, To: { } to } && to.Function.Name != from.Function.Name)
            {
                entries.Add(to.Function.EntryPoint);
            }
        }
        // A waiting name's write renames its function only once every holder could lose the name, and that can make the
        // next one free: one taken for good renames nothing, so the chain is followed until a round adds no function.
        var waiting = _taken.ToList();
        for (var grew = true; grew;)
        {
            grew = false;
            foreach (var left in waiting.ToList())
            {
                if (OthersHolding(left.From.Function.Name, left.To).All(entries.Contains))
                {
                    waiting.Remove(left);
                    grew |= entries.Add(left.To.Function.EntryPoint);
                }
            }
        }
        return entries;
    }

    private async Task<bool> CarryAsync(CancellationToken ct)
    {
        // Which function holds each commented address of the source: only a function's own comments go with it.
        var index = FunctionIndex.Of([.. _source!.Functions.Select(p => p.Function)]);
        var commentsOf = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (var address in _source.Comments.Keys)
        {
            if (index.Containing(address) is not { } holder)
            {
                _commentsOutsideFunctions += Slots(_source.Comments[address]).Count();
                continue;
            }
            if (!commentsOf.TryGetValue(holder.EntryPoint, out var held))
            {
                commentsOf[holder.EntryPoint] = held = [];
            }
            held.Add(address);
        }

        foreach (var from in _source.Functions)
        {
            ct.ThrowIfCancellationRequested();
            _reached++;
            var match = _matching!.Of(from);
            _functions[match.CountedUnder]++;
            var named = GraphTools.IsRealName(from.Function.Name);
            var commented = commentsOf.GetValueOrDefault(from.Function.EntryPoint) ?? [];
            if (named || commented.Count > 0)
            {
                _carrying++;
            }
            if (match is not { IsMatch: true, To: { } to })
            {
                if (named || commented.Count > 0)
                {
                    LeaveBehind(from, match.Outcome, named, commented, match.SourceSharing, match.TargetHolding);
                }
                continue;
            }
            var rows = _rows.Count;
            if (named && !await CarryNameAsync(from, to).ConfigureAwait(false))
            {
                return false;
            }
            if (commented.Count > 0 && !await CarryCommentsAsync(from, to, commented, ct).ConfigureAwait(false))
            {
                return false;
            }
            if (_rows.Count == rows)
            {
                _rowless.Add((from, to));
            }
        }
        return true;
    }

    // A write frees the name it went over, and that can free the next, so the names left are gone through until a
    // round carries none. Two functions holding each other's names stay as they are: neither is ever free.
    private async Task<bool> CarryFreedNamesAsync()
    {
        for (var carried = true; carried;)
        {
            carried = false;
            foreach (var left in _taken.ToList())
            {
                if (OthersHolding(left.From.Function.Name, left.To).Count > 0)
                {
                    continue;
                }
                _taken.Remove(left);
                carried = true;
                if (!await WriteNameAsync(left.From, left.To, left.Row).ConfigureAwait(false))
                {
                    return false;
                }
            }
        }
        return true;
    }

    private HashSet<string> HoldersOf(string name)
    {
        if (!_holders.TryGetValue(name, out var entries))
        {
            _holders[name] = entries = new HashSet<string>(StringComparer.Ordinal);
        }
        return entries;
    }

    private List<string> OthersHolding(string name, TransferFunction to) =>
        [.. HoldersOf(name).Where(entry => entry != to.Function.EntryPoint).Order(StringComparer.Ordinal)];

    private TransferRow NameRow(TransferFunction from, TransferFunction to) => new()
    {
        Kind = RenameKind,
        Outcome = Applied,
        Source = from.Function.EntryPoint,
        Target = to.Function.EntryPoint,
        Function = from.Function.Name,
        Value = from.Function.Name,
        MatchedBy = _matching!.Of(from).By,
        MatchedThrough = _matching.Of(from).Through,
    };

    private TransferRow MatchedRow(TransferFunction from, TransferFunction to) => NameRow(from, to) with
    {
        Kind = FunctionKind,
        Outcome = Matched,
        Value = null,
    };

    private TransferRow TakenRow(TransferFunction from, TransferFunction to) => NameRow(from, to) with
    {
        Outcome = NotCarried,
        Reason = TransferReason.NameTaken,
        TargetHolds = GraphTools.IsRealName(to.Function.Name) ? to.Function.Name : null,
        NameHeldBy = OthersHolding(from.Function.Name, to),
    };

    private void LeaveBehind(
        TransferFunction from, string reason, bool named, List<string> commented, List<TransferFunction>? sourceSharing, List<TransferFunction>? targetHolding)
    {
        var comments = commented.Sum(address => Slots(_source!.Comments[address]).Count());
        Count(NotCarried, RenameKind, named ? 1 : 0);
        Count(NotCarried, CommentKind, comments);
        _rows.Add(new TransferRow
        {
            Kind = FunctionKind,
            Outcome = NotCarried,
            Reason = reason,
            Source = from.Function.EntryPoint,
            Function = from.Function.Name,
            LeftBehind = (named ? 1 : 0) + comments,
            SourceCandidates = sourceSharing is { Count: > 1 } ? [.. sourceSharing.Select(p => p.Function.EntryPoint)] : null,
            TargetCandidates = targetHolding is null ? null : [.. targetHolding.Select(p => p.Function.EntryPoint)],
        });
    }

    private async Task<bool> CarryNameAsync(TransferFunction from, TransferFunction to)
    {
        if (to.Function.Name == from.Function.Name)
        {
            Count(Existing, RenameKind);
            return true;
        }
        // Written, the name would stand for two functions of the target, and neither side winning a conflict settles
        // which of the two is meant: the row names both places and the caller decides (D156). The row keeps its place
        // and is settled at the end of the pass, once every write that could take the name off its holder is made.
        if (OthersHolding(from.Function.Name, to).Count > 0)
        {
            _taken.Add((from, to, _rows.Count));
            _rows.Add(TakenRow(from, to));
            return true;
        }
        return await WriteNameAsync(from, to, null).ConfigureAwait(false);
    }

    private async Task<bool> WriteNameAsync(TransferFunction from, TransferFunction to, int? at)
    {
        var name = from.Function.Name;
        var holds = to.Function.Name;
        var row = NameRow(from, to);
        // A name analysis gave says nothing, so the source's goes over it; a name somebody gave is a second opinion.
        var conflict = GraphTools.IsRealName(holds);
        if (conflict)
        {
            row = row with { Outcome = Conflict, TargetHolds = holds };
        }
        return await WriteAsync(
            row,
            conflict,
            () => target.RenameSymbolAtAsync(to.Function.EntryPoint, name, writing),
            replaced => new TransferWrite(RenameKind, to.Function.EntryPoint, null, replaced, name, from.Function.EntryPoint),
            at,
            () =>
            {
                HoldersOf(holds).Remove(to.Function.EntryPoint);
                HoldersOf(name).Add(to.Function.EntryPoint);
            }).ConfigureAwait(false);
    }

    // Equal hashes are equal instruction texts in the same order, so the nth instruction of one is the nth of the other.
    private async Task<(List<string> Source, List<string> Target)> InstructionsAsync(
        TransferFunction from, TransferFunction to, CancellationToken ct)
    {
        if (!_instructionsOf.TryGetValue(from.Entry, out var at))
        {
            _instructionsOf[from.Entry] = at = (
                [.. (await source.GetInstructionsAsync(from.Entry, 0, ct).ConfigureAwait(false)).Select(i => i.Address)],
                [.. (await target.GetInstructionsAsync(to.Entry, 0, ct).ConfigureAwait(false)).Select(i => i.Address)]);
        }
        return at;
    }

    private async Task<bool> CarryCommentsAsync(TransferFunction from, TransferFunction to, List<string> commented, CancellationToken ct)
    {
        var (sourceAt, targetAt) = await InstructionsAsync(from, to, ct).ConfigureAwait(false);
        foreach (var address in commented.Order(StringComparer.Ordinal))
        {
            var nth = sourceAt.IndexOf(address);
            var there = nth >= 0 && nth < targetAt.Count ? targetAt[nth] : null;
            foreach (var (slot, text) in Slots(_source!.Comments[address]))
            {
                var row = new TransferRow
                {
                    Kind = CommentKind,
                    Outcome = Applied,
                    Source = address,
                    Target = there,
                    Function = from.Function.Name,
                    Slot = slot.ToString(),
                    Value = text,
                    MatchedBy = _matching!.Of(from).By,
                    MatchedThrough = _matching.Of(from).Through,
                };
                if (there is null)
                {
                    Count(Unmapped, CommentKind);
                    _rows.Add(row with { Outcome = Unmapped, Reason = TransferReason.NotAnInstruction });
                    continue;
                }
                // The text names places by their addresses in the source, and the target has the same places elsewhere (D194).
                _citations ??= await CommentCitations.ReadAsync(_source, _matching, source, InstructionsAsync, ct).ConfigureAwait(false);
                var cited = await _citations.ReadAsync(text, ct).ConfigureAwait(false);
                var holds = _target!.Comments.TryGetValue(there, out var held) ? Slot(held, slot) : "";
                if (cited.HasUnplacedLabel)
                {
                    // The same comment with an address where each such label stood is that comment, placed by hand.
                    if (holds.Length > 0 && cited.IsPlacedByHand(holds))
                    {
                        Count(Existing, CommentKind);
                        continue;
                    }
                    // A default label is an address by its form, and in the target the same label is another place or none:
                    // written as it stands, the comment would say what the source's never did.
                    Count(NotCarried, CommentKind);
                    _rows.Add(row with
                    {
                        Outcome = NotCarried,
                        Reason = TransferReason.CitesUnplacedLabel,
                        TargetHolds = holds.Length > 0 ? holds : null,
                        CitedAddresses = Cited(cited, written: false, numbers: false),
                    });
                    continue;
                }
                var placed = translateNumbers ? cited.NumbersPlaced : cited.LabelsPlaced;
                // A pass that placed the numbers too wrote what this one would have, and more: nothing is taken back.
                if (holds == placed || holds == cited.NumbersPlaced)
                {
                    Count(Existing, CommentKind);
                    continue;
                }
                row = row with
                {
                    Value = placed,
                    SourceValue = placed == text ? null : text,
                    CitedAddresses = Cited(cited, written: true, numbers: translateNumbers),
                };
                // The same comment as an earlier pass wrote it, with fewer of its addresses placed, is not a second
                // opinion: this pass's text goes over it under either on_conflict, and the row says what it replaced.
                // The same text written by hand is one, as any other text is: the journal says which it is.
                var earlier = (holds == text || holds == cited.LabelsPlaced) && await WroteEarlierAsync(there, slot, holds, ct).ConfigureAwait(false);
                var conflict = holds.Length > 0 && !earlier;
                if (holds.Length > 0)
                {
                    row = row with { Outcome = conflict ? Conflict : Applied, TargetHolds = holds };
                }
                var wrote = await WriteAsync(
                    row,
                    conflict,
                    () => target.SetCommentAsync(there, slot, placed, writing),
                    replaced => new TransferWrite(CommentKind, there, slot.ToString(), replaced, placed, address)).ConfigureAwait(false);
                if (!wrote)
                {
                    return false;
                }
            }
        }
        return true;
    }

    // Whether the last line the target's journal has for the comment in this slot is a transfer's and wrote what the
    // target holds there. A replay's own lines are what it displaced and are left out, as a fold leaves them.
    private async Task<bool> WroteEarlierAsync(string address, CommentType slot, string holds, CancellationToken ct)
    {
        if (_transferred is null)
        {
            _transferred = new Dictionary<string, Dictionary<string, string>>(StringComparer.Ordinal);
            foreach (var line in TargetJournal is null ? [] : await TargetJournal(ct).ConfigureAwait(false))
            {
                if (line.Kind != CommentKind || line.Actor == MarkupEntry.ReplayActor || AddressForm.Normalize(line.Address) is not { } at)
                {
                    continue;
                }
                // A line that names no slot may have written any of them.
                if (line.Detail("slot") is not { } written)
                {
                    _ = _transferred.Remove(at);
                }
                else if (line.Detail("from_program") is not null && line.New is { } text)
                {
                    if (!_transferred.TryGetValue(at, out var slots))
                    {
                        _transferred[at] = slots = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    }
                    slots[written] = text;
                }
                else
                {
                    _ = _transferred.GetValueOrDefault(at)?.Remove(written);
                }
            }
        }
        return AddressForm.Normalize(address) is { } here
            && _transferred.TryGetValue(here, out var wrote) && wrote.TryGetValue(slot.ToString(), out var held) && held == holds;
    }

    // The row's list of what the text cites, counted: written says the row's text is the placed one, numbers that the
    // numbers are placed as the labels are.
    private List<CitedAddress>? Cited(CitedComment cited, bool written, bool numbers)
    {
        if (cited.Citations.Count == 0)
        {
            return null;
        }
        _citingComments++;
        var list = new List<CitedAddress>();
        foreach (var citation in cited.Citations)
        {
            var rewritten = written && citation.Target is not null
                && (citation.Kind == CitationKind.Label || (numbers && citation.Kind == CitationKind.Number));
            if (rewritten)
            {
                _citedTranslated++;
            }
            else
            {
                _citedFlagged++;
            }
            list.Add(new CitedAddress
            {
                Cited = citation.Cited,
                Source = citation.Source,
                Target = citation.Target,
                Written = rewritten ? citation.Rewritten : null,
                Reason = rewritten ? null : citation.Unplaced ?? citation.Kind switch
                {
                    CitationKind.Number => CitationReason.Number,
                    CitationKind.InName => CitationReason.InAName,
                    CitationKind.Label => CitationReason.CommentNotCarried,
                    _ => throw new ArgumentOutOfRangeException(nameof(cited), citation.Kind, null),
                },
            });
        }
        return list;
    }

    // False only when the journal refused the line of a write that landed: the pass stops there, as a replay does (D120).
    // The row goes at the place kept for it, where one was; landed runs where the value is in the target, or in a dry
    // run would be.
    private async Task<bool> WriteAsync(
        TransferRow row, bool conflict, Func<Task<string?>> write, Func<string?, TransferWrite> line, int? at = null, Action? landed = null)
    {
        void Put(TransferRow put)
        {
            if (at is { } place)
            {
                _rows[place] = put;
            }
            else
            {
                _rows.Add(put);
            }
        }

        var kept = conflict && !keepSource;
        if (dryRun || kept)
        {
            Count(row.Outcome, row.Kind);
            Put(row);
            if (!kept)
            {
                landed?.Invoke();
            }
            return true;
        }
        string? replaced;
        try
        {
            replaced = await write().ConfigureAwait(false);
        }
        catch (GhidraException refused) when (refused is not GhidraServerDiedException)
        {
            Count(Failed, row.Kind);
            Put(row with { Outcome = Failed, Error = refused.Message });
            return true;
        }
        Wrote = true;
        landed?.Invoke();
        Count(row.Outcome, row.Kind);
        Put(row);
        if (record is not null && await record(line(replaced)).ConfigureAwait(false) is { } unrecorded)
        {
            Unrecorded = unrecorded;
            return false;
        }
        return true;
    }

    private void Count(string bucket, string kind, int by = 1)
    {
        if (by != 0)
        {
            _counts[bucket][kind] = _counts[bucket].GetValueOrDefault(kind) + by;
        }
    }

    private static IEnumerable<(CommentType Slot, string Text)> Slots(GhidraComments comments) =>
        Enum.GetValues<CommentType>().Select(slot => (slot, Slot(comments, slot))).Where(c => c.Item2.Length > 0);

    private static string Slot(GhidraComments comments, CommentType slot) => slot switch
    {
        CommentType.Eol => comments.Eol,
        CommentType.Pre => comments.Pre,
        CommentType.Post => comments.Post,
        CommentType.Plate => comments.Plate,
        CommentType.Repeatable => comments.Repeatable,
        _ => throw new ArgumentOutOfRangeException(nameof(slot), slot, null),
    };

    // A row holds a comment as long as somebody wrote it, so a count does not bound a page: it ends where its size does
    // too, and what the rows may take leaves the note its room (D270).
    private Page<TransferRow> PageOfRows(int offset, int limit)
    {
        var page = Paginate.Of(_rows, offset, limit);
        var budget = SizeCut.RowsChars;
        var kept = SizeCut.Fitting(page.Items, ref budget);
        return kept == page.Items.Count
            ? page
            : page with { Items = [.. page.Items.Take(kept)], HasMore = true, NextOffset = page.Offset + kept };
    }

    public object Report(object sourceProgram, object targetProgram, string onConflict, int offset, int limit, string? notice = null) => new
    {
        format = 1,
        source = sourceProgram,
        target = targetProgram,
        dry_run = dryRun,
        completed = Completed,
        on_conflict = onConflict,
        min_instructions = minInstructions,
        source_functions = new
        {
            total = _source?.Functions.Count ?? 0,
            carrying_markup = _carrying,
            matched = _functions[Matched],
            matched_by_callees = _functions[TransferMatching.MatchedByCallees],
            matched_by_call_sites = _functions[TransferMatching.MatchedByCallSites],
            ambiguous = _functions[TransferReason.Ambiguous],
            unmatched = _functions[TransferReason.Unmatched],
            shape_differs = _functions[TransferReason.ShapeDiffers],
            too_short = _functions[TransferReason.TooShort],
            no_code_hash = _functions[TransferReason.NoCodeHash],
        },
        target_functions = new { total = _target?.Functions.Count ?? 0, no_code_hash = _target?.WithoutCodeHash ?? 0 },
        comments_outside_functions = _commentsOutsideFunctions,
        translate_numbers = translateNumbers,
        cited_addresses = new { comments = _citingComments, translated = _citedTranslated, flagged = _citedFlagged },
        applied = _counts[Applied],
        existing = _counts[Existing],
        conflict = _counts[Conflict],
        failed = _counts[Failed],
        unmapped = _counts[Unmapped],
        not_carried = _counts[NotCarried],
        rows = PageOfRows(offset, limit),
        note = TwoProcessors + Note(),
        notice,
    };

    private string Note() =>
        (dryRun
            ? "Nothing was written: applied counts what a pass with dryRun false would write. "
            : "applied is in the target program's JVM; save_program keeps it. ")
        + (Completed ? ""
            : "The journal refused the line of a write that landed, as notice says, and the pass stopped there: that write is "
              + "in the target and has its row. A stop among the functions leaves what follows it in the source's order "
              + "uncounted and without a row: the functions after it, if any, are missing from source_functions, whose "
              + "eight counts, matched to no_code_hash, then add up to less than its total. "
              + "A stop among the names written at the end of the pass, once every function was read, leaves every function "
              + "counted. A name that waited for the end of the pass, to see whether a write would free it, has a not_carried "
              + "row with reason pass_stopped where it is free at the stop or a write the pass did not make could have freed "
              + "it, and reason name_taken where none could. Run the pass again once the journal takes lines. ")
        + "A function is matched when exactly one function on each side has its code_hash, they call the same number of "
        + "functions, and it has at least min_instructions instructions. Equal code_hash is equal instruction text with what "
        + "moves masked, and where a masked operand points is not compared, so a match is strong evidence and not proof: read "
        + "the applied rows before relying on a name. Functions that share a code_hash, and one on each side shorter than "
        + "min_instructions, are matched only on a second evidence, counted apart and named on each of their rows as "
        + "matched_by, with matched_through: callees, where every function one calls or forwards to is matched, the other "
        + "calls exactly those matches, and no other function of that text on either side calls the same; then call_sites, "
        + "where a matched caller calls one from the instruction its match calls the other from. Every call of a matched "
        + "caller is its word on the function it calls, whatever that function's text, and a pair needs every word on "
        + "either of its two to name the other, the two to call as many functions, and what they call, where the pass "
        + "matched it by text or by callees, to be the same in the target. A caller with a call that disagrees with a "
        + "match by text or by callees has no word. matched_through names the callees' entries, or the call sites' "
        + "addresses, in the source, four at most. "
        + (Completed ? "Every source function is counted once under source_functions, and "
            : "Every source function the pass read is counted once under source_functions, and ")
        + (IncludeMatched
            ? "one that is not matched and has no real name and no comment has no row. A row of kind function with outcome "
              + "matched is a matched function no other row is of, with nothing to carry or with all of it in the target "
              + "already: these rows come after all the others, in the source's order, and count under source_functions and "
              + "under no outcome. Each page of rows is a whole pass over both programs. "
            : "one with no real name and no comment has no row. ")
        + "not_carried rows are functions whose markup stayed behind, with "
        + "the candidates where there are any, the functions of that text still unpaired on each side: carry those by hand "
        + "with rename and comment once you know which is which. A function whose text the target has, each such function "
        + "matched to another, is unmatched: the target has none left for it. "
        + "A not_carried row of kind rename with reason name_taken is a matched function whose name another function of the "
        + "target holds at the end of the pass, or at the stop of a pass that stopped, at name_held_by: it is not written "
        + "under either on_conflict, since a name on two functions no longer says which, and either the match or the name "
        + "there is wrong. A name the pass itself took off its holder, by writing the source's over it, is free and is carried. "
        + "conflict means the target holds another real name or another comment there; "
        + (!keepSource ? "the target's stayed. "
            : dryRun ? "with dryRun false the source's goes over it. "
            : "the source's went over it, and the journal line holds what it replaced. ")
        + "A comment's text is written with the addresses of the source it cites placed in the target, where the pass holds "
        + "the place: the entry of a matched function, or an instruction of one. Only a value inside the source's memory is "
        + "an address, in a label as in a number. A default label (FUN_, LAB_, DAT_, SUB_, UNK_, EXT_ or OFF_, then the "
        + "address as the program prints it, with thunk_ before it or the address space inside it or not) is always placed. "
        + "A number may be a constant and is placed only with translateNumbers: 0x and digits, digits and h, $ and four "
        + "digits or more, or as many digits as an address is printed with, which are read as hex whatever they are, a "
        + "decimal number of that length too. An address inside a longer name, a label somebody typed or a decompiler's "
        + "variable, is never rewritten and has reason in_a_name. A row whose text cites an address of the source lists "
        + "cited_addresses, each with its target where the pass holds one, with written where it is rewritten and reason "
        + "where it stands as the source has it, and source_value is the source's text where the pass writes another: read "
        + "the reasons before relying on an address in a carried comment. The cited_addresses counts beside the outcomes "
        + "count what the rows list: a comment found existing has no row and is not counted, and a conflict the target "
        + "keeps shows, and counts, what keep_source would write. A comment that cites a default label with no place "
        + "in the target is written under neither on_conflict, since that label is another place there or none: it has a "
        + "not_carried row with reason cites_unplaced_label, where an address the pass does hold has reason "
        + "comment_not_carried, to write by hand with comment. Once the target holds that text with an address where each "
        + "such label stood, it is existing. A comment in the target that is the source's with fewer of its addresses "
        + "placed is written over as applied, with target_holds saying what it replaces, only where the target's journal "
        + "says a transfer wrote it and nothing changed it since; put there by hand, or with no journal line, it is a "
        + "conflict, which the target keeps unless on_conflict is keep_source. "
        + "Only function names and the comments on a function's instructions are carried: labels, data, types, bookmarks and "
        + "comments outside functions are not.";
}

/// <summary>One write a transfer made in the target, for its journal line.</summary>
/// <param name="Kind">Rename or comment.</param>
/// <param name="Address">Where in the target.</param>
/// <param name="Slot">A comment's type.</param>
/// <param name="Replaced">What the write replaced.</param>
/// <param name="Value">What it wrote.</param>
/// <param name="SourceAddress">Where in the source program the value was.</param>
internal sealed record TransferWrite(string Kind, string Address, string? Slot, string? Replaced, string Value, string SourceAddress);

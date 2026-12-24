using System.ComponentModel;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

public sealed partial class GraphTools
{
    // How much one reply holds, and the reply says what lies past them.
    private const int AnchorTargetCap = 200;
    private const int AnchorRowCap = 1000;

    private const string MakesNoReference =
        "Bytes nothing has decoded make no reference, and find_undefined_code sweeps them for code; a call through a value " +
        "analysis did not resolve makes none either, and flow_gaps lists those as unresolved_call_site";

    private const string NoNameScope =
        "the names of the imports and symbols this program holds: none has a fragment in it, so no reference was looked up";

    private const string ReferencesScope =
        "the references the program records. Code no function holds is among them, and such a row has no " +
        "containing_function. " + MakesNoReference;

    [McpServerTool(Name = "anchors", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "Who calls these APIs. Matches imports and symbols by name substring and returns every incoming " +
        "reference with the function it sits in — the one-step answer for 'which code uses CryptHashData', " +
        "where xrefs needs each target's address and takes one per call. A row's symbol_address is what " +
        "the reference points at, which for a call through a stub such as a PLT entry is the stub. " +
        "A row with no containing_function comes from outside every function, and reference_type says what it is: " +
        "a call or jump from code no function covers, or a pointer in data, which can be the only sign of how its " +
        "target is reached. tail_call true marks a call made by a jump, as a tail call is, so the call site does " +
        "not get control back. A call_site of 'Entry Point' is no address: it is Ghidra's mark that the target is an " +
        "entry point of the program. targets accounts for each address " +
        "this reply looked at, under the first name that matched it, including those with no references: references " +
        "is how many it has, references_returned how many are in matches, and references_listed_earlier how many came " +
        "under another target here, as an import's do under its stub's. Only this reply counts as here, so a reference " +
        "two targets find is a row again in a later reply that holds the other one, and rows added up over replies can " +
        "count it twice. A reply covers at most 200 of matched_targets and holds at most 1000 rows, and " +
        "next_target_offset goes on from there. A target whose rows do not fit after those above is left out, and the " +
        "next reply starts with it. One that still falls short of its references has more than 1000 by itself, and " +
        "xrefs on its xref_address pages them. " + MakesNoReference + ".")]
    public static async Task<object> Anchors(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        [Description("Case-insensitive name fragments to match against imports and symbols, e.g. ['Crypt','Decrypt'].")] string[] apiFragments,
        [Description("Which of the matched targets to start from; next_target_offset gives the next.")] int targetOffset = 0,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        return await AnchorsOf(lease.Session.Client, apiFragments, targetOffset, ct).ConfigureAwait(false);
    }

    internal static async Task<object> AnchorsOf(GhidraClient client, string[] apiFragments, int targetOffset, CancellationToken ct)
    {
        var frags = (apiFragments ?? []).Where(f => !string.IsNullOrWhiteSpace(f)).ToArray();
        if (frags.Length == 0)
        {
            throw new McpException("anchors needs at least one non-empty api fragment");
        }

        var imports = await client.ListImportsAsync(null, ct).ConfigureAwait(false);
        var symbols = await client.ListSymbolsAsync(false, null, ct).ConfigureAwait(false);
        // The question behind this verb is "who calls it", and a bare address does not answer it: a
        // reader still has to resolve every call site to the function it sits in. Fetched once and
        // searched locally rather than a round trip per row.
        var functions = await client.ListFunctionsAsync(ct: ct).ConfigureAwait(false);
        var index = FunctionIndex.Of(functions);

        // Every name that matches is known before any reference is asked for, so the total costs nothing.
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var targets = imports
            .Where(i => !string.IsNullOrEmpty(i.ExternalAddress))
            .Select(i => (i.Name, Address: i.ExternalAddress))
            .Concat(symbols.Where(sym => !string.IsNullOrEmpty(sym.Address)).Select(sym => (sym.Name, sym.Address)))
            .Select(t => (t.Name, t.Address, Fragment: frags.FirstOrDefault(f => t.Name.Contains(f, StringComparison.OrdinalIgnoreCase))))
            .Where(t => t.Fragment is not null && seen.Add(t.Address))
            .ToList();

        targetOffset = Math.Max(0, targetOffset);
        var ledger = new List<object>();
        var rows = new List<object>();
        // An import's references include its stub's, and the stub has a symbol of its own, so two targets
        // can find one reference. Only this reply is looked at: the other target can sit in another one.
        var reported = new HashSet<(string From, string To)>();
        var next = targetOffset;
        string? cut = null;
        string? deferred = null;

        foreach (var (name, address, fragment) in targets.Skip(targetOffset).Take(AnchorTargetCap))
        {
            var refs = await client.GetReferencesToAsync(address, ct).ConfigureAwait(false);
            var listedEarlier = 0;
            var fresh = new List<GhidraReference>();
            var mine = new HashSet<(string From, string To)>();
            foreach (var r in refs)
            {
                if (reported.Contains((r.FromAddress, r.ToAddress)) || !mine.Add((r.FromAddress, r.ToAddress)))
                {
                    listedEarlier++;
                    continue;
                }
                fresh.Add(r);
            }

            // A popular API has thousands of call sites; the target cap alone does not bound the rows. A target
            // that does not fit after the rows of those before it starts the next reply, which has room for all of
            // its rows, where the way on through xrefs is one call per address (D111).
            var room = AnchorRowCap - rows.Count;
            if (fresh.Count > room && rows.Count > 0)
            {
                deferred = name;
                break;
            }
            var taken = fresh.Count > room ? fresh.GetRange(0, room) : fresh;
            foreach (var r in taken)
            {
                reported.Add((r.FromAddress, r.ToAddress));
                rows.Add(new
                {
                    fragment_matched = fragment,
                    symbol = name,
                    // What the reference points at: a stub, for a call that reaches an import through one.
                    symbol_address = r.ToAddress,
                    call_site = r.FromAddress,
                    containing_function = index.Containing(r.FromAddress)?.Name,
                    reference_type = r.ReferenceType,
                    is_call = r.IsCall,
                    tail_call = r.IsTailCall,
                });
            }
            ledger.Add(new
            {
                symbol = name,
                xref_address = address,
                fragment_matched = fragment,
                references = refs.Count,
                references_returned = taken.Count,
                references_listed_earlier = listedEarlier > 0 ? listedEarlier : (int?)null,
            });
            next++;
            if (taken.Count < fresh.Count)
            {
                cut = name;
                break;
            }
        }

        var nextTarget = next < targets.Count ? next : (int?)null;
        return new
        {
            matched_targets = targets.Count,
            target_offset = targetOffset,
            next_target_offset = nextTarget,
            targets = ledger,
            matches = rows,
            notice = AnchorsNotice(targets.Count, targetOffset, nextTarget, cut, deferred),
            // Only where this reply looked at every match: the rows of the others can be in another one (D267).
            absence = rows.Count == 0 && ledger.Count == targets.Count
                ? new { scope = targets.Count == 0 ? NoNameScope : ReferencesScope }
                : null,
        };
    }

    private static string? AnchorsNotice(int matched, int targetOffset, int? nextTarget, string? cut, string? deferred)
    {
        if (targetOffset >= matched && matched > 0)
        {
            return "targetOffset is past the end";
        }
        var cutShort = cut is null
            ? null
            : $"one reply holds {AnchorRowCap} rows, so '{cut}' is short of its references: xrefs on its xref_address pages them.";
        var goOn = nextTarget is null
            ? null
            : deferred is null
                ? $"targetOffset {nextTarget} goes on with the next target."
                : $"'{deferred}' did not fit after the rows above, so targetOffset {nextTarget} starts the next reply with it.";
        return cutShort is null || goOn is null ? cutShort ?? goOn : cutShort + " " + goOn;
    }
}

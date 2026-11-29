using Const24.GhidraSharp.Protocol;

namespace Const24.GhidraSharp;

public sealed partial class GhidraClient
{
    /// <summary>
    /// Escape hatch: run a GhidraScript file against the current program and capture its output.
    /// For the long tail the typed API does not cover — untyped by design. What a script changes stays in memory, on
    /// any open program, as a typed write does, and a script cannot save it: its own save of the current program throws
    /// on every open, on a program that can be saved too, because a script runs inside a transaction. Save with
    /// <see cref="SaveProgramAsync"/> once the script has returned.
    /// </summary>
    /// <param name="scriptPath">
    /// Path to a GhidraScript file (<c>.java</c>, <c>.py</c>, …). A <c>.java</c> file is compiled on its own, so a class it
    /// uses from another file in its folder belongs in this file.
    /// </param>
    /// <param name="args">Arguments passed to the script (available via its <c>getScriptArgs()</c>).</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, the script is missing, or it threw.</exception>
    public async Task<ScriptOutput> RunScriptAsync(string scriptPath, IEnumerable<string>? args = null, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(scriptPath);
        var request = new RunScriptRequest { ScriptPath = scriptPath };
        if (args is not null)
        {
            request.Args.AddRange(args);
        }
        var reply = await _client.RunScriptAsync(request, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraScriptFailedException(
                $"RunScript failed: {reply.Error}", ToScriptEffects(reply.Effects), reply.Stdout, reply.Stderr, reply.Stack);
        }
        return new ScriptOutput { Stdout = reply.Stdout, Stderr = reply.Stderr, Effects = ToScriptEffects(reply.Effects) };
    }

    private static ScriptEffects? ToScriptEffects(Protocol.ScriptEffects? wire) => wire is null ? null : new ScriptEffects
    {
        Counts = wire.Counts.ToDictionary(c => c.Key, c => checked((int)c.Value), StringComparer.Ordinal),
        Rows = [.. wire.Rows.Select(r => new ScriptEffectRow
        {
            Kind = r.Kind,
            Address = r.Address,
            OldValue = r.OldValue,
            NewValue = r.NewValue,
            CommentSlot = r.CommentSlot,
        })],
        Complete = wire.Complete,
        RowsDropped = checked((int)wire.RowsDropped),
    };

    /// <summary>
    /// Count what the program's call and flow records cannot show: over the functions holding <paramref name="addresses"/>,
    /// or over the whole program when there are none.
    /// </summary>
    /// <param name="addresses">Any address in each function to count over; an import counts for nothing.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, or an address cannot be read.</exception>
    public Task<FlowGaps> GetFlowGapsAsync(IReadOnlyList<string>? addresses = null, CancellationToken ct = default) =>
        GetFlowGapsAsync(addresses, null, ct);

    /// <summary>
    /// Count what the program's call and flow records cannot show, and decode the places that did not decode under
    /// languages of the caller's choosing beside the other variants of the program's processor.
    /// </summary>
    /// <param name="addresses">Any address in each function to count over; none counts the whole program.</param>
    /// <param name="languageIds">
    /// Languages of any processor, byte order or size; each gets a row in <see cref="FlowGaps.DecodedByVariants"/>,
    /// a count of 0 included.
    /// </param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, an address cannot be read, or no language has an id named.</exception>
    public async Task<FlowGaps> GetFlowGapsAsync(
        IReadOnlyList<string>? addresses, IReadOnlyList<string>? languageIds, CancellationToken ct = default)
    {
        var request = new FlowGapsRequest();
        if (addresses is not null)
        {
            request.Addresses.AddRange(addresses);
        }
        if (languageIds is not null)
        {
            request.LanguageIds.AddRange(languageIds);
        }
        var reply = await _client.GetFlowGapsAsync(request, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"GetFlowGaps failed: {reply.Error}");
        }
        return new FlowGaps
        {
            UnresolvedComputedJumps = checked((int)reply.UnresolvedComputedJumps),
            UnresolvedComputedJumpSamples = [.. reply.UnresolvedComputedJumpSamples],
            UnresolvedCallSites = checked((int)reply.UnresolvedCallSites),
            UnresolvedCallSiteSamples = [.. reply.UnresolvedCallSiteSamples],
            UnattributedCallRefs = checked((int)reply.UnattributedCallRefs),
            UndecodableFlowTargets = checked((int)reply.UndecodableFlowTargets),
            UndecodableFlowSamples = [.. reply.UndecodableFlowSamples],
            UndecodableFillTargets = checked((int)reply.UndecodableFillTargets),
            DecodedByVariants = [.. reply.DecodedByVariants.Select(v => new VariantDecodes
            {
                LanguageId = v.LanguageId,
                FlowTargets = checked((int)v.FlowTargets),
            })],
            DecodedUnderContext = [.. reply.DecodedUnderContext.Select(c => new ContextDecodes
            {
                Field = c.Field,
                Value = c.Value,
                FlowTargets = checked((int)c.FlowTargets),
            })],
            FlowsIntoInstructions = checked((int)reply.FlowsIntoInstructions),
            FlowsIntoInstructionSamples = [.. reply.FlowsIntoInstructionSamples],
            MisalignedInstructions = checked((int)reply.MisalignedInstructions),
            MisalignedInstructionSamples = [.. reply.MisalignedInstructionSamples],
            InstructionAlignment = checked((int)reply.InstructionAlignment),
            CallsIntoNoFunction = checked((int)reply.CallsIntoNoFunction),
            CallsIntoNoFunctionSamples = [.. reply.CallsIntoNoFunctionSamples],
        };
    }

    /// <summary>
    /// The gaps <see cref="GetFlowGapsAsync(IReadOnlyList{string}?, CancellationToken)"/> counts, at the instructions
    /// of an address range, a page at a time in address order.
    /// </summary>
    /// <param name="kinds">Which kinds to list, as <see cref="FlowGapSite.Kind"/> names them; none lists every kind.</param>
    /// <param name="start">The first address walked (hex); <c>null</c> for the program's lowest.</param>
    /// <param name="end">The last address walked (hex); <c>null</c> for the program's highest.</param>
    /// <param name="limit">Rows per page, at most 1000; 0 or less takes the server's default of 100.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, a kind is unknown, an address is invalid, or the range runs backwards.</exception>
    /// <returns>One page, with where the next starts.</returns>
    public async Task<FlowGapSitePage> ListFlowGapSitesAsync(
        IReadOnlyList<string>? kinds = null, string? start = null, string? end = null, int limit = 0, CancellationToken ct = default)
    {
        var request = new FlowGapSitesRequest { Start = start ?? "", End = end ?? "", Limit = limit <= 0 ? 0u : (uint)limit };
        if (kinds is not null)
        {
            request.Kinds.AddRange(kinds);
        }
        var reply = await _client.ListFlowGapSitesAsync(request, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"ListFlowGapSites failed: {reply.Error}");
        }
        return new FlowGapSitePage
        {
            Sites = [.. reply.Sites.Select(site => new FlowGapSite
            {
                Kind = site.Kind,
                Address = site.Address,
                FunctionEntry = site.FunctionEntry.Length == 0 ? null : site.FunctionEntry,
                FunctionName = site.FunctionEntry.Length == 0 ? null : site.FunctionName,
                Target = site.Target.Length == 0 ? null : site.Target,
            })],
            NextStart = reply.NextStart.Length == 0 ? null : reply.NextStart,
        };
    }
}

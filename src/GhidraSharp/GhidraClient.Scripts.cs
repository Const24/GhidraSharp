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
        var request = new RunScriptRequest { ScriptPath = OnDisk(scriptPath) };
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
    public async Task<FlowGaps> GetFlowGapsAsync(IReadOnlyList<string>? addresses = null, CancellationToken ct = default)
    {
        var request = new FlowGapsRequest();
        if (addresses is not null)
        {
            request.Addresses.AddRange(addresses);
        }
        var reply = await _client.GetFlowGapsAsync(request, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"GetFlowGaps failed: {reply.Error}");
        }
        return new FlowGaps
        {
            UnresolvedComputedJumps = checked((int)reply.UnresolvedComputedJumps),
            UnresolvedCallSites = checked((int)reply.UnresolvedCallSites),
            UnattributedCallRefs = checked((int)reply.UnattributedCallRefs),
            UndecodableFlowTargets = checked((int)reply.UndecodableFlowTargets),
            UndecodableFlowSamples = [.. reply.UndecodableFlowSamples],
            DecodedByVariants = [.. reply.DecodedByVariants.Select(v => new VariantDecodes
            {
                LanguageId = v.LanguageId,
                FlowTargets = checked((int)v.FlowTargets),
            })],
        };
    }
}

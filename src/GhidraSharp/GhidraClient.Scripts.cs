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
        // Over functions these say nothing of the program, and 0 would read as a count nobody made.
        var whole = request.Addresses.Count == 0;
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
            ContextTriedTargets = checked((int)reply.ContextTriedTargets),
            InstructionsOutsideFunctions = whole ? checked((int)reply.InstructionsOutsideFunctions) : null,
            RunsOutsideFunctions = whole ? checked((int)reply.RunsOutsideFunctions) : null,
            RunsOutsideFunctionsSamples = whole ? [.. reply.RunsOutsideFunctionsSamples] : null,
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
                TargetFunctionEntry = site.TargetFunctionEntry.Length == 0 ? null : site.TargetFunctionEntry,
                TargetFunctionName = site.TargetFunctionEntry.Length == 0 ? null : site.TargetFunctionName,
            })],
            NextStart = reply.NextStart.Length == 0 ? null : reply.NextStart,
        };
    }

    /// <summary>
    /// Runs of bytes the listing holds as nothing, in initialized executable memory, that read as instructions from
    /// their start to one that ends a flow: code no flow reached, as a lead and not a verdict, since on a dense
    /// instruction set data reads that way too. Fill, one value repeated over 16 bytes or more, is never a run.
    /// </summary>
    /// <param name="start">The first address swept (hex); <c>null</c> for the program's lowest.</param>
    /// <param name="end">The last address swept (hex); <c>null</c> for the program's highest.</param>
    /// <param name="minInstructions">
    /// The fewest instructions a run holds, the one that ends it and its delay slots counted, at most 4096; 0 or less
    /// takes the server's default of 3.
    /// </param>
    /// <param name="limit">Rows per page, at most 1000; 0 or less takes the server's default of 100.</param>
    /// <param name="countAll">
    /// False, the sweep stops at the first run past a full page, or, meeting none, once it has read as many instructions
    /// as one call reads, so a page costs what its runs and the next cost to find, one call's reading at most.
    /// True, it goes on past a full page, to the end of the range or to as many instructions as one call reads, and
    /// <see cref="UndefinedCodePage.Total"/> counts every run it met: seconds on megabytes of undefined bytes.
    /// </param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, an address is invalid, the range runs backwards, or a number is out of range.</exception>
    /// <returns>One page, with how many runs the sweep found, where it stopped and where the next page starts.</returns>
    public async Task<UndefinedCodePage> FindUndefinedCodeAsync(
        string? start = null, string? end = null, int minInstructions = 0, int limit = 0, bool countAll = false,
        CancellationToken ct = default)
    {
        var reply = await _client.FindUndefinedCodeAsync(
            new UndefinedCodeRequest
            {
                Start = start ?? "",
                End = end ?? "",
                MinInstructions = minInstructions <= 0 ? 0u : (uint)minInstructions,
                Limit = limit <= 0 ? 0u : (uint)limit,
                CountAll = countAll,
            },
            cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"FindUndefinedCode failed: {reply.Error}");
        }
        return new UndefinedCodePage
        {
            Runs = [.. reply.Runs.Select(run => new UndefinedCodeRun
            {
                Address = run.Address,
                Length = run.Length,
                Instructions = checked((int)run.Instructions),
                EndsWith = run.EndsWith,
            })],
            NextStart = reply.NextStart.Length == 0 ? null : reply.NextStart,
            Total = checked((int)reply.Total),
            Complete = reply.Complete,
            StoppedAt = reply.StoppedAt.Length == 0 ? null : reply.StoppedAt,
        };
    }

    /// <summary>
    /// Count the instructions of a range on the server: by mnemonic, the ones another language reads where the
    /// program's reads none, and the values loaded from addresses the instructions fix, by value range.
    /// </summary>
    /// <param name="start">The first address counted (hex); <c>null</c> for the program's lowest.</param>
    /// <param name="end">The last address counted (hex); <c>null</c> for the program's highest.</param>
    /// <param name="languageId">The language to read the bytes under; <c>null</c> for the program's own.</param>
    /// <param name="walk">
    /// <c>listing</c>, the instructions the listing holds, or <c>bytes</c>, every initialized executable byte the
    /// listing does not hold as data, read as instructions; <c>null</c> takes listing with no language named and
    /// bytes with one.
    /// </param>
    /// <param name="valueBits">
    /// How many low bits one range of loaded values spans, at most 64; 0 or less takes the server's default of 16.
    /// </param>
    /// <param name="limit">Rows in each list, at most 1000; 0 or less takes the server's default of 100.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">
    /// No program is open, no language has the id, an address is invalid, the walk is unknown or is the listing under
    /// another language, or the language's address space does not hold the range.
    /// </exception>
    public async Task<InstructionCensus> GetInstructionCensusAsync(
        string? start = null,
        string? end = null,
        string? languageId = null,
        string? walk = null,
        int valueBits = 0,
        int limit = 0,
        CancellationToken ct = default)
    {
        var reply = await _client.GetInstructionCensusAsync(
            new InstructionCensusRequest
            {
                Start = start ?? "",
                End = end ?? "",
                LanguageId = languageId ?? "",
                Walk = walk ?? "",
                ValueBits = valueBits <= 0 ? 0u : (uint)valueBits,
                Limit = limit <= 0 ? 0u : (uint)limit,
            },
            cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"GetInstructionCensus failed: {reply.Error}");
        }
        static MnemonicCount Row(CensusMnemonic row) =>
            new() { Mnemonic = row.Mnemonic, Count = checked((long)row.Count), Samples = [.. row.Samples] };
        return new InstructionCensus
        {
            LanguageId = reply.LanguageId,
            Walk = reply.Walk,
            Alignment = checked((int)reply.Alignment),
            Instructions = checked((long)reply.Instructions),
            InstructionBytes = checked((long)reply.InstructionBytes),
            UndecodableBytes = checked((long)reply.UndecodableBytes),
            FillBytes = checked((long)reply.FillBytes),
            DataBytes = checked((long)reply.DataBytes),
            MisalignedInstructions = checked((long)reply.MisalignedInstructions),
            MnemonicsTotal = checked((int)reply.MnemonicsTotal),
            Mnemonics = [.. reply.Mnemonics.Select(Row)],
            VariantOnlyInstructions = checked((long)reply.VariantOnlyInstructions),
            VariantOnlyMnemonics = checked((int)reply.VariantOnlyMnemonics),
            VariantOnly = [.. reply.VariantOnly.Select(Row)],
            Loads = checked((long)reply.Loads),
            LoadsWithoutValue = checked((long)reply.LoadsWithoutValue),
            ValueRangesTotal = checked((int)reply.ValueRangesTotal),
            ValueRanges = [.. reply.ValueRanges.Select(range => new LoadedValueRange
            {
                Start = range.Start,
                End = range.End,
                Loads = checked((long)range.Loads),
                Samples = [.. range.Samples.Select(load => new FixedAddressLoad
                {
                    Address = load.Address,
                    ReadAddress = load.ReadAddress,
                    Value = load.Value,
                    Size = checked((int)load.Size),
                })],
            })],
            NextStart = reply.NextStart.Length == 0 ? null : reply.NextStart,
        };
    }
}

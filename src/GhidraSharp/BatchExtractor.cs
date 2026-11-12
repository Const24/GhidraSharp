using System.Security.Cryptography;
using System.Text;

namespace Const24.GhidraSharp;

/// <summary>
/// One binary's outcome from a <see cref="BatchExtractor"/> run.
/// </summary>
/// <param name="Path">The source binary path.</param>
/// <param name="OutputStem">The output-file stem: the binary's file name, plus a short path-hash suffix when two inputs share a name.</param>
/// <param name="LanguageId">Ghidra language id detected on import (empty on failure).</param>
/// <param name="FunctionCount">Functions this program defines; imported functions are not counted.</param>
/// <param name="DecompiledOk">Functions decompiled successfully.</param>
/// <param name="SymbolCount">Symbols written to <c>&lt;name&gt;.symbols.tsv</c>.</param>
/// <param name="AnchorHits">Anchor-API call sites written to <c>&lt;name&gt;.anchors.tsv</c>.</param>
/// <param name="Error">Failure message, or <c>null</c> on success.</param>
/// <param name="Failures">One row per item that failed, as in <c>&lt;name&gt;.failures.tsv</c>.</param>
public sealed record BinaryExtractSummary(
    string Path,
    string OutputStem,
    string LanguageId,
    int FunctionCount,
    int DecompiledOk,
    int SymbolCount,
    int AnchorHits,
    string? Error,
    IReadOnlyList<ExtractFailure> Failures)
{
    /// <summary>Whether this binary was extracted without error — the success signal, matching
    /// <see cref="PoolResult{T}.IsSuccess"/>; <see cref="Error"/> carries the reason when false. A binary can
    /// succeed with rows in <see cref="Failures"/>: a function or a symbol failing does not fail its binary.</summary>
    public bool IsSuccess => Error is null;

    /// <summary>Functions with no C in <c>&lt;name&gt;.c</c>: those with a row in <see cref="Failures"/>.</summary>
    public int DecompiledFailed => Failures.Count(f => f.Kind == ExtractFailureKind.Function);
}

/// <summary>What a row of <c>&lt;name&gt;.failures.tsv</c> is about.</summary>
public enum ExtractFailureKind
{
    /// <summary>The whole binary. Its row has no address or name, and <see cref="BinaryExtractSummary.Error"/> holds the same reason.</summary>
    Binary,

    /// <summary>A function the decompile sweep refused or did not reach.</summary>
    Function,

    /// <summary>A symbol the anchor scan could not ask about, so <c>&lt;name&gt;.anchors.tsv</c> says nothing of its call sites.</summary>
    Symbol,
}

/// <summary>One item a <see cref="BatchExtractor"/> run failed on, and why.</summary>
/// <param name="Kind">What failed.</param>
/// <param name="Address">Where it is, as the server prints it; empty for a <see cref="ExtractFailureKind.Binary"/> row.</param>
/// <param name="Name">The function's or the symbol's name; empty for a <see cref="ExtractFailureKind.Binary"/> row.</param>
/// <param name="Reason">What the server or the transport said, whole. The file holds it on one line.</param>
public sealed record ExtractFailure(ExtractFailureKind Kind, string Address, string Name, string Reason);

/// <summary>
/// Options controlling what <see cref="BatchExtractor"/> emits per binary. Each of the three
/// artifacts is independently toggleable; the two with their own knobs group them here.
/// <c>&lt;stem&gt;.failures.tsv</c> is not among them, as it is what says how far the three can be trusted.
/// </summary>
public sealed record BatchExtractorOptions
{
    /// <summary>Whole-binary C decompile to <c>&lt;stem&gt;.c</c> — whether to emit it and its per-function timeout.</summary>
    public DecompileOptions Decompile { get; init; } = new();

    /// <summary>Emit the symbol table to <c>&lt;stem&gt;.symbols.tsv</c> (the naming oracle: address → name → type → source).</summary>
    public bool Symbols { get; init; } = true;

    /// <summary>Mechanical data-path coverage in <c>&lt;stem&gt;.anchors.tsv</c> — whether to emit it and which APIs count as anchors.</summary>
    public AnchorOptions Anchors { get; init; } = new();
}

/// <summary>Whole-binary decompile settings for <see cref="BatchExtractor"/>.</summary>
public sealed record DecompileOptions
{
    /// <summary>Emit a whole-binary C decompile to <c>&lt;stem&gt;.c</c>.</summary>
    public bool Enabled { get; init; } = true;

    /// <summary>Per-function decompiler timeout in seconds (0 = server default).</summary>
    public int TimeoutSeconds { get; init; }
}

/// <summary>Anchor-API coverage settings for <see cref="BatchExtractor"/>.</summary>
public sealed record AnchorOptions
{
    /// <summary>
    /// Emit mechanical data-path coverage to <c>&lt;stem&gt;.anchors.tsv</c>: for every symbol whose name contains an
    /// entry of <see cref="Apis"/>, list each referencing call site and the function that contains it. This is a
    /// deterministic "did I find every data-path function?" check that does not depend on a model's judgment.
    /// </summary>
    public bool Enabled { get; init; } = true;

    /// <summary>
    /// API-name fragments that mark a data path (file I/O, crypto, registry, sockets, devices). An import or a symbol
    /// counts as an anchor when its name contains any of these (case-insensitive). An import's name is the one
    /// <see cref="GhidraClient.ListImportsAsync"/> gives, with its namespaces, so <c>ostream::put</c> finds a C++
    /// import; a symbol's is its own, without them. An address two names lead to is one anchor, under the import's.
    /// </summary>
    public IReadOnlyCollection<string> Apis { get; init; } = DefaultApis;

    /// <summary>The default anchor-API set: file I/O + WinCrypt + registry + sockets + device calls.</summary>
    public static readonly IReadOnlyCollection<string> DefaultApis =
    [
        "CreateFile", "ReadFile", "WriteFile", "fopen", "fread", "fwrite", "_read", "MapViewOfFile", "GetModuleFileName",
        "CryptDecrypt", "CryptEncrypt", "CryptDeriveKey", "CryptAcquireContext", "CryptCreateHash", "CryptHashData",
        "CryptImportKey", "CryptGenKey", "CryptGenRandom",
        "RegOpenKey", "RegQueryValue", "RegCreateKey", "RegSetValue",
        "socket", "connect", "send", "recv", "WSAStartup",
        "PassThru",
    ];
}

/// <summary>
/// Batch reverse-engineering extractor: runs a set of binaries through a <see cref="GhidraServerPool"/> (process-level
/// parallelism) and, per binary, writes a whole-binary C decompile, a symbol-table TSV (the authors' own names — a
/// naming oracle for non-stripped MFC/C++ images), a mechanical anchor-API call-site coverage TSV, and a TSV with one
/// row per item that failed. Generic across architectures; the anchor set defaults to Windows data-path APIs and is
/// overridable.
/// </summary>
public static class BatchExtractor
{
    /// <summary>
    /// Extract every binary in <paramref name="binaryPaths"/> into <paramref name="outDir"/>, distributing the work
    /// across <paramref name="pool"/>. Each binary is imported+analyzed on one pooled server, its artifacts written,
    /// then its program is closed so the server can take the next. A binary, function or symbol that fails is a row in
    /// the returned summary and in <c>&lt;name&gt;.failures.tsv</c>, and does not abort the batch.
    /// </summary>
    /// <param name="pool">The server pool to run on (caller owns and disposes it).</param>
    /// <param name="binaryPaths">The binaries to process.</param>
    /// <param name="outDir">Output directory (created if missing); files are <c>&lt;name&gt;.c</c> / <c>.symbols.tsv</c> / <c>.anchors.tsv</c> / <c>.failures.tsv</c>.</param>
    /// <param name="options">What to emit; defaults to all three artifacts and the default anchor set.</param>
    /// <param name="progress">Optional progress reporter, fired as each binary completes.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>One <see cref="BinaryExtractSummary"/> per input path, in input order.</returns>
    public static async Task<IReadOnlyList<BinaryExtractSummary>> RunAsync(
        GhidraServerPool pool,
        IEnumerable<string> binaryPaths,
        string outDir,
        BatchExtractorOptions? options = null,
        IProgress<PoolProgress>? progress = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(pool);
        ArgumentNullException.ThrowIfNull(binaryPaths);
        ArgumentException.ThrowIfNullOrWhiteSpace(outDir);
        options ??= new BatchExtractorOptions();
        Directory.CreateDirectory(outDir);

        var paths = binaryPaths as IReadOnlyList<string> ?? [.. binaryPaths];

        // Output stems: a unique basename keeps its name; a basename shared by 2+ inputs
        // (routine when sweeping per-model / per-version folders) gets a short path-hash
        // suffix, so same-named binaries from different folders don't overwrite each other's
        // <name>.c / .symbols.tsv / .anchors.tsv.
        var basenameCounts = paths
            .GroupBy(p => Path.GetFileName(p), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);
        string StemFor(string p)
        {
            var b = Path.GetFileName(p);
            return basenameCounts[b] > 1 ? $"{b}_{ShortHash(p)}" : b;
        }

        var byIndex = new BinaryExtractSummary?[paths.Count];
        var recorded = new List<ExtractFailure>[paths.Count];
        var results = await pool.ForEachAsync(
            Enumerable.Range(0, paths.Count),
            async (client, idx, token) =>
            {
                // A retry starts over, and what it writes replaces what the attempt before it wrote.
                recorded[idx] = [];
                byIndex[idx] = await ExtractOneAsync(client, paths[idx], StemFor(paths[idx]), outDir, options, recorded[idx], token).ConfigureAwait(false);
            },
            progress,
            ct).ConfigureAwait(false);

        // A binary whose body threw has no summary of its own — build one from the pool's
        // recorded error (the pool has already restarted the slot and retried once if the
        // server process died; only an unhealable failure lands here).
        var summaries = new BinaryExtractSummary[paths.Count];
        for (var i = 0; i < paths.Count; i++)
        {
            summaries[i] = byIndex[i]
                ?? await FailedBinaryAsync(paths[i], StemFor(paths[i]), outDir, recorded[i], results[i].Error?.Message ?? "no result", ct).ConfigureAwait(false);
        }
        return summaries;
    }

    // What an attempt recorded before it threw stays: the artifacts it wrote have those holes.
    internal static async Task<BinaryExtractSummary> FailedBinaryAsync(
        string path, string stem, string outDir, IReadOnlyList<ExtractFailure> recorded, string reason, CancellationToken ct)
    {
        List<ExtractFailure> failures = [.. recorded, new ExtractFailure(ExtractFailureKind.Binary, "", "", reason)];
        var error = reason;
        // The directory may be why the binary failed, and every other binary's summary still has to come back.
        try { await WriteFailuresAsync(outDir, stem, failures, ct).ConfigureAwait(false); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            error = $"{reason} Its row in {stem}.failures.tsv could not be written: {ex.Message}";
        }
        return new BinaryExtractSummary(path, stem, "", 0, 0, 0, 0, error, failures);
    }

    // Exceptions escape deliberately: the pool needs to see them to detect a dead server
    // and restart the slot; RunAsync maps them into failure summaries afterwards.
    internal static async Task<BinaryExtractSummary> ExtractOneAsync(
        GhidraClient client, string path, string name, string outDir, BatchExtractorOptions options, List<ExtractFailure> failures, CancellationToken ct)
    {
        try
        {
            var info = await client.OpenProgramAsync(path, analyze: true, ct: ct).ConfigureAwait(false);
            var funcs = await client.ListFunctionsAsync(includeCalls: false, ct).ConfigureAwait(false);

            // Symbols are needed for both the oracle and the anchor scan — fetch once.
            var syms = options.Symbols || options.Anchors.Enabled
                ? await client.ListSymbolsAsync(includeDynamic: false, ct: ct).ConfigureAwait(false)
                : [];

            if (options.Symbols)
            {
                var sb = new StringBuilder("address\tname\ttype\tsource\n");
                foreach (var s in syms)
                {
                    sb.Append(s.Address).Append('\t').Append(s.Name).Append('\t').Append(s.SymbolType).Append('\t').Append(s.Source).Append('\n');
                }

                await WriteArtifactAsync(Path.Combine(outDir, name + ".symbols.tsv"), sb.ToString(), ct).ConfigureAwait(false);
            }

            var okc = 0;
            if (options.Decompile.Enabled)
            {
                var sb = new StringBuilder();
                sb.Append("// ").Append(name).Append(" (").Append(info.LanguageId)
                  .Append(") base=0x").Append(info.ImageBase)
                  .Append(" functions=").Append(info.FunctionCount).Append('\n').Append('\n');
                var decompiled = new HashSet<string>();
                var refused = new Dictionary<string, string>();
                var unattributed = new List<string>();
                await foreach (var d in client.DecompileManyAsync(all: true, timeoutSeconds: options.Decompile.TimeoutSeconds, ct: ct).ConfigureAwait(false))
                {
                    if (d.IsSuccess)
                    {
                        sb.Append("// -- fn @").Append(d.EntryPoint).Append("  ").Append(d.Signature).Append(" --\n")
                          .Append(d.CCode.TrimEnd()).Append('\n').Append('\n');
                        decompiled.Add(d.EntryPoint);
                        okc++;
                    }
                    else if (d.EntryPoint.Length > 0)
                    {
                        refused[d.EntryPoint] = d.Error;
                    }
                    else
                    {
                        unattributed.Add(d.Error);
                    }
                }
                await WriteArtifactAsync(Path.Combine(outDir, name + ".c"), sb.ToString(), ct).ConfigureAwait(false);

                // A recycle failure ends the stream cleanly, after one failure with no address, so a function can
                // be missing with nothing said about it. The list names them all, as the sweep walks the same functions.
                var unanswered = unattributed.Count > 0
                    ? string.Join("; ", unattributed.Distinct())
                    : "the decompile stream ended without answering for this function";
                failures.AddRange(funcs
                    .Where(f => !decompiled.Contains(f.EntryPoint))
                    .Select(f => new ExtractFailure(
                        ExtractFailureKind.Function, f.EntryPoint, f.Name, refused.GetValueOrDefault(f.EntryPoint, unanswered))));
            }

            var anchorHits = 0;
            if (options.Anchors.Enabled)
            {
                var index = FunctionIndex.Of(funcs);
                var sb = new StringBuilder("api\tapi_addr\tcall_site\tcontaining_fn\n");
                // An import comes first under the name ListImportsAsync gives it, namespaces and all, which no symbol
                // has. Its own symbol has its address and is the same target.
                var imports = await client.ListImportsAsync(null, ct).ConfigureAwait(false);
                var looked = new HashSet<string>(StringComparer.Ordinal);
                var targets = imports
                    .Where(i => !string.IsNullOrEmpty(i.ExternalAddress))
                    .Select(i => (i.Name, Address: i.ExternalAddress))
                    .Concat(syms.Select(s => (s.Name, s.Address)))
                    .Where(t => options.Anchors.Apis.Any(a => t.Name.Contains(a, StringComparison.OrdinalIgnoreCase)) && looked.Add(t.Address))
                    .ToList();
                // An import's references include its stub's, and the stub has a symbol of its own.
                var written = new HashSet<(string From, string To)>();
                foreach (var (api, address) in targets)
                {
                    IReadOnlyList<GhidraReference> refs;
                    // A symbol the server refuses to answer for fails alone; a transport
                    // failure (inner RpcException) is the server's, and escapes to the pool.
                    try { refs = await client.GetReferencesToAsync(address, ct).ConfigureAwait(false); }
                    catch (GhidraException ex) when (ex.InnerException is not Grpc.Core.RpcException)
                    {
                        failures.Add(new ExtractFailure(ExtractFailureKind.Symbol, address, api, ex.Message));
                        continue;
                    }
                    foreach (var r in refs)
                    {
                        if (!written.Add((r.FromAddress, r.ToAddress)))
                        {
                            continue;
                        }
                        sb.Append(api).Append('\t').Append(r.ToAddress).Append('\t').Append(r.FromAddress).Append('\t')
                          .Append(index.Containing(r.FromAddress)?.Name ?? "").Append('\n');
                        anchorHits++;
                    }
                }
                await WriteArtifactAsync(Path.Combine(outDir, name + ".anchors.tsv"), sb.ToString(), ct).ConfigureAwait(false);
            }

            await WriteFailuresAsync(outDir, name, failures, ct).ConfigureAwait(false);
            return new BinaryExtractSummary(path, name, info.LanguageId, info.FunctionCount, okc, syms.Count, anchorHits, null, failures);
        }
        finally
        {
            // Fresh bounded token: the batch's own token is typically already canceled
            // when cleanup runs, and the close is what releases the program's on-disk lock.
            using var closeCts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            try { await client.CloseProgramAsync(closeCts.Token).ConfigureAwait(false); } catch { /* best effort */ }
        }
    }

    // Written with only its header when nothing failed: no file then means this run did not finish the binary.
    private static Task WriteFailuresAsync(string outDir, string stem, IEnumerable<ExtractFailure> failures, CancellationToken ct)
    {
        var sb = new StringBuilder("kind\taddress\tname\treason\n");
        foreach (var f in failures)
        {
            sb.Append(f.Kind.ToString().ToLowerInvariant()).Append('\t').Append(f.Address).Append('\t').Append(f.Name).Append('\t')
              .AppendJoin(' ', f.Reason.Split(['\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)).Append('\n');
        }

        return WriteArtifactAsync(Path.Combine(outDir, stem + ".failures.tsv"), sb.ToString(), ct);
    }

    private static string ShortHash(string s) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s)))[..8].ToLowerInvariant();

    // Write via a temp file and move: a run canceled or killed mid-write otherwise leaves a
    // truncated .c/.tsv that looks exactly like a complete one, and the output directory is the only
    // durable record — the summaries live in memory. A half-file read as whole is a silent wrong answer.
    private static async Task WriteArtifactAsync(string path, string content, CancellationToken ct)
    {
        var temp = path + ".partial";
        await File.WriteAllTextAsync(temp, content, ct).ConfigureAwait(false);
        File.Move(temp, path, overwrite: true);
    }
}

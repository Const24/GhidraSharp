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
/// <param name="DecompiledFailed">Functions whose decompilation failed.</param>
/// <param name="SymbolCount">Symbols written to <c>&lt;name&gt;.symbols.tsv</c>.</param>
/// <param name="AnchorHits">Anchor-API call sites written to <c>&lt;name&gt;.anchors.tsv</c>.</param>
/// <param name="Error">Failure message, or <c>null</c> on success.</param>
public sealed record BinaryExtractSummary(
    string Path,
    string OutputStem,
    string LanguageId,
    int FunctionCount,
    int DecompiledOk,
    int DecompiledFailed,
    int SymbolCount,
    int AnchorHits,
    string? Error)
{
    /// <summary>Whether this binary was extracted without error — the success signal, matching
    /// <see cref="PoolResult{T}.IsSuccess"/>; <see cref="Error"/> carries the reason when false.</summary>
    public bool IsSuccess => Error is null;
}

/// <summary>
/// Options controlling what <see cref="BatchExtractor"/> emits per binary. Each of the three
/// artifacts is independently toggleable; the two with their own knobs group them here.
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
    /// deterministic "did I find every data-path function?" check that does not depend on a model's judgement.
    /// </summary>
    public bool Enabled { get; init; } = true;

    /// <summary>
    /// API-name fragments that mark a data path (file I/O, crypto, registry, sockets, J2534). A symbol counts as an
    /// anchor when its name contains any of these (case-insensitive).
    /// </summary>
    public IReadOnlyCollection<string> Apis { get; init; } = DefaultApis;

    /// <summary>The default anchor-API set: file I/O + WinCrypt + registry + sockets + J2534 PassThru.</summary>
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
/// naming oracle for non-stripped MFC/C++ images), and a mechanical anchor-API call-site coverage TSV. Generic across
/// architectures; the anchor set defaults to Windows data-path APIs and is overridable.
/// </summary>
public static class BatchExtractor
{
    /// <summary>
    /// Extract every binary in <paramref name="binaryPaths"/> into <paramref name="outDir"/>, distributing the work
    /// across <paramref name="pool"/>. Each binary is imported+analyzed on one pooled server, its artifacts written,
    /// then its program is closed so the server can take the next. Per-binary failures are captured in the returned
    /// summary (never abort the batch).
    /// </summary>
    /// <param name="pool">The server pool to run on (caller owns and disposes it).</param>
    /// <param name="binaryPaths">The binaries to process.</param>
    /// <param name="outDir">Output directory (created if missing); files are <c>&lt;name&gt;.c</c> / <c>.symbols.tsv</c> / <c>.anchors.tsv</c>.</param>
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
        var results = await pool.ForEachAsync(
            Enumerable.Range(0, paths.Count),
            async (client, idx, token) => byIndex[idx] = await ExtractOneAsync(client, paths[idx], StemFor(paths[idx]), outDir, options, token),
            progress,
            ct).ConfigureAwait(false);

        // A binary whose body threw has no summary of its own — build one from the pool's
        // recorded error (the pool has already restarted the slot and retried once if the
        // server process died; only an unhealable failure lands here).
        return [.. results.Select((r, i) =>
            byIndex[i] ?? new BinaryExtractSummary(
                paths[i], StemFor(paths[i]), "", 0, 0, 0, 0, 0, r.Error?.Message ?? "no result"))];
    }

    // Exceptions escape deliberately: the pool needs to see them to detect a dead server
    // and restart the slot; RunAsync maps them into failure summaries afterwards.
    private static async Task<BinaryExtractSummary> ExtractOneAsync(
        GhidraClient client, string path, string name, string outDir, BatchExtractorOptions options, CancellationToken ct)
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
            var failc = 0;
            if (options.Decompile.Enabled)
            {
                var sb = new StringBuilder();
                sb.Append("// ").Append(name).Append(" (").Append(info.LanguageId)
                  .Append(") base=0x").Append(info.ImageBase)
                  .Append(" functions=").Append(info.FunctionCount).Append('\n').Append('\n');
                await foreach (var d in client.DecompileManyAsync(all: true, timeoutSeconds: options.Decompile.TimeoutSeconds, ct: ct).ConfigureAwait(false))
                {
                    if (d.IsSuccess)
                    {
                        sb.Append("// -- fn @").Append(d.EntryPoint).Append("  ").Append(d.Signature).Append(" --\n")
                          .Append(d.CCode.TrimEnd()).Append('\n').Append('\n');
                        okc++;
                    }
                    else
                    {
                        failc++;
                    }
                }
                await WriteArtifactAsync(Path.Combine(outDir, name + ".c"), sb.ToString(), ct).ConfigureAwait(false);
            }

            var anchorHits = 0;
            if (options.Anchors.Enabled)
            {
                var ordered = funcs
                    .Select(f => (Entry: AddressText.Offset(f.EntryPoint), Space: AddressText.Space(f.EntryPoint), f.Name, f.Size))
                    .Where(t => t.Entry.HasValue)
                    .Select(t => (Entry: t.Entry!.Value, t.Space, t.Name, t.Size))
                    .OrderBy(t => t.Entry)
                    .ToList();

                var sb = new StringBuilder("api\tapi_addr\tcall_site\tcontaining_fn\n");
                // An import's references include its stub's, and each has a symbol under the same short name.
                var written = new HashSet<(string Api, string From, string To)>();
                foreach (var s in syms)
                {
                    if (!options.Anchors.Apis.Any(a => s.Name.Contains(a, StringComparison.OrdinalIgnoreCase)))
                    {
                        continue;
                    }

                    IReadOnlyList<GhidraReference> refs;
                    // Some symbols (e.g. externals) carry addresses the reference query rejects —
                    // skip those; transport failures (inner RpcException) escape to the pool.
                    try { refs = await client.GetReferencesToAsync(s.Address, ct).ConfigureAwait(false); }
                    catch (GhidraException ex) when (ex.InnerException is not Grpc.Core.RpcException) { continue; }
                    foreach (var r in refs)
                    {
                        if (!written.Add((s.Name, r.FromAddress, r.ToAddress)))
                        {
                            continue;
                        }
                        var from = AddressText.Offset(r.FromAddress);
                        var fromSpace = AddressText.Space(r.FromAddress);
                        sb.Append(s.Name).Append('\t').Append(r.ToAddress).Append('\t').Append(r.FromAddress).Append('\t')
                          .Append(from.HasValue ? ContainingFunction(ordered, from.Value, fromSpace) : "").Append('\n');
                        anchorHits++;
                    }
                }
                await WriteArtifactAsync(Path.Combine(outDir, name + ".anchors.tsv"), sb.ToString(), ct).ConfigureAwait(false);
            }

            return new BinaryExtractSummary(path, name, info.LanguageId, info.FunctionCount, okc, failc, syms.Count, anchorHits, null);
        }
        finally
        {
            // Fresh bounded token: the batch's own token is typically already cancelled
            // when cleanup runs, and the close is what releases the program's on-disk lock.
            using var closeCts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            try { await client.CloseProgramAsync(closeCts.Token).ConfigureAwait(false); } catch { /* best effort */ }
        }
    }

    private static string ContainingFunction(
        List<(ulong Entry, string Space, string Name, ulong Size)> ordered, ulong addr, string space)
    {
        // ordered ascending by Entry, bodies assumed non-overlapping: the candidate is the
        // function with the greatest Entry <= addr — it either covers addr or nothing does.
        int lo = 0, hi = ordered.Count - 1, candidate = -1;
        while (lo <= hi)
        {
            var mid = lo + ((hi - lo) >> 1);
            if (ordered[mid].Entry <= addr)
            {
                candidate = mid;
                lo = mid + 1;
            }
            else
            {
                hi = mid - 1;
            }
        }
        if (candidate < 0)
        {
            return "";
        }
        var (entry, entrySpace, name, size) = ordered[candidate];
        // Offsets from different address spaces are not comparable: on a Harvard target a data-space
        // reference can fall numerically inside a code-space function and name it as the call site.
        // Blank is the honest answer — a plausible wrong name is worse than none.
        return string.Equals(entrySpace, space, StringComparison.Ordinal) && addr < entry + size ? name : "";
    }

    private static string ShortHash(string s) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s)))[..8].ToLowerInvariant();

    // Write via a temp file and move: a run cancelled or killed mid-write otherwise leaves a
    // truncated .c/.tsv that looks exactly like a complete one, and the output directory is the only
    // durable record — the summaries live in memory. A half-file read as whole is a silent wrong answer.
    private static async Task WriteArtifactAsync(string path, string content, CancellationToken ct)
    {
        var temp = path + ".partial";
        await File.WriteAllTextAsync(temp, content, ct).ConfigureAwait(false);
        File.Move(temp, path, overwrite: true);
    }
}

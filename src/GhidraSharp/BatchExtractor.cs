using System.Text;

namespace Const24.GhidraSharp;

/// <summary>
/// One input path's outcome from a <see cref="BatchExtractor"/> run. Two paths with the same bytes are one binary:
/// they share a stem and every number here, and differ in <see cref="Path"/> alone.
/// </summary>
/// <param name="Path">The source binary path, as the caller gave it.</param>
/// <param name="OutputStem">The output-file stem: the SHA-256 of the binary's bytes, lowercase hex. Empty for a path that could not be read.</param>
/// <param name="LanguageId">Ghidra language id detected on import (empty on failure).</param>
/// <param name="FunctionCount">Functions this program defines; imported functions are not counted.</param>
/// <param name="DecompiledOk">Functions decompiled successfully.</param>
/// <param name="SymbolCount">Symbols written to <c>&lt;stem&gt;.symbols.tsv</c>.</param>
/// <param name="AnchorHits">Anchor-API call sites written to <c>&lt;stem&gt;.anchors.tsv</c>.</param>
/// <param name="Error">Failure message, or <c>null</c> on success.</param>
/// <param name="Failures">One row per item that failed, as in <c>&lt;stem&gt;.failures.tsv</c>.</param>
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

    /// <summary>Functions with no C in <c>&lt;stem&gt;.c</c>: those with a row in <see cref="Failures"/>.</summary>
    public int DecompiledFailed => Failures.Count(f => f.Kind == ExtractFailureKind.Function);

    /// <summary>The binary's size in bytes; 0 for a path that could not be read.</summary>
    public long Size { get; init; }

    /// <summary>Whether the analysis came from <see cref="BatchExtractorOptions.CacheDirectory"/> rather than from this run.</summary>
    public bool FromCache { get; init; }

    /// <summary>
    /// What the cache has to say of this binary beyond a hit or a miss, or <c>null</c>: a damaged project moved out of
    /// it, which may hold saved markup, or a project another process held, so this run analyzed again.
    /// </summary>
    public string? CacheNote { get; init; }

    /// <summary>Rows written to <c>&lt;stem&gt;.functions.tsv</c>.</summary>
    public int FingerprintedFunctions { get; init; }

    /// <summary>Rows written to <c>&lt;stem&gt;.listing.tsv</c>.</summary>
    public int ListedInstructions { get; init; }

    /// <summary>Rows written to <c>&lt;stem&gt;.strings.tsv</c>.</summary>
    public int StringCount { get; init; }
}

/// <summary>What a row of <c>&lt;stem&gt;.failures.tsv</c> is about.</summary>
public enum ExtractFailureKind
{
    /// <summary>The whole binary. Its row has no address or name, and <see cref="BinaryExtractSummary.Error"/> holds the same reason.</summary>
    Binary,

    /// <summary>A function the decompile sweep refused or did not reach.</summary>
    Function,

    /// <summary>A symbol the anchor scan could not ask about, so <c>&lt;stem&gt;.anchors.tsv</c> says nothing of its call sites.</summary>
    Symbol,

    /// <summary>
    /// A function whose instructions could not be read: its row of <c>&lt;stem&gt;.functions.tsv</c> has no hash and
    /// counts no instructions, and <c>&lt;stem&gt;.listing.tsv</c> has none of its rows.
    /// </summary>
    Listing,
}

/// <summary>One item a <see cref="BatchExtractor"/> run failed on, and why.</summary>
/// <param name="Kind">What failed.</param>
/// <param name="Address">Where it is, as the server prints it; empty for a <see cref="ExtractFailureKind.Binary"/> row.</param>
/// <param name="Name">The function's or the symbol's name; empty for a <see cref="ExtractFailureKind.Binary"/> row.</param>
/// <param name="Reason">What the server or the transport said, whole. The file holds it on one line.</param>
public sealed record ExtractFailure(ExtractFailureKind Kind, string Address, string Name, string Reason);

/// <summary>
/// Options controlling what <see cref="BatchExtractor"/> emits per binary. Each artifact is independently
/// toggleable; the two with their own knobs group them here. <c>&lt;stem&gt;.failures.tsv</c> and <c>index.tsv</c>
/// are not among them, as they are what says how far the others can be trusted and which binary each is of.
/// </summary>
public sealed record BatchExtractorOptions
{
    /// <summary>Whole-binary C decompile to <c>&lt;stem&gt;.c</c> — whether to emit it and its per-function timeout.</summary>
    public DecompileOptions Decompile { get; init; } = new();

    /// <summary>Emit the symbol table to <c>&lt;stem&gt;.symbols.tsv</c> (the naming oracle: address → name → type → source).</summary>
    public bool Symbols { get; init; } = true;

    /// <summary>Mechanical data-path coverage in <c>&lt;stem&gt;.anchors.tsv</c> — whether to emit it and which APIs count as anchors.</summary>
    public AnchorOptions Anchors { get; init; } = new();

    /// <summary>
    /// Emit a row for each function to <c>&lt;stem&gt;.functions.tsv</c>: its entry, name, size and
    /// <see cref="CodeFingerprint"/>, under <see cref="CodeFingerprint.TsvHeader"/>. Off by default: it reads every
    /// function's instructions, one call a function.
    /// </summary>
    public bool Functions { get; init; }

    /// <summary>
    /// Emit a row for each instruction of each function to <c>&lt;stem&gt;.listing.tsv</c>, under
    /// <see cref="BatchExtractor.ListingHeader"/>: enough for a reader to mask and hash the code itself. Off by
    /// default: the file is the largest of them.
    /// </summary>
    public bool Listing { get; init; }

    /// <summary>
    /// Emit a row for each defined string to <c>&lt;stem&gt;.strings.tsv</c>, under
    /// <see cref="BatchExtractor.StringsHeader"/>. Off by default.
    /// </summary>
    public bool Strings { get; init; }

    /// <summary>
    /// A folder to keep each binary's analyzed project in, by the hash of its bytes, so a later run over the same
    /// bytes opens the project instead of analyzing again. <c>null</c>, the default, analyzes every binary and keeps
    /// nothing. The folder is an <see cref="AnalysisStore"/>, the format the MCP server keeps its programs in: pointed
    /// at that server's store, a run reads what is saved there, markup included, and leaves there what it imports.
    /// A relative path is taken against the current directory once, when the run starts.
    /// </summary>
    public string? CacheDirectory { get; init; }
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
    /// API-name fragments that mark a data path (file I/O, crypto, registry, sockets). An import or a symbol
    /// counts as an anchor when its name contains any of these (case-insensitive). An import's name is the one
    /// <see cref="GhidraClient.ListImportsAsync"/> gives, with its namespaces, so <c>ostream::put</c> finds a C++
    /// import; a symbol's is its own, without them. An address two names lead to is one anchor, under the import's.
    /// </summary>
    public IReadOnlyCollection<string> Apis { get; init; } = DefaultApis;

    /// <summary>
    /// The default anchor-API set: file I/O, WinCrypt, the registry and sockets, the data paths a Windows binary has in
    /// common. A device family's own API is no common path; a caller adds its prefix to <see cref="Apis"/>.
    /// </summary>
    public static readonly IReadOnlyCollection<string> DefaultApis =
    [
        "CreateFile", "ReadFile", "WriteFile", "fopen", "fread", "fwrite", "_read", "MapViewOfFile", "GetModuleFileName",
        "CryptDecrypt", "CryptEncrypt", "CryptDeriveKey", "CryptAcquireContext", "CryptCreateHash", "CryptHashData",
        "CryptImportKey", "CryptGenKey", "CryptGenRandom",
        "RegOpenKey", "RegQueryValue", "RegCreateKey", "RegSetValue",
        "socket", "connect", "send", "recv", "WSAStartup",
    ];
}

/// <summary>
/// Batch reverse-engineering extractor: runs a set of binaries through a <see cref="GhidraServerPool"/> (process-level
/// parallelism) and writes each binary's artifacts under the hash of its bytes: a whole-binary C decompile, a
/// symbol-table TSV (the authors' own names — a naming oracle for non-stripped MFC/C++ images), a mechanical
/// anchor-API call-site coverage TSV, and on request a fingerprint of every function, the listing behind it and the
/// defined strings; a TSV with one row per item that failed; and <c>index.tsv</c>, which says which path each hash is.
/// Generic across architectures; the anchor set defaults to Windows data-path APIs and is overridable.
/// </summary>
public static partial class BatchExtractor
{
    /// <summary>The name of the file in the output folder that has a row for each input path, under <see cref="IndexHeader"/>.</summary>
    public const string IndexFileName = "index.tsv";

    /// <summary>
    /// The columns of <c>index.tsv</c>. <c>analysis</c> is <c>analyzed</c> or <c>cached</c>, and empty for a binary that
    /// failed before it was open; <c>outcome</c> is <c>ok</c>, or <c>failed:</c> and the reason.
    /// </summary>
    public const string IndexHeader = "sha256\tpath\tsize\tlanguage\tanalysis\toutcome";

    /// <summary>
    /// Extract every binary in <paramref name="binaryPaths"/> into <paramref name="outDir"/>, distributing the work
    /// across <paramref name="pool"/>. Each distinct binary is opened on one pooled server, from
    /// <see cref="BatchExtractorOptions.CacheDirectory"/> where it is there and imported and analyzed where not, its
    /// artifacts written, then its program is closed so the server can take the next. A binary, function or symbol that
    /// fails is a row in the returned summary and in <c>&lt;stem&gt;.failures.tsv</c>, and does not abort the batch.
    /// A binary is hashed when the run begins and again after its import: one whose bytes changed in between fails, as
    /// its stem would name other bytes than were analyzed.
    /// </summary>
    /// <param name="pool">The server pool to run on (caller owns and disposes it).</param>
    /// <param name="binaryPaths">The binaries to process, none of them <c>null</c>. Paths with the same bytes are analyzed once.</param>
    /// <param name="outDir">
    /// Output directory (created if missing; a relative one is taken against the current directory once, at the start).
    /// Each binary's files are named by the SHA-256 of its bytes: <c>&lt;stem&gt;.c</c>, <c>.symbols.tsv</c>,
    /// <c>.anchors.tsv</c>, <c>.functions.tsv</c>, <c>.listing.tsv</c>, <c>.strings.tsv</c> and <c>.failures.tsv</c>.
    /// <c>index.tsv</c> gets a row for each input path, in input order, after the rows an earlier run left there for paths
    /// this run was not given. A path given twice has one row, the later, and so do two spellings of it that differ in
    /// case alone where its folder folds case; one file reached by two paths, as through a link, has a row for each. A
    /// run that throws leaves there the rows of the binaries it finished. The run holds <c>.batch.lock</c> there open
    /// from its start to its end, and leaves it.
    /// </param>
    /// <param name="options">What to emit; defaults to the C, the symbols and the default anchor set, with no cache.</param>
    /// <param name="progress">Optional progress reporter, fired as each distinct binary completes.</param>
    /// <param name="ct">Cancellation token. A cancel that comes once every binary is done does not stop the run.</param>
    /// <returns>One <see cref="BinaryExtractSummary"/> per input path, in input order.</returns>
    /// <exception cref="ArgumentException"><paramref name="binaryPaths"/> holds a <c>null</c>; nothing was run.</exception>
    /// <exception cref="IOException">
    /// Another run is writing into <paramref name="outDir"/>, and nothing was run; or <c>index.tsv</c> could not be written, and
    /// the binaries' own files are there.
    /// </exception>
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
        var paths = binaryPaths as IReadOnlyList<string> ?? [.. binaryPaths];
        // Here, as the index writer would find it only once every binary was done, and the throw would take their summaries.
        if (paths.Any(p => p is null))
        {
            throw new ArgumentException("a path in binaryPaths is null", nameof(binaryPaths));
        }
        // Once: a host that changes its current directory during a run would put the later binaries' files elsewhere.
        outDir = Path.GetFullPath(outDir);
        options ??= new BatchExtractorOptions();
        if (options.CacheDirectory is { } cache)
        {
            options = options with { CacheDirectory = Path.GetFullPath(cache) };
        }
        Directory.CreateDirectory(outDir);
        using var running = HoldOutputFolder(outDir);

        var inputs = paths.Select(BatchInput.Read).ToArray();

        // The same bytes under two paths are one binary: analyzed once and written once, under the first path.
        var firstWith = new Dictionary<string, int>(StringComparer.Ordinal);
        var distinct = new List<int>();
        for (var i = 0; i < inputs.Length; i++)
        {
            if (inputs[i].Sha256 is { } sha && firstWith.TryAdd(sha, i))
            {
                distinct.Add(i);
            }
        }

        var byIndex = new BinaryExtractSummary?[paths.Count];
        var recorded = new List<ExtractFailure>?[paths.Count];
        BinaryExtractSummary? SummaryOf(int i) => inputs[i].Sha256 is { } sha
            ? byIndex[firstWith[sha]] is { } binary ? binary with { Path = paths[i], Size = inputs[i].Size } : null
            // It has no hash, so no stem and no file of its own: its row of index.tsv is where the reason is.
            : new BinaryExtractSummary(
                paths[i], "", "", 0, 0, 0, 0, inputs[i].Error, [new ExtractFailure(ExtractFailureKind.Binary, "", "", inputs[i].Error!)]);

        IReadOnlyList<PoolResult<int>> results;
        try
        {
            results = await pool.ForEachAsync(
                distinct,
                async (client, idx, token) =>
                {
                    // A retry starts over, and what it writes replaces what the attempt before it wrote.
                    var failures = recorded[idx] = [];
                    byIndex[idx] = await ExtractOneAsync(client, paths[idx], inputs[idx].Sha256!, outDir, options, failures, token).ConfigureAwait(false);
                },
                progress,
                ct).ConfigureAwait(false);
        }
        catch
        {
            // The summaries go with the throw, and the files are named by hash: without their rows nothing on disk
            // says which path each finished binary is. The run's own token may be why it is here.
            try
            {
                await WriteIndexAsync(
                    outDir, [.. Enumerable.Range(0, paths.Count).Select(SummaryOf).OfType<BinaryExtractSummary>()], CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // The throw under way says more than a second one about the index would.
            }
            throw;
        }

        // A binary whose body threw has no summary of its own — build one from the pool's
        // recorded error (the pool has already restarted the slot and retried once if the
        // server process died; only an unhealable failure lands here). Every binary is done here, so a cancel has nothing
        // left to stop, and honored by these writes it left no index: a Progress<T> posts its callback, so one that cancels
        // on the last binary did so every time.
        for (var d = 0; d < distinct.Count; d++)
        {
            var i = distinct[d];
            byIndex[i] ??= await FailedBinaryAsync(
                paths[i], inputs[i].Sha256!, outDir, recorded[i] ?? [], results[d].Error?.Message ?? "no result", CancellationToken.None)
                .ConfigureAwait(false);
        }

        BinaryExtractSummary[] summaries = [.. Enumerable.Range(0, paths.Count).Select(i => SummaryOf(i)!)];
        await WriteIndexAsync(outDir, summaries, CancellationToken.None).ConfigureAwait(false);
        return summaries;
    }

    // A path that cannot be read fails alone, here, before any server is asked to open it.
    private sealed record BatchInput(string? Sha256, long Size, string? Error)
    {
        public static BatchInput Read(string path)
        {
            try
            {
                return new BatchInput(AnalysisStore.Sha256OfFile(path), new FileInfo(path).Length, null);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
                return new BatchInput(null, 0, $"could not read the binary: {ex.Message}");
            }
        }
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
        GhidraClient client, string path, string stem, string outDir, BatchExtractorOptions options, List<ExtractFailure> failures, CancellationToken ct)
    {
        try
        {
            var (info, fromCache, cacheNote) = await OpenAsync(client, path, stem, options.CacheDirectory, ct).ConfigureAwait(false);
            // The callees are a fingerprint's shape, and cost the server a pass nothing else here needs.
            var funcs = await client.ListFunctionsAsync(includeCalls: options.Functions, ct).ConfigureAwait(false);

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

                await WriteArtifactAsync(Path.Combine(outDir, stem + ".symbols.tsv"), sb.ToString(), ct).ConfigureAwait(false);
            }

            var okc = 0;
            if (options.Decompile.Enabled)
            {
                var sb = new StringBuilder();
                sb.Append("// ").Append(stem).Append(" (").Append(info.LanguageId)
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
                await WriteArtifactAsync(Path.Combine(outDir, stem + ".c"), sb.ToString(), ct).ConfigureAwait(false);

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
                await WriteArtifactAsync(Path.Combine(outDir, stem + ".anchors.tsv"), sb.ToString(), ct).ConfigureAwait(false);
            }

            // Read before the functions and the listing are written: a server too old to describe its strings writes neither.
            var found = options.Strings ? await FindAllStringsAsync(client, ct).ConfigureAwait(false) : null;
            var (fingerprinted, listed) = options.Functions || options.Listing
                ? await WriteFunctionsAndListingAsync(client, funcs, outDir, stem, options, failures, ct).ConfigureAwait(false)
                : (0, 0);
            var strings = found is null ? 0 : await WriteStringsAsync(found, outDir, stem, ct).ConfigureAwait(false);

            await WriteFailuresAsync(outDir, stem, failures, ct).ConfigureAwait(false);
            return new BinaryExtractSummary(path, stem, info.LanguageId, info.FunctionCount, okc, syms.Count, anchorHits, null, failures)
            {
                FromCache = fromCache,
                CacheNote = cacheNote,
                FingerprintedFunctions = fingerprinted,
                ListedInstructions = listed,
                StringCount = strings,
            };
        }
        finally
        {
            await CloseAsync(client).ConfigureAwait(false);
        }
    }

    // Fresh bounded token: the batch's own token is typically already canceled
    // when cleanup runs, and the close is what releases the program's on-disk lock.
    private static async Task CloseAsync(GhidraClient client)
    {
        using var closeCts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        try { await client.CloseProgramAsync(closeCts.Token).ConfigureAwait(false); } catch { /* best effort */ }
    }

    // With no cache, the binary is imported and analyzed and nothing is kept. With one, its project is opened from
    // there, or made there, under the store's import lock: two runs given the same new binary make one project (B46).
    private static async Task<(ProgramInfo Info, bool FromCache, string? CacheNote)> OpenAsync(
        GhidraClient client, string path, string sha256, string? cacheDirectory, CancellationToken ct)
    {
        if (cacheDirectory is null)
        {
            return (await AnalyzeUncachedAsync(client, path, sha256, ct).ConfigureAwait(false), false, null);
        }

        var store = new AnalysisStore(cacheDirectory);
        using (await store.AcquireImportLockAsync(sha256, ct).ConfigureAwait(false))
        {
            // A run killed mid-import leaves a lock nobody owns and half a project, and either would fail every later open.
            var note = store.Heal(sha256) is { } aside
                ? $"a damaged project of this binary was moved out of the cache to {aside.Path}: {aside.Reason}"
                : null;
            if (!store.IsAnalyzed(sha256))
            {
                return (await ImportIntoAsync(client, store, path, sha256, ct).ConfigureAwait(false), false, note);
            }
            try
            {
                var gpr = store.GprPathFor(sha256);
                var opened = store.ReadProgramName(sha256) is { } name
                    ? await client.OpenProgramAsync(name, projectPath: gpr, ct: ct).ConfigureAwait(false)
                    : await client.OpenProgramBySha256Async(gpr, sha256, ct: ct).ConfigureAwait(false);
                return (opened, true, note);
            }
            catch (GhidraException held) when (AnalysisStore.IsHeldByAnother(held))
            {
                // Analyzed below, with the lock let go: the analysis writes nothing into the store, and every open of this
                // binary that needs the lock, the MCP server's included, would wait the whole length of it.
            }
        }
        // Its artifacts are still owed, and the bytes are in hand: what the holder has saved is not read.
        var analyzed = await AnalyzeUncachedAsync(client, path, sha256, ct).ConfigureAwait(false);
        return (analyzed, false, "its project in the cache is open in another process, so this run analyzed the binary again and read nothing saved there");
    }

    private static async Task<ProgramInfo> AnalyzeUncachedAsync(GhidraClient client, string path, string sha256, CancellationToken ct)
    {
        var analyzed = await client.OpenProgramAsync(path, analyze: true, ct: ct).ConfigureAwait(false);
        ThrowIfChangedSinceHashed(path, sha256);
        return analyzed;
    }

    // Called under the store's import lock.
    private static async Task<ProgramInfo> ImportIntoAsync(GhidraClient client, AnalysisStore store, string path, string sha256, CancellationToken ct)
    {
        try
        {
            var created = await client.CreateProjectAsync(path, store.DirectoryFor(sha256), AnalysisStore.ProjectName, ct: ct).ConfigureAwait(false);
            // Before the markers: a project of other bytes under this hash would be every later run's cache hit.
            ThrowIfChangedSinceHashed(path, sha256);
            var server = await client.PingAsync(ct).ConfigureAwait(false);
            // The markers are what makes the project count, so they come last: a kill before them leaves an entry Heal clears.
            // The record before the name, which a later open reads back from the project if a kill comes between the two.
            store.SaveImportRecord(
                sha256,
                [],
                server.ServerVersion,
                new AnalysisStore.ImportedPlacement(created.LanguageId, created.ImageBase, created.Entry?.Address),
                AnalysisStore.ImportProvenance.OfThisProcess("GhidraSharp BatchExtractor"));
            store.SaveProgramName(sha256, created.Name);
            return created;
        }
        catch
        {
            // After the close, which is what lets go of the project's files. Left there, the project would read as cached.
            await CloseAsync(client).ConfigureAwait(false);
            store.DiscardUnfinishedImport(sha256);
            throw;
        }
    }

    // The hash was taken when the run began and the server read the file later, at the import. A file written in
    // between was analyzed as its new bytes, and its files, its index row and its cache entry would all carry the
    // hash of the old ones (B50). Hashed again after the import, an equal hash says the server read these bytes.
    private static void ThrowIfChangedSinceHashed(string path, string sha256)
    {
        string now;
        try
        {
            now = AnalysisStore.Sha256OfFile(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new IOException(
                $"the binary could not be read again after its import, so nothing says the bytes analyzed are the ones hashed as {sha256}: {ex.Message}", ex);
        }
        if (!string.Equals(now, sha256, StringComparison.Ordinal))
        {
            throw new IOException(
                $"the binary changed while the run was on it: its bytes hashed to {sha256} when the run began and to {now} after the import, "
                + "so what was analyzed is not what that hash names. None of its files was written and nothing was cached; run it again.");
        }
    }

    // Written with only its header when nothing failed: no file then means this run did not finish the binary.
    private static Task WriteFailuresAsync(string outDir, string stem, IEnumerable<ExtractFailure> failures, CancellationToken ct)
    {
        var sb = new StringBuilder("kind\taddress\tname\treason\n");
        foreach (var f in failures)
        {
            sb.Append(f.Kind.ToString().ToLowerInvariant()).Append('\t').Append(f.Address).Append('\t').Append(f.Name).Append('\t')
              .Append(OneLine(f.Reason)).Append('\n');
        }

        return WriteArtifactAsync(Path.Combine(outDir, stem + ".failures.tsv"), sb.ToString(), ct);
    }

    // A tab or a line break in a reason or a name would split its row.
    private static string OneLine(string text) =>
        string.Join(' ', text.Split(['\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));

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

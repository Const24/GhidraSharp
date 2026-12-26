using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Const24.GhidraSharp.Mcp.Session;

namespace Const24.GhidraSharp.Mcp.Markup;

/// <summary>
/// One line of a program's journal as a reader sees it, in either format. Lines with no <c>v</c> are
/// format 1 and stay as they were written; here their <c>tool</c> reads as <c>kind</c> and their address
/// in <see cref="AddressForm"/>'s form. A <c>null</c> means nothing there, or not known yet.
/// </summary>
public sealed record MarkupEntry
{
    internal const string Agent = "agent";
    internal const string ReplayActor = "replay";
    internal const string RenameKind = "rename";
    internal const string CommentKind = "comment";
    internal const string BookmarkKind = "bookmark";
    internal const string SetTypeKind = "set_type";
    internal const string DefineFunctionKind = "define_function";
    internal const string DefineStructKind = "define_struct";
    internal const string AnalyzeKind = "analyze";
    internal const string ScriptResultKind = "script_result";
    internal const string ReplayKind = "replay";
    internal const string ImportKind = "import";
    internal const string SaveKind = "save";
    internal const string SaveAttemptKind = "save_attempt";
    internal const string WritableOpenKind = "writable_open";
    internal const string RunScriptKind = "run_script";
    internal const string QuarantineKind = "quarantine";
    internal const string CorrectionKind = "correction";
    internal const string JvmDeathKind = "jvm_death";
    internal const string DamagedKind = "damaged_line";
    internal const string DamagedActor = "unreadable";

    /// <summary>The format the line was written in; 1 for a line that does not say.</summary>
    [JsonPropertyName("v")] public int Version { get; init; } = 1;

    /// <summary>UTC ISO-8601 instant.</summary>
    [JsonPropertyName("ts")] public string? Timestamp { get; init; }

    /// <summary>What the line records: an edit (rename, comment, bookmark, set_type, define_function, define_struct), or run_script, script_result, analyze, import, writable_open, save_attempt, save, jvm_death, quarantine, replay. A line of another kind, as a correction a person appended, keeps its kind as written, and a replay names it and applies none.</summary>
    [JsonPropertyName("kind")] public string? Kind { get; init; }

    /// <summary><c>agent</c> for what happened through this server; <c>replay</c> for what a replay displaced, and anything else records an old fact. Only <c>agent</c> edits are what a replay folds.</summary>
    [JsonPropertyName("actor")] public string? Actor { get; init; }

    /// <summary>
    /// The address an edit applies to, in <see cref="AddressForm"/>'s form. A line this version writes holds the program's
    /// own print of it, and a replay reads every line's as that print, so two spellings of one address meet (D218).
    /// </summary>
    [JsonPropertyName("address")] public string? Address { get; init; }

    /// <summary>
    /// What an edit replaced, as the mutation itself reported it. A format 1 bookmark wrote null over a bookmark with no
    /// note as over none, as a later one does.
    /// </summary>
    [JsonPropertyName("old")] public string? Old { get; init; }

    /// <summary>What an edit wrote. On a format 1 script line, the script's text or its path.</summary>
    [JsonPropertyName("new")] public string? New { get; init; }

    /// <summary>A script's text beside its row, only when the caller asks for it.</summary>
    [JsonPropertyName("script_source")] public string? ScriptSource { get; init; }

    /// <summary>The commit the server that wrote the line was built from; <c>null</c> on a line from before 0.8.0, and where that build read none.</summary>
    [JsonPropertyName("source_revision")] public string? SourceRevision { get; init; }

    /// <summary>The fields only this kind of line has, which reach a reader beside the common ones.</summary>
    [JsonExtensionData] public Dictionary<string, JsonElement>? Details { get; init; }

    /// <summary>Where the last byte of a set_type line's data lies, as the program prints it: what a replay asks the engine of the line's <c>length</c>, and <c>null</c> before it has.</summary>
    internal string? LastAddress { get; init; }

    internal bool IsEdit => Kind is RenameKind or CommentKind or BookmarkKind or SetTypeKind or DefineFunctionKind or DefineStructKind;

    /// <summary>Whether the line has a kind-specific field set true.</summary>
    public bool Flag(string name) =>
        Details is not null && Details.TryGetValue(name, out var value) && value.ValueKind == JsonValueKind.True;

    /// <summary>A kind-specific field as text, or <c>null</c> when the line has none.</summary>
    public string? Detail(string name) =>
        Details is not null && Details.TryGetValue(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;

    /// <summary>A kind-specific field as a count, or 0 when the line has none.</summary>
    public int DetailCount(string name) =>
        Details is not null && Details.TryGetValue(name, out var value) && value.TryGetInt32(out var count) ? count : 0;

    /// <summary>A kind-specific field as journal line numbers; empty when the line has none.</summary>
    internal HashSet<int> DetailLines(string name) =>
        Details is not null && Details.TryGetValue(name, out var value) && value.ValueKind == JsonValueKind.Array
            ? [.. value.EnumerateArray().Where(line => line.ValueKind == JsonValueKind.Number && line.TryGetInt32(out _)).Select(line => line.GetInt32())]
            : [];

    /// <summary>A kind-specific field as true or false, or <c>null</c> when the line has none.</summary>
    public bool? DetailFlag(string name) =>
        Details is not null && Details.TryGetValue(name, out var value) && value.ValueKind is JsonValueKind.True or JsonValueKind.False
            ? value.GetBoolean()
            : null;
}

/// <summary>A value a replay took off the program that no line of the journal holds: what the edit or the type line that took it displaced.</summary>
internal sealed record DisplacedValue(FoldedEdit? Edit, FoldedType? Type, string? Old, string? New);

/// <summary>
/// Append-only log of what happened to one program through this server: every edit, every script run
/// and how it ended, each import, each writable open, each save and each project set aside. Kept apart from the persist store,
/// so wiping the project cache does not touch it. No tool writes to it except by doing the thing it records.
/// A program is named by its store key (<see cref="AnalysisStore.KeyFor"/>): its binary's sha256, and for an import after the first the
/// sha256 and its tag, so each placement of one binary has a journal of its own.
/// </summary>
public sealed partial class MarkupJournal(string baseDir) : IDisposable
{
    private const int FormatVersion = 2;
    private const string SourceRevisionField = "source_revision";
    private const string ScriptsFolder = "scripts";
    private const int AppendOpenAttempts = 100;
    // A function of more has none of them on its line: one of hundreds of blocks would leave the line past reading (D288).
    private const int MostBodyRanges = 64;
    private static readonly TimeSpan AppendOpenRetryDelay = TimeSpan.FromMilliseconds(50);

    // Relaxed because this file is read by greps and parsers and is never embedded in a page: the
    // default encoder turns ' < > & + into \uXXXX, and a search for what an edit said then misses it.
    private static readonly JsonSerializerOptions Json = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);
    private readonly SemaphoreSlim _writeLock = new(1, 1);

    /// <summary>
    /// A test's stand-in for a disk that refuses a line: given the line an append would write, the exception it throws in
    /// place of writing, or null to write it. A disk refuses every line alike, so only this refuses one and takes the next (D143).
    /// </summary>
    internal Func<MarkupEntry, Exception?>? RefuseLine { get; set; }

    /// <inheritdoc/>
    public void Dispose() => _writeLock.Dispose();

    /// <summary>The journal file for a program (<c>&lt;base&gt;/&lt;key&gt;.jsonl</c>).</summary>
    public string PathFor(string key) => Path.Combine(baseDir, key + ".jsonl");

    /// <summary>Where an import of this program looks for its seeds when the caller names no file.</summary>
    public string SeedFilePathFor(string key) => Path.Combine(baseDir, key + ".seeds.tsv");

    // An earlier layout, which this version reads and never writes, though a session of an earlier version still
    // can: nothing moves a consumer's files, and not finding them would read as a program nobody ever marked up.
    private string FannedOutPathFor(string key) => Path.Combine(baseDir, key[..2], key + ".jsonl");

    /// <summary>Record a rename, after it landed.</summary>
    public Task AppendRenameAsync(string key, string address, string? old, string @new) =>
        AppendLineAsync(key, new
        {
            v = FormatVersion,
            ts = Now(),
            kind = "rename",
            actor = MarkupEntry.Agent,
            address = AddressForm.Normalize(address),
            old,
            @new,
        });

    /// <summary>
    /// Record a name or a comment a transfer wrote, after it landed: the line of a rename or a comment, which a replay
    /// folds as it does any, and where the value came from (D149).
    /// </summary>
    internal Task AppendTransferredAsync(string key, TransferWrite write, string fromProgram) =>
        write.Kind == MarkupEntry.RenameKind
            ? AppendLineAsync(key, new
            {
                v = FormatVersion,
                ts = Now(),
                kind = MarkupEntry.RenameKind,
                actor = MarkupEntry.Agent,
                address = AddressForm.Normalize(write.Address),
                old = write.Replaced,
                @new = write.Value,
                from_program = fromProgram,
                from_address = AddressForm.Normalize(write.SourceAddress),
            })
            : AppendLineAsync(key, new
            {
                v = FormatVersion,
                ts = Now(),
                kind = MarkupEntry.CommentKind,
                actor = MarkupEntry.Agent,
                address = AddressForm.Normalize(write.Address),
                slot = write.Slot,
                old = write.Replaced,
                @new = write.Value,
                from_program = fromProgram,
                from_address = AddressForm.Normalize(write.SourceAddress),
            });

    /// <summary>Record a comment, after it landed; <paramref name="slot"/> is its comment type.</summary>
    public Task AppendCommentAsync(string key, string address, string slot, string? old, string @new) =>
        AppendLineAsync(key, new
        {
            v = FormatVersion,
            ts = Now(),
            kind = "comment",
            actor = MarkupEntry.Agent,
            address = AddressForm.Normalize(address),
            slot,
            old,
            @new,
        });

    /// <summary>Record a bookmark, after it landed; the engine finds one by its type and category.</summary>
    public Task AppendBookmarkAsync(string key, string address, string type, string category, string? old, string? @new) =>
        AppendLineAsync(key, new
        {
            v = FormatVersion,
            ts = Now(),
            kind = "bookmark",
            actor = MarkupEntry.Agent,
            address = AddressForm.Normalize(address),
            type,
            category,
            old,
            @new,
        });

    /// <summary>Record a type applied, after it landed: <paramref name="resolved"/> is its full path,
    /// <paramref name="displaced"/> what its bytes held, <paramref name="new"/> the name as the caller spelled it.
    /// <paramref name="length"/> is the bytes the data took: the clear took every unit that started in them, which
    /// <paramref name="old"/> names only up to a count, so a replay reads from it what the line left at each place.</summary>
    public Task AppendSetTypeAsync(string key, string address, string resolved, string displaced, string? old, string @new, int length) =>
        AppendLineAsync(key, new
        {
            v = FormatVersion,
            ts = Now(),
            kind = "set_type",
            actor = MarkupEntry.Agent,
            address = AddressForm.Normalize(address),
            resolved,
            displaced,
            old,
            @new,
            length,
        });

    /// <summary>
    /// Record a function made, after it landed: <paramref name="old"/> names the function it took its body from, if any.
    /// <paramref name="instructionSetBit"/> says it was decoded under the instruction set an address's low bit names;
    /// the line holds the entry, which is even, so a replay needs it to make the same function.
    /// <paramref name="madeWithStub"/> is the stub Ghidra made this function with, where nobody asked for it by its address, and
    /// <paramref name="stubOf"/> the entry of the function this one jumps to, where it is a stub itself.
    /// <paramref name="pointerTable"/> is the table whose call made it, where one did, and <paramref name="body"/> the ranges it had
    /// when the call ended (D288).
    /// </summary>
    public Task AppendDefineFunctionAsync(
        string key, string address, string? old, string @new, bool instructionSetBit = false, string? madeWithStub = null, string? stubOf = null,
        (string Address, int Count)? pointerTable = null, IReadOnlyList<AddressRange>? body = null)
    {
        var line = new JsonObject
        {
            ["v"] = FormatVersion,
            ["ts"] = Now(),
            ["kind"] = MarkupEntry.DefineFunctionKind,
            ["actor"] = MarkupEntry.Agent,
            ["address"] = AddressForm.Normalize(address),
            ["old"] = old,
            ["new"] = @new,
        };
        // None is on a line it says nothing about, not even as null: that line is as it was before the field.
        if (instructionSetBit)
        {
            line["instruction_set_bit"] = true;
        }
        if (madeWithStub is not null)
        {
            line["made_with_stub"] = AddressForm.Normalize(madeWithStub);
        }
        if (stubOf is not null)
        {
            line["stub_of"] = AddressForm.Normalize(stubOf);
        }
        if (pointerTable is { } table)
        {
            line["pointer_table"] = new JsonObject { ["address"] = AddressForm.Normalize(table.Address), ["count"] = table.Count };
        }
        if (body is { Count: > 0 and <= MostBodyRanges })
        {
            line["body"] = new JsonArray([.. body.Select(range =>
                new JsonObject { ["start"] = AddressForm.Normalize(range.Start), ["end"] = AddressForm.Normalize(range.End) })]);
        }
        return AppendLineAsync(key, line);
    }

    /// <summary>
    /// Record types made or replaced, after they landed: the definition as it was stated, which a replay states again,
    /// the paths of the types it names, and in <paramref name="old"/> the layout of each one it replaced.
    /// </summary>
    internal Task AppendDefineStructAsync(string key, TypeDefinition definition, IReadOnlyList<string> types, string? old) =>
        AppendLineAsync(key, DefineStructLine(definition, types, old, MarkupEntry.Agent));

    private static object DefineStructLine(TypeDefinition definition, IReadOnlyList<string> types, string? old, string actor) => new
    {
        v = FormatVersion,
        ts = Now(),
        kind = MarkupEntry.DefineStructKind,
        actor,
        name = definition.Name,
        fields = definition.Source is null
            ? definition.Fields.Select(field => new { offset = field.Offset, type = field.Type, name = field.Name }).ToList()
            : null,
        size = definition.Source is null ? definition.Size : (int?)null,
        source = definition.Source,
        types,
        old,
        @new = string.Join(", ", types.Select(TypeDefinition.NameOf)),
    };

    /// <summary>
    /// Record a run of analysis after it ended: where it was told to look, <c>null</c> for the whole program, what it ran
    /// with, and what it came to. Not an edit at an address, so a replay does not fold it.
    /// </summary>
    public Task AppendAnalyzeAsync(string key, AnalysisRun run, string? start, string? end)
    {
        ArgumentNullException.ThrowIfNull(run);
        return AppendLineAsync(key, new
        {
            v = FormatVersion,
            ts = Now(),
            kind = MarkupEntry.AnalyzeKind,
            actor = MarkupEntry.Agent,
            start = AddressForm.Normalize(start),
            end = AddressForm.Normalize(end),
            analyzers = run.Analyzers.Count == 0
                ? null
                : run.Analyzers.Select(a => new { name = a.Name, enabled = a.Enabled, status = a.Status }).ToList(),
            functions_before = run.FunctionsBefore,
            functions_after = run.FunctionsAfter,
            instructions_before = run.InstructionsBefore,
            instructions_after = run.InstructionsAfter,
            elapsed_ms = (long)run.Elapsed.TotalMilliseconds,
        });
    }

    /// <summary>
    /// Record what a replay's pass displaced, values nothing else on record holds, in one append: every line of them or, where
    /// the journal refuses one, none (D282). The actor keeps them out of the next fold, which would read them as intent.
    /// </summary>
    internal Task AppendDisplacedAsync(string key, IReadOnlyList<DisplacedValue> displaced) =>
        AppendLinesAsync(key, [.. displaced.Select(value => value.Type is { } type
            ? DefineStructLine(type.Definition, type.Types, value.Old, MarkupEntry.ReplayActor)
            : new
            {
                v = FormatVersion,
                ts = Now(),
                kind = value.Edit!.Kind,
                actor = MarkupEntry.ReplayActor,
                address = value.Edit.Address,
                slot = value.Edit.Slot,
                type = value.Edit.BookmarkType,
                category = value.Edit.Category,
                old = value.Old,
                @new = value.New,
            })]);

    /// <summary>
    /// Record a replay that wrote to the program: the journal it folded, the report it gave, and what it applied, which
    /// reached this JVM and no further until a save. A <paramref name="completed"/> of false is an earlier version's word for
    /// a pass that stopped part way. <paramref name="left"/> is the lines the pass left, counted from 0, which the program lacks
    /// still, an empty list where it left none: a line with no such field, as an earlier candidate's, does not say what its pass left.
    /// </summary>
    public Task AppendReplayAsync(string key, string journalSha256, string reportSha256, string onConflict, bool completed, int applied, int conflicts, IReadOnlyCollection<int>? left = null)
    {
        var line = JsonSerializer.SerializeToNode(
            new
            {
                v = FormatVersion,
                ts = Now(),
                kind = MarkupEntry.ReplayKind,
                actor = MarkupEntry.Agent,
                journalSha256,
                reportSha256,
                onConflict,
                completed,
                applied,
                conflicts,
            },
            Json)!.AsObject();
        line["left"] = JsonSerializer.SerializeToNode((left ?? []).Order(), Json);
        return AppendLineAsync(key, line);
    }

    /// <summary>The hash of a program's journal as it stands, earlier-layout lines first.</summary>
    public async Task<string> DigestAsync(string key, CancellationToken ct)
    {
        await _writeLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            using var all = new MemoryStream();
            foreach (var path in new[] { FannedOutPathFor(key), PathFor(key) })
            {
                if (File.Exists(path))
                {
                    var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    await using (file.ConfigureAwait(false))
                    {
                        await file.CopyToAsync(all, ct).ConfigureAwait(false);
                    }
                }
            }
            return Convert.ToHexStringLower(SHA256.HashData(all.ToArray()));
        }
        finally
        {
            _writeLock.Release();
        }
    }

    /// <summary>
    /// Record a save about to be sent, because how one ended cannot always be known afterwards. The edits above
    /// this line, back to the last writable open, are unknown until a <c>save</c> line follows it.
    /// </summary>
    public Task AppendSaveAttemptAsync(string key) =>
        AppendLineAsync(key, new
        {
            v = FormatVersion,
            ts = Now(),
            kind = MarkupEntry.SaveAttemptKind,
            actor = MarkupEntry.Agent,
        });

    /// <summary>Record a save: the edits between it and the writable open above it reached the project.</summary>
    public Task AppendSaveAsync(string key, string engineVersion) =>
        AppendLineAsync(key, new
        {
            v = FormatVersion,
            ts = Now(),
            kind = MarkupEntry.SaveKind,
            actor = MarkupEntry.Agent,
            engineVersion = NullIfEmpty(engineVersion),
        });

    /// <summary>
    /// Record that a writable JVM took the project from disk, whether a first open or a resume. Whatever
    /// an earlier JVM held and did not save is gone from here on, and a later save says nothing about it.
    /// </summary>
    public Task AppendWritableOpenAsync(string key) =>
        AppendLineAsync(key, new
        {
            v = FormatVersion,
            ts = Now(),
            kind = MarkupEntry.WritableOpenKind,
            actor = MarkupEntry.Agent,
        });

    /// <summary>
    /// Record a writable JVM found dead, why, and how much had reached it with no save after it.
    /// </summary>
    public Task AppendJvmDeathAsync(string key, int? exitCode, string? killedFor, int edits, int scripts) =>
        AppendLineAsync(key, new
        {
            v = FormatVersion,
            ts = Now(),
            kind = MarkupEntry.JvmDeathKind,
            actor = MarkupEntry.Agent,
            exitCode,
            killedFor,
            edits,
            scripts,
        });

    /// <summary>
    /// Record a damaged project moved out of the cache, with whatever had been saved in it. The import that
    /// follows starts a new project, and this line is what says the old one still exists and where.
    /// </summary>
    public Task AppendQuarantineAsync(string key, string path, string reason) =>
        AppendLineAsync(key, new
        {
            v = FormatVersion,
            ts = Now(),
            kind = MarkupEntry.QuarantineKind,
            actor = MarkupEntry.Agent,
            path,
            reason,
        });

    /// <summary>Record an import. It starts a new project, and its placement outlives a wiped store here and nowhere else.</summary>
    public Task AppendImportAsync(string key, ImportOutcome imported)
    {
        ArgumentNullException.ThrowIfNull(imported);
        return AppendLineAsync(key, new
        {
            v = FormatVersion,
            ts = Now(),
            kind = MarkupEntry.ImportKind,
            actor = MarkupEntry.Agent,
            engineVersion = NullIfEmpty(imported.EngineVersion),
            sha256 = PersistStore.Sha256OfKey(key),
            program = imported.Program,
            processor = imported.Processor,
            compiler = imported.Compiler,
            @base = AddressForm.Normalize(imported.Base),
            entry = AddressForm.Normalize(imported.Entry),
            functions = imported.FunctionsAfterAnalysis,
            instructions = imported.Instructions,
            function_entries = imported.FunctionEntries,
            placement = imported.Stated is null ? null : ImportPlacement.Of(imported.Stated),
            // The store's record of this import says the same instant, so an import whose record no line here matches is
            // known to be another process's (D158).
            imported_at = imported.ImportedAt?.ToString("o", CultureInfo.InvariantCulture),
        });
    }

    /// <summary>
    /// Record a script about to run. <paramref name="source"/> is where its text is kept, from
    /// <see cref="StoreScriptSourceAsync"/>, or null when it could not be read; <paramref name="scriptPath"/>
    /// is where it came from, for one that was not inline.
    /// </summary>
    public Task AppendRunScriptAsync(string key, string? source, string? scriptPath, IReadOnlyList<string>? args) =>
        AppendLineAsync(key, new
        {
            v = FormatVersion,
            ts = Now(),
            kind = MarkupEntry.RunScriptKind,
            actor = MarkupEntry.Agent,
            source,
            scriptPath,
            args = args ?? [],
        });

    /// <summary>
    /// Record how a script run ended for its caller: <c>ok</c>, <c>error</c>, or <c>caller_left</c>, which
    /// is not an end at all, because nothing stops the script: it may run on and change the program after
    /// this line. A run with no such line has an unknown outcome. <c>changed</c> and <c>effects</c> say what the
    /// program's change events said, null where no reply came. A replay does not read them as intent (D85).
    /// </summary>
    public Task AppendScriptResultAsync(
        string key, string? source, string outcome, int? stdoutBytes, string? stderr, string? error, ScriptEffects? effects = null) =>
        AppendLineAsync(key, new
        {
            v = FormatVersion,
            ts = Now(),
            kind = "script_result",
            actor = MarkupEntry.Agent,
            source,
            outcome,
            changed = effects is null ? (bool?)null : effects.Counts.Count > 0,
            effects_complete = effects?.Complete,
            effects = effects is null ? null : new
            {
                counts = effects.Counts,
                rows = effects.Rows.Select(EffectRow).ToList(),
                rows_dropped = effects.RowsDropped,
            },
            stdoutBytes,
            stderr,
            error,
        });

    /// <summary>One row of a script's effects, in the shape a reply and a line both use.</summary>
    internal static object EffectRow(ScriptEffectRow row) => new
    {
        kind = row.Kind,
        address = AddressForm.Normalize(row.Address),
        old = row.OldValue.Length == 0 ? null : row.OldValue,
        @new = row.NewValue.Length == 0 ? null : row.NewValue,
        comment_slot = row.CommentSlot.Length == 0 ? null : row.CommentSlot,
    };

    /// <summary>
    /// Keep a script's bytes beside the journal under their own hash, and return the path a line refers
    /// to them by: <c>scripts/&lt;sha256&gt;&lt;extension&gt;</c>.
    /// </summary>
    public async Task<string> StoreScriptSourceAsync(byte[] source, string extension, CancellationToken ct)
    {
        var name = Convert.ToHexStringLower(SHA256.HashData(source)) + extension;
        var path = Path.Combine(baseDir, ScriptsFolder, name);
        if (!File.Exists(path))
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            // Through a temp file: a kill mid-write must not leave a torn file under the hash of the
            // whole, where the check above would trust it from then on.
            var temp = $"{path}.{Guid.NewGuid():N}.tmp";
            await File.WriteAllBytesAsync(temp, source, ct).ConfigureAwait(false);
            try
            {
                File.Move(temp, path);
            }
            catch (IOException) when (File.Exists(path))
            {
                File.Delete(temp);   // another run stored the same bytes first
            }
        }
        return $"{ScriptsFolder}/{name}";
    }

    /// <summary>
    /// A stored script's text, or <c>null</c> when <paramref name="source"/> names none. That value comes
    /// from a file on disk and the text goes to the agent, so it has to be a stored source's own shape.
    /// </summary>
    public async Task<string?> ReadScriptSourceAsync(string source, CancellationToken ct)
    {
        if (!StoredSource().IsMatch(source))
        {
            return null;
        }
        var path = Path.Combine(baseDir, ScriptsFolder, source[(ScriptsFolder.Length + 1)..]);
        return File.Exists(path) ? await File.ReadAllTextAsync(path, ct).ConfigureAwait(false) : null;
    }

    /// <summary>The extension a script keeps from its path, or none when that is not a plain one.</summary>
    internal static string ScriptExtension(string scriptPath)
    {
        var extension = Path.GetExtension(scriptPath);
        return PlainExtension().IsMatch(extension) ? extension : "";
    }

    [GeneratedRegex(@"^scripts/[0-9a-f]{64}(\.[A-Za-z0-9]+)?$")]
    private static partial Regex StoredSource();

    [GeneratedRegex(@"^\.[A-Za-z0-9]+$")]
    private static partial Regex PlainExtension();

    private static string Now() => DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture);

    private static string? NullIfEmpty(string? value) => string.IsNullOrEmpty(value) ? null : value;

    private Task AppendLineAsync(string key, object line) => AppendLinesAsync(key, [line]);

    // Takes no cancellation: a line records what has already happened, so a caller going away must not
    // cost the record of it.
    private async Task AppendLinesAsync(string key, IReadOnlyList<object> lines)
    {
        if (lines.Count == 0)
        {
            return;
        }
        var texts = lines.Select(line =>
        {
            // Last on every line, which still opens as it did: a version names a release and each of its candidates' builds
            // alike, and a line outlives the build that wrote it (D164).
            var fields = JsonSerializer.SerializeToNode(line, Json)!.AsObject();
            fields[SourceRevisionField] = ThisBuild.SourceRevision;
            return fields.ToJsonString(Json);
        }).ToList();
        var bytes = Utf8NoBom.GetBytes(string.Concat(texts.Select(text => text + "\n")));
        var path = PathFor(key);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);

        await _writeLock.WaitAsync(CancellationToken.None).ConfigureAwait(false);
        try
        {
            if (RefuseLine is { } refuse && texts.Select(text => refuse(Parse(text))).FirstOrDefault(refused => refused is not null) is { } refused)
            {
                throw refused;
            }
            var file = await OpenForAppendAsync(path).ConfigureAwait(false);
            await using (file.ConfigureAwait(false))
            {
                await file.WriteAsync(bytes, CancellationToken.None).ConfigureAwait(false);
            }
        }
        finally
        {
            _writeLock.Release();
        }
    }

    // The lock is per instance, so another server on this directory, or any tool reading the file, can
    // refuse the open for a moment. Nothing is written until it succeeds, which is why only this retries.
    private static async Task<FileStream> OpenForAppendAsync(string path)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                return new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.Read);
            }
            catch (IOException) when (attempt < AppendOpenAttempts)
            {
                await Task.Delay(AppendOpenRetryDelay).ConfigureAwait(false);
            }
        }
    }

    /// <summary>
    /// Read a program's journal in the order it was written: each file in its own order, and the earlier layout's
    /// lines among the flat file's by their <c>ts</c>, the earlier layout's first where the two are equal.
    /// </summary>
    public async Task<IReadOnlyList<MarkupEntry>> ReadAsync(string key, CancellationToken ct)
    {
        // The lock keeps half of this process's own line out of what is read. Sharing the file keeps the
        // read from refusing an append by anyone, and an append is what cannot be retried by its caller.
        await _writeLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var earlier = new List<MarkupEntry>();
            var flat = new List<MarkupEntry>();
            if (File.Exists(FannedOutPathFor(key)))
            {
                await ReadLinesAsync(FannedOutPathFor(key), earlier, ct).ConfigureAwait(false);
            }
            if (File.Exists(PathFor(key)))
            {
                await ReadLinesAsync(PathFor(key), flat, ct).ConfigureAwait(false);
            }
            return earlier.Count == 0 ? flat : Interleave(earlier, flat);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    // A session of an earlier version still writes the fanned-out file while this one writes the flat one, so taking
    // that file whole first would read its later edits as older than this version's import. A line with no time it can
    // be placed by, a damaged one among them, keeps its place after the line above it in its own file.
    private static List<MarkupEntry> Interleave(List<MarkupEntry> earlier, List<MarkupEntry> flat)
    {
        var merged = new List<MarkupEntry>(earlier.Count + flat.Count);
        int e = 0, f = 0;
        var earlierAt = DateTimeOffset.MinValue;
        var flatAt = DateTimeOffset.MinValue;
        while (e < earlier.Count || f < flat.Count)
        {
            if (e < earlier.Count)
            {
                earlierAt = TimeOf(earlier[e]) ?? earlierAt;
            }
            if (f < flat.Count)
            {
                flatAt = TimeOf(flat[f]) ?? flatAt;
            }
            merged.Add(f == flat.Count || (e < earlier.Count && earlierAt <= flatAt) ? earlier[e++] : flat[f++]);
        }
        return merged;

        static DateTimeOffset? TimeOf(MarkupEntry entry) =>
            DateTimeOffset.TryParse(entry.Timestamp, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var at) ? at : null;
    }

    private static async Task ReadLinesAsync(string path, List<MarkupEntry> entries, CancellationToken ct)
    {
        var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        // The encoding here also skips a byte order mark at the start of the file, which is how format 1
        // began every file.
        using var reader = new StreamReader(file, Encoding.UTF8);
        while (await reader.ReadLineAsync(ct).ConfigureAwait(false) is { } line)
        {
            if (!string.IsNullOrWhiteSpace(line))
            {
                entries.Add(Parse(line));
            }
        }
    }

    private static MarkupEntry Parse(string rawLine)
    {
        // Past the start of a file, a mark means files were concatenated, and it would cost its line.
        var line = rawLine.TrimStart('\uFEFF');
        MarkupEntry? entry;
        try
        {
            entry = JsonSerializer.Deserialize<MarkupEntry>(line, Json);
        }
        catch (JsonException)
        {
            entry = null;
        }

        var kind = entry?.Kind ?? entry?.Detail("tool");
        if (entry is null || string.IsNullOrEmpty(kind))
        {
            // A kill mid-append, or two server instances interleaving writes, must not make the whole
            // history unreadable. Surfaced rather than dropped: this log cannot be regenerated, so a
            // reader has to see that something was lost.
            return new MarkupEntry { Version = 0, Kind = MarkupEntry.DamagedKind, Actor = MarkupEntry.DamagedActor, New = line };
        }

        if (entry.Version == 1)
        {
            // action repeats tool, and sha256 repeats the file name.
            entry.Details?.Remove("tool");
            entry.Details?.Remove("action");
            entry.Details?.Remove("sha256");
        }
        return entry with { Kind = kind, Address = AddressForm.NormalizeIfAddress(entry.Address) };
    }
}

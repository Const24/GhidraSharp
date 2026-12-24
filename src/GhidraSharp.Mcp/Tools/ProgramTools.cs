using System.ComponentModel;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol;
using ModelContextProtocol.Server;

namespace Const24.GhidraSharp.Mcp.Tools;

/// <summary>Open/close a program and get its section layout — the session lifecycle tools.</summary>
[McpServerToolType]
public sealed class ProgramTools
{
    private const string BaseTakenFromAnotherImageNote =
        "base_address was taken from an import of another image. A base belongs to each image, and at a wrong one the import " +
        "succeeds and analyzes to almost nothing rather than failing: few functions for the image's size is the sign. Where " +
        "this image runs elsewhere, open it again stating baseAddress.";

    [McpServerTool(Name = "open_program", ReadOnly = false, Destructive = false, Idempotent = false, OpenWorld = false)]
    [Description(
        "Open a binary (by content sha or path) and get a program_id for every other tool. The id stays " +
        "valid until you close it — keep it. Opening the same binary again returns the same id. A placement " +
        "(languageId, baseAddress, entryPoint, memoryPlan, analyzerOptions, seedFile, context) that the binary's first " +
        "import was not made with opens another import beside it, a program of its own with its own id, markup and " +
        "journal, and import_tag says its tag; stating it again reopens it, and stating nothing opens the first import. A " +
        "language, base or entry an import left to the container or the loader counts as what it came to, the value " +
        "list_store gives, so stating that back reopens the program. The first " +
        "open of an uncached binary blocks through import and full analysis (minutes); a cached reopen " +
        "is fast. Pass writable:true only when you intend to edit: a program_id and its writability belong to every caller of " +
        "this server, so that open makes the id writable for all who hold it, and its reply and every later one say when under " +
        "made_writable. An open without writable returns a program already open writable as it is, writable true; " +
        "close_program and an open are the way back to read-only. A headerless binary needs languageId. " +
        "The reply says how many functions the program has, on a first import whether analysis is what " +
        "found them — for a headerless image that is how a wrong base shows itself — whether " +
        "earlier sessions left markup on record, and what became of it, which Ghidra analyzed this " +
        "program and which runs it now. The id comes from the binary's content and placement, so it means the same program " +
        "after a restart; a kept id this server has not opened yet is refused until it is opened again. " +
        "functions counts those this program defines, the set list_functions lists; external_functions counts " +
        "the imports that are functions, the rows of imports with is_function true. While a script runs on a program already open, an open leaves both counts out " +
        "rather than wait for it, and not_counted says so. A headerless import also says what its entry came to: entry.decoded " +
        "says only whether an instruction of this language decodes there. False on an entry defaulted to the base means " +
        "the image opens with data, or its code is another language's; true is no proof of code, since a language with a " +
        "dense encoding decodes a table of addresses and fill too. A stated entry that decodes nothing is refused. An import that decodes no instruction at all adds " +
        "decode_sample: places spread over the image's bytes, how many were fill and not tried, and how many start eight " +
        "instructions in a row under this language, with the first. Runs elsewhere point at the entry, none at the " +
        "language, and either is a lead, since data decodes too. survey_program gives the same sample for a program with " +
        "no function. An import counts in undecodable_flow_targets the places code flows on to whose bytes the " +
        "language decodes to nothing, and names each other variant of the processor that decodes them: an image for a " +
        "variant with instructions this language lacks loses its code there. A project another process holds open is refused, naming that process; snapshot:true then " +
        "opens a read-only copy of what it last saved. separateCopy:true opens such a copy under a program_id of its own even " +
        "while this server has the program open, for a program as it was saved, without what others did to it in memory since.")]
    public static async Task<object> OpenProgram(
        SessionManager sessions,
        MarkupJournal journal,
        [Description("A content sha256 (already cached) or a path to the binary.")] string program,
        [Description("Open for modification (needed by the write tools). Without it a program not open here opens read-only, and one open writable here already is returned as it is, writable.")] bool writable = false,
        [Description(
            "Processor to import as, e.g. 'SuperH:BE:32:SH-2' — required for a binary with no container " +
            "for Ghidra to read it from (a raw image, a decrypted payload, a memory dump); list_languages " +
            "gives the exact spelling.")]
        string? languageId = null,
        [Description(
            "Where this headerless image actually runs, hex. The raw loader places it at 0, where its own " +
            "pointers, jump tables and PC-relative constants resolve to nothing and analysis finds almost " +
            "no code. The base belongs to the individual image: two " +
            "kernels from one product routinely load at different addresses, and at the wrong one the " +
            "import succeeds and analyzes to almost nothing rather than failing. Establish it from the " +
            "image itself — the base where the most of its own 32-bit words point back inside it. The base moves the " +
            "image alone: the blocks, labels and entry points the processor's definition places stay at the processor's " +
            "addresses, and analysis starts at the base or entryPoint. Where else the image's code starts is said by a " +
            "code row of seedFile, one for each slot of a table of branches such as classic ARM's vectors, a pointers " +
            "row for a table of addresses, or define_pointed_functions on the open program. placementFrom " +
            "takes another import's base where this is not stated, and its reply says so under placement_taken.")]
        string? baseAddress = null,
        [Description(
            "Where to start disassembling, hex; defaults to the base address for a headerless import. " +
            "Give it explicitly when the image opens with a vector table rather than instructions. A stated " +
            "entry is listed by exports, and the import is refused if no instruction decodes there.")]
        string? entryPoint = null,
        [Description(
            "Ranges this import is told about. A range on the image's own bytes is split and takes its permissions " +
            "exactly there, which is the main use: a raw image's one block is writable, so the decompiler will not " +
            "read literal pools or jump tables in it as constants. Mark only what you know, since bytes that differ " +
            "between builds, marked read-only, get folded into constants too. An unmapped range is a window with no " +
            "bytes, or with fileOffset those file bytes placed there; windows do not help find code, and one reaching " +
            "the last address of the space draws a warning. Anything else refuses the import. volatile:true on an entry says " +
            "its bytes change without the program writing them, as a peripheral register's do: the decompiler then assumes no " +
            "value there, so a loop waiting on a register keeps its body and the code after it, where it otherwise reads as " +
            "one that never ends. The C is still Ghidra's reading of such a range: a read whose value is not used can be " +
            "absent from it, and a mask the code loads from memory can read as 1 or 0, so take the sequence of accesses " +
            "from listing, and a mask from the address listing shows it loaded from.")]
        IReadOnlyList<MemoryPlanEntry>? memoryPlan = null,
        [Description(
            "Analyzer name to true or false, for this import. An unknown name refuses the import, and the refusal " +
            "lists the registered ones. One that declines this program comes back as not_applicable.")]
        IReadOnlyDictionary<string, bool>? analyzerOptions = null,
        [Description(
            "A tab-separated file of seeds: address, then function and an optional name, code, or pointers and a count; " +
            "# starts a comment line. code decodes there before analysis, for code nothing reaches yet. function makes " +
            "one after analysis, highest first, for code it decoded and no function covers, and its name also goes on a " +
            "function analysis found there. pointers reads that many code pointers from the address on, such as a " +
            "vector table, and does both for each, in the instruction set the pointer's low bit names where the " +
            "language has one (ARM Thumb). No table is read unless a row states it: one that code installs at run " +
            "time, or that analysis did not take for pointers, needs its own row, or define_pointed_functions once " +
            "the program is open. A seed that fails is a row in the reply. Omitted, " +
            "<journal root>/<sha>.seeds.tsv is used at an import if it exists, and <sha>-<import_tag>.seeds.tsv at any " +
            "import after the first.")]
        string? seedFile = null,
        [Description(
            "Values for fields of the language's context register, set before anything is decoded: each entry is a register, " +
            "a value, and start and end (end included) or neither for everywhere the program has memory. For code in an " +
            "instruction set that a bit of the context names and no language variant starts in: PowerPC VLE is vle 1 under " +
            "a VLE language, which otherwise decodes as plain PowerPC and finds almost no code. Where a language variant " +
            "says it, as ARM:LE:32:Cortex says Thumb, name the variant instead. A register the language's context " +
            "register has no field of, in the language's own spelling and case, refuses the import, and the refusal lists the " +
            "fields; so does a value past the field's width, and that refusal names the width. An entry for a range stands over one for everywhere, and two for one " +
            "register may not overlap.")]
        IReadOnlyList<ContextEntry>? context = null,
        [Description(
            "Open a read-only copy of the program's project rather than the project itself, for one another process holds " +
            "open: what that process last saved, without waiting for it to let go. Changes it has not saved are not in the " +
            "copy, nothing done on the copy reaches the project or the journal, and close_program deletes it. Needs the " +
            "program in the store already. A program this server has open is returned as it is; one it had suspended, or " +
            "whose JVM died, is opened again, and if another process took the project meanwhile the copy takes its place " +
            "under the same program_id. For a copy beside the program this server has open, separateCopy.")]
        bool snapshot = false,
        [Description(
            "Open a read-only copy of what the program's project last saved under a program_id of its own, whoever holds the " +
            "project, this server included. The program this server has open stays as it is for whoever uses it, and nothing it " +
            "holds unsaved, such as code a script or define_function decoded, is in the copy: a way to see the program as saved " +
            "without close_program force, which would discard that work. Nothing done on the copy reaches the project or the " +
            "journal, and close_program deletes it. Each call takes another copy, on a JVM of its own, a call repeated after a timeout too: " +
            "list_programs shows the copy the first one left. Close each when done. " +
            "Needs the program in the store already.")]
        bool separateCopy = false,
        [Description(
            "Open a read-only copy of the program as its import left it, under a program_id of its own: the analysis alone, with " +
            "none of the edits, script runs or analyses anyone saved into the project since, which separateCopy does hold. The " +
            "store keeps that state aside before a program's first save, and list_store says of each entry whether the store " +
            "has it; an entry it holds none for, as one imported before the store kept such copies, saved or not, is " +
            "refused, and the refusal names the way round. Nothing done on the copy reaches the project or the journal, close_program deletes it, and each call takes another copy on a JVM of its " +
            "own. Needs the program in the store already.")]
        bool asImported = false,
        [Description(
            "A program_id, open here or kept in the store, whose import's languageId, baseAddress, memoryPlan and context " +
            "this open takes wherever it states none of its own: for another image of the same hardware, or another import " +
            "of this one, without stating the plan again. What this call states wins, field by field, and an empty " +
            "memoryPlan or context takes none. A context is of its language: an open stating a languageId other than the one " +
            "that import was made in takes none. The base comes with the plan, whose ranges are addresses, though a base " +
            "belongs to each image: state baseAddress where this image runs elsewhere. A plan or a context range taken that " +
            "misses this image refuses the import, as one stated does. entryPoint, analyzerOptions and seedFile belong to " +
            "each image and are not taken. It is the same import as one stating those values by hand, and the reply says " +
            "the language, base, plan and context it has, and under placement_taken which of them were taken, with a note " +
            "when the base came from another image.")]
        string? placementFrom = null,
        CancellationToken ct = default)
    {
        if ((snapshot || separateCopy) && writable)
        {
            throw new McpException(separateCopy
                ? "a separate copy is one that nothing saves, so it opens read-only; drop writable or separateCopy"
                : "a snapshot is a copy that nothing saves, so it opens read-only; drop writable or snapshot");
        }
        // A context value the wire cannot carry is refused here, by its entry, before a server starts for the import.
        _ = ContextEntry.ToValues(context);
        if (asImported && (writable || snapshot || separateCopy))
        {
            throw new McpException(writable
                ? "a copy as imported is one that nothing saves, so it opens read-only; drop writable or asImported"
                : "asImported opens the program as its import left it, and snapshot and separateCopy open it as last saved: " +
                  "state one of them");
        }
        string[]? took = null;
        string? tookFromSha = null;
        if (placementFrom is not null)
        {
            // Taken as plain values before anything reads them, so the import is the one these values name: stating them
            // by hand opens it again, and nothing downstream knows where they came from (D171). Only the reply says
            // which were taken, since a base taken from another image is the one value this call may not have meant (D177).
            var (fromKey, taken, fromLanguage) = sessions.PlacementOf(placementFrom);
            tookFromSha = PersistStore.Sha256OfKey(fromKey);
            took = [];
            if (languageId is null && taken.LanguageId is not null)
            {
                (languageId, took) = (taken.LanguageId, [.. took, nameof(languageId)]);
            }
            if (baseAddress is null && taken.BaseAddress is not null)
            {
                (baseAddress, took) = (taken.BaseAddress, [.. took, nameof(baseAddress)]);
            }
            if (memoryPlan is null && taken.MemoryPlan is not null)
            {
                (memoryPlan, took) = (taken.MemoryPlan, [.. took, nameof(memoryPlan)]);
            }
            // Context decides how every byte decodes, and goes with the language and the base, not with one image (D212, D243).
            // A context is of its language's register: under another language this call states it would set whatever that one
            // calls by the same name, or be refused naming an entry the call never stated (D249).
            if (context is null && taken.Context is not null && (languageId is null || languageId == fromLanguage))
            {
                (context, took) = (taken.Context, [.. took, nameof(context)]);
            }
        }
        // All of these are import-time: they are baked into the cached project, so a reopen that agrees with them opens
        // it, and one naming a different one opens the import made with what it names (D123).
        var spec = new PersistStore.ImportSpec(languageId, baseAddress, entryPoint)
        {
            MemoryPlan = memoryPlan,
            AnalyzerOptions = analyzerOptions,
            SeedFile = seedFile,
            Context = context is null or { Count: 0 } ? null : context,
        };
        var opened = asImported
            ? new SessionManager.Opened(await sessions.OpenAsImportedAsync(program, spec, ct).ConfigureAwait(false), MadeWritable: false)
            : separateCopy
            ? new SessionManager.Opened(await sessions.OpenSeparateCopyAsync(program, spec, ct).ConfigureAwait(false), MadeWritable: false)
            : snapshot
                ? new SessionManager.Opened(await sessions.OpenSnapshotAsync(program, spec, ct).ConfigureAwait(false), MadeWritable: false)
                : await sessions.OpenReportingAsync(program, writable, spec, ct).ConfigureAwait(false);
        var s = opened.Session;
        var imported = s.ClaimImport();
        // Earlier markup is the one thing an opener cannot see and most needs to: the program shows the
        // names but not that a previous session chose them, nor why. D13 — a discipline the caller would
        // otherwise have to remember belongs in the return shape, so the open says it rather than
        // relying on the habit of asking.
        var prior = MarkupSummary.Of(
            await journal.ReadAsync(s.StoreKey, ct).ConfigureAwait(false),
            sessions.Store,
            s.StoreKey,
            s.Snapshot is { } readAs
                ? new MarkupSummary.CopyOf(
                    ProgramSession.IdFor(s.StoreKey),
                    readAs.AsImported,
                    readAs.TakenUtc,
                    // A snapshot has the program_id the project would; separateCopy and asImported take one of their own.
                    Snapshot: s.ProgramId == ProgramSession.IdFor(s.StoreKey),
                    HeldByAnotherProcess: readAs.HeldByAnotherProcess)
                : null);
        // Only to the first caller to hear of it, which this is if the open is what found the JVM dead, and
        // before the lease, which would refuse this call to say the same thing.
        var death = s.ClaimUntoldDeath();
        // Asked of the program rather than taken from the session: an open of a known program hands back
        // the session it has, and a script may have defined functions since (D33).
        using var lease = await sessions.LeaseAsync(s.ProgramId, ct).ConfigureAwait(false);
        // A script holds the engine until it ends, and the count waited behind it, so an open of a program already
        // open came back only when the script did. A count from before the script would read as today's (D100).
        var counted = !lease.Session.IsRunningAScript;
        var functions = counted ? await lease.Session.Client.ListFunctionsAsync(false, ct).ConfigureAwait(false) : null;
        var imports = counted ? await lease.Session.Client.ListImportsAsync(null, ct).ConfigureAwait(false) : null;
        // On the open that imported, where the language was just chosen and a wrong one shows as code that stops (D126).
        var gaps = imported is not null && counted ? await lease.Session.Client.GetFlowGapsAsync(null, ct).ConfigureAwait(false) : null;
        // Where the import's own numbers read two ways: no code at all (D170).
        var sample = counted && imported is { Instructions: 0 }
            ? await ImportLeads.DecodeSampleAsync(lease.Session.Client, ct).ConfigureAwait(false)
            : null;
        return new
        {
            program_id = s.ProgramId,
            sha = s.Sha256,
            import_tag = s.ImportTag,
            writable = s.Writable,
            made_writable = s.MadeWritableUtc is not { } raised ? null : new
            {
                at = raised,
                by_this_open = opened.MadeWritable ? true : (bool?)null,
                note = MadeWritableNote,
            },
            language = s.Language,
            base_address = s.ImageBase,
            entry_point = s.Import?.EntryPoint,
            compiler_spec = s.CompilerSpec,
            memory_plan = MemoryPlanEntry.Reply(s.Import?.MemoryPlan),
            placement_taken = took is null ? null : new
            {
                from = placementFrom,
                parameters = took,
                note = took.Contains(nameof(baseAddress)) && tookFromSha != s.Sha256 ? BaseTakenFromAnotherImageNote : null,
            },
            analyzer_options = s.Import?.AnalyzerOptions,
            seeds_sha256 = s.Import?.SeedsSha256,
            context = ContextEntry.Reply(s.Import?.Context),
            functions = functions?.Count,
            external_functions = imports?.Count(i => i.IsFunction),
            not_counted = counted ? null : NotCountedUnderAScript,
            snapshot = s.Snapshot is not { } copy ? null : new
            {
                of_project = copy.OfProject,
                taken_at = copy.TakenUtc,
                separate_copy = s.IsSeparateCopy ? true : (bool?)null,
                as_imported = copy.AsImported ? true : (bool?)null,
                note = copy.AsImported ? AsImportedNote : s.IsSeparateCopy ? SeparateCopyNote : SnapshotNote,
            },
            analyzed_under = AnalyzedUnder(s),
            running_under = RunningUnder(s),
            // Only when this call did the import. A cached reopen runs no analyzer, and saying so
            // would read as "never analyzed" about a program analyzed on some earlier open.
            import = imported is null ? null : new
            {
                analyzed = imported.Analyzed,
                functions_before_analysis = imported.FunctionsBeforeAnalysis,
                functions_after_analysis = imported.FunctionsAfterAnalysis,
                instructions = imported.Instructions,
                undecodable_flow_targets = gaps?.UndecodableFlowTargets,
                undecodable = gaps is null ? null : GraphTools.Undecodable(gaps),
                placement_from_journal = imported.PlacementFromJournal ? true : (bool?)null,
                warnings = imported.Report is { Warnings.Count: > 0 } ? imported.Report.Warnings : null,
                analyzers = imported.Report is { Analyzers.Count: > 0 }
                    ? imported.Report.Analyzers.Select(a => new { name = a.Name, enabled = a.Enabled, status = a.Status }).ToList()
                    : null,
                // Apart from functions_after_analysis, which counts them, so that what analysis found can still be read: with
                // each function Ghidra made of what a seed's stub jumps to.
                seeded = imported.Report?.Seeds
                    .Where(s => s is { Kind: "function" or "pointer", Outcome: "created" })
                    .Sum(s => 1 + s.AlsoMade.Count) ?? 0,
                seeds = imported.Report is { Seeds.Count: > 0 } ? SeedRows(imported.Report.Seeds) : null,
                entry = imported.Placed is not { } e ? null : new
                {
                    address = e.Address,
                    stated = e.Stated,
                    decoded = e.Decoded,
                    function_created = e.FunctionCreated,
                },
                decode_sample = sample is null ? null : ImportLeads.Reply(sample, s.Language),
            },
            // Null — which the transport drops — when there is none: a first open has nothing to say,
            // and an "edits: 0" on every open trains a reader to skip the field on the open that matters.
            prior_markup = !prior.HasAnything ? null : new
            {
                edits = prior.Edits,
                scripts = NullIfZero(prior.Scripts),
                analyses = NullIfZero(prior.Analyses),
                last = prior.Last,
                unsaved = NullIfZero(prior.Unsaved),
                lost = NullIfZero(prior.Lost),
                save_unknown = NullIfZero(prior.SaveUnknown),
                before_last_import = NullIfZero(prior.BeforeLastImport),
                replayed = NullIfZero(prior.Replayed),
                freshly_imported = prior.FreshlyImported ? true : (bool?)null,
                damaged_lines = NullIfZero(prior.DamagedLines),
                quarantined = prior.Quarantined.Count == 0 ? null : prior.Quarantined.Select(q => new { path = q.Path, reason = q.Reason }).ToList(),
                unrecorded_import = prior.UnrecordedImport is not { } other ? null : new { at = other.At, by = other.Client },
                note = prior.Note,
            },
            jvm_death = death is null ? null : DeathRow(death, death.LastOutput),
        };
    }

    private const string NotCountedUnderAScript =
        "A script is running on this program, so functions and external_functions are left out: counting waits for the " +
        "engine, which the script holds until it ends. list_programs shows script_running until then.";

    private const string MadeWritableNote =
        "This program was open read-only on this server, and an open_program with writable:true made it writable at that " +
        "time, under the same program_id, for every caller holding it: an edit or a script any of them sends now reaches the " +
        "program, a script run is journaled, and save_program saves it all. A caller that needs a program nothing saves " +
        "opens it with separateCopy:true.";

    private const string SnapshotNote =
        "A read-only copy of the project as its holder last saved it, taken at taken_at: what the holder has not saved is not " +
        "in it, nothing done on it reaches the project or the journal, and close_program deletes it. Once the holder has " +
        "closed the project, close_program this and open it again without snapshot for the project itself.";

    private const string SeparateCopyNote =
        "A read-only copy of the project as it was last saved, taken at taken_at, under a program_id of its own: what any session " +
        "holds unsaved, this server's own of the program among them, is not in it, nothing done on it reaches the project or " +
        "the journal, and close_program deletes it.";

    private const string AsImportedNote =
        "A read-only copy of the program as its import left it, taken at taken_at, under a program_id of its own: the analysis " +
        "alone. None of the edits, script runs or analyses on record for the program are in it, saved or not; prior_markup " +
        "counts them for the project, which the id without _copy opens. Nothing done on the copy reaches the project or the " +
        "journal, and close_program deletes it.";

    // Rows only for what did not go through or cost something: a long seed file that worked has nothing to say place by place.
    private static object SeedRows(IReadOnlyList<SeedOutcome> seeds)
    {
        var alsoMade = seeds
            .SelectMany(s => s.AlsoMade.Select(also => new { address = s.Address, entry = also.Entry, name = also.Name }))
            .ToList();
        // Cut as define_pointed_functions cuts the same rows: a table of stubs has one for each (D279).
        var budget = SizeCut.RowsChars;
        var listed = SizeCut.Fitting(alsoMade.Take(AnnotationTools.MostPointerRows).ToList(), ref budget);
        return new
        {
            function = Counted(seeds.Where(s => s.Kind == "function")),
            code = Counted(seeds.Where(s => s.Kind == "code")),
            pointer = seeds.Any(s => s.Kind == "pointer") ? Counted(seeds.Where(s => s.Kind == "pointer")) : null,
            // With a function that was made and whose stated name was refused, which created counts (B76).
            failed = seeds
                .Where(s => s.Outcome == "failed" || s is { Outcome: "created", Reason: "name_refused" })
                .Select(s => new { kind = s.Kind, address = s.Address, target = s.Target, reason = s.Reason, detail = s.Detail })
                .ToList(),
            carved = seeds
                .Where(s => s.CarvedFrom is not null)
                .Select(s => new { address = s.Address, carved_from = s.CarvedFrom })
                .ToList(),
            also_made = alsoMade.Take(listed).ToList(),
            also_made_total = alsoMade.Count > listed ? alsoMade.Count : (int?)null,
            replaced_names = seeds
                .Where(s => s.ReplacedName is not null)
                .Select(s => new { address = s.Address, name = s.Name, replaced_name = s.ReplacedName })
                .ToList(),
        };
    }

    private static Dictionary<string, int> Counted(IEnumerable<SeedOutcome> seeds) =>
        seeds.GroupBy(s => s.Outcome, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.Count(), StringComparer.Ordinal);

    // Two plain fields and no note: on a store older than the Ghidra in use a note would fire on every program, and
    // be read past on the one that matters. The server half reads null on an entry that never recorded it, never today's.
    private static object AnalyzedUnder(ProgramSession s) => new { ghidra = s.CreatedWith, server = s.AnalyzedByServer };

    private static object? RunningUnder(ProgramSession s) =>
        s.Server is { HasExited: false } server
            ? new { ghidra = server.Info.GhidraVersion, server = server.Info.ServerVersion.Length == 0 ? null : server.Info.ServerVersion }
            : null;

    // The transport drops a null, and these counts are worth reading only where they are not zero.
    private static int? NullIfZero(int count) => count == 0 ? null : count;

    // A count is under one name or the other: with a save on its way, what the JVM held may be in the project.
    private static object DeathRow(JvmDeath death, string? lastOutput) => new
    {
        exit_code = death.ExitCode,
        killed_for = death.KilledFor,
        edits_lost = death.SaveOnItsWay ? (int?)null : death.EditsHeld,
        scripts_lost = death.SaveOnItsWay ? (int?)null : death.ScriptsHeld,
        edits_unknown = death.SaveOnItsWay ? death.EditsHeld : (int?)null,
        scripts_unknown = death.SaveOnItsWay ? death.ScriptsHeld : (int?)null,
        crash_report = death.CrashReport,
        last_output = lastOutput,
    };

    // ARM spells the condition into the mnemonic, so one variant's gap to another runs past a thousand names.
    private const int MnemonicsShown = 12;

    [McpServerTool(Name = "list_languages", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "The processor languages this Ghidra install supports — how to spell the languageId that " +
        "open_program needs for a headerless binary. Filter case-insensitively by processor, id or " +
        "description ('superh', 'arm', 'v850'). Needs no open program. With a filter, each language also says in " +
        "not_decoded what each other variant of its processor, byte order and address size decodes that it does not: " +
        "how many of 65,536 encodings tried under each, and the first mnemonics they decode to that this language has " +
        "none of, in order, with mnemonics_total when there are more. " +
        "Code for an instruction a language lacks stops at the first one, so pick the variant whose instructions the " +
        "image uses; the first filtered call loads each language it compares, which takes seconds.")]
    public static async Task<object> ListLanguages(
        SessionManager sessions,
        [Description("Case-insensitive substring of the id, processor or description; omit for all.")] string? filter = null,
        [Description("Row offset to start the page at.")] int offset = 0,
        [Description(Paginate.LimitDescription)] int limit = 50,
        CancellationToken ct = default)
    {
        // A filter goes to the server, which matches id, processor and description ignoring case, and compares what it lists.
        var matches = string.IsNullOrWhiteSpace(filter)
            ? await sessions.LanguagesAsync(ct).ConfigureAwait(false)
            : await sessions.LanguagesAsync(filter, ct).ConfigureAwait(false);
        return Paginate.Of(
            [.. matches.Select(l => new
            {
                id = l.Id,
                processor = l.Processor,
                endian = l.Endian,
                size = l.Size,
                variant = l.Variant,
                description = l.Description,
                not_decoded = l.NotDecoded.Count == 0
                    ? null
                    : l.NotDecoded.Select(g => new
                    {
                        language_id = g.LanguageId,
                        encodings = g.Encodings,
                        mnemonics = g.Mnemonics.Take(MnemonicsShown).ToList(),
                        mnemonics_total = g.Mnemonics.Count > MnemonicsShown ? g.Mnemonics.Count : (int?)null,
                    }).ToList(),
            })],
            offset,
            limit);
    }

    [McpServerTool(Name = "list_programs", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "Every program this server knows: program_id, sha, import_tag, writability, made_writable_at when an open_program " +
        "with writable:true made a program opened read-only writable for everyone holding its id, whether it has unsaved markup, " +
        "and whether it is resident (holding a live JVM) or not. A program_id stays valid until you " +
        "close it — a suspended program comes back by itself on the next call that uses it, and so does " +
        "one whose JVM died, which is listed with what went with it. call_given_up names a call whose caller " +
        "canceled it with nothing answered since: canceling ends the wait and not the work, so the JVM may " +
        "still be on it, with later calls queued behind it. A script keeps running after its caller leaves. snapshot marks a " +
        "read-only copy of a project, which open_program made when asked for one, separate_copy one under an id of its own, and " +
        "as_imported one of the program as its import left it rather than as last saved.")]
    public static object ListPrograms(SessionManager sessions) =>
        sessions.OpenSessions().Select(s => new
        {
            program_id = s.ProgramId,
            sha = s.Sha256,
            import_tag = s.ImportTag,
            program = s.ProgramName,
            source = s.SourcePath,
            writable = s.Writable,
            made_writable_at = s.MadeWritableUtc,
            snapshot = s.Snapshot is { } copy
                ? new
                {
                    of_project = copy.OfProject,
                    taken_at = copy.TakenUtc,
                    separate_copy = s.IsSeparateCopy ? true : (bool?)null,
                    as_imported = copy.AsImported ? true : (bool?)null,
                }
                : null,
            unsaved_changes = s.IsDirty,
            language = s.Language,
            base_address = s.ImageBase,
            entry_point = s.Import?.EntryPoint,
            context = ContextEntry.Reply(s.Import?.Context),
            analyzed_under = AnalyzedUnder(s),
            running_under = RunningUnder(s),
            // Suspended is not closed: the id still works, the next call through it just pays a few
            // seconds to bring the JVM back from the cache.
            resident = s.IsResident,
            resumes = s.ResumeCount,
            call_given_up = s.Server?.CallGivenUp,
            script_running = s.IsRunningAScript ? true : (bool?)null,
            jvm_deaths = NullIfZero(s.JvmDeaths),
            last_jvm_death = s.LastDeath is { } death ? DeathRow(death, lastOutput: null) : null,
        }).ToList();

    [McpServerTool(Name = "list_store", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "Every placement of every binary already imported into the store, open or not, a binary's first import " +
        "before its other imports: the program_id it opens as, the sha open_program takes, import_tag (null for the " +
        "first import), its program name (null when its marker went: the next open reads it from the project), what it " +
        "was imported as (language, base_address and entry_point as the import placed them, and what the caller " +
        "stated of the rest), when and by whom (the MCP client, server process and machine; this_process when that " +
        "process is this one), and the server version that imported it. as_imported says what open_program asImported " +
        "would open: 'the project, not saved since its import', 'a copy kept before the first save', or null when the " +
        "store holds no such copy, as for an entry imported before it kept them, saved or not. binary_kept says whether " +
        "the store keeps a copy of the binary, so that open_program by sha can make another import of it with no path; " +
        "an import checks the copy against the sha, and one that no longer matches is refused and deleted. A field an " +
        "older import did not record is " +
        "null. list_programs knows only what this process opened. Starts no JVM.")]
    public static object ListStore(
        SessionManager sessions,
        [Description("Row offset to start the page at.")] int offset = 0,
        [Description(Paginate.LimitDescription)] int limit = 50) =>
        Paginate.Of(
            [.. sessions.Store.Entries().Select(e => new
            {
                program_id = ProgramSession.IdFor(e.Key),
                sha = e.Sha256,
                import_tag = e.ImportTag,
                program = e.ProgramName,
                // What the import came to where it recorded that, and before that only what its caller stated.
                language = e.ImportedAs?.LanguageId ?? e.Import.LanguageId,
                compiler_spec = e.Import.CompilerSpec,
                base_address = e.ImportedAs?.ImageBase ?? e.Import.BaseAddress,
                entry_point = e.ImportedAs?.EntryPoint ?? e.Import.EntryPoint,
                memory_plan = MemoryPlanEntry.Reply(e.Import.MemoryPlan),
                analyzer_options = e.Import.AnalyzerOptions,
                seeds_sha256 = e.Import.SeedsSha256,
                context = ContextEntry.Reply(e.Import.Context),
                imported_at = e.ImportedBy?.At,
                imported_by = e.ImportedBy is not { } by ? null : new
                {
                    client = by.Client,
                    process = by.Process,
                    machine = by.Machine,
                    this_process = by.IsThisProcess(),
                },
                analyzed_by_server = e.AnalyzedByServer,
                as_imported = sessions.Store.AsImported(e.Key) switch
                {
                    PersistStore.AsImportedSource.UnsavedProject => "the project, not saved since its import",
                    PersistStore.AsImportedSource.KeptCopy => "a copy kept before the first save",
                    PersistStore.AsImportedSource.None => null,
                    _ => null,
                },
                binary_kept = sessions.Store.KeptBinaryPath(e.Sha256) is not null,
            })],
            offset,
            limit);

    [McpServerTool(Name = "close_program", ReadOnly = false, Destructive = true, Idempotent = true, OpenWorld = false)]
    [Description(
        "Forget a program and drop its program_id; unsaved markup blocks this unless force:true discards " +
        "it, for every caller: callers of this server share one session of a program, its unsaved work included, " +
        "and the reply then says what it discarded. Force also ends the edits in flight on this program, but a " +
        "read, or a save or script that has started, keeps it open while its caller waits: close is refused until " +
        "that call answers or its caller " +
        "cancels. Not needed to free memory — idle programs are suspended automatically and a suspended one costs " +
        "nothing. It is the way out of a call that will not end, such as a script whose caller has canceled or " +
        "one list_programs shows under call_given_up, because closing ends the program's JVM.")]
    public static async Task<string> CloseProgram(
        SessionManager sessions,
        [Description("The program_id to close.")] string programId,
        [Description("Discard unsaved changes, every caller's, instead of refusing to close, and end any write still waiting on this program.")] bool force = false,
        CancellationToken ct = default)
    {
        var closed = await sessions.CloseAsync(programId, force, ct).ConfigureAwait(false);
        return closed.Reply;
    }

    [McpServerTool(Name = "verify_image", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "Check that a headerless import still holds its image where the import recorded placing it: the first " +
        "block starts at the recorded base, and the file's bytes read back out of the program hash to the sha the " +
        "program is known by. verdict is matched, differs or not_applicable, the last for a program a container " +
        "placed or file blocks that do not run on from one another. On differs, differences names each range with " +
        "its file offset and address, while the source file is still there unchanged; a byte patched since the " +
        "import is reported, not excused. matched means placed as recorded, not that the base is right: an image " +
        "imported at a wrong base verifies just as well. Also says what the entry came to. Reads every byte, so " +
        "it takes time on a large image.")]
    public static async Task<object> VerifyImage(
        SessionManager sessions,
        [Description("The program_id to check.")] string programId,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        return await ImageVerification.VerifyAsync(lease.Session, ct).ConfigureAwait(false);
    }

    [McpServerTool(Name = "memory_map", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description(
        "List the program's memory blocks/sections: for each, its name, address range, size, permissions, and whether " +
        "it has bytes (initialized), holds bytes of the imported file (file_backed), is in the running program's " +
        "address space (loaded), shares its addresses with another block in a space of its own (overlay), and is marked " +
        "as changing without the program writing it (volatile), which a memoryPlan entry states at import.")]
    public static async Task<object> MemoryMap(
        SessionManager sessions,
        [Description("The program_id to query.")] string programId,
        CancellationToken ct = default)
    {
        using var lease = await sessions.LeaseAsync(programId, ct).ConfigureAwait(false);
        var s = lease.Session;
        var blocks = await s.Client.ListMemoryBlocksAsync(ct).ConfigureAwait(false);
        return blocks.Select(b => new
        {
            name = b.Name,
            start = b.Start,
            end = b.End,
            size = b.Size,
            initialized = b.Initialized,
            read = b.Read,
            write = b.Write,
            execute = b.Execute,
            file_backed = b.FileBacked,
            loaded = b.Loaded,
            overlay = b.Overlay,
            @volatile = b.Volatile,
        }).ToList();
    }
}

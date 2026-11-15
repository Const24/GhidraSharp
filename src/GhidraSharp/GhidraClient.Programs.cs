using System.Globalization;
using Const24.GhidraSharp.Protocol;

namespace Const24.GhidraSharp;

public sealed partial class GhidraClient
{
    /// <summary>
    /// Open a program and make it the server's current program. Opens an existing
    /// Ghidra project program when <paramref name="projectPath"/> is given,
    /// otherwise imports the binary at <paramref name="programPath"/>.
    /// </summary>
    /// <param name="programPath">
    /// A binary file to import; or, in a project, a program's path as <see cref="ListProjectProgramsAsync"/>
    /// gives it, e.g. <c>"/firmware/target"</c>, or the bare name of a program in the root folder.
    /// </param>
    /// <param name="projectPath">A Ghidra project (<c>.gpr</c>/<c>.rep</c> or its folder); empty to import a binary into a scratch project.</param>
    /// <param name="languageId">Language/compiler-spec id to use when importing a raw binary (ignored when opening an existing program).</param>
    /// <param name="analyze">Run auto-analysis after importing a binary.</param>
    /// <param name="writable">Open the program for modification (required for renaming). Default is read-only, leaving the source project untouched; changes are never auto-saved.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">The server could not open the program.</exception>
    public async Task<ProgramInfo> OpenProgramAsync(
        string programPath,
        string projectPath = "",
        string languageId = "",
        bool analyze = true,
        bool writable = false,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(programPath);
        var reply = await _client.OpenProgramAsync(
            new OpenProgramRequest
            {
                ProgramPath = programPath,
                ProjectPath = projectPath,
                LanguageId = languageId,
                Analyze = analyze,
                Writable = writable,
            },
            cancellationToken: ct);

        if (!reply.Success)
        {
            throw new GhidraException($"OpenProgram failed: {reply.Error}");
        }

        return ToProgramInfo(reply);
    }

    /// <summary>
    /// Open the program in a project that records <paramref name="sha256"/> as the SHA-256 of the file it was
    /// imported from (<see cref="ProjectProgram.Sha256"/>), in whichever folder it sits, and make it the server's
    /// current program. The project is opened, and its lock taken, before any program in it is read, so a project
    /// another process holds fails here as any open of it does, without being read.
    /// </summary>
    /// <param name="projectPath">A Ghidra project: its <c>.gpr</c>, its <c>.rep</c> folder, or the folder holding them.</param>
    /// <param name="sha256">The hash, in hex.</param>
    /// <param name="writable">Open the program for modification; changes are never auto-saved.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">
    /// The project could not be opened, or no program or more than one records the hash; the message names each
    /// program and the hash it records.
    /// </exception>
    /// <exception cref="GhidraServerTooOldException">The server, older than this client, opened a program without reading the hash.</exception>
    public async Task<ProgramInfo> OpenProgramBySha256Async(
        string projectPath, string sha256, bool writable = false, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(projectPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(sha256);
        var reply = await _client.OpenProgramAsync(
            new OpenProgramRequest { ProjectPath = projectPath, ProgramSha256 = sha256, Writable = writable },
            cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"OpenProgram failed: {reply.Error}");
        }
        // A server older than program_sha256 skips it as an unknown field and opens the first program in the root folder,
        // whatever it records; every server that reads the hash says where the program it opened sits.
        if (reply.PathInProject.Length == 0)
        {
            throw new GhidraServerTooOldException(
                $"the server opened '{reply.ProgramName}' without saying which program records SHA-256 {sha256}: it is older "
                + "than this client and opened the first program in the project's root folder; update your server");
        }
        return ToProgramInfo(reply);
    }

    /// <summary>
    /// Import a binary into a new persistent Ghidra project on disk, analyze it,
    /// save it, and make it the current program. Reopen later with
    /// <see cref="OpenProgramAsync"/> pointed at the project.
    /// </summary>
    /// <param name="binaryPath">The binary to import.</param>
    /// <param name="projectLocation">An existing directory to create the project in.</param>
    /// <param name="projectName">Project name; produces <c>&lt;location&gt;/&lt;name&gt;.gpr</c> + <c>.rep</c>.</param>
    /// <param name="languageId">Optional language/compiler-spec id for headerless binaries.</param>
    /// <param name="analyze">Run auto-analysis before saving.</param>
    /// <param name="baseAddress">
    /// Where a headerless image runs (hex). The raw loader places it at 0, where every internal
    /// pointer, jump table and PC-relative constant resolves to nothing and the analyzer has nothing
    /// to follow. Applied before analysis, so rebasing after the fact is never needed.
    /// </param>
    /// <param name="entryPoint">
    /// Where to start disassembling (hex); defaults to the image base for a headerless import. Without
    /// one, auto-analysis finds no code at all, however right the language and base are. Give it
    /// explicitly when the image opens with a vector table rather than instructions.
    /// </param>
    /// <param name="plan">The rest of what the import is told; <c>null</c> for nothing more.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">The binary is missing, the project exists, the plan was refused, or import failed.</exception>
    public async Task<ProgramInfo> CreateProjectAsync(
        string binaryPath,
        string projectLocation,
        string projectName,
        string languageId = "",
        bool analyze = true,
        string baseAddress = "",
        string entryPoint = "",
        ImportPlan? plan = null,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(binaryPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(projectLocation);
        ArgumentException.ThrowIfNullOrWhiteSpace(projectName);
        var request = new CreateProjectRequest
        {
            BinaryPath = binaryPath,
            ProjectLocation = projectLocation,
            ProjectName = projectName,
            LanguageId = languageId,
            Analyze = analyze,
            BaseAddress = baseAddress ?? "",
            EntryPoint = entryPoint ?? "",
        };
        if (plan is not null)
        {
            AddPlan(request, plan);
        }
        var reply = await _client.CreateProjectAsync(request, cancellationToken: ct);

        if (!reply.Success)
        {
            throw new GhidraException($"CreateProject failed: {reply.Error}");
        }
        return ToProgramInfo(reply);
    }

    /// <summary>
    /// Persist the current program's changes to disk. The program must have been
    /// opened writable and be backed by a project (e.g. from
    /// <see cref="CreateProjectAsync"/> or an <see cref="OpenProgramAsync"/> with
    /// <c>writable: true</c>); a transiently imported program cannot be saved.
    /// </summary>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, or it is not backed by a project.</exception>
    public async Task SaveProgramAsync(CancellationToken ct = default)
    {
        var reply = await _client.SaveProgramAsync(new SaveProgramRequest(), cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"SaveProgram failed: {reply.Error}");
        }
    }

    /// <summary>
    /// Close the current program/project, releasing its on-disk lock. Best-effort cleanup
    /// (e.g. before disposing a server); a no-op on the server when nothing is open.
    /// </summary>
    /// <param name="ct">Cancellation token.</param>
    public async Task CloseProgramAsync(CancellationToken ct = default)
    {
        var reply = await _client.CloseProgramAsync(new CloseProgramRequest(), cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"CloseProgram failed: {reply.Error}");
        }
    }

    private static void AddPlan(CreateProjectRequest request, ImportPlan plan)
    {
        foreach (var range in plan.MemoryPlan)
        {
            var wire = new Protocol.MemoryRange
            {
                Name = range.Name,
                Start = range.Start,
                Size = range.Size,
                Permissions = range.Permissions,
            };
            if (range.FileOffset is { } offset)
            {
                wire.FileOffset = offset;
            }
            request.MemoryPlan.Add(wire);
        }
        foreach (var (name, enabled) in plan.AnalyzerOptions)
        {
            request.AnalyzerOptions.Add(name, enabled);
        }
        request.CodeSeeds.AddRange(plan.CodeSeeds);
        request.FunctionSeeds.AddRange(plan.FunctionSeeds.Select(s => new Protocol.FunctionSeed { Address = s.Address, Name = s.Name }));
        request.PointerTables.AddRange(plan.PointerTables.Select(t => new Protocol.PointerTable
        {
            Address = t.Address,
            Count = t.Count >= 1
                ? (uint)t.Count
                : throw new ArgumentOutOfRangeException(nameof(plan), $"the pointer table at {t.Address} has count {t.Count}"),
        }));
    }

    private static string? NullIfEmpty(string text) => text.Length == 0 ? null : text;

    private static ProgramInfo ToProgramInfo(OpenProgramReply reply) => new()
    {
        Name = reply.ProgramName,
        LanguageId = reply.LanguageId,
        // Hex, like every other address the API hands out — a decimal rendering would be parsed
        // back as hex by the server and silently resolve to a different address.
        ImageBase = reply.ImageBase.ToString("x", CultureInfo.InvariantCulture),
        FunctionCount = checked((int)reply.FunctionCount),
        CompilerSpec = reply.CompilerSpec,
        CreatedWith = reply.CreatedWith.Length == 0 ? null : reply.CreatedWith,
        Analyzed = reply.Analyzed,
        FunctionsBeforeAnalysis = checked((int)reply.FunctionsBeforeAnalysis),
        RawImage = reply.RawImage,
        Entry = reply.Entry is not { } entry ? null : new PlacedEntry
        {
            Address = entry.Address,
            Stated = entry.Stated,
            Decoded = entry.Decoded,
            FunctionCreated = entry.FunctionCreated,
        },
        InstructionCount = checked((long)reply.InstructionCount),
        PathInProject = NullIfEmpty(reply.PathInProject),
        ImportReport = reply.ImportReport is not { } report ? null : new ImportReport
        {
            Warnings = [.. report.Warnings],
            Analyzers = [.. report.Analyzers.Select(a => new AnalyzerOutcome { Name = a.Name, Enabled = a.Enabled, Status = a.Status })],
            Seeds = [.. report.Seeds.Select(s => new SeedOutcome
            {
                Kind = s.Kind,
                Address = s.Address,
                Outcome = s.Outcome,
                Reason = NullIfEmpty(s.Reason),
                Detail = NullIfEmpty(s.Detail),
                Name = NullIfEmpty(s.Name),
                CarvedFrom = NullIfEmpty(s.CarvedFrom),
                ReplacedName = NullIfEmpty(s.ReplacedName),
                Target = NullIfEmpty(s.Target),
            })],
        },
    };

    /// <summary>List the processor languages Ghidra supports — its language picker. Use a returned
    /// <see cref="GhidraLanguage.Id"/> as the languageId when importing a raw (headerless) binary.</summary>
    /// <param name="nameContains">Optional case-insensitive filter over id / processor / description.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">The server reported a failure.</exception>
    public Task<IReadOnlyList<GhidraLanguage>> ListLanguagesAsync(string? nameContains = null, CancellationToken ct = default) =>
        ListLanguagesAsync(nameContains, compareVariants: false, ct);

    /// <summary>List the processor languages Ghidra supports, and with <paramref name="compareVariants"/> what each
    /// other variant of each one's processor decodes that it does not (<see cref="GhidraLanguage.NotDecoded"/>).</summary>
    /// <param name="nameContains">Optional case-insensitive filter over id / processor / description.</param>
    /// <param name="compareVariants">Decode one fixed set of encodings under each language listed and each other variant
    /// of its processor, byte order and address size. Each language compared is loaded, so filter first.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">The server reported a failure.</exception>
    public async Task<IReadOnlyList<GhidraLanguage>> ListLanguagesAsync(string? nameContains, bool compareVariants, CancellationToken ct = default)
    {
        var reply = await _client.ListLanguagesAsync(
            new ListLanguagesRequest { NameContains = nameContains ?? "", CompareVariants = compareVariants }, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"ListLanguages failed: {reply.Error}");
        }
        return ToLanguages(reply);
    }

    /// <summary>
    /// List the programs a project on disk holds, in every folder, ordered by path. The project is read under its
    /// lock, which is let go before the reply, and not opened, so the current program stays current. The project
    /// this server has open is read from that open.
    /// </summary>
    /// <param name="projectPath">A Ghidra project: its <c>.gpr</c>, its <c>.rep</c> folder, or the folder holding them.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">
    /// No project is at the path, or it could not be read, or another process holds it: that refusal says
    /// <c>Unable to lock project</c>, as an open of it does, and names the user and host Ghidra's lock file names.
    /// </exception>
    public async Task<IReadOnlyList<ProjectProgram>> ListProjectProgramsAsync(string projectPath, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(projectPath);
        var reply = await _client.ListProjectProgramsAsync(
            new ListProjectProgramsRequest { ProjectPath = projectPath }, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"ListProjectPrograms failed: {reply.Error}");
        }
        return [.. reply.Programs.Select(p => new ProjectProgram
        {
            Name = p.Name,
            Path = p.Path,
            LanguageId = p.LanguageId,
            Sha256 = p.Sha256,
        })];
    }

    /// <summary>
    /// Run auto-analysis again on the current program, as an import's analysis runs: over the whole program, or over
    /// <paramref name="start"/>..<paramref name="end"/>, which analysis is told to look at again and may follow code out
    /// of. What it makes stays in memory until <see cref="SaveProgramAsync"/>, as any edit does. Work a program's earlier
    /// changes had queued for analysis is dropped first, so what runs is what this call names. The call may take as long
    /// as an import's analysis, and canceling it ends the wait, not the run.
    /// </summary>
    /// <param name="analyzerOptions">
    /// Analyzer name to true or false, for this run alone: each is put back as it was once the run ends. A name no analyzer
    /// is registered under fails the call, which names those that are.
    /// </param>
    /// <param name="start">Where the range starts, hex; give both ends or neither.</param>
    /// <param name="end">Where it ends, included.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">
    /// No program is open, the range is malformed or holds no memory, an analyzer name is unknown, or the run failed.
    /// </exception>
    public async Task<AnalysisRun> AnalyzeAsync(
        IReadOnlyDictionary<string, bool>? analyzerOptions = null,
        string? start = null,
        string? end = null,
        CancellationToken ct = default)
    {
        var request = new AnalyzeRequest { Start = start ?? "", End = end ?? "" };
        foreach (var (name, enabled) in analyzerOptions ?? new Dictionary<string, bool>())
        {
            request.AnalyzerOptions.Add(name, enabled);
        }
        var reply = await _client.AnalyzeAsync(request, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"Analyze failed: {reply.Error}");
        }
        return new AnalysisRun
        {
            Analyzers = [.. reply.Analyzers.Select(a => new AnalyzerOutcome { Name = a.Name, Enabled = a.Enabled, Status = a.Status })],
            FunctionsBefore = (int)reply.FunctionsBefore,
            FunctionsAfter = (int)reply.FunctionsAfter,
            InstructionsBefore = (long)reply.InstructionsBefore,
            InstructionsAfter = (long)reply.InstructionsAfter,
            Elapsed = TimeSpan.FromMilliseconds(reply.ElapsedMs),
        };
    }

    private static List<GhidraLanguage> ToLanguages(ListLanguagesReply reply) =>
        [.. reply.Languages.Select(l => new GhidraLanguage
        {
            Id = l.Id,
            Processor = l.Processor,
            Endian = l.Endian,
            Size = l.Size,
            Variant = l.Variant,
            Description = l.Description,
            NotDecoded = [.. l.NotDecoded.Select(g => new VariantGap
            {
                LanguageId = g.LanguageId,
                Encodings = checked((int)g.Encodings),
                Mnemonics = [.. g.Mnemonics],
            })],
        })];

    /// <summary>
    /// List the current program's memory blocks / sections — name, address range, size and
    /// permissions. Useful to see the section layout at a glance (a tiny <c>.text</c> next to a
    /// huge <c>.rsrc</c>/<c>.data</c> means the binary is mostly data, not code) and to pick a
    /// range to dump with <see cref="ReadBytesAsync"/>.
    /// </summary>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, or the server reported a failure.</exception>
    public async Task<IReadOnlyList<GhidraMemoryBlock>> ListMemoryBlocksAsync(CancellationToken ct = default)
    {
        var reply = await _client.ListMemoryBlocksAsync(new ListMemoryBlocksRequest(), cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"ListMemoryBlocks failed: {reply.Error}");
        }
        return [.. reply.Blocks.Select(b => new GhidraMemoryBlock
        {
            Name = b.Name,
            Start = b.Start,
            End = b.End,
            Size = b.Size,
            Initialized = b.Initialized,
            Read = b.Read,
            Write = b.Write,
            Execute = b.Execute,
            FileBacked = b.FileBacked,
            Loaded = b.Loaded,
            Overlay = b.Overlay,
        })];
    }
}

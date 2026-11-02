using System.Globalization;
using System.Runtime.CompilerServices;
using Grpc.Core;
using Grpc.Core.Interceptors;
using Grpc.Net.Client;
using Const24.GhidraSharp.Protocol;
using ProtoSvc = Const24.GhidraSharp.Protocol.GhidraSharpService;

namespace Const24.GhidraSharp;

/// <summary>
/// Typed C# entry point to a running <c>GhidraSharpServer</c> (Ghidra running as a
/// library) over gRPC. Methods are intent-named and return documented result
/// records; the gRPC wire types never surface.
/// </summary>
/// <remarks>
/// One <see cref="GhidraClient"/> owns one channel; create it once and reuse it.
/// The server holds a single "current program" — call
/// <see cref="OpenProgramAsync"/> before decompiling or querying references.
/// <para>
/// This client needs a running <c>GhidraSharpServer</c>: download
/// <c>ghidrasharp-server</c> from https://github.com/Const24/GhidraSharp/releases
/// and run it, then <see cref="Connect"/> to it — or let <see cref="GhidraServer"/>
/// spawn and own one for you.
/// </para>
/// </remarks>
public sealed class GhidraClient : IAsyncDisposable, IDisposable
{
    // List replies (functions/symbols/data types) put the whole result in one
    // message; the default 4 MB receive cap can be exceeded on a large program.
    private const int MaxMessageBytes = 256 * 1024 * 1024;
    private const int InitialReadBuffer = 1 << 20;   // capacity hint for a stitched read, nothing more

    private readonly GrpcChannel _channel;
    private readonly ProtoSvc.GhidraSharpServiceClient _client;

    private GhidraClient(GrpcChannel channel, ServerCallWatch? watch = null)
    {
        _channel = channel;
        // The first one named is the outermost, so the watch sees the transport's status first.
        var invoker = watch is null
            ? channel.Intercept(new MissingOrStaleServerInterceptor())
            : channel.Intercept(new MissingOrStaleServerInterceptor(), watch);
        _client = new ProtoSvc.GhidraSharpServiceClient(invoker);
    }

    /// <summary>Connect to a server listening at <paramref name="address"/> (e.g. <c>http://127.0.0.1:50080</c>).</summary>
    /// <param name="address">The server's HTTP/2 base address.</param>
    public static GhidraClient Connect(string address) => new(ChannelTo(address));

    /// <summary>Connect to a server this library started, which <paramref name="watch"/> can ask about itself.</summary>
    internal static GhidraClient ConnectWatched(string address, ServerCallWatch watch)
    {
        var client = new GhidraClient(ChannelTo(address), watch);
        watch.AskThrough(client);
        return client;
    }

    private static GrpcChannel ChannelTo(string address)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        var options = new GrpcChannelOptions
        {
            MaxReceiveMessageSize = MaxMessageBytes,
            // Without this, grpc-dotnet reports a fired token as RpcException(Cancelled) — so every
            // `catch (OperationCanceledException)` a .NET caller writes silently fails to match, and a
            // cancelled call is reported as a server failure instead of a cancellation.
            ThrowOperationCanceledOnCancellation = true,
        };
        return GrpcChannel.ForAddress(address, options);
    }

    /// <summary>Connect using an already-configured channel (custom credentials, handler, etc.).</summary>
    /// <remarks>The client takes ownership: disposing it disposes <paramref name="channel"/>. Unlike
    /// <see cref="Connect"/>, this applies none of its channel options — set
    /// <c>MaxReceiveMessageSize</c> (or large list replies fail with <c>ResourceExhausted</c>) and
    /// <c>ThrowOperationCanceledOnCancellation</c> (or cancellation arrives as an
    /// <c>RpcException</c>, not an <see cref="OperationCanceledException"/>) yourself.</remarks>
    /// <param name="channel">A configured gRPC channel pointing at the server.</param>
    public static GhidraClient FromChannel(GrpcChannel channel)
        => new(channel ?? throw new ArgumentNullException(nameof(channel)));

    /// <summary>Liveness check; returns the Ghidra version the server is running.</summary>
    /// <param name="ct">Cancellation token.</param>
    public async Task<ServerInfo> PingAsync(CancellationToken ct = default)
    {
        var reply = await _client.PingAsync(new PingRequest { Message = "ping" }, cancellationToken: ct);
        return new ServerInfo { GhidraVersion = reply.GhidraVersion, ServerVersion = reply.ServerVersion, ScriptRunning = reply.ScriptRunning };
    }

    /// <summary>List the processor languages Ghidra supports — its language picker. Use a returned
    /// <see cref="GhidraLanguage.Id"/> as the languageId when importing a raw (headerless) binary.</summary>
    /// <param name="nameContains">Optional case-insensitive filter over id / processor / description.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">The server reported a failure.</exception>
    public async Task<IReadOnlyList<GhidraLanguage>> ListLanguagesAsync(string? nameContains = null, CancellationToken ct = default)
    {
        var reply = await _client.ListLanguagesAsync(
            new ListLanguagesRequest { NameContains = nameContains ?? "" }, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"ListLanguages failed: {reply.Error}");
        }
        return ToLanguages(reply);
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

    /// <summary>
    /// Open a program and make it the server's current program. Opens an existing
    /// Ghidra project program when <paramref name="projectPath"/> is given,
    /// otherwise imports the binary at <paramref name="programPath"/>.
    /// </summary>
    /// <param name="programPath">A binary file to import, or a program name inside the project.</param>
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
            })],
        },
    };

    /// <summary>Decompile the function whose entry point is <paramref name="address"/> (hex, e.g. <c>0x21e0</c>).</summary>
    /// <param name="address">Entry-point address of the function.</param>
    /// <param name="timeoutSeconds">Decompiler timeout; 0 uses the server default.</param>
    /// <param name="ct">Cancellation token.</param>
    public Task<Decompilation> DecompileAtAsync(string address, int timeoutSeconds = 0, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        return DecompileAsync(new DecompileRequest { Address = address, TimeoutSeconds = timeoutSeconds }, ct);
    }

    /// <summary>Decompile the function named <paramref name="name"/>.</summary>
    /// <param name="name">Function name (e.g. <c>FUN_000021e0</c> or a user-applied name).</param>
    /// <param name="timeoutSeconds">Decompiler timeout; 0 uses the server default.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="AmbiguousFunctionNameException">Several functions have that name.</exception>
    public Task<Decompilation> DecompileByNameAsync(string name, int timeoutSeconds = 0, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        return DecompileAsync(new DecompileRequest { Name = name, TimeoutSeconds = timeoutSeconds }, ct);
    }

    private async Task<Decompilation> DecompileAsync(DecompileRequest request, CancellationToken ct)
    {
        var reply = await _client.DecompileFunctionAsync(request, cancellationToken: ct);
        if (reply.AmbiguousEntries.Count > 0)
        {
            throw new AmbiguousFunctionNameException(request.Name, [.. reply.AmbiguousEntries], reply.Error);
        }
        return ToDecompilation(reply);
    }

    /// <summary>
    /// List the functions the current program defines: not imported functions, nor the placeholder a
    /// loader makes for one, which <see cref="ListImportsAsync"/> has. The result is a plain list,
    /// ready to query with LINQ (e.g. <c>funcs.Where(f =&gt; f.Calls.Contains("..."))</c>).
    /// </summary>
    /// <param name="includeCalls">Populate each function's <see cref="GhidraFunction.Calls"/> (its callees); costs an extra pass server-side.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open.</exception>
    public async Task<IReadOnlyList<GhidraFunction>> ListFunctionsAsync(bool includeCalls = false, CancellationToken ct = default)
    {
        var reply = await _client.ListFunctionsAsync(
            new ListFunctionsRequest { IncludeCalls = includeCalls }, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"ListFunctions failed: {reply.Error}");
        }
        return [.. reply.Functions.Select(f => ToFunction(f, includeCalls))];
    }

    /// <summary>
    /// Batch decompile, streamed: one round trip, results arrive as they are
    /// produced server-side. Pass <paramref name="all"/> to sweep the whole
    /// program, or specific entry <paramref name="addresses"/> (hex).
    /// </summary>
    /// <remarks>Results arrive in request order — for <paramref name="all"/>, in ascending entry
    /// address. A per-function failure carries the entry address it failed on, so a sweep can be
    /// retried on exactly the functions that failed.</remarks>
    /// <param name="addresses">Entry addresses to decompile (ignored when <paramref name="all"/> is true).</param>
    /// <param name="all">Decompile every function <see cref="ListFunctionsAsync"/> lists.</param>
    /// <param name="timeoutSeconds">Per-function decompiler timeout (0 = server default).</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="ArgumentException">Neither <paramref name="all"/> nor any address was given.</exception>
    public async IAsyncEnumerable<Decompilation> DecompileManyAsync(
        IEnumerable<string>? addresses = null,
        bool all = false,
        int timeoutSeconds = 0,
        [EnumeratorCancellation] CancellationToken ct = default)
    {
        var request = new DecompileFunctionsRequest { All = all, TimeoutSeconds = timeoutSeconds };
        if (addresses is not null)
        {
            request.Addresses.AddRange(addresses);
        }
        // Asking for nothing used to complete instantly with zero results, which reads exactly like
        // "this program has no functions".
        if (!all && request.Addresses.Count == 0)
        {
            throw new ArgumentException(
                $"nothing to decompile: pass {nameof(all)}: true, or at least one entry address.", nameof(addresses));
        }

        using var call = _client.DecompileFunctions(request, cancellationToken: ct);
        await foreach (var reply in call.ResponseStream.ReadAllAsync(ct))
        {
            yield return ToDecompilation(reply);
        }
    }

    /// <summary>
    /// References (xrefs) whose target is <paramref name="address"/> — "who points
    /// here" (callers, jumps into, data reads of that address). For an imported function's
    /// <see cref="GhidraImport.ExternalAddress"/> that includes references to its thunks, such as a
    /// PLT stub, each with the thunk as <see cref="GhidraReference.ToAddress"/>.
    /// </summary>
    /// <param name="address">The target address (hex).</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, or the address is invalid.</exception>
    public async Task<IReadOnlyList<GhidraReference>> GetReferencesToAsync(string address, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        var reply = await _client.GetReferencesToAsync(new ReferencesRequest { Address = address }, cancellationToken: ct);
        return ToReferences(reply, "GetReferencesTo");
    }

    /// <summary>
    /// References (xrefs) originating from <paramref name="address"/> — "what this
    /// points to" (the calls, jumps and data accesses made at that address).
    /// </summary>
    /// <param name="address">The source address (hex).</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, or the address is invalid.</exception>
    public async Task<IReadOnlyList<GhidraReference>> GetReferencesFromAsync(string address, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        var reply = await _client.GetReferencesFromAsync(new ReferencesRequest { Address = address }, cancellationToken: ct);
        return ToReferences(reply, "GetReferencesFrom");
    }

    /// <summary>
    /// Every reference originating in the body of the function at <paramref name="address"/> (entry or
    /// any address inside it), ordered by from-address — e.g. a function's ordered table data-references.
    /// </summary>
    /// <param name="address">A function entry or any address inside it (hex).</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, or the address is not inside a function.</exception>
    public async Task<IReadOnlyList<GhidraReference>> GetFunctionReferencesAsync(string address, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        var reply = await _client.GetFunctionReferencesAsync(new ReferencesRequest { Address = address }, cancellationToken: ct);
        return ToReferences(reply, "GetFunctionReferences");
    }

    /// <summary>
    /// List symbols (names) in the program. By default only "real" symbols are
    /// returned; pass <paramref name="includeDynamic"/> to include Ghidra's
    /// auto-generated ones (<c>FUN_*</c>, <c>DAT_*</c>, <c>LAB_*</c>).
    /// </summary>
    /// <param name="includeDynamic">Include auto-generated (dynamic) symbols.</param>
    /// <param name="exactName">If given, return only symbols with this exact name (not a substring match).</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open.</exception>
    public async Task<IReadOnlyList<GhidraSymbol>> ListSymbolsAsync(
        bool includeDynamic = false, string? exactName = null, CancellationToken ct = default)
    {
        var reply = await _client.ListSymbolsAsync(
            new ListSymbolsRequest { IncludeDynamic = includeDynamic, Name = exactName ?? "" }, cancellationToken: ct);
        return ToSymbols(reply, "ListSymbols");
    }

    /// <summary>Symbols defined at <paramref name="address"/> (hex).</summary>
    /// <param name="address">The address to look up.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, or the address is invalid.</exception>
    public async Task<IReadOnlyList<GhidraSymbol>> GetSymbolsAtAsync(string address, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        var reply = await _client.GetSymbolsAtAsync(new SymbolsAtRequest { Address = address }, cancellationToken: ct);
        return ToSymbols(reply, "GetSymbolsAt");
    }

    /// <summary>
    /// Find defined strings whose text contains <paramref name="substring"/> (case-insensitive;
    /// null or empty = every defined string), and for each the addresses that reference it — the
    /// "concept → code" loop. You know a filename / key / message; this hands you the sites that
    /// consume it, no address needed. The match is on the string's actual decoded text (not the
    /// Ghidra label), so multi-word and punctuated queries work and imported/renamed strings are
    /// not missed.
    /// </summary>
    /// <param name="substring">Case-insensitive substring of the decoded text; null/empty returns all.</param>
    /// <param name="limit">Maximum number of strings to return (&lt;= 0 = server default).</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The matches, and <see cref="StringSearch.Truncated"/> when the limit cut them short.</returns>
    /// <exception cref="GhidraException">No program is open.</exception>
    public async Task<StringSearch> FindStringsAsync(
        string? substring = null, int limit = 40, CancellationToken ct = default)
    {
        var reply = await _client.FindStringsAsync(
            new FindStringsRequest { Substring = substring ?? "", Limit = limit }, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"FindStrings failed: {reply.Error}");
        }

        return new StringSearch
        {
            Truncated = reply.Truncated,
            Matches = [.. reply.Strings.Select(s => new FoundString
            {
                Address = s.Address,
                Text = s.Text,
                IsUnicode = s.IsUnicode,
                XrefFrom = [.. s.XrefFrom],
            })],
        };
    }

    /// <summary>
    /// Rename the primary symbol at <paramref name="address"/>. The program must
    /// have been opened with <c>writable: true</c>; the change is in-memory and is
    /// not persisted unless the program is later saved.
    /// </summary>
    /// <param name="address">Address of the symbol to rename (hex).</param>
    /// <param name="newName">The new name.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No symbol at the address, the program is read-only, or the name is invalid.</exception>
    /// <returns>The name the symbol had before, or <c>null</c> if it had none.</returns>
    public Task<string?> RenameSymbolAtAsync(string address, string newName, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        ArgumentException.ThrowIfNullOrWhiteSpace(newName);
        return RenameAsync(new RenameSymbolRequest { Address = address, NewName = newName }, ct);
    }

    /// <summary>
    /// Rename the symbol currently named <paramref name="oldName"/>. The program
    /// must have been opened with <c>writable: true</c>; the change is in-memory.
    /// </summary>
    /// <param name="oldName">Current name of the symbol.</param>
    /// <param name="newName">The new name.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No such symbol, the program is read-only, or the name is invalid.</exception>
    /// <returns>The name the symbol had before (the one you passed).</returns>
    public Task<string?> RenameSymbolByNameAsync(string oldName, string newName, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(oldName);
        ArgumentException.ThrowIfNullOrWhiteSpace(newName);
        return RenameAsync(new RenameSymbolRequest { OldName = oldName, NewName = newName }, ct);
    }

    /// <summary>
    /// Put a label on <paramref name="address"/>, which may have no symbol: <see cref="RenameSymbolAtAsync"/>
    /// refuses one that has none. The program must have been opened with <c>writable: true</c>; the change is in-memory.
    /// </summary>
    /// <param name="address">Where (hex).</param>
    /// <param name="name">The label.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">The program is read-only, or the address or the name is invalid.</exception>
    public async Task CreateLabelAsync(string address, string name, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        var reply = await _client.CreateLabelAsync(new CreateLabelRequest { Address = address, Name = name }, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"CreateLabel failed: {reply.Error}");
        }
    }

    private async Task<string?> RenameAsync(RenameSymbolRequest request, CancellationToken ct)
    {
        var reply = await _client.RenameSymbolAsync(request, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"RenameSymbol failed: {reply.Error}");
        }
        return Replaced(reply.Replaced);
    }

    /// <summary>
    /// Decode at <paramref name="address"/> and make a function there, with no re-analysis, so what it calls is
    /// decoded but not made a function. The program must have been opened with <c>writable: true</c>; the change
    /// is in-memory until saved.
    /// </summary>
    /// <param name="address">Where the function starts.</param>
    /// <param name="name">Its name; <c>null</c> takes Ghidra's default.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">The call itself failed. An address that cannot take a function is not
    /// an exception: <see cref="DefineFunctionOutcome.Refusal"/> says why.</exception>
    /// <returns>The function, or the refusal.</returns>
    public async Task<DefineFunctionOutcome> DefineFunctionAsync(string address, string? name = null, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        var reply = await _client.DefineFunctionAsync(
            new DefineFunctionRequest { Address = address, Name = name ?? "" }, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"DefineFunction failed: {reply.Error}");
        }
        return new DefineFunctionOutcome
        {
            Refusal = reply.Refusal.Length == 0 ? null : reply.Refusal,
            Reason = reply.Reason.Length == 0 ? null : reply.Reason,
            Entry = reply.Entry.Length == 0 ? null : reply.Entry,
            Name = reply.Name.Length == 0 ? null : reply.Name,
            Body = [.. reply.Body.Select(r => new AddressRange { Start = r.Start, End = r.End })],
            InstructionCount = reply.InstructionCount,
            CarvedFrom = reply.CarvedFrom.Length == 0 ? null : reply.CarvedFrom,
        };
    }

    /// <summary>
    /// Search initialized, loaded memory for a byte pattern, and say what was searched and what could not be.
    /// </summary>
    /// <param name="pattern">The bytes to find.</param>
    /// <param name="mask">One byte per pattern byte, whose 0 bits are not compared; <c>null</c> compares every bit.</param>
    /// <param name="start">Where to start; <c>null</c> is the lowest address.</param>
    /// <param name="end">The last address a match may start at; <c>null</c> is the highest address.</param>
    /// <param name="limit">Maximum matches; 0 or less takes the server's default.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">The pattern is empty or all wildcard, or the mask's length is wrong.</exception>
    /// <returns>The matches in address order, and the coverage.</returns>
    public async Task<ByteSearchResult> FindBytesAsync(
        byte[] pattern, byte[]? mask = null, string? start = null, string? end = null, int limit = 0, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(pattern);
        var reply = await _client.FindBytesAsync(
            new FindBytesRequest
            {
                Pattern = Google.Protobuf.ByteString.CopyFrom(pattern),
                Mask = mask is null ? Google.Protobuf.ByteString.Empty : Google.Protobuf.ByteString.CopyFrom(mask),
                Start = start ?? "",
                End = end ?? "",
                Limit = limit,
            },
            cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"FindBytes failed: {reply.Error}");
        }
        return new ByteSearchResult
        {
            Matches = [.. reply.Matches.Select(m => new FoundBytes
            {
                Address = m.Address,
                Block = m.Block,
                FunctionName = m.FunctionName.Length == 0 ? null : m.FunctionName,
                FunctionEntry = m.FunctionEntry.Length == 0 ? null : m.FunctionEntry,
            })],
            NextStart = reply.NextStart.Length == 0 ? null : reply.NextStart,
            SearchedBlocks = Extents(reply.SearchedBlocks),
            SearchedBytes = reply.SearchedBytes,
            SkippedUninitialized = Extents(reply.SkippedUninitialized),
            SkippedNotLoaded = Extents(reply.SkippedNotLoaded),
            SkippedMapped = Extents(reply.SkippedMapped),
        };

        static List<MemoryBlockExtent> Extents(IEnumerable<BlockExtent> blocks) =>
            [.. blocks.Select(b => new MemoryBlockExtent { Name = b.Name, Start = b.Start, Size = b.Size })];
    }

    /// <summary>Read <paramref name="length"/> raw bytes of program memory starting at <paramref name="address"/> (hex).</summary>
    /// <remarks>The server answers a single request from at most one 1 MiB chunk, so a larger read is
    /// issued as several requests and stitched together here — the method returns what it was asked for.
    /// A short result therefore means memory genuinely ended (a block boundary), not that a cap was hit.</remarks>
    /// <param name="address">Start address.</param>
    /// <param name="length">Number of bytes to read; fewer are returned only where readable memory ends.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, the address is invalid, the region is unreadable, or the read has to go on and the server, being older than this client, does not say where.</exception>
    public async Task<byte[]> ReadBytesAsync(string address, int length, CancellationToken ct = default) =>
        (await ReadMemoryAsync(address, length, ct).ConfigureAwait(false)).Bytes;

    /// <summary>
    /// <see cref="ReadBytesAsync"/>, and the address to go on from. Use that rather than adding a byte count to
    /// an address, which is wrong where addresses count words.
    /// </summary>
    /// <param name="address">Start address.</param>
    /// <param name="length">Number of bytes to read; fewer are returned only where readable memory ends.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, the address is invalid, the region is unreadable, or the read has to go on and the server, being older than this client, does not say where.</exception>
    public async Task<MemoryRead> ReadMemoryAsync(string address, int length, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(length);

        // Ask until satisfied, and let the server say when it has no more. Deliberately no assumption
        // here about how much one request yields: encoding the server's chunk size in the client
        // makes the loop silently truncate the day that size changes.
        var collected = new List<byte>(Math.Min(length, InitialReadBuffer));
        var next = address;
        while (collected.Count < length && next is not null)
        {
            var reply = await _client.ReadBytesAsync(
                new ReadBytesRequest { Address = next, Length = length - collected.Count }, cancellationToken: ct);
            if (!reply.Success)
            {
                // Only the first request's failure belongs to the caller. A later one means readable
                // memory ran out mid-read — a short result, not a reason to discard what the earlier
                // requests already returned.
                if (collected.Count > 0)
                {
                    break;
                }
                throw new GhidraException($"ReadBytes failed: {reply.Error}");
            }
            var chunk = reply.Data.Span;
            if (chunk.IsEmpty)
            {
                break;
            }
            collected.AddRange(chunk);
            // Stopping here would read as memory ending, on a read this server may have capped.
            if (!reply.HasNextAddress && collected.Count < length)
            {
                throw new GhidraException("the server did not say where this read goes on: it is older than this client; update your server");
            }
            next = reply.NextAddress.Length > 0 ? reply.NextAddress : null;
        }
        return new MemoryRead { Bytes = [.. collected], NextAddress = collected.Count == length ? next : null };
    }

    /// <summary>
    /// Read the disassembled instructions (the listing) Ghidra already has at
    /// <paramref name="address"/>. Does not run the disassembler — it returns what
    /// analysis produced.
    /// </summary>
    /// <param name="address">Where to start (hex); with no maximum, any address in the function.</param>
    /// <param name="maxInstructions">Maximum instructions to return; 0 returns the whole function containing the address, in address order, even what lies below the address (or a default cap when not inside one).</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, or the address is invalid.</exception>
    public async Task<IReadOnlyList<GhidraInstruction>> GetInstructionsAsync(
        string address, int maxInstructions = 0, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        var reply = await _client.GetInstructionsAsync(
            new InstructionsRequest { Address = address, MaxInstructions = maxInstructions }, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"GetInstructions failed: {reply.Error}");
        }
        return [.. reply.Instructions.Select(i => new GhidraInstruction
        {
            Address = i.Address,
            Mnemonic = i.Mnemonic,
            Representation = i.Representation,
            Bytes = i.RawBytes.ToByteArray(),
            Length = i.Length,
            MaskedRepresentation = i.MaskedRepresentation,
        })];
    }

    /// <summary>
    /// What <paramref name="address"/> is: the memory block and the function holding it. Having neither is
    /// an answer here, where <see cref="GetFunctionAtAsync"/> has to throw.
    /// </summary>
    /// <param name="address">The address to ask about (hex).</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, or the text is not an address.</exception>
    public async Task<AddressDescription> DescribeAddressAsync(string address, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        var reply = await _client.DescribeAddressAsync(new DescribeAddressRequest { Address = address }, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"DescribeAddress failed: {reply.Error}");
        }
        return new AddressDescription
        {
            Address = reply.Address,
            MemoryBlock = reply.MemoryBlock.Length == 0 ? null : reply.MemoryBlock,
            FunctionName = reply.FunctionName.Length == 0 ? null : reply.FunctionName,
            FunctionEntry = reply.FunctionEntry.Length == 0 ? null : reply.FunctionEntry,
        };
    }

    /// <summary>Full detail for the function whose entry point is <paramref name="address"/> (hex).</summary>
    /// <param name="address">Entry-point address of the function.</param>
    /// <param name="includeCallers">Populate <see cref="FunctionDetail.Callers"/>.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, or no function at the address.</exception>
    public Task<FunctionDetail> GetFunctionAtAsync(string address, bool includeCallers = true, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        return GetFunctionAsync(new FunctionRequest { Address = address, IncludeCallers = includeCallers }, ct);
    }

    /// <summary>Full detail for the function named <paramref name="name"/>.</summary>
    /// <param name="name">Function name.</param>
    /// <param name="includeCallers">Populate <see cref="FunctionDetail.Callers"/>.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, or no such function.</exception>
    /// <exception cref="AmbiguousFunctionNameException">Several functions have that name.</exception>
    public Task<FunctionDetail> GetFunctionByNameAsync(string name, bool includeCallers = true, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        return GetFunctionAsync(new FunctionRequest { Name = name, IncludeCallers = includeCallers }, ct);
    }

    private async Task<FunctionDetail> GetFunctionAsync(FunctionRequest request, CancellationToken ct)
    {
        var reply = await _client.GetFunctionAsync(request, cancellationToken: ct);
        if (reply.AmbiguousEntries.Count > 0)
        {
            throw new AmbiguousFunctionNameException(request.Name, [.. reply.AmbiguousEntries], reply.Error);
        }
        if (!reply.Success || reply.Function is null)
        {
            throw new GhidraException($"GetFunction failed: {reply.Error}");
        }
        var f = reply.Function;
        return new FunctionDetail
        {
            Name = f.Name,
            EntryPoint = f.EntryAddress,
            Signature = f.Signature,
            ReturnType = f.ReturnType,
            CallingConvention = f.CallingConvention,
            NoReturn = f.NoReturn,
            VarArgs = f.Varargs,
            Inline = f.Inline,
            Size = f.Size,
            Parameters = [.. f.Parameters.Select(ToVariable)],
            Locals = [.. f.LocalVariables.Select(ToVariable)],
            // Null when they were not asked for, so "no callers" stays distinguishable from "not requested".
            Callers = request.IncludeCallers ? [.. f.Callers] : null,
            ThunkTargetEntry = f.ThunkTargetEntry.Length == 0 ? null : f.ThunkTargetEntry,
        };
    }

    private static GhidraVariable ToVariable(Variable v) => new()
    {
        Name = v.Name,
        DataType = v.DataType,
        Storage = v.Storage,
    };

    /// <summary>The defined data item at <paramref name="address"/> (hex). Check <see cref="DataItem.Defined"/> for "nothing there".</summary>
    /// <param name="address">The address to read.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, or the address is invalid.</exception>
    public async Task<DataItem> GetDataAtAsync(string address, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        var reply = await _client.GetDataAtAsync(new DataAtRequest { Address = address }, cancellationToken: ct);
        return ToDataItem(reply, "GetDataAt");
    }

    /// <summary>List data types known to the program (structs, enums, typedefs, …), optionally filtered by name.</summary>
    /// <param name="nameContains">Case-insensitive name filter; null/empty returns all.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open.</exception>
    public async Task<IReadOnlyList<GhidraDataType>> ListDataTypesAsync(string? nameContains = null, CancellationToken ct = default)
    {
        var reply = await _client.ListDataTypesAsync(
            new DataTypesRequest { NameContains = nameContains ?? "" }, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"ListDataTypes failed: {reply.Error}");
        }
        return [.. reply.DataTypes.Select(d => new GhidraDataType
        {
            Name = d.Name,
            DisplayName = d.DisplayName,
            Path = d.Path,
            Kind = d.Kind,
            Length = d.Length,
        })];
    }

    /// <summary>
    /// List the program's imported functions/symbols, each carrying the library/module it comes
    /// from — the "which crypto/format API does this binary call, and where" view. Each import's
    /// <see cref="GhidraImport.ExternalAddress"/> feeds <see cref="GetReferencesToAsync"/> to reach
    /// the call sites. This is the only typed way to get library attribution;
    /// <see cref="ListSymbolsAsync"/> does not group by library.
    /// </summary>
    /// <param name="library">Optional case-insensitive substring filter over the library/module name; null returns all.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open.</exception>
    public async Task<IReadOnlyList<GhidraImport>> ListImportsAsync(string? library = null, CancellationToken ct = default)
    {
        var reply = await _client.ListImportsAsync(
            new ListImportsRequest { Library = library ?? "" }, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"ListImports failed: {reply.Error}");
        }
        return [.. reply.Imports.Select(i => new GhidraImport
        {
            Name = i.Name,
            Library = i.Library,
            ExternalAddress = i.ExternalAddress,
            ResolvedAddress = i.ResolvedAddress,
            IsFunction = i.IsFunction,
            OriginalName = i.OriginalName,
            Ordinal = i.Ordinal,
        })];
    }

    /// <summary>List the program's exported / entry-point symbols (address + name).</summary>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open.</exception>
    public async Task<IReadOnlyList<GhidraExport>> ListExportsAsync(CancellationToken ct = default)
    {
        var reply = await _client.ListExportsAsync(new ListExportsRequest(), cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"ListExports failed: {reply.Error}");
        }
        return [.. reply.Exports.Select(e => new GhidraExport { Address = e.Address, Name = e.Name })];
    }

    /// <summary>
    /// Get the full member layout of a named data type — struct/union fields with offsets, or enum
    /// constants. <see cref="ListDataTypesAsync"/> gives name/kind/length only; this gives the body.
    /// </summary>
    /// <param name="name">Type name — simple (e.g. <c>"IMAGE_DOS_HEADER"</c>, resolved across all categories) or a full path (e.g. <c>"/winnt.h/IMAGE_DOS_HEADER"</c>).</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, the type is unknown, or it is not a struct/union/enum.</exception>
    public async Task<GhidraTypeLayout> GetDataTypeAsync(string name, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        var reply = await _client.GetDataTypeAsync(new GetDataTypeRequest { Name = name }, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"GetDataType failed: {reply.Error}");
        }
        return new GhidraTypeLayout
        {
            Kind = reply.Kind,
            Name = reply.Name,
            TotalLength = reply.TotalLength,
            IsSigned = reply.IsSigned,
            Members = [.. reply.Members.Select(m => new GhidraTypeMember
            {
                Ordinal = m.Ordinal,
                Offset = m.Offset,
                Length = m.Length,
                FieldName = m.FieldName,
                DataType = m.DataType,
                Comment = m.Comment,
                IsBitfield = m.IsBitfield,
            })],
            EnumConstants = [.. reply.EnumConstants.Select(ec => new GhidraEnumConstant
            {
                Name = ec.Name,
                Value = ec.Value,
                Comment = ec.Comment,
            })],
        };
    }

    /// <summary>
    /// Apply data type <paramref name="dataType"/> at <paramref name="address"/> (by name or path).
    /// The program must be opened writable; the change is in-memory unless saved.
    /// </summary>
    /// <param name="address">Where to apply the type (hex).</param>
    /// <param name="dataType">Name or path of the type, e.g. <c>"float"</c> or <c>"/MyStructs/Header"</c>.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">Unknown type, read-only program, or it cannot be applied there.</exception>
    public async Task<AppliedDataType> ApplyDataTypeAsync(string address, string dataType, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        ArgumentException.ThrowIfNullOrWhiteSpace(dataType);
        var reply = await _client.ApplyDataTypeAsync(
            new ApplyDataTypeRequest { Address = address, DataType = dataType }, cancellationToken: ct);
        if (!reply.Success || reply.Data is null)
        {
            throw new GhidraException($"ApplyDataType failed: {reply.Error}");
        }
        return new AppliedDataType
        {
            Data = ToDataItem(reply.Data),
            Replaced = Replaced(reply.Replaced),
            ResolvedPath = reply.Resolved,
            Displaced = reply.Displaced,
        };
    }

    /// <summary>What <see cref="ApplyDataTypeAsync"/> would take at <paramref name="address"/>, with nothing written.</summary>
    /// <param name="address">Where the type would start.</param>
    /// <param name="dataType">The type, spelled as for <see cref="ApplyDataTypeAsync"/>.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">Whatever <see cref="ApplyDataTypeAsync"/> would refuse before it cleared anything.</exception>
    public async Task<DataTypePreview> PreviewDataTypeAsync(string address, string dataType, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        ArgumentException.ThrowIfNullOrWhiteSpace(dataType);
        var reply = await _client.PreviewDataTypeAsync(
            new PreviewDataTypeRequest { Address = address, DataType = dataType }, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"PreviewDataType failed: {reply.Error}");
        }
        return new DataTypePreview
        {
            Replaced = Replaced(reply.Replaced),
            Displaced = reply.Displaced,
            FirstInstruction = NullIfEmpty(reply.FirstInstruction),
        };
    }

    /// <summary>
    /// Escape hatch: run a GhidraScript file against the current program and capture its output.
    /// For the long tail the typed API does not cover — untyped by design.
    /// </summary>
    /// <param name="scriptPath">Path to a GhidraScript file (<c>.java</c>, <c>.py</c>, …).</param>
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
            throw new GhidraScriptFailedException($"RunScript failed: {reply.Error}", ToScriptEffects(reply.Effects));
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
        };
    }

    private static DataItem ToDataItem(DataReply reply, string operation)
    {
        if (!reply.Success || reply.Data is null)
        {
            throw new GhidraException($"{operation} failed: {reply.Error}");
        }
        return ToDataItem(reply.Data);
    }

    private static DataItem ToDataItem(Protocol.DataItem d) => new()
    {
        Address = d.Address,
        DataType = d.DataType,
        Length = d.Length,
        Value = d.Value,
        IsPointer = d.IsPointer,
        PointerTarget = d.PointerTarget,
        Defined = d.Defined,
    };

    /// <summary>All comment types at <paramref name="address"/> (hex). Empty strings where there's no comment.</summary>
    /// <param name="address">The address to read.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, or the address is invalid.</exception>
    public async Task<GhidraComments> GetCommentsAsync(string address, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        var reply = await _client.GetCommentsAsync(new CommentsRequest { Address = address }, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"GetComments failed: {reply.Error}");
        }
        return new GhidraComments
        {
            Eol = reply.Eol,
            Pre = reply.Pre,
            Post = reply.Post,
            Plate = reply.Plate,
            Repeatable = reply.Repeatable,
        };
    }

    /// <summary>Set (or, with an empty string, clear) a comment of <paramref name="type"/> at <paramref name="address"/>. Needs a writable program.</summary>
    /// <param name="address">The address (hex).</param>
    /// <param name="type">Which comment to set.</param>
    /// <param name="comment">The text; empty clears it.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">Read-only program or invalid address.</exception>
    /// <returns>The comment of that type that was there before, or <c>null</c> if there was none.</returns>
    public async Task<string?> SetCommentAsync(string address, CommentType type, string comment, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        var reply = await _client.SetCommentAsync(
            new SetCommentRequest { Address = address, Type = type.ToString(), Comment = comment ?? "" },
            cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"SetComment failed: {reply.Error}");
        }
        return Replaced(reply.Replaced);
    }

    // The mutation is the only moment the prior value exists: reading it back afterwards finds the new
    // one, and reading it before opens a window. Empty on the wire means "there was nothing", which is
    // a different answer from "there was an empty comment" only in theory — Ghidra stores neither.
    private static string? Replaced(string value) => value.Length == 0 ? null : value;

    /// <summary>Bookmarks at <paramref name="address"/> (hex).</summary>
    /// <param name="address">The address to read.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, or the address is invalid.</exception>
    public async Task<IReadOnlyList<GhidraBookmark>> GetBookmarksAsync(string address, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        var reply = await _client.GetBookmarksAsync(new BookmarksRequest { Address = address }, cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"GetBookmarks failed: {reply.Error}");
        }
        return [.. reply.Bookmarks.Select(b => new GhidraBookmark
        {
            Address = b.Address,
            Type = b.Type,
            Category = b.Category,
            Comment = b.Comment,
        })];
    }

    /// <summary>Add a bookmark at <paramref name="address"/>. Needs a writable program.</summary>
    /// <param name="address">The address (hex).</param>
    /// <param name="comment">The bookmark's text — what you want to read when you come back.</param>
    /// <param name="category">Optional category, for grouping bookmarks.</param>
    /// <param name="type">Bookmark type; <see cref="BookmarkType.Note"/> is the analyst's one.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">Read-only program or invalid address.</exception>
    /// <returns>The note the bookmark of that type and category carried before, or <c>null</c> if it is new.</returns>
    public async Task<string?> SetBookmarkAsync(
        string address,
        string comment,
        string category = "",
        BookmarkType type = BookmarkType.Note,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        var reply = await _client.SetBookmarkAsync(
            new SetBookmarkRequest { Address = address, Type = type.ToString(), Category = category ?? "", Comment = comment ?? "" },
            cancellationToken: ct);
        if (!reply.Success)
        {
            throw new GhidraException($"SetBookmark failed: {reply.Error}");
        }
        return Replaced(reply.Replaced);
    }

    /// <summary>One instruction in full: structured operands and raw PCode, at <paramref name="address"/> (hex).</summary>
    /// <param name="address">The instruction's address.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="GhidraException">No program is open, no instruction there, or invalid address.</exception>
    public async Task<GhidraInstructionDetail> GetInstructionDetailAsync(string address, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(address);
        var reply = await _client.GetInstructionDetailAsync(
            new InstructionDetailRequest { Address = address }, cancellationToken: ct);
        if (!reply.Success || reply.Instruction is null)
        {
            throw new GhidraException($"GetInstructionDetail failed: {reply.Error}");
        }
        var d = reply.Instruction;
        return new GhidraInstructionDetail
        {
            Address = d.Address,
            Mnemonic = d.Mnemonic,
            Representation = d.Representation,
            Bytes = d.RawBytes.ToByteArray(),
            Length = d.Length,
            Operands = [.. d.Operands.Select(o => new Operand
            {
                Index = o.Index,
                Representation = o.Representation,
                Type = o.Type,
                Register = o.Register,
                HasScalar = o.HasScalar,
                Scalar = o.Scalar,
            })],
            Pcode = [.. d.Pcode.Select(p => new PcodeOp
            {
                Mnemonic = p.Mnemonic,
                Output = p.Output,
                Inputs = [.. p.Inputs],
            })],
        };
    }

    private static List<GhidraSymbol> ToSymbols(ListSymbolsReply reply, string operation)
    {
        if (!reply.Success)
        {
            throw new GhidraException($"{operation} failed: {reply.Error}");
        }
        return [.. reply.Symbols.Select(s => new GhidraSymbol
        {
            Name = s.Name,
            Address = s.Address,
            SymbolType = s.SymbolType,
            Source = s.Source,
            IsPrimary = s.IsPrimary,
            IsGlobal = s.IsGlobal,
        })];
    }

    private static GhidraFunction ToFunction(FunctionInfo f, bool includeCalls)
    {
        // An older server names callees and gives no entries, and a reader of the second list would
        // find every function a leaf.
        if (f.Calls.Count != f.CallEntries.Count)
        {
            throw new GhidraException(
                $"the server gave '{f.Name}' {f.Calls.Count} callees and {f.CallEntries.Count} entries for them: it is older than this client; update your server");
        }
        return new()
        {
            Name = f.Name,
            EntryPoint = f.EntryAddress,
            Size = f.Size,
            Body = [.. f.Body.Select(r => new AddressRange { Start = r.Start, End = r.End })],
            ParameterCount = f.ParameterCount,
            IsThunk = f.IsThunk,
            // Null when they were not asked for, so a caller cannot mistake "not requested" for "a leaf".
            Calls = includeCalls ? [.. f.Calls] : null,
            CallEntries = includeCalls ? [.. f.CallEntries] : null,
            ThunkTargetName = f.ThunkTargetName.Length == 0 ? null : f.ThunkTargetName,
            ThunkTargetEntry = f.ThunkTargetEntry.Length == 0 ? null : f.ThunkTargetEntry,
        };
    }

    private static Decompilation ToDecompilation(DecompileReply r) => new()
    {
        IsSuccess = r.Success,
        EntryPoint = r.EntryAddress,
        Signature = r.Signature,
        CCode = r.CCode,
        Error = r.Error,
    };

    private static List<GhidraReference> ToReferences(ReferencesReply reply, string operation)
    {
        if (!reply.Success)
        {
            throw new GhidraException($"{operation} failed: {reply.Error}");
        }
        return [.. reply.References.Select(r => new GhidraReference
        {
            FromAddress = r.FromAddress,
            ToAddress = r.ToAddress,
            ReferenceType = r.ReferenceType,
            IsCall = r.IsCall,
            IsJump = r.IsJump,
            IsData = r.IsData,
            OperandIndex = r.OperandIndex,
            IsPrimary = r.IsPrimary,
        })];
    }

    /// <inheritdoc/>
    public void Dispose() => _channel.Dispose();

    /// <inheritdoc/>
    public ValueTask DisposeAsync()
    {
        _channel.Dispose();
        return ValueTask.CompletedTask;
    }
}

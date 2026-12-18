using Const24.GhidraSharp.Mcp;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>A program opened through the tools' session layer on a real engine, from an image a test wrote.</summary>
internal sealed class ToolBench : IAsyncDisposable
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private readonly string _imagePath;
    private readonly string? _baseAddress;
    private readonly string? _language;
    private readonly bool _writable;

    private ToolBench(SessionManager sessions, string work, string imagePath, string? baseAddress, string? language, bool writable, string programId)
    {
        Sessions = sessions;
        Work = work;
        _imagePath = imagePath;
        _baseAddress = baseAddress;
        _language = language;
        _writable = writable;
        ProgramId = programId;
        Journal = new MarkupJournal(Path.Combine(work, "markup"));
    }

    public SessionManager Sessions { get; }

    public string Work { get; }

    public string ProgramId { get; }

    public MarkupJournal Journal { get; }

    public McpOptions Options =>
        new() { ExportDir = Path.Combine(Work, "exports"), StoreDir = Path.Combine(Work, "store"), JournalDir = Path.Combine(Work, "markup") };

    /// <summary>
    /// A session manager on <paramref name="engine"/>: the one place a test's session managers are made, and so the one
    /// through which a run routes the servers they start. A program a test names by its path is found under the temp
    /// folder unless <paramref name="resolver"/> says otherwise.
    /// </summary>
    public static SessionManager NewSessions(
        GhidraServerOptions engine,
        PersistStore store,
        MarkupJournal journal,
        int maxOpen = 2,
        IProgramResolver? resolver = null,
        Func<string, string?>? environment = null,
        Func<string?>? client = null) =>
        new(maxOpen, engine, store, resolver ?? new DirectoryProgramResolver(Path.GetTempPath()), journal, environment, client);

    /// <summary>A session manager whose store and journal are in <paramref name="work"/>, on the real engine where none is named.</summary>
    public static SessionManager NewSessions(string work, GhidraServerOptions? engine = null, int maxOpen = 2, MarkupJournal? journal = null) =>
        NewSessions(
            engine ?? TestEngine.Real(),
            new PersistStore(Path.Combine(work, "store")),
            journal ?? new MarkupJournal(Path.Combine(work, "markup")),
            maxOpen);

    public static Task<ToolBench> OpenAsync(byte[] image, bool writable, string? baseAddress = X86Image.Base, string? language = X86Image.Language) =>
        OpenAsync(image, writable, new PersistStore.ImportSpec(language, baseAddress, null));

    /// <summary>The image opened on the real engine as <paramref name="spec"/> places it, a memory plan among what it can name.</summary>
    public static async Task<ToolBench> OpenAsync(byte[] image, bool writable, PersistStore.ImportSpec spec)
    {
        var engine = TestEngine.Real();

        var work = Directory.CreateTempSubdirectory("ghs_replies_").FullName;
        var path = Path.Combine(work, "image.bin");
        await File.WriteAllBytesAsync(path, image, Ct);

        var sessions = NewSessions(work, engine);
        var session = await sessions.OpenAsync(path, writable, spec, Ct);
        return new ToolBench(sessions, work, path, spec.BaseAddress, spec.LanguageId, writable, session.ProgramId);
    }

    // Each from a folder of its own, named for the class, as Ghidra's script loader requires.
    public async Task RunScriptAsync(string className, string source)
    {
        var folder = Directory.CreateDirectory(Path.Combine(Work, "script-" + className)).FullName;
        var path = Path.Combine(folder, className + ".java");
        await File.WriteAllTextAsync(path, source, Ct);
        using var lease = await Sessions.LeaseAsync(ProgramId, Ct);
        await lease.Session.Client.RunScriptAsync(path, ct: Ct);
    }

    // Through the tool, which is what marks the program as running a script.
    public Task<object> RunScriptToolAsync(string inlineText) =>
        ScriptTools.RunScript(Sessions, Journal, ProgramId, inlineText: inlineText, ct: Ct);

    public Task<string> RenameToolAsync(string target, string newName) =>
        AnnotationTools.Rename(Sessions, Journal, ProgramId, target, newName, Ct);

    public Task<object> DecompileAllToolAsync() =>
        CodeTools.DecompileAll(
            Sessions,
            new McpOptions { ExportDir = Path.Combine(Work, "exports"), StoreDir = Path.Combine(Work, "store"), JournalDir = Path.Combine(Work, "markup") },
            ProgramId,
            Ct);

    public Task<object> FingerprintAsync(string address, bool asEntry = false) =>
        GraphTools.FunctionFingerprint(Sessions, ProgramId, address, asEntry, Ct);

    public Task<object> OpenToolAsync() =>
        ProgramTools.OpenProgram(Sessions, Journal, _imagePath, _writable, _language, _baseAddress, ct: Ct);

    public async Task<int> RecordedFunctionCountAsync()
    {
        var folder = Directory.CreateDirectory(Path.Combine(Work, "script-count")).FullName;
        var path = Path.Combine(folder, "CountRecords.java");
        await File.WriteAllTextAsync(path, """
            import ghidra.app.script.GhidraScript;

            public class CountRecords extends GhidraScript {
                @Override protected void run() throws Exception {
                    println("" + currentProgram.getFunctionManager().getFunctionCount());
                }
            }
            """, Ct);
        var output = await ClientCallAsync(c => c.RunScriptAsync(path, ct: Ct));
        return int.Parse(output.Stdout.Split(' ', '>')[^1].Trim(), System.Globalization.CultureInfo.InvariantCulture);
    }

    // Counted by a script, so that a mistake in what the engine reports cannot also move the expectation.
    public async Task<(int Records, int InEmptyBlocks, string FirstInEmptyBlock)> FunctionShapesAsync()
    {
        var folder = Directory.CreateDirectory(Path.Combine(Work, "script-shapes")).FullName;
        var path = Path.Combine(folder, "CountShapes.java");
        await File.WriteAllTextAsync(path, """
            import ghidra.app.script.GhidraScript;

            public class CountShapes extends GhidraScript {
                @Override protected void run() throws Exception {
                    var functions = currentProgram.getFunctionManager();
                    var memory = currentProgram.getMemory();
                    int inEmptyBlocks = 0;
                    String first = "none";
                    for (var f : functions.getFunctions(true)) {
                        var block = memory.getBlock(f.getEntryPoint());
                        if (block != null && !block.isInitialized() && inEmptyBlocks++ == 0) {
                            first = f.getEntryPoint().toString();
                        }
                    }
                    println("shapes " + functions.getFunctionCount() + " " + inEmptyBlocks + " " + first);
                }
            }
            """, Ct);
        var output = await ClientCallAsync(c => c.RunScriptAsync(path, ct: Ct));
        var words = output.Stdout.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        var at = Array.LastIndexOf(words, "shapes");
        return (
            int.Parse(words[at + 1], System.Globalization.CultureInfo.InvariantCulture),
            int.Parse(words[at + 2], System.Globalization.CultureInfo.InvariantCulture),
            words[at + 3]);
    }

    public async Task<T> ClientCallAsync<T>(Func<GhidraClient, Task<T>> call)
    {
        using var lease = await Sessions.LeaseAsync(ProgramId, Ct);
        return await call(lease.Session.Client);
    }

    public ValueTask DisposeAsync() => Sessions.DisposeAsync();
}

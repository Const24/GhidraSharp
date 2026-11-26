using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Const24.GhidraSharp.Tests.Correctness;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// What a write does on a program that cannot be saved, measured through the client: the engine runs it on any open
/// program (B40), so it shows in every later read of that open program, and only the save is refused. Each case
/// stands beside a writable open of a project's program, where the same calls end in the project.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class ReadOnlyWritesTests
{
    private const long ProjectBase = 0x2000;

    // A transient import takes no base, so the image sits at 0.
    private const long TransientBase = 0;

    // Offsets in the image: a word no symbol stands on, another for the script's label, a word to type, and code
    // nothing reaches, whose call makes the analysis run again find one more function.
    private const int Label = 0x54;
    private const int ScriptLabel = 0x58;
    private const int Typed = 0x50;
    private const int Caller = 0x70;
    private const int Callee = 0x80;

    private static readonly Seen Nothing = new("", null, false, "", "", "undefined");
    private static readonly Seen EveryWrite = new("b10_renamed_twice", "b10_caller", true, "b10 comment", "b10 bookmark", "dword");

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed record Seen(string Label, string? Caller, bool CalleeIsAFunction, string Comment, string Bookmark, string DataType);

    [Fact]
    public async Task Every_typed_write_shows_on_a_program_opened_read_only_and_its_save_is_refused()
    {
        await using var bench = await Bench.StartAsync();
        var client = bench.Client;
        var saved = bench.ProgramFilesHash();

        await bench.OpenAsync(writable: false);
        await WriteEverythingAsync(client, ProjectBase);
        Assert.Equal(EveryWrite, await ReadAsync(client, ProjectBase));
        var refusal = await Assert.ThrowsAsync<GhidraException>(() => client.SaveProgramAsync(Ct));
        Assert.Contains("ReadOnlyException", refusal.Message, StringComparison.Ordinal);
        await client.CloseProgramAsync(Ct);
        Assert.Equal(saved, bench.ProgramFilesHash());

        // The control: the same calls on a writable open are saved, and the first read below is the proof that
        // nothing of the read-only session reached the project.
        await bench.OpenAsync(writable: true);
        Assert.Equal(Nothing, await ReadAsync(client, ProjectBase));
        await WriteEverythingAsync(client, ProjectBase);
        await client.SaveProgramAsync(Ct);
        await client.CloseProgramAsync(Ct);
        Assert.NotEqual(saved, bench.ProgramFilesHash());
        await bench.OpenAsync(writable: false);
        Assert.Equal(EveryWrite, await ReadAsync(client, ProjectBase));
    }

    [Fact]
    public async Task A_program_opened_read_only_by_its_hash_takes_a_write_and_refuses_the_save_as_one_opened_by_name_does()
    {
        await using var bench = await Bench.StartAsync();
        var client = bench.Client;
        var saved = bench.ProgramFilesHash();
        var at = At(ProjectBase, Label);

        await bench.OpenByHashAsync(writable: false);
        await client.CreateLabelAsync(at, "b10_label", Ct);
        Assert.Equal(["b10_label"], await NamesAtAsync(client, at));
        var refusal = await Assert.ThrowsAsync<GhidraException>(() => client.SaveProgramAsync(Ct));
        Assert.Contains("ReadOnlyException", refusal.Message, StringComparison.Ordinal);
        await client.CloseProgramAsync(Ct);
        Assert.Equal(saved, bench.ProgramFilesHash());

        // The control: the same open with writable saves the label.
        await bench.OpenByHashAsync(writable: true);
        Assert.Empty(await NamesAtAsync(client, at));
        await client.CreateLabelAsync(at, "b10_label", Ct);
        await client.SaveProgramAsync(Ct);
        await client.CloseProgramAsync(Ct);
        Assert.NotEqual(saved, bench.ProgramFilesHash());
        await bench.OpenByHashAsync(writable: false);
        Assert.Equal(["b10_label"], await NamesAtAsync(client, at));
    }

    [Fact]
    public async Task A_script_writes_on_a_program_opened_read_only_and_neither_it_nor_the_client_can_save_that()
    {
        await using var bench = await Bench.StartAsync();
        var client = bench.Client;
        var at = At(ProjectBase, ScriptLabel);

        await bench.OpenAsync(writable: false);
        var readOnly = await client.RunScriptAsync(bench.Script, [at], Ct);
        Assert.Contains("can save: false", readOnly.Stdout, StringComparison.Ordinal);
        Assert.Contains("save refused: ReadOnlyException", readOnly.Stdout, StringComparison.Ordinal);
        Assert.Equal(["b10_script_label"], await NamesAtAsync(client, at));
        await Assert.ThrowsAsync<GhidraException>(() => client.SaveProgramAsync(Ct));
        await client.CloseProgramAsync(Ct);

        // The control: on a writable open the file can be saved, and the client's save keeps the script's label. The
        // script's own save is refused there too, by another exception: a script runs inside a transaction.
        await bench.OpenAsync(writable: true);
        Assert.Empty(await NamesAtAsync(client, at));
        var writable = await client.RunScriptAsync(bench.Script, [at], Ct);
        Assert.Contains("can save: true", writable.Stdout, StringComparison.Ordinal);
        Assert.Contains("save refused: IOException", writable.Stdout, StringComparison.Ordinal);
        await client.SaveProgramAsync(Ct);
        await client.CloseProgramAsync(Ct);
        await bench.OpenAsync(writable: false);
        Assert.Equal(["b10_script_label"], await NamesAtAsync(client, at));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Every_typed_write_shows_on_a_transient_import_whatever_writable_says_and_its_save_is_refused(bool writable)
    {
        await using var bench = await Bench.StartAsync();
        var client = bench.Client;

        await client.OpenProgramAsync(bench.Image, languageId: Sh2Image.Language, writable: writable, ct: Ct);
        await WriteEverythingAsync(client, TransientBase);
        Assert.Equal(EveryWrite, await ReadAsync(client, TransientBase));
        var refusal = await Assert.ThrowsAsync<GhidraException>(() => client.SaveProgramAsync(Ct));
        Assert.Contains("imported transiently", refusal.Message, StringComparison.Ordinal);
        var script = await client.RunScriptAsync(bench.Script, [At(TransientBase, ScriptLabel)], Ct);
        Assert.Contains("save refused: ReadOnlyException", script.Stdout, StringComparison.Ordinal);

        // The control: the same image imported into a project is saved, as that import left it open, and a reopen
        // of that project reads every write back.
        await bench.CreateProjectAsync("Second");
        Assert.Equal(Nothing, await ReadAsync(client, ProjectBase));
        await WriteEverythingAsync(client, ProjectBase);
        await client.SaveProgramAsync(Ct);
        await client.CloseProgramAsync(Ct);
        await bench.OpenAsync(writable: false, project: "Second");
        Assert.Equal(EveryWrite, await ReadAsync(client, ProjectBase));
    }

    // Every write RPC the client has, each on a place that takes it on any import of the image.
    private static async Task WriteEverythingAsync(GhidraClient client, long imageBase)
    {
        await client.CreateLabelAsync(At(imageBase, Label), "b10_label", Ct);
        await client.RenameSymbolAtAsync(At(imageBase, Label), "b10_renamed_once", Ct);
        await client.RenameSymbolByNameAsync("b10_renamed_once", "b10_renamed_twice", Ct);
        var defined = await client.DefineFunctionAsync(At(imageBase, Caller), "b10_caller", Ct);
        Assert.Null(defined.Refusal);
        await client.AnalyzeAsync(ct: Ct);
        await client.SetCommentAsync(At(imageBase, 0), CommentType.Eol, "b10 comment", Ct);
        await client.SetBookmarkAsync(At(imageBase, 0), "b10 bookmark", ct: Ct);
        await client.ApplyDataTypeAsync(At(imageBase, Typed), "dword", Ct);
    }

    private static async Task<Seen> ReadAsync(GhidraClient client, long imageBase) => new(
        string.Join(",", await NamesAtAsync(client, At(imageBase, Label))),
        await FunctionNameAtAsync(client, At(imageBase, Caller)),
        await FunctionNameAtAsync(client, At(imageBase, Callee)) is not null,
        (await client.GetCommentsAsync(At(imageBase, 0), Ct)).Eol,
        string.Join(",", (await client.GetBookmarksAsync(At(imageBase, 0), Ct)).Select(b => b.Comment)),
        (await client.GetDataAtAsync(At(imageBase, Typed), Ct)).DataType);

    private static async Task<string[]> NamesAtAsync(GhidraClient client, string address) =>
        [.. (await client.GetSymbolsAtAsync(address, Ct)).Select(s => s.Name)];

    private static async Task<string?> FunctionNameAtAsync(GhidraClient client, string address)
    {
        try
        {
            return (await client.GetFunctionAtAsync(address, includeCallers: false, Ct)).Name;
        }
        catch (GhidraException)
        {
            return null;
        }
    }

    private static string At(long imageBase, int offset) => (imageBase + offset).ToString("x8", CultureInfo.InvariantCulture);

    private sealed class Bench : IAsyncDisposable
    {
        private readonly string _work = Directory.CreateTempSubdirectory("ghs_rowrites_").FullName;
        private readonly GhidraServer _server;
        private string _programName = "";

        private Bench(GhidraServer server)
        {
            _server = server;
        }

        public GhidraClient Client => _server.Client;

        public string Image => Path.Combine(_work, "image.bin");

        public string Script => Path.Combine(_work, "LabelAndSave.java");

        private string Project => Path.Combine(_work, "project");

        // Leaves the server with no program open, so the project's files are as its last save left them.
        public static async Task<Bench> StartAsync()
        {
            var bench = new Bench(await GhidraServer.StartAsync(ToolBench.RealEngine(), Ct));
            try
            {
                var image = Sh2Image.Build();
                Words(image, Caller, 0xB006, 0x0009, 0x000B, 0x0009);   // bsr Callee; nop; rts; nop
                Words(image, Callee, 0xE004, 0x000B, 0x0009);           // mov #4,r0; rts; nop
                await File.WriteAllBytesAsync(bench.Image, image, Ct);
                await File.WriteAllTextAsync(bench.Script, """
                    import ghidra.app.script.GhidraScript;
                    import ghidra.program.model.symbol.SourceType;

                    public class LabelAndSave extends GhidraScript {
                        @Override protected void run() throws Exception {
                            createLabel(toAddr(getScriptArgs()[0]), "b10_script_label", true, SourceType.USER_DEFINED);
                            println("can save: " + currentProgram.getDomainFile().canSave());
                            try {
                                currentProgram.save("from a script", monitor);
                                println("saved");
                            } catch (Exception e) {
                                println("save refused: " + e.getClass().getSimpleName());
                            }
                        }
                    }
                    """, Ct);
                Directory.CreateDirectory(bench.Project);
                bench._programName = (await bench.CreateProjectAsync("RO")).Name;
                await bench.Client.CloseProgramAsync(Ct);
                return bench;
            }
            catch
            {
                await bench.DisposeAsync();
                throw;
            }
        }

        public Task<ProgramInfo> CreateProjectAsync(string name) =>
            Client.CreateProjectAsync(Image, Project, name, Sh2Image.Language, baseAddress: Sh2Image.Base, entryPoint: Sh2Image.Base, ct: Ct);

        public Task<ProgramInfo> OpenAsync(bool writable, string project = "RO") =>
            Client.OpenProgramAsync(_programName, Path.Combine(Project, project + ".gpr"), writable: writable, ct: Ct);

        // The other way to a project's program: by the hash of the file it was imported from.
        public Task<ProgramInfo> OpenByHashAsync(bool writable) =>
            Client.OpenProgramBySha256Async(
                Path.Combine(Project, "RO.gpr"), Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(Image))), writable, Ct);

        // The program's own files: its database and its properties. The project's index files beside them are
        // Ghidra's to rewrite when a project closes, with nothing written to the program.
        public string ProgramFilesHash()
        {
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var files = Directory.EnumerateFiles(Path.Combine(Project, "RO.rep", "idata"), "*", SearchOption.AllDirectories)
                .Where(f => Path.GetExtension(f) is ".gbf" or ".prp")
                .Order(StringComparer.Ordinal)
                .ToList();
            Assert.Contains(files, f => f.EndsWith(".gbf", StringComparison.Ordinal));
            foreach (var file in files)
            {
                hash.AppendData(Encoding.UTF8.GetBytes(Path.GetRelativePath(Project, file)));
                hash.AppendData(File.ReadAllBytes(file));
            }
            return Convert.ToHexString(hash.GetHashAndReset());
        }

        public async ValueTask DisposeAsync()
        {
            await _server.DisposeAsync();
            try
            {
                Directory.Delete(_work, recursive: true);
            }
            catch (IOException)
            {
                // A folder left in the temp directory fails no test.
            }
        }

        private static void Words(byte[] image, int at, params ushort[] words)
        {
            foreach (var word in words)
            {
                image[at++] = (byte)(word >> 8);
                image[at++] = (byte)word;
            }
        }
    }
}

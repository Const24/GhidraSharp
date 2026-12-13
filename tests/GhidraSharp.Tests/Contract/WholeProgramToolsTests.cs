using Const24.GhidraSharp.Mcp;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Protocol;
using Grpc.Core;

namespace Const24.GhidraSharp.Tests.Contract;

/// <summary>
/// <c>function_fingerprints</c> and <c>decompile_all</c>: a row for every function, a file that says what it lacks, and a
/// file of its own for each call (D136, D169, D196).
/// </summary>
public sealed class WholeProgramToolsTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 1, 2, 3, 4, 5, 6, TimeSpan.Zero);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private readonly string _folder = Directory.CreateTempSubdirectory("ghidrasharp-exports-").FullName;

    // The folder of the program the tests export, in the export folder as FolderFor makes it.
    private string Program => Directory.CreateDirectory(Path.Combine(_folder, "prog_0123456789abcdef")).FullName;

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    private sealed class ClockAt(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private ExportFiles.Folder Exports() => new(_folder, Program, new ClockAt(Now));

    private static string PathIn(object reply, string field = "path") => (string)ToolReply.Field(reply, field)!;

    // Two releases are matched on these rows, so a row has to be what function_fingerprint gives for that function.
    [Fact]
    public async Task A_fingerprint_row_is_what_function_fingerprint_gives()
    {
        await using var server = await FakeServer.StartAsync<ListedFunctionFake>();

        var one = await GraphTools.FingerprintOf(server.Client, "0x1000", Ct);
        var page = (Page<object>)await GraphTools.FingerprintsOf(server.Client, 0, 100, Ct);

        var row = Assert.Single(page.Items);
        foreach (var field in new[] { "entry", "code_hash", "instruction_bytes_hash", "instruction_count", "masked_operands", "callee_count" })
        {
            Assert.Equal(ToolReply.Field(one, field), ToolReply.Field(row, field));
        }
        Assert.Equal((IEnumerable<string>)ToolReply.Field(one, "named_callees")!, (IEnumerable<string>)ToolReply.Field(row, "named_callees")!);
    }

    // function_fingerprint refuses such a function; in a list of all of them it is a row with no hash, so a count of
    // rows is a count of functions, and no two undisassembled functions share a hash.
    [Fact]
    public async Task A_function_with_no_instructions_is_a_row_with_no_code_hash()
    {
        await using var server = await FakeServer.StartAsync<UndisassembledFunctionFake>();

        var page = (Page<object>)await GraphTools.FingerprintsOf(server.Client, 0, 100, Ct);

        var row = Assert.Single(page.Items);
        Assert.Null(ToolReply.Field(row, "code_hash"));
        Assert.Null(ToolReply.Field(row, "instruction_bytes_hash"));
        Assert.Equal(0, ToolReply.Field(row, "instruction_count"));
    }

    [Fact]
    public async Task The_fingerprint_file_holds_the_header_and_a_row_per_function()
    {
        await using var server = await FakeServer.StartAsync<ListedFunctionFake>();

        var one = await GraphTools.FingerprintOf(server.Client, "0x1000", Ct);
        var reply = await GraphTools.FingerprintsToFileAsync(server.Client, Exports(), Ct);

        var lines = await File.ReadAllLinesAsync(PathIn(reply), Ct);
        Assert.Equal(GraphTools.FingerprintsHeader, lines[0]);
        var fields = Assert.Single(lines[1..]).Split('\t');
        Assert.Equal(["00001000", "fn"], fields[..2]);
        Assert.Equal(ToolReply.Field(one, "code_hash"), fields[4]);
        Assert.Equal(ToolReply.Field(one, "instruction_bytes_hash"), fields[5]);
        Assert.Equal("helper", fields[8]);
        Assert.Equal(1, ToolReply.Field(reply, "functions"));
        Assert.Empty(Directory.GetFiles(Program, "*.partial"));
    }

    // Rows are split back into names to match two releases, and a C++ name has commas of its own. No Ghidra name holds a space.
    [Fact]
    public async Task The_fingerprint_file_joins_named_callees_so_that_a_name_with_commas_splits_back()
    {
        await using var server = await FakeServer.StartAsync<TemplateCalleesFake>();

        var reply = await GraphTools.FingerprintsToFileAsync(server.Client, Exports(), Ct);

        var fields = (await File.ReadAllLinesAsync(PathIn(reply), Ct))[1].Split('\t');
        Assert.Equal(["helper", "pair<int,int>::first"], fields[8].Split(' '));
    }

    // The page's own notice was replaced by the note on reading a hash, so an offset past the end read as an empty program.
    [Fact]
    public async Task A_fingerprint_page_past_the_end_still_says_so()
    {
        await using var server = await FakeServer.StartAsync<ListedFunctionFake>();

        var page = (Page<object>)await GraphTools.FingerprintsOf(server.Client, 5, 100, Ct);

        Assert.Empty(page.Items);
        Assert.StartsWith("offset is past the end", page.Notice, StringComparison.Ordinal);
        Assert.Contains("code_hash", page.Notice, StringComparison.Ordinal);
    }

    // A sweep whose decompiler could not be brought back ends early, after one failure with no address, and every function
    // it did not reach is missing from the C with nothing in the stream about it. The failures file names each one.
    [Fact]
    public async Task Decompile_all_names_every_function_it_did_not_decompile()
    {
        await using var server = await FakeServer.StartAsync<SweepEndedEarlyFake>();

        var reply = await CodeTools.DecompileAllOf(server.Client, new ProgramStamp("x86:LE:32:default", "windows"), Exports(), Ct);

        // The two files of one call share its time.
        var (path, failuresPath) = (PathIn(reply), PathIn(reply, "failures_path"));
        Assert.Equal("decompiled-20260102T030405006Z.c", Path.GetFileName(path));
        Assert.Equal("decompiled-20260102T030405006Z.failures.tsv", Path.GetFileName(failuresPath));
        var code = await File.ReadAllTextAsync(path, Ct);
        Assert.Contains("// -- fn @00001000  void a(void) --\na();", code, StringComparison.Ordinal);
        Assert.DoesNotContain("@00002000", code, StringComparison.Ordinal);
        var failures = (await File.ReadAllLinesAsync(failuresPath, Ct))[1..].Select(l => l.Split('\t')).ToList();
        Assert.Equal(["00002000", "00003000"], failures.Select(f => f[0]));
        Assert.Equal(SweepEndedEarlyFake.Refusal, failures[0][2]);
        Assert.Equal(SweepEndedEarlyFake.EndedEarly, failures[1][2]);
        Assert.Equal(1, ToolReply.Field(reply, "decompiled"));
        Assert.Equal(2, ToolReply.Field(reply, "failed"));
    }

    // One file per kind, replaced by each call, cost the whole pass, minutes to hours on a large program, when a reader
    // had the last one open: the move onto it was refused after the work was done.
    [Fact]
    public async Task Each_call_writes_a_file_of_its_own_named_by_written_at_and_a_reader_of_the_last_one_costs_no_pass()
    {
        await using var server = await FakeServer.StartAsync<ListedFunctionFake>();

        var first = await GraphTools.FingerprintsToFileAsync(server.Client, Exports(), Ct);
        Assert.Equal("fingerprints-20260102T030405006Z.tsv", Path.GetFileName(PathIn(first)));
        Assert.Equal(Now.UtcDateTime, ToolReply.Field(first, "written_at"));

        // A reader as a viewer or a diff opens it: shared for reading, and not for deleting.
        await using var reader = new FileStream(PathIn(first), FileMode.Open, FileAccess.Read, FileShare.Read);
        var second = await GraphTools.FingerprintsToFileAsync(server.Client, Exports(), Ct);

        // The same millisecond, so the second call takes the next name, and says the time that name holds.
        Assert.Equal("fingerprints-20260102T030405007Z.tsv", Path.GetFileName(PathIn(second)));
        Assert.Equal(Now.UtcDateTime.AddMilliseconds(1), ToolReply.Field(second, "written_at"));
        Assert.Equal(2, (await File.ReadAllLinesAsync(PathIn(second), Ct)).Length);
        using var text = new StreamReader(reader);
        Assert.Equal(2, (await text.ReadToEndAsync(Ct)).Split('\n', StringSplitOptions.RemoveEmptyEntries).Length);
        Assert.Equal(0, ToolReply.Field(second, "older_exports_removed"));
        Assert.Empty(Directory.GetFiles(Program, "*.partial"));
    }

    [Fact]
    public async Task An_export_past_its_age_goes_at_the_next_write_and_nothing_else_in_the_folder_does()
    {
        await using var server = await FakeServer.StartAsync<ListedFunctionFake>();
        var old = Aged("fingerprints-20251225T030405006Z.tsv", days: 8);
        var oldOfAnotherKind = Aged("decompiled-20251225T030405006Z.failures.tsv", days: 8);
        var cutOff = Aged($"decompiled.{Guid.NewGuid():N}.partial", days: 8);
        var recent = Aged("decompiled-20251227T030405006Z.c", days: 6);
        var theUsers = Aged("notes on fingerprints.tsv", days: 30);
        var held = Aged("fingerprints-20251224T030405006Z.tsv", days: 9);
        await using var reader = new FileStream(held, FileMode.Open, FileAccess.Read, FileShare.Read);

        var reply = await GraphTools.FingerprintsToFileAsync(server.Client, Exports(), Ct);

        Assert.False(File.Exists(old));
        Assert.False(File.Exists(oldOfAnotherKind));
        Assert.False(File.Exists(cutOff));
        Assert.True(File.Exists(recent));
        Assert.True(File.Exists(theUsers));
        Assert.True(File.Exists(held));
        Assert.True(File.Exists(PathIn(reply)));
        // The two exports: a file a cut-off call left is not one, and the one a reader holds waits for a later write.
        Assert.Equal(2, ToolReply.Field(reply, "older_exports_removed"));
    }

    // A program exported in a burst and never again, and the one name per kind that builds before each call had a file of
    // its own rewrote: neither would ever go if only the writing program's own exports aged.
    [Fact]
    public async Task A_write_ages_the_exports_of_every_program_and_the_one_name_files_of_earlier_builds()
    {
        await using var server = await FakeServer.StartAsync<ListedFunctionFake>();
        var other = Directory.CreateDirectory(Path.Combine(_folder, "prog_fedcba9876543210")).FullName;
        var othersOld = Aged("decompiled-20251225T030405006Z.c", days: 8, other);
        var othersRecent = Aged("fingerprints-20251230T030405006Z.tsv", days: 3, other);
        var oneName = Aged("fingerprints.tsv", days: 8);
        var othersOneName = Aged("decompiled.failures.tsv", days: 8, other);
        var oneNameCutOff = Aged($"decompiled.c.{Guid.NewGuid():N}.partial", days: 8, other);
        var oneNameRecent = Aged("decompiled.c", days: 2, other);
        // The export folder itself holds no program's exports, so what is there is a user's.
        var atTheTop = Aged("fingerprints-20251225T030405006Z.tsv", days: 8, _folder);

        var reply = await GraphTools.FingerprintsToFileAsync(server.Client, Exports(), Ct);

        Assert.False(File.Exists(othersOld));
        Assert.False(File.Exists(oneName));
        Assert.False(File.Exists(othersOneName));
        Assert.False(File.Exists(oneNameCutOff));
        Assert.True(File.Exists(othersRecent));
        Assert.True(File.Exists(oneNameRecent));
        Assert.True(File.Exists(atTheTop));
        Assert.Equal(3, ToolReply.Field(reply, "older_exports_removed"));
    }

    // A folder no program_id names is a user's, and so is a name these tools never write, wherever it is: the shape of a
    // kind and a time alone took a user's summary, and the old names in a folder of notes.
    [Fact]
    public async Task A_write_leaves_a_folder_no_program_id_names_and_a_name_these_tools_never_write()
    {
        await using var server = await FakeServer.StartAsync<ListedFunctionFake>();
        var notes = Directory.CreateDirectory(Path.Combine(_folder, "my-own-notes")).FullName;
        var users = new[]
        {
            Aged("decompiled.c", days: 8, notes),
            Aged("fingerprints.tsv", days: 8, notes),
            Aged("fingerprints-20251225T030405006Z.tsv", days: 8, notes),
            Aged("summary-20251225T030405006Z.txt", days: 8, notes),
            Aged("readme.md", days: 8, notes),
            // In the program's own folder: a kind and an extension these tools never give.
            Aged("summary-20251225T030405006Z.txt", days: 8),
            Aged("fingerprints-20251225T030405006Z.csv", days: 8),
            Aged($"summary.{Guid.NewGuid():N}.partial", days: 8),
        };

        var reply = await GraphTools.FingerprintsToFileAsync(server.Client, Exports(), Ct);

        Assert.All(users, path => Assert.True(File.Exists(path), path));
        Assert.Equal(0, ToolReply.Field(reply, "older_exports_removed"));
    }

    // The walk knows a program's folder by the shape of its id, so an id of an import after the first, or of a copy, whose
    // folder it did not know would keep its exports for good.
    [Fact]
    public async Task A_write_ages_the_folder_of_every_id_the_server_gives()
    {
        await using var server = await FakeServer.StartAsync<ListedFunctionFake>();
        var options = new McpOptions { ExportDir = _folder, StoreDir = Path.Combine(_folder, "store"), JournalDir = Path.Combine(_folder, "journal") };
        var key = new string('a', 64) + "-94ebd35e";
        var ids = new[] { ProgramSession.IdFor(key), ProgramSession.CopyIdFor(key, 12), ProgramSession.CopyIdFor(new string('b', 64), 1) };
        var old = ids.Select(id => Aged("decompiled-20251225T030405006Z.c", days: 8, ExportFiles.FolderFor(options, id).Directory)).ToList();

        var reply = await GraphTools.FingerprintsToFileAsync(server.Client, Exports(), Ct);

        Assert.All(old, path => Assert.False(File.Exists(path), path));
        Assert.Equal(ids.Length, ToolReply.Field(reply, "older_exports_removed"));
    }

    private string Aged(string name, int days, string? folder = null)
    {
        var path = Path.Combine(folder ?? Program, name);
        File.WriteAllText(path, name);
        File.SetLastWriteTimeUtc(path, Now.UtcDateTime.AddDays(-days));
        return path;
    }

    // A program_id is the server's own, and its folder is made of it as of any text: one name, under the export folder.
    [Fact]
    public void A_programs_exports_are_one_folder_under_the_export_folder_whatever_its_id_holds()
    {
        var options = new McpOptions { ExportDir = _folder, StoreDir = Path.Combine(_folder, "store"), JournalDir = Path.Combine(_folder, "journal") };

        var odd = ExportFiles.FolderFor(options, @"..\..\prog:1/2*").Directory;
        var usual = ExportFiles.FolderFor(options, "prog_0123456789abcdef-94ebd35e_copy1").Directory;

        Assert.Equal(_folder, Path.GetDirectoryName(odd));
        Assert.True(Directory.Exists(odd));
        Assert.Equal(Path.Combine(_folder, "prog_0123456789abcdef-94ebd35e_copy1"), usual);
    }
}

internal sealed class TemplateCalleesFake : CurrentWireFake
{
    public override Task<InstructionsReply> GetInstructions(InstructionsRequest request, ServerCallContext context) =>
        Task.FromResult(new InstructionsReply
        {
            Success = true,
            Instructions = { new Protocol.Instruction { Representation = "RET", MaskedRepresentation = "RET" } },
        });

    public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListFunctionsReply
        {
            Success = true,
            Functions =
            {
                new FunctionInfo
                {
                    Name = "fn", EntryAddress = "00001000",
                    Calls = { "pair<int,int>::first", "helper" }, CallEntries = { "00002000", "00003000" },
                },
            },
        });
}

// Three functions: the sweep decompiles the first, fails the second, and ends before the third, as a sweep does when its
// decompiler cannot be brought back.
internal sealed class SweepEndedEarlyFake : CurrentWireFake
{
    public const string Refusal = "decompiler timed out";
    public const string EndedEarly = "decompiler recycle failed; ended decompile sweep early with partial results";

    public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListFunctionsReply
        {
            Success = true,
            Functions =
            {
                new FunctionInfo { Name = "a", EntryAddress = "00001000" },
                new FunctionInfo { Name = "b", EntryAddress = "00002000" },
                new FunctionInfo { Name = "c", EntryAddress = "00003000" },
            },
        });

    public override async Task DecompileFunctions(DecompileFunctionsRequest request,
        IServerStreamWriter<DecompileReply> responseStream, ServerCallContext context)
    {
        await responseStream.WriteAsync(new DecompileReply { Success = true, CCode = "a();\n", Signature = "void a(void)", EntryAddress = "00001000" });
        await responseStream.WriteAsync(new DecompileReply { Success = false, Error = Refusal, EntryAddress = "00002000" });
        await responseStream.WriteAsync(new DecompileReply { Success = false, Error = EndedEarly });
    }
}

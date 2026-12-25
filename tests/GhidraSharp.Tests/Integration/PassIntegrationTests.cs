using System.Globalization;
using System.Text;
using Const24.GhidraSharp.Tests.Correctness;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// A pass on real Ghidra, seen through the client (B78): what a roll back brings back, what a keep leaves, and who waits
/// meanwhile. The Java tests run no Ghidra, so this is where a program rolled back is seen.
/// </summary>
[Trait("Category", "Integration")]
public sealed class PassIntegrationTests : IEngineGated
{
    private const string Unsaved = "unsaved before the pass";

    // Long enough for a call that does not wait to be answered.
    private static readonly TimeSpan Settle = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(60);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // A nested transaction ended as aborted takes nothing back while the outer one goes on, and loses the unsaved comment at the
    // next save (B1): so the picture is taken at once, again after a save, and after a new open.
    [Fact]
    public async Task A_pass_rolled_back_leaves_the_program_as_it_was()
    {
        await using var bench = await Bench.StartAsync();
        var client = bench.Client;
        await bench.CreateAsync();
        await DefineRecAsync(client, 8);
        await client.ApplyDataTypeAsync("20a0", "Rec", Ct);
        await client.SaveProgramAsync(Ct);
        Assert.Equal("False", await bench.IsChangedAsync());
        await client.SetCommentAsync("2000", CommentType.Plate, Unsaved, Ct);
        var before = await PictureAsync(client, Sh2Base);

        await using (var pass = await client.BeginPassAsync(Ct))
        {
            await EditAllAsync(pass.Client, Sh2Base);
            Assert.NotEqual(before, await PictureAsync(pass.Client, Sh2Base));
        }

        Assert.Equal(before, await PictureAsync(client, Sh2Base));
        Assert.Contains(Unsaved, before, StringComparison.Ordinal);
        await client.SaveProgramAsync(Ct);
        Assert.Equal(before, await PictureAsync(client, Sh2Base));
        await bench.OpenAsync(writable: true);
        Assert.Equal(before, await PictureAsync(client, Sh2Base));

        // What the program says of unsaved changes goes back too.
        await using (var pass = await client.BeginPassAsync(Ct))
        {
            await EditAllAsync(pass.Client, Sh2Base);
        }
        Assert.Equal("False", await bench.IsChangedAsync());
    }

    [Fact]
    public async Task A_pass_kept_is_the_program_and_a_save_holds_it()
    {
        await using var bench = await Bench.StartAsync();
        var client = bench.Client;
        await bench.CreateAsync();
        await DefineRecAsync(client, 8);
        await client.SetCommentAsync("2000", CommentType.Plate, Unsaved, Ct);

        string during;
        await using (var pass = await client.BeginPassAsync(Ct))
        {
            await EditAllAsync(pass.Client, Sh2Base);
            during = await PictureAsync(pass.Client, Sh2Base);
            await pass.KeepAsync(Ct);
        }

        Assert.Equal(during, await PictureAsync(client, Sh2Base));
        // A pass after it takes back its own writes alone.
        await using (var pass = await client.BeginPassAsync(Ct))
        {
            await pass.Client.SetCommentAsync("2040", CommentType.Eol, "of a pass rolled back", Ct);
        }
        Assert.Equal(during, await PictureAsync(client, Sh2Base));
        await client.SaveProgramAsync(Ct);
        await bench.OpenAsync(writable: true);
        Assert.Equal(during, await PictureAsync(client, Sh2Base));
        Assert.Contains(Unsaved, during, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("read-only")]
    [InlineData("transient")]
    public async Task A_pass_on_a_program_with_no_outer_transaction_is_rolled_back_too(string opened)
    {
        await using var bench = await Bench.StartAsync();
        var client = bench.Client;
        var at = opened == "transient" ? 0 : Sh2Base;
        if (opened == "transient")
        {
            await client.OpenProgramAsync(bench.Image, languageId: Sh2Image.Language, ct: Ct);
        }
        else
        {
            await bench.CreateAsync();
            await bench.OpenAsync(writable: false);
        }
        await DefineRecAsync(client, 8);
        await client.SetCommentAsync(At(at, 0), CommentType.Plate, Unsaved, Ct);
        var before = await PictureAsync(client, at);

        await using (var pass = await client.BeginPassAsync(Ct))
        {
            await EditAllAsync(pass.Client, at);
        }
        Assert.Equal(before, await PictureAsync(client, at));

        string during;
        await using (var pass = await client.BeginPassAsync(Ct))
        {
            await EditAllAsync(pass.Client, at);
            during = await PictureAsync(pass.Client, at);
            await pass.KeepAsync(Ct);
        }
        Assert.Equal(during, await PictureAsync(client, at));
        Assert.NotEqual(before, during);
    }

    [Fact]
    public async Task A_pass_whose_client_leaves_is_rolled_back_and_the_call_behind_it_is_answered()
    {
        await using var bench = await Bench.StartAsync();
        var client = bench.Client;
        await bench.CreateAsync();
        await client.SetCommentAsync("2000", CommentType.Plate, Unsaved, Ct);
        await using var leaver = GhidraClient.Connect(bench.Url);
        var pass = await leaver.BeginPassAsync(Ct);
        await pass.Client.SetCommentAsync("2000", CommentType.Plate, "of the client that left", Ct);
        var behind = client.GetCommentsAsync("2000", Ct);
        await Task.Delay(Settle, Ct);
        Assert.False(behind.IsCompleted);

        // The channel goes with no end sent, as a process that dies leaves it.
        await leaver.DisposeAsync();

        Assert.Equal(Unsaved, (await behind.WaitAsync(Patience, Ct)).Plate);
        // The server's pass is over, and a dispose that reaches nobody says nothing.
        await pass.DisposeAsync();
        await using var next = await client.BeginPassAsync(Ct);
    }

    [Fact]
    public async Task A_read_of_another_caller_waits_for_the_pass_and_a_sweep_waits_between_two_functions()
    {
        await using var bench = await Bench.StartAsync();
        var client = bench.Client;
        await bench.CreateAsync();
        await using var other = GhidraClient.Connect(bench.Url);
        await other.PingAsync(Ct);
        // A sweep of more than a stream holds unread stands at the reader, out of its turn, when the pass opens. One of three
        // functions can be through before that.
        List<string> addresses = [.. Enumerable.Repeat<string[]>(["2000", "2020", "2030"], 400).SelectMany(three => three)];
        await using var sweep = other.DecompileManyAsync(addresses, ct: Ct).GetAsyncEnumerator(Ct);
        Assert.True(await sweep.MoveNextAsync());

        Task<GhidraComments> read;
        var rest = new List<string>();
        Task swept;
        (bool Read, bool Sweep) waited;
        await using (var pass = await client.BeginPassAsync(Ct).WaitAsync(Patience, Ct))
        {
            await pass.Client.RenameSymbolAtAsync("2030", "named_in_the_pass", Ct);
            await pass.Client.SetCommentAsync("2000", CommentType.Eol, "in the pass", Ct);
            read = other.GetCommentsAsync("2000", Ct);
            swept = ReadOnAsync();
            await Task.Delay(Settle, Ct);
            waited = (!read.IsCompleted, !swept.IsCompleted);
            // And one with the pass's id is answered, a sweep too.
            Assert.Equal("in the pass", (await pass.Client.GetCommentsAsync("2000", Ct)).Eol);
            Assert.Contains(await SignaturesAsync(pass.Client), signature => signature.Contains("named_in_the_pass", StringComparison.Ordinal));
            await other.PingAsync(Ct);
        }

        // Asked once the sweep is through: it cannot be disposed under a read, whose own words then stood in this one's place.
        var eol = (await read.WaitAsync(Patience, Ct)).Eol;
        await swept.WaitAsync(Patience, Ct);
        Assert.Equal((true, true), waited);
        Assert.Equal("", eol);
        Assert.Equal(addresses.Count - 1, rest.Count);
        Assert.DoesNotContain(rest, signature => signature.Contains("named_in_the_pass", StringComparison.Ordinal));

        async Task ReadOnAsync()
        {
            while (await sweep.MoveNextAsync())
            {
                rest.Add(sweep.Current.Signature);
            }
        }
    }

    [Theory]
    [InlineData("SaveProgram")]
    [InlineData("OpenProgram")]
    [InlineData("CreateProject")]
    [InlineData("CloseProgram")]
    [InlineData("Analyze")]
    [InlineData("RunScript")]
    [InlineData("BeginPass")]
    public async Task A_call_that_cannot_be_part_of_a_pass_is_refused_and_the_pass_goes_on(string refused)
    {
        await using var bench = await Bench.StartAsync();
        var client = bench.Client;
        await bench.CreateAsync();
        await client.SetCommentAsync("2000", CommentType.Plate, Unsaved, Ct);
        await using (var pass = await client.BeginPassAsync(Ct))
        {
            await pass.Client.SetCommentAsync("2000", CommentType.Eol, "in the pass", Ct);

            var said = await Assert.ThrowsAsync<GhidraException>(() => refused switch
            {
                "SaveProgram" => pass.Client.SaveProgramAsync(Ct),
                "OpenProgram" => pass.Client.OpenProgramAsync(bench.Image, languageId: Sh2Image.Language, ct: Ct),
                "CreateProject" => pass.Client.CreateProjectAsync(bench.Image, bench.Work, "Other", ct: Ct),
                "CloseProgram" => pass.Client.CloseProgramAsync(Ct),
                "Analyze" => pass.Client.AnalyzeAsync(ct: Ct),
                "RunScript" => pass.Client.RunScriptAsync(bench.Script, ct: Ct),
                _ => pass.Client.BeginPassAsync(Ct),
            });

            Assert.Equal(
                $"{refused} failed: a pass is open, and this call cannot be part of one: keep the pass or roll it back first", said.Message);
            var comments = await pass.Client.GetCommentsAsync("2000", Ct);
            Assert.Equal((Unsaved, "in the pass"), (comments.Plate, comments.Eol));
        }
        // Not ended by the refusal: the pass still took its write back with it.
        var after = await client.GetCommentsAsync("2000", Ct);
        Assert.Equal((Unsaved, ""), (after.Plate, after.Eol));
    }

    // The refusal was asked of the call's name before the pass was: a save after a keep was told to keep the pass, or roll it back, first.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_call_through_the_client_of_a_pass_that_has_ended_is_told_so_a_save_among_them(bool kept)
    {
        await using var bench = await Bench.StartAsync();
        await bench.CreateAsync();
        var pass = await bench.Client.BeginPassAsync(Ct);
        if (kept)
        {
            await pass.KeepAsync(Ct);
        }
        await pass.DisposeAsync();

        var save = await Assert.ThrowsAsync<GhidraException>(() => pass.Client.SaveProgramAsync(Ct));
        var begin = await Assert.ThrowsAsync<GhidraException>(() => pass.Client.BeginPassAsync(Ct));
        var read = await Assert.ThrowsAsync<GhidraException>(() => pass.Client.GetCommentsAsync("2000", Ct));

        const string Ended = "the pass this call belongs to has ended, so it did not run";
        Assert.Equal(
            ($"SaveProgram failed: {Ended}", $"BeginPass failed: {Ended}", $"GetComments failed: {Ended}"), (save.Message, begin.Message, read.Message));
    }

    // A script's transaction, never ended, stands beside the project's: the check point then committed nothing and the abort took
    // nothing back, and the pass said that it was rolled back (B78).
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_pass_does_not_begin_on_a_program_with_a_transaction_left_open(bool writable)
    {
        await using var bench = await Bench.StartAsync();
        var client = bench.Client;
        await bench.CreateAsync();
        if (!writable)
        {
            await bench.OpenAsync(writable: false);
        }
        var script = Path.Combine(bench.Work, "LeavesOneOpen.java");
        await File.WriteAllTextAsync(
            script,
            """
            import ghidra.app.script.GhidraScript;

            public class LeavesOneOpen extends GhidraScript {
                @Override protected void run() throws Exception {
                    currentProgram.startTransaction("left open");
                }
            }
            """,
            Ct);
        await client.RunScriptAsync(script, ct: Ct);

        var said = await Assert.ThrowsAsync<GhidraException>(() => client.BeginPassAsync(Ct));

        Assert.Equal(
            "BeginPass failed: the program holds a transaction that was started and never ended, as a script can leave one, so what a pass writes "
            + "could not be taken back. A save fails for it too: a new server, on the program as it was saved last, is free of it",
            said.Message);
        // No pass stands in anyone's way after it.
        Assert.Equal("", (await client.GetCommentsAsync("2000", Ct).WaitAsync(Patience, Ct)).Eol);
        if (writable)
        {
            await Assert.ThrowsAsync<GhidraException>(() => client.SaveProgramAsync(Ct));
        }
    }

    private static readonly int Sh2Base = Convert.ToInt32(Sh2Image.Base, 16);

    private static string At(int start, int offset) => (start + offset).ToString("x8", CultureInfo.InvariantCulture);

    private static async Task<List<string>> SignaturesAsync(GhidraClient client)
    {
        var signatures = new List<string>();
        await foreach (var function in client.DecompileManyAsync(all: true, ct: Ct))
        {
            signatures.Add(function.Signature);
        }
        return signatures;
    }

    private static async Task DefineRecAsync(GhidraClient client, int bytes) =>
        Assert.Null((await client.DefineStructAsync(
            "Rec", [.. Enumerable.Range(0, bytes / 4).Select(i => new StructField(4 * i, "int"))], replace: true, ct: Ct)).Refusal);

    // A write of each kind: a type made longer and one new, data of both, a label, a name, a comment, a bookmark, a function.
    private static async Task EditAllAsync(GhidraClient client, int start)
    {
        await DefineRecAsync(client, 12);
        Assert.Null((await client.DefineTypesFromSourceAsync("struct Hold { struct Rec r; int y; };", ct: Ct)).Refusal);
        await client.ApplyDataTypeAsync(At(start, 0xa0), "Rec", Ct);
        await client.ApplyDataTypeAsync(At(start, 0xb0), "Hold", Ct);
        await client.CreateLabelAsync(At(start, 0x54), "of_the_pass", Ct);
        await client.RenameSymbolAtAsync(At(start, 0x54), "renamed_in_the_pass", Ct);
        await client.SetCommentAsync(At(start, 0x40), CommentType.Eol, "of the pass", Ct);
        await client.SetBookmarkAsync(At(start, 0x40), "of the pass", ct: Ct);
        Assert.Null((await client.DefineFunctionAsync(At(start, 0x40), "made_in_the_pass", Ct)).Refusal);
    }

    // What the program holds, as every read a client has of it says.
    private static async Task<string> PictureAsync(GhidraClient client, int start)
    {
        var picture = new StringBuilder();
        foreach (var function in await client.ListFunctionsAsync(includeCalls: true, Ct))
        {
            picture.Append(CultureInfo.InvariantCulture, $"function {function.EntryPoint} {function.Name} {function.Size}\n");
        }
        foreach (var item in (await client.ListDataItemsAsync(At(start, 0), At(start, 0xff), ct: Ct)).Items)
        {
            picture.Append(CultureInfo.InvariantCulture, $"data {item.Address} {item.DataType} {item.Length} {item.Value}\n");
        }
        foreach (var type in await client.ListDataTypesAsync(ct: Ct))
        {
            picture.Append(CultureInfo.InvariantCulture, $"type {type.Path} {type.Length}\n");
        }
        foreach (var symbol in (await client.ListSymbolsAsync(includeDynamic: true, ct: Ct)).OrderBy(s => s.Address, StringComparer.Ordinal).ThenBy(s => s.Name, StringComparer.Ordinal))
        {
            picture.Append(CultureInfo.InvariantCulture, $"symbol {symbol.Address} {symbol.Name} {symbol.Source}\n");
        }
        foreach (var commented in await client.ListAllCommentsAsync(Ct))
        {
            picture.Append(CultureInfo.InvariantCulture, $"comment {commented.Address} {commented.Comments.Eol} {commented.Comments.Plate}\n");
        }
        foreach (var offset in new[] { 0x00, 0x40, 0x54, 0xa0, 0xa8, 0xb0 })
        {
            var data = await client.GetDataAtAsync(At(start, offset), Ct);
            var where = await client.DescribeAddressAsync(At(start, offset), Ct);
            var marks = await client.GetBookmarksAsync(At(start, offset), Ct);
            picture.Append(CultureInfo.InvariantCulture, $"at {data.Address} {data.DataType} {data.Length} {data.Defined} {where.CodeUnit} {string.Join(',', marks.Select(m => m.Comment))}\n");
        }
        picture.Append(string.Join(',', (await client.GetDataTypeAsync("Rec", Ct)).Members.Select(m => $"{m.Offset} {m.DataType}")));
        return picture.ToString();
    }

    private sealed class Bench(GhidraServer server) : IAsyncDisposable
    {
        private string _programName = "";

        public string Work { get; } = Directory.CreateTempSubdirectory("ghs_pass_").FullName;

        public GhidraClient Client => server.Client;

        public string Url => $"http://127.0.0.1:{server.Port}";

        public string Image => Path.Combine(Work, "image.bin");

        public string Script => Path.Combine(Work, "Changed.java");

        public static async Task<Bench> StartAsync()
        {
            var bench = new Bench(await GhidraServer.StartAsync(TestEngine.Real(), Ct));
            await File.WriteAllBytesAsync(bench.Image, Sh2Image.Build(), Ct);
            await File.WriteAllTextAsync(bench.Script, """
                import ghidra.app.script.GhidraScript;

                public class Changed extends GhidraScript {
                    @Override protected void run() throws Exception {
                        println("changed " + currentProgram.isChanged());
                    }
                }
                """, Ct);
            return bench;
        }

        public async Task CreateAsync() => _programName = (await Client.CreateProjectAsync(
            Image, Work, "Pass", Sh2Image.Language, baseAddress: Sh2Image.Base, entryPoint: Sh2Image.Base, ct: Ct)).Name;

        public Task<ProgramInfo> OpenAsync(bool writable) => Client.OpenProgramAsync(_programName, Path.Combine(Work, "Pass.gpr"), writable: writable, ct: Ct);

        // Ghidra's own flag, which a save reads.
        public async Task<string> IsChangedAsync() =>
            (await Client.RunScriptAsync(Script, ct: Ct)).Stdout.Contains("changed true", StringComparison.Ordinal) ? "True" : "False";

        public async ValueTask DisposeAsync()
        {
            await server.DisposeAsync();
            try
            {
                Directory.Delete(Work, recursive: true);
            }
            catch (IOException)
            {
                // A folder left in the temp directory fails no test.
            }
        }
    }
}

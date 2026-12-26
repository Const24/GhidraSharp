using Const24.GhidraSharp.Mcp;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Tools;
using static Const24.GhidraSharp.Tests.Integration.StructBench;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// The journals of <c>LostLineSequences.txt</c>, each taken on Ghidra with its lines lost, and what holds of a replay of any
/// such journal, asked with no model of the engine (D276).
/// </summary>
[Trait("Category", "Integration")]
public sealed class LostLineReplayTests(LostLineEngine engine) : IClassFixture<LostLineEngine>, IEngineGated
{
    public static TheoryData<string> Journals =>
        [.. File.ReadAllLines(Path.Combine(RepoLayout.Root!, "tests", "GhidraSharp.Tests", "Integration", "LostLineSequences.txt"))
            .Where(line => line.Length > 0 && !line.StartsWith('#'))];

    // Dry says what wet does, row by row; a value a save held stands after the wet pass, or a row names it; data typed since the
    // loss stands, a row or none, but where a lost line's own word is that it takes it; a lost line is back, or a later line or
    // data its own word does not name is in its place; and a second dry pass finds nothing to apply.
    [Theory]
    [MemberData(nameof(Journals))]
    public async Task A_replay_of_a_journal_with_a_lost_line_says_dry_what_it_does_and_keeps_what_a_save_held(string sequence)
    {
        var (options, closed) = await engine.ReadyAsync();
        await using var bench = Bench(() => options);

        var replayed = await LostLineReplay.TakeAsync(bench, sequence, closed);

        Assert.True(!replayed.Broken().Any(), $"{string.Join("; ", replayed.Broken())}{Environment.NewLine}{replayed}");
    }
}

/// <summary>
/// One JVM for the class, which every journal's two sessions reach in turn: a start for each would be most of the class's
/// time. A session closed by force leaves the program open in it with the lost edit, so it is asked to close it, unsaved,
/// before the next one opens the project.
/// </summary>
public sealed class LostLineEngine : IAsyncLifetime
{
    private static readonly TimeSpan CloseLimit = TimeSpan.FromSeconds(300);

    private KeptJvm? _jvm;

    // Started by the first test rather than here, so a machine without Ghidra skips the tests instead of failing them.
    internal async Task<(GhidraServerOptions Options, Func<Task> Closed)> ReadyAsync()
    {
        if (_jvm is null)
        {
            await EngineGate.Engines.EnterAsync(typeof(LostLineReplayTests), TestContext.Current.CancellationToken);
            try
            {
                _jvm = await KeptJvm.StartAsync(TestEngine.Real(), TestContext.Current.CancellationToken);
            }
            catch
            {
                EngineGate.Engines.Leave(typeof(LostLineReplayTests));
                throw;
            }
        }
        var jvm = _jvm;
        await CloseProgramAsync();
        // A start for each session a journal has, and one to spare.
        return (jvm.Lease(jvm.Port, jvm.Port, jvm.Port).Options, CloseProgramAsync);

        async Task CloseProgramAsync() => Assert.Null((await jvm.ReadyAsync(CloseLimit)).Problem);
    }

    public ValueTask InitializeAsync() => ValueTask.CompletedTask;

    public async ValueTask DisposeAsync()
    {
        if (_jvm is not null)
        {
            await _jvm.DisposeAsync();
            EngineGate.Engines.Leave(typeof(LostLineReplayTests));
        }
    }
}

/// <summary>
/// Journals with lines no save reached: calls taken live and saved, more lost with their session, and the rest taken by the
/// next session on the program without them, spelled in the replay sweep's letters with each lost call in brackets, those
/// side by side lost together: <c>R8 [R12] T0 I8</c>. <c>20c0=int</c> is a set_type, and <c>replay</c> a wet pass. A loss told by
/// its own word takes what no <c>save</c> reached: <c>R8 save T0 loss R12 loss I8</c>, where a bracket cannot say that two sessions
/// were lost; <c>import</c> is the project built again, and <c>kept</c> a wet pass that keeps the program's values. C source, a tilde
/// for each blank, or <c>Hold{0=Rec}</c>, a struct by its fields, defines a type with <c>replace</c>. With a bang ahead of it a value
/// or a type is made as a script makes one, by no line: <c>!20c0=short</c>, <c>!struct~Ghost{int~g;};</c>. The sweep replays on a program that holds every line and on a store that holds none, so
/// no row of it is such a journal (D276).
/// </summary>
internal sealed record LostLineReplay(string Sequence)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static readonly string[] Places = [TableAt, "0x20a4", NextToTable, "0x20aa", "0x20ac", PastTable, "0x20b4", "0x20b8", "0x20c0", "0x20c4"];

    /// <summary>The data at each place as the last save left it, and after the wet pass: its type and length.</summary>
    public required Dictionary<string, string> Before { get; init; }

    public required Dictionary<string, string> After { get; init; }

    /// <summary>The set_type lines lost with their session, or with the project.</summary>
    public required IReadOnlyList<MarkupEntry> Lost { get; init; }

    /// <summary>The places the lost calls typed, in the journal's form.</summary>
    public IEnumerable<string> LostAt => Lost.Select(line => line.Address!);

    /// <summary>The places the calls typed that were taken since a loss, and since the last replay among the calls.</summary>
    public required IReadOnlySet<string> TypedSince { get; init; }

    /// <summary>Those of the lost lines that are not back though the engine says that nothing but what they say they take is in their way.</summary>
    public required IReadOnlyList<string> LeftForNothing { get; init; }

    public required object Dry { get; init; }

    public required object Wet { get; init; }

    public required object SecondDry { get; init; }

    /// <summary>
    /// The journal taken on the bench and replayed there, dry, wet and dry again. A session that held lost calls is closed by
    /// force, or with its project gone; <paramref name="closed"/> then runs, before the next one opens.
    /// </summary>
    public static async Task<LostLineReplay> TakeAsync(PlacedBench bench, string sequence, Func<Task>? closed = null, string onConflict = "keep_journal") =>
        (await TakeAsync(bench, sequence, replayed: true, closed, onConflict))!;

    /// <summary>The same, or with <paramref name="replayed"/> false the journal alone, for a test that replays it itself.</summary>
    public static async Task<LostLineReplay?> TakeAsync(
        PlacedBench bench, string sequence, bool replayed, Func<Task>? closed = null, string onConflict = "keep_journal")
    {
        await bench.OpenAsync();
        var take = ReplaySweepIntegrationTests.LettersOn(bench);
        List<MarkupEntry> typed = [], unsaved = [], lost = [];
        var typedSince = new HashSet<string>(StringComparer.Ordinal);
        var anyLoss = false;
        var calls = sequence.Split(' ');
        bool IsLost(int at) => at >= 0 && at < calls.Length && calls[at].StartsWith('[');
        for (var i = 0; i < calls.Length; i++)
        {
            var call = IsLost(i) ? calls[i][1..^1] : calls[i];
            if (call is "replay" or "kept" or "save" or "loss" or "import")
            {
                await (call switch
                {
                    "replay" => bench.ReplayAsync(),
                    "kept" => ReplayAsync(false, "keep_program"),
                    "save" => SaveAsync(),
                    "loss" => LoseAsync(),
                    _ => bench.RebuildAsync(closed),
                });
                if (call is "replay" or "kept")
                {
                    typedSince.Clear();
                }
                else if (call == "import")
                {
                    Forget(typed);
                }
                continue;
            }
            if (call.StartsWith('!'))
            {
                await ByNoLineAsync(call[1..]);
                continue;
            }
            var lines = (await bench.EditLinesAsync()).Count;
            if (IsLost(i) && !IsLost(i - 1) && lines > 0)
            {
                await SaveAsync();
            }
            if (call.EndsWith(';') || call.EndsWith('}'))
            {
                Assert.Equal((true, null), Said(await DefinedAsync(call)));
            }
            else if (call.Split('=') is [var at, var type])
            {
                await SetTypeAsync(bench, "0x" + at, type);
            }
            else
            {
                Assert.True(await take(call), $"{sequence}: the program refused {call}");
            }
            var edits = await bench.EditLinesAsync();
            Assert.True(edits.Count == lines + 1, $"{sequence}: {call} wrote no line");
            if (edits[^1] is { Kind: MarkupEntry.SetTypeKind, Address: { } place } line)
            {
                typed.Add(line);
                unsaved.Add(line);
                if (anyLoss)
                {
                    typedSince.Add(place);
                }
            }
            if (IsLost(i) && !IsLost(i + 1))
            {
                await LoseAsync();
            }
        }
        await SaveAsync();
        if (!replayed)
        {
            return null;
        }

        var before = await StandingAsync(bench);
        var dry = await ReplayAsync(true, onConflict);
        var wet = await ReplayAsync(false, onConflict);
        var after = await StandingAsync(bench);
        var leftForNothing = new List<string>();
        foreach (var line in lost)
        {
            if (await LeftForNothingAsync(line) is { } left)
            {
                leftForNothing.Add(left);
            }
        }
        return new LostLineReplay(sequence)
        {
            Before = before,
            After = after,
            Lost = lost,
            TypedSince = typedSince,
            LeftForNothing = leftForNothing,
            Dry = dry,
            Wet = wet,
            SecondDry = await ReplayAsync(true, onConflict),
        };

        Task<object> ReplayAsync(bool dryRun, string conflicts) =>
            AnnotationTools.ReplayMarkup(bench.Sessions, bench.Journal, bench.ProgramId, dryRun, conflicts, ct: Ct);

        Task ByNoLineAsync(string made) => bench.WithClientAsync<object>(async client => made.EndsWith(';')
            ? await client.DefineTypesFromSourceAsync(made.Replace('~', ' '), replace: true, checkOnly: false, [], Ct)
            : await client.ApplyDataTypeAsync("0x" + made.Split('=')[0], made.Split('=')[1], Ct));

        // A line a later one took, as one it says it takes or one typed on its bytes, is not asked of, nor is a clear, nor one with a
        // row that says why it was not laid.
        async Task<string?> LeftForNothingAsync(MarkupEntry line)
        {
            var type = TypeDefinition.NameOf(line.Detail("resolved") ?? line.New!);
            if (type == "undefined" || !after.TryGetValue(line.Address!, out var stands) || TypeOf(stands) == type
                || typed.SkipWhile(other => other != line).Skip(1).Any(later => SaysItTakes(later, line.Address!) || SaysItTakes(line, later.Address!))
                || ToolReply.Rows(ToolReply.Field(wet, "rows")!).Cast<ReplayRow>().Any(row => row.Address == line.Address && row.Reason != ReplayReason.ValueReplaced))
            {
                return null;
            }
            var inItsWay = await bench.WithClientAsync(async client =>
            {
                try
                {
                    return (await client.PreviewDataTypeAsync("0x" + line.Address, line.New!, Ct)).Taken;
                }
                catch (DataHeldShortException held)
                {
                    return [held.Held];
                }
            });
            return inItsWay.Any(item => !SaysItTakes(line, AddressForm.Normalize(item.Address)!))
                ? null
                : $"{type} at {line.Address}, with {(inItsWay.Count == 0 ? "nothing" : string.Join(", ", inItsWay.Select(item => $"{item.DataType} at {item.Address}")))} in its way";
        }

        async Task SaveAsync()
        {
            await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
            unsaved.Clear();
        }

        void Forget(List<MarkupEntry> gone)
        {
            lost = [.. lost.Union(gone)];
            typedSince.ExceptWith(gone.Select(line => line.Address!));
            unsaved.Clear();
            anyLoss = true;
        }

        async Task LoseAsync()
        {
            Forget(unsaved);
            await bench.Sessions.CloseAsync(bench.ProgramId, force: true, Ct);
            if (closed is not null)
            {
                await closed();
            }
            await bench.OpenAsync();
        }

        // A struct by its fields is not packed, and one of C source is laid out as C pads it.
        Task<object> DefinedAsync(string call) =>
            call.EndsWith('}') && call[..^1].Split('{') is [var name, var fields]
                ? DefineAsync(
                    bench,
                    name,
                    [.. fields.Split(',').Select(field => new StructFieldEntry(int.Parse(field.Split('=')[0], System.Globalization.CultureInfo.InvariantCulture), field.Split('=')[1]))],
                    replace: true)
                : DefineAsync(bench, cSource: call.Replace('~', ' '), replace: true);
    }

    /// <summary>The data at each place the letters type, in the journal's form of an address: its type and length.</summary>
    public static Task<Dictionary<string, string>> StandingAsync(PlacedBench bench) => bench.WithClientAsync(async client =>
    {
        var standing = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var at in Places)
        {
            var data = await client.GetDataAtAsync(at, Ct);
            standing[at[2..]] = data.Defined ? $"{data.DataType} of {data.Length}" : "nothing";
        }
        return standing;
    });

    private static List<ReplayRow> Rows(object report) => [.. ToolReply.Rows(ToolReply.Field(report, "rows")!).Cast<ReplayRow>()];

    /// <summary>What holds of every such journal and is not so of this one, with no model of the engine asked.</summary>
    public IEnumerable<string> Broken()
    {
        if (ToolReply.Replayed(Dry) != ToolReply.Replayed(Wet) || !Rows(Dry).SequenceEqual(Rows(Wet)))
        {
            yield return $"dry says otherwise than wet: {ToolReply.Replayed(Dry)} | {ToolReply.Replayed(Wet)}";
        }
        foreach (var (at, held) in Before.Where(place => ClaimsAValue(place.Value) && TypeOf(place.Value) != TypeOf(After[place.Key]) && !IsNamed(place.Key, TypeOf(place.Value))))
        {
            yield return $"saved data gone with no row: {at} held {held} and holds {After[at]}";
        }
        foreach (var at in TypedSince.Where(at => Before.TryGetValue(at, out var held) && ClaimsAValue(held) && TypeOf(Before[at]) != TypeOf(After[at]) && !Lost.Any(line => SaysItTakes(line, at))))
        {
            yield return $"data typed since the loss gone, which no lost line says it takes: {at} held {Before[at]} and holds {After[at]}";
        }
        foreach (var left in LeftForNothing)
        {
            yield return $"a lost line is left for nothing: {left}";
        }
        if (((IReadOnlyDictionary<string, int>)ToolReply.Field(SecondDry, "applied")!).Count > 0)
        {
            yield return $"a second pass still finds something to apply: {ToolReply.Replayed(SecondDry)}";
        }
    }

    // At its own place in a row's current, or with the address where the row's line is another place's; a failed row names its
    // place, whose line did not land.
    private bool IsNamed(string at, string type) => Rows(Wet).Any(row =>
        (row.Address == at && (row.Outcome == "failed" || row.Current?.Split(", ").Contains(type) == true))
        || row.Current?.Split(", ").Contains($"{type} at {at}") == true);

    // Its own place, one its old names, or one the bytes it took reach.
    private static bool SaysItTakes(MarkupEntry line, string at) =>
        line.Address == at
        || MarkupFold.TakenAt(line.Old, line.Address!).Any(taken => taken.Address == at)
        || (MarkupFold.Offset(at) > MarkupFold.Offset(line.Address!)
            && MarkupFold.Offset(at) - MarkupFold.Offset(line.Address!) < (ulong)line.DetailCount("length"));

    private static bool ClaimsAValue(string standing) => standing != "nothing" && !standing.StartsWith("undefined", StringComparison.Ordinal);

    // A type a replayed line grew or shrank changes the length of data of it, which is still that data.
    private static string TypeOf(string standing) => standing.Split(" of ")[0];

    public override string ToString() =>
        $"{Sequence}: before {Shown(Before)} | after {Shown(After)} | dry {ToolReply.Replayed(Dry)} | wet {ToolReply.Replayed(Wet)} | second dry {ToolReply.Replayed(SecondDry)}";

    private static string Shown(Dictionary<string, string> standing) =>
        string.Join(", ", standing.Where(place => place.Value != "nothing").Select(place => $"{place.Key} {place.Value}")) is { Length: > 0 } shown ? shown : "nothing";
}

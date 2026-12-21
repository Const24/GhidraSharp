using System.Collections;
using System.Reflection;
using System.Text.Json;
using System.Text.Json.Nodes;
using Const24.GhidraSharp.Mcp.Markup;

namespace Const24.GhidraSharp.Tests.Integration;

// The record's tests, on synthetic outcomes and records, which start no JVM and run in every run of the suite: the record's
// coverage and digest, its rules, the comparison and the roles of a take.
public sealed partial class ReplaySweepIntegrationTests
{
    private const string FirstInstant = "2026-12-18T01:02:03.0000000Z";
    private const string LaterInstant = "2026-12-19T05:06:07.1234567Z";
    private static readonly string[] ReportMembers = ["OnLiveDry", "OnLiveWet", "Dry", "Wet", "Second"];

    [Fact]
    public void Every_stored_member_of_a_recorded_type_is_judged_outside_or_derived()
    {
        foreach (var (type, classing) in Classed)
        {
            var stored = type.GetFields(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)
                .Select(field => field.Name.StartsWith('<') ? field.Name[1..field.Name.IndexOf('>', StringComparison.Ordinal)] : field.Name)
                .ToList();
            var computed = type.GetProperties(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)
                .Where(property => property.Name != "EqualityContract" && StoreOf(type, property.Name) is null)
                .Select(property => property.Name);
            var kept = classing.Judged.Concat(classing.Outside).ToList();

            Assert.True(stored.Except(kept).ToList() is [], $"{type.Name} stores {string.Join(", ", stored.Except(kept))}, which the record does not class");
            Assert.True(kept.Except(stored).ToList() is [], $"{type.Name} stores no {string.Join(", ", kept.Except(stored))}, which the record keeps");
            Assert.True(computed.Except(classing.Derived).ToList() is [], $"{type.Name} computes {string.Join(", ", computed.Except(classing.Derived))}, not classed derived");
            Assert.All(classing.Derived, name => Assert.True(
                StoreOf(type, name) is null && type.GetMember(name, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic).Length > 0,
                $"{type.Name}.{name} is classed derived and is not a member computed from the rest"));
        }
    }

    [Fact]
    public void Each_judged_field_changed_alone_changes_the_digest()
    {
        var digest = Digest(Raw(Sample()));
        var paths = MemberPaths();
        // Every report walked to every member of its every row, none standing for the others.
        Assert.All(ReportMembers, report => Assert.All(Classed[typeof(ReplayRow)].Judged, member =>
            Assert.Contains(paths, path => path.Judged && path.Path == $"{report}.Rows[1].{member}")));

        var unchanged = paths.Where(path => path.Judged && Digest(Raw(Changed(path))) == digest).Select(path => path.Path).ToList();

        Assert.True(unchanged.Count == 0, $"the digest does not hold {string.Join(", ", unchanged)}");
    }

    [Fact]
    public void No_outside_or_derived_field_changes_the_digest()
    {
        var digest = Digest(Raw(Sample()));
        var paths = MemberPaths();
        Assert.Contains(paths, path => !path.Judged && path.Path == "Journal[1].Details.reportSha256");

        var changed = paths.Where(path => !path.Judged && Digest(Raw(Changed(path))) != digest).Select(path => path.Path).ToList();

        Assert.True(changed.Count == 0, $"the digest holds {string.Join(", ", changed)}");
        var raw = Raw(Sample());
        Assert.All(Classed[typeof(Outcome)].Derived, name => Assert.False(raw.ContainsKey(name)));
        Assert.All(Classed[typeof(Report)].Derived, name => Assert.False(raw["Wet"]!.AsObject().ContainsKey(name)));
    }

    [Fact]
    public void A_record_read_back_is_the_take_it_was_written_from()
    {
        var outcome = Sample();
        var raw = Raw(outcome);

        var read = JsonNode.Parse(raw.ToJsonString(RecordJson))!.AsObject();

        Assert.Equal(Digest(raw), Digest(read));
        Assert.Equal(Canonical(raw), Canonical(Raw(OutcomeOf(read))));
        var (taken, again) = (Judge(outcome, null), Judge(OutcomeOf(read), null));
        Assert.Equal(taken.Broken, again.Broken);
        Assert.Equal((taken.FirstDifference, taken.Detail), (again.FirstDifference, again.Detail));
    }

    [Fact]
    public void The_rules_map_two_runs_paths_ports_processes_and_times_to_one_text()
    {
        var (first, second) = (Sample(instant: FirstInstant), Sample(instant: LaterInstant));
        first.Error = @"GhidraServerDiedException: died on port 50123 at 127.0.0.1:50123, pid=9340, tid 18000, its file "
            + @"C:\Users\someone\AppData\Local\Temp\ghs_suite_1a\ghs_placed_2b\hs_err_pid9340.log";
        second.Error = @"GhidraServerDiedException: died on port 50999 at 127.0.0.1:50999, pid=771, tid 4, its file "
            + @"D:\temp\ghs_suite_3c\ghs_placed_4d\hs_err_pid771.log";
        var (one, other) = (Raw(first), Raw(second));
        Assert.NotEqual(Canonical(one), Canonical(other));

        Assert.Equal(Normalized(one)["Error"]!.ToString(), Normalized(other)["Error"]!.ToString());
        Assert.Equal(Digest(one), Digest(other));
    }

    [Fact]
    public void A_rule_whose_text_stands_in_a_field_it_does_not_name_is_reported()
    {
        var outcome = Sample();
        Assert.True(Compare([RecordOf(outcome)], [RecordOf(outcome)], []).Agree);
        outcome.LiveAnnotations = [$"comment 20a0 Eol: {FirstInstant}"];

        var comparison = Compare([RecordOf(outcome)], [RecordOf(outcome)], []);

        Assert.False(comparison.Agree);
        Assert.Equal(2, comparison.Leaks);
        Assert.Contains($"leak\tleft\ttimes\t{outcome.Sequence}\tLiveAnnotations[0]", comparison.Lines);
        Assert.Contains($"leak\tright\ttimes\t{outcome.Sequence}\tLiveAnnotations[0]", comparison.Lines);
    }

    [Fact]
    public void A_ruling_excuses_its_row_and_field_and_the_same_field_on_another_row_still_differs()
    {
        var (a, b) = (Sample("R8 T0 I8"), Sample("R4 T0 I4"));
        var (a2, b2) = (Sample("R8 T0 I8"), Sample("R4 T0 I4"));
        a2.Live = ["0x20a0: int of 4"];
        b2.Live = ["0x20a0: int of 4"];

        var comparison = Compare([RecordOf(a), RecordOf(b)], [RecordOf(a2), RecordOf(b2)], [new Ruling("R8 T0 I8", "Live[]", "flips cold")]);

        Assert.Equal(1, comparison.Differing);
        Assert.Equal(1, comparison.Ruled);
        Assert.Contains(comparison.Lines, line => line.StartsWith("ruled\tR8 T0 I8\tLive[]\t", StringComparison.Ordinal));
        Assert.Contains(comparison.Lines, line => line.StartsWith("differs\tR4 T0 I4\tLive[]\t", StringComparison.Ordinal));
        Assert.DoesNotContain(comparison.Lines, line => line.StartsWith("differs\tR8 T0 I8\t", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_twin_or_a_canary_never_stands_for_a_row_and_schedules_no_partner()
    {
        var tsv = Path.Combine(Directory.CreateTempSubdirectory("ghs_sweep_roles_").FullName, "roles.tsv");

        // The twin and the canary refuse their last calls, which would pair them; the row of the twin's sequence refuses none.
        var outcomes = (await SweepAsync(
            [new("R8 T0", "twin", "list"), new("R4 T0", "canary", "list"), new("R8 T0", RowRole, "list")],
            parallel: 1,
            tsv,
            "roles",
            (take, order, _) => Task.FromResult(Synthetic(take.Sequence, take.Role == RowRole ? [] : [1], order)))).Outcomes;

        var (sequence, row) = Assert.Single(outcomes);
        Assert.Equal(("R8 T0", 0), (sequence, row.Refused.Count));
        Assert.DoesNotContain(await File.ReadAllLinesAsync(tsv + ".log", Ct), line => line.EndsWith("\tpartner", StringComparison.Ordinal));
        var records = ReadRecords(await File.ReadAllLinesAsync(tsv + RecordsSuffix, Ct));
        Assert.Equal(["own twin R8 T0", "own canary R4 T0", "own row R8 T0"], records.Select(record => $"{record.Kind} {record.Role} {record.Sequence}"));
    }

    [Fact]
    public async Task A_row_whose_partner_ends_gets_a_P0_record_that_its_two_own_records_give()
    {
        var tsv = Path.Combine(Directory.CreateTempSubdirectory("ghs_sweep_p0_").FullName, "p0.tsv");

        // R8 T0 refuses its last call and leaves 0x20a0 otherwise than R8 alone does: P0 breaks by its partner.
        await SweepAsync(
            [new("R8 T0", RowRole, "list")],
            parallel: 1,
            tsv,
            "p0",
            (take, order, _) => Task.FromResult(Synthetic(take.Sequence, take.Sequence == "R8 T0" ? [1] : [], order, live: take.Sequence)));

        var records = ReadRecords(await File.ReadAllLinesAsync(tsv + RecordsSuffix, Ct));
        var p0 = Assert.Single(records, record => record.Kind == P0Record);
        Assert.Equal(("R8 T0", "R8"), (p0.Sequence, p0.Fields["Partner"]!.ToString()));
        Assert.Contains("P0", p0.Broken.Split(','));
        Assert.True(Compare(records, records, []).Agree);
        var forged = p0 with { Fields = JsonNode.Parse(p0.Fields.ToJsonString().Replace("\"P0\"", "\"P1\"", StringComparison.Ordinal))!.AsObject() };
        Assert.Equal(1, Compare([.. records.Where(record => record != p0), forged], records, []).Impure);
    }

    [Fact]
    public void A_run_that_drops_a_twinned_rows_own_take_fails_the_set_check()
    {
        var (row, twin) = (RecordOf(Sample()), RecordOf(Sample(), "twin"));

        var comparison = Compare([row, twin], [twin], []);

        Assert.False(comparison.Agree);
        Assert.Equal(1, comparison.SetBreaks);
        Assert.Contains(comparison.Lines, line => line.StartsWith($"set\t{row.Sequence}\tonly in left\t", StringComparison.Ordinal));
    }

    [Fact]
    public void A_partner_one_run_lacks_is_laid_to_the_row_whose_refused_calls_differ()
    {
        // In the left run R8 T0 refused its last call, so its partner R8 ran; in the right one it took every call.
        var (refusing, taking, partner) = (Synthetic("R8 T0", [1], 0), Synthetic("R8 T0", [], 0), Synthetic("R8", [], 1));

        var comparison = Compare([RecordOf(refusing), RecordOf(partner)], [RecordOf(taking)], []);

        Assert.Contains(comparison.Lines, line =>
            line.StartsWith("set\tR8\tonly in left\ta partner of 'R8 T0', whose refused calls or error differ: left R8 T0!", StringComparison.Ordinal));
    }

    // A run stopped as it takes the partner of a row whose P0 awaits it, with a torn line at its records' end as a kill
    // mid-write leaves, then resumed in place: its one record file holds the records of a run never stopped, one row record
    // a sequence and the P0 record the partner gives, and its TSV and model.tsv are that run's. Kept, a twin taken before
    // the stop finishes no row, and the canaries' cold references are not taken again.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_stopped_run_resumed_in_place_holds_the_records_and_verdicts_of_a_run_never_stopped(bool kept)
    {
        Take[] population =
        [
            .. kept ? [new Take("R4", TwinRole, "list")] : Array.Empty<Take>(),
            new("R8 T0", RowRole, "list"), new("R4", RowRole, "list"), new("T0 I4", RowRole, "list"), new("I8", RowRole, "list"),
        ];
        var folder = Directory.CreateTempSubdirectory("ghs_sweep_resume_").FullName;
        var (whole, stopped) = (Path.Combine(folder, "whole.tsv"), Path.Combine(folder, "stopped.tsv"));
        using var stop = new CancellationTokenSource();
        await WriteVerdictsAsync(whole, (await SweepAsync(population, 1, whole, "resume", Stopping(null), SyntheticKept(kept))).Outcomes);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => SweepAsync(population, 1, stopped, "resume", Stopping(stop), SyntheticKept(kept), stop: stop));
        Assert.Equal(["R8 T0"], RowsOf(ReadRecords(await File.ReadAllLinesAsync(stopped + RecordsSuffix, Ct))));
        await File.AppendAllTextAsync(stopped + RecordsSuffix, "own\trow\tR4\tR4\t\tcold\t0f1e", Ct);
        var resumed = await SweepAsync(population, 1, stopped, "resume", Stopping(null), SyntheticKept(kept), resume: true);
        await WriteVerdictsAsync(stopped, resumed.Outcomes);

        var (left, right) = (ReadRecords(await File.ReadAllLinesAsync(whole + RecordsSuffix, Ct)), ReadRecords(await File.ReadAllLinesAsync(stopped + RecordsSuffix, Ct)));
        var comparison = Compare(left, right, []);
        Assert.True(comparison is { Agree: true, Rows: 5 }, $"{comparison.Summary}: {string.Join(" | ", comparison.Lines)}");
        Assert.Single(right, record => record is { Kind: P0Record, Sequence: "R8 T0" });
        // A synthetic take replays nothing, so the uncut run's TSV holds every row, R8 T0 breaking P0 by its partner too.
        Assert.Contains((await File.ReadAllLinesAsync(whole, Ct)).Skip(1).Select(line => line.Split('\t')), row => row[0] == "R8 T0!" && row[2].StartsWith("P0,", StringComparison.Ordinal));
        Assert.Equal(6, (await File.ReadAllLinesAsync(whole, Ct)).Length);
        Assert.Equal(await File.ReadAllLinesAsync(whole, Ct), await File.ReadAllLinesAsync(stopped, Ct));
        Assert.Equal(await File.ReadAllLinesAsync(whole + ".model.tsv", Ct), await File.ReadAllLinesAsync(stopped + ".model.tsv", Ct));
        if (kept)
        {
            Assert.Equal(0, resumed.TwinMismatches);
            Assert.Single(right, record => record.Role == TwinRole);
            Assert.Equal(CanaryPair, right.Where(record => record is { Role: CanaryRole, Servers: ColdServers }).Select(record => record.Sequence));
        }
    }

    // A resume holds a stopped run to the run it was, and a fresh run keeps off a TSV whose records a run left, each refusal
    // leaving those records as they were.
    [Fact]
    public async Task A_stopped_run_resumes_only_as_the_run_it_was_and_no_fresh_run_writes_over_its_records()
    {
        Take[] population = [new("R8 T0", RowRole, "list"), new("R4", RowRole, "list")];
        const string Header = "seed 1\tcommit c\tlist none";
        var stopped = Path.Combine(Directory.CreateTempSubdirectory("ghs_sweep_resume_").FullName, "stopped.tsv");
        using var stop = new CancellationTokenSource();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => SweepAsync(population, 1, stopped, Header, Stopping(stop), stop: stop));
        var records = await File.ReadAllTextAsync(stopped + RecordsSuffix, Ct);

        var fresh = await Assert.ThrowsAsync<InvalidOperationException>(() => SweepAsync(population, 1, stopped, Header, Stopping(null)));
        Assert.Contains($"holds the records of a run: resume it with {ResumeVariable}", fresh.Message, StringComparison.Ordinal);
        foreach (var (header, servers, order, rows, named) in new (string, bool, int?, Take[], string)[]
        {
            ("seed 2\tcommit c\tlist none", false, null, population, "seed 1 there, 2 here"),
            ("seed 1\tcommit d\tlist none", false, null, population, "commit c there, d here"),
            ("seed 1\tcommit c\tlist 0123", false, null, population, "list none there, 0123 here"),
            (Header, true, null, population, "servers cold there, kept here"),
            (Header, false, 7, population, "order seed none there, 7 here"),
            (Header, false, null, [.. population, new("I8", RowRole, "list")], "scheduled another population than this one"),
        })
        {
            var refused = await Assert.ThrowsAsync<InvalidOperationException>(() =>
                SweepAsync(rows, 1, stopped, header, Stopping(null), SyntheticKept(servers), orderSeed: order, resume: true));
            Assert.Contains(named, refused.Message, StringComparison.Ordinal);
        }
        Assert.Equal(records, await File.ReadAllTextAsync(stopped + RecordsSuffix, Ct));
    }

    // The whole sweep's switch, read at its entry alone: unset or empty serves kept, the sweep of record (D260), and a value
    // it does not know fails the run, so that a misspelled cold never runs kept.
    [Fact]
    public void The_switch_serves_kept_unless_it_says_cold_and_refuses_any_other_value()
    {
        Assert.Equal([KeptServers, KeptServers, ColdServers, KeptServers], new[] { null, "", ColdServers, KeptServers }.Select(ServersOf));

        foreach (var other in new[] { "Cold", "KEPT", " cold", "warm" })
        {
            var refused = Assert.ThrowsAny<Xunit.Sdk.XunitException>(() => ServersOf(other));
            Assert.StartsWith($"{ServersVariable} takes {ColdServers} or {KeptServers}, not '{other}'", refused.Message, StringComparison.Ordinal);
        }
    }

    // R8 T0 refuses its last call and leaves 0x20a0 otherwise than R8 alone does, so its P0 awaits R8, which is scheduled
    // ahead of the rest; given a stop, the run stops as R8 is taken.
    private static Func<Take, int, Halves, Task<Outcome>> Stopping(CancellationTokenSource? stop) => (take, order, _) =>
    {
        if (stop is not null && take is { Sequence: "R8", Role: RowRole })
        {
            stop.Cancel();
            stop.Token.ThrowIfCancellationRequested();
        }
        return Task.FromResult(Synthetic(take.Sequence, take.Sequence == "R8 T0" ? [1] : [], order, live: take.Sequence));
    };

    // Kept on synthetic pairs, or cold.
    private static KeptRules? SyntheticKept(bool kept)
    {
        var started = 0;
        return kept ? new KeptRules(RecycleEvery, long.MaxValue, () => Task.FromResult<Pair>(new SyntheticPair(++started, _ => 0))) : null;
    }

    private static List<string> RowsOf(IEnumerable<Recorded> records) => [.. records.Where(record => record is { Kind: OwnRecord, Role: RowRole }).Select(record => record.Sequence)];

    // An outcome with every member set, every report holding two rows with every member set and a baseline, and a journal of
    // two lines with every member set: each value of it a path walks to.
    private static Outcome Sample(string sequence = "R8 T0 I8", string instant = FirstInstant)
    {
        var outcome = Outcome.Of(sequence, 3, "list");
        outcome.OnLiveDry = SampleReport(instant);
        outcome.OnLiveWet = SampleReport(instant);
        outcome.Dry = SampleReport(instant);
        outcome.Wet = SampleReport(instant);
        outcome.Second = SampleReport(instant);
        outcome.OnLive = ["0x20a0: Rec of 8"];
        if (outcome.Calls.Length > 2)
        {
            // Refused for want of a type and not last: no partner.
            outcome.Refused.Add(1);
            outcome.Wanting.Add(1);
        }
        outcome.JournalWrites.Add("a refused call's line");
        outcome.Live = ["0x20a0: Rec of 8"];
        outcome.Replayed = ["0x20a0: Rec of 8"];
        outcome.AfterSecond = ["0x20a0: Rec of 8"];
        outcome.LiveAnnotations = ["bookmark 20a0 Note/x: a"];
        outcome.OnLiveAnnotations = ["bookmark 20a0 Note/x: a"];
        outcome.ReplayedAnnotations = ["bookmark 20a0 Note/x: a"];
        outcome.AfterSecondAnnotations = ["bookmark 20a0 Note/x: a"];
        outcome.Resolved["0x20a0"] = "20a0";
        outcome.Journal = [SampleLine("import", instant), SampleLine("replay", instant)];
        outcome.Error = "GhidraServerDiedException: words";
        outcome.ErrorClass = "Const24.GhidraSharp.GhidraServerDiedException";
        outcome.Pair = "live 100, rebuild 200";
        outcome.Times = "open 1 calls 2 rebuild 3 replays 4 ms";
        return outcome;
    }

    private static Report SampleReport(string instant) => new(
        true,
        new(StringComparer.Ordinal) { ["applied"] = new(StringComparer.Ordinal) { ["set_type"] = 1 } },
        [SampleRow(0, instant), SampleRow(1, instant)])
    {
        Baseline = JsonNode.Parse($$"""
            {"earlier":{"ts":"{{instant}}","functions":2,"instructions":40,"function_entries":"a"},
             "later":{"ts":"{{instant}}","functions":2,"instructions":40,"function_entries":"a"},
             "same_functions":true,"same_instructions":true,"same_placement":true,"note":null}
            """),
    };

    private static ReplayRow SampleRow(int line, string instant) => new()
    {
        Kind = "set_type",
        Outcome = "conflict",
        Address = "0x20a0",
        Reason = "value_differs",
        Line = line,
        Slot = "Eol",
        Current = "int",
        Wanted = "Rec",
        Kept = "journal",
        FunctionMissing = true,
        Detail = "the engine's words",
        Timestamp = instant,
        ScriptSha256 = "ab",
        ScriptOutcome = "ok",
        SourceKept = true,
        Mentions = ["setComment"],
    };

    private static MarkupEntry SampleLine(string kind, string instant) => new()
    {
        Version = 2,
        Timestamp = instant,
        Kind = kind,
        Actor = "agent",
        Address = "20a0",
        Old = "int",
        New = "Rec",
        ScriptSource = "scripts/ab.java",
        SourceRevision = "0123abc",
        Details = new(StringComparer.Ordinal)
        {
            ["imported_at"] = JsonSerializer.SerializeToElement(instant),
            ["journalSha256"] = JsonSerializer.SerializeToElement("cd"),
            ["reportSha256"] = JsonSerializer.SerializeToElement("ef"),
            ["functions"] = JsonSerializer.SerializeToElement(2),
        },
    };

    // A take with no JVM: its calls, the ones refused, and live's standing, what `live` names at 0x20a0.
    private static Outcome Synthetic(string sequence, int[] refused, int order, string live = "")
    {
        var outcome = Outcome.Of(sequence, order, "list");
        outcome.Refused.AddRange(refused);
        outcome.Live = [.. Places.Select(at => at == StructBench.TableAt ? $"{at}: {live}" : $"{at}: undefined of 1")];
        return outcome;
    }

    private static Recorded RecordOf(Outcome outcome, string role = RowRole)
    {
        outcome.Role = role;
        var raw = Raw(outcome);
        return ReadRecords([OwnRecordLine(outcome, Digest(raw), raw)])[0];
    }

    private sealed record MemberPath(string Path, bool Judged, Action<Outcome> Change);

    private static Outcome Changed(MemberPath path)
    {
        var outcome = Sample();
        path.Change(outcome);
        return outcome;
    }

    // Every member path of a sample outcome down to its values, through every report and each of its rows, each journal
    // line and its every detail, and a baseline's every value, with whether the digest holds it and how to change it alone.
    private static List<MemberPath> MemberPaths()
    {
        var paths = new List<MemberPath>();
        Walk(typeof(Outcome), "", true, outcome => outcome);
        return paths;

        void Walk(Type type, string path, bool judged, Func<Outcome, object> locate)
        {
            var classing = Classed[type];
            foreach (var name in classing.Judged.Concat(classing.Outside))
            {
                var member = MemberOf(type, name);
                var at = path.Length == 0 ? name : $"{path}.{name}";
                var held = judged && classing.Judged.Contains(name);
                object? ValueIn(Outcome outcome) => member.GetValue(locate(outcome));
                if (Classed.ContainsKey(member.PropertyType))
                {
                    Walk(member.PropertyType, at, held, outcome => ValueIn(outcome)!);
                    continue;
                }
                if (ItemOf(member.PropertyType) is { } item && Classed.ContainsKey(item))
                {
                    for (var i = 0; i < ((IEnumerable)ValueIn(Sample())!).Cast<object>().Count(); i++)
                    {
                        var index = i;
                        Walk(item, $"{at}[{i}]", held, outcome => ((IEnumerable)ValueIn(outcome)!).Cast<object>().ElementAt(index));
                    }
                }
                else if (ValueIn(Sample()) is Dictionary<string, JsonElement> details)
                {
                    var outside = classing.OutsideKeys.GetValueOrDefault(name, []);
                    paths.AddRange(details.Keys.Select(key => new MemberPath(
                        $"{at}.{key}", held && !outside.Contains(key), outcome => ((Dictionary<string, JsonElement>)ValueIn(outcome)!)[key] = JsonSerializer.SerializeToElement("~"))));
                }
                else if (ValueIn(Sample()) is JsonObject baseline)
                {
                    paths.AddRange(KeyPaths(baseline, []).Select(keys => new MemberPath($"{at}.{string.Join('.', keys)}", held, outcome =>
                    {
                        var parent = (JsonNode)ValueIn(outcome)!;
                        foreach (var key in keys[..^1])
                        {
                            parent = parent[key]!;
                        }
                        parent[keys[^1]] = "~";
                    })));
                }
                paths.Add(new(at, held, outcome => StoreOf(type, name)!.SetValue(locate(outcome), Other(member.GetValue(locate(outcome)), member.PropertyType))));
            }
        }

        static IEnumerable<string[]> KeyPaths(JsonObject node, string[] above) =>
            node.SelectMany(pair => pair.Value is JsonObject inner ? KeyPaths(inner, [.. above, pair.Key]) : [[.. above, pair.Key]]);
    }

    // Another value of a member's type: a text, a number or a flag changed, a list or a map grown, a list of rows or lines short by one.
    private static object? Other(object? value, Type type) => value switch
    {
        null when type == typeof(string) => "~",
        null when type == typeof(JsonNode) => JsonValue.Create("~"),
        null => throw new InvalidOperationException($"the sample leaves a {type.Name} unset"),
        string text => text + "~",
        bool flag => !flag,
        int number => number + 1,
        string[] texts => texts.Append("~").ToArray(),
        List<int> numbers => numbers.Append(99).ToList(),
        List<string> texts => texts.Append("~").ToList(),
        IReadOnlyList<string> texts => texts.Append("~").ToList(),
        Dictionary<string, string> map => new Dictionary<string, string>(map, StringComparer.Ordinal) { ["~"] = "~" },
        Dictionary<string, Dictionary<string, int>> buckets => new Dictionary<string, Dictionary<string, int>>(buckets, StringComparer.Ordinal) { ["~"] = new() { ["~"] = 1 } },
        Dictionary<string, JsonElement> details => new Dictionary<string, JsonElement>(details, StringComparer.Ordinal) { ["~"] = JsonSerializer.SerializeToElement("~") },
        JsonObject node => new JsonObject { ["~"] = "~", ["was"] = node.DeepClone() },
        IEnumerable items when ItemOf(type) is { } item && Classed.ContainsKey(item) => ShortByOne(items, item),
        _ => throw new InvalidOperationException($"no other value of {type.Name} is made here"),
    };

    private static IList ShortByOne(IEnumerable items, Type item)
    {
        var list = (IList)Activator.CreateInstance(typeof(List<>).MakeGenericType(item))!;
        foreach (var element in items.Cast<object>().SkipLast(1))
        {
            list.Add(element);
        }
        return list;
    }
}

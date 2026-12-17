using System.Collections;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Const24.GhidraSharp.Mcp.Markup;

namespace Const24.GhidraSharp.Tests.Integration;

// The record every take of the sweep writes as it ends, so that two runs compare row for row and not by verdicts alone. It
// keeps raw fields, and the digest and every comparison read them through named rules, so a rule added later derives every
// digest again from the records already written.
public sealed partial class ReplaySweepIntegrationTests
{
    private const string RecordsSuffix = ".rows.tsv";
    private const string OwnRecord = "own";
    private const string P0Record = "p0";
    private const string RecordHeader = "record\trole\tsequence\tmarked\tbroken\tservers\tdigest\tfields";
    private const string CompareVariable = "GHIDRASHARP_REPLAY_SWEEP_COMPARE";
    private const string UnfinishedVariable = "GHIDRASHARP_REPLAY_SWEEP_UNFINISHED";

    private static readonly JsonSerializerOptions RecordJson = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    // What the record keeps of each type it stores, member by member: a judged member is in the digest, an outside one is
    // kept beside it, and a derived one is computed from the rest and not kept. OutsideKeys are the keys of a judged
    // dictionary kept outside the digest: a replay line's hashes of a journal and a report, which hold times.
    private sealed record Classing(string[] Judged, string[] Outside, string[] Derived)
    {
        public Dictionary<string, string[]> OutsideKeys { get; init; } = [];
    }

    private static readonly Dictionary<Type, Classing> Classed = new()
    {
        [typeof(Outcome)] = new(
            [
                nameof(Outcome.Sequence), nameof(Outcome.Calls), nameof(Outcome.OnLiveDry), nameof(Outcome.OnLiveWet), nameof(Outcome.OnLive),
                nameof(Outcome.Refused), nameof(Outcome.Wanting), nameof(Outcome.JournalWrites), nameof(Outcome.Live), nameof(Outcome.Replayed),
                nameof(Outcome.AfterSecond), nameof(Outcome.Dry), nameof(Outcome.Wet), nameof(Outcome.Second), nameof(Outcome.LiveAnnotations),
                nameof(Outcome.OnLiveAnnotations), nameof(Outcome.ReplayedAnnotations), nameof(Outcome.AfterSecondAnnotations),
                nameof(Outcome.Resolved), nameof(Outcome.Journal), nameof(Outcome.ErrorClass),
            ],
            [
                nameof(Outcome.Order), nameof(Outcome.Tier), nameof(Outcome.Times), nameof(Outcome.Error), nameof(Outcome.Role),
                nameof(Outcome.Servers), nameof(Outcome.Pair), nameof(Outcome.IndexOnPair),
            ],
            [nameof(Outcome.Spelled)]),
        [typeof(Report)] = new(
            [nameof(Report.Completed), nameof(Report.Buckets), nameof(Report.Rows), nameof(Report.Baseline)],
            [],
            [nameof(Report.Total), nameof(Report.FailedRows), nameof(Report.Clean), nameof(Report.Quiet), nameof(Report.RowsText)]),
        [typeof(ReplayRow)] = new(
            [
                nameof(ReplayRow.Kind), nameof(ReplayRow.Outcome), nameof(ReplayRow.Address), nameof(ReplayRow.Reason), nameof(ReplayRow.Line),
                nameof(ReplayRow.Slot), nameof(ReplayRow.Current), nameof(ReplayRow.Wanted), nameof(ReplayRow.Kept), nameof(ReplayRow.FunctionMissing),
                nameof(ReplayRow.Detail), nameof(ReplayRow.Timestamp), nameof(ReplayRow.ScriptSha256), nameof(ReplayRow.ScriptOutcome),
                nameof(ReplayRow.SourceKept), nameof(ReplayRow.Mentions),
            ],
            [],
            []),
        [typeof(MarkupEntry)] = new(
            [
                nameof(MarkupEntry.Version), nameof(MarkupEntry.Kind), nameof(MarkupEntry.Actor), nameof(MarkupEntry.Address), nameof(MarkupEntry.Old),
                nameof(MarkupEntry.New), nameof(MarkupEntry.ScriptSource), nameof(MarkupEntry.Details),
            ],
            [nameof(MarkupEntry.Timestamp), nameof(MarkupEntry.SourceRevision)],
            [nameof(MarkupEntry.IsEdit)])
        {
            OutsideKeys = new() { [nameof(MarkupEntry.Details)] = ["journalSha256", "reportSha256"] },
        },
    };

    // A rule normalizes text a run makes its own, in the fields it names and in no other: the record keeps the raw text.
    private sealed record Rule(string Name, Regex Fields, Regex Value, string Replacement);

    private const string ReportNames = "(OnLiveDry|OnLiveWet|Dry|Wet|Second)";
    private const string Instant = @"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})";

    private static readonly Rule[] Rules =
    [
        // The error's words name the bench's work folder, a crashed JVM's file, and the port and process of a server.
        new("work-folders", new("^Error$"), new(@"[A-Za-z]:[\\/][^\s'""]*"), "<path>"),
        new("ports", new("^Error$"), new(@"(?<=\bport )\d+|(?<=\b(localhost|127\.0\.0\.1):)\d+"), "<port>"),
        new("pids", new("^Error$"), new(@"(?<=\b[pt]id[= ]?)\d+", RegexOptions.IgnoreCase), "<pid>"),
        // When a script ran, on a replay's row; when each import a rebuilt store's baseline compares was made; and the
        // instant an import line says it was.
        new(
            "times",
            new($@"^({ReportNames}\.Rows\[\d+\]\.Timestamp|{ReportNames}\.Baseline\.(earlier|later)\.ts|Journal\[\d+\]\.Details\.imported_at)$"),
            new(Instant),
            "<ts>"),
    ];

    private static string RulingsFile => Path.Combine(RepoLayout.Root!, "tests", "GhidraSharp.Tests", "Integration", "ReplaySweepRulings.txt");

    // Every stored member of an outcome, judged and outside, by its name.
    private static JsonObject Raw(Outcome outcome) => (JsonObject)Raw(outcome, typeof(Outcome))!;

    private static JsonNode? Raw(object? value, Type type)
    {
        if (value is null)
        {
            return null;
        }
        if (Classed.TryGetValue(type, out var classing))
        {
            var raw = new JsonObject();
            foreach (var name in classing.Judged.Concat(classing.Outside))
            {
                var member = MemberOf(type, name);
                raw[name] = Raw(member.GetValue(value), member.PropertyType);
            }
            return raw;
        }
        return ItemOf(type) is { } item && Classed.ContainsKey(item)
            ? new JsonArray([.. ((IEnumerable)value).Cast<object>().Select(element => Raw(element, item))])
            : JsonSerializer.SerializeToNode(value, type, RecordJson);
    }

    // The outcome a record keeps, every stored member set from it, so what judges the record is what judged the take.
    private static Outcome OutcomeOf(JsonObject raw) => (Outcome)FromRaw(raw, typeof(Outcome))!;

    private static object? FromRaw(JsonNode? raw, Type type)
    {
        if (raw is null)
        {
            return null;
        }
        if (Classed.TryGetValue(type, out var classing))
        {
            var value = RuntimeHelpers.GetUninitializedObject(type);
            foreach (var name in classing.Judged.Concat(classing.Outside))
            {
                StoreOf(type, name)!.SetValue(value, FromRaw(raw[name], MemberOf(type, name).PropertyType));
            }
            return value;
        }
        if (ItemOf(type) is { } item && Classed.ContainsKey(item))
        {
            var list = (IList)Activator.CreateInstance(typeof(List<>).MakeGenericType(item))!;
            foreach (var element in raw.AsArray())
            {
                list.Add(FromRaw(element, item));
            }
            return list;
        }
        return type == typeof(JsonNode) ? raw.DeepClone() : raw.Deserialize(type, RecordJson);
    }

    private static PropertyInfo MemberOf(Type type, string name) =>
        type.GetProperty(name, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)
            ?? throw new InvalidOperationException($"{type.Name} has no member {name}");

    // Where a member's value is stored: the compiler's field behind an auto-property or a record's parameter.
    private static FieldInfo? StoreOf(Type type, string name) =>
        type.GetField($"<{name}>k__BackingField", BindingFlags.Instance | BindingFlags.NonPublic);

    private static Type? ItemOf(Type type) =>
        type == typeof(string) ? null
        : type.IsArray ? type.GetElementType()
        : new[] { type }.Concat(type.GetInterfaces())
            .FirstOrDefault(face => face.IsGenericType && face.GetGenericTypeDefinition() == typeof(IEnumerable<>))?.GetGenericArguments()[0];

    // The record with every rule applied to the fields it names.
    private static JsonObject Normalized(JsonObject raw)
    {
        var normalized = (JsonObject)raw.DeepClone();
        foreach (var (path, value) in StringLeaves(normalized, "").ToList())
        {
            var text = value.GetValue<string>();
            var ruled = Rules.Where(rule => rule.Fields.IsMatch(path)).Aggregate(text, (done, rule) => rule.Value.Replace(done, rule.Replacement));
            if (ruled != text)
            {
                value.ReplaceWith(ruled);
            }
        }
        return normalized;
    }

    // The judged members alone, all the way down.
    private static JsonNode? Cut(JsonNode? raw, Type type)
    {
        if (raw is null)
        {
            return null;
        }
        if (Classed.TryGetValue(type, out var classing))
        {
            var cut = new JsonObject();
            foreach (var name in classing.Judged)
            {
                var member = Cut(raw[name], MemberOf(type, name).PropertyType);
                if (member is JsonObject keyed && classing.OutsideKeys.TryGetValue(name, out var keys))
                {
                    foreach (var key in keys)
                    {
                        keyed.Remove(key);
                    }
                }
                cut[name] = member;
            }
            return cut;
        }
        return ItemOf(type) is { } item && Classed.ContainsKey(item)
            ? new JsonArray([.. raw.AsArray().Select(element => Cut(element, item))])
            : raw.DeepClone();
    }

    private static JsonObject Judged(JsonObject raw) => (JsonObject)Cut(Normalized(raw), typeof(Outcome))!;

    private static string Digest(JsonObject raw) => Hash(Canonical(Judged(raw)));

    private static string Hash(string text) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)))[..16];

    // JSON with every object's keys in ordinal order, written alike from a take and from a record read back.
    private static string Canonical(JsonNode? node)
    {
        using var buffer = new MemoryStream();
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
        {
            Write(writer, node);
        }
        return Encoding.UTF8.GetString(buffer.ToArray());

        static void Write(Utf8JsonWriter writer, JsonNode? node)
        {
            switch (node)
            {
                case null:
                    writer.WriteNullValue();
                    break;
                case JsonObject members:
                    writer.WriteStartObject();
                    foreach (var (key, member) in members.OrderBy(pair => pair.Key, StringComparer.Ordinal))
                    {
                        writer.WritePropertyName(key);
                        Write(writer, member);
                    }
                    writer.WriteEndObject();
                    break;
                case JsonArray items:
                    writer.WriteStartArray();
                    foreach (var item in items)
                    {
                        Write(writer, item);
                    }
                    writer.WriteEndArray();
                    break;
                case JsonValue text when text.GetValueKind() == JsonValueKind.String:
                    writer.WriteStringValue(text.GetValue<string>());
                    break;
                default:
                    // A number, true or false, whose JSON reads the same from a take and from a record.
                    writer.WriteRawValue(node.ToJsonString(), skipInputValidation: true);
                    break;
            }
        }
    }

    // Each text in the record with its member path: Wet.Rows[2].Detail, Journal[0].Details.imported_at.
    private static IEnumerable<(string Path, JsonValue Value)> StringLeaves(JsonNode? node, string path) => node switch
    {
        JsonObject members => members.SelectMany(pair => StringLeaves(pair.Value, path.Length == 0 ? pair.Key : $"{path}.{pair.Key}")),
        JsonArray items => items.SelectMany((item, i) => StringLeaves(item, $"{path}[{i}]")),
        JsonValue value when value.GetValueKind() == JsonValueKind.String => [(path, value)],
        _ => [],
    };

    // Each value in the record with its member path, an empty list or object and a null among them, as canonical JSON.
    private static IEnumerable<(string Path, string Value)> Leaves(JsonNode? node, string path) => node switch
    {
        JsonObject { Count: > 0 } members => members.SelectMany(pair => Leaves(pair.Value, path.Length == 0 ? pair.Key : $"{path}.{pair.Key}")),
        JsonArray { Count: > 0 } items => items.SelectMany((item, i) => Leaves(item, $"{path}[{i}]")),
        _ => [(path, Canonical(node))],
    };

    // A member path with its indexes taken off, which is what a ruling names: Wet.Rows[].Detail.
    private static string FieldOf(string path) => Regex.Replace(path, @"\[\d+\]", "[]");

    private static string OwnRecordLine(Outcome outcome, string digest, JsonObject raw) =>
        string.Join('\t', OwnRecord, outcome.Role, outcome.Sequence, Marked(outcome), string.Join(',', Judge(outcome, null).Broken), outcome.Servers, digest,
            raw.ToJsonString(RecordJson));

    // P0 by partner: the row judged with the sequence its last refused call pairs it with, from their own records alone.
    private static JsonObject P0Raw(JsonObject row, JsonObject partner)
    {
        var verdict = Judge(OutcomeOf(row), OutcomeOf(partner));
        return new JsonObject
        {
            ["Partner"] = partner[nameof(Outcome.Sequence)]!.DeepClone(),
            ["Broken"] = new JsonArray([.. verdict.Broken.Select(property => (JsonNode)property)]),
            ["FirstDifference"] = verdict.FirstDifference,
            ["Detail"] = verdict.Detail,
        };
    }

    private static string P0RecordLine(JsonObject row, JsonObject partner)
    {
        var (outcome, p0) = (OutcomeOf(row), P0Raw(row, partner));
        return string.Join('\t', P0Record, RowRole, outcome.Sequence, Marked(outcome), string.Join(',', p0["Broken"]!.AsArray().Select(property => (string)property!)),
            outcome.Servers, Hash(Canonical(p0)), p0.ToJsonString(RecordJson));
    }

    private sealed record Recorded(string Kind, string Role, string Sequence, string Marked, string Broken, string Servers, string Digest, JsonObject Fields);

    private static List<Recorded> ReadRecords(IEnumerable<string> lines) =>
    [
        .. lines.Where(line => line.Length > 0 && line != RecordHeader)
            .Select(line => line.Split('\t', 8))
            .Select(field => new Recorded(field[0], field[1], field[2], field[3], field[4], field[5], field[6], JsonNode.Parse(field[7])!.AsObject())),
    ];

    // A (row, field) pair ruled cold nondeterminism: that field may differ on that row and on no other.
    private sealed record Ruling(string Sequence, string Field, string Why);

    private static List<Ruling> ReadRulings(IEnumerable<string> lines) =>
    [
        .. lines.Where(line => line.Length > 0 && !line.StartsWith('#'))
            .Select(line => line.Split('\t', 3))
            .Select(field => new Ruling(field[0], field[1], field.Length > 2 ? field[2] : "")),
    ];

    private sealed record Comparison(List<string> Lines, int Rows, int Differing, int Ruled, int SetBreaks, int Leaks, int Impure)
    {
        public bool Agree => Differing == 0 && SetBreaks == 0 && Leaks == 0 && Impure == 0;

        public string Summary => FormattableString.Invariant(
            $"{Rows} rows in both, {Differing} differ, {Ruled} pairs ruled, {SetBreaks} set breaks, {Leaks} rule leaks, {Impure} P0 records not their own records' verdict");
    }

    // Two runs' records, the role=row ones alone: each run holds exactly one own record for each sequence of the other, a
    // sequence one run lacks laid to the row whose refused calls scheduled it where that row's refusals or error differ;
    // each row's judged fields after the rules, field by field, a ruled (row, field) pair excused; the P0 records
    // likewise, each the verdict of its two own records; and no rule matching outside the fields it names.
    private static Comparison Compare(IReadOnlyList<Recorded> left, IReadOnlyList<Recorded> right, IReadOnlyList<Ruling> rulings)
    {
        var lines = new List<string>();
        var (differing, ruledPairs, setBreaks, leaks, impure) = (0, 0, 0, 0, 0);
        var sides = new[] { ("left", left), ("right", right) }
            .Select(side => (Name: side.Item1, Rows: side.Item2.Where(record => record.Kind == OwnRecord && record.Role == RowRole).GroupBy(record => record.Sequence, StringComparer.Ordinal)
                .ToDictionary(group => group.Key, group => group.ToList(), StringComparer.Ordinal), P0: side.Item2.Where(record => record.Kind == P0Record)
                .GroupBy(record => record.Sequence, StringComparer.Ordinal).ToDictionary(group => group.Key, group => group.Last().Fields, StringComparer.Ordinal)))
            .ToArray();
        foreach (var (name, rows, _) in sides)
        {
            foreach (var (sequence, taken) in rows.Where(pair => pair.Value.Count > 1).OrderBy(pair => pair.Key, StringComparer.Ordinal))
            {
                lines.Add(FormattableString.Invariant($"set\t{sequence}\t{taken.Count} row records in {name}"));
                setBreaks++;
            }
        }
        for (var side = 0; side < 2; side++)
        {
            var (name, rows, _) = sides[side];
            var other = sides[1 - side].Rows;
            foreach (var sequence in rows.Keys.Where(sequence => !other.ContainsKey(sequence)).Order(StringComparer.Ordinal))
            {
                lines.Add($"set\t{sequence}\tonly in {name}\t{Attribution(sequence, rows, other, name)}");
                setBreaks++;
            }
        }
        var (leftRows, rightRows) = (sides[0].Rows, sides[1].Rows);
        var both = leftRows.Keys.Where(rightRows.ContainsKey).Order(StringComparer.Ordinal).ToList();
        foreach (var sequence in both)
        {
            var (l, r) = (leftRows[sequence][0].Fields, rightRows[sequence][0].Fields);
            var differences = Differences(Judged(l), Judged(r), "").ToList();
            var (lp0, rp0) = (sides[0].P0.GetValueOrDefault(sequence), sides[1].P0.GetValueOrDefault(sequence));
            differences.AddRange(Differences(lp0, rp0, "P0"));
            var unruled = 0;
            foreach (var (path, lv, rv) in differences)
            {
                var ruling = rulings.FirstOrDefault(ruling => ruling.Sequence == sequence && ruling.Field == FieldOf(path));
                lines.Add(ruling is null ? $"differs\t{sequence}\t{FieldOf(path)}\t{path}\t{lv}\t{rv}" : $"ruled\t{sequence}\t{FieldOf(path)}\t{path}\t{lv}\t{rv}\t{ruling.Why}");
                ruledPairs += ruling is null ? 0 : 1;
                unruled += ruling is null ? 1 : 0;
            }
            if (unruled > 0)
            {
                differing++;
                lines.Add($"error\t{sequence}\t{Normalized(l)["Error"]?.ToString() ?? ""}\t{Normalized(r)["Error"]?.ToString() ?? ""}");
            }
        }
        foreach (var (name, rows, p0) in sides)
        {
            foreach (var (sequence, record) in p0.OrderBy(pair => pair.Key, StringComparer.Ordinal))
            {
                var partner = record["Partner"]?.ToString();
                if (!rows.TryGetValue(sequence, out var row) || partner is null || !rows.TryGetValue(partner, out var paired)
                    || Canonical(P0Raw(row[0].Fields, paired[0].Fields)) != Canonical(record))
                {
                    lines.Add($"impure\t{name}\t{sequence}\tthe P0 record is not the verdict of the own records of '{sequence}' and '{partner}'");
                    impure++;
                }
            }
            foreach (var (sequence, taken) in rows.OrderBy(pair => pair.Key, StringComparer.Ordinal))
            {
                foreach (var (rule, path) in Leaks(taken[0].Fields))
                {
                    lines.Add($"leak\t{name}\t{rule}\t{sequence}\t{path}");
                    leaks++;
                }
            }
        }
        var comparison = new Comparison(lines, both.Count, differing, ruledPairs, setBreaks, leaks, impure);
        lines.Add("summary\t" + comparison.Summary);
        return comparison;
    }

    private static IEnumerable<(string Path, string Left, string Right)> Differences(JsonNode? left, JsonNode? right, string path)
    {
        var (l, r) = (Leaves(left, path).ToDictionary(), Leaves(right, path).ToDictionary());
        return l.Keys.Union(r.Keys).Order(StringComparer.Ordinal)
            .Where(key => l.GetValueOrDefault(key) != r.GetValueOrDefault(key))
            .Select(key => (key, l.GetValueOrDefault(key, "absent"), r.GetValueOrDefault(key, "absent")));
    }

    // Why a run lacks a sequence the other holds: it is a partner of a row whose refused calls or error differ there.
    private static string Attribution(string sequence, Dictionary<string, List<Recorded>> holder, Dictionary<string, List<Recorded>> lacker, string holderName)
    {
        foreach (var (row, taken) in holder.OrderBy(pair => pair.Key, StringComparer.Ordinal))
        {
            var outcome = OutcomeOf(taken[0].Fields);
            if (!RefusalPairs(outcome).Any(pair => pair.Through == sequence || pair.Before == sequence) || row == sequence)
            {
                continue;
            }
            if (!lacker.TryGetValue(row, out var there))
            {
                return $"a partner of '{row}', which only {holderName} holds";
            }
            var lacking = OutcomeOf(there[0].Fields);
            if (!lacking.Refused.SequenceEqual(outcome.Refused) || lacking.ErrorClass != outcome.ErrorClass)
            {
                return $"a partner of '{row}', whose refused calls or error differ: {holderName} {Marked(outcome)} {outcome.ErrorClass}, "
                    + $"the other {Marked(lacking)} {lacking.ErrorClass}";
            }
        }
        return "no row's refused calls or error differ";
    }

    // Each rule whose value matches a field the comparison reads that the rule does not name: the record's judged fields and
    // its error's words.
    private static IEnumerable<(string Rule, string Path)> Leaks(JsonObject raw) =>
        StringLeaves(Cut(raw, typeof(Outcome)), "")
            .Concat(raw["Error"] is JsonValue error ? new[] { (Path: "Error", Value: error) } : [])
            .SelectMany(leaf => Rules
                .Where(rule => !rule.Fields.IsMatch(leaf.Path) && rule.Value.IsMatch(leaf.Value.GetValue<string>()))
                .Select(rule => (rule.Name, leaf.Path)));

    // A run's records cut to the digest's fields after the rules, sorted by sequence: two runs that agree write the same bytes.
    private static IEnumerable<string> CutLines(IReadOnlyList<Recorded> records) =>
        records.Where(record => record.Kind == OwnRecord && record.Role == RowRole).Select(record => $"{OwnRecord}\t{record.Sequence}\t{Canonical(Judged(record.Fields))}")
            .Concat(records.Where(record => record.Kind == P0Record).Select(record => $"{P0Record}\t{record.Sequence}\t{Canonical(record.Fields)}"))
            .Order(StringComparer.Ordinal);

    // What a stopped run left, from its log and its records: each row scheduled with no own row record, and each row whose
    // P0 awaits, with a partner and no P0 record. A twin's or a canary's record finishes no row.
    private static List<string> Unfinished(IEnumerable<string> log, IEnumerable<string> records)
    {
        var recorded = ReadRecords(records);
        var rows = recorded.Where(record => record.Kind == OwnRecord && record.Role == RowRole)
            .GroupBy(record => record.Sequence, StringComparer.Ordinal).ToDictionary(group => group.Key, group => group.First().Fields, StringComparer.Ordinal);
        var judged = recorded.Where(record => record.Kind == P0Record).Select(record => record.Sequence).ToHashSet(StringComparer.Ordinal);
        return
        [
            .. log.Select(line => line.Split('\t')).Where(field => field is ["scheduled", _, _]).Select(field => field[1]).Distinct(StringComparer.Ordinal)
                .Where(sequence => !rows.TryGetValue(sequence, out var row) || (PartnerOf(OutcomeOf(row)) is not null && !judged.Contains(sequence))),
        ];
    }

    // Two runs' records compared as a release check compares a cold and a kept whole run, under the rules and
    // ReplaySweepRulings.txt: GHIDRASHARP_REPLAY_SWEEP_COMPARE names the cold run's record file and the kept run's, the
    // path separator between them. Where the kept run's retakes stand beside it (A_row_of_a_kept_run_is_taken_again_on_demand),
    // each differing row is ruled from them. The comparison goes to <first>.compare.tsv, and each file's records cut to the
    // digest's fields to <file>.cut.tsv.
    [Fact]
    public async Task Two_runs_records_agree_under_the_rules()
    {
        Prerequisite.OptIn(CompareVariable, "The comparison of two runs' records");
        var files = Environment.GetEnvironmentVariable(CompareVariable)!.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries);
        Assert.True(files.Length == 2, $"{CompareVariable} names two record files, '{Path.PathSeparator}' between them");
        var (left, right) = (ReadRecords(await File.ReadAllLinesAsync(files[0], Ct)), ReadRecords(await File.ReadAllLinesAsync(files[1], Ct)));
        var rulings = ReadRulings(await File.ReadAllLinesAsync(RulingsFile, Ct));
        var comparison = Compare(left, right, rulings);
        var lines = comparison.Lines.ToList();
        var blocking = comparison.Differing;
        var retakesFile = (files[1].EndsWith(RecordsSuffix, StringComparison.Ordinal) ? files[1][..^RecordsSuffix.Length] : files[1]) + RetakesSuffix;
        if (File.Exists(retakesFile))
        {
            var retakes = ReadRecords(await File.ReadAllLinesAsync(retakesFile, Ct));
            var (colds, kepts) = (RowRecords(left), RowRecords(right));
            var unreproduced = 0;
            blocking = 0;
            foreach (var sequence in comparison.Lines.Where(line => line.StartsWith("differs\t", StringComparison.Ordinal)).Select(line => line.Split('\t')[1]).Distinct(StringComparer.Ordinal))
            {
                var p0 = comparison.Lines.Any(line => line.StartsWith($"differs\t{sequence}\tP0", StringComparison.Ordinal));
                var ruled = RulingOf(sequence, colds[sequence], kepts[sequence], retakes, rulings, p0, out var blocks);
                lines.Add(ruled ?? $"ruling\t{sequence}\tunruled\tno retake of it stands beside the kept run");
                blocking += ruled is null || blocks ? 1 : 0;
                unreproduced += ruled?.Contains("\tunreproduced\t", StringComparison.Ordinal) == true ? 1 : 0;
            }
            if (unreproduced > 5)
            {
                lines.Add($"ruling\t\tblocking\t{unreproduced} rows unreproduced, more than 5");
                blocking++;
            }
        }
        await File.WriteAllLinesAsync(files[0] + ".cut.tsv", CutLines(left), Ct);
        await File.WriteAllLinesAsync(files[1] + ".cut.tsv", CutLines(right), Ct);
        await File.WriteAllLinesAsync(files[0] + ".compare.tsv", [$"# {files[0]} against {files[1]}", .. lines], Ct);
        Assert.True(
            blocking == 0 && comparison is { SetBreaks: 0, Leaks: 0, Impure: 0 },
            $"{comparison.Summary}, {blocking} rows block, each in {files[0]}.compare.tsv");
    }

    private static Dictionary<string, Recorded> RowRecords(IReadOnlyList<Recorded> records) =>
        records.Where(record => record is { Kind: OwnRecord, Role: RowRole }).GroupBy(record => record.Sequence, StringComparer.Ordinal)
            .ToDictionary(group => group.Key, group => group.First(), StringComparer.Ordinal);

    // The list that finishes a stopped run, for GHIDRASHARP_REPLAY_SWEEP_LIST to take at the same commit and seed:
    // GHIDRASHARP_REPLAY_SWEEP_UNFINISHED names the stopped run's TSV, and the list goes to <tsv>.unfinished.txt.
    [Fact]
    public async Task A_stopped_run_leaves_the_list_that_finishes_it()
    {
        Prerequisite.OptIn(UnfinishedVariable, "The list that finishes a stopped run");
        var tsv = Environment.GetEnvironmentVariable(UnfinishedVariable)!;
        var unfinished = Unfinished(await File.ReadAllLinesAsync(tsv + ".log", Ct), await File.ReadAllLinesAsync(tsv + RecordsSuffix, Ct));
        await File.WriteAllLinesAsync(tsv + ".unfinished.txt", unfinished, Ct);
    }

    private const string RetakeVariable = "GHIDRASHARP_REPLAY_SWEEP_RETAKE";
    private const string RetakesSuffix = ".retakes" + RecordsSuffix;

    // A take's error as a row records it: its class, and its words with those of the failure inside it.
    private static Outcome Errored(Take take, int order, Exception e)
    {
        var outcome = Outcome.Of(take.Sequence, order, take.Tier);
        outcome.Error = $"{e.GetType().Name}: {e.Message}" + (e.InnerException is { } inner ? $" <- {inner.GetType().Name}: {inner.Message}" : "");
        outcome.ErrorClass = e.GetType().FullName;
        return outcome;
    }

    // A row of a kept run taken again for a comparison's ruling, as a release check asks: GHIDRASHARP_REPLAY_SWEEP_RETAKE
    // names the run's TSV and the row, the path separator between them. First its history, every take its pair served
    // since the pair started with the row last, replayed in order on a fresh pair (role history); then the row alone three
    // times cold and three times kept, each kept take on a fresh pair (role retake). The records go to <tsv>.retakes.rows.tsv.
    [Fact]
    public async Task A_row_of_a_kept_run_is_taken_again_on_demand()
    {
        Prerequisite.OptIn(RetakeVariable, "A row of a kept run taken again");
        var named = Environment.GetEnvironmentVariable(RetakeVariable)!.Split(Path.PathSeparator, 2);
        Assert.True(named.Length == 2, $"{RetakeVariable} names a run's TSV and a row, '{Path.PathSeparator}' between them");
        var (tsv, sequence) = (named[0], named[1]);
        var taken = ReadRecords(await File.ReadAllLinesAsync(tsv + RecordsSuffix, Ct)).Where(record => record.Kind == OwnRecord).Select(record => OutcomeOf(record.Fields)).ToList();
        var row = Assert.Single(taken, outcome => outcome.Role == RowRole && outcome.Sequence == sequence);
        Assert.True(row.Servers == KeptServers, $"'{sequence}' was taken {row.Servers}, and only a kept row has a pair's history");
        var history = taken.Where(outcome => outcome.Servers == KeptServers && outcome.Pair == row.Pair && outcome.IndexOnPair <= row.IndexOnPair)
            .OrderBy(outcome => outcome.IndexOnPair).Select(outcome => outcome.Sequence).ToList();
        var retakes = tsv + RetakesSuffix;
        await File.WriteAllLinesAsync(retakes, [RecordHeader], Ct);

        await using (var pair = await KeptPair.StartAsync(KeptHeapMb))
        {
            foreach (var earlier in history)
            {
                await AppendAsync(new Take(earlier, HistoryRole, "history"), pair.Next());
            }
        }
        for (var cold = 0; cold < 3; cold++)
        {
            await AppendAsync(new Take(sequence, RetakeRole, "retake"), new ColdHalves());
        }
        for (var kept = 0; kept < 3; kept++)
        {
            await using var pair = await KeptPair.StartAsync(KeptHeapMb);
            await AppendAsync(new Take(sequence, RetakeRole, "retake"), pair.Next());
        }

        async Task AppendAsync(Take take, Halves halves)
        {
            Outcome outcome;
            try
            {
                outcome = await TakeAndReplayAsync(take.Sequence, 0, take.Tier, halves);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                outcome = Errored(take, 0, e);
            }
            outcome.Role = take.Role;
            outcome.Servers = halves.Servers;
            outcome.Pair = halves.Pair;
            outcome.IndexOnPair = halves.IndexOnPair;
            var raw = Raw(outcome);
            await File.AppendAllLinesAsync(retakes, [OwnRecordLine(outcome, Digest(raw), raw)], Ct);
        }
    }

    // A differing row's ruling from its retakes (D232), field by field: cold noise where the field flips between the row's
    // cold takes, which a ruling names for that field alone; else blocking where some kept take, the history replay
    // included, holds it otherwise than cold; else unreproduced. The row blocks where a field does, and where it is
    // unreproduced and its difference touches Marked, the broken list, misread or P0, which goes to the owner. Which
    // record the retakes match is said apart.
    private static string? RulingOf(string sequence, Recorded cold, Recorded kept, IReadOnlyList<Recorded> retakes, IReadOnlyList<Ruling> rulings, bool p0, out bool blocks)
    {
        blocks = false;
        var own = retakes.Where(record => record.Kind == OwnRecord && record.Sequence == sequence).ToList();
        var history = own.LastOrDefault(record => record.Role == HistoryRole);
        var colds = own.Where(record => record is { Role: RetakeRole, Servers: ColdServers }).Select(record => record.Fields).ToList();
        var kepts = own.Where(record => record is { Role: RetakeRole, Servers: KeptServers }).Select(record => record.Fields).Concat(history is null ? [] : [history.Fields]).ToList();
        if (colds.Count == 0 && kepts.Count == 0)
        {
            return null;
        }
        Dictionary<string, string> ValuesOf(JsonObject raw) => Leaves(Judged(raw), "").ToDictionary(StringComparer.Ordinal);
        var coldValues = ValuesOf(cold.Fields);
        var (coldTakes, keptTakes) = (colds.Select(ValuesOf).ToList(), kepts.Select(ValuesOf).ToList());
        var fields = Unruled(sequence, cold.Fields, kept.Fields, rulings)
            .Select(path =>
            {
                var at = coldValues.GetValueOrDefault(path);
                var ruling = coldTakes.Any(take => take.GetValueOrDefault(path) != at) ? "cold-noise"
                    : keptTakes.Any(take => take.GetValueOrDefault(path) != at) ? "blocking"
                    : "unreproduced";
                return (Path: path, Ruling: ruling);
            })
            .ToList();
        var row = fields.Any(field => field.Ruling == "blocking") ? "blocking"
            : fields.Count > 0 && fields.All(field => field.Ruling == "cold-noise") ? "cold-noise"
            : "unreproduced";
        bool Same(JsonObject a, JsonObject b) => Unruled(sequence, a, b, rulings).Count == 0;
        var all = colds.Concat(kepts).ToList();
        var matches = all.All(take => Same(cold.Fields, take)) ? "cold" : all.All(take => Same(kept.Fields, take)) ? "kept" : "neither";
        var (c, k) = (OutcomeOf(cold.Fields), OutcomeOf(kept.Fields));
        var verdict = p0 || Marked(c) != Marked(k) || !Judge(c, null).Broken.SequenceEqual(Judge(k, null).Broken) || ModelMisreads(c) != ModelMisreads(k);
        blocks = row == "blocking" || (row == "unreproduced" && verdict);
        return string.Join('\t', "ruling", sequence, row, $"matches {matches}",
            $"history {(history is null ? "none" : Same(cold.Fields, history.Fields) ? "agrees with cold" : "differs from cold")}",
            $"cold takes {colds.Count + 1}, kept takes {kepts.Count + 1}",
            string.Join(", ", fields.Select(field => $"{FieldOf(field.Path)} {field.Ruling}").Distinct(StringComparer.Ordinal)),
            verdict ? "touches the verdict: to the owner" : "");
    }
}

using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using Const24.GhidraSharp.Mcp;
using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Tests.Correctness;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// Journal lines as a released server wrote them for calls this version took, which is what a store holds that a release
/// marked up and this version then went on with; each form is that release's MarkupJournal at its commit. And the image
/// and calls of the field journals such releases wrote, which the replay sweep's named rows take.
/// </summary>
internal static class OlderJournals
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public const string V070 = "0.7.0";
    public const string Rc1 = "rc.1";
    public const string Rc2 = "rc.2";

    public static readonly string[] Writers = [V070, Rc1, Rc2];

    // The commit each candidate was built from, which its lines name last. A line of 0.7.0 names none.
    private static readonly Dictionary<string, string> Revisions = new(StringComparer.Ordinal)
    {
        [Rc1] = "7cca90c455a0a69c724b8f4f9eb0420e31a766a7",
        [Rc2] = "9d99ba9f3f0148c6014dbd514e0f21d5cf52a134",
    };

    private const string SetTypeKind = "set_type";
    private static readonly string[] FormatOneKinds = ["rename", "comment", "bookmark", SetTypeKind];
    private static readonly string[] CandidateKinds = [.. FormatOneKinds, "define_function"];
    private static readonly JsonSerializerOptions Relaxed = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    /// <summary>
    /// The edit lines of a program's journal from line <paramref name="from"/> of its file on, written again as
    /// <paramref name="writer"/> wrote them: a candidate's in place, without the <c>length</c> it never wrote; 0.7.0's in
    /// its format 1, in the file of its layout, where this version reads them among its own by their time. A line of
    /// <paramref name="spellings"/>, by its index in the file, takes the address as the call spelled it: 0.7.0 kept that
    /// spelling, a candidate wrote it in AddressForm's form. Gives each line as this version wrote it.
    /// </summary>
    public static List<JsonObject> Rewrite(MarkupJournalFiles files, int from, string writer, IReadOnlyDictionary<int, string>? spellings = null)
    {
        var lines = File.ReadAllLines(files.Flat, Encoding.UTF8);
        var kept = new List<string>();
        var formatOne = new List<string>();
        var taken = new List<JsonObject>();
        for (var i = 0; i < lines.Length; i++)
        {
            var line = JsonNode.Parse(lines[i])?.AsObject();
            var kind = (string?)line?["kind"];
            if (i < from || line is null || (string?)line["actor"] != "agent" || !CandidateKinds.Contains(kind))
            {
                kept.Add(lines[i]);
                continue;
            }
            taken.Add((JsonObject)line.DeepClone());
            var spelled = spellings?.GetValueOrDefault(i);
            if (writer == V070)
            {
                // A kind 0.7.0 had no line for is a call that release did not have, which the writer tier never takes.
                Assert.Contains(kind, FormatOneKinds);
                formatOne.Add(FormatOne(line, files.Sha, spelled));
            }
            else
            {
                line.Remove("length");
                line["source_revision"] = Revisions[writer];
                if (spelled is not null)
                {
                    line["address"] = AddressForm.Normalize(spelled);
                }
                kept.Add(line.ToJsonString(Relaxed));
            }
        }
        File.WriteAllText(files.Flat, string.Concat(kept.Select(line => line + "\n")), Utf8NoBom);
        if (formatOne.Count > 0)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(files.FannedOut)!);
            // Format 1 opened every file with a byte order mark.
            File.WriteAllText(files.FannedOut, string.Concat(formatOne.Select(line => line + "\n")), new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
        }
        return taken;
    }

    // 0.7.0's line: the record it serialized with the default encoder, its address as the call spelled it, and for a type
    // the name of the data that started at the address before, or none where the address was inside data.
    private static string FormatOne(JsonObject line, string sha, string? spelled)
    {
        var kind = (string)line["kind"]!;
        var address = (string)line["address"]!;
        var old = (string?)line["old"];
        return new JsonObject
        {
            ["ts"] = (string?)line["ts"],
            ["sha256"] = sha,
            ["actor"] = "agent",
            ["tool"] = kind,
            ["action"] = kind,
            ["address"] = spelled ?? ("0x" + address),
            ["old"] = kind == SetTypeKind ? FormatOneOld(old, address) : old,
            ["new"] = (string?)line["new"],
        }.ToJsonString();
    }

    /// <summary>
    /// What 0.7.0 wrote as a type line's <c>old</c>, from what this version wrote: the data that started at the address,
    /// named alone; <c>undefined</c> where the bytes there were undefined; none where the address was inside data that
    /// started before it. Nothing of what the clear took elsewhere.
    /// </summary>
    public static string? FormatOneOld(string? old, string address)
    {
        var parts = Parts(old).ToList();
        return parts.FirstOrDefault(part => part.At is null).Name
            ?? (parts.Any(part => part.At < Offset(address)) ? null : "undefined");
    }

    /// <summary>A set_type line of the journal as this version wrote it, and where it is older, as the release wrote it.</summary>
    /// <param name="Address">Its place, in the journal's spelling.</param>
    /// <param name="Type">The type as the call named it.</param>
    /// <param name="Old">What this version wrote the clear took.</param>
    /// <param name="Length">The bytes the data took, as this version wrote it.</param>
    /// <param name="Writer">The release that wrote the line, or null for this version.</param>
    public sealed record TypeLine(string Address, string Type, string? Old, int Length, string? Writer);

    public static TypeLine TypeLineOf(JsonObject line, string? writer) => new(
        (string)line["address"]!, (string)line["new"]!, (string?)line["old"], (int?)line["length"] ?? 0, writer);

    /// <summary>
    /// The places a replay may leave holding the type the journal's earlier line laid there in place of what live left: the
    /// limit the docs name for a journal with a line in an older form. Each is a place whose data such a line took without
    /// naming it, any for 0.7.0 and any past the eighth named for a candidate, that no later line laid again or took in a
    /// way its line says; each maps to that earlier line's data as data_at gives it.
    /// </summary>
    public static Dictionary<string, string> Limit(IReadOnlyList<TypeLine> lines, IReadOnlyList<string> places)
    {
        var limit = new Dictionary<string, string>(StringComparer.Ordinal);
        for (var i = 0; i < lines.Count; i++)
        {
            var line = lines[i];
            if (line.Writer is null)
            {
                continue;
            }
            foreach (var at in Taken(line).Except(Named(line)))
            {
                var place = places.FirstOrDefault(place => Offset(place) == at);
                if (place is null || lines.Skip(i + 1).Any(later => Offset(later.Address) == at || Said(later).Contains(at)))
                {
                    continue;
                }
                if (lines.Take(i).LastOrDefault(earlier => Offset(earlier.Address) == at) is { } laid)
                {
                    limit[place] = laid.Type == "undefined" ? $"{place}: undefined of 1" : $"{place}: {laid.Type} of {laid.Length}";
                }
            }
        }
        return limit;

        // What a line says its clear took, as the release wrote it: 0.7.0 nothing, a candidate the places its old names.
        static IEnumerable<ulong> Said(TypeLine line) => line.Writer is null ? Taken(line) : Named(line);
    }

    // Each place other than its own that the line's clear took, by what this version wrote: the places its old names and
    // the bytes its data took.
    private static IEnumerable<ulong> Taken(TypeLine line)
    {
        var at = Offset(line.Address);
        return Parts(line.Old).Where(part => part.At is not null).Select(part => part.At!.Value)
            .Concat(Enumerable.Range(1, Math.Max(line.Length - 1, 0)).Select(step => at + (ulong)step))
            .Where(place => place != at)
            .Distinct();
    }

    // The places other than its own the line names as the release wrote it: 0.7.0 none, a candidate the first eight.
    private static IEnumerable<ulong> Named(TypeLine line) =>
        line.Writer == V070 ? [] : Parts(line.Old).Where(part => part.At is not null).Select(part => part.At!.Value);

    private static IEnumerable<(string Name, ulong? At)> Parts(string? old)
    {
        if (string.IsNullOrEmpty(old))
        {
            yield break;
        }
        var more = old.LastIndexOf(" and ", StringComparison.Ordinal);
        var named = more >= 0 && old.EndsWith(" more", StringComparison.Ordinal) ? old[..more] : old;
        foreach (var part in named.Split(", ", StringSplitOptions.RemoveEmptyEntries))
        {
            var at = part.LastIndexOf(" at ", StringComparison.Ordinal);
            yield return at < 0 ? (part, null) : (part[..at], Offset(part[(at + 4)..]));
        }
    }

    private static ulong Offset(string address)
    {
        var digits = address[(address.LastIndexOf(':') + 1)..];
        digits = digits.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? digits[2..] : digits;
        return ulong.Parse(digits, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
    }

    /// <summary>The image the field journals were taken on: SH-2, 0x200 bytes at 0x2000, a return at the entry, a function at 0x2070, and words from 0x20a0 on.</summary>
    public static PlacedBench FieldBench()
    {
        var image = new byte[0x200];
        BinaryPrimitives.WriteUInt16BigEndian(image.AsSpan(0x00), 0x000B);
        BinaryPrimitives.WriteUInt16BigEndian(image.AsSpan(0x02), 0x0009);
        // mov #1,r0; rts; nop
        BinaryPrimitives.WriteUInt16BigEndian(image.AsSpan(0x70), 0xE001);
        BinaryPrimitives.WriteUInt16BigEndian(image.AsSpan(0x72), 0x000B);
        BinaryPrimitives.WriteUInt16BigEndian(image.AsSpan(0x74), 0x0009);
        for (int at = 0xA0, i = 0; at < 0x200; at += 2, i++)
        {
            BinaryPrimitives.WriteUInt16BigEndian(image.AsSpan(at), (ushort)(0x1000 + i));
        }
        return new PlacedBench(image, Sh2Image.Language, Sh2Image.Base);
    }

    /// <summary>The places the field journals type, read after their calls.</summary>
    public static readonly string[] FieldPlaces =
    [
        "0x20a0", "0x20a2", "0x20a4", "0x20c0", "0x20c2", "0x20c4", "0x20d0", "0x20d4", "0x20e0", "0x20e2",
        "0x2100", "0x2101", "0x2104", "0x2108", "0x2109", "0x2110", "0x2114", "0x2070",
    ];

    /// <summary>
    /// The calls of the field journals, which 0.7.0 had: a place typed narrower, an int taken by an array at the place
    /// before it and the array typed narrower, a short laid inside an int, ten chars an array then takes, past the eight
    /// names a line gives, then a short at its start; and a name, comments and a bookmark.
    /// </summary>
    public static async Task OlderTypesAsync(PlacedBench bench)
    {
        string[][] types =
        [
            ["0x20a0", "int"], ["0x20a4", "short"], ["0x20a0", "short"],
            ["0x20c4", "int"], ["0x20c0", "int[2]"], ["0x20c0", "short"],
            ["0x20d4", "short"], ["0x20d0", "int[2]"], ["0x20d0", "int"],
            ["0x20e0", "int"], ["0x20e2", "short"],
            .. Enumerable.Range(0, 10).Select(i => new[] { $"0x{0x2100 + i:x}", "char" }),
            ["0x2100", "char[16]"], ["0x2100", "short"],
        ];
        foreach (var type in types)
        {
            await SetTypeAsync(bench, type[0], type[1]);
        }
        // The field run's renames of 0x20a0 were refused, data having no symbol, and wrote nothing; they are left out.
        await AnnotationTools.Rename(bench.Sessions, bench.Journal, bench.ProgramId, "0x2000", "start", Ct);
        await AnnotationTools.Comment(bench.Sessions, bench.Journal, bench.ProgramId, "0x20a4", "first", "Eol", Ct);
        await AnnotationTools.Comment(bench.Sessions, bench.Journal, bench.ProgramId, "0x2000", "entry plate", "Plate", Ct);
        await AnnotationTools.Bookmark(bench.Sessions, bench.Journal, bench.ProgramId, "0x20b0", "look here", "probe", Ct);
    }

    /// <summary>The calls rc.2 added to a field journal: a function and its name, a clear of an item the journal typed, and of one it typed and then retyped wider.</summary>
    public static async Task OlderClearsAsync(PlacedBench bench)
    {
        await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, "0x2070", ct: Ct);
        await AnnotationTools.Rename(bench.Sessions, bench.Journal, bench.ProgramId, "0x2070", "one", Ct);
        await SetTypeAsync(bench, "0x2110", "int");
        await AnnotationTools.ClearData(bench.Sessions, bench.Journal, bench.ProgramId, "0x2110", ct: Ct);
        await SetTypeAsync(bench, "0x2114", "short");
        await SetTypeAsync(bench, "0x2114", "int");
        await AnnotationTools.ClearData(bench.Sessions, bench.Journal, bench.ProgramId, "0x2114", ct: Ct);
    }

    private static Task<string> SetTypeAsync(PlacedBench bench, string address, string type) =>
        AnnotationTools.SetType(bench.Sessions, bench.Journal, bench.ProgramId, address, type, Ct);
}

/// <summary>A program's journal files: the flat one this version writes, and the one of the layout 0.7.0 wrote.</summary>
internal sealed record MarkupJournalFiles(string Flat, string FannedOut, string Sha)
{
    public static MarkupJournalFiles Of(PlacedBench bench)
    {
        var flat = bench.Journal.PathFor(bench.Sha);
        return new(flat, Path.Combine(Path.GetDirectoryName(flat)!, bench.Sha[..2], bench.Sha + ".jsonl"), bench.Sha);
    }
}

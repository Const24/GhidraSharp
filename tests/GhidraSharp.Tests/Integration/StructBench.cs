using System.Buffers.Binary;
using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Tests.Correctness;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// The SH-2 bench that struct definitions and their replay are taken on, the calls made on it through the tools, and the
/// sequences of calls whose journals replay whole: shared by the struct tests and the replay sweep.
/// </summary>
internal static class StructBench
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public const string TableAt = "0x20a0";
    public const string NextToTable = "0x20a8";
    public const string PastTable = "0x20b0";

    public static readonly StructFieldEntry[] ThreeShorts = [new(0, "short", "a"), new(2, "short", "b"), new(4, "short", "c")];
    public static readonly StructFieldEntry[] AnIntAndAShort = [new(0, "int", "id"), new(4, "short", "c")];

    // The SH-2 image with a reader of the second record's middle word, and sixteen records of three words at 0x20a0, on the
    // servers the options name, a real engine started for each session manager unless given.
    public static PlacedBench Bench(Func<GhidraServerOptions>? options = null)
    {
        var image = Sh2Image.Build();
        // The table's address is built from immediates: one read from a pool in writable memory is no constant to the decompiler.
        foreach (var (at, word) in new[] { (0x70, 0xE121), (0x72, 0x4118), (0x74, 0x71A0), (0x76, 0x8514), (0x78, 0x000B), (0x7A, 0x0009) })
        {
            // mov #0x21,r1; shll8 r1; add #-0x60,r1; mov.w @(8,r1),r0; rts; nop
            BinaryPrimitives.WriteUInt16BigEndian(image.AsSpan(at), (ushort)word);
        }
        for (var record = 0; record < 16; record++)
        {
            BinaryPrimitives.WriteUInt16BigEndian(image.AsSpan(0xA0 + (6 * record)), (ushort)record);
            BinaryPrimitives.WriteUInt16BigEndian(image.AsSpan(0xA2 + (6 * record)), (ushort)(0x100 + record));
            BinaryPrimitives.WriteUInt16BigEndian(image.AsSpan(0xA4 + (6 * record)), (ushort)(0x200 + record));
        }
        return new PlacedBench(image, Sh2Image.Language, Sh2Image.Base, options);
    }

    public static Task<object> DefineAsync(
        PlacedBench bench, string? name = null, StructFieldEntry[]? fields = null, int size = 0, string? cSource = null, bool replace = false) =>
        AnnotationTools.DefineStruct(bench.Sessions, bench.Journal, bench.ProgramId, name, fields, size, cSource, replace, Ct);

    public static Task<string> SetTypeAsync(PlacedBench bench, string address, string type) =>
        AnnotationTools.SetType(bench.Sessions, bench.Journal, bench.ProgramId, address, type, Ct);

    public static (object? Defined, object? Refusal) Said(object reply) => (ToolReply.Field(reply, "defined"), ToolReply.Field(reply, "refusal"));

    public static Task<List<(int Offset, string Type, string Name)>> MembersAsync(PlacedBench bench, string type) =>
        bench.WithClientAsync(async client =>
            (await client.GetDataTypeAsync(type, Ct)).Members.Select(member => (member.Offset, member.DataType, member.FieldName)).ToList());

    public static Dictionary<string, int> Bucket(object report, string bucket) =>
        new((IDictionary<string, int>)ToolReply.Field(report, bucket)!);

    /// <summary>The sequences of the replay theory, by name: each call taken live, and the types the sequence leaves.</summary>
    public static readonly string[] Sequences =
        ["held", "pointer", "comment", "grown", "shrunk", "unjournaled", "retyped", "named", "completed", "completed_over_data"];

    // The calls of a sequence, each taken live, and the types it leaves. Each round that ordered type lines by the types
    // they name met a sequence like one of these that it could not replay.
    public static async Task<string[]> TakeLiveAsync(PlacedBench bench, string sequence)
    {
        static async Task AcceptedAsync(Task<object> call) => Assert.Equal((true, null), Said(await call));
        switch (sequence)
        {
            case "held":
                await AcceptedAsync(DefineAsync(bench, "Inner", [new(0, "int", "x")]));
                await AcceptedAsync(DefineAsync(bench, "Outer", [new(0, "Inner", "inner"), new(8, "int", "y")]));
                await SetTypeAsync(bench, TableAt, "Outer");
                await AcceptedAsync(DefineAsync(bench, "Inner", [new(0, "short", "lo"), new(2, "short", "hi")], replace: true));
                return ["Inner", "Outer"];
            case "pointer":
            case "comment":
                await AcceptedAsync(DefineAsync(bench, "Inner", [new(0, "int", "x"), new(4, "int", "y")]));
                await AcceptedAsync(DefineAsync(bench, "Outer", [new(0, "Inner", "inner"), new(8, "int", "n")]));
                await SetTypeAsync(bench, TableAt, "Outer");
                // The same length, and Outer unpacked, so the alignment C gives Inner reaches no holder.
                await AcceptedAsync(DefineAsync(
                    bench,
                    cSource: sequence == "pointer"
                        ? "struct Inner { int x; struct Outer *o; };"
                        : "struct Inner { int x; unsigned int y; }; /* held by Outer */",
                    replace: true));
                return ["Inner", "Outer"];
            case "grown":
                await AcceptedAsync(DefineAsync(bench, "Rec", [new(0, "int", "a"), new(4, "int", "b")]));
                await SetTypeAsync(bench, TableAt, "Rec");
                await SetTypeAsync(bench, NextToTable, "int");
                await AcceptedAsync(DefineAsync(bench, "Rec", [new(0, "int", "a"), new(4, "int", "b"), new(8, "int", "c")], replace: true));
                return ["Rec"];
            case "retyped":
                await AcceptedAsync(DefineAsync(bench, "Rec", [new(0, "int", "a"), new(4, "int", "b")]));
                await SetTypeAsync(bench, PastTable, "int");
                await SetTypeAsync(bench, TableAt, "Rec");
                await SetTypeAsync(bench, NextToTable, "int");
                await AcceptedAsync(DefineAsync(bench, "Rec", [new(0, "int", "a"), new(4, "int", "b"), new(8, "int", "c")], replace: true));
                await SetTypeAsync(bench, PastTable, "Rec");
                return ["Rec"];
            case "named":
                await AcceptedAsync(DefineAsync(bench, "A", [new(0, "int", "a"), new(4, "int", "b")]));
                await AcceptedAsync(DefineAsync(bench, "B", [new(0, "A *", "p")]));
                await SetTypeAsync(bench, TableAt, "A");
                await SetTypeAsync(bench, NextToTable, "int");
                await AcceptedAsync(DefineAsync(bench, "A", [new(0, "int", "a"), new(4, "int", "b"), new(8, "int", "c")], replace: true));
                return ["A", "B"];
            case "completed":
                await AcceptedAsync(DefineAsync(bench, cSource: "struct H8 { struct Gone *g; int n; };"));
                await SetTypeAsync(bench, TableAt, "H8");
                await AcceptedAsync(DefineAsync(bench, cSource: "struct Gone { int a; short b; };"));
                await SetTypeAsync(bench, NextToTable, "Gone");
                return ["Gone", "H8"];
            case "completed_over_data":
                await AcceptedAsync(DefineAsync(bench, cSource: "typedef struct Opaque Handle;"));
                await SetTypeAsync(bench, TableAt, "Handle");
                await AcceptedAsync(DefineAsync(bench, cSource: "struct Opaque { int a; short b; };", replace: true));
                return ["Opaque"];
            case "shrunk":
                await AcceptedAsync(DefineAsync(bench, "Rec", [new(0, "int", "a"), new(4, "int", "b"), new(8, "int", "c")]));
                await AcceptedAsync(DefineAsync(bench, "Rec", [new(0, "int", "a"), new(4, "int", "b")], replace: true));
                await SetTypeAsync(bench, TableAt, "Rec");
                await SetTypeAsync(bench, NextToTable, "int");
                return ["Rec"];
            default:
                // Made with no line, as a script makes a type, so the set_type line naming it comes before any type line.
                await bench.WithClientAsync(client => client.DefineStructAsync("Rec6", [.. ThreeShorts.Select(f => new StructField(f.Offset, f.Type, f.Name))], ct: Ct));
                await SetTypeAsync(bench, TableAt, "Rec6");
                await AcceptedAsync(DefineAsync(bench, "Rec6", AnIntAndAShort, replace: true));
                return ["Rec6"];
        }
    }
}

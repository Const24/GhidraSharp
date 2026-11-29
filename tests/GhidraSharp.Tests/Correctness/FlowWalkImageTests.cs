using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Tests.Integration;

namespace Const24.GhidraSharp.Tests.Correctness;

/// <summary>
/// What the server's walks over flow and undefined bytes answer, on images whose every word is written here: exact
/// counts and addresses, and controls that must count nothing.
/// </summary>
[Trait("Category", "Integration")]
[Trait("Tier", "Correctness")]
[Collection("Ghidra servers")]
public sealed class FlowWalkImageTests
{
    private const string Sh4 = "SuperH4:BE:32:default";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // Zero fill reached by a computed call was credited to SH-2A like the floating-point word beside it (D-A1-1).
    [Fact]
    public async Task Fill_a_flow_reaches_is_counted_apart_and_credited_to_no_variant()
    {
        var image = FlowImage.Of(
            0x200,
            (0x00, [0xD003, 0x400B, 0x0009, 0xD003, 0x400B, 0x0009, 0x000B, 0x0009]),  // mov.l pool,r0; jsr @r0; nop, twice; rts; nop
            (0x10, [0x0000, 0x2100, 0x0000, 0x2180]),                                  // pool: zero fill, then the word below
            (0x180, [0xF120, 0x000B, 0x0009]));                                        // fadd fr2,fr1; rts; nop
        await using var bench = await Bench.OpenAsync(image);

        var survey = await GraphTools.SurveyProgram(bench.Sessions, bench.ProgramId, ct: Ct);

        Assert.Equal(2, ToolReply.Field(survey, "undecodable_flow_targets"));
        var undecodable = ToolReply.Field(survey, "undecodable")!;
        Assert.Equal(["00002100", "00002180"], (IEnumerable<string>)ToolReply.Field(undecodable, "samples")!);
        Assert.Equal(1, ToolReply.Field(undecodable, "constant_fill"));
        Assert.Equal(
            new Dictionary<string, int> { [Sh2Image.Sh2A] = 1 },
            (Dictionary<string, int>)ToolReply.Field(undecodable, "decoded_by_variants")!);
        // SuperH has no context register, so no setting of one is a witness.
        Assert.Null(ToolReply.Field(undecodable, "decoded_under_context"));
    }

    // A Thumb word under an ARM import read as an instruction the language lacks: the language has it, in the other mode.
    [Fact]
    public async Task A_place_the_program_language_decodes_in_another_mode_names_the_context_field_beside_the_variants()
    {
        byte[] image =
        [
            0x03, 0x20,     // movs r0,#3    ARM reads these four bytes as one ldrbmi, and flows on
            0x70, 0x47,     // bx lr
            0x70, 0x47,     // bx lr         ARM decodes these four bytes to nothing
            0x70, 0x47,     // bx lr
        ];
        await using var bench = await Bench.OpenAsync(image, "ARM:LE:32:v7", "0x1000");

        var gaps = await bench.WithClientAsync(c => c.GetFlowGapsAsync(ct: Ct));

        Assert.Equal(["00001004"], gaps.UndecodableFlowSamples);
        Assert.Equal(["TMode=1 1"], gaps.DecodedUnderContext.Select(c => $"{c.Field}={c.Value} {c.FlowTargets}"));
        Assert.Equal(
            ["ARM:LE:32:Cortex 1", "ARM:LE:32:v8-m 1", "ARM:LE:32:v8T 1"],
            gaps.DecodedByVariants.Select(v => $"{v.LanguageId} {v.FlowTargets}"));
    }

    // Only the variants of one Ghidra processor were tried, and SuperH4 is another processor than SuperH.
    [Fact]
    public async Task A_language_the_caller_names_is_tried_whatever_its_processor_and_has_a_row_even_at_zero()
    {
        var image = FlowImage.Of(
            0x10,
            (0x00, [0xE001, 0x0038, 0x000B, 0x0009]));  // mov #1,r0; ldtlb, which SH-4 has and SH-2A does not; rts; nop
        await using var bench = await Bench.OpenAsync(image, baseAddress: "0x12000");

        var alone = await GraphTools.SurveyProgram(bench.Sessions, bench.ProgramId, ct: Ct);
        var named = await GraphTools.SurveyProgram(bench.Sessions, bench.ProgramId, [Sh4, "6502:LE:16:default"], Ct);

        Assert.Equal(1, ToolReply.Field(alone, "undecodable_flow_targets"));
        Assert.Null(ToolReply.Field(ToolReply.Field(alone, "undecodable")!, "decoded_by_variants"));
        // 6502's space has 16 bits and holds no 00012002: left at zero, with no error.
        Assert.Equal(
            new Dictionary<string, int> { [Sh4] = 1, ["6502:LE:16:default"] = 0 },
            (Dictionary<string, int>)ToolReply.Field(ToolReply.Field(named, "undecodable")!, "decoded_by_variants")!);

        var refused = await Assert.ThrowsAsync<GhidraException>(
            () => GraphTools.SurveyProgram(bench.Sessions, bench.ProgramId, ["SuperH:BE:32:SH-9"], Ct));
        Assert.Contains("no language SuperH:BE:32:SH-9", refused.Message, StringComparison.Ordinal);
    }

    // A flow into the middle of an instruction decoded to nothing and was counted nowhere.
    [Fact]
    public async Task A_flow_that_lands_inside_an_instruction_is_counted_with_its_place_and_its_site_listed()
    {
        var image = FlowImage.Of(
            0x10,
            (0x00, [0xD002, 0x400B, 0x0009, 0x000B, 0x0009, 0x0009]),  // mov.l pool,r0; jsr @r0; nop; rts; nop; nop
            (0x0C, [0x0000, 0x2007]));                                  // pool: the second byte of the rts
        await using var bench = await Bench.OpenAsync(image);

        var whole = await bench.WithClientAsync(c => c.GetFlowGapsAsync(ct: Ct));
        var function = await bench.WithClientAsync(c => c.GetFlowGapsAsync([Sh2Image.Entry], Ct));
        var sites = await bench.WithClientAsync(c => c.ListFlowGapSitesAsync(ct: Ct));

        Assert.Equal((1, 0, 0), (whole.FlowsIntoInstructions, whole.UndecodableFlowTargets, whole.MisalignedInstructions));
        Assert.Equal(["00002007"], whole.FlowsIntoInstructionSamples);
        Assert.Equal((1, "00002007"), (function.FlowsIntoInstructions, function.FlowsIntoInstructionSamples.Single()));
        // The call's target is known and no function starts inside the rts, so the one instruction has both rows.
        Assert.Equal(
            ["call_into_no_function 00002002 in 00002000 to 00002007", "flow_into_instruction 00002002 in 00002000 to 00002007"],
            sites.Sites.Select(site => $"{site.Kind} {site.Address} in {site.FunctionEntry} to {site.Target}").Order(StringComparer.Ordinal));
    }

    // SuperH declares an alignment of 1, so a call to an odd address was decoded there and nothing said so.
    [Fact]
    public async Task Instructions_decoded_off_the_alignment_the_rest_keep_are_counted_whatever_the_language_declares()
    {
        var image = FlowImage.Of(
            0x210,
            (0x00, [0xD003, 0x400B, 0x0009, 0x0009, 0x0009, 0x0009, 0x000B, 0x0009]),  // mov.l pool,r0; jsr @r0; nop x4; rts; nop
            (0x10, [0x0000, 0x2201]));                                                  // pool: an odd address
        byte[] odd = [0xE0, 0x01, 0x00, 0x0B, 0x00, 0x09];                              // mov #1,r0; rts; nop, read from 0x2201
        odd.CopyTo(image, 0x201);
        await using var bench = await Bench.OpenAsync(image);

        var survey = await GraphTools.SurveyProgram(bench.Sessions, bench.ProgramId, ct: Ct);
        var odds = await bench.WithClientAsync(c => c.GetFlowGapsAsync(["00002201"], Ct));
        var evens = await bench.WithClientAsync(c => c.GetFlowGapsAsync([Sh2Image.Entry], Ct));

        Assert.Equal(3, ToolReply.Field(survey, "misaligned_instructions"));
        var misaligned = ToolReply.Field(survey, "misaligned")!;
        Assert.Equal(2, ToolReply.Field(misaligned, "alignment"));
        Assert.Equal(["00002201", "00002203", "00002205"], (IEnumerable<string>)ToolReply.Field(misaligned, "samples")!);
        Assert.Equal((3, 0), (odds.MisalignedInstructions, evens.MisalignedInstructions));
    }

    [Fact]
    public async Task An_image_whose_every_flow_lands_on_an_instruction_start_counts_none_of_them()
    {
        await using var bench = await Bench.OpenAsync(Sh2Image.Build());

        var gaps = await bench.WithClientAsync(c => c.GetFlowGapsAsync(ct: Ct));

        Assert.Equal(
            (0, 0, 0, 0, 2),
            (gaps.FlowsIntoInstructions, gaps.MisalignedInstructions, gaps.UndecodableFillTargets, gaps.CallsIntoNoFunction, gaps.InstructionAlignment));
        Assert.Empty((await bench.WithClientAsync(c => c.ListFlowGapSitesAsync(ct: Ct))).Sites);
    }

    // call_graph answered "no call is recorded out of this function" beside a call on record, and no count held it (D-A1-2).
    [Fact]
    public async Task A_call_into_code_no_function_holds_is_counted_named_and_listed_until_its_target_is_a_function()
    {
        const string Caller = "00002010";
        const string Callee = "00002040";
        var image = FlowImage.Of(
            0x50,
            (0x00, [0x000B, 0x0009]),                                  // rts; nop
            (0x10, [0x4F22, 0xB015, 0x0009, 0x4F26, 0x000B, 0x0009]),  // sts.l pr,@-r15; bsr Callee; nop; lds.l @r15+,pr; rts; nop
            (0x40, [0xE003, 0x000B, 0x0009]));                         // mov #3,r0; rts; nop
        await using var bench = await Bench.OpenAsync(image, writable: true);
        await bench.DefineAsync(Caller);

        var gaps = await bench.WithClientAsync(c => c.GetFlowGapsAsync([Caller], Ct));
        Assert.Equal((1, 0), (gaps.CallsIntoNoFunction, gaps.UnresolvedCallSites));
        Assert.Equal(["00002012"], gaps.CallsIntoNoFunctionSamples);

        var walk = await GraphTools.CallGraph(bench.Sessions, bench.ProgramId, Caller, "down", ct: Ct);
        Assert.Equal(0, ToolReply.Field(walk, "total"));
        Assert.Equal(1, ToolReply.Field(walk, "calls_into_no_function"));
        var notice = (string)ToolReply.Field(walk, "notice")!;
        Assert.DoesNotContain("no call is recorded", notice, StringComparison.Ordinal);
        Assert.Contains("the first from 00002012", notice, StringComparison.Ordinal);
        var summary = await CodeTools.Function(bench.Sessions, bench.ProgramId, Caller, ct: Ct);
        Assert.Equal(1, ToolReply.Field(summary, "calls_into_no_function"));
        Assert.Equal(["00002012"], (IEnumerable<string>)ToolReply.Field(summary, "calls_into_no_function_samples")!);
        var site = Assert.Single((await bench.WithClientAsync(c => c.ListFlowGapSitesAsync(["call_into_no_function"], ct: Ct))).Sites);
        Assert.Equal(("00002012", Caller, Callee), (site.Address, site.FunctionEntry, site.Target));

        await bench.DefineAsync(Callee);

        var after = await bench.WithClientAsync(c => c.GetFlowGapsAsync([Caller], Ct));
        Assert.Equal(0, after.CallsIntoNoFunction);
        var edges = await GraphTools.CallGraph(bench.Sessions, bench.ProgramId, Caller, "down", ct: Ct);
        var edge = Assert.Single((IEnumerable<object>)ToolReply.Field(edges, "items")!);
        Assert.Equal(Callee, ToolReply.Field(edge, "to_entry"));
        Assert.Equal(0, ToolReply.Field(edges, "calls_into_no_function"));
    }

    private sealed class Bench : IAsyncDisposable
    {
        private readonly string _work = Directory.CreateTempSubdirectory("ghs_flow_").FullName;

        private Bench()
        {
            Journal = new MarkupJournal(Path.Combine(_work, "markup"));
            Sessions = new SessionManager(
                2,
                ToolBench.RealEngine(),
                new PersistStore(Path.Combine(_work, "store")),
                new DirectoryProgramResolver(Path.GetTempPath()),
                Journal);
        }

        public static async Task<Bench> OpenAsync(
            byte[] image, string language = Sh2Image.Language, string baseAddress = Sh2Image.Base, bool writable = false)
        {
            var bench = new Bench();
            var path = Path.Combine(bench._work, "image.bin");
            await File.WriteAllBytesAsync(path, image, Ct);
            var opened = await ProgramTools.OpenProgram(bench.Sessions, bench.Journal, path, writable, language, baseAddress, baseAddress, ct: Ct);
            bench.ProgramId = (string)ToolReply.Field(opened, "program_id")!;
            return bench;
        }

        public SessionManager Sessions { get; }

        public MarkupJournal Journal { get; }

        public string ProgramId { get; private set; } = "";

        public async Task<T> WithClientAsync<T>(Func<GhidraClient, Task<T>> read)
        {
            using var lease = await Sessions.LeaseAsync(ProgramId, Ct);
            return await read(lease.Session.Client);
        }

        public Task<object> DefineAsync(string address) =>
            AnnotationTools.DefineFunction(Sessions, Journal, ProgramId, address, null, Ct);

        public async ValueTask DisposeAsync()
        {
            await Sessions.DisposeAsync();
            Journal.Dispose();
            try
            {
                Directory.Delete(_work, recursive: true);
            }
            catch (IOException)
            {
                // A JVM on its way out can hold a lock file for a moment, and a temp folder can wait.
            }
        }
    }
}

/// <summary>A big-endian image of 16-bit words, each run written at its offset and the rest left zero.</summary>
internal static class FlowImage
{
    public static byte[] Of(int size, params (int At, ushort[] Words)[] runs)
    {
        var image = new byte[size];
        foreach (var (at, words) in runs)
        {
            for (var i = 0; i < words.Length; i++)
            {
                image[at + (2 * i)] = (byte)(words[i] >> 8);
                image[at + (2 * i) + 1] = (byte)words[i];
            }
        }
        return image;
    }
}

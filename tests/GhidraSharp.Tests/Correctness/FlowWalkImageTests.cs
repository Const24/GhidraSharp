using Const24.GhidraSharp.Mcp;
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
public sealed class FlowWalkImageTests : IEngineGated
{
    private const string Sh4 = "SuperH4:BE:32:default";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // Zero fill reached by a computed call was credited to SH-2A like the floating-point word beside it (D199).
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
        Assert.Equal(1, gaps.ContextTriedTargets);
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

    // Each place was decoded again under every setting of the context register, with no bound: 20,000 places took
    // the count from half a second to nearly six (D199).
    [Fact]
    public async Task Context_settings_are_tried_at_the_lowest_places_up_to_a_bound_and_the_reply_says_at_how_many()
    {
        const int Places = 1100;
        var image = new byte[(8 * Places) + 4];
        for (var i = 0; i < Places; i++)
        {
            // bne to the i-th word past the bx lr, so every branch has one offset; the word is bx lr twice in Thumb,
            // and nothing in ARM.
            byte[] branch = [0x4B, 0x04, 0x00, 0x1A];  // the offset is Places - 1, 0x44B
            branch.CopyTo(image, 4 * i);
            byte[] thumb = [0x70, 0x47, 0x70, 0x47];
            thumb.CopyTo(image, (4 * Places) + 4 + (4 * i));
        }
        byte[] back = [0x1E, 0xFF, 0x2F, 0xE1];  // bx lr
        back.CopyTo(image, 4 * Places);
        await using var bench = await Bench.OpenAsync(image, "ARM:LE:32:v7", "0x1000");

        var gaps = await bench.WithClientAsync(c => c.GetFlowGapsAsync(ct: Ct));
        var survey = await GraphTools.SurveyProgram(bench.Sessions, bench.ProgramId, ct: Ct);

        Assert.Equal((Places, 0, 1024), (gaps.UndecodableFlowTargets, gaps.UndecodableFillTargets, gaps.ContextTriedTargets));
        Assert.Equal(["TMode=1 1024"], gaps.DecodedUnderContext.Select(c => $"{c.Field}={c.Value} {c.FlowTargets}"));
        var undecodable = ToolReply.Field(survey, "undecodable")!;
        Assert.Equal(1024, ToolReply.Field(undecodable, "context_tried_targets"));
        Assert.Contains("context_tried_targets says", (string)ToolReply.Field(undecodable, "note")!, StringComparison.Ordinal);
    }

    // A call into the middle of a function was said to go to code no function holds, and one holds it (D200).
    [Fact]
    public async Task A_call_into_the_middle_of_a_function_names_the_function_whose_body_holds_its_target()
    {
        var image = FlowImage.Of(
            0x60,
            (0x00, [0x4F22, 0xB01E, 0x0009, 0xB023, 0x0009, 0x4F26, 0x000B, 0x0009]),  // sts.l pr,@-r15; bsr 0x2042; nop; bsr 0x2050; nop; lds.l @r15+,pr; rts; nop
            (0x40, [0xE001, 0xE002, 0x000B, 0x0009]),                                  // mov #1,r0; mov #2,r0, which the first bsr calls; rts; nop
            (0x50, [0x000B, 0x0009]));                                                 // rts; nop, in no function
        await using var bench = await Bench.OpenAsync(image, writable: true, entry: "0x2040");
        await bench.DefineAsync("0x2000");

        var sites = await bench.WithClientAsync(c => c.ListFlowGapSitesAsync(["call_into_no_function"], ct: Ct));
        var listed = await GraphTools.FlowGapSites(bench.Sessions, bench.ProgramId, ["call_into_no_function"], ct: Ct);

        Assert.Equal(
            ["00002002 to 00002042 in 00002040 FUN_00002040", "00002006 to 00002050 in  "],
            sites.Sites.Select(site => $"{site.Address} to {site.Target} in {site.TargetFunctionEntry} {site.TargetFunctionName}"));
        Assert.Equal(
            ["FUN_00002040 00002040", " "],
            ((IEnumerable<object>)ToolReply.Field(listed, "sites")!).Select(site =>
                $"{ToolReply.Field(site, "target_function")} {ToolReply.Field(site, "target_function_entry")}"));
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

        // A census of the listing leaves the three out of its counts, the one mov among them, and says how many it left.
        var census = await bench.WithClientAsync(c => c.GetInstructionCensusAsync(ct: Ct));
        Assert.Equal((8L, 3L), (census.Instructions, census.MisalignedInstructions));
        Assert.DoesNotContain(census.Mnemonics, row => row.Mnemonic == "mov");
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

    // call_graph answered "no call is recorded out of this function" beside a call on record, and no count held it (D200).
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
        // The summary's size counts the body's addresses: the six two-byte instructions written there, one run of them.
        var listed = Assert.Single(await bench.WithClientAsync(c => c.ListFunctionsAsync(ct: Ct)), f => f.EntryPoint == Caller);
        var run = Assert.Single(listed.Body);
        Assert.Equal(("00002010", "0000201b"), (run.Start, run.End));
        Assert.Equal(12UL, ToolReply.Field(summary, "size"));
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

    // Instructions the listing holds and no function does were counted nowhere. The lowest ten runs of a real library were
    // padding, with the routines above them in no sample (D266).
    [Fact]
    public async Task Code_no_function_holds_is_counted_by_run_and_the_samples_are_the_starts_of_the_ten_longest()
    {
        var image = FlowImage.Of(
            0x200,
            (0x000, [0x000B, 0x0009]),                          // rts; nop: the entry's function
            (0x100, [0xE001, 0x000B, 0x0009]),                  // mov #1,r0; rts; nop, parted from the next run
            (0x106, [0xE102, 0xA003, 0x0009]),                  // by a function alone: mov #2,r1; bra 0x2112; nop
            (0x10C, [0xE003, 0x000B, 0x0009]),                  // that run, between the two ranges of the function's body
            (0x112, [0x000B, 0x0009]),                          // rts; nop: the second range
            (0x120, [0x9001, 0x000B, 0x0009, 0x7001]),          // mov.w @(0x2126),r0; rts; nop, and the word it reads, 7001:
            (0x128, [0xE004, 0xE104, 0xE204, 0x000B, 0x0009]),  // the word alone parts it from this run of five
            (0x140, [0x000B, 0x0009]),                          // eight more, each with undefined bytes on both sides
            (0x150, [0x000B, 0x0009]),
            (0x160, [0x000B, 0x0009]),
            (0x170, [0xE008, 0xE108, 0xE208, 0xE308, 0x000B, 0x0009]),
            (0x180, [0x000B, 0x0009]),
            (0x190, [0xE00A, 0xE10A, 0x000B, 0x0009]),
            (0x1A0, [0xE00B, 0xE10B, 0xE20B, 0xE30B, 0xE40B, 0x000B, 0x0009]),
            (0x1B0, [0xE00C, 0xE10C, 0xE20C, 0xE30C, 0x000B, 0x0009]));
        string[] runs =
        [
            "00002100", "0000210c", "00002120", "00002128", "00002140", "00002150", "00002160", "00002170", "00002180", "00002190",
            "000021a0", "000021b0",
        ];
        // Seven instructions, two runs of six, five, four, three runs of three, and two of the four runs of two.
        string[] longest =
        [
            "000021a0", "00002170", "000021b0", "00002128", "00002190", "00002100", "0000210c", "00002120", "00002140", "00002150",
        ];
        await using var bench = await Bench.OpenAsync(
            image, seeds: "00002106\tfunction\n" + string.Concat(runs.Select(run => $"{run}\tcode\n")));
        // The fixture's premises: two functions, one of them in two ranges, and a word of defined data between two runs.
        Assert.Equal(["00002000: 00002000-00002003", "00002106: 00002106-0000210b 00002112-00002115"], await BodiesAsync(bench));
        Assert.Equal((true, 2), await bench.WithClientAsync(async c => await c.GetDataAtAsync("00002126", Ct) is { } word ? (word.Defined, word.Length) : default));

        var gaps = await bench.WithClientAsync(c => c.GetFlowGapsAsync(ct: Ct));
        var survey = await GraphTools.SurveyProgram(bench.Sessions, bench.ProgramId, ct: Ct);

        Assert.Equal((45, 12), (gaps.InstructionsOutsideFunctions, gaps.RunsOutsideFunctions));
        Assert.Equal(longest, gaps.RunsOutsideFunctionsSamples!);
        // The same count taken the long way round: every instruction of the listing, less those of the two functions.
        var census = await bench.WithClientAsync(c => c.GetInstructionCensusAsync(ct: Ct));
        Assert.Equal(census.Instructions - 7, (long)gaps.InstructionsOutsideFunctions!);
        Assert.Equal(45, ToolReply.Field(survey, "instructions_outside_functions"));
        var outside = ToolReply.Field(survey, "code_outside_functions")!;
        Assert.Equal(12, ToolReply.Field(outside, "runs"));
        Assert.Equal(longest, (IEnumerable<string>)ToolReply.Field(outside, "samples")!);
    }

    // Most of the runs of a real library were padding the listing holds as code, which the survey's note names (D266). The seed
    // stands for whatever decoded it there.
    [Fact]
    public async Task Decoded_padding_between_two_functions_is_counted_as_a_run()
    {
        byte[] image =
        [
            0x31, 0xC0, 0xC3,           // xor eax,eax; ret: the entry's function
            0xCC, 0xCC, 0xCC,           // int3, three times: the padding, decoded at its first alone, as int3 goes on to nothing
            0x31, 0xC0, 0x40, 0xC3,     // xor eax,eax; inc eax; ret: the function after it
        ];
        await using var bench = await Bench.OpenAsync(
            image, "x86:LE:32:default", "0x1000", seeds: "00001006\tfunction\n00001003\tcode\n");

        // The fixture's premise: the two functions stand on both sides of the padding, and neither holds it.
        Assert.Equal(["00001000: 00001000-00001002", "00001006: 00001006-00001009"], await BodiesAsync(bench));
        Assert.Equal((1, 1, "00001003"), await OutsideFunctionsAsync(bench));
    }

    // The other runs of that library a function's own flow went to. Here it is a jump through a register whose value is in a
    // pool: analysis follows it and decodes what it goes to, and the function keeps the body it had.
    [Fact]
    public async Task Code_a_function_jumps_to_that_its_body_leaves_out_is_counted_as_a_run()
    {
        var image = FlowImage.Of(
            0x120,
            (0x000, [0xE105, 0x2118, 0x8902, 0xE001, 0x000B, 0x0009]),  // mov #5,r1; tst r1,r1; bt 0x200c; mov #1,r0; rts; nop
            (0x00C, [0xD001, 0x402B, 0x0009]),                          // mov.l @(0x2014),r0; jmp @r0; nop
            (0x014, [0x0000, 0x2100]),                                  // the pool word
            (0x100, [0xE203, 0x322C, 0x000B, 0x0009]));                 // mov #3,r2; add r2,r2; rts; nop
        await using var bench = await Bench.OpenAsync(image);

        // The fixture's premises: the jump is known to go there, and the one function's body ends before the pool.
        var flow = Assert.Single(await bench.WithClientAsync(c => c.GetReferencesFromAsync("0000200e", Ct)));
        Assert.Equal(("00002100", "COMPUTED_JUMP"), (flow.ToAddress, flow.ReferenceType));
        Assert.Equal(["00002000: 00002000-00002011"], await BodiesAsync(bench));
        Assert.Equal((4, 1, "00002100"), await OutsideFunctionsAsync(bench));
    }

    private static async Task<List<string>> BodiesAsync(Bench bench) =>
        [.. (await bench.WithClientAsync(c => c.ListFunctionsAsync(ct: Ct))).Select(f =>
            $"{f.EntryPoint}: {string.Join(' ', f.Body.Select(range => $"{range.Start}-{range.End}"))}")];

    // What the survey says of code no function holds: the instructions, the runs, and where the runs start.
    private static async Task<(int? Instructions, int? Runs, string Samples)> OutsideFunctionsAsync(Bench bench)
    {
        var survey = await GraphTools.SurveyProgram(bench.Sessions, bench.ProgramId, ct: Ct);
        var outside = ToolReply.Field(survey, "code_outside_functions")!;
        return (
            (int?)ToolReply.Field(survey, "instructions_outside_functions"),
            (int?)ToolReply.Field(outside, "runs"),
            string.Join(' ', (IEnumerable<string>)ToolReply.Field(outside, "samples")!));
    }

    // What the survey's note says of a run: listing reads it, the tools that go by functions leave it out, and
    // define_function makes it one they hold (D266).
    [Fact]
    public async Task Code_no_function_holds_is_in_the_listing_and_in_no_fingerprint_and_no_decompile_all()
    {
        const string Run = "00002040";
        var image = FlowImage.Of(
            0x50,
            (0x00, [0xE001, 0x000B, 0x0009]),   // mov #1,r0; rts; nop: the entry's function
            (0x40, [0xE05A, 0x000B, 0x0009]));  // mov #0x5a,r0; rts; nop, in no function
        await using var bench = await Bench.OpenAsync(image, writable: true, seeds: $"{Run}\tcode\n");

        async Task<(string Listed, string Fingerprinted, string Decompiled)> HeldAsync()
        {
            var functions = await NavigationTools.ListFunctions(bench.Sessions, bench.ProgramId, ct: Ct);
            var fingerprints = await GraphTools.FunctionFingerprints(bench.Sessions, bench.Options, bench.ProgramId, ct: Ct);
            var all = await CodeTools.DecompileAll(bench.Sessions, bench.Options, bench.ProgramId, Ct);
            Assert.Equal(0, ToolReply.Field(all, "failed"));
            var code = await File.ReadAllLinesAsync((string)ToolReply.Field(all, "path")!, Ct);
            static string Entries(object page) => string.Join(' ', ToolReply.Rows(page).Select(row => ToolReply.Field(row, "entry")));
            return (
                Entries(functions),
                Entries(fingerprints),
                string.Join(' ', code.Where(line => line.StartsWith("// -- fn @", StringComparison.Ordinal)).Select(line => line[10..18])));
        }

        var listing = await CodeTools.Listing(bench.Sessions, bench.ProgramId, Run, count: 3, ct: Ct);
        var before = await HeldAsync();
        await bench.DefineAsync(Run);
        var after = await HeldAsync();

        Assert.Equal(
            ["00002040 mov", "00002042 rts", "00002044 _nop"],
            ToolReply.Rows(listing).Select(row => $"{ToolReply.Field(row, "Address")} {ToolReply.Field(row, "Mnemonic")}"));
        Assert.Equal(("00002000", "00002000", "00002000"), before);
        Assert.Equal(("00002000 00002040", "00002000 00002040", "00002000 00002040"), after);
    }

    // Three handlers a table would reach sat undefined in an executable block, and nothing pointed at them (D201).
    private static byte[] ImageWithUndefinedCode() => FlowImage.Of(
        0x600,
        (0x000, [0xD0DF, 0x000B, 0x0009]),          // mov.l @(0x2380),r0; rts; nop: the one function, whose pool word is data
        (0x040, [.. Enumerable.Repeat((ushort)0xE0E0, 16)]),  // fill that decodes: mov #-32,r0, sixteen times
        (0x060, [0x000B, 0x0009]),                  // rts; nop: two instructions, below the floor
        (0x300, [0xE001, 0x000B, 0x0009]),          // mov #1,r0; rts; nop
        (0x320, [0xE002, 0x000B, 0x0009]),          // mov #2,r0; rts; nop
        (0x340, [0xE003, 0x402B, 0x0009]),          // mov #3,r0; jmp @r0; nop
        (0x360, [0x000B, 0x0009]),                  // rts; nop: below the floor
        (0x380, [0xE004, 0x000B, 0x0009]),          // the pool word the function reads, and so defined data
        (0x3A0, [0xE005, 0xE006, 0xE007, 0xFFFF]),  // three instructions and a word that decodes to nothing
        (0x400, [0xE008, 0x000B, 0x0009]),          // a handler in the block with no execute permission
        (0x500, [0xE009, 0x000B, 0x0009]));         // mov #9,r0; rts; nop, in a second executable block

    private static readonly MemoryPlanEntry[] ThreeBlocks =
    [
        new("code", "0x2000", "0x400", "rx"),
        new("tables", "0x2400", "0x100", "r"),
        new("more", "0x2500", "0x100", "rx"),
    ];

    private static List<string> RunsOf(object reply) =>
        [.. ((IEnumerable<object>)ToolReply.Field(reply, "runs")!).Select(run =>
            $"{ToolReply.Field(run, "address")} {ToolReply.Field(run, "length")} {ToolReply.Field(run, "instructions")} {ToolReply.Field(run, "ends_with")}")];

    [Fact]
    public async Task Undefined_runs_that_decode_to_an_end_are_found_and_fill_short_runs_data_and_other_blocks_are_not()
    {
        await using var bench = await Bench.OpenAsync(ImageWithUndefinedCode(), plan: ThreeBlocks);
        // The control on the control: the pool word is data, so its bytes are not undefined.
        Assert.True((await bench.WithClientAsync(c => c.GetDataAtAsync("00002380", Ct)))!.Defined);

        var found = await GraphTools.FindUndefinedCode(bench.Sessions, bench.ProgramId, ct: Ct);

        Assert.Equal(
            ["00002300 6 3 return", "00002320 6 3 return", "00002340 6 3 computed_jump", "00002500 6 3 return"],
            RunsOf(found));
        Assert.Equal(4, ToolReply.Field(found, "total"));
        Assert.Equal(true, ToolReply.Field(found, "complete"));
        Assert.Null(ToolReply.Field(found, "next_start"));
        Assert.Contains("A lead, not a verdict", (string)ToolReply.Field(found, "notice")!, StringComparison.Ordinal);

        // The floor is what kept the two short runs out, and nothing else of the controls comes in under it.
        var lower = await GraphTools.FindUndefinedCode(bench.Sessions, bench.ProgramId, minInstructions: 2, ct: Ct);
        Assert.Equal(
            "00002060 00002300 00002320 00002340 00002360 00002500",
            string.Join(' ', RunsOf(lower).Select(run => run[..8])));
        var higher = await GraphTools.FindUndefinedCode(bench.Sessions, bench.ProgramId, minInstructions: 4, ct: Ct);
        Assert.Empty(RunsOf(higher));
        Assert.Contains("no undefined bytes", (string)ToolReply.Field(higher, "notice")!, StringComparison.Ordinal);

        var survey = await GraphTools.SurveyProgram(bench.Sessions, bench.ProgramId, ct: Ct);
        Assert.Equal(4, ToolReply.Field(survey, "undefined_code_runs"));
        var undefined = ToolReply.Field(survey, "undefined_code")!;
        Assert.Equal(["00002300", "00002320", "00002340", "00002500"], (IEnumerable<string>)ToolReply.Field(undefined, "samples")!);
        Assert.Contains("A lead, not a verdict", (string)ToolReply.Field(undefined, "note")!, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_page_of_runs_goes_on_over_a_block_boundary_and_a_range_bounds_the_sweep()
    {
        await using var bench = await Bench.OpenAsync(ImageWithUndefinedCode(), plan: ThreeBlocks);

        var first = await GraphTools.FindUndefinedCode(bench.Sessions, bench.ProgramId, limit: 3, ct: Ct);
        Assert.Equal(["00002300", "00002320", "00002340"], RunsOf(first).Select(run => run[..8]));
        // The sweep stopped at the first run off the page: the range's total is not known, and none is given.
        Assert.Null(ToolReply.Field(first, "total"));
        Assert.Null(ToolReply.Field(first, "stopped_at"));
        Assert.Equal(("00002500", false), (ToolReply.Field(first, "next_start"), ToolReply.Field(first, "complete")));
        var paged = await bench.WithClientAsync(c => c.FindUndefinedCodeAsync(limit: 3, ct: Ct));
        Assert.Equal(("00002500", "00002500", 3, false), (paged.NextStart, paged.StoppedAt, paged.Total, paged.Complete));
        // Asked to count, it reads on to the end of the range.
        var counted = await GraphTools.FindUndefinedCode(bench.Sessions, bench.ProgramId, limit: 3, countAll: true, ct: Ct);
        Assert.Equal(["00002300", "00002320", "00002340"], RunsOf(counted).Select(run => run[..8]));
        Assert.Equal((4, "00002500", true), (ToolReply.Field(counted, "total"), ToolReply.Field(counted, "next_start"), ToolReply.Field(counted, "complete")));
        Assert.Null(ToolReply.Field(counted, "stopped_at"));
        var second = await GraphTools.FindUndefinedCode(bench.Sessions, bench.ProgramId, start: "00002500", limit: 3, ct: Ct);
        Assert.Equal(["00002500 6 3 return"], RunsOf(second));
        Assert.Equal((1, null), (ToolReply.Field(second, "total"), ToolReply.Field(second, "next_start")));

        // Both ends are included, and a run the range cuts is not one.
        var within = await GraphTools.FindUndefinedCode(bench.Sessions, bench.ProgramId, start: "0x2320", end: "0x2325", ct: Ct);
        Assert.Equal(["00002320 6 3 return"], RunsOf(within));
        var cut = await GraphTools.FindUndefinedCode(bench.Sessions, bench.ProgramId, start: "0x2320", end: "0x2324", ct: Ct);
        Assert.Empty(RunsOf(cut));

        var wide = await Assert.ThrowsAsync<GhidraException>(
            () => bench.WithClientAsync(c => c.FindUndefinedCodeAsync(limit: 1001, ct: Ct)));
        Assert.Contains("1000", wide.Message, StringComparison.Ordinal);
        var deep = await Assert.ThrowsAsync<GhidraException>(
            () => GraphTools.FindUndefinedCode(bench.Sessions, bench.ProgramId, minInstructions: 5000, ct: Ct));
        Assert.Contains("4096", deep.Message, StringComparison.Ordinal);
    }

    // With no instruction to measure, the walks read at the alignment the language declares: SuperH at every byte and
    // ARM at every second, so each found code that is none (D201).
    [Fact]
    public async Task A_program_with_no_instruction_is_read_at_the_width_its_language_decodes_to()
    {
        var image = FlowImage.Of(
            0x300,
            (0x200, [0xFFE0, 0x0100, 0x0B00, 0x09FF]),  // read from 0x2201 these bytes are mov #1,r0; rts; nop; from 0x2200 one mac.l, the last word
            (0x280, [0xE002, 0x000B, 0x0009]));         // mov #2,r0; rts; nop
        await using var bench = await Bench.OpenAsync(image, entry: null);
        // The fixture's premise: the listing holds no instruction.
        Assert.Equal(0L, (await bench.WithClientAsync(c => c.GetInstructionCensusAsync(ct: Ct))).Instructions);

        var found = await GraphTools.FindUndefinedCode(bench.Sessions, bench.ProgramId, ct: Ct);
        var survey = await GraphTools.SurveyProgram(bench.Sessions, bench.ProgramId, ct: Ct);
        var census = await bench.WithClientAsync(c => c.GetInstructionCensusAsync("0x2200", "0x2207", walk: "bytes", ct: Ct));

        Assert.Equal(["00002280 6 3 return"], RunsOf(found));
        Assert.Equal(1, ToolReply.Field(survey, "undefined_code_runs"));
        Assert.Equal((2, 1L, 6L), (census.Alignment, census.Instructions, census.UndecodableBytes));
        Assert.Equal("mac.l", Assert.Single(census.Mnemonics).Mnemonic);

        // ARM declares 2, for Thumb, and its own instructions are four bytes each: code two bytes off is not a run.
        var arm = new byte[0x200];
        Array.Fill(arm, (byte)0xFF);
        byte[] code = [0x01, 0x00, 0xA0, 0xE3, 0x02, 0x10, 0xA0, 0xE3, 0x1E, 0xFF, 0x2F, 0xE1];  // mov r0,#1; mov r1,#2; bx lr
        code.CopyTo(arm, 0x102);
        code.CopyTo(arm, 0x180);
        await using var other = await Bench.OpenAsync(arm, "ARM:LE:32:v7", "0x1000", entry: null);
        var armFound = await GraphTools.FindUndefinedCode(other.Sessions, other.ProgramId, ct: Ct);
        var armCensus = await other.WithClientAsync(c => c.GetInstructionCensusAsync(walk: "bytes", ct: Ct));
        Assert.Equal(["00001180 12 3 return"], RunsOf(armFound));
        Assert.Equal(4, armCensus.Alignment);
    }

    // A sweep that meets a run past its page and then reads on to its budget stopped megabytes past next_start, and said
    // next_start was where it stopped: a count taken on from there counted the runs between twice (D201).
    [Fact]
    public async Task A_sweep_that_read_as_much_as_one_call_reads_says_where_it_stopped_and_a_count_goes_on_from_there()
    {
        // rts; nop at the entry, then a run of four instructions every 8 bytes: 786,431 of them, and one call reads
        // 2,000,000 instructions, which is 500,000 runs.
        const int Size = 6 << 20;
        const int Runs = (Size - 4) / 8;
        var image = new byte[Size];
        (image[1], image[3]) = (0x0B, 0x09);
        for (var at = 4; at + 8 <= Size; at += 8)
        {
            // mov #n,r0; mov #m,r1; rts; nop
            byte[] run = [0xE0, (byte)(at >> 3), 0xE1, (byte)(at >> 11), 0x00, 0x0B, 0x00, 0x09];
            run.CopyTo(image, at);
        }
        await using var bench = await Bench.OpenAsync(image);

        var counted = await bench.WithClientAsync(c => c.FindUndefinedCodeAsync(limit: 5, countAll: true, ct: Ct));
        var rest = await bench.WithClientAsync(c => c.FindUndefinedCodeAsync(start: counted.StoppedAt, limit: 5, countAll: true, ct: Ct));
        var paged = await bench.WithClientAsync(c => c.FindUndefinedCodeAsync(limit: 5, ct: Ct));
        var survey = await GraphTools.SurveyProgram(bench.Sessions, bench.ProgramId, ct: Ct);

        // The sixth run is the next page, and the run after the 500,000th is where the sweep stopped.
        Assert.Equal(("0000202c", 500_000, false), (counted.NextStart, counted.Total, counted.Complete));
        Assert.Equal((0x2004 + (8 * 500_000)).ToString("x8", System.Globalization.CultureInfo.InvariantCulture), counted.StoppedAt);
        // Counted on from there, no run is lost and none is counted twice.
        Assert.Equal((Runs - 500_000, true, null), (rest.Total, rest.Complete, rest.StoppedAt));
        // Paging, the sweep stops at the next page, with the page as all it counted.
        Assert.Equal(("0000202c", "0000202c", 5, false), (paged.NextStart, paged.StoppedAt, paged.Total, paged.Complete));
        Assert.Equal(500_000, ToolReply.Field(survey, "undefined_code_runs"));
        var undefined = ToolReply.Field(survey, "undefined_code")!;
        Assert.Equal((false, counted.StoppedAt), (ToolReply.Field(undefined, "complete"), ToolReply.Field(undefined, "stopped_at")));
    }

    // Counting instructions by mnemonic, the ones only a variant reads and what the literal pools hold took a script each (D202).
    private static byte[] ImageForACensus() => FlowImage.Of(
        0x220,
        (0x000, [0xD004, 0xD105, 0x920A, 0x7001, 0x7101, 0x0009, 0x000B, 0xD304]),  // mov.l pool,r0; mov.l pool,r1; mov.w pool,r2; add #1,r0; add #1,r1; nop; rts; mov.l pool,r3 in the slot
        (0x014, [0xFFFF, 0x8000, 0x0000, 0x2100, 0x1234, 0x0000, 0xFFFF, 0x8004]),  // pool: ffff8000, 00002100, 1234, pad, ffff8004
        (0x100, [0xF120, 0xF121, 0xF120, 0xE001, 0x000B, 0x0009]));                 // fadd fr2,fr1; fsub fr2,fr1; fadd fr2,fr1; mov #1,r0; rts; nop

    [Fact]
    public async Task A_census_of_the_listing_counts_each_mnemonic_and_each_literal_load_once_with_the_value_it_reads()
    {
        await using var bench = await Bench.OpenAsync(ImageForACensus());

        var census = await bench.WithClientAsync(c => c.GetInstructionCensusAsync(ct: Ct));

        Assert.Equal((Sh2Image.Language, "listing", 2), (census.LanguageId, census.Walk, census.Alignment));
        Assert.Equal((8L, 16L, 0L), (census.Instructions, census.InstructionBytes, census.MisalignedInstructions));
        // The load in the slot is _mov.l in the listing, and the same instruction.
        Assert.Equal(
            ["mov.l 3", "add 2", "mov.w 1", "nop 1", "rts 1"],
            census.Mnemonics.Select(row => $"{row.Mnemonic} {row.Count}"));
        Assert.Equal(5, census.MnemonicsTotal);
        Assert.Equal((4L, 0L, 2), (census.Loads, census.LoadsWithoutValue, census.ValueRangesTotal));
        Assert.Equal(
            ["00000000-0000ffff 2: 00002002 reads 00002018 = 00002100/4, 00002004 reads 0000201c = 00001234/2",
             "ffff0000-ffffffff 2: 00002000 reads 00002014 = ffff8000/4, 0000200e reads 00002020 = ffff8004/4"],
            census.ValueRanges
                .OrderBy(range => range.Start)
                .Select(range => $"{range.Start:x8}-{range.End:x8} {range.Loads}: " +
                    string.Join(", ", range.Samples.Select(load => $"{load.Address} reads {load.ReadAddress} = {load.Value:x8}/{load.Size}"))));

        // The same count as reading the function's listing.
        var listed = await bench.WithClientAsync(c => c.GetInstructionsAsync(Sh2Image.Entry, ct: Ct));
        Assert.Equal(listed.Count, census.Instructions);
        Assert.Equal(
            listed.GroupBy(i => i.Mnemonic.TrimStart('_')).ToDictionary(g => g.Key, g => (long)g.Count()),
            census.Mnemonics.ToDictionary(row => row.Mnemonic, row => row.Count));

        // A page bounds the rows, and the total says how many there are.
        var one = await bench.WithClientAsync(c => c.GetInstructionCensusAsync(limit: 1, valueBits: 32, ct: Ct));
        Assert.Equal(("mov.l", 5), (Assert.Single(one.Mnemonics).Mnemonic, one.MnemonicsTotal));
        Assert.Equal((0UL, 0xFFFFFFFFUL, 4L, 1), (one.ValueRanges[0].Start, one.ValueRanges[0].End, one.ValueRanges[0].Loads, one.ValueRangesTotal));

        // A range the listing holds no instruction in, and one outside memory, count nothing.
        var empty = await bench.WithClientAsync(c => c.GetInstructionCensusAsync("0x2100", "0x21ff", ct: Ct));
        var outside = await bench.WithClientAsync(c => c.GetInstructionCensusAsync("0x9000", "0x9fff", walk: "bytes", ct: Ct));
        Assert.Equal((0L, 0L, 0L), (empty.Instructions, outside.Instructions, outside.FillBytes + outside.UndecodableBytes));
    }

    [Fact]
    public async Task A_census_of_bytes_under_a_variant_names_the_instructions_only_it_reads_and_passes_over_fill()
    {
        await using var bench = await Bench.OpenAsync(ImageForACensus());

        var census = await GraphTools.InstructionCensus(bench.Sessions, bench.ProgramId, "0x2100", "0x21ff", Sh2Image.Sh2A, ct: Ct);

        Assert.Equal(Sh2Image.Sh2A, ToolReply.Field(census, "language"));
        Assert.StartsWith("bytes:", (string)ToolReply.Field(census, "walked")!, StringComparison.Ordinal);
        Assert.Equal(6L, ToolReply.Field(census, "instructions"));
        Assert.Equal(
            new Dictionary<string, long> { ["fadd"] = 2, ["fsub"] = 1, ["mov"] = 1, ["rts"] = 1, ["nop"] = 1 },
            (Dictionary<string, long>)ToolReply.Field(census, "mnemonics")!);
        // The zeros after the code read as movi20 under SH-2A, which SH-2 lacks: fill, and counted as nothing else.
        Assert.Equal((0xF4L, 0L), (ToolReply.Field(census, "fill_bytes"), ToolReply.Field(census, "undecodable_bytes")));
        var only = ToolReply.Field(census, "variant_only")!;
        Assert.Equal(3L, ToolReply.Field(only, "instructions"));
        Assert.Equal(
            ["fadd 2 00002100,00002104", "fsub 1 00002102"],
            ((IEnumerable<object>)ToolReply.Field(only, "mnemonics")!).Select(row =>
                $"{ToolReply.Field(row, "mnemonic")} {ToolReply.Field(row, "count")} {string.Join(',', (IEnumerable<string>)ToolReply.Field(row, "samples")!)}"));

        // The program's own language over the same bytes: the three words are places that read as nothing.
        var own = await bench.WithClientAsync(c => c.GetInstructionCensusAsync("0x2100", "0x21ff", walk: "bytes", ct: Ct));
        Assert.Equal((3L, 6L, 0L), (own.Instructions, own.UndecodableBytes, own.VariantOnlyInstructions));

        var listing = await Assert.ThrowsAsync<GhidraException>(
            () => GraphTools.InstructionCensus(bench.Sessions, bench.ProgramId, languageId: Sh2Image.Sh2A, walk: "listing", ct: Ct));
        Assert.Contains("takes a walk of bytes", listing.Message, StringComparison.Ordinal);
        var unknown = await Assert.ThrowsAsync<GhidraException>(
            () => GraphTools.InstructionCensus(bench.Sessions, bench.ProgramId, walk: "functions", ct: Ct));
        Assert.Contains("listing or bytes", unknown.Message, StringComparison.Ordinal);
    }

    // Under a SuperH language over another processor's program the census read byte by byte, as SuperH declares, and
    // what it read off the alignment came back as rows only that language reads (D202).
    [Fact]
    public async Task A_census_under_another_processors_language_reads_at_the_width_that_language_decodes_to()
    {
        var image = FlowImage.Of(
            0x300,
            (0x000, [0x000B, 0x0009]),                  // rts; nop
            (0x200, [0xFFE0, 0x0100, 0x0B00, 0x09FF])); // read from 0x2201 under SH-2: mov #1,r0; rts; nop
        await using var bench = await Bench.OpenAsync(image, Sh4);

        var census = await bench.WithClientAsync(c => c.GetInstructionCensusAsync("0x2200", "0x2207", Sh2Image.Language, ct: Ct));

        Assert.Equal((Sh2Image.Language, "bytes", 2), (census.LanguageId, census.Walk, census.Alignment));
        // The one word SH-2 reads on the alignment is one SH-4 reads too.
        Assert.Equal((1L, 6L, 0L), (census.Instructions, census.UndecodableBytes, census.VariantOnlyInstructions));
        Assert.Equal("mac.l", Assert.Single(census.Mnemonics).Mnemonic);
    }

    [Fact]
    public async Task A_census_refuses_a_language_whose_space_does_not_hold_the_range_and_rows_or_bits_out_of_range()
    {
        await using var bench = await Bench.OpenAsync(ImageForACensus(), baseAddress: "0x12000");

        var refused = await Assert.ThrowsAsync<GhidraException>(
            () => bench.WithClientAsync(c => c.GetInstructionCensusAsync(languageId: "6502:LE:16:default", ct: Ct)));
        Assert.Contains("the address space of 6502:LE:16:default ends at", refused.Message, StringComparison.Ordinal);

        var rows = await Assert.ThrowsAsync<GhidraException>(() => bench.WithClientAsync(c => c.GetInstructionCensusAsync(limit: 1001, ct: Ct)));
        Assert.Contains("limit 1001 is out of range", rows.Message, StringComparison.Ordinal);
        var bits = await Assert.ThrowsAsync<GhidraException>(() => bench.WithClientAsync(c => c.GetInstructionCensusAsync(valueBits: 65, ct: Ct)));
        Assert.Contains("value_bits 65 is out of range", bits.Message, StringComparison.Ordinal);
        var language = await Assert.ThrowsAsync<GhidraException>(() => bench.WithClientAsync(c => c.GetInstructionCensusAsync(languageId: "no:such:language", ct: Ct)));
        Assert.Contains("no language no:such:language", language.Message, StringComparison.Ordinal);
    }

    private sealed class Bench : IAsyncDisposable
    {
        private const string AtTheBase = "at the base";

        private readonly string _work = Directory.CreateTempSubdirectory("ghs_flow_").FullName;

        private Bench()
        {
            Journal = new MarkupJournal(Path.Combine(_work, "markup"));
            Sessions = ToolBench.NewSessions(
                TestEngine.Real(), new PersistStore(Path.Combine(_work, "store")), Journal, maxOpen: 2);
        }

        public static async Task<Bench> OpenAsync(
            byte[] image,
            string language = Sh2Image.Language,
            string baseAddress = Sh2Image.Base,
            bool writable = false,
            IReadOnlyList<MemoryPlanEntry>? plan = null,
            string? entry = AtTheBase,
            string? seeds = null)
        {
            var bench = new Bench();
            var path = Path.Combine(bench._work, "image.bin");
            await File.WriteAllBytesAsync(path, image, Ct);
            string? seedFile = null;
            if (seeds is not null)
            {
                seedFile = Path.Combine(bench._work, "seeds.tsv");
                await File.WriteAllTextAsync(seedFile, seeds, Ct);
            }
            // An image opened with no entry holds no instruction.
            var opened = await ProgramTools.OpenProgram(
                bench.Sessions, bench.Journal, path, writable, language, baseAddress, entry == AtTheBase ? baseAddress : entry,
                memoryPlan: plan, seedFile: seedFile, ct: Ct);
            bench.ProgramId = (string)ToolReply.Field(opened, "program_id")!;
            return bench;
        }

        public SessionManager Sessions { get; }

        public MarkupJournal Journal { get; }

        public McpOptions Options =>
            new() { ExportDir = Path.Combine(_work, "exports"), StoreDir = Path.Combine(_work, "store"), JournalDir = Path.Combine(_work, "markup") };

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

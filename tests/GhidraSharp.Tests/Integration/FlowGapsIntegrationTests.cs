using System.Text.Json;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Tests.Correctness;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>Counts of what the records cannot show, and what a script's change events said, on images written here.</summary>
[Trait("Category", "Integration")]
public sealed class FlowGapsIntegrationTests : IEngineGated
{
    private const string CallsThroughARegister = "00002000";
    private const string JumpsThroughARegister = "00002010";
    private const string CalledFromNowhere = "00002040";
    private const string InNoFunction = "00002020";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed class Bench : IAsyncDisposable
    {
        private readonly string _work = Directory.CreateTempSubdirectory("ghs_gaps_").FullName;

        private Bench(string journalDirectory)
        {
            Journal = new MarkupJournal(journalDirectory);
        }

        public static async Task<Bench> OpenAsync(byte[] image, string? seeds = null)
        {
            var folder = Directory.CreateTempSubdirectory("ghs_gaps_journal_").FullName;
            var bench = new Bench(folder);
            var path = Path.Combine(bench._work, "image.bin");
            await File.WriteAllBytesAsync(path, image, Ct);
            string? seedFile = null;
            if (seeds is not null)
            {
                seedFile = Path.Combine(bench._work, "seeds.tsv");
                await File.WriteAllTextAsync(seedFile, seeds, Ct);
            }
            bench.Sessions = ToolBench.NewSessions(
                TestEngine.Real(), new PersistStore(Path.Combine(bench._work, "store")), bench.Journal, maxOpen: 2);
            var opened = await ProgramTools.OpenProgram(
                bench.Sessions, bench.Journal, path, writable: true, Sh2Image.Language, Sh2Image.Base, Sh2Image.Base, seedFile: seedFile, ct: Ct);
            bench.ProgramId = (string)ToolReply.Field(opened, "program_id")!;
            bench.Sha = (string)ToolReply.Field(opened, "sha")!;
            return bench;
        }

        public SessionManager Sessions { get; private set; } = null!;

        public string ProgramId { get; private set; } = "";

        public string Sha { get; private set; } = "";

        public MarkupJournal Journal { get; }

        public async Task<T> WithClientAsync<T>(Func<GhidraClient, Task<T>> read)
        {
            using var lease = await Sessions.LeaseAsync(ProgramId, Ct);
            return await read(lease.Session.Client);
        }

        public async ValueTask DisposeAsync()
        {
            await Sessions.DisposeAsync();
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

    // A call and a jump through registers nothing sets, and a call in code no function holds.
    private static byte[] ImageWithEveryGap()
    {
        var image = new byte[0x100];
        void Words(int at, params ushort[] words)
        {
            foreach (var word in words)
            {
                image[at++] = (byte)(word >> 8);
                image[at++] = (byte)word;
            }
        }

        Words(0x00, 0x410B, 0x0009, 0x000B, 0x0009);    // jsr @r1; nop; rts; nop
        Words(0x10, 0x422B, 0x0009);                    // jmp @r2; nop
        Words(0x20, 0xB00E, 0x0009, 0x000B, 0x0009);    // bsr 0x2040; nop; rts; nop
        Words(0x40, 0xE003, 0x000B, 0x0009);            // mov #3,r0; rts; nop
        return image;
    }

    private static string Seeds => $"{JumpsThroughARegister}\tfunction\n{InNoFunction}\tcode\n{CalledFromNowhere}\tfunction\n";

    [Fact]
    public async Task The_whole_program_counts_each_kind_of_gap_once()
    {
        await using var bench = await Bench.OpenAsync(ImageWithEveryGap(), Seeds);

        var gaps = await bench.WithClientAsync(c => c.GetFlowGapsAsync(ct: Ct));

        Assert.Equal((1, 1, 1), (gaps.UnresolvedComputedJumps, gaps.UnresolvedCallSites, gaps.UnattributedCallRefs));
    }

    [Fact]
    public async Task A_function_counts_the_calls_in_it_and_the_calls_into_it_from_no_function()
    {
        await using var bench = await Bench.OpenAsync(ImageWithEveryGap(), Seeds);

        var caller = await bench.WithClientAsync(c => c.GetFlowGapsAsync([CallsThroughARegister], Ct));
        Assert.Equal((0, 1, 0), (caller.UnresolvedComputedJumps, caller.UnresolvedCallSites, caller.UnattributedCallRefs));

        var called = await bench.WithClientAsync(c => c.GetFlowGapsAsync([CalledFromNowhere], Ct));
        Assert.Equal((0, 0, 1), (called.UnresolvedComputedJumps, called.UnresolvedCallSites, called.UnattributedCallRefs));
    }

    [Fact]
    public async Task An_image_with_every_call_resolved_counts_nothing()
    {
        await using var bench = await Bench.OpenAsync(Sh2Image.Build());

        var gaps = await bench.WithClientAsync(c => c.GetFlowGapsAsync(ct: Ct));

        Assert.Equal((0, 0, 0), (gaps.UnresolvedComputedJumps, gaps.UnresolvedCallSites, gaps.UnattributedCallRefs));
    }

    // decompile_all and the fingerprints go by functions, and nothing said that code outside them was left out (D266).
    [Fact]
    public async Task Instructions_no_function_holds_are_counted_as_a_run_until_a_function_holds_them()
    {
        await using var bench = await Bench.OpenAsync(ImageWithEveryGap(), Seeds);

        var before = await bench.WithClientAsync(c => GraphTools.SurveyOf(c, null, Ct));
        await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, InNoFunction, null, Ct);
        var after = await bench.WithClientAsync(c => GraphTools.SurveyOf(c, null, Ct));

        // bsr; nop; rts; nop, and every other instruction of the image is a function's.
        Assert.Equal(4, ToolReply.Field(before, "instructions_outside_functions"));
        var outside = ToolReply.Field(before, "code_outside_functions")!;
        Assert.Equal(1, ToolReply.Field(outside, "runs"));
        Assert.Equal([InNoFunction], (IEnumerable<string>)ToolReply.Field(outside, "samples")!);
        Assert.Equal(0, ToolReply.Field(after, "instructions_outside_functions"));
        Assert.Null(ToolReply.Field(after, "code_outside_functions"));
    }

    [Fact]
    public async Task An_image_whose_functions_hold_every_instruction_counts_none_outside()
    {
        await using var bench = await Bench.OpenAsync(Sh2Image.Build());

        var gaps = await bench.WithClientAsync(c => c.GetFlowGapsAsync(ct: Ct));
        var survey = await bench.WithClientAsync(c => GraphTools.SurveyOf(c, null, Ct));

        // The fixture's premise: the listing holds instructions to count.
        Assert.NotEqual(0, (await bench.WithClientAsync(c => c.GetInstructionCensusAsync(ct: Ct))).Instructions);
        Assert.Equal((0, 0), (gaps.InstructionsOutsideFunctions, gaps.RunsOutsideFunctions));
        Assert.Empty(gaps.RunsOutsideFunctionsSamples!);
        Assert.Equal(0, ToolReply.Field(survey, "instructions_outside_functions"));
        Assert.Null(ToolReply.Field(survey, "code_outside_functions"));
    }

    // What takes no part is a call nothing decoded: one in decoded code no function holds is a row (D59, D267).
    [Fact]
    public async Task Anchors_lists_a_call_from_code_no_function_holds_and_none_from_bytes_nothing_decoded()
    {
        const string Undecoded = "00002030";
        var image = ImageWithEveryGap();
        byte[] call = [0xB0, 0x06, 0x00, 0x09, 0x00, 0x0B, 0x00, 0x09];     // bsr 0x2040; nop; rts; nop
        call.CopyTo(image, 0x30);
        await using var bench = await Bench.OpenAsync(image, Seeds);
        await AnnotationTools.Rename(bench.Sessions, bench.Journal, bench.ProgramId, CalledFromNowhere, "called_api", Ct);

        async Task<List<string>> CallsAsync() =>
            [.. ((IEnumerable<object>)ToolReply.Field(
                await GraphTools.Anchors(bench.Sessions, bench.ProgramId, ["called_api"], ct: Ct), "matches")!)
                .Select(row => $"{ToolReply.Field(row, "call_site")} {ToolReply.Field(row, "is_call")} in {ToolReply.Field(row, "containing_function")}")];

        var before = await CallsAsync();
        // Where the text sends a reader for the two that make no reference: the sweep finds the undecoded call's run, and
        // the call through a register, which refers to nothing, is a site of flow_gaps.
        var swept = await GraphTools.FindUndefinedCode(bench.Sessions, bench.ProgramId, ct: Ct);
        var through = await bench.WithClientAsync(c => c.GetReferencesFromAsync(CallsThroughARegister, Ct));
        var unresolved = await GraphTools.FlowGapSites(bench.Sessions, bench.ProgramId, ["unresolved_call_site"], ct: Ct);
        await AnnotationTools.DefineFunction(bench.Sessions, bench.Journal, bench.ProgramId, Undecoded, null, Ct);
        var after = await CallsAsync();

        Assert.Equal([$"{InNoFunction} True in "], before);
        Assert.Equal([Undecoded], ((IEnumerable<object>)ToolReply.Field(swept, "runs")!).Select(run => (string)ToolReply.Field(run, "address")!));
        Assert.Empty(through);
        Assert.Equal([$"unresolved_call_site {CallsThroughARegister} in {CallsThroughARegister}"], SitesOf(unresolved));
        Assert.Equal([$"{InNoFunction} True in ", $"{Undecoded} True in FUN_{Undecoded}"], after);
    }

    [Fact]
    public async Task An_empty_callers_list_comes_with_the_count_that_says_it_proves_nothing()
    {
        await using var bench = await Bench.OpenAsync(ImageWithEveryGap(), Seeds);

        var walk = await bench.WithClientAsync(c => GraphTools.CallGraphOf(c, CalledFromNowhere, "up", null, null, 0, 50, Ct));
        Assert.Equal(0, ToolReply.Field(walk, "total"));
        Assert.Equal(1, ToolReply.Field(walk, "unattributed_call_refs"));

        var function = await bench.WithClientAsync(c => CodeTools.FunctionOf(c, default, CalledFromNowhere, false, 0, Ct));
        Assert.Equal(1, ToolReply.Field(function, "unattributed_call_refs"));
    }

    [Fact]
    public async Task The_survey_counts_unresolved_jumps_and_names_the_writable_block_as_first_suspect()
    {
        await using var gaps = await Bench.OpenAsync(ImageWithEveryGap(), Seeds);
        var survey = await gaps.WithClientAsync(c => GraphTools.SurveyOf(c, null, Ct));
        Assert.Equal(1, ToolReply.Field(survey, "unresolved_computed_jumps"));
        Assert.Contains("writable block", (string)ToolReply.Field(survey, "unresolved_computed_jumps_note")!, StringComparison.Ordinal);

        await using var none = await Bench.OpenAsync(Sh2Image.Build());
        var quiet = await none.WithClientAsync(c => GraphTools.SurveyOf(c, null, Ct));
        Assert.Null(ToolReply.Field(quiet, "unresolved_computed_jumps_note"));
    }

    private static List<string> SitesOf(object reply) =>
        [.. ((IEnumerable<object>)ToolReply.Field(reply, "sites")!).Select(site =>
            $"{ToolReply.Field(site, "kind")} {ToolReply.Field(site, "address")} in {ToolReply.Field(site, "function_entry")}")];

    // The counts named no instruction: finding the jump behind a count of 1 took a script over every function (D200).
    [Fact]
    public async Task The_sites_behind_the_counts_are_listed_by_kind_with_the_function_holding_each()
    {
        await using var bench = await Bench.OpenAsync(ImageWithEveryGap(), Seeds);

        var all = await GraphTools.FlowGapSites(bench.Sessions, bench.ProgramId, ct: Ct);
        Assert.Equal(
            [$"unresolved_call_site {CallsThroughARegister} in {CallsThroughARegister}", $"unresolved_computed_jump {JumpsThroughARegister} in {JumpsThroughARegister}"],
            SitesOf(all));
        Assert.Null(ToolReply.Field(all, "next_start"));

        var jumps = await GraphTools.FlowGapSites(bench.Sessions, bench.ProgramId, ["unresolved_computed_jump"], ct: Ct);
        Assert.Equal([$"unresolved_computed_jump {JumpsThroughARegister} in {JumpsThroughARegister}"], SitesOf(jumps));

        // The end is included, and a range that stops short of the jump lists none of it.
        var upTo = await GraphTools.FlowGapSites(bench.Sessions, bench.ProgramId, start: "0x2000", end: JumpsThroughARegister, ct: Ct);
        Assert.Equal(2, SitesOf(upTo).Count);
        var before = await GraphTools.FlowGapSites(bench.Sessions, bench.ProgramId, start: "0x2002", end: "0x200f", ct: Ct);
        Assert.Empty(SitesOf(before));
        Assert.Contains("no instruction in this range has a gap", (string)ToolReply.Field(before, "notice")!, StringComparison.Ordinal);

        var survey = await GraphTools.SurveyProgram(bench.Sessions, bench.ProgramId, ct: Ct);
        Assert.Equal([JumpsThroughARegister], (IEnumerable<string>)ToolReply.Field(survey, "unresolved_computed_jump_samples")!);
    }

    [Fact]
    public async Task A_page_of_sites_ends_where_the_next_starts_and_an_unknown_kind_or_a_limit_too_wide_is_refused()
    {
        await using var bench = await Bench.OpenAsync(ImageWithEveryGap(), Seeds);

        var first = await GraphTools.FlowGapSites(bench.Sessions, bench.ProgramId, limit: 1, ct: Ct);
        Assert.Equal([$"unresolved_call_site {CallsThroughARegister} in {CallsThroughARegister}"], SitesOf(first));
        Assert.Equal(JumpsThroughARegister, ToolReply.Field(first, "next_start"));
        var second = await GraphTools.FlowGapSites(
            bench.Sessions, bench.ProgramId, start: (string)ToolReply.Field(first, "next_start")!, limit: 1, ct: Ct);
        Assert.Equal([$"unresolved_computed_jump {JumpsThroughARegister} in {JumpsThroughARegister}"], SitesOf(second));
        Assert.Null(ToolReply.Field(second, "next_start"));

        var unknown = await Assert.ThrowsAsync<GhidraException>(
            () => GraphTools.FlowGapSites(bench.Sessions, bench.ProgramId, ["jump_table"], ct: Ct));
        Assert.Contains("unresolved_computed_jump", unknown.Message, StringComparison.Ordinal);
        var wide = await Assert.ThrowsAsync<GhidraException>(
            () => bench.WithClientAsync(c => c.ListFlowGapSitesAsync(limit: 1001, ct: Ct)));
        Assert.Contains("1000", wide.Message, StringComparison.Ordinal);
        var backwards = await Assert.ThrowsAsync<GhidraException>(
            () => GraphTools.FlowGapSites(bench.Sessions, bench.ProgramId, start: "0x2010", end: "0x2000", ct: Ct));
        Assert.Contains("end", backwards.Message, StringComparison.Ordinal);
    }

    private static async Task<object> RunAsync(Bench bench, string body) =>
        await ScriptTools.RunScript(bench.Sessions, bench.Journal, bench.ProgramId, inlineText: body, ct: Ct);

    private static object Effects(object reply) => ToolReply.Field(reply, "effects")!;

    private static string RowsOf(object effects) => JsonSerializer.Serialize(ToolReply.Field(effects, "rows"));

    [Fact]
    public async Task A_script_that_does_not_compile_is_refused_with_the_compilers_own_diagnostic()
    {
        await using var bench = await Bench.OpenAsync(Sh2Image.Build());

        var refused = await Assert.ThrowsAsync<ModelContextProtocol.McpException>(() => RunAsync(bench, "int n = undeclaredName;"));

        // It read as a missing class, and the line that says what is wrong went nowhere.
        Assert.Contains("undeclaredName", refused.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("could not be found", refused.Message, StringComparison.Ordinal);
    }

    // Blamed on the install, it sends the caller to reinstall Ghidra over a fault in its own script.
    [Fact]
    public async Task A_linkage_error_a_script_throws_is_the_scripts_failure()
    {
        await using var bench = await Bench.OpenAsync(Sh2Image.Build());

        var refused = await Assert.ThrowsAsync<ModelContextProtocol.McpException>(
            () => RunAsync(bench, "throw new NoClassDefFoundError(\"example/Missing\");"));

        Assert.Contains("example/Missing", refused.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("GHIDRA_INSTALL_DIR", refused.Message, StringComparison.Ordinal);
    }

    // An Error passed every handler and reached the caller as a bare UNKNOWN, with nothing to say it was the script's.
    [Fact]
    public async Task A_stack_overflow_a_script_causes_is_the_scripts_failure_and_the_engine_answers_after_it()
    {
        await using var bench = await Bench.OpenAsync(Sh2Image.Build());

        var refused = await Assert.ThrowsAsync<ModelContextProtocol.McpException>(() => RunAsync(bench, """
            class Deep { int down(int n) { return down(n + 1) + 1; } }
            println("" + new Deep().down(0));
            """));
        var after = await RunAsync(bench, "println(\"still here\");");

        Assert.Contains("StackOverflowError", refused.Message, StringComparison.Ordinal);
        Assert.NotNull(Assert.IsType<GhidraScriptFailedException>(refused.InnerException).Effects);
        Assert.Contains("still here", (string)ToolReply.Field(after, "stdout")!, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_script_says_what_it_renamed_commented_and_labeled_with_old_and_new()
    {
        await using var bench = await Bench.OpenAsync(Sh2Image.Build());

        var effects = Effects(await RunAsync(bench, $$"""
            var at = toAddr(0x{{Sh2Image.LeafOne}}L);
            getFunctionAt(at).setName("renamed_by_script", ghidra.program.model.symbol.SourceType.USER_DEFINED);
            currentProgram.getListing().setComment(at, ghidra.program.model.listing.CommentType.PLATE, "from a script");
            createLabel(toAddr(0x{{Sh2Image.MarkerOne}}L), "label_by_script", false);
            """));

        Assert.Equal(true, ToolReply.Field(effects, "effects_complete"));
        var rows = RowsOf(effects);
        Assert.Contains("\"old\":\"FUN_00002020\",\"new\":\"renamed_by_script\"", rows, StringComparison.Ordinal);
        Assert.Contains("\"new\":\"from a script\",\"comment_slot\":\"PLATE\"", rows, StringComparison.Ordinal);
        Assert.Contains("\"kind\":\"label_added\",\"address\":\"2050\",\"old\":null,\"new\":\"label_by_script\"", rows, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_signature_is_read_back_at_the_end_since_no_record_holds_its_value()
    {
        await using var bench = await Bench.OpenAsync(Sh2Image.Build());

        var effects = Effects(await RunAsync(bench, $$"""
            getFunctionAt(toAddr(0x{{Sh2Image.LeafOne}}L)).setReturnType(
                ghidra.program.model.data.IntegerDataType.dataType, ghidra.program.model.symbol.SourceType.USER_DEFINED);
            """));

        Assert.Contains("\"kind\":\"function_signature\",\"address\":\"2020\",\"old\":null,\"new\":\"int FUN_00002020", RowsOf(effects), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_script_that_ran_nothing_changes_nothing_and_says_so_on_its_line()
    {
        await using var bench = await Bench.OpenAsync(Sh2Image.Build());

        var effects = Effects(await RunAsync(bench, """println("reads only");"""));

        Assert.Equal(0, ToolReply.Field(effects, "rows_total"));
        var line = Assert.Single(await bench.Journal.ReadAsync(bench.Sha, Ct), e => e.Kind == MarkupEntry.ScriptResultKind);
        Assert.False(line.Details!["changed"].GetBoolean());
        Assert.True(line.Details!["effects_complete"].GetBoolean());
    }

    [Fact]
    public async Task A_new_block_marks_the_effects_incomplete_since_the_program_said_only_to_re_read_it()
    {
        await using var bench = await Bench.OpenAsync(Sh2Image.Build());

        var effects = Effects(await RunAsync(bench, """
            currentProgram.getMemory().createUninitializedBlock("added", toAddr(0x90000L), 16, false);
            """));

        Assert.Equal(false, ToolReply.Field(effects, "effects_complete"));
        Assert.Contains("re-read", (string)ToolReply.Field(effects, "note")!, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_script_that_throws_leaves_on_its_line_what_it_did_before_that()
    {
        await using var bench = await Bench.OpenAsync(Sh2Image.Build());

        await Assert.ThrowsAnyAsync<Exception>(() => RunAsync(bench, $$"""
            getFunctionAt(toAddr(0x{{Sh2Image.LeafOne}}L)).setName("renamed_then_threw", ghidra.program.model.symbol.SourceType.USER_DEFINED);
            throw new IllegalStateException("on purpose");
            """));

        var line = Assert.Single(await bench.Journal.ReadAsync(bench.Sha, Ct), e => e.Kind == MarkupEntry.ScriptResultKind);
        Assert.Equal("error", line.Detail("outcome"));
        Assert.Contains("renamed_then_threw", line.Details!["effects"].GetRawText(), StringComparison.Ordinal);

        // What D85 rests on: nothing around a script rolls it back.
        var after = await bench.WithClientAsync(c => CodeTools.FunctionOf(c, default, Sh2Image.LeafOne, false, 0, Ct));
        Assert.Equal("renamed_then_threw", ToolReply.Field(after, "name"));
    }

    [Fact]
    public async Task What_a_script_did_is_not_intent_a_replay_folds()
    {
        await using var bench = await Bench.OpenAsync(Sh2Image.Build());
        await RunAsync(bench, $$"""
            getFunctionAt(toAddr(0x{{Sh2Image.LeafOne}}L)).setName("renamed_by_script", ghidra.program.model.symbol.SourceType.USER_DEFINED);
            """);

        var fold = MarkupFold.Of(await bench.Journal.ReadAsync(bench.Sha, Ct));

        Assert.Empty(fold.Edits);
        Assert.Single(fold.Scripts);
    }
}

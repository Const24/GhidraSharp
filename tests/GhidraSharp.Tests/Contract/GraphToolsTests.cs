using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Protocol;
using Grpc.Core;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Tests.Contract;

/// <summary>
/// <c>survey_program</c> and <c>function_fingerprint</c> over the real client and a fake server: a value
/// nobody observed must not read as zero or empty, because both are real answers (D31).
/// </summary>
public sealed class GraphToolsTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static object? Memory(object survey, string field) =>
        ToolReply.Field(ToolReply.Field(survey, "memory")!, field);

    private static List<object> Ledger(object reply) => [.. (IEnumerable<object>)ToolReply.Field(reply, "targets")!];

    private static List<object> Matches(object reply) => [.. (IEnumerable<object>)ToolReply.Field(reply, "matches")!];

    // With no row of its own, "nothing calls this" reads like "this was not looked at".
    [Fact]
    public async Task A_target_with_no_references_is_accounted_for()
    {
        await using var server = await FakeServer.StartAsync<AnchorsFake>();

        var reply = await GraphTools.AnchorsOf(server.Client, ["quiet"], 0, Ct);

        Assert.Equal(1, ToolReply.Field(reply, "matched_targets"));
        var target = Assert.Single(Ledger(reply));
        Assert.Equal("quiet", ToolReply.Field(target, "symbol"));
        Assert.Equal(AnchorsFake.Quiet, ToolReply.Field(target, "xref_address"));
        Assert.Equal(0, ToolReply.Field(target, "references"));
        Assert.Equal(0, ToolReply.Field(target, "references_returned"));
        Assert.Empty(Matches(reply));
    }

    // Ending the answer at the cap would leave the rest to guessed narrower fragments. The cap still bounds a
    // reply, as a caller sizing one relies on.
    [Fact]
    public async Task Every_target_past_the_cap_is_reached_by_paging_and_the_total_is_known_at_once()
    {
        await using var server = await FakeServer.StartAsync<AnchorsFake>();

        var seen = new List<string>();
        int? next = 0;
        while (next is { } offset)
        {
            var reply = await GraphTools.AnchorsOf(server.Client, ["many_"], offset, Ct);
            Assert.Equal(AnchorsFake.Many, ToolReply.Field(reply, "matched_targets"));
            Assert.InRange(Ledger(reply).Count, 1, 200);
            seen.AddRange(Ledger(reply).Select(t => (string)ToolReply.Field(t, "symbol")!));
            next = (int?)ToolReply.Field(reply, "next_target_offset");
        }

        Assert.Equal(Enumerable.Range(0, AnchorsFake.Many).Select(AnchorsFake.ManyName), seen);
    }

    // Each list names the symbol, an import's own too, so without this every import counts and queries twice.
    [Fact]
    public async Task An_import_its_symbol_also_names_is_one_target()
    {
        await using var server = await FakeServer.StartAsync<AnchorsFake>();

        var reply = await GraphTools.AnchorsOf(server.Client, ["twin"], 0, Ct);

        Assert.Equal(1, ToolReply.Field(reply, "matched_targets"));
        Assert.Single(Ledger(reply));
    }

    [Fact]
    public async Task A_target_the_row_cap_cuts_says_how_many_it_has_and_the_next_target_is_still_reachable()
    {
        await using var server = await FakeServer.StartAsync<AnchorsFake>();

        var first = await GraphTools.AnchorsOf(server.Client, ["big", "one"], 0, Ct);

        var big = Assert.Single(Ledger(first));
        Assert.Equal(AnchorsFake.BigReferences, ToolReply.Field(big, "references"));
        Assert.Equal(1000, ToolReply.Field(big, "references_returned"));
        Assert.Equal(AnchorsFake.Big, ToolReply.Field(big, "xref_address"));
        Assert.Equal(1000, Matches(first).Count);
        Assert.NotNull(ToolReply.Field(first, "notice"));

        var second = await GraphTools.AnchorsOf(server.Client, ["big", "one"], (int)ToolReply.Field(first, "next_target_offset")!, Ct);

        var one = Assert.Single(Ledger(second));
        Assert.Equal("one", ToolReply.Field(one, "symbol"));
        Assert.Equal(1, ToolReply.Field(one, "references_returned"));
        Assert.Null(ToolReply.Field(second, "next_target_offset"));
    }

    // Two targets, neither over the cap alone: the cap is on what one reply holds, not on what one target gives it.
    // Cut there, the second would be sent to xrefs, whose rows name no function, though the next reply has room
    // for all of it.
    [Fact]
    public async Task A_target_that_does_not_fit_after_the_rows_above_starts_the_next_reply_whole()
    {
        await using var server = await FakeServer.StartAsync<AnchorsFake>();

        var first = await GraphTools.AnchorsOf(server.Client, ["half_"], 0, Ct);

        Assert.Equal(AnchorsFake.HalfReferences, Matches(first).Count);
        Assert.Equal("half_a", ToolReply.Field(Assert.Single(Ledger(first)), "symbol"));
        Assert.Equal(1, ToolReply.Field(first, "next_target_offset"));
        Assert.Contains("'half_b'", (string)ToolReply.Field(first, "notice")!, StringComparison.Ordinal);

        var second = await GraphTools.AnchorsOf(server.Client, ["half_"], 1, Ct);

        var halfB = Assert.Single(Ledger(second));
        Assert.Equal("half_b", ToolReply.Field(halfB, "symbol"));
        Assert.Equal(AnchorsFake.HalfReferences, ToolReply.Field(halfB, "references_returned"));
        Assert.Null(ToolReply.Field(second, "next_target_offset"));
        Assert.Null(ToolReply.Field(second, "notice"));
    }

    // An import and its stub's symbol find one reference, and it is one row. Without the count, a target short
    // of its references would read as cut off, and send the caller paging for rows it already has.
    [Fact]
    public async Task A_reference_listed_under_an_earlier_target_is_counted_and_not_called_cut()
    {
        await using var server = await FakeServer.StartAsync<AnchorsFake>();

        var reply = await GraphTools.AnchorsOf(server.Client, ["dup"], 0, Ct);

        Assert.Equal(2, Matches(reply).Count);
        var targets = Ledger(reply);
        Assert.Equal(2, ToolReply.Field(targets[0], "references_returned"));
        Assert.Null(ToolReply.Field(targets[0], "references_listed_earlier"));
        Assert.Equal(2, ToolReply.Field(targets[1], "references"));
        Assert.Equal(0, ToolReply.Field(targets[1], "references_returned"));
        Assert.Equal(2, ToolReply.Field(targets[1], "references_listed_earlier"));
        Assert.Null(ToolReply.Field(reply, "notice"));
    }

    // With no row and no word, "nothing calls it" and "its callers are in bytes nothing decoded" were one answer (D267).
    [Theory]
    [InlineData(
        "quiet",
        0,
        1,
        "the references the program records. Code no function holds is among them, and such a row has no containing_function. " +
        "Bytes nothing has decoded make no reference, and find_undefined_code sweeps them for code; a call through a value " +
        "analysis did not resolve makes none either, and flow_gaps lists those as unresolved_call_site")]
    [InlineData(
        "no_such_name",
        0,
        0,
        "the names of the imports and symbols this program holds: none has a fragment in it, so no reference was looked up")]
    // Past the end of no match at all, every match was looked at still.
    [InlineData(
        "no_such_name",
        5,
        0,
        "the names of the imports and symbols this program holds: none has a fragment in it, so no reference was looked up")]
    public async Task An_anchors_reply_with_no_row_says_what_it_looked_in(string fragment, int offset, int matched, string scope)
    {
        await using var server = await FakeServer.StartAsync<AnchorsFake>();

        var reply = await GraphTools.AnchorsOf(server.Client, [fragment], offset, Ct);

        Assert.Empty(Matches(reply));
        Assert.Equal(matched, ToolReply.Field(reply, "matched_targets"));
        Assert.Equal(scope, ToolReply.Field(ToolReply.Field(reply, "absence")!, "scope"));
    }

    // No target of the many has a reference, so neither page has a row, and each leaves out what the other looked at.
    [Theory]
    [InlineData("one", 0, 1, null)]
    [InlineData("many_", 0, 0, 200)]
    [InlineData("many_", 200, 0, null)]
    [InlineData("quiet", 1, 0, null)]
    public async Task An_anchors_reply_with_rows_or_with_more_to_come_carries_no_absence(string fragment, int offset, int rows, int? next)
    {
        await using var server = await FakeServer.StartAsync<AnchorsFake>();

        var reply = await GraphTools.AnchorsOf(server.Client, [fragment], offset, Ct);

        Assert.Equal((rows, next), (Matches(reply).Count, (int?)ToolReply.Field(reply, "next_target_offset")));
        Assert.Null(ToolReply.Field(reply, "absence"));
    }

    // A pointer in data and a call both come with no function when no function covers the call.
    [Fact]
    public async Task An_anchor_row_says_whether_it_is_a_call()
    {
        await using var server = await FakeServer.StartAsync<AnchorsFake>();

        var row = Assert.Single(Matches(await GraphTools.AnchorsOf(server.Client, ["one"], 0, Ct)));

        Assert.Equal(true, ToolReply.Field(row, "is_call"));
    }

    // A tail call hands the target its caller's return, so the target never returns to that call site.
    [Theory]
    [InlineData("one", true)]
    [InlineData("dup", false)]
    public async Task An_anchor_row_says_whether_the_call_is_a_tail_call(string fragment, bool tail)
    {
        await using var server = await FakeServer.StartAsync<AnchorsFake>();

        var rows = Matches(await GraphTools.AnchorsOf(server.Client, [fragment], 0, Ct));

        Assert.NotEmpty(rows);
        Assert.All(rows, row => Assert.Equal(tail, ToolReply.Field(row, "tail_call")));
    }

    [Fact]
    public async Task A_program_with_no_block_of_that_name_has_no_text_bytes_rather_than_zero_of_them()
    {
        await using var server = await FakeServer.StartAsync<RawImageSurveyFake>();

        var survey = await GraphTools.SurveyOf(server.Client, null, Ct);

        Assert.Null(Memory(survey, "text_bytes"));
        Assert.Null(Memory(survey, "data_bytes"));
        Assert.Equal(3, Memory(survey, "block_count"));
        // A region mapped with nothing in it counts toward neither, even when flagged execute.
        Assert.Equal(RawImageSurveyFake.ImageSize, Memory(survey, "initialized_bytes"));
        Assert.Equal(RawImageSurveyFake.ImageSize, Memory(survey, "executable_bytes"));
    }

    [Fact]
    public async Task Undecodable_flow_targets_come_with_their_lowest_places_and_each_variant_that_decodes_them()
    {
        await using var server = await FakeServer.StartAsync<UndecodableSurveyFake>();

        var survey = await GraphTools.SurveyOf(server.Client, null, Ct);

        Assert.Equal(12, ToolReply.Field(survey, "undecodable_flow_targets"));
        var undecodable = ToolReply.Field(survey, "undecodable")!;
        Assert.Equal(["00001002", "00001010"], (IEnumerable<string>)ToolReply.Field(undecodable, "samples")!);
        Assert.Equal(
            new Dictionary<string, int> { ["SuperH:BE:32:SH-2A"] = 11, ["SuperH:BE:32:SH-1"] = 2 },
            (Dictionary<string, int>)ToolReply.Field(undecodable, "decoded_by_variants")!);
        Assert.Contains("decoded_by_variants", (string)ToolReply.Field(undecodable, "note")!, StringComparison.Ordinal);
    }

    // Fill and a context refusal were credited to a variant like any instruction it has (D199).
    [Fact]
    public async Task Undecodable_places_say_which_are_fill_and_which_a_context_setting_decodes_and_the_note_names_each()
    {
        await using var server = await FakeServer.StartAsync<UndecodableSurveyFake>();

        var survey = await GraphTools.SurveyOf(server.Client, ["SuperH4:BE:32:default"], Ct);

        var undecodable = ToolReply.Field(survey, "undecodable")!;
        Assert.Equal(3, ToolReply.Field(undecodable, "constant_fill"));
        Assert.Equal(
            new Dictionary<string, int> { ["TMode=1"] = 4 },
            (Dictionary<string, int>)ToolReply.Field(undecodable, "decoded_under_context")!);
        Assert.Equal(0, ((Dictionary<string, int>)ToolReply.Field(undecodable, "decoded_by_variants")!)["SuperH4:BE:32:default"]);
        var note = (string)ToolReply.Field(undecodable, "note")!;
        Assert.Contains("constant_fill", note, StringComparison.Ordinal);
        Assert.Contains("decoded_under_context", note, StringComparison.Ordinal);
        Assert.Contains("default context", note, StringComparison.Ordinal);
        Assert.Contains("a lead, not a verdict", note, StringComparison.Ordinal);
        // A setting that decodes the places is a lead too: the note stated it as the cause (D199).
        Assert.Contains("the refusal likely comes from the context", note, StringComparison.Ordinal);
        Assert.Contains("data decodes under another mode too", note, StringComparison.Ordinal);
        // Every place that is not fill was tried, so the counts need no bound beside them.
        Assert.Null(ToolReply.Field(undecodable, "context_tried_targets"));
        Assert.DoesNotContain("context_tried_targets", note, StringComparison.Ordinal);
    }

    // The settings are tried at a bounded number of places, and a count out of fewer read as one out of all (D199).
    [Fact]
    public async Task Context_settings_tried_at_fewer_places_than_there_are_say_at_how_many()
    {
        await using var server = await FakeServer.StartAsync(new UndecodableSurveyFake { ContextTried = 8 });

        var undecodable = ToolReply.Field(await GraphTools.SurveyOf(server.Client, null, Ct), "undecodable")!;

        Assert.Equal(8, ToolReply.Field(undecodable, "context_tried_targets"));
        Assert.Contains("context_tried_targets says", (string)ToolReply.Field(undecodable, "note")!, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_survey_carries_each_flow_count_with_its_lowest_addresses_and_drops_the_samples_of_a_zero()
    {
        await using var server = await FakeServer.StartAsync<UndecodableSurveyFake>();

        var survey = await GraphTools.SurveyOf(server.Client, null, Ct);

        Assert.Equal(5, ToolReply.Field(survey, "flows_into_instructions"));
        Assert.Equal(["00001021"], (IEnumerable<string>)ToolReply.Field(survey, "flows_into_instruction_samples")!);
        Assert.Equal(6, ToolReply.Field(survey, "misaligned_instructions"));
        var misaligned = ToolReply.Field(survey, "misaligned")!;
        Assert.Equal(2, ToolReply.Field(misaligned, "alignment"));
        Assert.Equal(["00001201"], (IEnumerable<string>)ToolReply.Field(misaligned, "samples")!);
        Assert.Equal(7, ToolReply.Field(survey, "calls_into_no_function"));
        Assert.Equal(["00001012"], (IEnumerable<string>)ToolReply.Field(survey, "calls_into_no_function_samples")!);
        Assert.Equal(["00001030"], (IEnumerable<string>)ToolReply.Field(survey, "unresolved_computed_jump_samples")!);

        await using var quiet = await FakeServer.StartAsync<SectionedSurveyFake>();
        var none = await GraphTools.SurveyOf(quiet.Client, null, Ct);
        Assert.Equal(0, ToolReply.Field(none, "misaligned_instructions"));
        Assert.Null(ToolReply.Field(none, "misaligned"));
        Assert.Null(ToolReply.Field(none, "flows_into_instruction_samples"));
        Assert.Null(ToolReply.Field(none, "calls_into_no_function_samples"));
        Assert.Null(ToolReply.Field(none, "unresolved_computed_jump_samples"));
    }

    // Code the listing holds and no function does is in no reply that goes by functions, and none said so (D266).
    [Fact]
    public async Task A_survey_words_code_no_function_holds_as_a_lead_and_drops_it_at_zero()
    {
        await using var server = await FakeServer.StartAsync<UndecodableSurveyFake>();

        var survey = await GraphTools.SurveyOf(server.Client, null, Ct);

        Assert.Equal(9, ToolReply.Field(survey, "instructions_outside_functions"));
        var outside = ToolReply.Field(survey, "code_outside_functions")!;
        Assert.Equal(2, ToolReply.Field(outside, "runs"));
        Assert.Equal(["00001100", "00001140"], (IEnumerable<string>)ToolReply.Field(outside, "samples")!);
        Assert.Equal(
            "A lead, not a verdict: each run is instructions the listing holds one after another in no function's body. A routine " +
            "nothing calls at a known address looks like this, and so do data something decoded as code, padding between functions " +
            "that was decoded, and code a function jumps to that its body leaves out. samples gives the starts of the longest " +
            "runs, longest first. listing reads a run from its start, define_function there makes it a function, and until then " +
            "decompile_all, function_fingerprints and list_functions leave it out.",
            ToolReply.Field(outside, "note"));

        // The control: functions hold every instruction, and the count alone says so.
        await using var quiet = await FakeServer.StartAsync<SectionedSurveyFake>();
        var none = await GraphTools.SurveyOf(quiet.Client, null, Ct);
        Assert.Equal(0, ToolReply.Field(none, "instructions_outside_functions"));
        Assert.Null(ToolReply.Field(none, "code_outside_functions"));
    }

    // survey_program's fields as 0.7.0 answered them: a user updating from it learns the rest from the two documents.
    private static readonly string[] SurveyFieldsOf070 = ["memory", "function_count", "symbol_count", "import_libraries", "top_functions_by_size", "note"];

    // Both documents named misaligned_instructions and neither the misaligned beside it, with the alignment and the
    // samples. A note explains itself and is not held.
    [Fact]
    public async Task Each_survey_field_new_since_0_7_0_is_named_in_the_changelog_and_in_using_md_with_the_fields_it_holds()
    {
        var root = RepoLayout.Root;
        Prerequisite.Require(root is not null, "needs this checkout's docs, beside the source this test was built from");
        // A block is one entry of the changelog, or one paragraph of using.md.
        var docs = new[]
        {
            ("CHANGELOG.md", System.Text.RegularExpressions.Regex.Split(
                File.ReadAllText(Path.Combine(root!, "CHANGELOG.md")), @"\r?\n(?=- |#)|(?:\r?\n){2,}")),
            ("docs/mcp/using.md", System.Text.RegularExpressions.Regex.Split(
                File.ReadAllText(Path.Combine(root!, "docs", "mcp", "using.md")), @"(?:\r?\n){2,}")),
        };
        await using var server = await FakeServer.StartAsync<UndecodableSurveyFake>();
        var survey = await GraphTools.SurveyOf(server.Client, null, Ct);

        static bool Names(string block, string field) =>
            System.Text.RegularExpressions.Regex.IsMatch(block, $@"`(?:[a-z_]+\.)*{System.Text.RegularExpressions.Regex.Escape(field)}`");
        static bool Prose(string field) => field == "note" || field.EndsWith("_note", StringComparison.Ordinal);

        var unnamed = new List<string>();
        foreach (var field in survey.GetType().GetProperties().Where(f => !SurveyFieldsOf070.Contains(f.Name) && !Prose(f.Name)))
        {
            // The fields of an object the survey builds, not of a list, a dictionary or a value.
            var value = field.GetValue(survey);
            List<string> held = value is not null && value.GetType().IsDefined(typeof(System.Runtime.CompilerServices.CompilerGeneratedAttribute), false)
                ? [.. value.GetType().GetProperties().Select(p => p.Name).Where(n => !Prose(n))]
                : [];
            foreach (var (doc, blocks) in docs)
            {
                var beside = blocks.Where(b => Names(b, field.Name)).ToList();
                if (beside.Count == 0)
                {
                    unnamed.Add($"{doc} never names {field.Name}");
                }
                unnamed.AddRange(held.Where(h => !beside.Any(b => Names(b, h))).Select(h => $"{doc} names {h} nowhere beside {field.Name}"));
            }
        }
        Assert.Empty(unnamed);
    }

    // "No call is recorded out of this function" stood beside a call on record to an address where no function starts (D200).
    [Fact]
    public async Task An_empty_walk_down_says_no_call_into_a_function_and_names_the_calls_no_function_takes()
    {
        await using var plain = await FakeServer.StartAsync<CallGraphFake>();
        var leaf = await Walk(plain, CallGraphFake.Leaf, "down", null);
        var said = (string)ToolReply.Field(leaf, "notice")!;
        Assert.StartsWith("no call into a function is recorded out of this function.", said, StringComparison.Ordinal);
        Assert.Contains("function with detail 'calls'", said, StringComparison.Ordinal);
        Assert.Equal(0, ToolReply.Field(leaf, "calls_into_no_function"));
        Assert.Null(ToolReply.Field(leaf, "calls_into_no_function_samples"));

        var calling = new CallGraphFake
        {
            Gaps = new FlowGapsReply { Success = true, CallsIntoNoFunction = 2, CallsIntoNoFunctionSamples = { "00005002", "00005008" } },
        };
        await using var server = await FakeServer.StartAsync(calling);
        var reply = await Walk(server, CallGraphFake.Leaf, "down", null);
        Assert.Equal(2, ToolReply.Field(reply, "calls_into_no_function"));
        Assert.Equal(["00005002", "00005008"], (IEnumerable<string>)ToolReply.Field(reply, "calls_into_no_function_samples")!);
        var notice = (string)ToolReply.Field(reply, "notice")!;
        // "code no function holds" was false of a call into the middle of a function, whose body holds the target.
        Assert.Contains("2 of its calls go to an address where no function starts, the first from 00005002", notice, StringComparison.Ordinal);
        Assert.Contains("function with detail 'calls'", notice, StringComparison.Ordinal);
        Assert.Contains("flow_gaps names the function whose body holds a target", notice, StringComparison.Ordinal);

        var path = await Walk(server, CallGraphFake.Leaf, "path", target: "third");
        Assert.Equal(2, ToolReply.Field(path, "calls_into_no_function"));
        Assert.Contains(
            "2 calls of the functions searched go to an address where no function starts",
            (string)ToolReply.Field(path, "notice")!,
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task Flow_gaps_passes_its_kinds_range_and_limit_and_gives_each_row_and_the_next_start()
    {
        await using var server = await FakeServer.StartAsync<HappyFake>();

        var reply = await GraphTools.FlowGapSitesOf(server.Client, ["call_into_no_function"], "0x2000", "0x20ff", 7, Ct);

        var sites = ((IEnumerable<object>)ToolReply.Field(reply, "sites")!).ToList();
        Assert.Equal(2, sites.Count);
        var site = sites[0];
        Assert.Equal("call_into_no_function", ToolReply.Field(site, "kind"));
        Assert.Equal("0x2000", ToolReply.Field(site, "address"));
        Assert.Equal("FUN_00002000", ToolReply.Field(site, "function"));
        Assert.Equal("00002000", ToolReply.Field(site, "function_entry"));
        Assert.Equal("0x20ff", ToolReply.Field(site, "target"));
        // The function whose body holds the target, which a call into the middle of one goes into (D200).
        Assert.Equal(
            ("FUN_00002080", "00002080"),
            (ToolReply.Field(site, "target_function"), ToolReply.Field(site, "target_function_entry")));
        Assert.Equal("limit:7", ToolReply.Field(reply, "next_start"));
        Assert.Null(ToolReply.Field(reply, "notice"));
        // A row no function holds names none, and one with no target names none.
        Assert.Null(ToolReply.Field(sites[1], "function_entry"));
        Assert.Null(ToolReply.Field(sites[1], "target"));
        Assert.Null(ToolReply.Field(sites[1], "target_function"));
    }

    // The fake stands for a sweep that read as much as one call reads: next_start was given as where it stopped, and
    // "total counts the runs up to there" was false wherever the sweep met a run past the page (D201).
    [Fact]
    public async Task A_sweep_that_stopped_short_says_where_it_stopped_apart_from_where_the_next_page_starts()
    {
        await using var server = await FakeServer.StartAsync<StoppedSweepFake>();

        var counted = await GraphTools.UndefinedCodeOf(server.Client, null, null, 3, 100, true, Ct);
        Assert.Equal(
            (14, "00003100", "00004000", false),
            (ToolReply.Field(counted, "total"), ToolReply.Field(counted, "next_start"), ToolReply.Field(counted, "stopped_at"), ToolReply.Field(counted, "complete")));
        Assert.Contains(
            "stopped at 00004000: total counts the runs from start up to there",
            (string)ToolReply.Field(counted, "notice")!,
            StringComparison.Ordinal);

        // Paging, the sweep stops at the next page: a total would be the page's own length, and no total is given.
        var paged = await GraphTools.UndefinedCodeOf(server.Client, null, null, 3, 100, false, Ct);
        Assert.Null(ToolReply.Field(paged, "total"));
        Assert.Null(ToolReply.Field(paged, "stopped_at"));
        Assert.Equal(("00003100", false), (ToolReply.Field(paged, "next_start"), ToolReply.Field(paged, "complete")));
        Assert.DoesNotContain("stopped at", (string)ToolReply.Field(paged, "notice")!, StringComparison.Ordinal);

        var none = await GraphTools.UndefinedCodeOf(server.Client, StoppedSweepFake.Barren, null, 3, 100, false, Ct);
        Assert.Empty((IEnumerable<object>)ToolReply.Field(none, "runs")!);
        Assert.Equal("00004000", ToolReply.Field(none, "next_start"));
        Assert.StartsWith(
            "no run so far: the sweep read as much as one call reads and stopped at 00004000",
            (string)ToolReply.Field(none, "notice")!,
            StringComparison.Ordinal);

        // The survey counts, with ten samples, and says where its count ends.
        var survey = await GraphTools.SurveyOf(server.Client, null, Ct);
        Assert.Equal(14, ToolReply.Field(survey, "undefined_code_runs"));
        var undefined = ToolReply.Field(survey, "undefined_code")!;
        Assert.Equal(["00003000", "limit:10"], (IEnumerable<string>)ToolReply.Field(undefined, "samples")!);
        Assert.Equal((false, "00004000"), (ToolReply.Field(undefined, "complete"), ToolReply.Field(undefined, "stopped_at")));
        var note = (string)ToolReply.Field(undefined, "note")!;
        Assert.Contains("find_undefined_code lists every run", note, StringComparison.Ordinal);
        Assert.Contains("stopped at 00004000: the count is of the runs below it", note, StringComparison.Ordinal);
    }

    // A sweep that stopped short with no run so far left a bare 0, which read as no such code anywhere (D201).
    [Fact]
    public async Task A_survey_whose_sweep_stopped_short_with_no_run_says_its_zero_is_of_a_part()
    {
        await using var server = await FakeServer.StartAsync(new StoppedSweepFake { NoRun = true });

        var survey = await GraphTools.SurveyOf(server.Client, null, Ct);

        Assert.Equal(0, ToolReply.Field(survey, "undefined_code_runs"));
        var undefined = ToolReply.Field(survey, "undefined_code")!;
        Assert.Null(ToolReply.Field(undefined, "samples"));
        Assert.Equal((false, "00004000"), (ToolReply.Field(undefined, "complete"), ToolReply.Field(undefined, "stopped_at")));
        Assert.StartsWith("No run so far, and the sweep is not whole.", (string)ToolReply.Field(undefined, "note")!, StringComparison.Ordinal);

        // The control: a sweep of the whole program that found none has nothing to say beside its 0.
        await using var whole = await FakeServer.StartAsync<SectionedSurveyFake>();
        var none = await GraphTools.SurveyOf(whole.Client, null, Ct);
        Assert.Equal(0, ToolReply.Field(none, "undefined_code_runs"));
        Assert.Null(ToolReply.Field(none, "undefined_code"));
    }

    private static int Chars(object reply) => System.Text.Json.JsonSerializer.Serialize(reply, McpJsonUtilities.DefaultOptions).Length;

    // A thousand rows of flow_gaps were 119,035 characters, past what a host shows whole (D131).
    [Fact]
    public async Task A_page_of_flow_gaps_ends_where_its_size_does_and_between_two_instructions()
    {
        await using var server = await FakeServer.StartAsync<WideRowsFake>();

        var reply = await GraphTools.FlowGapSitesOf(server.Client, null, null, null, 1000, Ct);

        var sites = ((IEnumerable<object>)ToolReply.Field(reply, "sites")!).ToList();
        Assert.InRange(Chars(reply), 1, Truncate.HostCeilingChars);
        // The fixture's premise: the size cuts inside an instruction's rows, so the page has to step back to its start.
        var fitting = SizeCut.RowsChars / (Chars(sites[0]) + 1);
        Assert.NotEqual(0, fitting % WideRowsFake.RowsOfAnInstruction);
        Assert.Equal(fitting - (fitting % WideRowsFake.RowsOfAnInstruction), sites.Count);
        Assert.Equal(WideRowsFake.Address(sites.Count / WideRowsFake.RowsOfAnInstruction), ToolReply.Field(reply, "next_start"));

        // The control: a page that fits goes whole, and its next_start is the server's.
        var few = await GraphTools.FlowGapSitesOf(server.Client, null, null, null, 30, Ct);
        Assert.Equal(30, ((IEnumerable<object>)ToolReply.Field(few, "sites")!).Count());
        Assert.Equal(WideRowsFake.Past, ToolReply.Field(few, "next_start"));
    }

    // A thousand runs were 73,535 characters (D131).
    [Fact]
    public async Task A_page_of_undefined_runs_ends_where_its_size_does_and_the_next_page_starts_at_the_first_run_left_out()
    {
        await using var server = await FakeServer.StartAsync<WideRowsFake>();

        var reply = await GraphTools.UndefinedCodeOf(server.Client, null, null, 3, 1000, false, Ct);

        var runs = ((IEnumerable<object>)ToolReply.Field(reply, "runs")!).ToList();
        Assert.InRange(Chars(reply), 1, Truncate.HostCeilingChars);
        Assert.InRange(runs.Count, 1, 999);
        Assert.Equal(WideRowsFake.Address(runs.Count), ToolReply.Field(reply, "next_start"));

        var few = await GraphTools.UndefinedCodeOf(server.Client, null, null, 3, 30, false, Ct);
        Assert.Equal(30, ((IEnumerable<object>)ToolReply.Field(few, "runs")!).Count());
        Assert.Equal(WideRowsFake.Past, ToolReply.Field(few, "next_start"));
    }

    // A census at a thousand rows a list was 139,618 to 309,528 characters (D131).
    [Fact]
    public async Task A_census_takes_a_hundred_rows_a_list_and_says_which_rows_its_size_kept_out()
    {
        await using var server = await FakeServer.StartAsync<WideRowsFake>();

        var census = await GraphTools.CensusOf(server.Client, null, null, null, "bytes", 16, 1000, Ct);

        // The fake gives as many rows a list as it was asked for.
        Assert.Equal(GraphTools.CensusRowsAtMost, ((Dictionary<string, long>)ToolReply.Field(census, "mnemonics")!).Count);
        Assert.InRange(Chars(census), 1, Truncate.HostCeilingChars);
        var variantOnly = ((IEnumerable<object>)ToolReply.Field(ToolReply.Field(census, "variant_only")!, "mnemonics")!).Count();
        var valueRanges = ((IEnumerable<object>)ToolReply.Field(ToolReply.Field(census, "loads")!, "value_ranges")!).Count();
        var leftOut = ToolReply.Field(census, "left_out_for_size")!;
        Assert.Equal(
            (GraphTools.CensusRowsAtMost - variantOnly, GraphTools.CensusRowsAtMost - valueRanges),
            (ToolReply.Field(leftOut, "variant_only"), ToolReply.Field(leftOut, "value_ranges")));
        Assert.InRange(valueRanges, 1, GraphTools.CensusRowsAtMost - 1);
        Assert.Contains("left_out_for_size", (string)ToolReply.Field(census, "notice")!, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_census_reply_carries_each_count_under_its_walk_the_values_in_hex_and_where_it_stopped()
    {
        await using var server = await FakeServer.StartAsync<HappyFake>();

        var census = await GraphTools.CensusOf(server.Client, "0x2000", "0x2fff", "SuperH:BE:32:SH-2A", "bytes", 12, 9, Ct);

        Assert.Equal("SuperH:BE:32:SH-2A", ToolReply.Field(census, "language"));
        Assert.StartsWith("bytes:", (string)ToolReply.Field(census, "walked")!, StringComparison.Ordinal);
        Assert.Equal(
            (2, 100L, 200L, 3L, 4L, 5L, 7),
            (ToolReply.Field(census, "alignment"), ToolReply.Field(census, "instructions"), ToolReply.Field(census, "instruction_bytes"),
                ToolReply.Field(census, "undecodable_bytes"), ToolReply.Field(census, "fill_bytes"), ToolReply.Field(census, "data_bytes"),
                ToolReply.Field(census, "mnemonics_total")));
        // What a walk of bytes cannot say is absent, not a zero.
        Assert.Null(ToolReply.Field(census, "misaligned_instructions"));
        Assert.Equal(new Dictionary<string, long> { ["0x2000"] = 12 }, (Dictionary<string, long>)ToolReply.Field(census, "mnemonics")!);
        var only = ToolReply.Field(census, "variant_only")!;
        Assert.Equal((8L, 9), (ToolReply.Field(only, "instructions"), ToolReply.Field(only, "mnemonics_total")));
        var row = Assert.Single((IEnumerable<object>)ToolReply.Field(only, "mnemonics")!);
        Assert.Equal(("0x2fff", 9L), (ToolReply.Field(row, "mnemonic"), ToolReply.Field(row, "count")));
        Assert.Equal(["00002100", "00002180"], (IEnumerable<string>)ToolReply.Field(row, "samples")!);
        var loads = ToolReply.Field(census, "loads")!;
        Assert.Equal((10L, 11L, 12), (ToolReply.Field(loads, "total"), ToolReply.Field(loads, "without_value"), ToolReply.Field(loads, "value_ranges_total")));
        var range = Assert.Single((IEnumerable<object>)ToolReply.Field(loads, "value_ranges")!);
        Assert.Equal(("0xffff0000", "0xffffffff", 13L), (ToolReply.Field(range, "start"), ToolReply.Field(range, "end"), ToolReply.Field(range, "loads")));
        var load = Assert.Single((IEnumerable<object>)ToolReply.Field(range, "samples")!);
        Assert.Equal(
            ("00002000", "0000200c", "0xffff8000", 4),
            (ToolReply.Field(load, "address"), ToolReply.Field(load, "read_address"), ToolReply.Field(load, "value"), ToolReply.Field(load, "size")));
        Assert.Equal("00003000", ToolReply.Field(census, "next_start"));
        Assert.Contains("stopped at 00003000: pass it as start and add the counts", (string)ToolReply.Field(census, "notice")!, StringComparison.Ordinal);
        // Rows that fit are all there, and nothing says otherwise.
        Assert.Null(ToolReply.Field(census, "left_out_for_size"));

        // A walk of the listing has the other set of counts.
        var listing = await GraphTools.CensusOf(server.Client, null, null, null, null, 16, 9, Ct);
        Assert.StartsWith("listing:", (string)ToolReply.Field(listing, "walked")!, StringComparison.Ordinal);
        Assert.Equal(6L, ToolReply.Field(listing, "misaligned_instructions"));
        Assert.Null(ToolReply.Field(listing, "fill_bytes"));
        Assert.Null(ToolReply.Field(listing, "undecodable_bytes"));
        Assert.Null(ToolReply.Field(listing, "data_bytes"));

        // The wire reads 0 as the default width, so a 0 from a caller is refused here and never becomes 16.
        foreach (var bits in new[] { 0, 65 })
        {
            var refused = await Assert.ThrowsAsync<ArgumentException>(() => GraphTools.CensusOf(server.Client, null, null, null, null, bits, 9, Ct));
            Assert.Contains("it takes 1 to 64", refused.Message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task A_program_with_named_sections_gets_their_sizes_too()
    {
        await using var server = await FakeServer.StartAsync<SectionedSurveyFake>();

        var survey = await GraphTools.SurveyOf(server.Client, null, Ct);

        Assert.Equal(4096UL, Memory(survey, "text_bytes"));
        Assert.Equal(512UL, Memory(survey, "data_bytes"));
        Assert.Equal(4608UL, Memory(survey, "initialized_bytes"));
        Assert.Equal(4096UL, Memory(survey, "executable_bytes"));
    }

    [Fact]
    public async Task A_survey_counts_imported_functions_apart_and_leaves_imported_data_out()
    {
        await using var server = await FakeServer.StartAsync<SectionedSurveyFake>();

        var survey = await GraphTools.SurveyOf(server.Client, null, Ct);

        Assert.Equal(2, ToolReply.Field(survey, "function_count"));
        Assert.Equal(2, ToolReply.Field(survey, "external_function_count"));
    }

    private static IEnumerable<object> Items(object reply) => (IEnumerable<object>)ToolReply.Field(reply, "items")!;

    private static async Task<object> Walk(
        FakeServer server, string address, string walk, int? depth = null, string? target = null, int offset = 0, int limit = 100) =>
        await GraphTools.CallGraphOf(server.Client, address, walk, depth, target, offset, limit, Ct);

    [Fact]
    public async Task Every_edge_of_a_function_wider_than_a_page_is_reached_by_following_next_offset()
    {
        await using var server = await FakeServer.StartAsync<WideCallerFake>();

        var seen = new List<string>();
        int? next = 0;
        while (next is { } offset)
        {
            var page = await Walk(server, WideCallerFake.Root, "down", offset: offset, limit: 700);
            Assert.Equal(WideCallerFake.Callees, ToolReply.Field(page, "total"));
            seen.AddRange(Items(page).Select(row => (string)ToolReply.Field(row, "to_entry")!));
            next = (int?)ToolReply.Field(page, "next_offset");
        }

        Assert.Equal(WideCallerFake.Callees, seen.Distinct().Count());
    }

    [Theory]
    [InlineData(CallGraphFake.Leaf, "down", null, "exhausted")]
    [InlineData(CallGraphFake.Main, "up", null, "exhausted")]
    [InlineData(CallGraphFake.Main, "down", 0, "depth")]
    [InlineData(CallGraphFake.Import, "down", null, "imported")]
    [InlineData(CallGraphFake.NotDisassembled, "down", null, "not_disassembled")]
    public async Task An_empty_walk_says_why(string address, string walk, int? depth, string stoppedBy)
    {
        await using var server = await FakeServer.StartAsync<CallGraphFake>();

        var reply = await Walk(server, address, walk, depth);

        Assert.Empty(Items(reply));
        Assert.Equal(stoppedBy, ToolReply.Field(reply, "stopped_by"));
        Assert.False(string.IsNullOrWhiteSpace((string?)ToolReply.Field(reply, "notice")));
    }

    // On a reply with rows the same caveat is noise (D31).
    [Fact]
    public async Task A_walk_with_rows_has_no_caveat()
    {
        await using var server = await FakeServer.StartAsync<CallGraphFake>();

        var reply = await Walk(server, CallGraphFake.Main, "down");

        Assert.NotEmpty(Items(reply));
        Assert.Null(ToolReply.Field(reply, "notice"));
    }

    [Fact]
    public async Task A_row_says_how_many_edges_the_depth_left_past_its_far_end()
    {
        await using var server = await FakeServer.StartAsync<CallGraphFake>();

        var reply = await Walk(server, CallGraphFake.Main, "down");

        var rows = Items(reply).ToDictionary(row => (string)ToolReply.Field(row, "to_entry")!);
        Assert.Equal(1, ToolReply.Field(rows[CallGraphFake.First], "edges_past_depth"));
        Assert.Null(ToolReply.Field(rows[CallGraphFake.Leaf], "edges_past_depth"));
        Assert.Equal("depth", ToolReply.Field(reply, "stopped_by"));
        Assert.Equal(1, ToolReply.Field(reply, "depth"));
        Assert.Equal(2, ToolReply.Field(reply, "unexpanded_at_depth"));
    }

    [Fact]
    public async Task A_row_gives_the_level_of_the_call_it_reads()
    {
        await using var server = await FakeServer.StartAsync<CallGraphFake>();

        var reply = await Walk(server, CallGraphFake.Main, "down", depth: 3);

        var levels = Items(reply).ToDictionary(row => (string)ToolReply.Field(row, "to_entry")!, row => ToolReply.Field(row, "level"));
        Assert.Equal(1, levels[CallGraphFake.First]);
        Assert.Equal(2, levels[CallGraphFake.Second]);
        Assert.Equal(3, levels[CallGraphFake.Third]);
    }

    [Fact]
    public async Task A_depth_past_the_ceiling_is_cut_and_the_reply_says_so()
    {
        await using var server = await FakeServer.StartAsync<CallGraphFake>();

        Assert.Equal(50, ToolReply.Field(await Walk(server, CallGraphFake.Main, "down", depth: 9999), "depth"));
    }

    // Asked at the placeholder's address, which a reference can name, the import's callers are still its callers.
    [Fact]
    public async Task A_loaders_placeholder_walks_as_the_import_it_stands_for()
    {
        await using var server = await FakeServer.StartAsync<CallGraphFake>();

        var reply = await Walk(server, CallGraphFake.Placeholder, "up");

        var row = Assert.Single(Items(reply));
        Assert.Equal(CallGraphFake.Stub, ToolReply.Field(row, "from_entry"));
        Assert.Equal(CallGraphFake.Import, ToolReply.Field(row, "to_entry"));
        Assert.Equal(true, ToolReply.Field(row, "thunk"));
    }

    [Fact]
    public async Task A_path_reached_gives_the_route_and_an_omitted_depth_does_not_stop_it_at_one_hop()
    {
        await using var server = await FakeServer.StartAsync<CallGraphFake>();

        var reply = await Walk(server, CallGraphFake.Main, "path", target: "third");

        Assert.Equal("reached", ToolReply.Field(reply, "goal_status"));
        Assert.Equal("target", ToolReply.Field(reply, "stopped_by"));
        Assert.Equal(
            [CallGraphFake.Main, CallGraphFake.First, CallGraphFake.Second, CallGraphFake.Third],
            ((System.Collections.IEnumerable)ToolReply.Field(reply, "path")!).Cast<object>().Select(step => (string)ToolReply.Field(step, "entry")!));
        Assert.Null(ToolReply.Field(reply, "notice"));
    }

    [Fact]
    public async Task A_search_the_depth_stopped_is_unknown_and_one_that_ran_out_of_edges_is_not_reached()
    {
        await using var server = await FakeServer.StartAsync<CallGraphFake>();

        var stopped = await Walk(server, CallGraphFake.Main, "path", depth: 1, target: "third");
        Assert.Equal("unknown", ToolReply.Field(stopped, "goal_status"));
        Assert.Equal("depth", ToolReply.Field(stopped, "stopped_by"));
        Assert.Equal(1, ToolReply.Field(ToolReply.Field(stopped, "explored")!, "depth_reached"));
        Assert.True((int)ToolReply.Field(stopped, "unexpanded_at_depth")! > 0);

        var exhausted = await Walk(server, CallGraphFake.Leaf, "path", target: "third");
        Assert.Equal("not_reached", ToolReply.Field(exhausted, "goal_status"));
        Assert.Equal("exhausted", ToolReply.Field(exhausted, "stopped_by"));
        Assert.Empty((System.Collections.IEnumerable)ToolReply.Field(exhausted, "path")!);
        Assert.False(string.IsNullOrWhiteSpace((string?)ToolReply.Field(exhausted, "notice")));
    }

    [Theory]
    [InlineData(1, "Raise depth")]
    [InlineData(50, "a 'down' walk")]
    public async Task A_search_the_depth_stopped_says_how_it_can_go_on(int depth, string advice)
    {
        await using var server = await FakeServer.StartAsync<ChainFake>();

        var reply = await Walk(server, ChainFake.Entry(0), "path", depth: depth, target: ChainFake.Entry(ChainFake.Length - 1));

        Assert.Equal("depth", ToolReply.Field(reply, "stopped_by"));
        Assert.Contains(advice, (string)ToolReply.Field(reply, "notice")!, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_search_that_found_no_chain_names_the_entry_it_searched_for()
    {
        await using var server = await FakeServer.StartAsync<CallGraphFake>();

        var reply = await Walk(server, CallGraphFake.DirectCaller, "path", target: CallGraphFake.PlainStub);

        Assert.Equal("not_reached", ToolReply.Field(reply, "goal_status"));
        Assert.Contains(CallGraphFake.PlainStub, (string)ToolReply.Field(reply, "notice")!, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(CallGraphFake.Import, "imported")]
    [InlineData(CallGraphFake.NotDisassembled, "not_disassembled")]
    public async Task A_search_from_a_start_with_no_code_to_follow_is_unknown(string start, string stoppedBy)
    {
        await using var server = await FakeServer.StartAsync<CallGraphFake>();

        var reply = await Walk(server, start, "path", target: "third");

        Assert.Equal("unknown", ToolReply.Field(reply, "goal_status"));
        Assert.Equal(stoppedBy, ToolReply.Field(reply, "stopped_by"));
    }

    // Past the start, a function with nothing decoded has no edge out, as a leaf has none: only reading its entry
    // tells them apart, and a leaf the search reached beside it stays a leaf.
    [Theory]
    [InlineData(CallGraphFake.GapCaller)]
    [InlineData(CallGraphFake.NotDisassembled)]
    public async Task A_search_that_meets_a_function_with_no_code_decoded_is_unknown_and_names_it(string start)
    {
        await using var server = await FakeServer.StartAsync<CallGraphFake>();

        var reply = await Walk(server, start, "path", target: "third");

        Assert.Equal("unknown", ToolReply.Field(reply, "goal_status"));
        Assert.Equal("not_disassembled", ToolReply.Field(reply, "stopped_by"));
        Assert.Equal(
            [CallGraphFake.NotDisassembled],
            ((System.Collections.IEnumerable)ToolReply.Field(reply, "functions_not_disassembled")!).Cast<object>().Select(f => (string)ToolReply.Field(f, "entry")!));
        Assert.Contains("'not_disassembled'", (string)ToolReply.Field(reply, "notice")!, StringComparison.Ordinal);
    }

    // An import of the name is listed with the functions: picking from a list that left it out gives the same
    // not_reached a turn later. A loader's placeholder is its import over again, and listed as well it doubles the count.
    [Theory]
    [InlineData(CallGraphFake.Main, "dup", new[] { CallGraphFake.FirstDup, CallGraphFake.SecondDup })]
    [InlineData(CallGraphFake.DirectCaller, "clash", new[] { CallGraphFake.ClashImport, CallGraphFake.Clash })]
    [InlineData(CallGraphFake.DirectCaller, "crowded", new[] { CallGraphFake.CrowdedImport, CallGraphFake.FirstCrowded, CallGraphFake.SecondCrowded })]
    [InlineData(CallGraphFake.DirectCaller, "versioned", new[] { CallGraphFake.FirstVersionedImport, CallGraphFake.SecondVersionedImport })]
    public async Task A_target_name_that_is_more_than_one_thing_is_refused_with_each_entry(string start, string target, string[] entries)
    {
        await using var server = await FakeServer.StartAsync<CallGraphFake>();

        var refused = await Assert.ThrowsAsync<AmbiguousFunctionNameException>(() => Walk(server, start, "path", target: target));

        Assert.Equal(entries, refused.Entries);
    }

    // A name matches exactly, as Ghidra's own lookup does: PLAIN is not the import plain.
    [Theory]
    [InlineData("no_such_thing")]
    [InlineData("PLAIN")]
    public async Task A_target_that_is_nothing_is_refused_and_does_not_read_as_not_reached(string target)
    {
        await using var server = await FakeServer.StartAsync<CallGraphFake>();

        await Assert.ThrowsAsync<McpException>(() => Walk(server, CallGraphFake.Main, "path", target: target));
    }

    // No function has the name imports hands out when it has a namespace, so an import is found as imports lists
    // it. A thunk's forward is an edge, so a stub's name finds a direct call to its import, which a search for the
    // stub alone would answer not_reached; the stub's address says which one, and is asked about that stub. An
    // import of data shares a function's name and is no function to reach.
    [Theory]
    [InlineData(CallGraphFake.Main, "shadowed", "not_reached", CallGraphFake.Shadowed)]
    [InlineData(CallGraphFake.Main, "Foo::import", "reached", CallGraphFake.Import)]
    [InlineData(CallGraphFake.Main, CallGraphFake.Import, "reached", CallGraphFake.Import)]
    [InlineData(CallGraphFake.DirectCaller, "plain", "reached", CallGraphFake.PlainImport)]
    [InlineData(CallGraphFake.DirectCaller, "scoped", "reached", CallGraphFake.ScopedImport)]
    [InlineData(CallGraphFake.DirectCaller, CallGraphFake.PlainStub, "not_reached", CallGraphFake.PlainStub)]
    [InlineData(CallGraphFake.ThunkCaller, "chained", "reached", CallGraphFake.ChainedImport)]
    [InlineData(CallGraphFake.ThunkCaller, "twin", "reached", CallGraphFake.TwinImport)]
    [InlineData(CallGraphFake.ThunkCaller, "wrapper", "not_reached", CallGraphFake.Wrapper)]
    public async Task A_target_is_the_entry_its_name_or_address_gives(string start, string target, string status, string entry)
    {
        await using var server = await FakeServer.StartAsync<CallGraphFake>();

        var reply = await Walk(server, start, "path", target: target);

        Assert.Equal(status, ToolReply.Field(reply, "goal_status"));
        Assert.Equal(entry, ToolReply.Field(ToolReply.Field(reply, "target")!, "entry"));
    }

    [Theory]
    [InlineData("sideways", null)]
    [InlineData("path", null)]
    [InlineData("path", " ")]
    [InlineData("up", "third")]
    [InlineData("down", "third")]
    public async Task A_call_that_asks_nothing_coherent_is_refused_before_any_session_is_touched(string direction, string? target) =>
        // A null manager: reaching it would be a NullReferenceException, not this refusal.
        await Assert.ThrowsAsync<McpException>(
            () => GraphTools.CallGraph(null!, "prog_1", "0x1000", direction, target: target, ct: Ct));

    [Fact]
    public async Task A_fingerprint_reports_the_callees_and_what_was_masked()
    {
        await using var server = await FakeServer.StartAsync<ListedFunctionFake>();

        var print = await GraphTools.FingerprintOf(server.Client, "0x1000", Ct);

        Assert.Equal(4, ToolReply.Field(print, "instruction_count"));
        Assert.Equal(3, ToolReply.Field(print, "callee_count"));
        Assert.Equal(["helper"], (IEnumerable<string>)ToolReply.Field(print, "named_callees")!);
        // What the engine masked, and the bracketed plain number it leaves to this side.
        Assert.Equal(3, ToolReply.Field(print, "masked_operands"));
        Assert.StartsWith("v2:", (string)ToolReply.Field(print, "code_hash")!, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_fingerprint_as_an_entry_is_the_flow_bodys_and_says_no_function_holds_it()
    {
        await using var server = await FakeServer.StartAsync<HappyFake>();

        var print = await GraphTools.FingerprintFromAddressOf(server.Client, "0x2000", Ct);

        Assert.Equal("00002000", ToolReply.Field(print, "entry"));
        Assert.Equal(true, ToolReply.Field(print, "no_function"));
        Assert.Equal(8ul, ToolReply.Field(print, "size"));
        Assert.Equal(2, ToolReply.Field(print, "instruction_count"));
        Assert.StartsWith("v2:", (string)ToolReply.Field(print, "code_hash")!, StringComparison.Ordinal);
        Assert.StartsWith("b1:", (string)ToolReply.Field(print, "instruction_bytes_hash")!, StringComparison.Ordinal);
        Assert.Equal(2, ToolReply.Field(print, "callee_count"));
        Assert.Equal(["helper"], (IEnumerable<string>)ToolReply.Field(print, "named_callees")!);
        Assert.Equal(1, ToolReply.Field(print, "decoded_instructions"));
        var stop = Assert.Single((IEnumerable<object>)ToolReply.Field(print, "decoding_stopped")!);
        Assert.Equal("00002012", ToolReply.Field(stop, "at"));
        Assert.Contains("nothing was written", (string)ToolReply.Field(print, "note")!, StringComparison.Ordinal);
    }

    // call_graph and function_fingerprint read the place they are given as every tool that acts on a function does (D228):
    // a value that starts with 0x is an address, though a function has it for a name, and any other a name first.
    [Theory]
    [InlineData("0x0000dead", "at_0000dead", "0000dead")]
    [InlineData("dead", "dead", NamedOrPlacedFake.Named)]
    public async Task Call_graph_and_a_fingerprint_take_a_name_and_read_0x_as_an_address(string address, string name, string entry)
    {
        await using var server = await FakeServer.StartAsync<NamedOrPlacedFake>();

        var root = ToolReply.Field(await Walk(server, address, "down"), "root")!;
        var print = await GraphTools.FingerprintOf(server.Client, address, Ct);

        Assert.Equal((name, entry), ((string)ToolReply.Field(root, "name")!, (string)ToolReply.Field(root, "entry")!));
        Assert.Equal((name, entry), ((string)ToolReply.Field(print, "name")!, (string)ToolReply.Field(print, "entry")!));
    }

    // A function's fingerprint carries both hashes, and the bytes one is of the instructions' bytes.
    [Fact]
    public async Task A_fingerprint_carries_the_hash_of_its_instruction_bytes()
    {
        await using var server = await FakeServer.StartAsync<ListedFunctionFake>();

        var print = await GraphTools.FingerprintOf(server.Client, "0x1000", Ct);

        // In address order, and an instruction that came with no bytes adds none.
        var expected = "b1:" + Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData([0xE8, 0xFB, 0x0F, 0x00, 0x00, 0xA1, 0x00, 0x40, 0x40, 0x00]))[..16];
        Assert.Equal(expected, ToolReply.Field(print, "instruction_bytes_hash"));
    }

    // With no masked text every function of one length would hash alike, and equal reads as the same code.
    [Fact]
    public async Task A_fingerprint_from_a_server_older_than_the_client_is_refused()
    {
        await using var server = await FakeServer.StartAsync<UnmaskedInstructionsFake>();

        await Assert.ThrowsAsync<McpException>(() => GraphTools.FingerprintOf(server.Client, "0x1000", Ct));
    }

    // The lookup by address finds an imported function, which has no code here, and the instruction read
    // then dies on an empty body. Callees of 0 beside it would read as a leaf.
    [Fact]
    public async Task A_fingerprint_of_an_imported_function_is_refused_with_the_reason()
    {
        await using var server = await FakeServer.StartAsync<ImportedFunctionFake>();

        var refused = await Assert.ThrowsAsync<McpException>(
            () => GraphTools.FingerprintOf(server.Client, "EXTERNAL:00000001", Ct));

        Assert.Contains("imported_fn", refused.Message, StringComparison.Ordinal);
        Assert.Contains("no code", refused.Message, StringComparison.Ordinal);
    }

    // A hash of no text is a normal-looking value, and callee_count 0 beside it reads as a leaf.
    [Fact]
    public async Task A_fingerprint_of_a_function_with_no_instructions_is_refused_with_the_reason()
    {
        await using var server = await FakeServer.StartAsync<UndisassembledFunctionFake>();

        var refused = await Assert.ThrowsAsync<McpException>(() => GraphTools.FingerprintOf(server.Client, "0x1000", Ct));

        Assert.Contains("not_yet_code", refused.Message, StringComparison.Ordinal);
        Assert.Contains("no instructions", refused.Message, StringComparison.Ordinal);
    }
}

/// <summary>
/// main calls first, leaf, two functions named dup, and a stub; first calls second calls third. The stub is
/// a thunk of an import, and a loader's placeholder stands for that import. One function has no instructions.
/// direct_caller calls imports with no stub on the way, and some names are both a function's and an import's.
/// thunk_caller calls straight to an import behind a stub of a stub, to an import two stubs named twin stand for,
/// and to the function a thunk named wrapper forwards to.
/// </summary>
internal sealed class CallGraphFake : CurrentWireFake
{
    public FlowGapsReply Gaps { get; init; } = new() { Success = true };

    public override Task<FlowGapsReply> GetFlowGaps(FlowGapsRequest request, ServerCallContext context) =>
        Task.FromResult(Gaps);

    public const string Main = "00001000";
    public const string First = "00002000";
    public const string Second = "00003000";
    public const string Third = "00004000";
    public const string Leaf = "00005000";
    public const string FirstDup = "00006000";
    public const string SecondDup = "00007000";
    public const string Stub = "00008000";
    public const string NotDisassembled = "00009000";
    public const string Placeholder = "00a00000";
    public const string Import = "EXTERNAL:00000001";
    public const string DirectCaller = "0000a000";
    public const string PlainStub = "0000b000";
    public const string PlainImport = "EXTERNAL:00000002";
    public const string ScopedStub = "0000f000";
    public const string ScopedImport = "EXTERNAL:00000005";
    public const string Clash = "0000c000";
    public const string ClashImport = "EXTERNAL:00000003";
    public const string FirstCrowded = "0000d000";
    public const string SecondCrowded = "0000e000";
    public const string CrowdedImport = "EXTERNAL:00000004";
    public const string ThunkCaller = "00010000";
    public const string Chained = "00011000";
    public const string ChainedInner = "00012000";
    public const string ChainedImport = "EXTERNAL:00000006";
    public const string FirstTwin = "00013000";
    public const string SecondTwin = "00014000";
    public const string TwinImport = "EXTERNAL:00000007";
    public const string Wrapper = "00015000";
    public const string Wrapped = "00016000";
    public const string Shadowed = "00017000";
    public const string ShadowedData = "EXTERNAL:00000008";
    public const string FirstVersionedImport = "EXTERNAL:00000009";
    public const string SecondVersionedImport = "EXTERNAL:0000000a";
    public const string GapCaller = "00018000";

    // A loader's placeholder for each of these imports, which list_functions leaves out.
    private static readonly (string Name, string Entry, string Import)[] Placeholders =
    [
        ("import", Placeholder, Import),
        ("versioned", "00a10000", FirstVersionedImport),
        ("versioned", "00a20000", SecondVersionedImport),
    ];

    private static readonly FunctionInfo[] Functions =
    [
        Fn("main", Main, ("first", First), ("leaf", Leaf), ("dup", FirstDup), ("dup", SecondDup), ("import", Stub)),
        Fn("first", First, ("second", Second)),
        Fn("second", Second, ("third", Third)),
        Fn("third", Third),
        Fn("leaf", Leaf),
        Fn("dup", FirstDup),
        Fn("dup", SecondDup),
        new FunctionInfo { Name = "import", EntryAddress = Stub, IsThunk = true, ThunkTargetName = "import", ThunkTargetEntry = Import },
        Fn("not_disassembled", NotDisassembled),
        Fn("direct_caller", DirectCaller, ("plain", PlainImport), ("scoped", ScopedImport), ("clash", ClashImport)),
        new FunctionInfo { Name = "plain", EntryAddress = PlainStub, IsThunk = true, ThunkTargetName = "plain", ThunkTargetEntry = PlainImport },
        new FunctionInfo { Name = "scoped", EntryAddress = ScopedStub, IsThunk = true, ThunkTargetName = "scoped", ThunkTargetEntry = ScopedImport },
        Fn("clash", Clash),
        Fn("crowded", FirstCrowded),
        Fn("crowded", SecondCrowded),
        Fn("thunk_caller", ThunkCaller, ("chained", ChainedImport), ("twin", TwinImport), ("wrapped", Wrapped)),
        Thunk("chained", Chained, "chained_inner", ChainedInner),
        Thunk("chained_inner", ChainedInner, "chained", ChainedImport),
        Thunk("twin", FirstTwin, "twin", TwinImport),
        Thunk("twin", SecondTwin, "twin", TwinImport),
        Thunk("wrapper", Wrapper, "wrapped", Wrapped),
        Fn("wrapped", Wrapped),
        Fn("shadowed", Shadowed),
        Fn("gap_caller", GapCaller, ("not_disassembled", NotDisassembled), ("leaf", Leaf)),
    ];

    private static FunctionInfo Thunk(string name, string entry, string targetName, string targetEntry) => new()
    {
        Name = name,
        EntryAddress = entry,
        IsThunk = true,
        ThunkTargetName = targetName,
        ThunkTargetEntry = targetEntry,
    };

    private static FunctionInfo Fn(string name, string entry, params (string Name, string Entry)[] calls) => new()
    {
        Name = name,
        EntryAddress = entry,
        Calls = { calls.Select(c => c.Name) },
        CallEntries = { calls.Select(c => c.Entry) },
    };

    public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListFunctionsReply { Success = true, Functions = { Functions } });

    public override Task<FunctionDetailReply> GetFunction(FunctionRequest request, ServerCallContext context)
    {
        // As the server does: a placeholder answers to its name only where no defined function has it.
        var sharing = Functions.Where(f => f.Name == request.Name).Select(f => f.EntryAddress).ToList();
        if (sharing.Count == 0)
        {
            sharing = [.. Placeholders.Where(p => p.Name == request.Name).Select(p => p.Entry)];
        }
        if (sharing.Count > 1)
        {
            return Task.FromResult(new FunctionDetailReply { Success = false, Error = "several of them", AmbiguousEntries = { sharing } });
        }
        var address = request.Address.StartsWith("0x", StringComparison.Ordinal) ? request.Address[2..] : request.Address;
        var placeholder = Placeholders.FirstOrDefault(p => p.Entry == address);
        if (placeholder.Name is not null)
        {
            return Task.FromResult(Found(new Protocol.FunctionDetail { Name = placeholder.Name, EntryAddress = placeholder.Entry, ThunkTargetEntry = placeholder.Import }));
        }
        if (address == Import)
        {
            return Task.FromResult(Found(new Protocol.FunctionDetail { Name = "import", EntryAddress = Import }));
        }
        var listed = Functions.FirstOrDefault(f => f.EntryAddress == address || (request.Name.Length > 0 && f.Name == request.Name));
        return Task.FromResult(listed is null
            ? new FunctionDetailReply { Success = false, Error = "no function found" }
            : Found(new Protocol.FunctionDetail { Name = listed.Name, EntryAddress = listed.EntryAddress, ThunkTargetEntry = listed.ThunkTargetEntry }));
    }

    private static FunctionDetailReply Found(Protocol.FunctionDetail detail) => new() { Success = true, Function = detail };

    // As the server reads the listing: asked for a count at an entry with nothing decoded, it gives the next
    // instruction past it.
    public override Task<InstructionsReply> GetInstructions(InstructionsRequest request, ServerCallContext context)
    {
        var reply = new InstructionsReply { Success = true };
        if (request.Address != NotDisassembled)
        {
            reply.Instructions.Add(new Protocol.Instruction { Address = request.Address, Representation = "RET" });
        }
        else if (request.MaxInstructions > 0)
        {
            reply.Instructions.Add(new Protocol.Instruction { Address = DirectCaller, Representation = "RET" });
        }
        return Task.FromResult(reply);
    }

    public override Task<ListImportsReply> ListImports(ListImportsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListImportsReply
        {
            Success = true,
            Imports =
            {
                new ImportInfo { Name = "Foo::import", Library = "a.so", ExternalAddress = Import, IsFunction = true },
                new ImportInfo { Name = "plain", Library = "a.so", ExternalAddress = PlainImport, IsFunction = true },
                new ImportInfo { Name = "Foo::scoped", Library = "a.so", ExternalAddress = ScopedImport, IsFunction = true },
                new ImportInfo { Name = "clash", Library = "a.so", ExternalAddress = ClashImport, IsFunction = true },
                new ImportInfo { Name = "crowded", Library = "a.so", ExternalAddress = CrowdedImport, IsFunction = true },
                new ImportInfo { Name = "Foo::chained", Library = "a.so", ExternalAddress = ChainedImport, IsFunction = true },
                new ImportInfo { Name = "Foo::twin", Library = "a.so", ExternalAddress = TwinImport, IsFunction = true },
                new ImportInfo { Name = "shadowed", Library = "a.so", ExternalAddress = ShadowedData, IsFunction = false },
                new ImportInfo { Name = "versioned", Library = "a.so", ExternalAddress = FirstVersionedImport, IsFunction = true },
                new ImportInfo { Name = "versioned", Library = "b.so", ExternalAddress = SecondVersionedImport, IsFunction = true },
            },
        });
}

internal sealed class ChainFake : CurrentWireFake
{
    public const int Length = 60;

    public static string Entry(int index) => (0x1000 + (index * 0x10)).ToString("x8", System.Globalization.CultureInfo.InvariantCulture);

    public override Task<FlowGapsReply> GetFlowGaps(FlowGapsRequest request, ServerCallContext context) =>
        Task.FromResult(new FlowGapsReply { Success = true });

    public override Task<ListImportsReply> ListImports(ListImportsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListImportsReply { Success = true });

    // A name finds no function but by its name, as on the engine, where call_graph tries a value without 0x as one first.
    public override Task<FunctionDetailReply> GetFunction(FunctionRequest request, ServerCallContext context) =>
        Task.FromResult(request.Name.Length > 0 && !request.Name.StartsWith("f_", StringComparison.Ordinal)
            ? new FunctionDetailReply { Success = false, Error = "no function found" }
            : new FunctionDetailReply
            {
                Success = true,
                Function = request.Name.Length > 0
                    ? new Protocol.FunctionDetail { Name = request.Name, EntryAddress = request.Name[2..] }
                    : new Protocol.FunctionDetail { Name = "f_" + request.Address, EntryAddress = request.Address },
            });

    public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListFunctionsReply
        {
            Success = true,
            Functions =
            {
                Enumerable.Range(0, Length).Select(i => new FunctionInfo
                {
                    Name = "f_" + Entry(i),
                    EntryAddress = Entry(i),
                    Calls = { i + 1 < Length ? ["f_" + Entry(i + 1)] : Array.Empty<string>() },
                    CallEntries = { i + 1 < Length ? [Entry(i + 1)] : Array.Empty<string>() },
                }),
            },
        });
}

internal sealed class WideCallerFake : CurrentWireFake
{
    public override Task<FlowGapsReply> GetFlowGaps(FlowGapsRequest request, ServerCallContext context) =>
        Task.FromResult(new FlowGapsReply { Success = true });

    public const string Root = "00001000";
    public const int Callees = 1200;

    public override Task<FunctionDetailReply> GetFunction(FunctionRequest request, ServerCallContext context) =>
        Task.FromResult(new FunctionDetailReply
        {
            Success = true,
            Function = new Protocol.FunctionDetail { Name = "wide", EntryAddress = Root },
        });

    public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context)
    {
        var entries = Enumerable.Range(0, Callees).Select(i => (0x10000 + i).ToString("x8", System.Globalization.CultureInfo.InvariantCulture)).ToList();
        return Task.FromResult(new ListFunctionsReply
        {
            Success = true,
            Functions =
            {
                new FunctionInfo { Name = "wide", EntryAddress = Root, Calls = { entries.Select(e => "FUN_" + e) }, CallEntries = { entries } },
            },
        });
    }
}

internal abstract class SurveyFake : CurrentWireFake
{
    public override Task<FlowGapsReply> GetFlowGaps(FlowGapsRequest request, ServerCallContext context) =>
        Task.FromResult(new FlowGapsReply { Success = true });

    public override Task<UndefinedCodeReply> FindUndefinedCode(UndefinedCodeRequest request, ServerCallContext context) =>
        Task.FromResult(new UndefinedCodeReply { Success = true, Complete = true });

    protected abstract MemoryBlockInfo[] Blocks { get; }

    public override Task<ListMemoryBlocksReply> ListMemoryBlocks(ListMemoryBlocksRequest request, ServerCallContext context) =>
        Task.FromResult(new ListMemoryBlocksReply { Success = true, Blocks = { Blocks } });

    public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListFunctionsReply
        {
            Success = true,
            Functions =
            {
                new FunctionInfo { Name = "small", EntryAddress = "00001000", Size = 8 },
                new FunctionInfo { Name = "big", EntryAddress = "00002000", Size = 800 },
            },
        });

    public override Task<ListSymbolsReply> ListSymbols(ListSymbolsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListSymbolsReply { Success = true });

    public override Task<ListImportsReply> ListImports(ListImportsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListImportsReply
        {
            Success = true,
            Imports =
            {
                new ImportInfo { Name = "OpenThing", Library = "a.dll", ExternalAddress = "EXTERNAL:00000001", IsFunction = true },
                new ImportInfo { Name = "CloseThing", Library = "a.dll", ExternalAddress = "EXTERNAL:00000002", IsFunction = true },
                new ImportInfo { Name = "some_data", Library = "a.dll", ExternalAddress = "EXTERNAL:00000003", IsFunction = false },
            },
        });
}

/// <summary>
/// A sweep for undefined code that did not reach the end of its range: asked to count, it read as much as one call
/// reads, far past its page; paging, it stopped at the first run off the page.
/// </summary>
internal sealed class StoppedSweepFake : SurveyFake
{
    public const string Barren = "0x9000";

    /// <summary>True for a sweep that met no run anywhere before it stopped.</summary>
    public bool NoRun { get; init; }

    protected override MemoryBlockInfo[] Blocks => [new() { Name = "ram", Size = 4096, Initialized = true, Execute = true }];

    public override Task<UndefinedCodeReply> FindUndefinedCode(UndefinedCodeRequest request, ServerCallContext context)
    {
        var reply = new UndefinedCodeReply { Success = true, Complete = false, NextStart = "00004000", StoppedAt = "00004000" };
        if (request.Start != Barren && !NoRun)
        {
            reply.Runs.Add(new Protocol.UndefinedCodeRun { Address = "00003000", Length = 6, Instructions = 3, EndsWith = "return" });
            reply.Runs.Add(new Protocol.UndefinedCodeRun { Address = $"limit:{request.Limit}", Length = 6, Instructions = 3, EndsWith = "return" });
            reply.NextStart = "00003100";
            (reply.Total, reply.StoppedAt) = request.CountAll ? (14u, "00004000") : (2u, "00003100");
        }
        return Task.FromResult(reply);
    }
}

/// <summary>Walks that give every row asked for, each about as wide as a row gets: what a count of rows does not bound.</summary>
internal sealed class WideRowsFake : CurrentWireFake
{
    public const int RowsOfAnInstruction = 3;

    public const string Past = "0000f000";

    private static readonly string Wide = new('n', 120);

    public static string Address(int row) => (0x1000 + row).ToString("x8", System.Globalization.CultureInfo.InvariantCulture);

    public override Task<FlowGapSitesReply> ListFlowGapSites(FlowGapSitesRequest request, ServerCallContext context)
    {
        var reply = new FlowGapSitesReply { Success = true, NextStart = Past };
        reply.Sites.AddRange(Enumerable.Range(0, (int)request.Limit).Select(row => new Protocol.FlowGapSite
        {
            Kind = "call_into_no_function",
            Address = Address(row / RowsOfAnInstruction),
            FunctionEntry = "00001000",
            FunctionName = Wide,
            Target = "00002002",
            TargetFunctionEntry = "00002000",
            TargetFunctionName = Wide,
        }));
        return Task.FromResult(reply);
    }

    public override Task<UndefinedCodeReply> FindUndefinedCode(UndefinedCodeRequest request, ServerCallContext context)
    {
        var reply = new UndefinedCodeReply { Success = true, Complete = false, NextStart = Past, StoppedAt = Past, Total = request.Limit };
        reply.Runs.AddRange(Enumerable.Range(0, (int)request.Limit).Select(row => new Protocol.UndefinedCodeRun
        {
            Address = Address(row),
            Length = 8192,
            Instructions = 4096,
            EndsWith = "computed_jump",
        }));
        return Task.FromResult(reply);
    }

    public override Task<InstructionCensusReply> GetInstructionCensus(InstructionCensusRequest request, ServerCallContext context)
    {
        var rows = (int)request.Limit;
        var reply = new InstructionCensusReply
        {
            Success = true,
            LanguageId = "SuperH:BE:32:SH-2A",
            Walk = "bytes",
            Alignment = 2,
            Instructions = 1_000_000,
            MnemonicsTotal = 400,
            VariantOnlyInstructions = 50_000,
            VariantOnlyMnemonics = 300,
            Loads = 90_000,
            ValueRangesTotal = 5_000,
        };
        reply.Mnemonics.AddRange(Enumerable.Range(0, rows).Select(row => new Protocol.CensusMnemonic { Mnemonic = $"mnemonic.{row}", Count = 1_000_000 }));
        reply.VariantOnly.AddRange(Enumerable.Range(0, rows).Select(row => new Protocol.CensusMnemonic
        {
            Mnemonic = $"mnemonic.{row}",
            Count = 1_000_000,
            Samples = { Enumerable.Range(0, 10).Select(Address) },
        }));
        reply.ValueRanges.AddRange(Enumerable.Range(0, rows).Select(row => new Protocol.CensusValueRange
        {
            Start = 0xFFFF_FFFF_0000_0000 + ((ulong)row << 16),
            End = 0xFFFF_FFFF_0000_FFFF + ((ulong)row << 16),
            Loads = 1_000_000,
            Samples =
            {
                Enumerable.Range(0, 5).Select(load => new Protocol.CensusLoad
                {
                    Address = Address(load),
                    ReadAddress = Address(load + 0x100),
                    Value = 0xFFFF_FFFF_0000_0000 + ((ulong)row << 16) + (ulong)load,
                    Size = 4,
                }),
            },
        }));
        return Task.FromResult(reply);
    }
}

/// <summary>Named as a raw loader names things: one image, and mapped regions with nothing in them.</summary>
internal sealed class RawImageSurveyFake : SurveyFake
{
    public const ulong ImageSize = 524288;

    protected override MemoryBlockInfo[] Blocks =>
    [
        new() { Name = "ram", Size = ImageSize, Initialized = true, Execute = true },
        new() { Name = "io", Size = 4096, Initialized = false, Execute = false },
        new() { Name = "codebyte", Size = 65536, Initialized = false, Execute = true },
    ];
}

internal sealed class UndecodableSurveyFake : SurveyFake
{
    /// <summary>At how many of the places the context settings were tried: by default at each that is not fill.</summary>
    public uint ContextTried { get; init; } = 9;

    protected override MemoryBlockInfo[] Blocks => [new() { Name = "ram", Size = 4096, Initialized = true, Execute = true }];

    public override Task<FlowGapsReply> GetFlowGaps(FlowGapsRequest request, ServerCallContext context)
    {
        var reply = new FlowGapsReply
        {
            Success = true,
            UndecodableFlowTargets = 12,
            UndecodableFlowSamples = { "00001002", "00001010" },
            DecodedByVariants =
            {
                new Protocol.VariantDecodes { LanguageId = "SuperH:BE:32:SH-2A", FlowTargets = 11 },
                new Protocol.VariantDecodes { LanguageId = "SuperH:BE:32:SH-1", FlowTargets = 2 },
            },
            UndecodableFillTargets = 3,
            DecodedUnderContext = { new Protocol.ContextDecodes { Field = "TMode", Value = 1, FlowTargets = 4 } },
            ContextTriedTargets = ContextTried,
            FlowsIntoInstructions = 5,
            FlowsIntoInstructionSamples = { "00001021" },
            MisalignedInstructions = 6,
            MisalignedInstructionSamples = { "00001201" },
            InstructionAlignment = 2,
            CallsIntoNoFunction = 7,
            CallsIntoNoFunctionSamples = { "00001012" },
            UnresolvedComputedJumps = 1,
            UnresolvedComputedJumpSamples = { "00001030" },
            InstructionsOutsideFunctions = 9,
            RunsOutsideFunctions = 2,
            RunsOutsideFunctionsSamples = { "00001100", "00001140" },
        };
        reply.DecodedByVariants.AddRange(request.LanguageIds.Select(id => new Protocol.VariantDecodes { LanguageId = id, FlowTargets = 0 }));
        return Task.FromResult(reply);
    }
}

internal sealed class SectionedSurveyFake : SurveyFake
{
    protected override MemoryBlockInfo[] Blocks =>
    [
        new() { Name = ".text", Size = 4096, Initialized = true, Execute = true },
        new() { Name = ".data", Size = 512, Initialized = true, Execute = false },
        new() { Name = ".bss", Size = 128, Initialized = false, Execute = false },
    ];
}

internal sealed class ListedFunctionFake : CurrentWireFake
{
    public override Task<FlowGapsReply> GetFlowGaps(FlowGapsRequest request, ServerCallContext context) =>
        Task.FromResult(new FlowGapsReply { Success = true });

    public override Task<FunctionDetailReply> GetFunction(FunctionRequest request, ServerCallContext context) =>
        Task.FromResult(new FunctionDetailReply
        {
            Success = true,
            Function = new Protocol.FunctionDetail { Name = "fn", EntryAddress = "00001000", Size = 16 },
        });

    public override Task<InstructionsReply> GetInstructions(InstructionsRequest request, ServerCallContext context) =>
        Task.FromResult(new InstructionsReply
        {
            Success = true,
            Instructions =
            {
                new Protocol.Instruction { Representation = "PUSH EBP", MaskedRepresentation = "PUSH EBP" },
                new Protocol.Instruction
                {
                    Representation = "CALL 0x00402000", MaskedRepresentation = "CALL ADDR", RawBytes = Google.Protobuf.ByteString.CopyFrom(0xE8, 0xFB, 0x0F, 0x00, 0x00),
                },
                new Protocol.Instruction
                {
                    Representation = "MOV EAX,dword ptr [0x00404000]",
                    MaskedRepresentation = "MOV EAX,dword ptr [ADDR]",
                    RawBytes = Google.Protobuf.ByteString.CopyFrom(0xA1, 0x00, 0x40, 0x40, 0x00),
                },
                new Protocol.Instruction { Representation = "LEA EAX,[0x404000]", MaskedRepresentation = "LEA EAX,[0x404000]" },
            },
        });

    public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListFunctionsReply
        {
            Success = true,
            Functions = { new FunctionInfo { Name = "fn", EntryAddress = "00001000", Calls = { "FUN_00003000", "helper", "thunk_FUN_00005000" }, CallEntries = { "00003000", "00004000", "00005000" } } },
        });
}

/// <summary>
/// A function at any address asked for, named for it, and one named dead at <see cref="Named"/>, which a name lookup of
/// 0x0000dead finds too: the engine looks a name up as it is given.
/// </summary>
internal sealed class NamedOrPlacedFake : CurrentWireFake
{
    public const string Named = "00009000";
    private const string Placed = "0000dead";

    public override Task<FlowGapsReply> GetFlowGaps(FlowGapsRequest request, ServerCallContext context) =>
        Task.FromResult(new FlowGapsReply { Success = true });

    public override Task<FunctionDetailReply> GetFunction(FunctionRequest request, ServerCallContext context)
    {
        var (name, entry) = request.Name is "dead" or "0x0000dead"
            ? ("dead", Named)
            : request.Name.Length == 0 && request.Address.Replace("0x", "", StringComparison.Ordinal).PadLeft(8, '0') == Placed
                ? ("at_" + Placed, Placed)
                : (null, null);
        return Task.FromResult(name is null
            ? new FunctionDetailReply { Success = false, Error = "no function found" }
            : new FunctionDetailReply { Success = true, Function = new Protocol.FunctionDetail { Name = name, EntryAddress = entry, Size = 2 } });
    }

    public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListFunctionsReply
        {
            Success = true,
            Functions = { new FunctionInfo { Name = "dead", EntryAddress = Named }, new FunctionInfo { Name = "at_" + Placed, EntryAddress = Placed } },
        });

    public override Task<InstructionsReply> GetInstructions(InstructionsRequest request, ServerCallContext context) =>
        Task.FromResult(new InstructionsReply
        {
            Success = true,
            Instructions = { new Protocol.Instruction { Address = request.Address, Representation = "RTS", MaskedRepresentation = "RTS" } },
        });
}

internal sealed class UnmaskedInstructionsFake : CurrentWireFake
{
    public override Task<FlowGapsReply> GetFlowGaps(FlowGapsRequest request, ServerCallContext context) =>
        Task.FromResult(new FlowGapsReply { Success = true });

    public override Task<FunctionDetailReply> GetFunction(FunctionRequest request, ServerCallContext context) =>
        Task.FromResult(new FunctionDetailReply
        {
            Success = true,
            Function = new Protocol.FunctionDetail { Name = "fn", EntryAddress = "00001000", Size = 1 },
        });

    public override Task<InstructionsReply> GetInstructions(InstructionsRequest request, ServerCallContext context) =>
        Task.FromResult(new InstructionsReply { Success = true, Instructions = { new Protocol.Instruction { Representation = "RET" } } });

    public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListFunctionsReply { Success = true, Functions = { new FunctionInfo { Name = "fn", EntryAddress = "00001000" } } });
}

internal sealed class UndisassembledFunctionFake : CurrentWireFake
{
    public override Task<FlowGapsReply> GetFlowGaps(FlowGapsRequest request, ServerCallContext context) =>
        Task.FromResult(new FlowGapsReply { Success = true });

    public override Task<FunctionDetailReply> GetFunction(FunctionRequest request, ServerCallContext context) =>
        Task.FromResult(new FunctionDetailReply
        {
            Success = true,
            Function = new Protocol.FunctionDetail { Name = "not_yet_code", EntryAddress = "00001000", Size = 1 },
        });

    public override Task<InstructionsReply> GetInstructions(InstructionsRequest request, ServerCallContext context) =>
        Task.FromResult(new InstructionsReply { Success = true });

    public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListFunctionsReply
        {
            Success = true,
            Functions = { new FunctionInfo { Name = "not_yet_code", EntryAddress = "00001000", Size = 1 } },
        });
}

internal sealed class ImportedFunctionFake : CurrentWireFake
{
    public override Task<FlowGapsReply> GetFlowGaps(FlowGapsRequest request, ServerCallContext context) =>
        Task.FromResult(new FlowGapsReply { Success = true });

    public override Task<FunctionDetailReply> GetFunction(FunctionRequest request, ServerCallContext context) =>
        Task.FromResult(new FunctionDetailReply
        {
            Success = true,
            Function = new Protocol.FunctionDetail { Name = "imported_fn", EntryAddress = "EXTERNAL:00000001" },
        });

    public override Task<InstructionsReply> GetInstructions(InstructionsRequest request, ServerCallContext context) =>
        Task.FromResult(new InstructionsReply { Success = false, Error = "NullPointerException: end is null" });

    public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListFunctionsReply
        {
            Success = true,
            Functions = { new FunctionInfo { Name = "another", EntryAddress = "00001000" } },
        });
}

/// <summary>Imports with known numbers of references, and one stub symbol that finds the same references as its import.</summary>
internal sealed class AnchorsFake : CurrentWireFake
{
    public override Task<FlowGapsReply> GetFlowGaps(FlowGapsRequest request, ServerCallContext context) =>
        Task.FromResult(new FlowGapsReply { Success = true });

    public const int Many = 250;
    public const int BigReferences = 1500;
    public const int HalfReferences = 600;
    public const string Quiet = "EXTERNAL:00000001";
    public const string Big = "EXTERNAL:00000002";
    public const string One = "EXTERNAL:00000003";
    private const string Dup = "EXTERNAL:00000004";
    private const string DupStub = "00009000";
    private const string Twin = "EXTERNAL:00000005";
    private const string HalfA = "EXTERNAL:00000006";
    private const string HalfB = "EXTERNAL:00000007";

    public static string ManyName(int i) => "many_" + i.ToString("d3", System.Globalization.CultureInfo.InvariantCulture);

    private static string ManyAddress(int i) => "EXTERNAL:" + (0x100 + i).ToString("x8", System.Globalization.CultureInfo.InvariantCulture);

    public override Task<ListImportsReply> ListImports(ListImportsRequest request, ServerCallContext context)
    {
        var reply = new ListImportsReply { Success = true };
        reply.Imports.Add(new ImportInfo { Name = "quiet", ExternalAddress = Quiet, IsFunction = true });
        reply.Imports.Add(new ImportInfo { Name = "big", ExternalAddress = Big, IsFunction = true });
        reply.Imports.Add(new ImportInfo { Name = "one", ExternalAddress = One, IsFunction = true });
        reply.Imports.Add(new ImportInfo { Name = "dup", ExternalAddress = Dup, IsFunction = true });
        reply.Imports.Add(new ImportInfo { Name = "twin", ExternalAddress = Twin, IsFunction = true });
        reply.Imports.Add(new ImportInfo { Name = "half_a", ExternalAddress = HalfA, IsFunction = true });
        reply.Imports.Add(new ImportInfo { Name = "half_b", ExternalAddress = HalfB, IsFunction = true });
        reply.Imports.Add(Enumerable.Range(0, Many).Select(i => new ImportInfo { Name = ManyName(i), ExternalAddress = ManyAddress(i), IsFunction = true }));
        return Task.FromResult(reply);
    }

    public override Task<ListSymbolsReply> ListSymbols(ListSymbolsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListSymbolsReply
        {
            Success = true,
            Symbols =
            {
                new Protocol.GhidraSymbol { Name = "dup_stub", Address = DupStub },
                new Protocol.GhidraSymbol { Name = "twin", Address = Twin },
            },
        });

    public override Task<ListFunctionsReply> ListFunctions(ListFunctionsRequest request, ServerCallContext context) =>
        Task.FromResult(new ListFunctionsReply
        {
            Success = true,
            Functions = { new FunctionInfo { Name = "caller", EntryAddress = "00001000", Body = { new Protocol.AddressRange { Start = "00001000", End = "0000ffff" } } } },
        });

    public override Task<ReferencesReply> GetReferencesTo(ReferencesRequest request, ServerCallContext context)
    {
        var from = request.Address switch
        {
            Big => BigReferences,
            One => 1,
            Dup or DupStub => 2,
            HalfA or HalfB => HalfReferences,
            _ => 0,
        };
        // A stub is what an import's references point at, so both targets name one address.
        var to = request.Address == Dup ? DupStub : request.Address;
        var reply = new ReferencesReply { Success = true };
        reply.References.Add(Enumerable.Range(0, from).Select(i => new Reference
        {
            FromAddress = (0x1000 + i).ToString("x8", System.Globalization.CultureInfo.InvariantCulture),
            ToAddress = to,
            ReferenceType = "UNCONDITIONAL_CALL",
            IsCall = true,
            TailCall = request.Address == One,
        }));
        return Task.FromResult(reply);
    }
}

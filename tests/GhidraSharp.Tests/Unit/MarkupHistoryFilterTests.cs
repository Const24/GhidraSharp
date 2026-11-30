using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>
/// What <c>markup_history</c> shows under its filters, over a journal whose lines are written here with instants of
/// their own: bookkeeping lines outnumber edits in a real one, and the newest sit on the last page (D-B2-2).
/// </summary>
public sealed class MarkupHistoryFilterTests : IDisposable
{
    private const string Key = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    private const string Source = "1111111111111111222222222222222233333333333333334444444444444444";
    private const string OtherSource = "9999999999999999222222222222222233333333333333334444444444444444";

    // One line per minute from 12:00, in the order a session writes them.
    private static readonly string[] Lines =
    [
        Line(0, "import"),
        Line(1, "writable_open"),
        Line(2, "rename", """, "address": "00001000", "old": "FUN_00001000", "new": "init" """),
        Line(3, "comment", """, "address": "00001004", "slot": "Eol", "old": null, "new": "the mask" """),
        Line(4, "rename", $$""", "address": "00002000", "old": "FUN_00002000", "new": "copied", "from_program": "{{Source}}", "from_address": "00003000" """),
        Line(5, "comment", $$""", "address": "00002004", "slot": "Pre", "old": null, "new": "carried", "from_program": "{{OtherSource}}", "from_address": "00003004" """),
        Line(6, "run_script"),
        Line(7, "save_attempt"),
        Line(8, "save"),
    ];

    private readonly string _root = Directory.CreateTempSubdirectory("ghs_history_filter_").FullName;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch (IOException) { /* best effort */ }
    }

    private static string At(int minute) => $"2026-01-31T12:{minute:00}:00.0000000Z";

    private static string Line(int minute, string kind, string more = "") =>
        $$"""{"v": 2, "ts": "{{At(minute)}}", "kind": "{{kind}}", "actor": "agent"{{more}}}""";

    private async Task<Page<MarkupEntry>> HistoryAsync(
        string[]? kinds = null, string? since = null, string? until = null, string? fromProgram = null, bool newestFirst = false,
        int offset = 0, int limit = 100)
    {
        await File.WriteAllLinesAsync(Path.Combine(_root, Key + ".jsonl"), Lines, Ct);
        using var journal = new MarkupJournal(_root);
        var all = await journal.ReadAsync(Key, Ct);
        return AnnotationTools.HistoryPage(all, HistoryFilter.Parse(kinds, since, until, fromProgram), newestFirst, offset, limit);
    }

    private static string[] Kinds(Page<MarkupEntry> page) => [.. page.Items.Select(row => row.Kind!)];

    [Fact]
    public async Task With_no_filter_the_whole_journal_comes_oldest_first_and_names_no_second_count()
    {
        var page = await HistoryAsync();

        Assert.Equal(
            ["import", "writable_open", "rename", "comment", "rename", "comment", "run_script", "save_attempt", "save"], Kinds(page));
        Assert.Equal(Lines.Length, page.Total);
        Assert.Null(page.UnfilteredTotal);
    }

    [Fact]
    public async Task Kinds_keeps_only_those_kinds_and_total_counts_them_beside_the_journals_own_count()
    {
        var page = await HistoryAsync(kinds: ["rename", "save"]);

        Assert.Equal(["rename", "rename", "save"], Kinds(page));
        Assert.Equal(3, page.Total);
        Assert.Equal(Lines.Length, page.UnfilteredTotal);
    }

    [Fact]
    public async Task Since_and_until_keep_a_row_written_exactly_on_each_bound()
    {
        var page = await HistoryAsync(since: At(2), until: At(4));

        Assert.Equal([At(2), At(3), At(4)], page.Items.Select(row => row.Timestamp));
        Assert.Equal(Lines.Length, page.UnfilteredTotal);
        // Either bound alone, and an instant with no offset read as UTC.
        Assert.Equal(7, (await HistoryAsync(since: "2026-01-31T12:02:00")).Total);
        Assert.Equal(5, (await HistoryAsync(until: At(4))).Total);
    }

    // A day given as until is meant with its rows. Read as its first instant, as since reads one, it kept none of them.
    [Fact]
    public async Task A_date_alone_is_its_whole_day_from_its_first_instant_as_since_and_through_its_last_as_until()
    {
        Assert.Equal(Lines.Length, (await HistoryAsync(until: "2026-01-31")).Total);
        Assert.Equal(Lines.Length, (await HistoryAsync(since: "2026-01-31", until: "2026-01-31")).Total);
        Assert.Equal(0, (await HistoryAsync(until: "2026-01-30")).Total);
        Assert.Equal(0, (await HistoryAsync(since: "2026-02-01")).Total);
        // An instant stays an instant: midnight as until keeps nothing written after it.
        Assert.Equal(0, (await HistoryAsync(until: "2026-01-31T00:00:00Z")).Total);
    }

    [Fact]
    public async Task FromProgram_keeps_the_rows_a_transfer_wrote_from_that_program_by_its_id_or_by_the_key_a_row_gives()
    {
        var byId = await HistoryAsync(fromProgram: ProgramSession.IdFor(Source));
        var byCopyId = await HistoryAsync(fromProgram: ProgramSession.CopyIdFor(Source, 2));
        var byKey = await HistoryAsync(fromProgram: Source);

        Assert.All([byId, byCopyId, byKey], page =>
        {
            var row = Assert.Single(page.Items);
            Assert.Equal(("rename", "copied", Source), (row.Kind, row.New, row.Detail("from_program")));
        });
        Assert.Empty((await HistoryAsync(fromProgram: ProgramSession.IdFor(Key))).Items);
    }

    [Fact]
    public async Task Filters_together_keep_only_the_rows_all_of_them_match()
    {
        var page = await HistoryAsync(kinds: ["comment"], since: At(4));

        Assert.Equal("carried", Assert.Single(page.Items).New);
    }

    [Fact]
    public async Task NewestFirst_pages_from_the_last_row_back_and_an_offset_counts_in_that_order()
    {
        var page = await HistoryAsync(newestFirst: true, offset: 1, limit: 2);

        Assert.Equal(["save_attempt", "run_script"], Kinds(page));
        Assert.Equal((Lines.Length, 3), (page.Total, page.NextOffset));
        Assert.Equal(["save", "rename", "rename"], Kinds(await HistoryAsync(kinds: ["rename", "save"], newestFirst: true)));
    }

    [Fact]
    public void An_unknown_kind_is_refused_with_the_kinds_a_row_can_have()
    {
        var refused = Assert.Throws<McpException>(() => HistoryFilter.Parse(["rename", "renames"], null, null, null));

        Assert.Contains("'renames'", refused.Message, StringComparison.Ordinal);
        Assert.All(HistoryFilter.KnownKinds, kind => Assert.Contains(kind, refused.Message, StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("yesterday")]
    [InlineData("12:00")]
    [InlineData("31.01.2026")]
    public void A_bound_that_is_no_instant_is_refused_with_the_form_a_row_prints(string bound)
    {
        var refused = Assert.Throws<McpException>(() => HistoryFilter.Parse(null, bound, null, null));

        Assert.Contains("2026-01-31T12:00:00Z", refused.Message, StringComparison.Ordinal);
    }

    // A filter with a typo would otherwise pass every row or none, and read as an answer.
    [Fact]
    public async Task Every_kind_the_journal_writes_is_one_the_filter_knows()
    {
        var source = await File.ReadAllTextAsync(Path.Combine(RepoLayout.Root!, "src", "GhidraSharp.Mcp", "Markup", "MarkupJournal.cs"), Ct);
        var written = System.Text.RegularExpressions.Regex.Matches(source, """\bkind = "([a-z_]+)"|internal const string \w+Kind = "([a-z_]+)";""")
            .Select(m => m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value)
            .Distinct(StringComparer.Ordinal)
            .ToList();

        Assert.Contains("save_attempt", written);
        Assert.Empty(written.Except(HistoryFilter.KnownKinds, StringComparer.Ordinal));
    }
}

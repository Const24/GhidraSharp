using System.Text.Json;
using Const24.GhidraSharp.Mcp.Payload;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>
/// The two caps D31 calls lossless. That word is the whole claim: a reader who follows the continuation
/// gets every row and every character, whatever the page size did to the reply.
/// </summary>
public sealed class PayloadTests
{
    [Theory]
    [InlineData(10, 3)]
    [InlineData(10, 10)]
    [InlineData(2500, 5000)]   // asks past the ceiling: the page shrinks, the walk still ends at the last row
    public void Following_next_offset_reaches_every_row_once(int rows, int limit)
    {
        var all = Enumerable.Range(0, rows).ToList();
        var walked = new List<int>();

        int? next = 0;
        while (next is { } offset)
        {
            var page = Paginate.Of(all, offset, limit);
            Assert.Equal(rows, page.Total);
            Assert.Equal(page.NextOffset is not null, page.HasMore);
            walked.AddRange(page.Items);
            next = page.NextOffset;
        }

        Assert.Equal(all, walked);
    }

    // Every other field in a reply is snake_case, and a caller writes the continuation from memory.
    [Fact]
    public void A_page_and_a_text_block_spell_their_fields_like_the_rest_of_a_reply()
    {
        Assert.Equal(
            ["items", "offset", "limit", "total", "has_more", "next_offset"],
            FieldsOnTheWire(Paginate.Of(Enumerable.Range(0, 3).ToList(), 0, 2)));
        Assert.Equal(
            ["text", "truncated", "returned_chars", "total_chars", "next_offset"],
            FieldsOnTheWire(Truncate.Text("line one\nline two\n", softCap: 10)));
    }

    // Beside rows of another type, and through object: the SDK has to find the shape from the value.
    [Fact]
    public void A_stop_reason_and_an_absence_are_spelled_like_the_rest_of_a_reply()
    {
        var page = Paginate.Of(new List<int>(), 0, 2) with { StoppedBy = "count", Absence = new { address_in_memory = true } };

        var reply = JsonSerializer.SerializeToElement(page, McpJsonUtilities.DefaultOptions);

        Assert.Equal("count", reply.GetProperty("stopped_by").GetString());
        Assert.True(reply.GetProperty("absence").GetProperty("address_in_memory").GetBoolean());
    }

    // With the options the SDK serializes a tool's reply with.
    private static List<string> FieldsOnTheWire(object reply) =>
        [.. JsonSerializer.SerializeToElement(reply, McpJsonUtilities.DefaultOptions).EnumerateObject().Select(f => f.Name)];

    [Fact]
    public void A_limit_past_the_ceiling_is_cut_and_the_reply_says_so()
    {
        var page = Paginate.Of(Enumerable.Range(0, 1500).ToList(), 0, Paginate.MaxLimit + 1);

        Assert.Equal(Paginate.MaxLimit, page.Limit);
        Assert.Equal(Paginate.MaxLimit, page.Items.Count);
        Assert.Equal(Paginate.MaxLimit, page.NextOffset);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-5)]
    public void A_limit_of_nothing_means_the_default_page(int limit) =>
        Assert.Equal(Paginate.DefaultLimit, Paginate.Of(Enumerable.Range(0, 300).ToList(), 0, limit).Limit);

    [Fact]
    public void An_offset_past_the_end_is_not_mistaken_for_an_empty_list()
    {
        var past = Paginate.Of([1, 2, 3], 3, 10);
        Assert.Empty(past.Items);
        Assert.Equal(3, past.Total);
        Assert.NotNull(past.Notice);

        // Nothing to be past the end of: no notice, so a notice means something when one appears.
        Assert.Null(Paginate.Of(Array.Empty<int>(), 0, 10).Notice);
    }

    // The parameter's description has to state the ceiling the code applies. A const, because an attribute
    // can carry nothing else, so nothing but this test keeps the two together.
    [Fact]
    public void The_limit_description_names_the_real_ceiling() =>
        Assert.Contains(
            $"at most {Paginate.MaxLimit}", Paginate.LimitDescription, StringComparison.Ordinal);

    [Theory]
    [InlineData("line one\nline two\nline three\n", 10)]   // cut at newlines
    [InlineData("one long line with no break in it at all", 7)]   // nowhere to cut but the cap
    [InlineData("\nleading newline, then a long line", 9)]   // the newline at 0 must not stall the walk
    [InlineData("short", 40000)]
    public void Following_next_offset_rebuilds_the_text_exactly(string text, int cap)
    {
        var walked = new System.Text.StringBuilder();

        int? next = 0;
        while (next is { } offset)
        {
            var block = Truncate.Text(text, offset, cap);
            Assert.Equal(text.Length, block.TotalChars);
            Assert.Equal(block.NextOffset is not null, block.Truncated);
            Assert.Equal(block.Text.Length, block.ReturnedChars);
            Assert.True(block.Text.Length <= cap, "a block ran past its cap");
            walked.Append(block.Text);
            next = block.NextOffset;
        }

        Assert.Equal(text, walked.ToString());
    }

    // A cap that falls inside a character outside the BMP, on a line too long to cut at a newline. Rebuilt from what the SDK
    // sends rather than from the blocks, since a string holding half of a surrogate pair is what the wire cannot carry.
    [Theory]
    [InlineData("ab\U0001F600cd", 3)]
    [InlineData("\U0001F600\U0001F600\U0001F600", 3)]
    public void Following_next_offset_through_the_wire_rebuilds_a_character_the_cap_falls_inside(string text, int cap)
    {
        var walked = new System.Text.StringBuilder();

        int? next = 0;
        while (next is { } offset)
        {
            var block = Truncate.Text(text, offset, cap);
            var sent = JsonSerializer.SerializeToElement(block, McpJsonUtilities.DefaultOptions);
            walked.Append(sent.GetProperty("text").GetString());
            next = block.NextOffset;
        }

        Assert.Equal(text, walked.ToString());
    }

    [Fact]
    public void A_cut_lands_on_a_line_boundary_when_there_is_one()
    {
        var block = Truncate.Text("first line\nsecond line\n", 0, 15);

        Assert.Equal("first line\n", block.Text);
        Assert.Equal(11, block.NextOffset);
    }
}

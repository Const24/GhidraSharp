namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>
/// "Which function is this address inside" — asked once per row of a result, so it is answered from a
/// single ListFunctions rather than a round trip each. The lookup is where an off-by-one silently
/// attributes a call site to the function next door.
/// </summary>
public sealed class FunctionIndexTests
{
    private static GhidraFunction Fn(string name, string entry, params (string Start, string End)[] body) => new()
    {
        Name = name,
        EntryPoint = entry,
        Size = 0,
        Body = [.. body.Select(r => new AddressRange { Start = r.Start, End = r.End })],
        ParameterCount = 0,
        IsThunk = false,
        Calls = null,
        CallEntries = null,
        ThunkTargetName = null,
        ThunkTargetEntry = null,
    };

    private static readonly FunctionIndex Index = FunctionIndex.Of(
    [
        Fn("first", "00001000", ("00001000", "0000101f")),
        Fn("second", "00002000", ("00002000", "0000200f")),
    ]);

    [Theory]
    [InlineData("00001000", "first")]     // the entry itself
    [InlineData("0000101f", "first")]     // the last byte of the body
    [InlineData("00001008", "first")]
    [InlineData("0x2000", "second")]      // 0x-prefixed reads the same
    [InlineData("00002000", "second")]
    public void An_address_inside_a_body_names_its_function(string address, string expected) =>
        Assert.Equal(expected, Index.Containing(address)?.Name);

    [Theory]
    [InlineData("00001020")]   // one past the end of first — the gap, not the next function
    [InlineData("00000fff")]   // before everything
    [InlineData("00009999")]   // past everything
    [InlineData("00002010")]
    [InlineData(null)]
    [InlineData("not-an-address")]
    public void An_address_in_no_body_names_nothing(string? address) =>
        Assert.Null(Index.Containing(address));

    [Fact]
    public void An_address_from_another_space_is_not_matched_by_its_number()
    {
        // On a Harvard target a data-space address can fall numerically inside a code-space function.
        // Naming that function would be a plausible wrong answer, which is worse than none.
        var index = FunctionIndex.Of([Fn("code", "ram:00001000", ("ram:00001000", "ram:0000101f"))]);
        Assert.Equal("code", index.Containing("ram:00001008")?.Name);
        Assert.Null(index.Containing("mem:00001008"));
    }

    // Entry plus size overshoots a split body, and reads as the code of whatever function lies there.
    [Theory]
    [InlineData("00001020", "split")]   // the far run, past the entry
    [InlineData("00000f00", "split")]   // a run below the entry
    [InlineData("00001010", "other")]   // between its runs and past where its entry and size would end
    [InlineData("0000100f", null)]      // in no run of either
    public void A_split_body_holds_the_addresses_of_its_runs_and_no_others(string address, string? expected)
    {
        var index = FunctionIndex.Of(
        [
            Fn("split", "00001000", ("00000f00", "00000f0f"), ("00001000", "00001007"), ("00001020", "0000103f")),
            Fn("other", "00001010", ("00001010", "0000101f")),
        ]);

        Assert.Equal(expected, index.Containing(address)?.Name);
    }

    // Where addresses count words, the server prints a word's later bytes after a dot, so every body ends in one.
    [Theory]
    [InlineData("code:0002", "words")]
    [InlineData("code:0002.1", "words")]   // the last byte
    [InlineData("code:0003", "next")]
    [InlineData("code:0004", null)]
    [InlineData("code:0004.1", "cut")]     // a run can start inside a word
    [InlineData("code:0005", "cut")]
    [InlineData("code:0005.1", null)]      // and end inside one
    public void A_body_where_addresses_count_words_holds_each_byte_of_its_runs(string address, string? expected)
    {
        var index = FunctionIndex.Of(
        [
            Fn("words", "code:0000", ("code:0000", "code:0002.1")),
            Fn("next", "code:0003", ("code:0003", "code:0003.1")),
            Fn("cut", "code:0004.1", ("code:0004.1", "code:0005")),
        ]);

        Assert.Equal(expected, index.Containing(address)?.Name);
    }

    [Fact]
    public void An_empty_program_answers_nothing_rather_than_throwing() =>
        Assert.Null(FunctionIndex.Of([]).Containing("00001000"));

    // Indexing what such a server sends would say "in no function" of every call site, as a plain answer.
    [Fact]
    public void A_list_with_no_bodies_from_an_older_server_is_refused() =>
        Assert.Throws<GhidraServerTooOldException>(() => FunctionIndex.Of([Fn("old", "00001000")]));

    // The same false answer, from a shape of address this client cannot read yet, as words were once.
    [Fact]
    public void A_body_this_client_cannot_read_is_refused() =>
        Assert.Throws<GhidraException>(() => FunctionIndex.Of([Fn("odd", "00001000", ("00001000", "0000~1"))]));
}

using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Tests.Integration;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Tests.Correctness;

/// <summary>
/// Exact answers on an image whose every instruction is known, and controls that must be refused. A wrong
/// answer here is a wrong answer about a real image, with no count or threshold to hide in.
/// </summary>
[Trait("Category", "Integration")]
[Trait("Tier", "Correctness")]
[Collection("Ghidra servers")]
public sealed class Sh2ImageTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task The_function_set_is_exactly_what_the_instructions_reach()
    {
        await using var bench = Bench.Create();
        var opened = await bench.OpenAsync(Sh2Image.Build(), Sh2Image.Base);

        using var lease = await bench.Sessions.LeaseAsync((string)ToolReply.Field(opened, "program_id")!, Ct);
        var functions = await lease.Session.Client.ListFunctionsAsync(ct: Ct);

        string[] entries = [.. functions.Select(f => f.EntryPoint).Order(StringComparer.Ordinal)];
        Assert.Equal([Sh2Image.Entry, Sh2Image.LeafOne, Sh2Image.LeafTwo], entries);
    }

    // Imported, a wrong stated entry analyzes to nothing, which reads as a poor image.
    [Theory]
    [InlineData(Sh2Image.Undecodable)]
    [InlineData("0x2041")]
    [InlineData("0x9000")]
    public async Task A_stated_entry_with_no_instruction_refuses_the_import_and_the_image_stays_openable(string entry)
    {
        await using var bench = Bench.Create();
        var image = Sh2Image.Build();

        await Assert.ThrowsAsync<McpException>(() => bench.OpenAsync(image, entry));

        var entryReport = EntryReport(await bench.OpenAsync(image, Sh2Image.Base));
        Assert.Equal(true, ToolReply.Field(entryReport, "decoded"));
    }

    // A first look at an image of unknown layout has to stay possible (D19).
    [Fact]
    public async Task A_defaulted_entry_with_no_instruction_imports_and_says_so()
    {
        await using var bench = Bench.Create();

        var entry = EntryReport(await bench.OpenAsync(Sh2Image.OpeningWithNoCode(), entry: null));

        Assert.Equal(Sh2Image.Entry, ToolReply.Field(entry, "address"));
        Assert.Equal(false, ToolReply.Field(entry, "stated"));
        Assert.Equal(false, ToolReply.Field(entry, "decoded"));
        Assert.Equal(false, ToolReply.Field(entry, "function_created"));
    }

    // A language with a dense encoding decodes a table of addresses, so decoded true said "opens with code" of a vector
    // table. The words at the head are addresses inside the image under any language (D170).
    [Theory]
    [InlineData(Sh2Image.Sh2A, true)]
    [InlineData(Sh2Image.Language, false)]
    public async Task A_defaulted_entry_on_a_vector_table_counts_its_words_as_addresses_inside_the_image_whatever_decodes(
        string language, bool decodes)
    {
        await using var bench = Bench.Create();

        var entry = EntryReport(await bench.OpenAsync(Sh2Image.OpeningWithAVectorTable(), entry: null, language));

        Assert.Equal(decodes, ToolReply.Field(entry, "decoded"));
        var head = ToolReply.Field(entry, "head_pointers")!;
        Assert.Equal(8, ToolReply.Field(head, "words"));
        Assert.Equal(8, ToolReply.Field(head, "into_image"));
        Assert.Contains("table of addresses", (string)ToolReply.Field(head, "note")!, StringComparison.Ordinal);
    }

    // Code holds addresses too: the first function's literal is one of the eight words. One of eight is no table.
    [Fact]
    public async Task A_defaulted_entry_on_code_is_no_table_and_an_import_that_decoded_has_no_sample()
    {
        await using var bench = Bench.Create();

        var import = ToolReply.Field(await bench.OpenAsync(Sh2Image.Build(), entry: null), "import")!;

        var head = ToolReply.Field(ToolReply.Field(import, "entry")!, "head_pointers")!;
        Assert.Equal(8, ToolReply.Field(head, "words"));
        Assert.Equal(1, ToolReply.Field(head, "into_image"));
        Assert.Null(ToolReply.Field(head, "note"));
        Assert.Null(ToolReply.Field(import, "decode_sample"));
        Assert.Null(ToolReply.Field(await GraphTools.SurveyProgram(bench.Sessions, bench.ProgramId, ct: Ct), "decode_sample"));
        await using var stated = Bench.Create();
        Assert.Null(ToolReply.Field(EntryReport(await stated.OpenAsync(Sh2Image.Build(), Sh2Image.Base)), "head_pointers"));
    }

    // At base 0 a word of zero or a small number is an address inside the image, and a run of one instruction read as words
    // is one address repeated: each read as a table, and the note sent the caller to state an entry among its "targets".
    [Theory]
    [InlineData("zeros")]
    [InlineData("small numbers")]
    [InlineData("one instruction repeated")]
    public async Task A_head_of_zeros_small_numbers_or_one_value_repeated_at_base_0_is_no_table(string head)
    {
        await using var bench = Bench.Create();
        var image = new byte[head == "one instruction repeated" ? 0x10_0000 : 0x800];
        if (head == "small numbers")
        {
            byte[] numbers = [5, 3, 2, 7, 1, 4, 6, 8];
            for (var word = 0; word < numbers.Length; word++)
            {
                image[(4 * word) + 3] = numbers[word];
            }
        }
        else if (head == "one instruction repeated")
        {
            // Sixteen nops and an rts with its slot: eight words of 0x00090009, an address inside a 1 MiB image at 0.
            for (var nop = 0; nop < 16; nop++)
            {
                image[(2 * nop) + 1] = 0x09;
            }
            image[0x21] = 0x0B;
            image[0x23] = 0x09;
        }

        var report = ToolReply.Field(EntryReport(await bench.OpenAsync(image, entry: null, baseAddress: "0x0")), "head_pointers")!;

        Assert.Equal(8, ToolReply.Field(report, "words"));
        var note = (string?)ToolReply.Field(report, "note");
        if (head == "one instruction repeated")
        {
            Assert.Equal(8, ToolReply.Field(report, "into_image"));
            Assert.Contains("one value repeated", note, StringComparison.Ordinal);
            Assert.DoesNotContain("entryPoint", note, StringComparison.Ordinal);
        }
        else
        {
            // Every word points among the eight read, where no table's target lies.
            Assert.Equal(0, ToolReply.Field(report, "into_image"));
            Assert.Null(note);
        }
    }

    // An import that decoded nothing read the same for another processor's image and for a wrong entry. Sixteen places
    // spread over the image tell them apart: the table image has code of SH-2 at six of them, and of PowerPC at none.
    [Theory]
    [InlineData(Sh2Image.Language, 6, Sh2Image.FirstSampledInTableCode, "the entry is what to change")]
    [InlineData(Sh2Image.PowerPc, 0, null, "doubt the language first")]
    public async Task An_import_that_decodes_nothing_samples_the_image_for_runs_of_its_language_and_skips_fill(
        string language, int runs, string? first, string points)
    {
        await using var bench = Bench.Create();

        var import = ToolReply.Field(await bench.OpenAsync(Sh2Image.OpeningWithAVectorTable(), entry: null, language), "import")!;

        Assert.Equal(0L, ToolReply.Field(import, "instructions"));
        var sample = ToolReply.Field(import, "decode_sample")!;
        Assert.Equal(16, ToolReply.Field(sample, "places"));
        // PowerPC decodes the fill of all ones: counted as runs, it would send the caller to the entry.
        Assert.Equal(runs, ToolReply.Field(sample, "starting_a_run"));
        Assert.Equal(first, ToolReply.Field(sample, "first"));
        // Two between the table and the code, and eight past the code.
        Assert.Equal(10, ToolReply.Field(sample, "uniform_fill"));
        Assert.Contains(points, (string)ToolReply.Field(sample, "note")!, StringComparison.Ordinal);

        // A caller that no longer has the import's reply gets the sample from the survey of a program with no function.
        var surveyed = ToolReply.Field(await GraphTools.SurveyProgram(bench.Sessions, bench.ProgramId, ct: Ct), "decode_sample")!;
        Assert.Equal(runs, ToolReply.Field(surveyed, "starting_a_run"));
        Assert.Equal(10, ToolReply.Field(surveyed, "uniform_fill"));
        Assert.Contains(points, (string)ToolReply.Field(surveyed, "note")!, StringComparison.Ordinal);
    }

    // The control: an image of one byte value has nothing to decode, and the sample says so rather than blame the language.
    [Theory]
    [InlineData(Sh2Image.Language)]
    [InlineData(Sh2Image.PowerPc)]
    public async Task An_image_of_fill_alone_is_sampled_as_fill_under_either_language(string language)
    {
        await using var bench = Bench.Create();

        // Zeros, which neither language decodes: all ones decode under PowerPC at the entry, and that import has instructions.
        var import = ToolReply.Field(await bench.OpenAsync(new byte[0x800], entry: null, language), "import")!;

        var sample = ToolReply.Field(import, "decode_sample")!;
        Assert.Equal(0, ToolReply.Field(sample, "starting_a_run"));
        Assert.Equal(16, ToolReply.Field(sample, "uniform_fill"));
        Assert.Null(ToolReply.Field(sample, "first"));
        Assert.Contains("says nothing of the language", (string)ToolReply.Field(sample, "note")!, StringComparison.Ordinal);
        Assert.Equal(0, ToolReply.Field(ToolReply.Field(ToolReply.Field(import, "entry")!, "head_pointers")!, "into_image"));
    }

    [Fact]
    public async Task A_stated_entry_is_reported_and_exported()
    {
        await using var bench = Bench.Create();
        var opened = await bench.OpenAsync(Sh2Image.Build(), Sh2Image.Base);

        var entry = EntryReport(opened);
        Assert.Equal(Sh2Image.Entry, ToolReply.Field(entry, "address"));
        Assert.Equal(true, ToolReply.Field(entry, "stated"));
        Assert.Equal(true, ToolReply.Field(entry, "decoded"));
        Assert.Equal(true, ToolReply.Field(entry, "function_created"));

        using var lease = await bench.Sessions.LeaseAsync((string)ToolReply.Field(opened, "program_id")!, Ct);
        var exports = await lease.Session.Client.ListExportsAsync(Ct);
        Assert.Equal(Sh2Image.Entry, Assert.Single(exports).Address);
    }

    // A default is a guess about where code starts, and exports reads as what the image says of itself.
    [Fact]
    public async Task A_defaulted_entry_is_not_exported()
    {
        await using var bench = Bench.Create();
        var opened = await bench.OpenAsync(Sh2Image.Build(), entry: null);

        using var lease = await bench.Sessions.LeaseAsync((string)ToolReply.Field(opened, "program_id")!, Ct);
        Assert.Empty(await lease.Session.Client.ListExportsAsync(Ct));
    }

    // A block a processor definition adds is no code, and marked executable it reads as if it were.
    [Fact]
    public async Task Only_the_blocks_holding_the_file_are_marked_executable()
    {
        await using var bench = Bench.Create();
        var opened = await bench.OpenAsync(new byte[0x100], entry: null, "avr8:LE:16:default", "0x0");

        using var lease = await bench.Sessions.LeaseAsync((string)ToolReply.Field(opened, "program_id")!, Ct);
        var blocks = await lease.Session.Client.ListMemoryBlocksAsync(Ct);

        Assert.All(blocks.Where(b => b.FileBacked), b => Assert.True(b.Execute, b.Name));
        Assert.Contains(blocks, b => !b.FileBacked);
        Assert.All(blocks.Where(b => !b.FileBacked), b => Assert.False(b.Execute, b.Name));
    }

    // Read from the record beside the project, so it outlives the session that did the import.
    [Fact]
    public async Task The_compiler_spec_is_read_back_and_survives_a_reopen()
    {
        await using var bench = Bench.Create();
        var image = Sh2Image.Build();
        var first = await bench.OpenAsync(image, Sh2Image.Base);
        Assert.Equal("default", ToolReply.Field(first, "compiler_spec"));

        await ProgramTools.CloseProgram(bench.Sessions, (string)ToolReply.Field(first, "program_id")!, ct: Ct);

        var again = await bench.OpenAsync(image, Sh2Image.Base);
        Assert.Null(ToolReply.Field(again, "import"));
        Assert.Equal("default", ToolReply.Field(again, "compiler_spec"));
    }

    // Analysis cannot reach the island, which is why a caller would define it.
    [Fact]
    public async Task A_defined_function_adds_exactly_itself_is_journaled_and_survives_a_save_and_reopen()
    {
        await using var bench = Bench.Create();
        var image = Sh2Image.Build();
        var opened = await bench.OpenAsync(image, Sh2Image.Base, writable: true);

        var defined = await bench.DefineAsync("0x2040", "IslandEntry");

        Assert.Equal(true, ToolReply.Field(defined, "defined"));
        Assert.Equal(Sh2Image.Island, ToolReply.Field(defined, "entry"));
        Assert.Equal("IslandEntry", ToolReply.Field(defined, "name"));
        Assert.Equal(3, ToolReply.Field(defined, "instruction_count"));
        Assert.Null(ToolReply.Field(defined, "carved_from"));
        Assert.True(await bench.IsDirtyAsync());

        var edit = Assert.Single(await bench.Journal.ReadAsync((string)ToolReply.Field(opened, "sha")!, Ct), e => e.IsEdit);
        Assert.Equal(2, edit.Version);
        Assert.Equal("define_function", edit.Kind);
        Assert.Equal("2040", edit.Address);
        Assert.Null(edit.Old);
        Assert.Equal("IslandEntry", edit.New);

        // What a later open reads to say what became of earlier edits: this one is held, and no save has reached it.
        var prior = ToolReply.Field(await bench.OpenAsync(image, Sh2Image.Base, writable: true), "prior_markup")!;
        Assert.Equal(1, ToolReply.Field(prior, "edits"));
        Assert.Equal(1, ToolReply.Field(prior, "unsaved"));

        await AnnotationTools.SaveProgram(bench.Sessions, bench.Journal, bench.ProgramId, Ct);
        await ProgramTools.CloseProgram(bench.Sessions, bench.ProgramId, ct: Ct);
        await bench.OpenAsync(image, Sh2Image.Base);

        Assert.Equal(
            [Sh2Image.Entry, Sh2Image.LeafOne, Sh2Image.LeafTwo, Sh2Image.Island],
            await bench.FunctionEntriesAsync());
    }

    // What a refusal promises: nothing written, nothing to save, nothing in the journal, no error bookmark.
    [Fact]
    public async Task Every_refused_address_leaves_the_program_as_it_was()
    {
        await using var bench = Bench.Create();
        var opened = await bench.OpenAsync(Sh2Image.Build(), Sh2Image.Base, writable: true);
        await bench.ScriptAsync("AddEmptyBlock", """
            currentProgram.getMemory().createUninitializedBlock("empty", toAddr(0x9000), 0x10, false);
            createWord(toAddr(0x2044));
            """);
        var before = await bench.FunctionEntriesAsync();
        const string CountErrorBookmarks = """currentProgram.getBookmarkManager().getBookmarksIterator("Error").forEachRemaining(b -> println(b.getAddress() + " " + b.getComment()));""";
        var bookmarksBefore = await bench.ScriptAsync("CountErrorBookmarks", CountErrorBookmarks);

        (string Address, string? Name, string Refusal)[] rows =
        [
            ("0xa000", null, "not_in_memory"),
            ("0x9000", null, "no_bytes"),
            (Sh2Image.Undecodable, null, "undecodable"),
            ("0x2020", null, "already_a_function"),
            ("0x2014", null, "defined_data"),
            ("0x2042", null, "conflict"),       // the rts decodes, and its delay slot holds the word defined above
            ("0x2040", "FUN_00002040", "name_refused"),
        ];
        foreach (var (address, name, refusal) in rows)
        {
            var reply = await bench.DefineAsync(address, name);
            Assert.Equal(false, ToolReply.Field(reply, "defined"));
            Assert.Equal(refusal, ToolReply.Field(reply, "refusal"));
        }

        Assert.Equal(before, await bench.FunctionEntriesAsync());
        Assert.False(await bench.IsDirtyAsync());
        Assert.DoesNotContain(await bench.Journal.ReadAsync((string)ToolReply.Field(opened, "sha")!, Ct), e => e.IsEdit);
        Assert.Equal(bookmarksBefore, await bench.ScriptAsync("CountErrorBookmarks", CountErrorBookmarks));
    }

    [Fact]
    public async Task A_name_longer_than_Ghidra_takes_is_refused_before_anything_is_decoded()
    {
        await using var bench = Bench.Create();
        await bench.OpenAsync(Sh2Image.Build(), Sh2Image.Base, writable: true);

        var reply = await bench.DefineAsync("0x" + Sh2Image.Island, new string('a', 2001));

        Assert.Equal("name_refused", ToolReply.Field(reply, "refusal"));
        Assert.Contains("2000", (string)ToolReply.Field(reply, "reason")!, StringComparison.Ordinal);
        var atIsland = await bench.ScriptAsync(
            "InstructionAtIsland", $"""println(getInstructionAt(toAddr(0x{Sh2Image.Island})) == null ? "none" : "decoded");""");
        Assert.EndsWith("none", atIsland.Trim(), StringComparison.Ordinal);
    }

    // A start inside an instruction, or off the alignment a language declares, can decode as something else. Under ARM an
    // odd address is the even one as Thumb, and the function the import made there is ARM code.
    [Theory]
    [InlineData("x86:LE:32:default", new byte[] { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 }, "0x1001", "inside_instruction")]
    [InlineData("AARCH64:LE:64:v8A", new byte[] { 0xC0, 0x03, 0x5F, 0xD6 }, "0x1002", "unaligned")]
    [InlineData("ARM:LE:32:v7", new byte[] { 0x1E, 0xFF, 0x2F, 0xE1 }, "0x1001", "other_instruction_set")]
    [InlineData("x86:LE:32:default", new byte[] { 0xEB, 0x04, 0xB8, 0x01, 0x00, 0x00, 0xC3 }, "0x1002", "conflict")] // the mov would run over the ret the jmp reached
    public async Task A_start_no_instruction_can_begin_at_is_refused(string language, byte[] image, string address, string refusal)
    {
        await using var bench = Bench.Create();
        await bench.OpenAsync(image, "0x1000", language, "0x1000", writable: true);

        var reply = await bench.DefineAsync(address);

        Assert.Equal(refusal, ToolReply.Field(reply, "refusal"));
    }

    // The write takes such an instruction over for the delay slot it turns out to sit in, so a refusal here would be false.
    [Fact]
    public async Task A_delay_slot_already_decoded_does_not_refuse_the_branch_before_it()
    {
        await using var bench = Bench.Create();
        await bench.OpenAsync(Sh2Image.Build(), Sh2Image.Base, writable: true);
        await bench.ScriptAsync("DecodeSlot", "disassemble(toAddr(0x2044));");

        var reply = await bench.DefineAsync("0x2042");

        Assert.Equal(true, ToolReply.Field(reply, "defined"));
    }

    // The start is sound, so refusing would deny a real function. The body alone reads like a whole leaf, so only
    // decoding_stopped tells the caller the flow went on past where decoding could follow it.
    [Theory]
    [InlineData("createWord(toAddr(0x2042));", "0x2040", "00002042")]     // data on the rts the mov falls through to
    [InlineData("createWord(toAddr(0x2044));", "0x2040", "00002042")]     // data in the delay slot of the rts it cannot place
    [InlineData("setBytes(toAddr(0x2042), new byte[] { (byte) 0xff, (byte) 0xff });", "0x2040", "00002042")]  // a word no instruction encodes
    [InlineData("", "0x20fe", "00002100")]                                // the last word falls through past the end of memory
    public async Task A_function_decoding_cut_short_is_made_from_what_was_reached_and_says_where_it_stopped(
        string setup, string start, string stoppedAt)
    {
        await using var bench = Bench.Create();
        await bench.OpenAsync(Sh2Image.Build(), Sh2Image.Base, writable: true);
        if (setup.Length > 0)
        {
            await bench.ScriptAsync("CutTheFlow", setup);
        }

        var reply = await bench.DefineAsync(start);

        Assert.Equal(true, ToolReply.Field(reply, "defined"));
        Assert.Equal(1, ToolReply.Field(reply, "instruction_count"));
        var stop = Assert.Single((IEnumerable<object>)ToolReply.Field(reply, "decoding_stopped")!);
        Assert.Equal(stoppedAt, ToolReply.Field(stop, "at"));
        Assert.NotEmpty((string)ToolReply.Field(stop, "reason")!);
    }

    // The island's flow ends in its rts, so an Error bookmark elsewhere, even on the word after its delay slot, is not its.
    [Fact]
    public async Task A_function_decoded_to_its_end_says_decoding_stopped_nowhere()
    {
        await using var bench = Bench.Create();
        await bench.OpenAsync(Sh2Image.Build(), Sh2Image.Base, writable: true);
        await bench.ScriptAsync("ErrorsNearby", """
            disassemble(toAddr(0x2060));
            currentProgram.getBookmarkManager().setBookmark(toAddr(0x2046), "Error", "Bad Instruction", "placed by the test");
            """);

        var reply = await bench.DefineAsync("0x2040");

        Assert.Equal(3, ToolReply.Field(reply, "instruction_count"));
        Assert.Empty((IEnumerable<object>)ToolReply.Field(reply, "decoding_stopped")!);
    }

    [Fact]
    public async Task Defining_a_function_needs_a_writable_program()
    {
        await using var bench = Bench.Create();
        await bench.OpenAsync(Sh2Image.Build(), Sh2Image.Base);

        await Assert.ThrowsAsync<McpException>(() => bench.DefineAsync("0x2040"));
    }

    // Ghidra's command gives the new function what it reaches, and the one that held the address keeps the rest.
    [Fact]
    public async Task A_start_inside_a_function_carves_that_function_and_says_so()
    {
        await using var bench = Bench.Create();
        var opened = await bench.OpenAsync(Sh2Image.Build(), Sh2Image.Base, writable: true);

        var reply = await bench.DefineAsync("0x2022");

        Assert.Equal(Sh2Image.LeafOne, ToolReply.Field(reply, "carved_from"));
        var edit = Assert.Single(await bench.Journal.ReadAsync((string)ToolReply.Field(opened, "sha")!, Ct), e => e.IsEdit);
        Assert.Equal(Sh2Image.LeafOne, edit.Old);
        using var lease = await bench.Sessions.LeaseAsync(bench.ProgramId, Ct);
        var functions = await lease.Session.Client.ListFunctionsAsync(ct: Ct);
        var bodies = functions.ToDictionary(f => f.EntryPoint, f => string.Join(",", f.Body.Select(r => r.Start + "-" + r.End)));
        Assert.Equal("00002020-00002021", bodies[Sh2Image.LeafOne]);
        Assert.Equal("00002022-00002025", bodies["00002022"]);
    }

    [Fact]
    public async Task Find_bytes_answers_exactly_with_wildcards_and_attribution()
    {
        await using var bench = Bench.Create();
        await bench.OpenAsync(Sh2Image.Build(), Sh2Image.Base);

        Assert.Equal([Sh2Image.MarkerOne, Sh2Image.MarkerThree], await AddressesAsync(bench, "CA FE BA BE"));
        Assert.Equal([Sh2Image.MarkerOne, Sh2Image.MarkerTwo, Sh2Image.MarkerThree], await AddressesAsync(bench, "CA FE ?? ??"));
        Assert.Equal([Sh2Image.MarkerTwo], await AddressesAsync(bench, "C? FE 00 ?1"));

        var inLeaf = ToolReply.Field(await bench.FindAsync("E0 01"), "matches")!;
        Assert.Equal([Sh2Image.LeafOne], Rows(inLeaf, "address"));
        Assert.Equal([Sh2Image.LeafOne], Rows(inLeaf, "function_entry"));
        Assert.Equal(["FUN_00002020"], Rows(inLeaf, "function"));
    }

    [Fact]
    public async Task Find_bytes_pages_by_next_start_and_counts_a_match_starting_at_end()
    {
        await using var bench = Bench.Create();
        await bench.OpenAsync(Sh2Image.Build(), Sh2Image.Base);

        var first = await bench.FindAsync("CA FE ?? ??", limit: 1);
        Assert.Equal(Sh2Image.MarkerOne, Addresses(first).Single());
        Assert.Equal(Sh2Image.MarkerTwo, ToolReply.Field(first, "next_start"));
        var second = await bench.FindAsync("CA FE ?? ??", Sh2Image.MarkerTwo, limit: 1);
        Assert.Equal(Sh2Image.MarkerTwo, Addresses(second).Single());
        var third = await bench.FindAsync("CA FE ?? ??", (string)ToolReply.Field(second, "next_start")!, limit: 1);
        Assert.Equal(Sh2Image.MarkerThree, Addresses(third).Single());
        Assert.Null(ToolReply.Field(third, "next_start"));

        var bounded = await bench.FindAsync("CA FE ?? ??", Sh2Image.MarkerTwo, Sh2Image.MarkerThree);
        Assert.Equal([Sh2Image.MarkerTwo, Sh2Image.MarkerThree], Addresses(bounded));
    }

    // MarkerTwo sits at 0x2054, a word but not a doubleword in: the wildcards are read off each match, and a page cut by
    // the limit names the next match it would keep, not the next it would drop.
    [Fact]
    public async Task Find_bytes_keeps_aligned_matches_and_says_what_each_holds()
    {
        await using var bench = Bench.Create();
        await bench.OpenAsync(Sh2Image.Build(), Sh2Image.Base);

        var any = ToolReply.Field(await bench.FindAsync("CA FE ?? ??"), "matches")!;
        Assert.Equal(["CAFEBABE", "CAFE0001", "CAFEBABE"], Rows(any, "bytes_hex"));

        Assert.Equal([Sh2Image.MarkerOne, Sh2Image.MarkerThree], Addresses(await bench.FindAsync("CA FE ?? ??", alignment: 8)));
        var first = await bench.FindAsync("CA FE ?? ??", limit: 1, alignment: 8);
        Assert.Equal(Sh2Image.MarkerOne, Addresses(first).Single());
        Assert.Equal(Sh2Image.MarkerThree, ToolReply.Field(first, "next_start"));
    }

    // The image starts two bytes past a word, so a word's offset in its block and its address disagree: 0x1004 starts
    // a word of the address space, and 0x1006 is four bytes into the block.
    [Fact]
    public async Task Find_bytes_aligns_by_address_not_by_offset_in_the_block()
    {
        await using var bench = Bench.Create();
        await bench.OpenAsync([0x00, 0x09, 0xCA, 0xFE, 0xCA, 0xFE, 0x00, 0x09], entry: null, baseAddress: "0x1002");

        Assert.Equal(["00001004", "00001006"], Addresses(await bench.FindAsync("CA FE")));
        Assert.Equal(["00001004", "00001006"], Addresses(await bench.FindAsync("CA FE", alignment: 0)));
        Assert.Equal(["00001004"], Addresses(await bench.FindAsync("CA FE", alignment: 4)));
    }

    // FF FF FF FF starts 29 times in the fill at 1020, once at 1048, and once in the image's last four bytes.
    private static byte[] Fills()
    {
        var image = new byte[0x60];
        image[1] = 0x0B;                        // 1000: rts
        image[3] = 0x09;                        // 1002: nop
        image.AsSpan(0x20, 0x20).Fill(0xFF);
        image.AsSpan(0x48, 4).Fill(0xFF);
        image.AsSpan(0x5C, 4).Fill(0xFF);
        return image;
    }

    private static (string Address, long Count, string Last)[] Runs(object reply) =>
        [.. ((IEnumerable<object>)ToolReply.Field(reply, "matches")!).Select(m =>
            ((string)ToolReply.Field(m, "address")!, (long)ToolReply.Field(m, "run_count")!, (string)ToolReply.Field(m, "run_last")!))];

    // A fill matches a pattern of its byte at every address. A row for each of those starts made a page of a thousand
    // cover a thousand bytes of fill, and a call for every thousand more.
    [Fact]
    public async Task Find_bytes_gives_starts_that_follow_one_another_as_one_run_and_counts_runs_against_the_limit()
    {
        await using var bench = Bench.Create();
        await bench.OpenAsync(Fills(), entry: "0x1000", baseAddress: "0x1000");

        // The control: without runs every overlapping start is a row, and a page of five ends inside the fill.
        var each = await bench.FindAsync("FF FF FF FF");
        Assert.Equal(31, Addresses(each).Length);
        Assert.All((IEnumerable<object>)ToolReply.Field(each, "matches")!, m => Assert.Null(ToolReply.Field(m, "run_count")));
        Assert.Equal("00001025", ToolReply.Field(await bench.FindAsync("FF FF FF FF", limit: 5), "next_start"));

        Assert.Equal(
            [("00001020", 29L, "0000103c"), ("00001048", 1L, "00001048"), ("0000105c", 1L, "0000105c")],
            Runs(await bench.FindAsync("FF FF FF FF", runs: true)));
        // A run longer than the limit does not end the page: the limit counts runs, and the next start is the next run's.
        var one = await bench.FindAsync("FF FF FF FF", limit: 1, runs: true);
        Assert.Equal([("00001020", 29L, "0000103c")], Runs(one));
        Assert.Equal("00001048", ToolReply.Field(one, "next_start"));
        // Aligned, a run is the starts one alignment apart.
        Assert.Equal(
            [("00001020", 8L, "0000103c"), ("00001048", 1L, "00001048"), ("0000105c", 1L, "0000105c")],
            Runs(await bench.FindAsync("FF FF FF FF", alignment: 4, runs: true)));
        // end is the last place a match may start, inside a run too.
        Assert.Equal([("00001020", 5L, "00001024")], Runs(await bench.FindAsync("FF FF FF FF", end: "0x1024", runs: true)));
        // A wildcard's byte is read off the first start: the 00 before the fill, which no later start holds.
        var open = await bench.FindAsync("?? FF FF FF", end: "0x1040", runs: true);
        Assert.Equal([("0000101f", 30L, "0000103c")], Runs(open));
        Assert.Equal(["00FFFFFF"], Rows(ToolReply.Field(open, "matches")!, "bytes_hex"));
    }

    [Fact]
    public async Task A_run_goes_on_across_two_adjacent_blocks()
    {
        await using var bench = Bench.Create();
        await bench.OpenAsync(Fills(), entry: "0x1000", baseAddress: "0x1000", writable: true);
        await bench.ScriptAsync("AddFill", """
            currentProgram.getMemory().createInitializedBlock("next", toAddr(0x1060),
                new java.io.ByteArrayInputStream(new byte[] {-1, -1, -1, -1, 0}), 5, monitor, false);
            """);

        Assert.Equal([("0000105c", 5L, "00001060")], Runs(await bench.FindAsync("FF FF FF FF", start: "0x1050", runs: true)));
    }

    // The server compares a run over reads of 64 KiB, and a stride of 3 puts no start on a read's first byte twice running.
    [Fact]
    public async Task A_run_longer_than_one_read_of_memory_is_one_run_of_bytes_and_of_values()
    {
        var image = new byte[0x20010];
        image[1] = 0x0B;                        // 1000: rts
        image[3] = 0x09;                        // 1002: nop
        image.AsSpan(0x10).Fill(0x55);          // 1010 to 2100f
        await using var bench = Bench.Create();
        await bench.OpenAsync(image, entry: "0x1000", baseAddress: "0x1000");

        Assert.Equal([("00001010", 0x20000L - 3, "0002100c")], Runs(await bench.FindAsync("55 55 55 55", runs: true)));
        Assert.Equal([("00001011", 43690L, "0002100c")], Runs(await bench.FindAsync("55 55 55 55", alignment: 3, runs: true)));

        var bytes = await NavigationTools.FindValues(bench.Sessions, bench.ProgramId, "0x55", size: 1, runs: true, ct: Ct);
        Assert.Equal([("00001010", 0x20000L, "0002100f")], Runs(bytes));
        var words = await NavigationTools.FindValues(bench.Sessions, bench.ProgramId, "0x55555555", runs: true, ct: Ct);
        Assert.Equal([("00001010", 0x8000L, "0002100c")], Runs(words));
    }

    // Four pointers into 2000-2fff in a row, a word that is none, and a fifth: two runs, and without runs five rows.
    [Fact]
    public async Task Find_values_gives_a_table_of_values_in_the_range_as_one_run()
    {
        var image = new byte[0x40];
        image[1] = 0x0B;                        // 2000: rts
        image[3] = 0x09;                        // 2002: nop
        uint[] table = [0x2000, 0x2abc, 0x2000, 0x2ffc, 0x9000, 0x2004];
        for (var i = 0; i < table.Length; i++)
        {
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(image.AsSpan(0x10 + (4 * i)), table[i]);
        }
        await using var bench = Bench.Create();
        await bench.OpenAsync(image, entry: Sh2Image.Base);

        var each = await NavigationTools.FindValues(bench.Sessions, bench.ProgramId, "0x2000", "0x2fff", ct: Ct);
        Assert.Equal(["00002010", "00002014", "00002018", "0000201c", "00002024"], Rows(ToolReply.Field(each, "matches")!, "address"));

        var runs = await NavigationTools.FindValues(bench.Sessions, bench.ProgramId, "0x2000", "0x2fff", runs: true, ct: Ct);
        Assert.Equal([("00002010", 4L, "0000201c"), ("00002024", 1L, "00002024")], Runs(runs));
        // The row is the first match's: its value, not the last's.
        Assert.Equal(["0x00002000", "0x00002004"], Rows(ToolReply.Field(runs, "matches")!, "value"));
        var one = await NavigationTools.FindValues(bench.Sessions, bench.ProgramId, "0x2000", "0x2fff", limit: 1, runs: true, ct: Ct);
        Assert.Equal([("00002010", 4L, "0000201c")], Runs(one));
        Assert.Equal("00002024", ToolReply.Field(one, "next_start"));
    }

    // A function whose body is two ranges with its literal pool between them: a long the code loads whole, and a word it
    // sign-extends to ffff8000. The import's entry is a stub past it, so nothing has decoded the function yet.
    private static byte[] PoolBetweenTwoRanges()
    {
        ushort[] words =
        [
            0xD102,             // 2000: mov.l @(0x200c),r1
            0x9205,             // 2002: mov.w @(0x2010),r2
            0xA006,             // 2004: bra 0x2014
            0x0009,             // 2006: nop, in its delay slot
            0x0009, 0x0009,     // 2008: reached by nothing
            0x1234, 0x5678,     // 200c: the long
            0x8000,             // 2010: the word
            0x0009,             // 2012: reached by nothing
            0x000B, 0x0009,     // 2014: rts; nop
            0x000B, 0x0009,     // 2018: the stub: rts; nop
        ];
        var image = new byte[2 * words.Length];
        for (var i = 0; i < words.Length; i++)
        {
            System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(image.AsSpan(2 * i), words[i]);
        }
        return image;
    }

    private static object OnlyMatch(object reply) => Assert.Single((IEnumerable<object>)ToolReply.Field(reply, "matches")!);

    private static (string Name, string Entry)[] XrefFunctions(object match) =>
        [.. ((IEnumerable<object>)ToolReply.Field(match, "xref_functions")!).Select(f =>
            ((string)ToolReply.Field(f, "name")!, (string)ToolReply.Field(f, "entry")!))];

    // A pool lies in no function's body, so in_function is false on it and nothing on the match named the code that
    // loads it: a call to xrefs per match did.
    [Fact]
    public async Task Find_values_names_the_function_whose_code_refers_to_a_pool_word()
    {
        await using var bench = Bench.Create();
        await bench.OpenAsync(PoolBetweenTwoRanges(), entry: "0x2018", writable: true);

        // Before anything decoded the loader, nothing refers to the pool, and the lists say so by being empty.
        var before = OnlyMatch(await NavigationTools.FindValues(bench.Sessions, bench.ProgramId, "0x12345678", ct: Ct));
        Assert.Equal(("0000200c", false), ((string)ToolReply.Field(before, "address")!, (bool)ToolReply.Field(before, "in_function")!));
        Assert.Empty((IEnumerable<string>)ToolReply.Field(before, "xref_from")!);
        Assert.Empty(XrefFunctions(before));

        await bench.DefineAsync("0x2000");
        // Decoding the loader makes no reference to its pool on SuperH: analysis does.
        var decoded = OnlyMatch(await NavigationTools.FindValues(bench.Sessions, bench.ProgramId, "0x12345678", ct: Ct));
        Assert.Empty((IEnumerable<string>)ToolReply.Field(decoded, "xref_from")!);
        await AnnotationTools.Analyze(bench.Sessions, bench.Journal, bench.ProgramId, ct: Ct);

        var pool = OnlyMatch(await NavigationTools.FindValues(bench.Sessions, bench.ProgramId, "0x12345678", ct: Ct));
        Assert.False((bool)ToolReply.Field(pool, "in_function")!);
        Assert.Equal(["00002000"], (IEnumerable<string>)ToolReply.Field(pool, "xref_from")!);
        Assert.Equal([("FUN_00002000", "00002000")], XrefFunctions(pool));
        Assert.Null(ToolReply.Field(pool, "xrefs_outside_functions"));

        // A value inside an instruction is in the body, and a reference to the instruction would be a jump to it.
        var inCode = OnlyMatch(await NavigationTools.FindValues(bench.Sessions, bench.ProgramId, "0xD102", size: 2, ct: Ct));
        Assert.Equal(("instruction", true), ((string)ToolReply.Field(inCode, "code_unit")!, (bool)ToolReply.Field(inCode, "in_function")!));
        Assert.Null(ToolReply.Field(inCode, "xref_from"));
        Assert.Null(ToolReply.Field(inCode, "xref_functions"));
    }

    // mov.w loads 8000 and the register holds ffff8000: the value the code works with is in no four bytes.
    [Fact]
    public async Task Find_values_finds_a_sign_extended_word_at_its_stored_size_and_an_empty_search_names_that_form()
    {
        await using var bench = Bench.Create();
        await bench.OpenAsync(PoolBetweenTwoRanges(), entry: "0x2018");

        var widened = await NavigationTools.FindValues(bench.Sessions, bench.ProgramId, "0xffff8000", ct: Ct);

        Assert.Empty((IEnumerable<object>)ToolReply.Field(widened, "matches")!);
        var absence = ToolReply.Field(widened, "absence")!;
        Assert.Contains("sign-extends", (string)ToolReply.Field(absence, "stored_form")!, StringComparison.Ordinal);
        var shorter = Assert.Single((IEnumerable<object>)ToolReply.Field(absence, "shorter_forms")!);
        Assert.Equal(("0x8000", 2), ((string)ToolReply.Field(shorter, "min")!, (int)ToolReply.Field(shorter, "size")!));
        // The form it names finds the word.
        var stored = await NavigationTools.FindValues(bench.Sessions, bench.ProgramId, "0x8000", size: 2, ct: Ct);
        Assert.Equal("00002010", ToolReply.Field(OnlyMatch(stored), "address"));
    }

    // Each match carries its bytes, so the server ends a page at 16 MiB of them: two matches of a pattern just over
    // half that are two pages, and the first names the second as its next start. Both searches end at the second
    // match, since one that went on past it ran for minutes, each later start matching nearly all of the pattern.
    [Fact]
    public async Task A_page_of_long_matches_ends_where_their_bytes_would_pass_the_budget()
    {
        const int half = (8 * 1024 * 1024) + 1;
        const string second = "00002001";
        await using var bench = Bench.Create();
        await bench.OpenAsync(new byte[half + 1], entry: null);
        using var lease = await bench.Sessions.LeaseAsync(bench.ProgramId, Ct);

        var first = await lease.Session.Client.FindBytesAsync(new byte[half], end: second, limit: 10, ct: Ct);

        var match = Assert.Single(first.Matches);
        Assert.Equal("00002000", match.Address);
        Assert.Equal(half, match.Bytes.Length);
        Assert.Equal(second, first.NextStart);
        var next = await lease.Session.Client.FindBytesAsync(new byte[half], start: second, end: second, limit: 10, ct: Ct);
        Assert.Equal(second, Assert.Single(next.Matches).Address);
        Assert.Null(next.NextStart);
    }

    // An empty answer is only worth what it covered: the whole image, and it says so.
    [Fact]
    public async Task An_absent_pattern_reports_every_byte_of_the_image_as_searched()
    {
        await using var bench = Bench.Create();
        var image = Sh2Image.Build();
        await bench.OpenAsync(image, Sh2Image.Base);

        var reply = await bench.FindAsync("DE AD BE EF");

        Assert.Empty(Addresses(reply));
        Assert.NotNull(ToolReply.Field(reply, "absence"));
        Assert.Equal((ulong)image.Length, ToolReply.Field(ToolReply.Field(reply, "searched")!, "bytes"));
    }

    // Bytes a skipped block holds are not found, and the reply is what stops that reading as "not in the program".
    [Fact]
    public async Task Blocks_that_cannot_be_searched_are_named_and_a_pattern_runs_across_adjacent_blocks()
    {
        await using var bench = Bench.Create();
        await bench.OpenAsync(Sh2Image.Build(), Sh2Image.Base, writable: true);
        await bench.ScriptAsync("AddBlocks", """
            var memory = currentProgram.getMemory();
            memory.createUninitializedBlock("empty", toAddr(0x9000), 0x10, false);
            var other = currentProgram.getAddressFactory().getAddressSpace("OTHER").getAddress(0x100);
            memory.createInitializedBlock("notes", other, new java.io.ByteArrayInputStream(new byte[] {0x7A, 0x7B, 0x7C, 0x7D}), 4, monitor, false);
            memory.createInitializedBlock("next", toAddr(0x2100), new java.io.ByteArrayInputStream(new byte[] {0x33, 0x44}), 2, monitor, false);
            """);

        var across = ToolReply.Field(await bench.FindAsync("11 22 ?? 44"), "matches")!;
        Assert.Equal(["000020fe"], Rows(across, "address"));
        // Read across the seam too, so the wildcard is the byte the next block holds.
        Assert.Equal(["11223344"], Rows(across, "bytes_hex"));

        var reply = await bench.FindAsync("7A 7B 7C 7D");
        Assert.Empty(Addresses(reply));
        var searched = ToolReply.Field(reply, "searched")!;
        Assert.Equal(["empty"], Names(ToolReply.Field(searched, "skipped_uninitialized")!));
        Assert.Equal(["notes"], Names(ToolReply.Field(searched, "skipped_not_loaded")!));
        Assert.Equal(["ram", "next"], Names(ToolReply.Field(searched, "blocks")!));

        // The control: the bytes really are there, in the block the search says it skipped.
        using var lease = await bench.Sessions.LeaseAsync(bench.ProgramId, Ct);
        Assert.Equal(0x7A, (await lease.Session.Client.ReadBytesAsync("OTHER:00000100", 4, Ct))[0]);
    }

    // AVR8's definition adds a view of the image under another name. Its bytes are the image's: one patched byte is one match.
    [Fact]
    public async Task A_view_of_the_image_is_named_and_its_bytes_count_once()
    {
        await using var bench = Bench.Create();
        var image = new byte[0x100];
        image[0x85] = 0x55;
        await bench.OpenAsync(image, entry: null, "avr8:LE:16:default", "0x100");

        var reply = await bench.FindAsync("55");

        Assert.Equal(["code"], Rows(ToolReply.Field(reply, "matches")!, "block"));
        var searched = ToolReply.Field(reply, "searched")!;
        Assert.Equal((ulong)image.Length, ToolReply.Field(searched, "bytes"));
        Assert.Equal(["code"], Names(ToolReply.Field(searched, "blocks")!));
        Assert.Equal(["codebyte"], Names(ToolReply.Field(searched, "skipped_mapped")!));
        Assert.DoesNotContain("codebyte", Names(ToolReply.Field(searched, "skipped_uninitialized")!));
    }

    [Fact]
    public async Task A_pattern_of_nothing_but_wildcards_and_a_start_past_the_end_are_refused()
    {
        await using var bench = Bench.Create();
        await bench.OpenAsync(Sh2Image.Build(), Sh2Image.Base);

        await Assert.ThrowsAsync<GhidraException>(() => bench.FindAsync("?? ??"));
        await Assert.ThrowsAsync<GhidraException>(() => bench.FindAsync("CA FE ?? ??", Sh2Image.MarkerThree, Sh2Image.MarkerTwo));
        await Assert.ThrowsAsync<McpException>(() => bench.FindAsync("CA FE", alignment: -1));
    }

    [Fact]
    public async Task A_fresh_import_verifies_and_says_what_its_entry_came_to()
    {
        await using var bench = Bench.Create();
        var image = Sh2Image.Build();
        await bench.OpenAsync(image, Sh2Image.Base);

        var reply = await bench.VerifyAsync();

        Assert.Equal("matched", ToolReply.Field(reply, "verdict"));
        var bytes = ToolReply.Field(reply, "bytes")!;
        Assert.Equal((long)image.Length, ToolReply.Field(bytes, "mapped_bytes"));
        Assert.Equal(ToolReply.Field(bytes, "recorded_sha256"), ToolReply.Field(bytes, "mapped_sha256"));
        Assert.Equal(true, ToolReply.Field(bytes, "compared_with_source"));
        Assert.Empty(Names(ToolReply.Field(bytes, "differences")!));
        var entry = ToolReply.Field(reply, "entry")!;
        Assert.Equal(Sh2Image.Entry, ToolReply.Field(entry, "address"));
        Assert.Equal(true, ToolReply.Field(entry, "stated"));
        Assert.Equal(true, ToolReply.Field(entry, "decoded"));
        Assert.Equal("FUN_00002000", ToolReply.Field(entry, "function"));
    }

    // The ranges are the point: a hash alone says something moved and not what.
    [Fact]
    public async Task A_patched_byte_differs_with_its_exact_range_and_a_changed_source_names_none()
    {
        await using var bench = Bench.Create();
        await bench.OpenAsync(Sh2Image.Build(), Sh2Image.Base, writable: true);
        await bench.ScriptAsync("Patch", """
            setByte(toAddr(0x2081), (byte) 0x55);
            setByte(toAddr(0x2082), (byte) 0x66);
            setByte(toAddr(0x2090), (byte) 0x77);
            """);

        var reply = await bench.VerifyAsync();

        Assert.Equal("differs", ToolReply.Field(reply, "verdict"));
        Assert.Equal(true, ToolReply.Field(ToolReply.Field(reply, "base_address")!, "matched"));
        var differences = ToolReply.Field(ToolReply.Field(reply, "bytes")!, "differences")!;
        Assert.Equal(["00002081", "00002090"], Rows(differences, "address"));
        Assert.Equal([0x81L, 0x90L], ((System.Collections.IEnumerable)differences).Cast<object>().Select(d => (long)ToolReply.Field(d, "file_offset")!));
        Assert.Equal([2, 1], ((System.Collections.IEnumerable)differences).Cast<object>().Select(d => (int)ToolReply.Field(d, "length")!));

        await File.WriteAllBytesAsync(bench.ImagePath, [1, 2, 3], Ct);
        var blind = await bench.VerifyAsync();
        Assert.Equal("differs", ToolReply.Field(blind, "verdict"));
        Assert.Equal(false, ToolReply.Field(ToolReply.Field(blind, "bytes")!, "compared_with_source"));
        Assert.Empty(Names(ToolReply.Field(ToolReply.Field(blind, "bytes")!, "differences")!));
    }

    [Fact]
    public async Task An_image_moved_off_its_recorded_base_differs_and_its_bytes_still_match()
    {
        await using var bench = Bench.Create();
        await bench.OpenAsync(Sh2Image.Build(), Sh2Image.Base, writable: true);
        await bench.ScriptAsync("Rebase", "currentProgram.setImageBase(toAddr(0x4000), true);");

        var reply = await bench.VerifyAsync();

        Assert.Equal("differs", ToolReply.Field(reply, "verdict"));
        var placement = ToolReply.Field(reply, "base_address")!;
        Assert.Equal(false, ToolReply.Field(placement, "matched"));
        Assert.Equal("00004000", ToolReply.Field(placement, "program"));
        Assert.Equal(true, ToolReply.Field(ToolReply.Field(reply, "bytes")!, "matched"));
    }

    [Fact]
    public async Task A_program_a_container_placed_is_not_applicable()
    {
        await using var bench = Bench.Create();
        var (elf, _) = ElfWithImports.Build();
        await bench.OpenAsync(elf, entry: null, language: null, baseAddress: null);

        var reply = await bench.VerifyAsync();

        Assert.Equal("not_applicable", ToolReply.Field(reply, "verdict"));
    }

    // The file's own loader runs whatever language is stated, so a stated language does not make a program raw.
    [Fact]
    public async Task A_language_stated_for_a_container_leaves_it_a_container()
    {
        await using var bench = Bench.Create();

        var opened = await bench.OpenAsync(WholeFileElf(), entry: null, "x86:LE:64:default", baseAddress: null);

        Assert.Null(ToolReply.Field(ToolReply.Field(opened, "import")!, "entry"));
        Assert.Equal("not_applicable", ToolReply.Field(await bench.VerifyAsync(), "verdict"));
    }

    // One PT_LOAD over the whole file, so no gap between pieces can be what makes a verdict not_applicable.
    private static byte[] WholeFileElf()
    {
        using var stream = new MemoryStream(new byte[0x100]);
        using var w = new BinaryWriter(stream);
        w.Write([0x7F, (byte)'E', (byte)'L', (byte)'F', 2, 1, 1]);  // 64-bit, little-endian, version 1
        stream.Position = 16;
        w.Write((ushort)2);     // ET_EXEC
        w.Write((ushort)62);    // x86-64
        w.Write(1);             // e_version
        w.Write(0x400078UL);    // e_entry
        w.Write(64UL);          // e_phoff
        w.Write(0UL);           // e_shoff
        w.Write(0);             // e_flags
        w.Write((ushort)64);    // e_ehsize
        w.Write((ushort)56);    // e_phentsize
        w.Write((ushort)1);     // e_phnum
        w.Write((ushort)64);    // e_shentsize
        w.Write(0);             // e_shnum, e_shstrndx
        w.Write(1);             // PT_LOAD
        w.Write(5);             // read, execute
        w.Write(0UL);           // p_offset
        w.Write(0x400000UL);    // p_vaddr
        w.Write(0x400000UL);    // p_paddr
        w.Write(0x100UL);       // p_filesz
        w.Write(0x100UL);       // p_memsz
        w.Write(0x1000UL);      // p_align
        w.Write((byte)0xC3);    // ret, at e_entry
        return stream.ToArray();
    }

    // The program names its loader, so a project needs nothing recorded at its import to be told from a container.
    [Fact]
    public async Task A_reopened_raw_image_still_verifies()
    {
        await using var bench = Bench.Create();
        var image = Sh2Image.Build();
        await bench.OpenAsync(image, Sh2Image.Base);
        await ProgramTools.CloseProgram(bench.Sessions, bench.ProgramId, ct: Ct);

        await bench.OpenAsync(image, Sh2Image.Base);

        Assert.Equal("matched", ToolReply.Field(await bench.VerifyAsync(), "verdict"));
    }

    // A segmented address is a place in both its numbers, and a base stated as one number lands in that form.
    [Theory]
    [InlineData("0x10000")]
    [InlineData("1000:0000")]
    public async Task A_segmented_base_is_compared_as_the_place_it_is(string stated)
    {
        await using var bench = Bench.Create();
        await bench.OpenAsync(new byte[0x100], entry: null, "x86:LE:16:Real Mode", stated, writable: true);

        Assert.Equal("matched", ToolReply.Field(await bench.VerifyAsync(), "verdict"));

        await bench.ScriptAsync("Rebase", """currentProgram.setImageBase(toAddr("2000:0000"), true);""");
        var moved = await bench.VerifyAsync();
        Assert.Equal("differs", ToolReply.Field(moved, "verdict"));
        Assert.Equal(false, ToolReply.Field(ToolReply.Field(moved, "base_address")!, "matched"));
    }

    [Fact]
    public async Task Call_edges_bodies_references_and_instructions_are_exact()
    {
        await using var bench = Bench.Create();
        await bench.OpenAsync(Sh2Image.Build(), Sh2Image.Base);
        using var lease = await bench.Sessions.LeaseAsync(bench.ProgramId, Ct);
        var client = lease.Session.Client;

        var functions = (await client.ListFunctionsAsync(includeCalls: true, Ct)).ToDictionary(f => f.EntryPoint);
        Assert.Equal([Sh2Image.LeafOne, Sh2Image.LeafTwo], functions[Sh2Image.Entry].CallEntries!.Order(StringComparer.Ordinal));
        Assert.Empty(functions[Sh2Image.LeafOne].CallEntries!);
        Assert.Empty(functions[Sh2Image.LeafTwo].CallEntries!);
        Assert.Equal("00002000-00002011", Body(functions[Sh2Image.Entry]));
        Assert.Equal("00002020-00002025", Body(functions[Sh2Image.LeafOne]));
        Assert.Equal("00002030-00002035", Body(functions[Sh2Image.LeafTwo]));

        Assert.Equal(["00002002 UNCONDITIONAL_CALL"], await ReferencesToAsync(client, Sh2Image.LeafOne));
        Assert.Equal(["00002008 COMPUTED_CALL", "00002014 DATA"], await ReferencesToAsync(client, Sh2Image.LeafTwo));

        // The listing runs on to the next instruction it holds, so the nop at 2012, which no flow reaches, is not one.
        var listing = await client.GetInstructionsAsync(Sh2Image.Entry, 10, Ct);
        Assert.Equal(
            ["00002000", "00002002", "00002004", "00002006", "00002008", "0000200a", "0000200c", "0000200e", "00002010", Sh2Image.LeafOne],
            listing.Select(i => i.Address));

        static string Body(GhidraFunction f) => string.Join(",", f.Body.Select(r => r.Start + "-" + r.End));

        static async Task<string[]> ReferencesToAsync(GhidraClient client, string address) =>
            [.. (await client.GetReferencesToAsync(address, Ct)).Select(r => r.FromAddress + " " + r.ReferenceType).Order(StringComparer.Ordinal)];
    }

    private static async Task<string[]> AddressesAsync(Bench bench, string pattern) => Addresses(await bench.FindAsync(pattern));

    private static string[] Addresses(object reply) => Rows(ToolReply.Field(reply, "matches")!, "address");

    private static string[] Names(object rows) => Rows(rows, "name");

    private static string[] Rows(object rows, string field) =>
        [.. ((System.Collections.IEnumerable)rows).Cast<object>().Select(r => (string)ToolReply.Field(r, field)!)];

    // An SH-2A image imported as SH-2 lost every floating-point instruction without a word from the import (D126).
    [Fact]
    public async Task Flow_that_stops_on_an_instruction_the_language_lacks_is_counted_and_the_variant_that_has_it_named()
    {
        await using var bench = Bench.Create();
        var opened = await bench.OpenAsync(Sh2Image.WithAnInstructionSh2Lacks(), Sh2Image.Base);

        var import = ToolReply.Field(opened, "import")!;
        Assert.Equal(1, ToolReply.Field(import, "undecodable_flow_targets"));
        var undecodable = ToolReply.Field(import, "undecodable")!;
        Assert.Equal([Sh2Image.FpuWord], (IEnumerable<string>)ToolReply.Field(undecodable, "samples")!);
        Assert.Equal(
            new Dictionary<string, int> { [Sh2Image.Sh2A] = 1 },
            (Dictionary<string, int>)ToolReply.Field(undecodable, "decoded_by_variants")!);

        var survey = await GraphTools.SurveyProgram(bench.Sessions, bench.ProgramId, ct: Ct);
        Assert.Equal(1, ToolReply.Field(survey, "undecodable_flow_targets"));
    }

    [Fact]
    public async Task Under_the_variant_that_has_the_instruction_nothing_is_undecodable()
    {
        await using var bench = Bench.Create();
        var opened = await bench.OpenAsync(Sh2Image.WithAnInstructionSh2Lacks(), Sh2Image.Base, Sh2Image.Sh2A);

        var import = ToolReply.Field(opened, "import")!;
        Assert.Equal(0, ToolReply.Field(import, "undecodable_flow_targets"));
        Assert.Null(ToolReply.Field(import, "undecodable"));
        var survey = await GraphTools.SurveyProgram(bench.Sessions, bench.ProgramId, ct: Ct);
        Assert.Equal(0, ToolReply.Field(survey, "undecodable_flow_targets"));
        Assert.Null(ToolReply.Field(survey, "undecodable"));
    }

    [Fact]
    public async Task A_filtered_language_list_says_what_each_other_variant_decodes_that_a_language_does_not()
    {
        await using var bench = Bench.Create();

        var page = await ProgramTools.ListLanguages(bench.Sessions, "superh", ct: Ct);

        var rows = ((IEnumerable<object>)ToolReply.Field(page, "Items")!).ToDictionary(r => (string)ToolReply.Field(r, "id")!);
        var gap = Assert.Single(
            (IEnumerable<object>)ToolReply.Field(rows[Sh2Image.Language], "not_decoded")!,
            g => (string)ToolReply.Field(g, "language_id")! == Sh2Image.Sh2A);
        Assert.True((int)ToolReply.Field(gap, "encodings")! > 0);
        Assert.Contains("fadd", (IEnumerable<string>)ToolReply.Field(gap, "mnemonics")!);
        // SH-2A decodes everything SH-2 and SH-1 do.
        Assert.Null(ToolReply.Field(rows[Sh2Image.Sh2A], "not_decoded"));
    }

    // Code no function holds, on a program opened read-only, could be neither decompiled nor defined (D127).
    [Fact]
    public async Task Code_no_function_holds_decompiles_from_its_address_on_a_read_only_program_and_nothing_is_written()
    {
        await using var bench = Bench.Create();
        await bench.OpenAsync(Sh2Image.Build(), Sh2Image.Base);
        var functions = await bench.FunctionEntriesAsync();
        const string Changes = "println(currentProgram.getModificationNumber() + \" \" + currentProgram.getListing().getNumInstructions());";
        var before = await bench.ScriptAsync("ChangesBefore", Changes);

        await Assert.ThrowsAsync<McpException>(() => CodeTools.Decompile(bench.Sessions, bench.ProgramId, "0x" + Sh2Image.Island, ct: Ct));
        var decompiled = await CodeTools.Decompile(bench.Sessions, bench.ProgramId, "0x" + Sh2Image.Island, asEntry: true, ct: Ct);

        Assert.Equal(true, ToolReply.Field(decompiled, "is_success"));
        Assert.Equal(true, ToolReply.Field(decompiled, "no_function"));
        Assert.Equal(Sh2Image.Island, ToolReply.Field(decompiled, "entry"));
        Assert.Contains("return 3;", ((TextBlock)ToolReply.Field(decompiled, "code")!).Text, StringComparison.Ordinal);
        Assert.Equal(functions, await bench.FunctionEntriesAsync());
        Assert.Equal(before, await bench.ScriptAsync("ChangesAfter", Changes));

        // A function that holds the address is decompiled as it is.
        var held = await CodeTools.Decompile(bench.Sessions, bench.ProgramId, "0x" + Sh2Image.LeafOne, asEntry: true, ct: Ct);
        Assert.Null(ToolReply.Field(held, "no_function"));
        Assert.Equal(Sh2Image.LeafOne, ToolReply.Field(held, "entry"));
    }

    [Fact]
    public async Task Decoding_reads_bytes_the_listing_lacks_under_the_program_language_or_another_and_says_where_it_stopped()
    {
        await using var bench = Bench.Create();
        await bench.OpenAsync(Sh2Image.WithAnInstructionSh2Lacks(), Sh2Image.Base);
        var instructions = await bench.ScriptAsync("Count", "println(\"\" + currentProgram.getListing().getNumInstructions());");

        var own = await NavigationTools.Decode(bench.Sessions, bench.ProgramId, "0x2000", ct: Ct);

        Assert.Equal(Sh2Image.Language, ToolReply.Field(own, "language"));
        var row = Assert.Single((IEnumerable<object>)ToolReply.Field(own, "instructions")!);
        Assert.Equal(("mov #0x1,r0", "same"), ((string)ToolReply.Field(row, "text")!, (string)ToolReply.Field(row, "in_listing")!));
        Assert.Equal((Sh2Image.FpuWord, "undecodable"), ((string)ToolReply.Field(own, "stopped_at")!, (string)ToolReply.Field(own, "stop_reason")!));

        var other = await NavigationTools.Decode(bench.Sessions, bench.ProgramId, "0x2000", count: 4, languageId: Sh2Image.Sh2A, ct: Ct);

        Assert.Equal(Sh2Image.Sh2A, ToolReply.Field(other, "language"));
        var rows = ((IEnumerable<object>)ToolReply.Field(other, "instructions")!).ToList();
        // The underscore is how Ghidra marks an instruction decoded in a delay slot, as its listing does.
        Assert.Equal(
            ["mov #0x1,r0 same", "fadd fr2,fr1 undefined", "rts undefined", "_nop undefined"],
            rows.Select(r => $"{ToolReply.Field(r, "text")} {ToolReply.Field(r, "in_listing")}"));
        Assert.Equal("F120", ToolReply.Field(rows[1], "bytes_hex"));
        Assert.Equal(("00002008", "count"), ((string)ToolReply.Field(other, "stopped_at")!, (string)ToolReply.Field(other, "stop_reason")!));
        Assert.Equal(instructions, await bench.ScriptAsync("CountAfter", "println(\"\" + currentProgram.getListing().getNumInstructions());"));
    }

    // Ghidra's PseudoDisassembler takes a flag for a delay slot and never reads it, so under the program's own language the
    // slot read as a plain instruction, and in_listing said the listing held another one where it holds this one.
    [Theory]
    [MemberData(nameof(BranchesWithADelaySlot))]
    public async Task Under_the_program_language_an_instruction_in_a_delay_slot_reads_as_the_listing_writes_it(
        string language, byte[] image, string entry, string start, string[] expected)
    {
        await using var bench = Bench.Create();
        await bench.OpenAsync(image, entry, language, entry);

        var own = await NavigationTools.Decode(bench.Sessions, bench.ProgramId, start, count: expected.Length, ct: Ct);

        Assert.Equal(language, ToolReply.Field(own, "language"));
        Assert.Equal(
            expected,
            ((IEnumerable<object>)ToolReply.Field(own, "instructions")!).Select(r => $"{ToolReply.Field(r, "text")} {ToolReply.Field(r, "in_listing")}"));
    }

    public static TheoryData<string, byte[], string, string, string[]> BranchesWithADelaySlot => new()
    {
        // LeafOne: mov #1,r0; rts; nop, reached from the entry.
        { Sh2Image.Language, Sh2Image.Build(), Sh2Image.Base, "0x2020", ["mov #0x1,r0 same", "rts same", "_nop same"] },
        {
            "MIPS:LE:32:default",
            [
                0x08, 0x00, 0xE0, 0x03,     // jr ra
                0x03, 0x00, 0x02, 0x24,     // li v0,3, in its delay slot
                0x00, 0x00, 0x00, 0x00,     // nop
            ],
            "0x1000", "0x1000", ["jr ra same", "_li v0,0x3 same"]
        },
    };

    // A count can end a walk between a branch and its slot, and the stopped_at it gives starts the next walk in the slot,
    // with no branch of its own before it: the listing is what says the instruction there is in one.
    [Fact]
    public async Task A_walk_handed_the_delay_slot_a_count_stopped_at_reads_it_as_the_listing_writes_it()
    {
        await using var bench = Bench.Create();
        await bench.OpenAsync(Sh2Image.Build(), Sh2Image.Base);

        var cut = await NavigationTools.Decode(bench.Sessions, bench.ProgramId, "0x2020", count: 2, ct: Ct);
        Assert.Equal(("00002024", "count"), ((string)ToolReply.Field(cut, "stopped_at")!, (string)ToolReply.Field(cut, "stop_reason")!));

        var on = await NavigationTools.Decode(bench.Sessions, bench.ProgramId, "0x2024", count: 1, ct: Ct);
        Assert.Equal(["_nop same"], ((IEnumerable<object>)ToolReply.Field(on, "instructions")!).Select(r => $"{ToolReply.Field(r, "text")} {ToolReply.Field(r, "in_listing")}"));
    }

    // In a set the low bit of a code address selects, a slot is read in the branch's set: from an odd address the slot's
    // is odd too, and names the even one below it, and from an even one the program's context gives the set.
    [Theory]
    [MemberData(nameof(BranchesInASixteenBitSet))]
    public async Task Under_the_program_language_a_delay_slot_in_a_sixteen_bit_set_is_read_in_that_set(
        string language, byte[] image, string[] expected)
    {
        await using var bench = Bench.Create();
        await bench.OpenAsync(image, entry: null, language, "0x1000", writable: true);
        await bench.ScriptAsync(
            "SixteenBitSet",
            "clearListing(toAddr(0x1000L), toAddr(0x100fL)); "
            + "currentProgram.getProgramContext().setValue(currentProgram.getRegister(\"ISA_MODE\"), toAddr(0x1000L), toAddr(0x100fL), java.math.BigInteger.ONE); "
            + "disassemble(toAddr(0x1000L));");

        foreach (var start in (string[])["0x1000", "0x1001"])
        {
            var own = await NavigationTools.Decode(bench.Sessions, bench.ProgramId, start, count: 2, ct: Ct);
            Assert.Equal(expected, ((IEnumerable<object>)ToolReply.Field(own, "instructions")!).Select(r => $"{ToolReply.Field(r, "address")} {ToolReply.Field(r, "text")} {ToolReply.Field(r, "in_listing")}"));
        }

        var cut = await NavigationTools.Decode(bench.Sessions, bench.ProgramId, "0x1001", count: 1, ct: Ct);
        Assert.Equal("00001003", ToolReply.Field(cut, "stopped_at"));
        var on = await NavigationTools.Decode(bench.Sessions, bench.ProgramId, "0x1003", count: 1, ct: Ct);
        Assert.Equal([expected[1]], ((IEnumerable<object>)ToolReply.Field(on, "instructions")!).Select(r => $"{ToolReply.Field(r, "address")} {ToolReply.Field(r, "text")} {ToolReply.Field(r, "in_listing")}"));
    }

    public static TheoryData<string, byte[], string[]> BranchesInASixteenBitSet => new()
    {
        // MIPS16: jr ra, then a nop in its slot.
        { "MIPS:BE:32:default", [0xE8, 0x20, 0x65, 0x00, 0x65, 0x00, 0x65, 0x00], ["00001000 jr ra same", "00001002 _nop same"] },
        // microMIPS: jr16 ra, then a move16 in its slot.
        { "MIPS:BE:32:micro", [0x45, 0x9F, 0x0C, 0x00, 0x0C, 0x00, 0x0C, 0x00], ["00001000 jr16 ra same", "00001002 _move16 zero,zero same"] },
    };

    // In a set of two widths a walk started inside an instruction can fall into step at a slot past a branch it never
    // read: microMIPS addiu at 0x1000, jr16 ra at 0x1004 and move16 in its slot, walked from 0x1002. The listing says the
    // instruction there is in a slot, as it does for a walk that starts in one.
    [Fact]
    public async Task A_walk_that_falls_into_step_at_a_delay_slot_reads_it_as_the_listing_writes_it()
    {
        await using var bench = Bench.Create();
        await bench.OpenAsync([0x30, 0x00, 0x30, 0x00, 0x45, 0x9F, 0x0C, 0x00], entry: null, "MIPS:BE:32:micro", "0x1000", writable: true);
        await bench.ScriptAsync(
            "MicroMipsWalk",
            "clearListing(toAddr(0x1000L), toAddr(0x1007L)); "
            + "currentProgram.getProgramContext().setValue(currentProgram.getRegister(\"ISA_MODE\"), toAddr(0x1000L), toAddr(0x1007L), java.math.BigInteger.ONE); "
            + "disassemble(toAddr(0x1000L));");

        var walk = await NavigationTools.Decode(bench.Sessions, bench.ProgramId, "0x1002", count: 2, ct: Ct);

        Assert.Equal(
            ["00001002 addiu zero,zero,0x459f inside_instruction", "00001006 _move16 zero,zero same"],
            ((IEnumerable<object>)ToolReply.Field(walk, "instructions")!).Select(r => $"{ToolReply.Field(r, "address")} {ToolReply.Field(r, "text")} {ToolReply.Field(r, "in_listing")}"));
    }

    // Cortex, v8-m and v8T set Thumb only in their processor specifications, and a context with no value decoded them as ARM.
    [Fact]
    public async Task Thumb_code_imported_under_an_ARM_variant_is_decoded_by_the_variants_that_start_in_Thumb()
    {
        byte[] image =
        [
            0x03, 0x20,     // movs r0,#3    ARM reads these four bytes as one ldrbmi, and flows on
            0x70, 0x47,     // bx lr
            0x70, 0x47,     // bx lr         ARM decodes these four bytes to nothing
            0x70, 0x47,     // bx lr
        ];
        await using var bench = Bench.Create();
        var opened = await bench.OpenAsync(image, "0x1000", "ARM:LE:32:v7", "0x1000");

        var undecodable = ToolReply.Field(ToolReply.Field(opened, "import")!, "undecodable")!;
        Assert.Equal(["00001004"], (IEnumerable<string>)ToolReply.Field(undecodable, "samples")!);
        Assert.Equal(
            new Dictionary<string, int> { ["ARM:LE:32:Cortex"] = 1, ["ARM:LE:32:v8-m"] = 1, ["ARM:LE:32:v8T"] = 1 },
            (Dictionary<string, int>?)ToolReply.Field(undecodable, "decoded_by_variants"));

        var own = await NavigationTools.Decode(bench.Sessions, bench.ProgramId, "0x1000", count: 1, ct: Ct);
        var cortex = await NavigationTools.Decode(bench.Sessions, bench.ProgramId, "0x1000", count: 2, languageId: "ARM:LE:32:Cortex", ct: Ct);

        Assert.Equal(["ldrbmi r2,[r0,-r3]!"], Rows(ToolReply.Field(own, "instructions")!, "text"));
        Assert.Equal(["movs r0,#0x3", "bx lr"], Rows(ToolReply.Field(cortex, "instructions")!, "text"));

        // A pointer read off a vector table has the Thumb bit set, and the rows it decodes are at the even addresses the
        // instructions occupy: they were labeled with the odd one, and each next address counted on from it.
        var odd = await NavigationTools.Decode(bench.Sessions, bench.ProgramId, "0x1001", count: 2, ct: Ct);
        Assert.Equal(["movs r0,#0x3", "bx lr"], Rows(ToolReply.Field(odd, "instructions")!, "text"));
        Assert.Equal(["00001000", "00001002"], Rows(ToolReply.Field(odd, "instructions")!, "address"));

        // The address the walk stopped at keeps the bit, so that the call that takes it reads on in Thumb: the even one
        // sent that call back to ARM, which decodes nothing there.
        Assert.Equal("00001005", ToolReply.Field(odd, "stopped_at"));
        var on = await NavigationTools.Decode(bench.Sessions, bench.ProgramId, (string)ToolReply.Field(odd, "stopped_at")!, count: 2, ct: Ct);
        Assert.Equal(["bx lr", "bx lr"], Rows(ToolReply.Field(on, "instructions")!, "text"));
        Assert.Equal(["00001004", "00001006"], Rows(ToolReply.Field(on, "instructions")!, "address"));

        // The same holds under a language named in the call. v8 starts in ARM, so there the bit is all that says Thumb;
        // Cortex starts in Thumb, and read the odd offset as it stood, which holds no instruction.
        foreach (var named in (string[])["ARM:LE:32:v8", "ARM:LE:32:Cortex"])
        {
            var oddNamed = await NavigationTools.Decode(bench.Sessions, bench.ProgramId, "0x1001", count: 2, languageId: named, ct: Ct);
            Assert.Equal(["movs r0,#0x3", "bx lr"], Rows(ToolReply.Field(oddNamed, "instructions")!, "text"));
            Assert.Equal(["00001000", "00001002"], Rows(ToolReply.Field(oddNamed, "instructions")!, "address"));
            Assert.Equal(("00001005", "count"), ((string)ToolReply.Field(oddNamed, "stopped_at")!, (string)ToolReply.Field(oddNamed, "stop_reason")!));
            var onNamed = await NavigationTools.Decode(bench.Sessions, bench.ProgramId, "0x1005", count: 2, languageId: named, ct: Ct);
            Assert.Equal(["bx lr", "bx lr"], Rows(ToolReply.Field(onNamed, "instructions")!, "text"));
            Assert.Equal(["00001004", "00001006"], Rows(ToolReply.Field(onNamed, "instructions")!, "address"));
        }

        // An even address under a language that starts in ARM is ARM, as it is under the program's own.
        var evenV8 = await NavigationTools.Decode(bench.Sessions, bench.ProgramId, "0x1000", count: 1, languageId: "ARM:LE:32:v8", ct: Ct);
        Assert.Equal(["ldrbmi r2,[r0,-r3]!"], Rows(ToolReply.Field(evenV8, "instructions")!, "text"));

        // A language with no such bit keeps the odd address it was given: x86 has an instruction there.
        var x86 = await NavigationTools.Decode(bench.Sessions, bench.ProgramId, "0x1001", count: 1, languageId: "x86:LE:32:default", ct: Ct);
        Assert.Equal(["00001001"], Rows(ToolReply.Field(x86, "instructions")!, "address"));
    }

    // Ghidra types a jump to a function as a call, and the flag says it does not come back. A jump inside a function is
    // no call at all, and one an analyst overrode to a plain call does come back.
    [Fact]
    public async Task A_jump_inside_a_function_and_a_jump_overridden_to_a_call_are_no_tail_calls()
    {
        await using var bench = Bench.Create();
        await bench.OpenAsync(ReferencesImage.Build(), ReferencesImage.Caller, baseAddress: ReferencesImage.Base, writable: true);
        byte[] local =
        [
            0xA0, 0x01,     // 2100: bra 0x2106
            0x00, 0x09,     // 2102: nop, in its delay slot
            0x00, 0x09,     // 2104: nop
            0x00, 0x0B,     // 2106: rts
            0x00, 0x09,     // 2108: nop
        ];
        await bench.ScriptAsync("JumpInside", $$"""
            currentProgram.getMemory().createInitializedBlock("local", toAddr(0x2100),
                new java.io.ByteArrayInputStream(new byte[] { {{string.Join(", ", local.Select(b => "(byte) " + b))}} }), {{local.Length}}, monitor, false);
            """);
        await bench.DefineAsync("0x2100");

        Assert.Equal([("00002100", false)], await TailCallsAsync("00002106"));
        Assert.Contains((ReferencesImage.Bra, true), await TailCallsAsync(ReferencesImage.Target));

        await bench.ScriptAsync("OverrideToCall", """
            getInstructionAt(toAddr(0x2022)).setFlowOverride(ghidra.program.model.listing.FlowOverride.CALL);
            """);

        Assert.Contains((ReferencesImage.Bra, false), await TailCallsAsync(ReferencesImage.Target));

        async Task<List<(string From, bool TailCall)>> TailCallsAsync(string to) =>
            [.. ((IEnumerable<object>)ToolReply.Field(await NavigationTools.Xrefs(bench.Sessions, bench.ProgramId, to, ct: Ct), "Items")!)
                .Select(r => ((string)ToolReply.Field(r, "from")!, (bool)ToolReply.Field(r, "tail_call")!))];
    }

    // The program's byte order was proven on a big-endian image alone, and no value lay across two of the 64 KiB reads.
    [Fact]
    public async Task Find_values_reads_a_little_endian_value_that_lies_across_two_reads()
    {
        var image = new byte[0x10010];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(image, 0xE12FFF1E);                 // the entry: bx lr
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(0xFFFE), 0x12345678);
        await using var bench = Bench.Create();
        await bench.OpenAsync(image, "0x0", "ARM:LE:32:v7", "0x0");

        var found = await NavigationTools.FindValues(bench.Sessions, bench.ProgramId, "0x12345678", alignment: 2, ct: Ct);

        Assert.Equal(["0000fffe"], Rows(ToolReply.Field(found, "matches")!, "address"));
    }

    [Fact]
    public async Task A_filtered_language_list_compares_an_ARM_variant_with_the_ones_that_start_in_Thumb()
    {
        await using var bench = Bench.Create();

        // The session's list, whose mnemonics the tool's reply cuts to the first 12.
        var v7 = Assert.Single(await bench.Sessions.LanguagesAsync("ARM:LE:32:v7", Ct));

        // cbz is Thumb's alone, so only a variant compared in Thumb can show it.
        Assert.Contains("cbz", Assert.Single(v7.NotDecoded, g => g.LanguageId == "ARM:LE:32:Cortex").Mnemonics);
    }

    // code_hash masks where an operand points, so two callers of one function match wherever they sit; the bytes hash is
    // for the question it cannot answer, whether the bytes are the same.
    [Fact]
    public async Task Functions_alike_in_code_share_both_hashes_and_the_bytes_hash_alone_tells_two_displacements_apart()
    {
        await using var bench = Bench.Create();
        await bench.OpenAsync(Sh2Image.FingerprintCases(), Sh2Image.Base, writable: true);
        Assert.Equal(["00002000"], await bench.FunctionEntriesAsync());
        foreach (var start in new[] { "0x2008", "0x2010", "0x2018", "0x2020", "0x2028", "0x2060" })
        {
            Assert.Equal(true, ToolReply.Field(await bench.DefineAsync(start), "defined"));
        }

        var same = await bench.FingerprintAsync("0x2008");
        var sameElsewhere = await bench.FingerprintAsync("0x2010");
        var otherConstant = await bench.FingerprintAsync("0x2018");
        var caller = await bench.FingerprintAsync("0x2020");
        var callerElsewhere = await bench.FingerprintAsync("0x2028");
        var inTwoRanges = await bench.FingerprintAsync("0x2060");

        Assert.Equal(ToolReply.CodeHash(same), ToolReply.CodeHash(sameElsewhere));
        Assert.Equal(BytesHash(same), BytesHash(sameElsewhere));
        Assert.NotEqual(ToolReply.CodeHash(same), ToolReply.CodeHash(otherConstant));
        Assert.NotEqual(BytesHash(same), BytesHash(otherConstant));
        Assert.Equal(ToolReply.CodeHash(caller), ToolReply.CodeHash(callerElsewhere));
        Assert.NotEqual(BytesHash(caller), BytesHash(callerElsewhere));
        // In address order, and the words between the two ranges are no part of it.
        Assert.Equal(6, ToolReply.Field(inTwoRanges, "instruction_count"));
        byte[] reached = [0x8B, 0x06, 0x00, 0x0B, 0x00, 0x09, 0xE0, 0x06, 0x00, 0x0B, 0x00, 0x09];
        Assert.Equal("b1:" + Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(reached))[..16], BytesHash(inTwoRanges));
    }

    // What asEntry is for: code a read-only program holds in no function. The control is the function define_function
    // makes from the same bytes: the two fingerprints have to be one, or a match between them means nothing.
    [Theory]
    [InlineData("0x2020", 4, 1, null)]          // a call: the callee is counted
    [InlineData("0x2060", 6, 0, null)]          // a branch over words that decode to nothing: a body in two ranges
    [InlineData("0x2048", 4, 0, null)]          // falling through into what follows
    [InlineData("0x2050", 1, 0, "00002052")]    // cut short by a word no instruction encodes
    public async Task A_fingerprint_as_an_entry_writes_nothing_and_is_the_one_the_defined_function_has(
        string address, int instructions, int callees, string? stoppedAt)
    {
        await using var bench = Bench.Create();
        await bench.OpenAsync(Sh2Image.FingerprintCases(), Sh2Image.Base);

        var asEntry = await bench.FingerprintAsync(address, asEntry: true);

        Assert.Equal(true, ToolReply.Field(asEntry, "no_function"));
        Assert.Equal(instructions, ToolReply.Field(asEntry, "instruction_count"));
        Assert.Equal(instructions, ToolReply.Field(asEntry, "decoded_instructions"));
        Assert.Equal(callees, ToolReply.Field(asEntry, "callee_count"));
        Assert.Equal(["00002000"], await bench.FunctionEntriesAsync());
        Assert.False(await bench.IsDirtyAsync());
        using (var lease = await bench.Sessions.LeaseAsync(bench.ProgramId, Ct))
        {
            // Nothing was decoded into the program either: the listing still has no instruction there.
            Assert.Empty((await lease.Session.Client.ReadListingAsync(address, 1, Ct)).Instructions);
        }

        await using var written = Bench.Create();
        await written.OpenAsync(Sh2Image.FingerprintCases(), Sh2Image.Base, writable: true);
        var defined = await written.DefineAsync(address);
        var ofFunction = await written.FingerprintAsync(address);

        foreach (var field in new[] { "entry", "size", "instruction_count", "code_hash", "instruction_bytes_hash", "masked_operands", "callee_count" })
        {
            Assert.Equal(ToolReply.Field(ofFunction, field), ToolReply.Field(asEntry, field));
        }
        Assert.Equal((IEnumerable<string>)ToolReply.Field(ofFunction, "named_callees")!, (IEnumerable<string>)ToolReply.Field(asEntry, "named_callees")!);
        var stops = ((IEnumerable<object>?)ToolReply.Field(asEntry, "decoding_stopped") ?? []).Select(s => (string)ToolReply.Field(s, "at")!);
        Assert.Equal(stoppedAt is null ? [] : [stoppedAt], stops);
        Assert.Equal(((IEnumerable<object>)ToolReply.Field(defined, "decoding_stopped")!).Select(s => (string)ToolReply.Field(s, "at")!), stops);
    }

    // Where the listing already holds instructions the walk reads them, as define_function does, and decodes the rest.
    [Fact]
    public async Task A_fingerprint_as_an_entry_reads_the_instructions_the_listing_holds_and_decodes_the_others()
    {
        await using var bench = Bench.Create();
        await bench.OpenAsync(Sh2Image.FingerprintCases(), Sh2Image.Base, writable: true);
        await bench.ScriptAsync("DecodeTheTail", "disassemble(toAddr(0x204a));");

        var whole = await bench.FingerprintAsync("0x2048", asEntry: true);
        var tail = await bench.FingerprintAsync("0x204a", asEntry: true);

        Assert.Equal((4, 1), (ToolReply.Field(whole, "instruction_count"), ToolReply.Field(whole, "decoded_instructions")));
        Assert.Equal((3, 0), (ToolReply.Field(tail, "instruction_count"), ToolReply.Field(tail, "decoded_instructions")));
        await bench.DefineAsync("0x2048");
        var ofFunction = await bench.FingerprintAsync("0x2048");
        Assert.Equal(ToolReply.CodeHash(ofFunction), ToolReply.CodeHash(whole));
        Assert.Equal(BytesHash(ofFunction), BytesHash(whole));
        Assert.Equal(ToolReply.Field(ofFunction, "size"), ToolReply.Field(whole, "size"));
    }

    // The one place the two part, pinned so that it stays a stated difference: Ghidra makes of a stub that only jumps
    // away a thunk, the stub alone, and a second function where it lands; no function is made here, so the jump is followed.
    [Fact]
    public async Task A_stub_that_jumps_away_is_followed_through_its_jump_where_define_function_makes_a_thunk_of_it()
    {
        await using var bench = Bench.Create();
        await bench.OpenAsync(Sh2Image.FingerprintCases(), Sh2Image.Base, writable: true);

        var asEntry = await bench.FingerprintAsync("0x2030", asEntry: true);

        Assert.Equal(5, ToolReply.Field(asEntry, "instruction_count"));
        Assert.Equal(10ul, ToolReply.Field(asEntry, "size"));
        var defined = await bench.DefineAsync("0x2030");
        Assert.Equal(2, ToolReply.Field(defined, "instruction_count"));
        Assert.StartsWith("thunk_", (string)ToolReply.Field(defined, "name")!, StringComparison.Ordinal);
        Assert.Equal(["00002000", "00002030", "00002040"], await bench.FunctionEntriesAsync());
    }

    [Fact]
    public async Task A_fingerprint_as_an_entry_is_refused_where_no_code_starts_and_is_the_functions_where_one_holds_the_address()
    {
        await using var bench = Bench.Create();
        await bench.OpenAsync(Sh2Image.FingerprintCases(), Sh2Image.Base, writable: true);
        await bench.ScriptAsync("DataAtTheEnd", "createDWord(toAddr(0x2058));");

        var undecodable = await Assert.ThrowsAsync<GhidraException>(() => bench.FingerprintAsync("0x2034", asEntry: true));
        Assert.Contains("decode to no instruction", undecodable.Message, StringComparison.Ordinal);
        var data = await Assert.ThrowsAsync<GhidraException>(() => bench.FingerprintAsync("0x2058", asEntry: true));
        Assert.Contains("defined data", data.Message, StringComparison.Ordinal);

        // Inside the entry's function: its fingerprint, as without the option.
        var held = await bench.FingerprintAsync("0x2002", asEntry: true);
        Assert.Equal("00002000", ToolReply.Field(held, "entry"));
        Assert.DoesNotContain(held.GetType().GetProperties(), p => p.Name == "no_function");
        Assert.Equal(ToolReply.CodeHash(await bench.FingerprintAsync("0x2000")), ToolReply.CodeHash(held));

        // And without the option an address no function holds stays refused: the option is what was asked for.
        await Assert.ThrowsAsync<McpException>(() => bench.FingerprintAsync("0x2020"));
        Assert.False(await bench.IsDirtyAsync());
    }

    private static string BytesHash(object fingerprint) => (string)ToolReply.Field(fingerprint, "instruction_bytes_hash")!;

    private static object EntryReport(object opened) =>
        ToolReply.Field(ToolReply.Field(opened, "import")!, "entry")!;

    private sealed class Bench(SessionManager sessions, MarkupJournal journal, string work) : IAsyncDisposable
    {
        public SessionManager Sessions { get; } = sessions;

        public static Bench Create()
        {
            var options = ToolBench.RealEngine();
            var work = Directory.CreateTempSubdirectory("ghs_correct_").FullName;
            var journal = new MarkupJournal(Path.Combine(work, "markup"));
            return new Bench(
                new SessionManager(
                    2,
                    options,
                    new PersistStore(Path.Combine(work, "store")),
                    new DirectoryProgramResolver(Path.GetTempPath()),
                    journal),
                journal,
                work);
        }

        public MarkupJournal Journal { get; } = journal;

        public string ProgramId { get; private set; } = "";

        public string ImagePath => Path.Combine(work, "image.bin");

        public Task<object> VerifyAsync() => ProgramTools.VerifyImage(Sessions, ProgramId, Ct);

        public async Task<object> OpenAsync(
            byte[] image, string? entry, string? language = Sh2Image.Language, string? baseAddress = Sh2Image.Base, bool writable = false)
        {
            await File.WriteAllBytesAsync(ImagePath, image, Ct);
            var opened = await ProgramTools.OpenProgram(Sessions, Journal, ImagePath, writable, language, baseAddress, entry, ct: Ct);
            ProgramId = (string)ToolReply.Field(opened, "program_id")!;
            return opened;
        }

        public async Task<string[]> FunctionEntriesAsync()
        {
            using var lease = await Sessions.LeaseAsync(ProgramId, Ct);
            var functions = await lease.Session.Client.ListFunctionsAsync(ct: Ct);
            return [.. functions.Select(f => f.EntryPoint).Order(StringComparer.Ordinal)];
        }

        public async Task<bool> IsDirtyAsync()
        {
            using var lease = await Sessions.LeaseAsync(ProgramId, Ct);
            return lease.Session.IsDirty;
        }

        public async Task<string> ScriptAsync(string className, string run)
        {
            var folder = Directory.CreateDirectory(Path.Combine(work, "script-" + className)).FullName;
            var path = Path.Combine(folder, className + ".java");
            var source = $$"""
                import ghidra.app.script.GhidraScript;

                public class {{className}} extends GhidraScript {
                    @Override protected void run() throws Exception {
                        {{run}}
                    }
                }
                """;
            await File.WriteAllTextAsync(path, source, Ct);
            using var lease = await Sessions.LeaseAsync(ProgramId, Ct);
            return (await lease.Session.Client.RunScriptAsync(path, ct: Ct)).Stdout;
        }

        public Task<object> DefineAsync(string address, string? name = null) =>
            AnnotationTools.DefineFunction(Sessions, Journal, ProgramId, address, name, Ct);

        public Task<object> FingerprintAsync(string address, bool asEntry = false) =>
            GraphTools.FunctionFingerprint(Sessions, ProgramId, address, asEntry, Ct);

        public Task<object> FindAsync(
            string pattern, string? start = null, string? end = null, int limit = 100, int? alignment = null, bool runs = false) =>
            alignment is { } stated
                ? NavigationTools.FindBytes(Sessions, ProgramId, pattern, start: start, end: end, alignment: stated, limit: limit, runs: runs, ct: Ct)
                : NavigationTools.FindBytes(Sessions, ProgramId, pattern, start: start, end: end, limit: limit, runs: runs, ct: Ct);

        public async ValueTask DisposeAsync()
        {
            await Sessions.DisposeAsync();
            Journal.Dispose();
        }
    }
}

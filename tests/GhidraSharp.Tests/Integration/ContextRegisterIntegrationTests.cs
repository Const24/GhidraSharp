using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// Context register values stated at an import and at a decode, on an image written here whose first eight bytes are
/// PowerPC VLE code: no language Ghidra ships starts with the <c>vle</c> bit set, so stated context is the one way in.
/// </summary>
[Trait("Category", "Integration")]
[Trait("Tier", "Correctness")]
[Collection("Ghidra servers")]
public sealed class ContextRegisterIntegrationTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private const string Vle = "PowerPC:BE:64:VLE-32addr";
    private const string VleAlt = "PowerPC:BE:64:VLEALT-32addr";

    // What the first eight bytes are in the VLE set, and what their first four are in the plain one.
    private static readonly string[] InVle = ["se_li r3,0x1", "e_li r3,0x5", "se_blr"];
    private const string InPlain = "b 0x00137060";

    private static readonly ContextEntry[] VleEverywhere = [new("vle", 1)];

    private static PlacedBench Bench() => new(Image(), Vle, "0x0");

    // se_li r3,1; e_li r3,5; se_blr at 0, and at 0x10 two instructions of the plain set: li r3,1; blr.
    private static byte[] Image()
    {
        var image = new byte[0x20];
        byte[] vle = [0x48, 0x13, 0x70, 0x60, 0x00, 0x05, 0x00, 0x04];
        byte[] plain = [0x38, 0x60, 0x00, 0x01, 0x4E, 0x80, 0x00, 0x20];
        vle.CopyTo(image, 0);
        plain.CopyTo(image, 0x10);
        return image;
    }

    // Another image of the same hardware: the same code, and a byte near the end that no walk reads, one for each image.
    private static byte[] OtherImage(byte[] image, int fromEnd = 1)
    {
        image[^fromEnd] ^= 0xFF;
        return image;
    }

    // Opened by a path of its own, with what the call names and nothing else.
    private static async Task<object> OpenOtherAsync(
        PlacedBench bench, byte[] image, string placementFrom, IReadOnlyList<ContextEntry>? context = null, string? baseAddress = null,
        string? languageId = null)
    {
        var path = Path.Combine(Directory.CreateTempSubdirectory("ghs_context_other_").FullName, "other.bin");
        await File.WriteAllBytesAsync(path, image, Ct);
        return await ProgramTools.OpenProgram(
            bench.Sessions, bench.Journal, path, true, languageId, baseAddress, context: context, placementFrom: placementFrom, ct: Ct);
    }

    private static string[] Taken(object opened) => (string[])ToolReply.Field(ToolReply.Field(opened, "placement_taken")!, "parameters")!;

    private static Task<object> OpenAsync(PlacedBench bench, params ContextEntry[] context) =>
        bench.OpenAsync(open: (image, language, at) =>
            ProgramTools.OpenProgram(bench.Sessions, bench.Journal, image, true, language, at, at, context: context, ct: Ct));

    private static async Task<(List<string> Text, List<string> InListing, object? StopReason)> DecodeAsync(
        PlacedBench bench, string address, int count, string? languageId = null, params ContextEntry[] context)
    {
        var decoded = await NavigationTools.Decode(bench.Sessions, bench.ProgramId, address, count, languageId, context, Ct);
        var rows = ((IEnumerable<object>)ToolReply.Field(decoded, "instructions")!).ToList();
        return (
            [.. rows.Select(row => (string)ToolReply.Field(row, "text")!)],
            [.. rows.Select(row => (string)ToolReply.Field(row, "in_listing")!)],
            ToolReply.Field(decoded, "stop_reason"));
    }

    private static object? Instructions(object opened) => ToolReply.Field(ToolReply.Field(opened, "import")!, "instructions");

    private static List<(object? Register, object? Value, object? Start, object? End)>? Context(object row) =>
        ((IEnumerable<object>?)ToolReply.Field(row, "context"))?.Select(entry =>
            (ToolReply.Field(entry, "register"), ToolReply.Field(entry, "value"), ToolReply.Field(entry, "start"), ToolReply.Field(entry, "end")))
        .ToList();

    [Fact]
    public async Task A_context_bit_stated_at_import_decodes_the_image_in_the_set_it_names_as_an_import_of_its_own()
    {
        await using var bench = Bench();

        // As it comes: the language's context has vle clear, so the VLE bytes read as one plain branch and stop.
        var plain = await OpenAsync(bench);
        var plainId = bench.ProgramId;
        Assert.Equal(1L, Instructions(plain));
        Assert.Null(Context(plain));
        Assert.Equal((InPlain, "undecodable"), await OnlyRowAndStopAsync(bench));

        // A decode can say what the bytes are under the bit before an import is made with it, in the program's language
        // and in another one, and writes nothing.
        var (asked, askedInListing, _) = await DecodeAsync(bench, "0x0", 3, null, VleEverywhere);
        Assert.Equal(InVle, asked);
        Assert.Equal(["other_instruction", "inside_instruction", "undefined"], askedInListing);
        Assert.Equal([InPlain], (await DecodeAsync(bench, "0x0", 1, VleAlt)).Text);
        Assert.Equal(InVle, (await DecodeAsync(bench, "0x0", 3, VleAlt, VleEverywhere)).Text);
        Assert.Equal((InPlain, "undecodable"), await OnlyRowAndStopAsync(bench));

        // The same image, language, base and entry with the bit stated is another import, beside the first.
        var vle = await OpenAsync(bench, VleEverywhere);
        Assert.NotEqual(plainId, bench.ProgramId);
        Assert.NotNull(ToolReply.Field(vle, "import_tag"));
        Assert.Equal(3L, Instructions(vle));
        Assert.Equal([("vle", 1UL, null, null)], Context(vle));
        var (decoded, inListing, _) = await DecodeAsync(bench, "0x0", 3);
        Assert.Equal(InVle, decoded);
        Assert.Equal(["same", "same", "same"], inListing);

        // Stated again in another spelling, it is that import, and no third one.
        var vleId = bench.ProgramId;
        var again = await OpenAsync(bench, new ContextEntry(" vle ", 1));
        Assert.Equal(vleId, bench.ProgramId);
        Assert.Null(ToolReply.Field(again, "import"));

        var stored = ToolReply.Rows(ProgramTools.ListStore(bench.Sessions));
        Assert.Equal(2, stored.Count);
        Assert.Null(Context(stored.Single(row => (string)ToolReply.Field(row, "program_id")! == plainId)));
        Assert.Equal([("vle", 1UL, null, null)], Context(stored.Single(row => (string)ToolReply.Field(row, "program_id")! == vleId)));
        var open = ((IEnumerable<object>)ProgramTools.ListPrograms(bench.Sessions)).ToList();
        Assert.Equal([("vle", 1UL, null, null)], Context(open.Single(row => (string)ToolReply.Field(row, "program_id")! == vleId)));
    }

    // What a walk from the image's first byte reads before it stops, where it reads one instruction.
    private static async Task<(string Text, object? StopReason)> OnlyRowAndStopAsync(PlacedBench bench)
    {
        var (text, _, stopReason) = await DecodeAsync(bench, "0x0", 8);
        return (Assert.Single(text), stopReason);
    }

    [Fact]
    public async Task A_register_the_language_has_no_field_of_or_a_value_past_its_width_refuses_the_import_and_leaves_nothing()
    {
        await using var bench = Bench();

        // What the open said, or that it imported: each entry is asked on its own, so one that is taken does not hide the next.
        async Task<string> RefusedAsync(params ContextEntry[] context)
        {
            try
            {
                await OpenAsync(bench, context);
                return "imported";
            }
            catch (Exception refusal) when (refusal is not OperationCanceledException)
            {
                return refusal.Message;
            }
        }

        var unknown = await RefusedAsync(new ContextEntry("vlx", 1));
        var otherCase = await RefusedAsync(new ContextEntry("VLE", 1));
        var noContextField = await RefusedAsync(new ContextEntry("r3", 1));
        var tooWide = await RefusedAsync(new ContextEntry("vle", 2));
        var negative = await RefusedAsync(new ContextEntry("vle", -1));
        // The widest value the wire carries reaches the language's check; one past it is refused before the wire.
        var widest = await RefusedAsync(new ContextEntry("vle", ulong.MaxValue));
        var pastTheWire = await RefusedAsync(new ContextEntry("vle", (Int128)ulong.MaxValue + 1));
        var noMemory = await RefusedAsync(new ContextEntry("vle", 1, "0x100", "0x1ff"));
        var oneBound = await RefusedAsync(new ContextEntry("vle", 1, "0x0"));
        var overlapping = await RefusedAsync(new ContextEntry("vle", 1, "0x0", "0xf"), new ContextEntry("vle", 0, "0x8", "0x17"));

        Assert.Multiple(
            () => Assert.Contains("context entry 'vlx'", unknown, StringComparison.Ordinal),
            () => Assert.Contains("has no such field in its context register", unknown, StringComparison.Ordinal),
            // The refusal lists the fields there are, which is where the right name is read from.
            () => Assert.Contains("vle", unknown.Replace("'vlx'", "", StringComparison.Ordinal), StringComparison.Ordinal),
            // One field has one spelling, or two spellings would be two imports of one placement.
            () => Assert.Contains("has no such field", otherCase, StringComparison.Ordinal),
            // A register that is no part of the context decides nothing about decoding.
            () => Assert.Contains("has no such field", noContextField, StringComparison.Ordinal),
            () => Assert.Contains("2 is past its width, 1 bit", tooWide, StringComparison.Ordinal),
            () => Assert.Contains("value -1 is below zero", negative, StringComparison.Ordinal),
            () => Assert.Contains("context entry 'vle'", widest, StringComparison.Ordinal),
            () => Assert.Contains("18446744073709551615 is past its width, 1 bit", widest, StringComparison.Ordinal),
            () => Assert.Contains("context entry 'vle': value 18446744073709551616 is past 64 bits", pastTheWire, StringComparison.Ordinal),
            () => Assert.Contains("no memory in", noMemory, StringComparison.Ordinal),
            () => Assert.Contains("start is stated alone", oneBound, StringComparison.Ordinal),
            () => Assert.Contains("is stated twice", overlapping, StringComparison.Ordinal),
            () => Assert.Empty(bench.Sessions.Store.Entries()));

        // A decode refuses in the same words, on a program that then exists. The other case is refused beside it as well,
        // and not answered with the import of the field it does not name.
        Assert.Equal(3L, Instructions(await OpenAsync(bench, VleEverywhere)));
        Assert.Contains("has no such field", await RefusedAsync(new ContextEntry("VLE", 1)), StringComparison.Ordinal);
        var decode = await Assert.ThrowsAnyAsync<Exception>(() => DecodeAsync(bench, "0x0", 1, null, new ContextEntry("vle", 2)));
        Assert.Contains("2 is past its width, 1 bit", decode.Message, StringComparison.Ordinal);
        var other = await Assert.ThrowsAnyAsync<Exception>(() => DecodeAsync(bench, "0x0", 1, "ARM:LE:32:v7", new ContextEntry("vle", 1)));
        Assert.Contains("ARM:LE:32:v7 has no such field", other.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_value_stated_for_a_range_holds_there_alone_and_stands_over_one_stated_everywhere()
    {
        await using var bench = Bench();

        var opened = await OpenAsync(bench, new ContextEntry("vle", 1, "0x0", "0xF"));

        Assert.Equal(3L, Instructions(opened));
        // As the store keeps it, which is the one spelling the placement compares in.
        Assert.Equal([("vle", 1UL, "0", "f")], Context(opened));
        Assert.Equal(InVle, (await DecodeAsync(bench, "0x0", 3)).Text);
        // Past the range the program holds no value, and the bytes there read in the plain set.
        string[] plainCode = ["li r3,0x1", "blr"];
        Assert.Equal(plainCode, (await DecodeAsync(bench, "0x10", 2)).Text);

        // On a decode: everywhere, then the same with the range taken back, in either order of stating.
        Assert.NotEqual(plainCode, (await DecodeAsync(bench, "0x10", 2, null, VleEverywhere)).Text);
        Assert.Equal(plainCode, (await DecodeAsync(bench, "0x10", 2, null, new ContextEntry("vle", 0, "0x10", "0x17"), new ContextEntry("vle", 1))).Text);
        Assert.Equal(plainCode, (await DecodeAsync(bench, "0x10", 2, null, new ContextEntry("vle", 1), new ContextEntry("vle", 0, "0x10", "0x17"))).Text);
        // A stated value stands over the one the program records, for that call alone.
        Assert.Equal([InPlain], (await DecodeAsync(bench, "0x0", 1, null, new ContextEntry("vle", 0))).Text);
        Assert.Equal(InVle, (await DecodeAsync(bench, "0x0", 3)).Text);
    }

    [Fact]
    public async Task An_image_in_a_container_takes_a_stated_context_as_a_raw_one_does()
    {
        // An ELF whose entry is even, which its loader leaves in the ARM set; the bytes there are an ARM function. The
        // bit stated the other way shows the import took it: the listing then holds what those bytes are in Thumb.
        await using var bench = new PlacedBench(BatchExtractorIntegrationTests.ArmElf(), "", "");
        Task<object> OpenElfAsync(params ContextEntry[] context) =>
            bench.OpenAsync(open: (image, _, _) => ProgramTools.OpenProgram(bench.Sessions, bench.Journal, image, true, context: context, ct: Ct));

        await OpenElfAsync();
        var (asArm, armInListing, _) = await DecodeAsync(bench, "0x10060", 2);
        var asLoaded = bench.ProgramId;
        await OpenElfAsync(new ContextEntry("TMode", 1));
        var (asThumb, thumbInListing, _) = await DecodeAsync(bench, "0x10060", 2);

        Assert.NotEqual(asLoaded, bench.ProgramId);
        Assert.Equal(["stmdb sp!,{r4,lr}", "bl 0x00010074", "same", "same"], [.. asArm, .. armInListing]);
        Assert.Equal(["ands r0,r2", "push {r1}", "same", "same"], [.. asThumb, .. thumbInListing]);
    }

    // A second image of the same hardware took the language, the base and the plan by placementFrom, and not the context,
    // so its VLE code read as one plain branch (D243).
    [Fact]
    public async Task Another_image_takes_the_context_of_the_import_it_takes_its_placement_from()
    {
        await using var bench = Bench();
        await OpenAsync(bench, VleEverywhere);
        var first = bench.ProgramId;

        var opened = await OpenOtherAsync(bench, OtherImage(Image()), first);

        Assert.Equal([("vle", 1UL, null, null)], Context(opened));
        Assert.Equal(["languageId", "baseAddress", "context"], Taken(opened));
        Assert.Equal(3L, Instructions(opened));
        var decoded = await NavigationTools.Decode(bench.Sessions, (string)ToolReply.Field(opened, "program_id")!, "0x0", 3, null, null, Ct);
        Assert.Equal(InVle, ((IEnumerable<object>)ToolReply.Field(decoded, "instructions")!).Select(row => (string)ToolReply.Field(row, "text")!));

        // An empty list takes none, as an empty plan does, and a third image reads as the plain set. Not the second: stating
        // no context, an open of it is its first import's (D123).
        var none = await OpenOtherAsync(bench, OtherImage(Image(), fromEnd: 2), first, context: []);
        Assert.Null(Context(none));
        Assert.Equal(["languageId", "baseAddress"], Taken(none));
        Assert.Equal(1L, Instructions(none));
    }

    // A context is of its language's register. An open stating another language that has a field of the same name was
    // given the named import's context under that language, and one whose language has none was refused naming an entry it
    // never stated (D249).
    [Fact]
    public async Task An_open_stating_another_language_takes_no_context_from_the_import_it_names()
    {
        await using var bench = Bench();
        await OpenAsync(bench, VleEverywhere);
        var first = bench.ProgramId;

        var other = await OpenOtherAsync(bench, OtherImage(Image()), first, languageId: VleAlt);
        var same = await OpenOtherAsync(bench, OtherImage(Image(), fromEnd: 2), first, languageId: Vle);

        Assert.Null(Context(other));
        Assert.Equal(["baseAddress"], Taken(other));
        Assert.Equal(1L, Instructions(other));
        // The language that import was made in, stated again, is the one its context is of.
        Assert.Equal([("vle", 1UL, null, null)], Context(same));
        Assert.Equal(["baseAddress", "context"], Taken(same));
        Assert.Equal(3L, Instructions(same));
    }

    // A context range taken is checked against the image taking it, as a plan's ranges are: one that holds none of its
    // memory refuses the import, and nothing of that image is imported.
    [Fact]
    public async Task A_context_range_taken_that_holds_none_of_the_image_taking_it_refuses_the_import()
    {
        await using var bench = Bench();
        await OpenAsync(bench, new ContextEntry("vle", 1, "0x0", "0xf"));
        var first = bench.ProgramId;

        var refused = await Assert.ThrowsAnyAsync<Exception>(() => OpenOtherAsync(bench, OtherImage(Image()), first, baseAddress: "0x1000"));

        Assert.Contains("no memory in", refused.Message, StringComparison.Ordinal);
        Assert.Single(bench.Sessions.Store.Entries());
    }

    // A container's import that stated a context and nothing else was refused as one that stated nothing to take.
    [Fact]
    public async Task An_import_that_stated_a_context_alone_gives_it_to_another_image()
    {
        await using var bench = new PlacedBench(BatchExtractorIntegrationTests.ArmElf(), "", "");
        await bench.OpenAsync(open: (image, _, _) =>
            ProgramTools.OpenProgram(bench.Sessions, bench.Journal, image, true, context: [new ContextEntry("TMode", 1)], ct: Ct));

        var opened = await OpenOtherAsync(bench, OtherImage(BatchExtractorIntegrationTests.ArmElf()), bench.ProgramId);

        Assert.Equal(["context"], Taken(opened));
        Assert.Equal([("TMode", 1UL, null, null)], Context(opened));
    }

    [Fact]
    public async Task A_wiped_store_is_imported_again_under_the_context_its_journal_line_kept()
    {
        await using var bench = Bench();
        Assert.Equal(3L, Instructions(await OpenAsync(bench, new ContextEntry("vle", 1, "0", "f"))));

        var rebuilt = await bench.RebuildAsync();

        Assert.Equal(true, ToolReply.Field(ToolReply.Field(rebuilt, "import")!, "placement_from_journal"));
        Assert.Equal(3L, Instructions(rebuilt));
        Assert.Equal([("vle", 1UL, "0", "f")], Context(rebuilt));
        var (decoded, inListing, _) = await DecodeAsync(bench, "0x0", 3);
        Assert.Equal(InVle, decoded);
        Assert.Equal(["same", "same", "same"], inListing);
    }
}

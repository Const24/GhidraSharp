using System.Globalization;
using System.Security.Cryptography;
using Const24.GhidraSharp.Mcp;
using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Protocol;
using Grpc.Core;

namespace Const24.GhidraSharp.Tests.Contract;

/// <summary>
/// <c>compare_bytes</c>, and <c>read_bytes</c>'s hash and file, over the real client and servers whose memory is written here:
/// a range larger than a reply holds had no typed way between two programs but through the caller's own context (D180).
/// </summary>
public sealed class ByteRangesTests : IDisposable
{
    private const ulong Base = 0x1000;
    private const ulong OtherBase = 0x8000;

    private readonly string _exports = Directory.CreateTempSubdirectory("ghs_byte_ranges_").FullName;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private McpOptions Options => new() { ExportDir = _exports, StoreDir = _exports, JournalDir = _exports };

    private static readonly DateTimeOffset Now = new(2026, 1, 2, 3, 4, 5, 6, TimeSpan.Zero);

    // A program_id of the shape the server gives, whose folder a write ages.
    private const string ProgramId = "prog_0123456789abcdef";

    private sealed class ClockAt(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    // The program's export folder as FolderFor makes it, on a clock that stands still.
    private ExportFiles.Folder Exports() => ExportFiles.FolderFor(Options, ProgramId) with { Clock = new ClockAt(Now) };

    public void Dispose()
    {
        try { Directory.Delete(_exports, recursive: true); } catch (IOException) { /* best effort */ }
    }

    // Each byte a function of its offset, so a shifted or repeated chunk would show as a difference.
    private static byte[] Image(int length)
    {
        var image = new byte[length];
        for (var i = 0; i < length; i++)
        {
            image[i] = (byte)((i * 7) ^ (i >> 8));
        }
        return image;
    }

    private static byte[] Changed(byte[] image, int at, int count)
    {
        var changed = (byte[])image.Clone();
        for (var i = at; i < at + count; i++)
        {
            changed[i] ^= 0xFF;
        }
        return changed;
    }

    private static string Sha(ReadOnlySpan<byte> bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));

    private static List<(long Offset, string Address, string OtherAddress, long Length)> Runs(object reply) =>
        [.. ((IEnumerable<object>)ToolReply.Field(reply, "differences")!).Select(run => (
            (long)ToolReply.Field(run, "offset")!,
            (string)ToolReply.Field(run, "address")!,
            (string)ToolReply.Field(run, "other_address")!,
            (long)ToolReply.Field(run, "length")!))];

    [Fact]
    public async Task Two_builds_that_differ_in_40_bytes_give_one_run_of_40_at_its_address_on_each_side()
    {
        var image = Image(20_000);
        await using var one = await FakeServer.StartAsync(new MemoryFake(Base, image));
        await using var two = await FakeServer.StartAsync(new MemoryFake(OtherBase, Changed(image, 12_345, 40)));

        var reply = await ByteRanges.CompareAsync(one.Client, "0x1000", two.Client, "0x8000", image.Length, Ct);

        Assert.Equal(false, ToolReply.Field(reply, "equal"));
        Assert.Equal([(12_345L, "00004039", "0000b039", 40L)], Runs(reply));
        Assert.Equal(40L, ToolReply.Field(reply, "differing_bytes"));
        Assert.Equal(false, ToolReply.Field(reply, "more_differences"));
        Assert.Equal(Sha(image), ToolReply.Field(reply, "sha256"));
        Assert.Equal(Sha(Changed(image, 12_345, 40)), ToolReply.Field(reply, "other_sha256"));
        Assert.Equal(("00001000", "00008000"), (ToolReply.Field(reply, "address"), ToolReply.Field(reply, "other_address")));
        Assert.Null(ToolReply.Field(reply, "stopped_by"));
    }

    [Fact]
    public async Task Equal_ranges_at_two_places_of_one_program_give_equal_hashes_and_no_run()
    {
        var half = Image(5_000);
        await using var server = await FakeServer.StartAsync(new MemoryFake(Base, [.. half, .. half]));

        var reply = await ByteRanges.CompareAsync(server.Client, "1000", server.Client, "2388", half.Length, Ct);

        Assert.Equal(true, ToolReply.Field(reply, "equal"));
        Assert.Empty(Runs(reply));
        Assert.Equal(0L, ToolReply.Field(reply, "differing_bytes"));
        Assert.Equal((Sha(half), Sha(half)), (ToolReply.Field(reply, "sha256"), ToolReply.Field(reply, "other_sha256")));
        Assert.Equal((long)half.Length, ToolReply.Field(reply, "length"));
    }

    // Equal so far is not equal: the bytes past the block's end were asked about and never read.
    [Theory]
    [InlineData(300, 400, "first", "the first range (programId's, at 00001000)")]
    [InlineData(400, 300, "other", "the other range (otherProgramId's, at 00008000)")]
    [InlineData(300, 300, "both", "both ranges")]
    public async Task A_range_that_runs_past_its_memory_stops_there_and_says_how_far_it_compared(int mine, int theirs, string endedIn, string ended)
    {
        var image = Image(400);
        await using var one = await FakeServer.StartAsync(new MemoryFake(Base, image[..mine]));
        await using var two = await FakeServer.StartAsync(new MemoryFake(OtherBase, image[..theirs]));

        var reply = await ByteRanges.CompareAsync(one.Client, "0x1000", two.Client, "0x8000", 1_000, Ct);

        Assert.Equal("end_of_memory", ToolReply.Field(reply, "stopped_by"));
        Assert.Equal((300L, 1_000L), (ToolReply.Field(reply, "length"), ToolReply.Field(reply, "requested_length")));
        Assert.Null(ToolReply.Field(reply, "equal"));
        Assert.Equal(Sha(image.AsSpan(0, 300)), ToolReply.Field(reply, "sha256"));
        // By its role: two programs compared at one address have two ranges that start at one address.
        Assert.Equal(endedIn, ToolReply.Field(reply, "ended_in"));
        Assert.Contains($"ended in {ended} after 300 of 1000 bytes", (string)ToolReply.Field(reply, "notice")!, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Memory_that_ends_exactly_at_a_chunks_edge_is_an_end_and_not_a_failure()
    {
        // 1 MiB is the walk's chunk: the next read starts where no memory is, which the server refuses outright.
        var image = Image(1 << 20);
        await using var one = await FakeServer.StartAsync(new MemoryFake(Base, image));
        await using var two = await FakeServer.StartAsync(new MemoryFake(OtherBase, image));

        var reply = await ByteRanges.CompareAsync(one.Client, "0x1000", two.Client, "0x8000", (1 << 20) + 16, Ct);

        Assert.Equal(("end_of_memory", (long)(1 << 20)), (ToolReply.Field(reply, "stopped_by"), ToolReply.Field(reply, "length")));
        Assert.Null(ToolReply.Field(reply, "equal"));
    }

    [Fact]
    public async Task A_difference_found_before_memory_ended_is_still_a_difference()
    {
        var image = Image(400);
        await using var one = await FakeServer.StartAsync(new MemoryFake(Base, image));
        await using var two = await FakeServer.StartAsync(new MemoryFake(OtherBase, Changed(image, 10, 1)));

        var reply = await ByteRanges.CompareAsync(one.Client, "0x1000", two.Client, "0x8000", 1_000, Ct);

        Assert.Equal(false, ToolReply.Field(reply, "equal"));
        Assert.Equal("end_of_memory", ToolReply.Field(reply, "stopped_by"));
    }

    [Fact]
    public async Task Past_64_runs_the_reply_says_there_are_more_and_still_counts_their_bytes()
    {
        var image = Image(4_096);
        var changed = (byte[])image.Clone();
        for (var i = 0; i < 70; i++)
        {
            changed[i * 16] ^= 0xFF;
            changed[(i * 16) + 1] ^= 0xFF;
        }
        await using var one = await FakeServer.StartAsync(new MemoryFake(Base, image));
        await using var two = await FakeServer.StartAsync(new MemoryFake(OtherBase, changed));

        var reply = await ByteRanges.CompareAsync(one.Client, "0x1000", two.Client, "0x8000", image.Length, Ct);

        var runs = Runs(reply);
        Assert.Equal(ByteRanges.MaxRuns, runs.Count);
        Assert.Equal((63L * 16, "000013f0", "000083f0", 2L), runs[^1]);
        Assert.Equal(true, ToolReply.Field(reply, "more_differences"));
        Assert.Equal(140L, ToolReply.Field(reply, "differing_bytes"));
    }

    [Fact]
    public async Task A_run_that_crosses_the_walks_chunk_is_one_run()
    {
        var image = Image((1 << 20) + 64);
        await using var one = await FakeServer.StartAsync(new MemoryFake(Base, image));
        await using var two = await FakeServer.StartAsync(new MemoryFake(OtherBase, Changed(image, (1 << 20) - 8, 16)));

        var reply = await ByteRanges.CompareAsync(one.Client, "0x1000", two.Client, "0x8000", image.Length, Ct);

        Assert.Equal([((1L << 20) - 8, "00100ff8", "00107ff8", 16L)], Runs(reply));
        Assert.Equal(16L, ToolReply.Field(reply, "differing_bytes"));
    }

    [Fact]
    public async Task A_first_address_with_no_memory_is_a_refusal_that_names_the_side_and_memory_map_and_not_an_empty_compare()
    {
        await using var server = await FakeServer.StartAsync(new MemoryFake(Base, Image(64)));

        var refused = await Assert.ThrowsAsync<ModelContextProtocol.McpException>(
            () => ByteRanges.CompareAsync(server.Client, "0x1000", server.Client, "0x9000", 16, Ct));
        var exports = Exports();
        var toFile = await Assert.ThrowsAsync<ModelContextProtocol.McpException>(
            () => ByteRanges.ToFileAsync(server.Client, exports, "0x9000", 16, Ct));

        Assert.Contains("the other range starts at 00009000, which holds no bytes to read", refused.Message, StringComparison.Ordinal);
        Assert.Contains("memory_map", refused.Message, StringComparison.Ordinal);
        // The server's own words stay, after the way on.
        Assert.Contains("bad address", refused.Message, StringComparison.Ordinal);
        Assert.Contains("the range starts at 00009000", toFile.Message, StringComparison.Ordinal);
        Assert.Empty(Directory.GetFiles(exports.Directory));
    }

    // 1000 and 0x1000 are one address, which the text of the two does not show and the server's spelling does.
    [Fact]
    public async Task One_place_spelled_two_ways_in_one_program_is_a_range_compared_with_itself()
    {
        await using var server = await FakeServer.StartAsync(new MemoryFake(Base, Image(64)));
        await using var other = await FakeServer.StartAsync(new MemoryFake(Base, Image(64)));

        var refused = await Assert.ThrowsAsync<ModelContextProtocol.McpException>(
            () => ByteRanges.CompareAsync(server.Client, "1000", server.Client, "0x1000", 16, Ct));
        var twoPrograms = await ByteRanges.CompareAsync(server.Client, "1000", other.Client, "0x1000", 16, Ct);

        Assert.Equal(ByteRanges.ComparesWithItself, refused.Message);
        Assert.Equal(true, ToolReply.Field(twoPrograms, "equal"));
    }

    // Both programs hold a slot while the compare reads, and with one slot the second never comes beside the first: the
    // refusal a full pool gives, to save or close a program, would send the caller to close the other side of its compare.
    [Fact]
    public async Task Two_programs_on_one_program_slot_are_refused_by_the_number_of_slots()
    {
        using var journal = new Const24.GhidraSharp.Mcp.Markup.MarkupJournal(Path.Combine(_exports, "journal"));
        await using var sessions = Integration.ToolBench.NewSessions(
            new GhidraServerOptions(), new Const24.GhidraSharp.Mcp.Session.PersistStore(Path.Combine(_exports, "store")), journal,
            maxOpen: 1, resolver: new Const24.GhidraSharp.Mcp.Session.DirectoryProgramResolver(_exports));

        var refused = await Assert.ThrowsAsync<ModelContextProtocol.McpException>(
            () => NavigationTools.CompareBytes(sessions, "prog_1", "0x1000", 16, "prog_2", ct: Ct));
        // One program takes one slot: this gets past the count, to the program that is not open.
        var oneProgram = await Assert.ThrowsAsync<ModelContextProtocol.McpException>(
            () => NavigationTools.CompareBytes(sessions, "prog_1", "0x1000", 16, otherAddress: "0x2000", ct: Ct));

        Assert.Contains("needs two program slots", refused.Message, StringComparison.Ordinal);
        Assert.Contains("--max-open is 1", refused.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("--max-open", oneProgram.Message, StringComparison.Ordinal);
    }

    // Before any session is touched: left out, the second place is the first one, and equal would say nothing.
    [Theory]
    [InlineData(null, null)]
    [InlineData("prog_1", null)]
    [InlineData(null, "0x1000")]
    public async Task A_range_compared_with_itself_is_refused_with_what_to_give(string? otherProgramId, string? otherAddress)
    {
        var refused = await Assert.ThrowsAsync<ModelContextProtocol.McpException>(
            () => NavigationTools.CompareBytes(null!, "prog_1", "0x1000", 16, otherProgramId, otherAddress, Ct));

        Assert.Contains("otherProgramId", refused.Message, StringComparison.Ordinal);
        Assert.Contains("otherAddress", refused.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Read_bytes_answers_the_sha256_of_the_bytes_its_reply_holds()
    {
        var image = Image(20_000);
        await using var server = await FakeServer.StartAsync(new MemoryFake(Base, image));

        var whole = await NavigationTools.ReadBytesOf(server.Client, "0x1000", 300, Ct);
        var capped = await NavigationTools.ReadBytesOf(server.Client, "0x1000", 10_000, Ct);

        Assert.Equal(Sha(image.AsSpan(0, 300)), ToolReply.Field(whole, "sha256"));
        // Of what came back, not of what was asked for: the reply's own bytes are what a caller can check it against.
        Assert.Equal(Sha(image.AsSpan(0, NavigationTools.MaxReadBytes)), ToolReply.Field(capped, "sha256"));
    }

    // The hash of the range a caller asked for, with no file written, where the range is longer than a reply.
    [Fact]
    public async Task Read_bytes_asked_for_more_than_a_reply_holds_answers_the_sha256_of_the_whole_range_too()
    {
        // Longer than one read of the server, so the walk goes on from the address each read gives.
        var image = Image(200_000);
        await using var server = await FakeServer.StartAsync(new MemoryFake(Base, image));

        var whole = await NavigationTools.ReadBytesOf(server.Client, "0x1000", 300, Ct);
        var capped = await NavigationTools.ReadBytesOf(server.Client, "0x1000", 150_000, Ct);
        var pastMemory = await NavigationTools.ReadBytesOf(server.Client, "0x1000", 500_000, Ct);

        Assert.Equal((null, null), (ToolReply.Field(whole, "range_sha256"), ToolReply.Field(whole, "range_length")));
        Assert.Equal((Sha(image.AsSpan(0, 150_000)), 150_000L), (ToolReply.Field(capped, "range_sha256"), ToolReply.Field(capped, "range_length")));
        Assert.Equal(Sha(image.AsSpan(0, NavigationTools.MaxReadBytes)), ToolReply.Field(capped, "sha256"));
        // Memory ends before the range does: the hash is of what there is, and range_length says how much.
        Assert.Equal((Sha(image), 200_000L), (ToolReply.Field(pastMemory, "range_sha256"), ToolReply.Field(pastMemory, "range_length")));
        Assert.Contains("200000 bytes that memory holds of the 500000 asked for", (string)ToolReply.Field(pastMemory, "notice")!, StringComparison.Ordinal);
    }

    // On every platform: off Windows a colon is a legal character of a file name, and the name must not depend on where
    // the server runs.
    [Fact]
    public void A_range_file_is_named_with_an_underscore_for_a_colon_and_for_either_separator() =>
        Assert.Equal("bytes_code_0000_a_b_16.bin", ExportFiles.FileName("bytes_code:0000/a\\b_16.bin"));

    [Fact]
    public async Task ToFile_writes_the_whole_range_past_a_replys_ceiling_to_a_file_named_by_it_and_the_time()
    {
        var image = Image(20_000);
        await using var server = await FakeServer.StartAsync(new MemoryFake(Base, image));
        var exports = Exports();

        var reply = await ByteRanges.ToFileAsync(server.Client, exports, "0x1010", 15_000, Ct);

        var path = (string)ToolReply.Field(reply, "path")!;
        Assert.Equal(Path.Combine(_exports, ProgramId, "bytes_00001010_15000-20260102T030405006Z.bin"), path);
        Assert.Equal(Now.UtcDateTime, ToolReply.Field(reply, "written_at"));
        var written = await File.ReadAllBytesAsync(path, Ct);
        Assert.Equal(image.AsSpan(0x10, 15_000).ToArray(), written);
        Assert.Equal(Sha(written), ToolReply.Field(reply, "sha256"));
        Assert.Equal((15_000L, "00004aa8"), (ToolReply.Field(reply, "length"), ToolReply.Field(reply, "next_address")));
        Assert.Null(ToolReply.Field(reply, "stopped_by"));
        // Nothing half-written stays beside it.
        Assert.Equal([path], Directory.GetFiles(exports.Directory));
    }

    [Fact]
    public async Task ToFile_past_the_end_of_memory_names_the_file_by_what_it_holds()
    {
        var image = Image(500);
        await using var server = await FakeServer.StartAsync(new MemoryFake(Base, image));
        var exports = Exports();

        var reply = await ByteRanges.ToFileAsync(server.Client, exports, "0x1000", 9_000, Ct);

        var path = Path.Combine(exports.Directory, "bytes_00001000_500-20260102T030405006Z.bin");
        Assert.Equal(path, ToolReply.Field(reply, "path"));
        Assert.Equal(("end_of_memory", 500L, 9_000), (ToolReply.Field(reply, "stopped_by"), ToolReply.Field(reply, "length"), ToolReply.Field(reply, "requested_length")));
        Assert.Equal(image, await File.ReadAllBytesAsync(path, Ct));
    }

    // A range goes to a file for another tool, which then holds it open, and Windows replaces no file that is held: a range
    // read again goes to a file of its own, and the one handed out never changes under its reader.
    [Fact]
    public async Task ToFile_of_one_range_twice_writes_two_files_and_one_a_reader_holds_costs_the_second_nothing()
    {
        var image = Image(4_000);
        await using var server = await FakeServer.StartAsync(new MemoryFake(Base, image));
        var exports = Exports();
        var first = await ByteRanges.ToFileAsync(server.Client, exports, "0x1000", 3_000, Ct);
        var path = (string)ToolReply.Field(first, "path")!;

        object again;
        using (new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            again = await ByteRanges.ToFileAsync(server.Client, exports, "0x1000", 3_000, Ct);
        }

        // The same millisecond, so the second call takes the next name, and says the time that name holds.
        var second = (string)ToolReply.Field(again, "path")!;
        Assert.Equal(Path.Combine(exports.Directory, "bytes_00001000_3000-20260102T030405007Z.bin"), second);
        Assert.Equal(Now.UtcDateTime.AddMilliseconds(1), ToolReply.Field(again, "written_at"));
        Assert.Equal(ToolReply.Field(first, "sha256"), ToolReply.Field(again, "sha256"));
        Assert.Equal(image.AsSpan(0, 3_000).ToArray(), await File.ReadAllBytesAsync(path, Ct));
        Assert.Equal(image.AsSpan(0, 3_000).ToArray(), await File.ReadAllBytesAsync(second, Ct));
        Assert.Equal([path, second], Directory.GetFiles(exports.Directory).Order(StringComparer.Ordinal));
    }

    // A range's file is an export as any other: one written once and never again would otherwise stay for good.
    [Fact]
    public async Task A_range_file_past_its_age_goes_at_the_next_write_and_a_range_write_ages_the_other_exports()
    {
        await using var server = await FakeServer.StartAsync(new MemoryFake(Base, Image(64)));
        var exports = Exports();
        var old = Aged(exports.Directory, "bytes_00001000_16-20251225T030405006Z.bin", days: 8);
        var oldInASpace = Aged(exports.Directory, "bytes_ram_.._00001000_16-20251225T030405006Z.bin", days: 8);
        var cutOff = Aged(exports.Directory, $"bytes.{Guid.NewGuid():N}.partial", days: 8);
        var recent = Aged(exports.Directory, "bytes_00001000_16-20251227T030405006Z.bin", days: 6);
        var other = Directory.CreateDirectory(Path.Combine(_exports, "prog_fedcba9876543210")).FullName;
        var othersOld = Aged(other, "fingerprints-20251225T030405006Z.tsv", days: 8);

        var reply = await ByteRanges.ToFileAsync(server.Client, exports, "0x1000", 16, Ct);

        Assert.False(File.Exists(old));
        Assert.False(File.Exists(oldInASpace));
        Assert.False(File.Exists(cutOff));
        Assert.False(File.Exists(othersOld));
        Assert.True(File.Exists(recent));
        Assert.True(File.Exists((string)ToolReply.Field(reply, "path")!));
        // The three exports: a file a cut-off call left is not one.
        Assert.Equal(3, ToolReply.Field(reply, "older_exports_removed"));
    }

    private static string Aged(string folder, string name, int days)
    {
        var path = Path.Combine(folder, name);
        File.WriteAllText(path, name);
        File.SetLastWriteTimeUtc(path, Now.UtcDateTime.AddDays(-days));
        return path;
    }

    // A program_id comes from content, and so does the spelling of an address: neither may steer the write (D136). The export
    // folder sits two levels inside this test's own, so an id that did steer it would still land in a folder the test removes.
    [Theory]
    [InlineData("../../outside")]
    [InlineData("..\\..\\outside")]
    [InlineData("<rooted>")]
    public async Task ToFile_stays_under_the_export_folder_whatever_the_program_id_holds(string programId)
    {
        await using var server = await FakeServer.StartAsync(new MemoryFake(Base, Image(64), spelledAs: "ram:../{0:x8}"));
        var exports = Path.Combine(_exports, "a", "b");
        var id = programId == "<rooted>" ? Path.Combine(_exports, "rooted") : programId;
        var folder = ExportFiles.FolderFor(new McpOptions { ExportDir = exports, StoreDir = _exports, JournalDir = _exports }, id);

        var reply = await ByteRanges.ToFileAsync(server.Client, folder, "0x1000", 16, Ct);

        var path = Path.GetFullPath((string)ToolReply.Field(reply, "path")!);
        Assert.Matches(@"^bytes_ram_\.\._00001000_16-\d{8}T\d{9}Z\.bin$", Path.GetFileName(path));
        // One folder under the export folder, and the file in it.
        Assert.Equal(exports, Path.GetDirectoryName(Path.GetDirectoryName(path)));
    }

    /// <summary>One block of memory from a base, read as the real server reads: short at its end, refused past it.</summary>
    internal sealed class MemoryFake(ulong @base, byte[] bytes, string spelledAs = "{0:x8}") : CurrentWireFake
    {
        private const int ServerChunk = 1 << 16;

        private string Spell(ulong address) => string.Format(CultureInfo.InvariantCulture, spelledAs, address);

        private static ulong Parse(string address)
        {
            var digits = address[(address.LastIndexOfAny([':', '/']) + 1)..];
            return ulong.Parse(digits.AsSpan(digits.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? 2 : 0), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
        }

        public override Task<DescribeAddressReply> DescribeAddress(DescribeAddressRequest request, ServerCallContext context) =>
            Task.FromResult(new DescribeAddressReply { Success = true, Address = Spell(Parse(request.Address)), MemoryBlock = "ram" });

        public override Task<ReadBytesReply> ReadBytes(ReadBytesRequest request, ServerCallContext context)
        {
            var start = Parse(request.Address);
            if (start < @base || start >= @base + (ulong)bytes.Length)
            {
                return Task.FromResult(new ReadBytesReply { Success = false, Error = "bad address: " + request.Address });
            }
            var offset = (int)(start - @base);
            var count = Math.Min(Math.Min(request.Length, ServerChunk), bytes.Length - offset);
            return Task.FromResult(new ReadBytesReply
            {
                Success = true,
                Address = Spell(start),
                NextAddress = Spell(start + (ulong)count),
                Data = Google.Protobuf.ByteString.CopyFrom(bytes, offset, count),
            });
        }
    }
}

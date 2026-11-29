using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using ModelContextProtocol;
using static Const24.GhidraSharp.Tests.Integration.JournalBench;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// <c>clear_data</c> against real Ghidra, on the SH-2 image of the journal tests: code from 0x1000 to 0x1013, and
/// undefined zeros past it for a test to type.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class ClearDataTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task An_array_goes_whole_from_its_start_and_from_inside_as_one_set_type_line_at_its_start()
    {
        await using var bench = await Bench.OpenAsync();
        await bench.TypeAsync("1100", "dword[4]");

        var fromStart = await bench.ClearAsync("0x1100");

        Assert.Equal(1, ToolReply.Field(fromStart, "cleared"));
        Assert.Equal(("00001100", "dword[4]", 16), Row(fromStart, 0));
        Assert.Empty(await bench.DefinedAsync("1100", "110f"));

        await bench.TypeAsync("1100", "dword[4]");
        var fromInside = await bench.ClearAsync("1109");

        Assert.Equal(("00001100", "dword[4]", 16), Row(fromInside, 0));
        Assert.Empty(await bench.DefinedAsync("1100", "110f"));
        // At the item's start, where the line that typed it is, so that the fold reads one place and replay one edit.
        var line = (await bench.LinesAsync())[^1];
        Assert.Equal(
            ("set_type", "1100", "undefined", "dword[4]", "data"),
            (line.Kind, line.Address, line.New, line.Old, line.Detail("displaced")));

        // Bytes that hold nothing are no refusal and no line.
        var lines = (await bench.LinesAsync()).Count;
        var nothing = await bench.ClearAsync("1100");
        Assert.Equal(0, ToolReply.Field(nothing, "cleared"));
        Assert.Contains("Nothing is defined at 00001100", (string)ToolReply.Field(nothing, "notice")!, StringComparison.Ordinal);
        Assert.Equal(lines, (await bench.LinesAsync()).Count);
    }

    [Fact]
    public async Task A_range_clears_what_starts_in_it_and_what_holds_its_first_address_with_a_line_each()
    {
        await using var bench = await Bench.OpenAsync();
        await bench.TypeAsync("1100", "int");
        await bench.TypeAsync("1104", "short");
        await bench.TypeAsync("1108", "char[8]");
        await bench.TypeAsync("1110", "byte");
        var before = (await bench.LinesAsync()).Count;

        // From inside the int, through the second byte of the array.
        var reply = await bench.ClearAsync("1102", end: "1109");

        Assert.Equal(3, ToolReply.Field(reply, "cleared"));
        (string, string, int)[] rows = [Row(reply, 0), Row(reply, 1), Row(reply, 2)];
        Assert.Equal([("00001100", "int", 4), ("00001104", "short", 2), ("00001108", "char[8]", 8)], rows);
        var lines = (await bench.LinesAsync()).Skip(before).ToList();
        Assert.Equal(["1100", "1104", "1108"], lines.Select(l => l.Address));
        Assert.All(lines, l => Assert.Equal(("set_type", "undefined"), (l.Kind, l.New)));
        // The item past the end stands.
        Assert.Equal(["00001110"], (await bench.DefinedAsync("1100", "1110")).Select(d => d.Address));
    }

    [Fact]
    public async Task An_instruction_refuses_the_call_with_nothing_cleared_and_goes_too_only_when_asked()
    {
        await using var bench = await Bench.OpenAsync();
        // Data with code after it: the nop at 1002 retyped, and the nop at 1004 behind it.
        await bench.TypeAsync("1002", "short");
        var before = (await bench.LinesAsync()).Count;

        var inRange = await Assert.ThrowsAsync<McpException>(() => bench.ClearAsync("1002", end: "1005"));
        var atIt = await Assert.ThrowsAsync<McpException>(() => bench.ClearAsync("1011"));

        Assert.Contains("at 00001004", inRange.Message, StringComparison.Ordinal);
        Assert.Contains("includeInstructions", inRange.Message, StringComparison.Ordinal);
        // 1011 is the second byte of the rts at 1010.
        Assert.Contains("at 00001010", atIt.Message, StringComparison.Ordinal);
        Assert.Equal("short", (await bench.DataAtAsync("1002")).DataType);
        Assert.Equal(before, (await bench.LinesAsync()).Count);

        var asked = await bench.ClearAsync("1002", end: "1005", includeInstructions: true);

        Assert.Equal((1, 1, "00001004"), (ToolReply.Field(asked, "cleared"), ToolReply.Field(asked, "instructions_cleared"), ToolReply.Field(asked, "first_instruction")));
        string?[] units = [await bench.UnitAtAsync("1002"), await bench.UnitAtAsync("1004"), await bench.UnitAtAsync("1006")];
        Assert.Equal(["undefined", "undefined", "instruction"], units);
        Assert.Equal(
            [("1002", "data"), ("1004", "instruction")],
            (await bench.LinesAsync()).Skip(before).Select(l => (l.Address!, l.Detail("displaced")!)));
    }

    [Fact]
    public async Task A_range_with_more_items_than_a_call_clears_is_refused_whole_with_where_to_split_it()
    {
        await using var bench = await Bench.OpenAsync();
        // 1001 bytes, typed straight through the client: the tool's own lines are not what this is about.
        for (var at = 0x1014; at <= 0x13fc; at++)
        {
            await bench.WithClientAsync(c => c.ApplyDataTypeAsync(at.ToString("x", System.Globalization.CultureInfo.InvariantCulture), "byte", Ct));
        }

        var refused = await Assert.ThrowsAsync<McpException>(() => bench.ClearAsync("1014", end: "13ff"));

        Assert.Contains("more than 1000", refused.Message, StringComparison.Ordinal);
        Assert.Contains("starts at 000013fc", refused.Message, StringComparison.Ordinal);
        Assert.True((await bench.DataAtAsync("1014")).Defined);

        var split = await bench.ClearAsync("1014", end: "13fb");

        Assert.Equal((1000, true), (ToolReply.Field(split, "cleared"), ToolReply.Field(split, "more_items")));
        Assert.Equal(AnnotationTools.ClearedNamedAtMost, ToolReply.Items(split).Count);
        Assert.Equal(["000013fc"], (await bench.DefinedAsync("1014", "13ff")).Select(d => d.Address));
    }

    [Fact]
    public async Task A_program_opened_read_only_is_refused()
    {
        await using var bench = await Bench.OpenAsync(writable: false);
        await bench.WithClientAsync(c => c.ApplyDataTypeAsync("1100", "int", Ct));

        var refused = await Assert.ThrowsAsync<McpException>(() => bench.ClearAsync("1100"));

        Assert.Contains("writable", refused.Message, StringComparison.Ordinal);
        Assert.True((await bench.DataAtAsync("1100")).Defined);
    }

    private static (string Address, string Type, int Length) Row(object reply, int index)
    {
        var row = ToolReply.Items(reply)[index];
        return ((string)ToolReply.Field(row, "address")!, (string)ToolReply.Field(row, "type")!, (int)ToolReply.Field(row, "length")!);
    }

    private sealed class Bench : IAsyncDisposable
    {
        private readonly string _root;
        private readonly MarkupJournal _journal;
        private readonly SessionManager _sessions;
        private string _id = "";
        private string _sha = "";

        private Bench(string root)
        {
            _root = root;
            _journal = new MarkupJournal(Path.Combine(root, "journal"));
            _sessions = Sessions(root, "store", ToolBench.RealEngine(), _journal);
        }

        public static async Task<Bench> OpenAsync(bool writable = true)
        {
            var bench = new Bench(Directory.CreateTempSubdirectory("ghs_clear_data_").FullName);
            var opened = await ProgramTools.OpenProgram(
                bench._sessions, bench._journal, WriteRawImage(bench._root), writable, languageId: Sh2, baseAddress: Base, ct: Ct);
            bench._id = (string)Field(opened, "program_id")!;
            bench._sha = (string)Field(opened, "sha")!;
            return bench;
        }

        public Task<object> ClearAsync(string address, string? end = null, bool includeInstructions = false) =>
            AnnotationTools.ClearData(_sessions, _journal, _id, address, end, includeInstructions, Ct);

        public Task<string> TypeAsync(string address, string type) => AnnotationTools.SetType(_sessions, _journal, _id, address, type, Ct);

        public Task<IReadOnlyList<MarkupEntry>> LinesAsync() => _journal.ReadAsync(_sha, Ct);

        public Task<DataItem> DataAtAsync(string address) => WithClientAsync(c => c.GetDataAtAsync(address, Ct));

        public async Task<IReadOnlyList<DataItem>> DefinedAsync(string start, string end) =>
            (await WithClientAsync(c => c.ListDataItemsAsync(start, end, ct: Ct))).Items;

        public async Task<string?> UnitAtAsync(string address) => (await WithClientAsync(c => c.DescribeAddressAsync(address, Ct))).CodeUnit;

        public async Task<T> WithClientAsync<T>(Func<GhidraClient, Task<T>> call)
        {
            using var lease = await _sessions.LeaseAsync(_id, Ct);
            return await call(lease.Session.Client);
        }

        public async ValueTask DisposeAsync()
        {
            await _sessions.DisposeAsync();
            _journal.Dispose();
            try
            {
                Directory.Delete(_root, recursive: true);
            }
            catch (IOException)
            {
                // A file the JVM has not let go of yet: the folder is the system's to sweep.
            }
        }
    }
}

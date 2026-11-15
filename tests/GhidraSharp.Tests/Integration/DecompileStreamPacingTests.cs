using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using Const24.GhidraSharp.Mcp.Tools;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// A decompile sweep on a real engine goes no faster than its reader, and holds the engine's lock for one
/// function at a time, so the server answers other calls while a reader stands still (B45).
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class DecompileStreamPacingTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // The sweep's C has to outgrow what the transport buffers for a reader that stopped, about a hundred
    // kilobytes on both sides together: 300 leaves of 100 stores each decompile to several times that.
    private const int Leaves = 300;
    private const int StoresPerLeaf = 100;
    private const int FirstLeafAt = 0x1000;
    private const int LeafStride = 0x400;
    private const uint LoadedAt = 0x401000;

    private static string LastLeaf => (LoadedAt + FirstLeafAt + ((Leaves - 1) * LeafStride)).ToString("x8", CultureInfo.InvariantCulture);

    // An entry that calls every leaf, and leaves that each store distinct constants to distinct globals, so
    // no two lines of a leaf's C fold into one.
    private static byte[] ManyBulkyFunctions()
    {
        var image = new byte[FirstLeafAt + (Leaves * LeafStride)];
        for (var leaf = 0; leaf < Leaves; leaf++)
        {
            var call = leaf * 5;
            var target = FirstLeafAt + (leaf * LeafStride);
            image[call] = 0xE8;                                                                      // CALL leaf
            BinaryPrimitives.WriteInt32LittleEndian(image.AsSpan(call + 1), target - (call + 5));
            for (var store = 0; store < StoresPerLeaf; store++)
            {
                var at = target + (store * 10);
                var ordinal = (leaf * StoresPerLeaf) + store;
                image[at] = 0xC7;                                                                    // MOV dword [global],imm32
                image[at + 1] = 0x05;
                BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(at + 2), 0x00600000u + ((uint)ordinal * 4));
                BinaryPrimitives.WriteInt32LittleEndian(image.AsSpan(at + 6), ordinal + 1);
            }
            image[target + (StoresPerLeaf * 10)] = 0xC3;                                             // RET
        }
        image[Leaves * 5] = 0xC3;                                                                    // RET
        return image;
    }

    [Fact]
    public async Task A_sweep_whose_reader_stands_still_waits_for_it_and_lets_another_call_through()
    {
        await using var bench = await ToolBench.OpenAsync(ManyBulkyFunctions(), writable: true);
        using var lease = await bench.Sessions.LeaseAsync(bench.ProgramId, Ct);
        var client = lease.Session.Client;

        // How long the sweep takes when nothing holds it back: a server that does not wait for its reader is
        // done within this, however long the reader stands.
        var unhindered = Stopwatch.StartNew();
        var whole = 0;
        await foreach (var d in client.DecompileManyAsync(all: true, ct: Ct))
        {
            Assert.True(d.IsSuccess, d.Error);
            whole++;
        }
        unhindered.Stop();
        Assert.Equal(Leaves + 1, whole);

        await using var sweep = client.DecompileManyAsync(all: true, ct: Ct).GetAsyncEnumerator(Ct);
        Assert.True(await sweep.MoveNextAsync());
        await Task.Delay((unhindered.Elapsed * 2) + TimeSpan.FromSeconds(1), Ct);

        // Answered while the sweep stands, which a sweep holding the engine's lock would not allow.
        await client.RenameSymbolAtAsync(LastLeaf, "renamed_while_the_sweep_stood", Ct).WaitAsync(TimeSpan.FromSeconds(30), Ct);

        Decompilation? last = null;
        var rest = 0;
        while (await sweep.MoveNextAsync())
        {
            last = sweep.Current;
            rest++;
        }
        Assert.Equal(Leaves, rest);
        Assert.Equal(LastLeaf, last!.EntryPoint);
        // The last function was decompiled after the rename: the sweep had not reached it.
        Assert.Contains("renamed_while_the_sweep_stood", last.Signature, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_sweep_whose_program_is_closed_under_it_ends_saying_so()
    {
        await using var bench = await ToolBench.OpenAsync(ManyBulkyFunctions(), writable: false);
        using var lease = await bench.Sessions.LeaseAsync(bench.ProgramId, Ct);
        var client = lease.Session.Client;

        await using var sweep = client.DecompileManyAsync(all: true, ct: Ct).GetAsyncEnumerator(Ct);
        Assert.True(await sweep.MoveNextAsync());

        // A sweep that held the lock while it waited for this reader would keep the close waiting with it.
        await client.CloseProgramAsync(Ct).WaitAsync(TimeSpan.FromSeconds(60), Ct);

        var decompiled = 1;
        Decompilation? last = null;
        while (await sweep.MoveNextAsync())
        {
            last = sweep.Current;
            decompiled += last.IsSuccess ? 1 : 0;
        }
        Assert.False(last!.IsSuccess);
        Assert.Equal("", last.EntryPoint);
        Assert.Contains("the program was closed while the decompile sweep ran", last.Error, StringComparison.Ordinal);
        Assert.InRange(decompiled, 1, Leaves);
    }

    [Fact]
    public async Task A_function_removed_ahead_of_a_sweep_fails_at_the_entry_the_function_list_gives()
    {
        await using var bench = await ToolBench.OpenAsync(ManyBulkyFunctions(), writable: true);
        var listed = await bench.ClientCallAsync(c => c.ListFunctionsAsync(false, Ct));
        Assert.Equal(Leaves + 1, listed.Count);
        using var lease = await bench.Sessions.LeaseAsync(bench.ProgramId, Ct);
        var client = lease.Session.Client;

        // The reader stands after one reply, so the sweep is far from its last function when that one goes.
        await using var sweep = client.DecompileManyAsync(all: true, ct: Ct).GetAsyncEnumerator(Ct);
        Assert.True(await sweep.MoveNextAsync());
        await bench.RunScriptAsync("RemoveLast", $$"""
            import ghidra.app.script.GhidraScript;

            public class RemoveLast extends GhidraScript {
                @Override protected void run() throws Exception {
                    removeFunctionAt(toAddr(0x{{LastLeaf}}L));
                }
            }
            """).WaitAsync(TimeSpan.FromSeconds(60), Ct);

        var replies = new List<Decompilation> { sweep.Current };
        while (await sweep.MoveNextAsync())
        {
            replies.Add(sweep.Current);
        }

        // A row for every function the sweep began with: the one that is gone has its own, and is not a gap.
        Assert.Equal(listed.Select(f => f.EntryPoint), replies.Select(r => r.EntryPoint));
        Assert.All(replies.Take(Leaves), r => Assert.True(r.IsSuccess, r.Error));
        Assert.False(replies[^1].IsSuccess);
        Assert.Contains("was removed while the decompile sweep ran", replies[^1].Error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Decompile_all_answers_a_rename_meanwhile_and_the_rename_shows_in_its_C()
    {
        await using var bench = await ToolBench.OpenAsync(ManyBulkyFunctions(), writable: true);

        var all = bench.DecompileAllToolAsync();
        await Task.Delay(700, Ct);

        // That it is refused shows decompile_all holds the program by now; it never gives way to a close.
        var close = await Record.ExceptionAsync(() => ProgramTools.CloseProgram(bench.Sessions, bench.ProgramId, force: true, Ct));
        Assert.Contains("busy with another call", close?.Message ?? "the close went through", StringComparison.Ordinal);

        // The last function is the last decompiled, so its new name is in the C only when the rename was answered
        // before the sweep got there: a sweep that kept the engine to itself would answer it after the last one.
        await bench.RenameToolAsync(LastLeaf, "renamed_during_decompile_all");
        var reply = await all;

        Assert.Equal(0, ToolReply.Field(reply, "failed"));
        var c = await File.ReadAllTextAsync((string)ToolReply.Field(reply, "path")!, Ct);
        Assert.Contains("renamed_during_decompile_all", c, StringComparison.Ordinal);
    }
}

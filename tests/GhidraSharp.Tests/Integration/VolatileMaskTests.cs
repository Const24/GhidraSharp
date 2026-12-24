using System.Globalization;
using System.Text.RegularExpressions;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Tests.Correctness;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// An SH-2 image of one routine and its copies with a word or two changed: it reads the byte at ffffe014, masks it and writes
/// it back, and masks the status register with the register that holds the mask (D278).
/// </summary>
internal static class VolatileMaskImage
{
    private const int Start = 0x2000;
    private const ushort Nop = 0x0009;

    private static readonly ushort[] Routine =
    [
        0xD107,             // 00  mov.l @(20,pc),r1    the base, ffffe010
        0x2448,             // 02  tst r4,r4
        0x8414,             // 04  mov.b @(4,r1),r0     the read, a loop's whole body
        0x89FD,             // 06  bt 04
        0x920C,             // 08  mov.w @(24,pc),r2    the mask
        0x2029,             // 0A  and r2,r0
        0x8014,             // 0C  mov.b r0,@(4,r1)     to the same byte
        0x0302,             // 0E  stc sr,r3
        0x2329,             // 10  and r2,r3            the status register, by the mask's register
        0x430E,             // 12  ldc r3,sr
        0x8BFE,             // 14  bf 14                a loop with nothing in it
        0x0002,             // 16  stc sr,r0
        0x2F04,             // 18  mov.b r0,@-r15       its low byte to the stack and back
        0x60F4,             // 1A  mov.b @r15+,r0
        0x000B,             // 1C  rts
        Nop,                // 1E
        0xFFFF, 0xE010,     // 20  pool: the base
        0x0055,             // 24  pool: the mask
        Nop,                // 26  up to the next routine's multiple of four
    ];

    // One thing changed in each, by what the change is.
    private static readonly (string Change, ushort[] Words)[] Changed =
    [
        ("the mask moved as an immediate", With((0x08, 0xE255))),                       // mov #0x55,r2
        ("the status register masked by another register", With((0x10, 0x2359))),       // and r5,r3
        ("no write to the status register", With((0x12, Nop))),
        ("no first loop", With((0x06, Nop))),
        ("no second loop", With((0x14, Nop))),
        ("a long word through the stack", With((0x18, 0x2F06), (0x1A, 0x60F6))),        // mov.l r0,@-r15; mov.l @r15+,r0
        ("nothing through the stack", With((0x18, Nop), (0x1A, Nop))),
    ];

    private static readonly ushort[][] Routines = [Routine, With((0x24, 0x0054)), .. Changed.Select(control => control.Words)];

    public static readonly string OddMask = At(0);
    public static readonly string EvenMask = At(1);

    /// <summary>Where the routine stands with one thing changed, each by what the change is.</summary>
    public static readonly (string Change, string Entry)[] Controls = [.. Changed.Select((control, i) => (control.Change, At(i + 2)))];

    public static IEnumerable<string> Entries => Enumerable.Range(0, Routines.Length).Select(At);

    public static byte[] Build() => [.. Routines.SelectMany(routine => routine).SelectMany(word => new[] { (byte)(word >> 8), (byte)word })];

    /// <summary>The address <paramref name="offset"/> into the routine at <paramref name="entry"/>, as a reply writes one.</summary>
    public static string Inside(string entry, int offset) => Hex(int.Parse(entry, NumberStyles.HexNumber, CultureInfo.InvariantCulture) + offset);

    private static string At(int routine) => Hex(Start + (routine * Routine.Length * 2));

    private static string Hex(int address) => address.ToString("x8", CultureInfo.InvariantCulture);

    private static ushort[] With(params (int Offset, ushort Word)[] changes)
    {
        ushort[] changed = [.. Routine];
        foreach (var (offset, word) in changes)
        {
            changed[offset / 2] = word;
        }
        return changed;
    }
}

/// <summary>
/// One engine on <see cref="VolatileMaskImage"/> for the class: no test changes what another reads. It keeps its class's slot
/// of the engine gate from its open to its dispose, as its engine lives between the class's tests (D256).
/// </summary>
public sealed class VolatileMaskFixture : IAsyncLifetime
{
    private ToolBench? _bench;

    // Opened by the first test rather than here, so a machine without Ghidra skips the tests instead of failing them.
    internal async Task<ToolBench> BenchAsync()
    {
        if (_bench is null)
        {
            await EngineGate.Engines.EnterAsync(typeof(VolatileMaskTests), TestContext.Current.CancellationToken);
            try
            {
                _bench = await OpenAsync(TestContext.Current.CancellationToken);
            }
            catch
            {
                EngineGate.Engines.Leave(typeof(VolatileMaskTests));
                throw;
            }
        }
        return _bench;
    }

    private static async Task<ToolBench> OpenAsync(CancellationToken ct)
    {
        var image = VolatileMaskImage.Build();
        MemoryPlanEntry[] plan =
        [
            new("code", "0x2000", $"0x{image.Length:x}", "rx"),
            new("io", "0xffffe000", "0x100", "rw", Volatile: true),
        ];
        var bench = await ToolBench.OpenAsync(image, true, new PersistStore.ImportSpec(Sh2Image.Language, Sh2Image.Base, null) { MemoryPlan = plan });
        try
        {
            foreach (var entry in VolatileMaskImage.Entries)
            {
                await bench.ClientCallAsync(client => client.DefineFunctionAsync(entry, ct: ct));
            }
        }
        catch
        {
            await bench.DisposeAsync();
            throw;
        }
        return bench;
    }

    public ValueTask InitializeAsync() => ValueTask.CompletedTask;

    public async ValueTask DisposeAsync()
    {
        if (_bench is not null)
        {
            await _bench.DisposeAsync();
            EngineGate.Engines.Leave(typeof(VolatileMaskTests));
        }
    }
}

/// <summary>
/// Where Ghidra's decompiler prints a mask as its lowest bit over a volatile range, what stands beside it in
/// <c>listing</c> and <c>read_bytes</c>, and the changes to the routine that bring the mask back (D278).
/// </summary>
[Trait("Category", "Integration")]
public sealed class VolatileMaskTests(VolatileMaskFixture fixture) : IClassFixture<VolatileMaskFixture>, IEngineGated
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_mask_the_code_also_puts_on_the_status_register_is_cut_to_its_lowest_bit_in_the_C_and_is_whole_where_it_is_loaded_from()
    {
        var bench = await fixture.BenchAsync();

        await AssertCutAsync(bench, await DecompiledAsync(bench, VolatileMaskImage.OddMask), await DecompiledAsync(bench, VolatileMaskImage.EvenMask));

        await AssertWholeWhereItIsLoadedFromAsync(bench, VolatileMaskImage.OddMask, "0055");
        await AssertWholeWhereItIsLoadedFromAsync(bench, VolatileMaskImage.EvenMask, "0054");
    }

    [Fact]
    public async Task The_same_routine_prints_the_mask_whole_with_one_thing_changed()
    {
        var bench = await fixture.BenchAsync();

        var notWhole = new List<string>();
        foreach (var (change, entry) in VolatileMaskImage.Controls)
        {
            var c = await DecompiledAsync(bench, entry);
            if (!Regex.IsMatch(c, @"\w*ffffe014 = [^;]*& 0x55;"))
            {
                notWhole.Add($"{change}:\n{c}");
            }
        }

        Assert.True(notWhole.Count == 0, $"The mask is not printed whole with {string.Join("\nnor with ", notWhole)}");
    }

    // Ghidra's default options are handed over: a DecompInterface given none does not read the pool's bytes as constants, and
    // its C names neither the mask nor the register.
    private const string DecompilesAlone = """
        import ghidra.app.decompiler.DecompInterface;
        import ghidra.app.decompiler.DecompileOptions;
        import ghidra.app.script.GhidraScript;

        public class DecompilesAlone extends GhidraScript {
            @Override protected void run() throws Exception {
                var decompiler = new DecompInterface();
                try {
                    decompiler.setOptions(new DecompileOptions());
                    decompiler.openProgram(currentProgram);
                    var function = getFunctionAt(toAddr(getScriptArgs()[0]));
                    println(decompiler.decompileFunction(function, 60, monitor).getDecompiledFunction().getC());
                } finally {
                    decompiler.dispose();
                }
            }
        }
        """;

    [Fact]
    public async Task Ghidra_s_decompiler_called_by_a_script_prints_the_same_cut()
    {
        var bench = await fixture.BenchAsync();
        var script = Path.Combine(Directory.CreateDirectory(Path.Combine(bench.Work, "script-alone")).FullName, "DecompilesAlone.java");
        await File.WriteAllTextAsync(script, DecompilesAlone, Ct);
        async Task<string> AloneAsync(string entry) => (await bench.ClientCallAsync(client => client.RunScriptAsync(script, [entry], Ct))).Stdout;

        var (odd, even) = (await AloneAsync(VolatileMaskImage.OddMask), await AloneAsync(VolatileMaskImage.EvenMask));

        await AssertCutAsync(bench, odd, even);
        Assert.Equal(StoreIn(await DecompiledAsync(bench, VolatileMaskImage.OddMask)), StoreIn(odd));
        Assert.Equal(StoreIn(await DecompiledAsync(bench, VolatileMaskImage.EvenMask)), StoreIn(even));
    }

    private static async Task<string> DecompiledAsync(ToolBench bench, string entry) =>
        (await bench.ClientCallAsync(client => client.DecompileAtAsync(entry, ct: Ct))).CCode;

    private static string StoreIn(string c)
    {
        var store = Regex.Match(c, @"\w*ffffe014 = [^;]*;");
        Assert.True(store.Success, $"the C stores nothing at ffffe014:\n{c}");
        return store.Value;
    }

    // Asserted from 12.2, the version the known issue names; under an older one the class holds the rest alone (D278).
    private static async Task AssertCutAsync(ToolBench bench, string odd, string even)
    {
        var ghidra = (await bench.ClientCallAsync(client => client.PingAsync(Ct))).GhidraVersion;
        if (Version.Parse(Regex.Match(ghidra, @"^\d+\.\d+").Value) < new Version(12, 2))
        {
            return;
        }

        string Uncut(string mask, string expected, string c) =>
            $"Ghidra {ghidra} does not print x & {mask} as {expected} here. If it prints the mask whole, the cut is gone from Ghidra: the test " +
            "of it leaves, and with it what CHANGELOG.md's known issue, docs/mcp/using.md and open_program's memoryPlan text say of a " +
            $"mask (D278). It printed:\n{c}";
        Assert.True(Regex.IsMatch(odd, @"\w*ffffe014 = [^;]*& 1;"), Uncut("0x55", "x & 1", odd));
        // The register is named once, by the write: the read is gone.
        Assert.True(Regex.IsMatch(even, @"\w*ffffe014 = 0;") && Regex.Count(even, "ffffe014") == 1, Uncut("0x54", "0", even));
    }

    // The way a reader takes to the mask: listing has each access and names the pool's address, and read_bytes reads it there.
    private static async Task AssertWholeWhereItIsLoadedFromAsync(ToolBench bench, string entry, string mask)
    {
        var listing = Assert.IsType<Page<ListingRow>>(await CodeTools.Listing(bench.Sessions, bench.ProgramId, entry, ct: Ct));
        string TextAt(int offset) => Assert.Single(listing.Items, row => row.Address == VolatileMaskImage.Inside(entry, offset)).Text;

        Assert.Equal("mov.b @(0x4,r1),r0", TextAt(0x04));
        var load = Regex.Match(TextAt(0x08), @"^mov\.w @\((0x[0-9a-f]+),pc\),r2$");
        Assert.True(load.Success, TextAt(0x08));
        Assert.Equal("and r2,r0", TextAt(0x0A));
        Assert.Equal("mov.b r0,@(0x4,r1)", TextAt(0x0C));

        var pool = await NavigationTools.ReadBytes(bench.Sessions, bench.Options, bench.ProgramId, load.Groups[1].Value, 2, ct: Ct);
        Assert.Equal(mask, ToolReply.Field(pool, "hex"));
    }
}

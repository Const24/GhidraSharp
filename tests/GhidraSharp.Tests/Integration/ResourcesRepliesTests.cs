using System.Globalization;
using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Tools;
using static Const24.GhidraSharp.Tests.ToolReply;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary><c>ListResources</c> and the <c>resources</c> tool on a real engine, over images written here.</summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class ResourcesRepliesTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // Read from program memory through the header the loader mapped: each string with the id it is loaded by
    // and where its count sits, and the version's fields, all as the image holds them.
    [Fact]
    public async Task A_PE_images_string_table_and_version_resource_come_back_as_written()
    {
        await using var bench = await ToolBench.OpenAsync(PeImage.WithResources(), writable: false, baseAddress: null, language: null);

        var found = await bench.ClientCallAsync(c => c.ListResourcesAsync(null, null, Ct));

        Assert.True(found.IsPortableExecutable, found.ExecutableFormat);
        Assert.Equal((PeImage.ImageBase + PeImage.ResourceRva).ToString("x8", CultureInfo.InvariantCulture), found.DirectoryAddress);
        Assert.Equal([("RT_STRING", PeImage.StringBlock), ("RT_VERSION", 1)], found.Resources.Select(r => (r.TypeName, r.Id)));
        Assert.All(found.Resources, r => Assert.Null(r.Error));

        var table = found.Resources[0];
        Assert.Equal(PeImage.English, table.Language);
        Assert.Equal([.. PeImage.Strings.Keys], table.Strings.Select(s => s.Id));
        Assert.Equal([.. PeImage.Strings.Values], table.Strings.Select(s => s.Text));
        // String 97 sits in slot 1, after slot 0's empty count of 2 bytes.
        Assert.Equal(Hex(Address(table.Address!) + 2), table.Strings[0].Address);
        var data = await bench.ClientCallAsync(c => c.ReadBytesAsync(table.Address!, (int)table.Size, Ct));
        Assert.Equal(PeImage.StringTable(PeImage.StringBlock, PeImage.Strings), data);

        var version = found.Resources[1].Version;
        Assert.NotNull(version?.Fixed);
        Assert.Equal(("1.2.3.4", "5.6.7.8", 0x3Fu), (version.Fixed.FileVersion, version.Fixed.ProductVersion, version.Fixed.FileFlagsMask));
        Assert.Equal(["CompanyName=Example Works", "FileDescription=Sample tool"], version.Strings.Select(s => $"{s.Key}={s.Value}"));
        Assert.Equal(["040904B0"], version.Translations);
    }

    // Sent as given, a string's id would be read as a block's: string 111 is in block 7, and block 111 is not there.
    [Fact]
    public async Task The_resources_tool_finds_a_string_by_the_id_a_program_loads_it_by()
    {
        await using var bench = await ToolBench.OpenAsync(PeImage.WithResources(), writable: false, baseAddress: null, language: null);

        var page = await NavigationTools.Resources(bench.Sessions, bench.ProgramId, "STRINGTABLE", "111", ct: Ct);

        var row = Assert.Single(Rows(page));
        Assert.Equal((111, PeImage.StringBlock, "Done"), ((int)Field(row, "id")!, (int)Field(row, "block")!, (string)Field(row, "text")!));
    }

    // An empty list alone reads as "this image has no resources", which a format without them cannot say.
    [Fact]
    public async Task A_program_that_is_not_a_PE_image_names_its_format_in_absence()
    {
        await using var bench = await ToolBench.OpenAsync(X86Image.FiveFunctions(), writable: false);

        var page = await NavigationTools.Resources(bench.Sessions, bench.ProgramId, ct: Ct);

        Assert.Empty(Rows(page));
        var absence = Field(page, nameof(Page<>.Absence))!;
        Assert.Equal(false, Field(absence, "portable_executable"));
        Assert.Equal("Raw Binary", Field(absence, "executable_format"));
    }

    private static List<object> Rows(object page) => [.. (IEnumerable<object>)Field(page, nameof(Page<>.Items))!];

    private static ulong Address(string hex) => ulong.Parse(hex, NumberStyles.HexNumber, CultureInfo.InvariantCulture);

    private static string Hex(ulong address) => address.ToString("x8", CultureInfo.InvariantCulture);
}

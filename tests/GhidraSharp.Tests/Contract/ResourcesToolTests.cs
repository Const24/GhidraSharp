using Const24.GhidraSharp.Mcp.Payload;
using Const24.GhidraSharp.Mcp.Tools;
using Const24.GhidraSharp.Protocol;
using Grpc.Core;
using ProtoSvc = Const24.GhidraSharp.Protocol.GhidraSharpService;

namespace Const24.GhidraSharp.Tests.Contract;

/// <summary><c>resources</c>: the rows it makes of a directory, and what it says when there is none.</summary>
public sealed class ResourcesToolTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // A string is looked up by the id a program loads it by, so each is a row of its own with that id; the
    // block, which is all the directory files it under, comes along.
    [Fact]
    public async Task A_string_table_gives_a_row_per_string_and_a_version_resource_its_fields()
    {
        await using var server = await FakeServer.StartAsync<HappyFake>();

        var rows = Rows(await NavigationTools.ResourcesOf(server.Client, null, null, 0, 100, Ct));

        Assert.Equal(3, rows.Count);
        Assert.Equal((97, 7, "Ready", "00405104"),
            ((int)Field(rows[0], "id")!, (int)Field(rows[0], "block")!, (string)Field(rows[0], "text")!, (string)Field(rows[0], "address")!));
        var version = Field(rows[1], "version")!;
        Assert.Equal("1.2.3.4", Field(Field(version, "fixed")!, "file_version"));
        Assert.Equal("Sample tool", Field(Assert.Single((IEnumerable<object>)Field(version, "strings")!), "value"));
        Assert.Equal(("CONFIG", "DEFAULTS", "its data entry is not in program memory"),
            ((string)Field(rows[2], "type")!, (string)Field(rows[2], "name")!, (string)Field(rows[2], "error")!));
        Assert.Null(Field(rows[2], "id"));
    }

    // Sent as it was given, string 97 would be read as block 97, which holds strings 1536 to 1551.
    [Theory]
    [InlineData("STRINGTABLE", "97")]
    [InlineData("rt_string", "0x61")]
    [InlineData("6", "97")]
    public async Task A_string_id_asks_for_its_block_and_keeps_that_string_alone(string type, string id)
    {
        var fake = new HappyFake();
        await using var server = await FakeServer.StartAsync(fake);

        var rows = Rows(await NavigationTools.ResourcesOf(server.Client, type, id, 0, 100, Ct));

        Assert.Equal("7", fake.ResourcesAsked?.Id);
        Assert.Equal(97, Field(Assert.Single(rows), "id"));
    }

    // Empty alone reads as "this image has no resources", which a format that has none cannot say.
    [Fact]
    public async Task A_program_that_is_not_a_PE_image_says_its_format_in_absence()
    {
        await using var server = await FakeServer.StartAsync<NotPeFake>();

        var page = await NavigationTools.ResourcesOf(server.Client, null, null, 0, 100, Ct);

        Assert.Empty(Rows(page));
        var absence = Field(page, nameof(Page<>.Absence))!;
        Assert.Equal(NotPeFake.Format, Field(absence, "executable_format"));
        Assert.Equal(false, Field(absence, "portable_executable"));
        Assert.Null(Field(absence, "directory_address"));
    }

    private static object? Field(object reply, string name) => ToolReply.Field(reply, name);

    private static List<object> Rows(object page) => [.. (IEnumerable<object>)Field(page, nameof(Page<>.Items))!];
}

/// <summary>A program in a format with no resource directory.</summary>
internal sealed class NotPeFake : ProtoSvc.GhidraSharpServiceBase
{
    public const string Format = "Executable and Linking Format (ELF)";

    public override Task<ListResourcesReply> ListResources(ListResourcesRequest request, ServerCallContext context) =>
        Task.FromResult(new ListResourcesReply { Success = true, ExecutableFormat = Format, PortableExecutable = false });
}

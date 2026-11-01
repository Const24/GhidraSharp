using Const24.GhidraSharp.Mcp.Tools;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// The shape a Mach-O loader leaves for an imported datum in a namespace, built here by script on a raw image:
/// the import is <c>Foo::x</c>, code reads a local symbol <c>x</c> in a local <c>Foo</c>, and nothing refers to the import.
/// </summary>
[Trait("Category", "Integration")]
public sealed class DataImportReferencesTests
{
    private const string Shape = """
        import ghidra.app.script.GhidraScript;
        import ghidra.program.model.address.Address;
        import ghidra.program.model.listing.Library;
        import ghidra.program.model.symbol.*;
        public class BuildShape extends GhidraScript {
            @Override public void run() throws Exception {
                SymbolTable symbols = currentProgram.getSymbolTable();
                ExternalManager external = currentProgram.getExternalManager();
                Library library = external.addExternalLibraryName("libshape", SourceType.IMPORTED);
                external.addExtLocation(symbols.createNameSpace(library, "Foo", SourceType.IMPORTED), "x", null, SourceType.IMPORTED, true);
                Address slot = toAddr(0x1100);
                symbols.createLabel(slot, "x", symbols.createNameSpace(null, "Foo", SourceType.IMPORTED), SourceType.IMPORTED);
                currentProgram.getReferenceManager().addMemoryReference(toAddr(0x1000), slot, RefType.READ, SourceType.IMPORTED, 0);
            }
        }
        """;

    [Fact]
    public async Task Anchors_given_the_name_imports_hands_out_finds_who_reads_a_namespaced_datum()
    {
        var argFile = RepoLayout.ArgFile;
        var ghidra = Environment.GetEnvironmentVariable("GHIDRA_INSTALL_DIR");
        Prerequisite.Require(
            !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("JAVA_HOME")) && !string.IsNullOrEmpty(ghidra) && argFile is not null && File.Exists(argFile),
            "set GHIDRA_INSTALL_DIR + JAVA_HOME and run `server/gradlew writeServerArgs`");
        var ct = TestContext.Current.CancellationToken;
        var root = Directory.CreateTempSubdirectory("ghs_data_import_").FullName;
        var image = Path.Combine(root, "image.bin");
        await File.WriteAllBytesAsync(image, new byte[0x200], ct);
        Directory.CreateDirectory(Path.Combine(root, "project"));

        await using var server = await GhidraServer.StartAsync(new GhidraServerOptions { ArgFile = argFile, GhidraInstallDir = ghidra }, ct);
        await server.Client.CreateProjectAsync(
            image, Path.Combine(root, "project"), "shape", languageId: "SuperH:BE:32:SH-2", analyze: false, baseAddress: "0x1000", ct: ct);

        var script = Path.Combine(root, "BuildShape.java");
        await File.WriteAllTextAsync(script, Shape, ct);
        await server.Client.RunScriptAsync(script, ct: ct);

        var import = Assert.Single(await server.Client.ListImportsAsync(null, ct));
        Assert.Equal("Foo::x", import.Name);
        Assert.False(import.IsFunction);

        var reply = await GraphTools.AnchorsOf(server.Client, ["Foo::x"], 0, ct);

        var rows = (System.Collections.IEnumerable)ToolReply.Field(reply, "matches")!;
        var row = Assert.Single(rows.Cast<object>());
        Assert.Equal("00001000", ToolReply.Field(row, "call_site"));
        Assert.Equal("00001100", ToolReply.Field(row, "symbol_address"));
    }
}

using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using ModelContextProtocol;

namespace Const24.GhidraSharp.Tests.Unit;

/// <summary>What open_program says of an input that is no binary, which it decides before any JVM starts.</summary>
public sealed class OpenInputTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_folder_a_missing_file_and_a_word_are_each_refused_for_what_they_are()
    {
        // All three read "neither an existing file nor a sha256", and a caller who passed a folder went to check its spelling.
        var root = Directory.CreateTempSubdirectory("ghs_open_input_").FullName;
        using var journal = new MarkupJournal(Path.Combine(root, "journal"));
        await using var sessions = Integration.ToolBench.NewSessions(
            new GhidraServerOptions(), new PersistStore(Path.Combine(root, "store")), journal, maxOpen: 1, resolver: new DirectoryProgramResolver(root));
        var missing = Path.Combine(root, "image.bin");

        var folder = await Assert.ThrowsAsync<McpException>(() => sessions.OpenAsync(root, writable: false, ct: Ct));
        var noFile = await Assert.ThrowsAsync<McpException>(() => sessions.OpenAsync(missing, writable: false, ct: Ct));
        var word = await Assert.ThrowsAsync<McpException>(() => sessions.OpenAsync("image", writable: false, ct: Ct));

        Assert.Equal($"'{root}' is a folder; pass the binary inside it", folder.Message);
        Assert.StartsWith($"no file at '{missing}'", noFile.Message, StringComparison.Ordinal);
        Assert.Contains("64-character sha256", word.Message, StringComparison.Ordinal);
    }
}

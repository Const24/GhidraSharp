using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// What the journal tests share: an SH-2 raw image, and ways to hold the engine or the journal. The unit
/// tests pin the journal's format; these pin that each line says what actually happened, which only the
/// engine can answer.
/// </summary>
internal static class JournalBench
{
    internal const string Sh2 = "SuperH:BE:32:SH-2";
    internal const string Base = "0x1000";

    // At 0x1000: code that flows to a return. Past it the zeros stay undefined, because nothing reaches
    // them, which is what a type applied there has to find.
    internal const int CodeEnd = 0x14;

    internal static string WriteRawImage(string dir)
    {
        var bytes = new byte[0x400];
        for (var i = 0; i < 0x10; i += 2)
        {
            bytes[i + 1] = 0x09;   // nop
        }
        bytes[0x11] = 0x0B;        // rts
        bytes[0x13] = 0x09;        // nop, in its delay slot
        Assert.Equal(0, bytes[CodeEnd]);
        var path = Path.Combine(dir, "image.bin");
        File.WriteAllBytes(path, bytes);
        return path;
    }

    internal static SessionManager Sessions(string root, string storeName, GhidraServerOptions options, MarkupJournal journal) =>
        new(2, options, new PersistStore(Path.Combine(root, storeName)), new DirectoryProgramResolver(Path.GetTempPath()), journal);

    internal static object? Field(object value, string name) =>
        value.GetType().GetProperty(name)?.GetValue(value);

    internal static async Task WaitForLineAsync(MarkupJournal journal, string sha, string kind, CancellationToken ct)
    {
        while (!(await journal.ReadAsync(sha, ct)).Any(l => l.Kind == kind))
        {
            await Task.Delay(10, ct);
        }
    }

    // Shares nothing, as no reader does, so an append waits until this is disposed.
    internal static FileStream HoldJournalShut(MarkupJournal journal, string sha) =>
        new(journal.PathFor(sha), FileMode.Open, FileAccess.ReadWrite, FileShare.None);

    internal static async Task WaitForFileAsync(string path, CancellationToken ct)
    {
        while (!File.Exists(path))
        {
            await Task.Delay(10, ct);
        }
    }

    // Runs a script straight through the client, past the tools and so past any queue of theirs, and
    // comes back once it has the engine. The returned task ends when it lets go.
    internal static async Task<Task> HoldTheEngineAsync(ProgramSession session, string root, CancellationToken ct, int holdMilliseconds = 1000)
    {
        var name = $"Hold{Guid.NewGuid():N}";
        var folder = Directory.CreateDirectory(Path.Combine(root, name)).FullName;
        var held = Path.Combine(folder, "held").Replace('\\', '/');
        var script = Path.Combine(folder, name + ".java");
        await File.WriteAllTextAsync(
            script,
            "import ghidra.app.script.GhidraScript;\n" +
            $"public class {name} extends GhidraScript {{\n" +
            $"    @Override public void run() throws Exception {{ new java.io.File(\"{held}\").createNewFile(); Thread.sleep({holdMilliseconds}); }}\n" +
            "}\n",
            ct);
        var holding = session.Client.RunScriptAsync(script, ct: ct);
        await WaitForFileAsync(held, ct);
        return holding;
    }
}

using System.Globalization;
using Const24.GhidraSharp.Mcp.Markup;
using Const24.GhidraSharp.Mcp.Session;
using Const24.GhidraSharp.Mcp.Tools;

namespace Const24.GhidraSharp.Tests.Integration;

/// <summary>
/// A server killed while its JVM wrote a save leaves the new database file at full length with no header, which Ghidra
/// writes last, and Ghidra opens the highest version in the folder: the next open drops that file and opens the save
/// before it (D-B1-7). The file is made here as the measured kills left it.
/// </summary>
[Trait("Category", "Integration")]
[Collection("Ghidra servers")]
public sealed class KilledSaveTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed class Bench : IAsyncDisposable
    {
        private readonly string _work = Directory.CreateTempSubdirectory("ghs_killed_save_").FullName;
        private readonly GhidraServerOptions _options = ToolBench.RealEngine();
        private readonly PersistStore _store;
        private readonly MarkupJournal _journal;
        private readonly string _image;
        private SessionManager _sessions;

        public Bench()
        {
            _store = new PersistStore(Path.Combine(_work, "store"));
            _image = Path.Combine(_work, "image.bin");
            File.WriteAllBytes(_image, X86Image.FiveFunctions());
            _journal = new MarkupJournal(Path.Combine(_work, "journal"));
            _sessions = NewSessions();
        }

        private SessionManager NewSessions() => new(3, _options, _store, new DirectoryProgramResolver(Path.GetTempPath()), _journal);

        public async Task<string> OpenWritableAsync() =>
            (string)ToolReply.Field(
                await ProgramTools.OpenProgram(_sessions, _journal, _image, writable: true, X86Image.Language, X86Image.Base, ct: Ct),
                "program_id")!;

        public async Task RenameAndSaveAsync(string id, string address, string name)
        {
            await AnnotationTools.Rename(_sessions, _journal, id, "0x" + address, name, Ct);
            Assert.Equal("saved", await AnnotationTools.SaveProgram(_sessions, _journal, id, Ct));
        }

        public async Task<IReadOnlyList<string>> NamesAsync(string id)
        {
            using var lease = await _sessions.LeaseAsync(id, Ct);
            return [.. (await lease.Session.Client.ListFunctionsAsync(false, Ct)).Select(f => f.Name)];
        }

        public async Task RestartAsync()
        {
            await _sessions.DisposeAsync();
            _sessions = NewSessions();
        }

        // The next version beside the last save's file, as long as that one, with zeros where its header goes.
        public string LeaveASaveKilledWhileItWrote()
        {
            var rep = Path.Combine(_store.DirectoryFor(PersistStore.Sha256OfFile(_image)), "prog.rep");
            var (last, version) = Directory.EnumerateFiles(rep, "db.*.gbf", SearchOption.AllDirectories)
                .Select(file => (File: file, Version: int.Parse(Path.GetFileName(file).Split('.')[1], CultureInfo.InvariantCulture)))
                .MaxBy(v => v.Version);
            var bytes = File.ReadAllBytes(last);
            Array.Clear(bytes, 0, 32);
            var killed = Path.Combine(Path.GetDirectoryName(last)!, $"db.{version + 1}.gbf");
            File.WriteAllBytes(killed, bytes);
            return killed;
        }

        public async ValueTask DisposeAsync()
        {
            await _sessions.DisposeAsync();
            _journal.Dispose();
            try
            {
                Directory.Delete(_work, recursive: true);
            }
            catch (IOException)
            {
                // A JVM on its way out can hold a lock file for a moment, and a temp folder can wait.
            }
        }
    }

    [Fact]
    public async Task A_program_whose_save_was_killed_opens_as_the_save_before_it_and_saves_again()
    {
        await using var bench = new Bench();
        var id = await bench.OpenWritableAsync();
        await bench.RenameAndSaveAsync(id, X86Image.ReturnsOne, "saved_before_the_kill");
        await bench.RestartAsync();
        var killed = bench.LeaveASaveKilledWhileItWrote();

        var again = await bench.OpenWritableAsync();

        Assert.Contains("saved_before_the_kill", await bench.NamesAsync(again));
        Assert.False(File.Exists(killed));
        await bench.RenameAndSaveAsync(again, X86Image.ReturnsTwo, "saved_after_it");
        await bench.RestartAsync();
        var names = await bench.NamesAsync(await bench.OpenWritableAsync());
        Assert.Contains("saved_before_the_kill", names);
        Assert.Contains("saved_after_it", names);
    }
}

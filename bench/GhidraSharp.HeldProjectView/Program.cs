using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Text;
using Const24.GhidraSharp;

// One JVM holds a project writable and saves in a loop while a second lists the project's programs: the measurement
// behind B33 in docs/bridge/decisions.md. How to run it, and against which server, is in ../README.md.
// Env: GHIDRASHARP_ARGFILE (the holder's java @argfile; defaults to server/build/ghidrasharp-java.args).

var saves = 200;
var idleLists = 100;
string? viewerArgs = null;
string? outPath = null;
for (var i = 0; i < args.Length; i += 2)
{
    var value = i + 1 < args.Length ? args[i + 1] : null;
    switch (args[i])
    {
        case "--saves" when int.TryParse(value, CultureInfo.InvariantCulture, out var n) && n > 0:
            saves = n;
            break;
        case "--idle-lists" when int.TryParse(value, CultureInfo.InvariantCulture, out var n) && n >= 0:
            idleLists = n;
            break;
        case "--viewer-args" when value is not null:
            viewerArgs = value;
            break;
        case "--out" when value is not null:
            outPath = value;
            break;
        default:
            Console.Error.WriteLine("usage: GhidraSharp.HeldProjectView [--saves N] [--idle-lists N] [--viewer-args <argfile>] [--out <file>]");
            return 2;
    }
}

var holderArgs = Environment.GetEnvironmentVariable("GHIDRASHARP_ARGFILE") ?? "server/build/ghidrasharp-java.args";
viewerArgs ??= holderArgs;
var report = new StringBuilder();
void Say(string line)
{
    Console.WriteLine(line);
    report.AppendLine(line);
    if (outPath is not null)
    {
        File.WriteAllText(outPath, report.ToString());
    }
}

var root = Directory.CreateTempSubdirectory("ghs_held_view_").FullName;
var image = Path.Combine(root, "image.bin");
await File.WriteAllBytesAsync(image, FiveFunctions());
var projectDir = Path.Combine(root, "project");
Directory.CreateDirectory(projectDir);
var gpr = Path.Combine(projectDir, "prog.gpr");
Say($"root {root}; saves {saves}; idle lists {idleLists}; viewer {Path.GetFullPath(viewerArgs)}; {DateTime.UtcNow:O}");

await using var holder = await GhidraServer.StartAsync(new GhidraServerOptions { ArgFile = holderArgs });
await holder.Client.CreateProjectAsync(image, projectDir, "prog", "x86:LE:32:default", baseAddress: "0x401000");
await holder.Client.SaveProgramAsync();
await using var viewer = await GhidraServer.StartAsync(new GhidraServerOptions { ArgFile = viewerArgs });
Say($"holder jvm {holder.ProcessId}, viewer jvm {viewer.ProcessId}");
Say($"versioned folder before any list: {Directory.Exists(Path.Combine(projectDir, "prog.rep", "versioned"))}");

// A: the holder holds the project and does nothing, so only the lists can change a file.
var before = Listing(projectDir);
var idleFailures = new List<string>();
var idleShort = 0;
var idle = Stopwatch.StartNew();
for (var i = 0; i < idleLists; i++)
{
    try
    {
        var programs = await viewer.Client.ListProjectProgramsAsync(gpr);
        if (programs.Count != 1 || string.IsNullOrEmpty(programs[0].Sha256))
        {
            idleShort++;
        }
    }
    catch (GhidraException e)
    {
        idleFailures.Add(e.Message);
    }
}
idle.Stop();
Say($"A idle: {idleLists} lists in {idle.ElapsedMilliseconds} ms, failures {idleFailures.Count}, lists without the program or its hash {idleShort}");
Say("A diff: " + Diff(before, Listing(projectDir)));
foreach (var failure in idleFailures.Distinct())
{
    Say("A list failure: " + failure);
}

var thirdVersions = new ConcurrentQueue<string>();

// C first, as the control: the holder saves with no lister.
Say("C control (holder alone): " + await SaveLoopAsync("control", listsSoFar: null));

// B: the holder saves while the viewer lists over and over.
var beforeB = Listing(projectDir);
using var stop = new CancellationTokenSource();
var listed = 0;
var listFailures = new ConcurrentQueue<string>();
var shortLists = new ConcurrentQueue<string>();
var listTime = new Stopwatch();
var lister = Task.Run(async () =>
{
    listTime.Start();
    while (!stop.IsCancellationRequested)
    {
        try
        {
            var programs = await viewer.Client.ListProjectProgramsAsync(gpr);
            if (programs.Count != 1 || string.IsNullOrEmpty(programs[0].Sha256))
            {
                shortLists.Enqueue($"list {listed}: {programs.Count} programs: " + string.Join("; ", programs.Select(p => $"{p.Path}={p.Sha256}")));
            }
        }
        catch (GhidraException e)
        {
            listFailures.Enqueue(e.Message);
        }
        Interlocked.Increment(ref listed);
    }
    listTime.Stop();
});
await Task.Delay(500);
var concurrent = await SaveLoopAsync("concurrent", listsSoFar: () => Volatile.Read(ref listed));
await stop.CancelAsync();
await lister;
Say("B concurrent: " + concurrent);
Say($"B lists: {listed} in {listTime.ElapsedMilliseconds} ms, failures {listFailures.Count}, lists without the program or its hash {shortLists.Count}");
foreach (var failure in listFailures.Distinct())
{
    Say("B list failure: " + failure);
}
Say("B diff (the holder's saves included): " + Diff(beforeB, Listing(projectDir)));

// What the holder saved last is what a fresh open reads.
await holder.Client.CloseProgramAsync();
var leftAfterClose = DatabaseFiles(projectDir);
await using var reader = await GhidraServer.StartAsync(new GhidraServerOptions { ArgFile = holderArgs });
await reader.Client.OpenProgramAsync("/image.bin", projectPath: gpr);
var last = (await reader.Client.GetCommentsAsync("00401040")).Plate;
Say($"after close: buffer files {leftAfterClose}; a fresh open reads '{last}'");
foreach (var line in shortLists)
{
    Say("short list: " + line);
}
foreach (var line in thirdVersions)
{
    Say("third version: " + line);
}
return 0;

async Task<string> SaveLoopAsync(string tag, Func<int>? listsSoFar)
{
    var failures = new List<string>();
    var filesAfterSave = new SortedDictionary<int, int>();
    var durations = new List<double>();
    var listsDuringSaves = 0;
    var total = Stopwatch.StartNew();
    for (var i = 0; i < saves; i++)
    {
        await holder.Client.SetCommentAsync("00401040", CommentType.Plate, $"{tag} {i}");
        var listedBefore = listsSoFar?.Invoke() ?? 0;
        var one = Stopwatch.StartNew();
        try
        {
            await holder.Client.SaveProgramAsync();
        }
        catch (GhidraException e)
        {
            failures.Add(e.Message);
        }
        durations.Add(one.Elapsed.TotalMilliseconds);
        listsDuringSaves += (listsSoFar?.Invoke() ?? 0) - listedBefore;
        // The holder keeps the version it saved open and the one before it until its next save deletes it, so two
        // files is its own steady state, and a third is a delete something else made fail.
        var files = DatabaseFiles(projectDir);
        filesAfterSave[files] = filesAfterSave.GetValueOrDefault(files) + 1;
        if (files > 2)
        {
            thirdVersions.Enqueue($"{tag} save {i}: " + string.Join(",", DatabaseFileNames(projectDir)));
        }
    }
    total.Stop();
    durations.Sort();
    var text = string.Create(CultureInfo.InvariantCulture,
        $"{saves} saves in {total.ElapsedMilliseconds} ms, failures {failures.Count}, database files after a save (count:saves) " +
        $"{string.Join(" ", filesAfterSave.Select(kv => $"{kv.Key}:{kv.Value}"))}, save ms median {durations[durations.Count / 2]:F1} " +
        $"p95 {durations[durations.Count * 95 / 100]:F1} max {durations[^1]:F1}, lists completed during saves {listsDuringSaves}");
    foreach (var failure in failures.Distinct())
    {
        text += Environment.NewLine + $"  {tag} save failure: {failure}";
    }
    return text;
}

// The program's database keeps one db.N.gbf per version; a save writes N+1 and deletes N.
static IEnumerable<string> DatabaseFileNames(string projectDir) =>
    Directory.EnumerateFiles(Path.Combine(projectDir, "prog.rep"), "db.*.gbf", SearchOption.AllDirectories).Select(Path.GetFileName)!;

static int DatabaseFiles(string projectDir) => DatabaseFileNames(projectDir).Count();

static Dictionary<string, (long Length, DateTime Written)> Listing(string projectDir)
{
    var entries = new Dictionary<string, (long, DateTime)>(StringComparer.Ordinal);
    foreach (var path in Directory.EnumerateFileSystemEntries(projectDir, "*", SearchOption.AllDirectories))
    {
        entries[Path.GetRelativePath(projectDir, path)] = File.Exists(path)
            ? (new FileInfo(path).Length, File.GetLastWriteTimeUtc(path))
            : (-1, Directory.GetLastWriteTimeUtc(path));
    }
    return entries;
}

static string Diff(Dictionary<string, (long Length, DateTime Written)> before, Dictionary<string, (long Length, DateTime Written)> after)
{
    var added = after.Keys.Except(before.Keys).Order(StringComparer.Ordinal);
    var removed = before.Keys.Except(after.Keys).Order(StringComparer.Ordinal);
    var changed = after.Keys.Intersect(before.Keys).Where(k => after[k] != before[k]).Order(StringComparer.Ordinal);
    return $"{before.Count} entries before, {after.Count} after; added [{string.Join(", ", added)}]; " +
        $"removed [{string.Join(", ", removed)}]; changed [{string.Join(", ", changed)}]";
}

// The tests' X86Image.FiveFunctions, written out here so the bench needs nothing of the test project: an entry that calls
// four leaves, so analysis finds exactly five functions.
static byte[] FiveFunctions()
{
    var image = new byte[0x1000];
    void Put(int at, params byte[] bytes) => bytes.CopyTo(image, at);
    Put(0x00, 0xE8, 0x1B, 0, 0, 0);                  // CALL +0x20
    Put(0x05, 0xE8, 0x26, 0, 0, 0);                  // CALL +0x30
    Put(0x0A, 0xE8, 0x31, 0, 0, 0);                  // CALL +0x40
    Put(0x0F, 0xE8, 0x3C, 0, 0, 0);                  // CALL +0x50
    Put(0x14, 0xC3);                                 // RET
    Put(0x20, 0xA1, 0x00, 0x40, 0x40, 0x00, 0xC3);   // MOV EAX,[0x00404000]; RET
    Put(0x30, 0xA1, 0x44, 0x44, 0x40, 0x00, 0xC3);   // MOV EAX,[0x00404444]; RET
    Put(0x40, 0xB8, 1, 0, 0, 0, 0xC3);               // MOV EAX,1; RET
    Put(0x50, 0xB8, 2, 0, 0, 0, 0xC3);               // MOV EAX,2; RET
    return image;
}

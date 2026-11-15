# Running the server, and working a corpus

The [README](../../README.md) covers the case where your app owns one server. This covers the two it
does not: running a server yourself, and running many at once.

## Running a server yourself

Worth doing when the server should outlive one program run — reused across many client runs, driven
from something other than .NET, or run as a service.

Download `ghidrasharp-server-<version>.zip` from
[Releases](https://github.com/Const24/GhidraSharp/releases), unzip it, point `GHIDRA_INSTALL_DIR` at
your Ghidra install, and run the launcher. It runs the first `java` on `PATH`, and that has to be the JDK your
Ghidra requires: 25 for 12.2 and later, 21 or later for 12.1.x.

```powershell
# Windows
$env:GHIDRA_INSTALL_DIR = "C:\ghidra_12.2_PUBLIC"
.\ghidrasharp-server.ps1
```

```sh
# Linux / macOS
export GHIDRA_INSTALL_DIR=/opt/ghidra_12.2_PUBLIC
./ghidrasharp-server.sh
```

It listens on `127.0.0.1:50080` and runs until you stop it. There is no idle timeout. Connect with:

```csharp
await using var ghidra = GhidraClient.Connect("http://127.0.0.1:50080");
```

`GHIDRASHARP_PORT` overrides the port, and 0 takes any free one: the line the server prints names it. Building from source instead of downloading:
`cd server && ./gradlew writeServerArgs`, then `java @build/ghidrasharp-java.args`.

**The port is loopback-only and unauthenticated.** The server exposes `RunScript` — arbitrary
GhidraScript — plus file and memory access. It is a local tool for a client on the same host. Do not
expose it.

## A corpus, in parallel

One server holds one program at a time. To work through a whole corpus, run a pool of independent
servers — N JVMs, not N threads — and hand it the work. Each item runs on one server, per-item
failures are captured rather than thrown, and a crashed server is restarted so the batch finishes.

```csharp
await using var pool = await GhidraServerPool.StartAsync(size: 8, new GhidraServerOptions());

var results = await pool.ForEachAsync(imagePaths, async (ghidra, image, ct) =>
{
    await ghidra.CreateProjectAsync(image, projectDir, Path.GetFileNameWithoutExtension(image), ct: ct);
    // ... decompile / extract on this server
}, progress: new Progress<PoolProgress>(p => Console.WriteLine($"{p.Done}/{p.Total} ({p.Failed} failed)")));

foreach (var f in results.Where(r => !r.IsSuccess))
    Console.WriteLine($"FAILED {f.Item}: {f.Error?.Message}");
```

**Sizing.** Roughly 1.5–2 GB per JVM with Ghidra loaded, so about 24 on a 64 GB box. `JvmMaxHeapMb`
is a ceiling rather than a reservation (there is no `-Xms`), so small targets stay well under it;
lower it toward host-RAM ÷ N on a constrained host.

**One batch at a time per pool.** Overlapping `ForEachAsync` calls throw. A second batch's open would
swap the program under the first batch's item, and its artifacts would be written from the wrong
binary with no error anywhere.

**An environment failure ends the batch.** A failed slot *restart* is not a failed item: three
consecutive ones stop the run and say the environment is the problem, and the remaining workers stop
where they are rather than grinding through the queue and discarding a nearly complete result. The
counter resets on any success, so one transient failure does not throw away twelve hours of work.

## Decompiling a corpus to files

`BatchExtractor` is the ready-made job for the common case. Point it at a set of binaries; it writes
`<name>.c`, `<name>.symbols.tsv`, `<name>.anchors.tsv` and `<name>.failures.tsv` per input, with same-basename
inputs disambiguated so nothing is overwritten.

```csharp
await using var pool = await GhidraServerPool.StartAsync(size: 8, new GhidraServerOptions());
var summaries = await BatchExtractor.RunAsync(pool, binaryPaths, outDir: "out");
```

**Read `<name>.failures.tsv` before trusting the other three.** Its columns are `kind`, `address`, `name` and
`reason`, and a row is about one of these:

| `kind`     | what failed                                                                                                           | what it leaves                                 |
| ---------- | --------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------- |
| `function` | the decompiler refused it, or the sweep ended before it                                                               | no C for it in `<name>.c`                      |
| `symbol`   | the server refused to give the references of an anchor, a symbol or an import under the name the import list gives it | none of its call sites in `<name>.anchors.tsv` |
| `binary`   | the whole binary, with no address or name                                                                             | whatever was written before it failed          |

A file with only its header means nothing failed. No file means the run did not finish that binary, as when
`RunAsync` throws on cancellation or on a broken environment. `BinaryExtractSummary.Failures` holds the same rows, each
reason whole where the file has it on one line.

What is bridged at all: the [README](../../README.md). How the pieces fit together:
[`architecture.md`](architecture.md). Why any of it is the way it is: [`decisions.md`](decisions.md).

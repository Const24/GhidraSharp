# Running the server, and working a corpus

The [README](../../README.md) covers the case where your app owns one server. This covers the two it
does not: running a server yourself, and running many at once.

## Running a server yourself

Worth doing when the server should outlive one program run — reused across many client runs, driven
from something other than .NET, or run as a service.

The launcher is in the `ghidrasharp-server/` folder the `Const24.GhidraSharp.Server` package lays
next to your app in its build output, and in `server/build/install/ghidrasharp-server/` after
`./gradlew installDist` in a checkout; the MCP tool's own folder, beside its dll, holds the jars alone.
Point `GHIDRA_INSTALL_DIR` at your Ghidra install and run it from that
folder. It runs the first `java` on `PATH`, and that has to be the JDK your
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

`GHIDRASHARP_PORT` overrides the port, and 0 takes any free one: the line the server prints names it. A source build runs with no
distribution too: `cd server && ./gradlew writeServerArgs`, then `java @build/ghidrasharp-java.args`.

Run this way, every jar is named on java's command line. On Windows java reads that line through the machine's ANSI code page
and Windows cuts it at 32,767 characters, so the launcher and `java @file` fail with `Could not find or load main class` where
the server or the Ghidra install is under a folder that code page cannot write, and on a Ghidra path of about a hundred
characters. `GhidraServer.StartAsync` starts both ([B55](decisions.md)): from such a folder, start the server through it.

The client asks the server which wire it speaks before its first call other than `PingAsync`, and a server older than
the client is refused with `GhidraServerTooOldException`. That question waits two minutes for its answer. A server
started this way loads Ghidra under its first `Ping`, so on a machine where the load takes longer, make
`await ghidra.PingAsync(ct)` the first call: it waits as long as its token allows, and the call after it asks nothing more.

**The port is loopback-only and unauthenticated.** The server exposes `RunScript` — arbitrary
GhidraScript — plus file and memory access. It is a local tool for a client on the same host. Do not
expose it.

## Describing a headerless image

A raw image has no container to say where it runs or what its memory is, so `CreateProjectAsync` takes an `ImportPlan`
beside the base and the entry. Everything in it is applied before analysis and cannot be changed by reopening.

```csharp
var plan = new ImportPlan
{
    MemoryPlan =
    [
        new MemoryRange { Name = "code", Start = "0x2000", Size = 0x8000, Permissions = "rx" },
        new MemoryRange { Name = "io", Start = "0xffffe000", Size = 0x200, Permissions = "rw", Volatile = true },
    ],
};
await ghidra.CreateProjectAsync(image, projectDir, "image", "SuperH:BE:32:SH-2", baseAddress: "0x2000", plan: plan, ct: ct);
```

- **The base moves the image and nothing else.** Blocks and labels the language's definition places, such as a
  microcontroller's peripheral registers, stay at the processor's addresses, and one the image lies over is not made:
  `ImportReport.Warnings` names it. So do its entry points, ARM's vectors among them: analysis starts at the base, or at
  `entryPoint` where one is stated, and at the seeds, and not at the image's vector slots. A program imported by a server
  before this fix has them moved with the base, and `ProgramInfo.DisplacedBlocks` and
  `ProgramInfo.DisplacedEntryPoints` list them on every open; import such a program again.
- **Read-only code** lets the decompiler read a literal pool or a jump table as constants; a raw import's one block is
  writable, where it will not.
- **`Volatile`** marks bytes that change without the program writing them, as a peripheral register's do. Without it
  the decompiler folds two reads of a register into one, so a loop that waits for a register to change reads as one
  that never ends, and a register write from a function that never returns is dropped. `GhidraMemoryBlock.Volatile`
  says which blocks carry the mark.
- **A table of code pointers** is stated as `ImportPlan.PointerTables`, and nothing reads one the plan does not state. One
  found after the import, such as a vector table the reset code installs, is read on the open program with
  `DefinePointedFunctionsAsync(address, count)`: the same rule, a `SeedOutcome` for each pointer in the order they stand,
  and the change in memory until `SaveProgramAsync`. Under a language that keeps its instruction set in an address's low
  bit (ARM's Thumb) a pointer with the bit set leads to code decoded under that set, and `DefineFunctionAsync` takes
  such an odd address too; `InstructionSetBit` on the outcome says the function's code stands under that set, which its
  even entry does not. Where Ghidra takes code that only jumps away for a stub, it makes a function of what the stub jumps to
  as well where none stands there: `AlsoMade`, on `DefineFunctionOutcome` and on `SeedOutcome`, names each.
- **A context register value** is stated as `ImportPlan.Context`, each a `ContextValue` with the field's `Register` name
  and `Value`, and `Start` and `End` for a range or neither for everywhere the program has memory. It is set after the
  memory plan and before the first instruction is decoded, which is the one moment Ghidra takes it: a change where an
  instruction stands is refused. It is for an instruction set that a bit of the context names and no language starts
  in, as PowerPC's `vle` under a VLE language. `DecodeInstructionsAsync(address, context: ...)` reads the bytes under
  the same values and writes nothing, on the program's language or another. A name the language's context register has
  no field of fails either call, and the message lists the fields; a value past the field's width fails it naming the width.
- **A struct the program does not have** is made with `DefineStructAsync(name, fields)`, each field a
  `StructField(offset, type, name)`, or with `DefineTypesFromSourceAsync(cSource)`, which makes every type C declarations
  declare; `ApplyDataTypeAsync` then takes the name, and `Name[16]` for an array of it. A definition that cannot be made
  is no exception: `DefineStructOutcome.Refusal` says why, and nothing was written. A name that stands with another
  layout is refused as `differs` unless `replace` is set, and `checkOnly` answers what a call would do without writing.
  Data a replace grew whose new bytes were taken keeps its old length, and `ApplyDataTypeAsync` over those bytes throws,
  naming that data and changing nothing: apply its type again first to give it its new length.

## Trying edits, and keeping them or not

Each write lands as its call returns, and stays in memory until `SaveProgramAsync`. A pass holds several together: read what
they come to on the program itself, then keep them all or have the program as it was.

```csharp
await using (var pass = await ghidra.BeginPassAsync(ct))
{
    await pass.Client.DefineStructAsync("Rec", fields, replace: true, ct: ct);
    var data = await pass.Client.GetDataAtAsync("0x20a0", ct);
    if (data.Length == 16)
    {
        await pass.KeepAsync(ct);
    }
}   // not kept: the program is as it was before the pass, unsaved edits made before it among it
```

- **Through `pass.Client`.** It is a client on the same channel whose calls belong to the pass. Any other client's call, the
  client the pass was opened from among them, waits until the pass ends, so one awaited inside the pass waits for ever;
  `PingAsync` alone does not wait.
- **A pass ends when it is kept, disposed or its client goes.** The server holds it by a call that stays open, so a process
  that dies leaves none behind.
- **Not inside one:** `SaveProgramAsync`, an open, `CreateProjectAsync`, `CloseProgramAsync`, `AnalyzeAsync`,
  `RunScriptAsync` and a second `BeginPassAsync` throw a `GhidraException` that says so. End the pass first.
- **A program opened read-only, or imported with no project, takes a pass too,** which is a way to see what an edit would do
  on one. One on which a script started a transaction and never ended it takes none: `BeginPassAsync` throws and says so.
- **Dispose the pass before the server.** A started server's dispose asks for a close, which waits for an open pass, and ends
  the process after ten seconds.

`PreviewDataTypeAsync` says what one `ApplyDataTypeAsync` would take with nothing written: `Taken` has a row for each item,
with its length and the types it is made of by value, and where data cut short holds the type back, the
`DataHeldShortException` it throws carries that data in `Held`.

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
consecutive ones stop the run with an `InvalidOperationException` that says the environment is the
problem and how many items had completed, and the remaining workers stop where they are rather than
grinding through the queue and discarding a nearly complete result. The counter resets on any successful restart,
so one transient failure does not throw away twelve hours of work.

## Decompiling a corpus to files

`BatchExtractor` is the ready-made job for the common case. Point it at a set of binaries; it writes each
binary's files under one stem, the SHA-256 of its bytes, and `index.tsv`, which says which path each stem is.

```csharp
await using var pool = await GhidraServerPool.StartAsync(size: 8, new GhidraServerOptions());
var summaries = await BatchExtractor.RunAsync(
    pool,
    binaryPaths,
    outDir: "out",
    new BatchExtractorOptions { Functions = true, Listing = true, Strings = true, CacheDirectory = "analyses" });
```

| file                   | option, and its default | what it holds                                                                 |
| ---------------------- | ----------------------- | ----------------------------------------------------------------------------- |
| `<stem>.c`             | `Decompile`, on         | the C of every function the decompiler gave                                   |
| `<stem>.symbols.tsv`   | `Symbols`, on           | `address`, `name`, `type`, `source` of every symbol                           |
| `<stem>.anchors.tsv`   | `Anchors`, on           | each reference to an API whose name marks a data path, and the function in it |
| `<stem>.functions.tsv` | `Functions`, off        | every function's entry, name, size and fingerprint                            |
| `<stem>.listing.tsv`   | `Listing`, off          | every instruction of every function, with what the fingerprint masks          |
| `<stem>.strings.tsv`   | `Strings`, off          | every defined string, with its charset, length and references                 |
| `<stem>.failures.tsv`  | always                  | a row for each item that failed                                               |
| `index.tsv`            | always                  | a row for each input path: its stem, and how its binary went                  |

**`index.tsv` joins a stem to a path.** Its columns are `sha256`, `path`, `size`, `language`, `analysis` (`analyzed`
or `cached`) and `outcome` (`ok`, or `failed:` and the reason). The same bytes under two paths are analyzed once and
have a row each. A path that could not be read has a row with no `sha256` and no files. Rows a former run wrote for
other paths stay, so one folder can be filled over several runs. The index is written when the run ends, and when it
throws: a canceled run leaves the rows of the binaries it finished, and a cancel that comes once every binary is done
does not stop the run. A path given twice, in one run or in two, has one row, the later. Two spellings of a path that
differ in case alone are one path where its folder folds case, as NTFS and APFS do by default, and two files with a row
each where it does not, as on ext4 or in a folder Windows marked case-sensitive. A row is the path's and not the
file's: one file reached by two paths, as through a junction or a link, has a row for each, and a run under one path
leaves the other's row as it was.

**A binary that changes during the run fails.** Its bytes are hashed when the run begins and again once a server has
analyzed it; if the two differ, what was analyzed is not what the stem names, so nothing is cached for it, nothing is
written but its row of kind `binary` in `<stem>.failures.tsv`, under the stem of the bytes it was given as, and its
`outcome` says so. Run it again.

**One output folder takes one run at a time.** A run holds `.batch.lock` there open until it ends, and a second run
into the folder throws `IOException` before it reads a binary: two runs at once would each write `index.tsv` over the
other's rows. Give each a folder of its own. The file stays after the run, and is let go of when its process dies.

**Give one output folder one set of options.** A run writes the files its options ask for and leaves the others alone,
so after a run with fewer options a stem's older files are still there, and nothing says which run wrote which. With a
cache an analyst saves into, the two can show different names for the same function.

**`CacheDirectory` keeps each analysis,** and a later run over the same bytes opens it instead of analyzing again.
A relative path is taken against the current directory once, when the run starts, as a relative `outDir` is. The
folder is an `AnalysisStore`, the format of the MCP server's store (`--store-dir`): pointed at that store, a batch
reads the programs saved there, with their markup, and the MCP server opens what a batch imported. The batch writes
nothing in the server's journal, and the server's `prior_markup` reads an import or a damaged project set aside by a
batch from the store. A project another process has open is not waited for: the binary is analyzed again, and
`BinaryExtractSummary.CacheNote` says so. Left `null`, nothing is kept.

**`<stem>.functions.tsv` is the MCP server's `function_fingerprints` file:** `entry`, `name`, `size`,
`instruction_count`, `code_hash`, `instruction_bytes_hash`, `masked_operands`, `callee_count` and `named_callees`. Equal
`code_hash` values are the same instruction text once what moves with the code is masked. Where a masked operand points
is not compared, so two functions reading different globals or branching differently can hash equal. Unequal values do
not mean different functions: a compiler can fold an address into an immediate, and a relative value printed as a plain
number is not masked. `instruction_bytes_hash` is `b1:` and the first 16 hex digits of the SHA-256 of the instructions'
bytes, one after another in address order, with nothing masked: equal means the same instruction bytes, and bytes of the
body that are no instruction are not in it. `CodeFingerprint.Of` gives both for a function and its instructions, and for
the `FlowBody` that `GetFlowBodyAsync` follows from an address no function holds, which writes nothing.

**`<stem>.listing.tsv`** has what the hash was made of: `function`, `address`, `bytes`, `mnemonic`, `operands`,
`masked`, `operand_kinds` and `operand_texts`. A function's `code_hash` is `v2:` and the first 16 hex digits of the
SHA-256 of its `masked` rows joined by a line feed. `operand_kinds` has a word for each operand: `plain`, or `address`,
`pc_relative` and `target` joined by `+`. An operand has `address`, `pc_relative` or both exactly where `masked`
changes its text: `pc_relative` where it names the program counter beside a number, `address` where it prints an
address or names no program counter, and both where it prints an address beside the program counter. The words name
the operands the hash masked, and not how much of each: the mask can keep part of one, as in `qword ptr [ADDR]` and
`@(ADDR,pc)`, so masking each named operand whole groups functions more coarsely than `code_hash`, and only the
`masked` column gives the hash back. The return `pop {pc}` only names the register, and is `plain`. `target` says
analysis recorded a jump or a call from the operand, and masks nothing: a register a call goes through can have it and
keeps its text. `operand_texts` is each operand's text as a JSON array, in the order of the words; read it with a JSON
parser, since an operand's text can hold commas, as `sp!,{r4,lr}` does.

**`<stem>.strings.tsv`** has `address`, `charset`, `length`, `text` and `xrefs`. In `text` a backslash is `\\`, a
tab `\t`, a line feed `\n`, a carriage return `\r`, another control character `\xNN`, and the line separators
U+2028 and U+2029 are `\u2028` and `\u2029`. The text is Ghidra's value of the string, where an unpaired surrogate is
U+FFFD, so the file is valid UTF-8; `length` counts the bytes in memory, whatever the text lost.

**Read `<stem>.failures.tsv` before trusting the others.** Its columns are `kind`, `address`, `name` and
`reason`, and a row is about one of these:

| `kind`     | what failed                                                              | what it leaves                                 |
| ---------- | ------------------------------------------------------------------------ | ---------------------------------------------- |
| `function` | the decompiler refused it, or the sweep ended before it                  | no C for it in `<stem>.c`                      |
| `symbol`   | the server refused to give the references of an anchor, symbol or import | none of its call sites in `<stem>.anchors.tsv` |
| `listing`  | the server refused to give the function's instructions                   | no hash for it, and none of its listing rows   |
| `binary`   | the whole binary, with no address or name                                | whatever was written before it failed          |

- `symbol`: a row for an import names it as the import list does.

A file with only its header means nothing failed. No file means the run did not finish that binary, as when
`RunAsync` throws on cancellation or on a broken environment. `BinaryExtractSummary.Failures` holds the same rows, each
reason whole where the file has it on one line.

What is bridged at all: the [README](../../README.md). How the pieces fit together:
[`architecture.md`](architecture.md). Why any of it is the way it is: [`decisions.md`](decisions.md).

# GhidraSharp

**Ghidra's reverse-engineering engine as a typed .NET library — and as an MCP server for your agent.**

[![Const24.GhidraSharp](https://img.shields.io/nuget/v/Const24.GhidraSharp?label=Const24.GhidraSharp)](https://www.nuget.org/packages/Const24.GhidraSharp)
[![.NET 10+](https://img.shields.io/badge/.NET-10%2B-512BD4)](https://dotnet.microsoft.com/download)
[![Ghidra 12.1+](https://img.shields.io/badge/Ghidra-12.1%2B-D22128)](https://github.com/NationalSecurityAgency/ghidra)\
[![Const24.GhidraSharp.Mcp](https://img.shields.io/nuget/v/Const24.GhidraSharp.Mcp?label=Const24.GhidraSharp.Mcp)](https://www.nuget.org/packages/Const24.GhidraSharp.Mcp)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/Const24/GhidraSharp/blob/main/LICENSE)

Import a binary, let [Ghidra](https://github.com/NationalSecurityAgency/ghidra) analyze it, then decompile,
walk cross-references and write your findings back — from C#, with no Python in the chain.

- **Typed all the way.** Structured results are hand-written, documented .NET records, never generated
  wire types, and their XML docs explain the Ghidra concepts they carry to someone who has never opened
  Ghidra.
- **Any processor Ghidra knows.** Pass a language id — x86, ARM, MIPS, PowerPC, SuperH and the rest — and
  the same code drives it.
- **Built for agents too.** A stdio MCP server with 53 tools, 54 with scripts allowed: several programs
  open at once, analysis cached by content hash, every rename and comment a typed tool makes journaled,
  and `replay_markup` puts them back after a cache wipe.
- **Checked against [pyghidra][pyghidra].** The same Ghidra, the same calls, compared byte for byte over eight
  capabilities and six instruction sets; one command reproduces it.
- **The server comes in a package.** `Const24.GhidraSharp.Server` copies it into your build output, and
  `StartAsync` finds it, runs it and stops it. You bring a JDK and a Ghidra install.

```text
  ┌─────────────────────┐   gRPC (protobuf)  ┌─────────────────────────────┐
  │ Const24.GhidraSharp │   ──────────────>  │ GhidraSharpServer (Java)    │
  │ C# client (net10)   │   <──────────────  │ Ghidra-as-library, headless │
  └─────────────────────┘                    └─────────────────────────────┘
```

**Why it exists.** Ghidra has no first-party C# binding. The community route is the Python
[ghidra_bridge](https://github.com/justfoxing/ghidra_bridge), and Ghidra's own cross-language protocol,
TraceRmi, is scoped to debugging rather than static analysis. GhidraSharp fills that gap with a small typed
surface over the core reverse-engineering operations.

## Requirements

- **.NET 10 or later.** The client and the MCP tool target `net10.0`.
- **JDK 25 for Ghidra 12.2 and later, JDK 21 or later for Ghidra 12.1.x**, 64-bit, to run the server.
  `StartAsync` runs `GhidraServerOptions.JavaExe`, else `JAVA_HOME`'s java, else the first on `PATH`, and
  `GhidraServer.LocateJava` says which, with its version and architecture, without running it.
- **Ghidra 12.1 or later**, with `GHIDRA_INSTALL_DIR` pointing at it.

The JDK and Ghidra are not shipped with the packages: take the JDK from
[Eclipse Temurin](https://adoptium.net/temurin/releases/), for one, and Ghidra from
[its releases](https://github.com/NationalSecurityAgency/ghidra/releases).

## Install

Client and server, with the server bundled into your app's output so `dotnet publish` carries it and
`StartAsync` finds it:

```sh
dotnet add package Const24.GhidraSharp.Server
```

Client only, if you connect to a server you run yourself:

```sh
dotnet add package Const24.GhidraSharp
```

## Quickstart

From a raw binary image to its decompiled functions. No server to start.

```csharp
using Const24.GhidraSharp;

// StartAsync finds the bundled server, runs it, and stops it on dispose.
await using var server = await GhidraServer.StartAsync();
var ghidra = server.Client;

// Import, analyze and save into a project under an existing folder. A headerless image says nothing about
// itself, so the call names its processor (a Renesas SH-2A here), where it sits and where its code starts.
await ghidra.CreateProjectAsync(@"C:\images\target.bin", @"C:\work", "target",
    languageId: "SuperH:BE:32:SH-2A", baseAddress: "0x0", entryPoint: "0x400");

var functions = await ghidra.ListFunctionsAsync();
foreach (var fn in functions)
    Console.WriteLine($"  {fn.EntryPoint}  {fn.Name}");

var dec = await ghidra.DecompileAtAsync(functions[0].EntryPoint);
Console.WriteLine(dec.CCode);
```

`languageId` is the one Ghidra-specific input: `SuperH:BE:32:SH-2A`, `ARM:LE:32:v7`,
`x86:LE:64:default`. `ListLanguagesAsync("SuperH")` enumerates them if you are not sure. The base and
the entry point matter as much as the processor: with the image at the wrong base its own pointers
resolve to nothing, and with no entry point, decoding starts at the base, which is wrong for an image that
opens with a vector table or data rather than code. A binary with a header (ELF, PE, Mach-O) needs none of
the three.

The project is a Ghidra `.gpr` you reopen in seconds with `OpenProgramAsync(projectPath:)`, and, opened with
`writable: true`, can save renames into. `OpenProgramAsync` given a binary instead imports it with nothing
written to disk.

## What is bridged

The surface grows one RPC at a time, as consumers need it. A client method is the name below plus `Async`,
unless its line names the client's methods in parentheses after the RPC.

### Program

- `Ping` — liveness, Ghidra version, server version, whether a script holds the engine
- `OpenProgram` — open an analyzed project's program by its name, its path, or the SHA-256 of the file it was
  imported from (looked for only once the project's lock is taken); or import a binary transiently
- `CreateProject` — import into a persistent project (`.gpr`/`.rep`), analyzed and saved; takes
  `baseAddress`/`entryPoint` for a headerless image, a plan of memory ranges with permissions and a volatile mark,
  context register values, analyzer switches and code, function and pointer-table seeds, reporting what became of each
- `SaveProgram` / `CloseProgram` — persist edits; release the on-disk lock
- `ListLanguages` — the processor languages Ghidra supports, i.e. where a `languageId` comes from; asked to
  compare, it says for each what the other languages of its processor decode that it does not
- `ListMemoryBlocks` — the program's sections: name, range, size, permissions, and whether it is marked volatile
- `ListProjectPrograms` — every program a project holds, by its path in the project's folders, read under the
  project's lock; a project another process holds is refused, as an open of it is, with the holder its lock file
  names; `OpenProgram` opens one in a folder by that path

### Code

- `DecompileFunction` (`DecompileAtAsync`, `DecompileByNameAsync`, `DecompileFromAddressAsync`) / `DecompileFunctions`
  (`DecompileManyAsync`) — function → C, and the registers and stack locations it reads at entry; the second streams a
  whole program. The first, asked to, decompiles from an address no function holds as if one started there, writing
  nothing
- `CallArguments` (`GetCallArgumentsAsync`, `GetCallSiteArgumentsAsync`) — what each recorded call to a function passes, as
  the decompiler reads the caller: each argument's type, name, value where it folds to a constant, and where the call passes
  it, by the program's record or the convention's rule, a page of call sites at a time; the second reads one call
  instruction, one through a register too
- `FieldAccess` (`GetFieldAccessesAsync`) — which instructions read and write a field: the memory each function reaches
  through an address it computes, as the decompiler keeps it, each access by the value the address is made from, its offset
  from that value and the bytes its instruction reads or writes, a page of functions at a time
- `ListFunctions` — every function the program defines, the runs of addresses in its body, its callees by name and entry
  address, and what a thunk forwards to, built to query client-side with LINQ; `FunctionIndex` answers which holds an address
- `GetFunction` (`GetFunctionAtAsync`, `GetFunctionByNameAsync`) — one function in full: typed signature, parameters, locals, callers
- `DescribeAddress` — what an address is: the block and the function holding it, and whether an instruction, defined data or
  undefined bytes are there, where none of them is an answer and not an error
- `GetInstructions` — the disassembly listing: mnemonic, operands, bytes, and the text with what moves with the code masked,
  for each operand whether it prints an address, names the program counter beside a number or has a jump or a call analysis
  recorded from it, what prints before it and its masked text, each place in the stack frame its operands refer to with the
  local holding it, and the constants in them;
  `ReadListing` adds how many bytes a read in address order went past before its first instruction
- `GetInstructionDetail` — one instruction's structured operands and raw PCode
- `DecodeInstructions` — the bytes at an address decoded into instructions in address order, under the program's language
  or another, and under context register values the call states, writing nothing, each row saying what the listing holds
  there
- `GetFlowBody` — the code a function starting at an address no function holds would have: its ranges, its instructions, the
  functions it calls and where decoding stopped, followed from the address by the rule a function's body is made by, writing
  nothing
- `ReadBytes` — raw program memory, for a pure-C# byte/table layer

### Symbols, references, data

- `ListSymbols` / `GetSymbolsAt` — symbols by name or address
- `GetReferencesTo` / `GetReferencesFrom` — cross-references; a call made by a jump, as a tail call is, says so
- `ListReferences` — every reference into an address range or made from one, a page at a time
- `GetFunctionReferences` — every reference out of a function's body, its table data-refs included
- `ListImports` / `ListExports` — the import table grouped by library, and the exports; each import
  carries the EXTERNAL-space address that `GetReferencesTo` resolves to its call sites, and the address of its slot
  where it has one
- `FindStrings` — defined strings whose decoded text matches, each with its charset, its length in memory and its
  xrefs — the concept → code loop; it says
  how many defined strings it read and which loaded blocks hold none
- `FindBytes` — a byte pattern with wildcards, over initialized, loaded, unmapped memory, saying what it covered; each
  match carries the bytes it matched, and `alignment` keeps the ones that start where a word does (0, the default, is any
  address); with `runs`, starts that follow one another are one match, so a fill is one row
- `FindValues` — integers of 1, 2, 4 or 8 bytes in a value range over the same memory, whatever the listing holds on
  them, each saying the instruction or data it lies in and, for a literal pool word or other data, the places and
  functions that refer to it; `runs` gives a table of them as one match
- `GetDataAt` / `ListDataTypes` / `ApplyDataType` / `PreviewDataType` — defined data and data types; `ReadDataAs`
  reads the bytes at an address as a type with nothing written
- `ListDataItems` — the defined data in an address range, or its bytes read one after another as a type
- `GetDataType` — a named struct/union/enum's full member layout
- `DefineStruct` (`DefineStructAsync`, `DefineTypesFromSourceAsync`) — make a struct from fields at stated offsets, or
  every type C declarations declare, so that `ApplyDataType` can name it, in memory until `SaveProgram` as the writes
  below are; a name that stands with another layout is refused unless replacing is asked for, and the reply has a row
  for each type or why none was made

### Writing findings back

The writes run on any open program and stay in memory until `SaveProgram`, which saves only a project's program
that `CreateProject` left open or that was opened with `writable: true`. On a program opened read-only, or imported
with no project, a write still succeeds and shows in later reads; the save is what fails, and the writes are gone
when the program closes. `RenameSymbol`, `SetComment` and `SetBookmark` return the value they replaced,
`CreateLabel` returns nothing, `DefineFunction` the function or why it was refused, `DefinePointedFunctions` a row for
each pointer, and `Analyze` the counts.
`GetComments`, `ListComments` and `GetBookmarks` only read.

- `RenameSymbol` (`RenameSymbolAtAsync`, `RenameSymbolByNameAsync`) — name a function, label or global
- `CreateLabel` — name an address no symbol stands on
- `DefineFunction` — decode at an address and make a function there, with no re-analysis; an odd address under a
  language that keeps its instruction set in the low bit (ARM's Thumb) is the even one decoded under that set
- `DefinePointedFunctions` — read a table of code pointers at an address and make a function where each leads, by the
  rule an import's pointer-table seed is read by
- `Analyze` — run auto-analysis again over the program or one range, with analyzers switched for that run alone,
  counting functions and instructions before and after
- `SetComment` / `GetComments` — comments, all five Ghidra types
- `ListComments` — every address that holds a comment, with its comments of all five types, over the program or a range,
  a page at a time
- `SetBookmark` / `GetBookmarks` — bookmarks
- `BeginPass` / `EndPass` (`BeginPassAsync`, a `GhidraPass`) — hold several writes together, read what they come to on the
  program itself, and keep them all or have the program as it was; every other caller waits until the pass ends

### The escape hatch

- `RunScript` — run any GhidraScript, capture its output and what the program's change events said it did
- `GetFlowGaps` — count unresolved computed jumps, unresolved call sites, calls from code in no function, calls to an address
  where no function starts, flows into the middle of an instruction, misaligned instructions and places a flow goes on to
  that do not decode, with the languages and the context settings that decode them, over functions or the whole program, and
  over the whole program the decoded instructions no function holds
- `ListFlowGapSites` — the instructions behind six of those counts by kind, each with its function and, where a call lands
  in the middle of one, that function, a page at a time over a range
- `FindUndefinedCode` — runs of undefined bytes in executable blocks that decode as code no flow reached, a lead, a page at
  a time over a range, or counted on to where the sweep says it stopped
- `GetInstructionCensus` — the instructions of a range by mnemonic, the ones only another language reads, and the values
  loaded from fixed addresses, counted on the server

Architecture-agnostic by construction: it forwards a Ghidra language id, so the same code drives any
processor Ghidra supports. Every result is a hand-written, documented record — the generated gRPC
types stay internal, and the XML docs explain each Ghidra concept to a .NET developer who has never
opened Ghidra. A failed call throws `GhidraException` carrying Ghidra's own diagnosis; a canceled one
throws `OperationCanceledException`, as a .NET caller expects.

Not bridged, on purpose: the live Ghidra object graph, the decompiler's internals beyond C text and
raw PCode (no `HighFunction`), and in-process scripting semantics.

## Going further

Links are absolute so they work from nuget.org as well as from the repository.

|                                                 |                                      |
| ----------------------------------------------- | ------------------------------------ |
| A whole corpus, or your own long-running server | [docs/bridge/using.md][bridge-using] |
| Driving Ghidra from an LLM agent                | [docs/mcp/using.md][mcp-using]       |
| What changed, and what to fix when upgrading    | [CHANGELOG.md][changelog]            |
| How it is built, and why                        | [docs/][docs]                        |

[bridge-using]: https://github.com/Const24/GhidraSharp/blob/main/docs/bridge/using.md
[mcp-using]: https://github.com/Const24/GhidraSharp/blob/main/docs/mcp/using.md
[changelog]: https://github.com/Const24/GhidraSharp/blob/main/CHANGELOG.md
[docs]: https://github.com/Const24/GhidraSharp/tree/main/docs
[pyghidra]: https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/PyGhidra/README.md

## For agents

A stdio MCP server that exposes the same surface as 53 tools an agent calls directly. It keeps several
programs open at once and caches analyzed programs by content hash. Every rename, comment, type,
bookmark and defined function goes to a journal kept outside that cache, so after the cache is wiped
`replay_markup` writes them back into the program re-imported in its place. What a script changed is
recorded, not replayed. `run_script`, a 54th tool, is off by default and not even listed until
`--dangerously-allow-scripts` turns it on.

```sh
dotnet tool install -g Const24.GhidraSharp.Mcp
```

```jsonc
{ "mcpServers": { "ghidra": {
    "command": "ghidrasharp-mcp",
    "args": ["--ghidra", "C:\\path\\to\\ghidra_12.2_PUBLIC"]
} } }
```

The tool carries its own Java server, so the install is the whole of it: there is no server to download or
name. The rest — flags, headerless images, what each tool is for — is in
[docs/mcp/using.md](https://github.com/Const24/GhidraSharp/blob/main/docs/mcp/using.md).

## Correctness

GhidraSharp and [pyghidra][pyghidra] drive the same Ghidra with the same calls, so for any operation the two must
agree byte for byte; anything else is a bridge bug. One exception is made, per function and by name:
where Ghidra's decompiler is nondeterministic, a function is excused only when two pyghidra runs differ at
it and the bridge's text equals one of them, with the same functions in all three dumps, and the report
lists each such address. [bench/](https://github.com/Const24/GhidraSharp/tree/main/bench) is that
comparison, over eight capabilities and six instruction sets, on targets it builds from tools you already
have — nothing to obtain, no private data, one command:

```sh
python bench/verify.py
```

The latest run is in
[bench/REPORT.md](https://github.com/Const24/GhidraSharp/blob/main/bench/REPORT.md).

## Security

The server is unauthenticated and exposes `RunScript` — arbitrary GhidraScript — plus file and memory
access. **It binds to loopback only.** It is a local tool driven by a client on the same host. Never
expose its port. The rest of the posture, and how to report something, is in
[SECURITY.md](https://github.com/Const24/GhidraSharp/blob/main/SECURITY.md).

## Build and test

```sh
dotnet build GhidraSharp.slnx
dotnet test --project tests/GhidraSharp.Tests --filter-not-trait "Category=Integration"
cd server && ./gradlew test
```

The integration tier needs a real Ghidra, and one class of it the 0.7.0 server besides, and is gated: a
test skips without what it needs, and fails instead with `GHIDRASHARP_REQUIRE_INTEGRATION=1`. The server's
Gradle build needs `GHIDRA_INSTALL_DIR` for every task, `test` included.
[AGENTS.md](https://github.com/Const24/GhidraSharp/blob/main/AGENTS.md) is the maintainer's guide and
covers each of these, and the rest of the build.

## License

[Apache-2.0](https://github.com/Const24/GhidraSharp/blob/main/LICENSE), the same as Ghidra, which the
server links against.

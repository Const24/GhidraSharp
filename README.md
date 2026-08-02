# GhidraSharp

A typed **C# client for [Ghidra](https://ghidra-sre.org/)** over a small gRPC bridge.
No Python in the chain.

There is no official or popular C# binding to Ghidra — the community option is
the Python `ghidra_bridge`, and Ghidra's only first-party cross-language wire
protocol (TraceRmi) is debugger-scoped, not the static analysis API. GhidraSharp
fills that gap with a deliberately small, typed surface:

```
  ┌─────────────────────┐   gRPC (protobuf)  ┌─────────────────────────────┐
  │ Const24.GhidraSharp │   ──────────────>  │ GhidraSharpServer (Java)    │
  │ C# client (net8/10) │   <──────────────  │ Ghidra-as-library, headless │
  └─────────────────────┘                    └─────────────────────────────┘
```

* **`proto/ghidrasharp.proto`** — the single source of truth for the wire
  contract. Both sides generate from it; nobody hand-writes DTOs.
* **`src/GhidraSharp/`** — the C# client library (NuGet `Const24.GhidraSharp`,
  namespace `Const24.GhidraSharp`). Generates gRPC client stubs from the proto
  at build via `Grpc.Tools`.
* **`src/GhidraSharp.Sample/`** — a console smoke test for the bridge.
* **`server/`** — the Java gRPC server that runs Ghidra as a library and serves
  decompilation / analysis (Gradle build).
* **`docs/`** — how it is built and why, one pair per subject:
  [`bridge/`](https://github.com/Const24/GhidraSharp/tree/main/docs/bridge) (client, wire, Java server)
  and [`mcp/`](https://github.com/Const24/GhidraSharp/tree/main/docs/mcp) (the agent-facing server).
  `architecture.md` is the current shape; `decisions.md` is append-only and says why.

## Requirements

* **.NET 8 or later** — the client multi-targets `net8.0` and `net10.0`. The MCP
  tool is `net10.0` only.
* **JDK 21 or later** — to build and run the server (Ghidra 12.1 requires 21+).
* **Ghidra 12.1 or later** — point `GHIDRA_INSTALL_DIR` at the install (built and tested against 12.1).

## Install

**Batteries-included** — client + server, with the server bundled into your app's
output (ships with `dotnet publish`, found automatically at run time):

```sh
dotnet add package Const24.GhidraSharp.Server
```

**Client only** — if you connect to a `GhidraSharpServer` you run yourself
(see [Running the server](#running-the-server)):

```sh
dotnet add package Const24.GhidraSharp
```

Either way the machine that runs the server needs **JDK 21+** and a **Ghidra**
install (`GHIDRA_INSTALL_DIR`) — those aren't shipped.

## Quickstart

From a raw firmware dump (`.bin`) to its decompiled functions — install
`Const24.GhidraSharp.Server`, point `GHIDRA_INSTALL_DIR` at your Ghidra, and go.
No server to start, no paths but your firmware:

```csharp
using Const24.GhidraSharp;

// the Const24.GhidraSharp.Server package ships the server next to your app;
// StartAsync finds + runs it, and stops it on dispose.
await using var server = await GhidraServer.StartAsync();
var ghidra = server.Client;

// import a raw firmware dump and analyze it — no project to manage.
// languageId is the target chip's processor (here Renesas SH-2A, e.g. automotive ECUs).
await ghidra.OpenProgramAsync(@"C:\firmware\ecu.bin", languageId: "SuperH:BE:32:SH-2A");

// list every function Ghidra recovered
var functions = await ghidra.ListFunctionsAsync();
foreach (var fn in functions)
    Console.WriteLine($"  {fn.EntryPoint}  {fn.Name}");

// decompile the first one to C
var dec = await ghidra.DecompileAtAsync(functions[0].EntryPoint);
Console.WriteLine(dec.CCode);
```

`languageId` is the only Ghidra-specific input: pick the processor that matches
your chip — e.g. `SuperH:BE:32:SH-2A`, `ARM:LE:32:v7`, `x86:LE:64:default`. Not
sure which? `ListLanguagesAsync()` enumerates every one Ghidra supports (filter
like `ListLanguagesAsync("SuperH")`).

That example is transient — nothing touches disk. To analyze once, reopen fast
and persist renames, `CreateProjectAsync(...)` writes a Ghidra project
(`.gpr` + `.rep`) that you reopen with `OpenProgramAsync(name, projectPath: ...)`.
Running your own (or a shared) server instead? Skip `StartAsync` and use
`GhidraClient.Connect("http://127.0.0.1:50080")`.

### Running the server

There are two ways to run it:

* **Standalone (below)** — run the launcher; it stays up until you stop it, so it can
  be reused across many client runs, driven by non-.NET clients, or run as a service.
  Connect with `GhidraClient.Connect("http://127.0.0.1:50080")`.
* **Client-spawned** — `GhidraServer.StartAsync` (with `ServerDirectory`) launches and
  owns a server for one .NET app and stops it on dispose (see the Quickstart above).

Download `ghidrasharp-server-<version>.zip` from
[Releases](https://github.com/Const24/GhidraSharp/releases), unzip it, point
`GHIDRA_INSTALL_DIR` at your Ghidra install, and run the launcher (needs JDK 21+):

```powershell
# Windows (PowerShell)
$env:GHIDRA_INSTALL_DIR = "C:\ghidra_12.1_PUBLIC"
.\ghidrasharp-server.ps1
```

```sh
# Linux / macOS
export GHIDRA_INSTALL_DIR=/opt/ghidra_12.1_PUBLIC
./ghidrasharp-server.sh
```

It listens on `127.0.0.1:50080` and runs until you stop it (Ctrl+C, or close the
terminal — it shuts down gracefully; there is no idle timeout). Building from source
instead? `cd server && ./gradlew writeServerArgs`, then `java @build/ghidrasharp-java.args`.

### Parallel batch — `GhidraServerPool`

A single server is one-program-at-a-time. To chew through a whole corpus, run a pool
of N independent servers (N JVMs) and hand it the work: each item runs on one server,
per-item failures are captured, and a crashed server is restarted so the batch finishes.

```csharp
await using var pool = await GhidraServerPool.StartAsync(size: 8, new GhidraServerOptions());

var results = await pool.ForEachAsync(romPaths, async (ghidra, rom, ct) =>
{
    await ghidra.CreateProjectAsync(rom, projectDir, Path.GetFileNameWithoutExtension(rom), ct: ct);
    // ... decompile / extract on this server
}, progress: new Progress<PoolProgress>(p => Console.WriteLine($"{p.Done}/{p.Total} ({p.Failed} failed)")));

foreach (var f in results.Where(r => !r.IsSuccess))
    Console.WriteLine($"FAILED {f.Item}: {f.Error?.Message}");
```

Sizing: ~1.5–2 GB per JVM with Ghidra loaded → ~24 on a 64 GB box.

For the common "decompile a whole corpus to files" case, `BatchExtractor` is a ready-made
job over a pool — point it at a set of binaries and it writes `<name>.c` (decompilation),
`<name>.symbols.tsv`, and `<name>.anchors.tsv` per input, with same-basename inputs
disambiguated so nothing is overwritten:

```csharp
await using var pool = await GhidraServerPool.StartAsync(size: 8, new GhidraServerOptions());
var summaries = await BatchExtractor.RunAsync(pool, binaryPaths, outDir: "out");
```

## Status

Working bridge. The surface grows one RPC at a time as consumers need it.

* `Ping` — liveness + Ghidra version
* `OpenProgram` — open an analyzed project, or import a binary
* `DecompileFunction` / `DecompileFunctions` (batch, server-streamed) — function → C
* `ListFunctions` — functions (+ callees), built to query client-side with LINQ
* `GetFunction` — full detail for one function (typed signature, params, locals, callers)
* `GetReferencesTo` / `GetReferencesFrom` — cross-references (xrefs)
* `GetFunctionReferences` — every reference out of a function's body (e.g. its table data-refs)
* `ListSymbols` / `GetSymbolsAt` — symbols by name or address
* `RenameSymbol` — record a finding back onto the program (needs `writable: true`; in-memory unless saved)
* `ReadBytes` — raw program memory (feeds a pure-C# byte/table layer)
* `GetInstructions` — the disassembly listing (mnemonic, operands, bytes)
* `GetDataAt` / `ListDataTypes` / `ApplyDataType` — defined data and data types
* `GetInstructionDetail` — one instruction's structured operands + raw PCode
* `GetComments` / `SetComment` — comments (all five Ghidra types)
* `GetBookmarks` / `SetBookmark` — bookmarks
* `CreateProject` — import a binary into a new persistent project (`.gpr`/`.rep`), analyzed + saved
* `SaveProgram` — persist edits (renames, applied types, comments) to disk
* `CloseProgram` — close the current program, releasing its on-disk lock (frees a pooled server for the next item)
* `RunScript` — escape hatch: run any GhidraScript and capture its output
* `ListLanguages` — the processor languages Ghidra supports (its language picker), to pick a `languageId`
* `ListMemoryBlocks` — the program's sections (name, range, size, permissions) — its memory map
* `FindStrings` — defined strings whose text matches a substring, each with its xrefs (the "concept → code" loop)
* `ListImports` / `ListExports` — the import table (grouped by library) and the exports; each import carries the EXTERNAL-space address that `GetReferencesTo` resolves to its call sites
* `GetDataType` — full member layout of a named struct/union/enum (offsets, field names, enum constants)

Architecture-agnostic by construction — it just forwards a Ghidra language id, so
the same code drives any processor Ghidra supports. The public API exposes only
hand-written, documented result types (`ProgramInfo`, `GhidraFunction`,
`Decompilation`, …); the generated gRPC wire types stay internal, and the XML docs
explain each Ghidra concept to a .NET developer who has never opened Ghidra. The
whole surface is validated **byte-for-byte against pyghidra** across six ISAs at
comparable speed — see [bench/](https://github.com/Const24/GhidraSharp/tree/main/bench)
and the [parity report](https://github.com/Const24/GhidraSharp/blob/main/bench/REPORT.md).

## Versioning

### Upgrading from 0.6.0

0.7.0 changes five things in the public surface. Each was chosen so the compiler stops you rather than
the behaviour changing under a call that still compiles; the reasoning is in
[`docs/bridge/decisions.md`](https://github.com/Const24/GhidraSharp/blob/main/docs/bridge/decisions.md).

* `SetBookmarkAsync(address, comment, category, type)` — the bookmark text is the second argument now,
  and `type` is a `BookmarkType` enum. Previously the text sat last behind three optional strings, so
  `SetBookmarkAsync(addr, "table pointer")` silently created a bookmark *type* named "table pointer".
* `ProgramInfo.ImageBase` is a hex `string`, like every other address here. Feeding the old `ulong`
  back as an address rendered it in decimal, which the server parsed as hex — a different address.
* `GhidraFunction.Calls` and `FunctionDetail.Callers` are nullable: `null` means "not requested",
  empty means "none". `f.Calls.Count == 0` used to call every function a leaf.
* `FindStringsAsync` returns a `StringSearch` (`.Matches` plus `.Truncated`) instead of a bare list —
  a capped result was indistinguishable from a complete one.
* `GetDataTypeAsync(...).Kind` says `Structure`/`Union`/`Enum`, matching `ListDataTypesAsync`; it used
  to say `struct`/`union`/`enum`, so one literal never matched both.

Cancelling a call now throws `OperationCanceledException` rather than `RpcException`, and server JVMs
exit on `OutOfMemoryError` by default (`GhidraServerOptions.ExitOnOutOfMemory`).

The client and server share one wire contract, so keep their versions matched —
install a server release of the same version as the `Const24.GhidraSharp` package.
Updating the NuGet package does not touch your server folder; download the matching
server release too. Mismatches fail loudly, not silently: `PingAsync().ServerVersion`
reports the server's version, and calling an RPC a too-old server lacks throws a
clear error telling you to update it.

## Building the client

```sh
dotnet build GhidraSharp.slnx
```

## Testing

A test pyramid; the fast tiers need no Ghidra and run anywhere.

```sh
# fast — C# unit + contract tests (client ↔ in-process fake server). No Ghidra/JVM.
dotnet test tests/GhidraSharp.Tests -- --filter-not-trait "Category=Integration"

# Java service mapping tests (JUnit 5 + in-process gRPC + a fake engine)
cd server && ./gradlew test

# integration — real Ghidra end-to-end (spawns the server, builds a JVM target with
# javac, asserts decompile/rename+save/space-qualified-address behaviours). Gated:
# skipped unless GHIDRA_INSTALL_DIR is set and the launch argfile exists.
cd server && ./gradlew writeServerArgs            # once, to produce the argfile
dotnet test tests/GhidraSharp.Tests -- --filter-trait "Category=Integration"
```

The tests run on Microsoft.Testing.Platform, so filters go **after `--`** to the test
executable. VSTest's `--filter "Category=X"` is not an error here — it is silently
ignored and everything runs.

[`bench/`](https://github.com/Const24/GhidraSharp/tree/main/bench) is the acceptance + benchmark layer (byte-for-byte parity vs
pyghidra); `python bench/verify.py` runs it. Tests under [`tests/`](https://github.com/Const24/GhidraSharp/tree/main/tests) and
`server/src/test` are the unit/contract/integration layers.

## Scope — what's bridged, and what isn't

GhidraSharp is **not** a mirror of the entire Ghidra API — it's a curated, typed,
documented surface over the **core RE operations** above. It intentionally does not
expose the live Ghidra object graph (you get flat result records), the decompiler's
internals beyond C text / typed signatures / raw PCode (no high PCode /
`HighFunction`), or in-process scripting semantics.

For everything outside the typed surface there's **`RunScript`**: any GhidraScript
against the current program, output captured — so you're never *more* limited than
pyghidra, just less typed for the long tail. Typed RPCs are added as consumers need
them. The trade: a single typed .NET stack, no Python and no JVM in the consumer,
and a correctness story you can verify yourself (`bench/`).

**Security:** the server is unauthenticated and exposes `RunScript` (arbitrary
GhidraScript) plus file and memory access, so it **binds to loopback only** and is
meant to be a local tool driven by a client on the same host — never expose its port.

## MCP server — drive Ghidra from an LLM agent

`Const24.GhidraSharp.Mcp` is a stdio MCP server (a dotnet tool, `ghidrasharp-mcp`) that
exposes the RE surface as 30 tools an agent calls directly: open a program, find a string,
walk its xrefs to the containing function, decompile, chase the call chain, read the
referenced bytes, and record findings back with renames and comments. Several programs stay
open at once for cross-binary work, and analyzed programs are cached content-addressed so
only the first open of a binary pays for analysis.

```sh
dotnet tool install -g Const24.GhidraSharp.Mcp   # the tool itself needs .NET 10
```

Configure it in your MCP client (e.g. Claude Code `.mcp.json`):

```jsonc
{
  "mcpServers": {
    "ghidra": {
      "command": "ghidrasharp-mcp",
      "args": ["--server-dir", "C:\\path\\to\\ghidrasharp-server"]
    }
  }
}
```

`--server-dir` points at an unzipped `ghidrasharp-server` (or `--argfile` for a source build);
the host still needs a Ghidra install (`GHIDRA_INSTALL_DIR`) and JDK 21+. Programs are cached
under `--store-dir`; every rename/comment is journaled under `--journal-dir`, separate from the
regenerable project cache.

`--max-open` (default 4) bounds how many programs hold a JVM at once — a memory knob, not a limit on
how many you can work with. Past it the least-recently-used program is suspended: its JVM goes, its
`program_id` stays valid, and the next call through that id brings it back from the cache in seconds.
Raise it if you routinely interleave many binaries and have the RAM (each JVM is ~1 GB).

A binary with no container for Ghidra to read itself from — raw firmware, a decrypted payload, a ROM
dump — is opened by describing it: `open_program(path, languageId: "SuperH:BE:32:SH-2",
baseAddress: "0xFFFF3000")`. `list_languages` gives the exact spelling of an id. The base matters as
much as the processor: at the loader's default of 0 the image's own pointers and jump tables resolve
to nothing, and analysis finds almost no code. Disassembly starts at the base unless `entryPoint`
says otherwise, and a raw block is marked executable. All three are fixed by the import, so they are
recorded against the cached project, reported by `list_programs`, and a later open naming a different
one is refused rather than quietly ignored.

**Tools:** `open_program` / `close_program` / `list_programs` / `list_languages` / `memory_map`; `survey_program`
(call first for triage); `list_functions` / `list_symbols` / `imports` / `exports` /
`find_strings` / `xrefs` / `data_at` / `data_type`; `read_bytes` (a hexdump — offset, hex,
decoded text) / `read_string` (decoded, so text is never transcribed from hex by eye);
`decompile` / `function` / `listing` / `instruction_detail`; `call_graph` / `anchors` (who calls an API, with the calling function named — an import's call sites
are not reachable from its IAT slot) /
`function_fingerprint` (`code_hash` for "the very same code", and a shape — instruction and callee
counts, named callees — for finding the same function in another release); `rename` / `comment` /
`bookmark` / `set_type` / `save_program` / `markup_history`; `server_info`.

**`run_script` is off by default and not even listed.** It executes arbitrary GhidraScript —
arbitrary code with your privileges — and a hostile binary's own content (a decompiled string,
a symbol name) can steer the agent into invoking it (prompt injection). Enable it only for
binaries you trust, with `--dangerously-allow-scripts`; every invocation is journaled with its
full text.

## License

[Apache-2.0](https://github.com/Const24/GhidraSharp/blob/main/LICENSE) — same as Ghidra, with which the server links.

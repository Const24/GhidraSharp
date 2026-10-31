# Changelog

What changed in each release, and what you have to do about it. The reasoning behind a change lives
in [`docs/`](docs/) — this file states, and links.

## Unreleased

### You may have to change your target framework

- **The client and the server package now target `net10.0` only.** .NET 8 leaves support on
  2026-11-10. Projects on .NET 8 stay on 0.7.x.
- **Ghidra 12.2 needs JDK 25.** The server jar still runs on both; the requirements now name the JDK
  per Ghidra version.

### Publishing the MCP server from source now builds the Java server

- **`dotnet publish src/GhidraSharp.Mcp` needs `GHIDRA_INSTALL_DIR` and `JAVA_HOME`, and fails without
  them.** It lays the Java server in `ghidrasharp-server/` beside the dll, with an argfile naming those
  copies, so a published copy runs on its own and a rebuild of the checkout cannot change it. Point a host
  at the copy with `--server-dir <copy>/ghidrasharp-server --ghidra <install>`, and drop any `--argfile`
  into the checkout's `server/build`. With `--ghidra` alone the folder beside the dll is still found, but a
  `GHIDRASHARP_SERVER_DIR` in the host's environment wins over it. ([D29, D30](docs/mcp/decisions.md)) The
  NuGet tool still does not carry a server.
- A `GhidraServerOptions.ArgFile` naming a file that does not exist now says where each kind comes from:
  `writeServerArgs` for a source build, `dotnet publish` for a published copy.

### Under the hood

- ModelContextProtocol 2.3, which speaks the 2026-07-28 MCP revision and still accepts older clients.
- grpc-java 1.85 with Netty 4.2, protobuf 4.36 / 3.36, Grpc.* 2.85, Gradle 9.8.2.

## 0.7.0 — 2026-08-04

### You have to change five calls

Each break was chosen so the compiler stops you rather than the behaviour changing under a call that
still compiles.

- **`SetBookmarkAsync(address, comment, category, type)`** — the bookmark text is the second argument
  now, and `type` is a `BookmarkType` enum. It used to sit last behind three optional strings, so
  `SetBookmarkAsync(addr, "table pointer")` created a bookmark whose *type* was that text. Ghidra
  makes unknown types on demand, so it succeeded silently. ([B9](docs/bridge/decisions.md))
- **`ProgramInfo.ImageBase` is a hex `string`.** Feeding the old `ulong` back as an address rendered
  it in decimal, and the server parses hex: base `0x1000` came back as `"4096"` and resolved to
  `0x4096`. For arithmetic, `ulong.Parse(info.ImageBase, NumberStyles.HexNumber, …)`. ([B7](docs/bridge/decisions.md))
- **`GhidraFunction.Calls` and `FunctionDetail.Callers` are nullable.** `null` means "not requested",
  empty means "none". `f.Calls.Count == 0` used to call every function a leaf. ([B8](docs/bridge/decisions.md))
- **`FindStringsAsync` returns `StringSearch`** (`.Matches` plus `.Truncated`) instead of a bare list.
  A capped result was indistinguishable from a complete one. ([B6](docs/bridge/decisions.md))
- **`GetDataTypeAsync(…).Kind` says `Structure`/`Union`/`Enum`**, matching `ListDataTypesAsync`. It
  used to say `struct`/`union`/`enum`, so one literal never matched both. ([B7](docs/bridge/decisions.md))

Three behaviour changes with no signature to warn you:

- **A rename is screened before it is applied.** Ghidra accepts `FUN_00001000` as a user-applied name,
  and the symbol then reads as named while carrying nothing the placeholder did not. Names with
  illegal characters and Ghidra's own placeholder forms (`FUN_`/`LAB_`/`SUB_`/`DAT_`/`EXT_` plus an
  address) are refused rather than applied. A duplicate now says which name is taken.
  ([D23](docs/mcp/decisions.md))

- Cancelling a call throws `OperationCanceledException`, not `RpcException`. Every
  `catch (OperationCanceledException)` a .NET caller writes used to miss. ([B2](docs/bridge/decisions.md))
- Server JVMs exit on `OutOfMemoryError` by default (`GhidraServerOptions.ExitOnOutOfMemory`). HotSpot's
  own default leaves a process that is alive but may hold its engine lock forever — the one state
  nothing can recover from. ([B4](docs/bridge/decisions.md))

### Fixed

- **A failed edit no longer erases the session.** A program opened writable through `GhidraProject`
  holds an outer transaction for its lifetime, so every engine edit is a nested entry, and ending one
  as aborted marked the whole transaction aborted. The next `SaveProgram` rolled back to the last save,
  persisted the wiped state, and reported success. ([B1](docs/bridge/decisions.md))
- **`OpenProgram(projectPath:)` matches the program's name inside the project.** It used to fall back
  to the first program and report success, so a caller keying on success analysed the wrong binary.
- **`ReadBytesAsync` returns what you asked for.** The server answers from at most 1 MiB, so a larger
  read came back short and looked like the end of readable memory. The client stitches. ([B6](docs/bridge/decisions.md))
- **A batch that hits a broken environment stops promptly.** Three consecutive slot-restart failures
  end it, and the other workers stop where they are instead of draining the queue for hours and
  discarding an almost complete result. ([B5](docs/bridge/decisions.md))
- **The server jar targets Java 21**, matching the documented requirement. Built on a newer JDK it
  used to carry that JDK's class files, which a JDK 21 runtime cannot load.

### Added

- **`Const24.GhidraSharp.Mcp`** — an MCP server (`ghidrasharp-mcp`) exposing the RE surface as tools an
  LLM agent drives directly. See [docs/mcp/](docs/mcp/).
- **`ListLanguagesAsync`** — every processor language this Ghidra supports, so a `languageId` can be
  looked up rather than guessed. ([D19](docs/mcp/decisions.md))
- **Headerless imports can be placed:** `CreateProjectAsync(…, baseAddress:, entryPoint:)`. At the
  loader's default of 0 an image's own pointers resolve to nothing and analysis finds almost no code.
  ([D20](docs/mcp/decisions.md))
- **`OpenProgram` reports what the import did** — whether analysis ran, and the function count before
  and after it. For a headerless image that is how a wrong base shows itself. ([D24](docs/mcp/decisions.md))
- **Mutations report what they replaced**, so an overwritten value is recorded before it is gone.
  ([D22](docs/mcp/decisions.md))
- **`AddressText`** — parsing for the space-qualified addresses Ghidra returns (`ram:00401000`).
- **`GetDataTypeAsync`**, **`ListImportsAsync`/`ListExportsAsync`**, **`ListMemoryBlocksAsync`**,
  **`GetInstructionDetailAsync`**, **`FindStringsAsync`**.

### Compatibility

The client and server share one wire contract, so their versions move together. Install a server
release of the same version as the `Const24.GhidraSharp` package. Mismatches fail loudly:
`PingAsync().ServerVersion` reports the server's version, and calling an RPC a too-old server lacks
throws an error that says to update it.

## 0.6.0 and earlier

Not recorded here. `git log` is the history for those releases.

# Changelog

What changed in each release, and what you have to do about it. The reasoning behind a change lives
in [`docs/`](docs/) — this file states, and links.

## 0.8.0 — not published

The client, the server and the MCP tool move together in this release: a client of this version refuses or fails several calls
against an older server, so update the server with the client.

### What you have to change

#### Platform and launch

- **The client and the server package target `net10.0` only.** .NET 8 leaves support on 2026-11-10; projects on .NET 8 stay
  on 0.7.x.
- **Ghidra 12.2 needs JDK 25.** The server jar runs on JDK 21 and 25; the requirements name the JDK per Ghidra version.
- **The server has no built-in Ghidra path.** A launch with neither `GhidraInstallDir` nor `GHIDRA_INSTALL_DIR` fails, and so
  does a `GhidraInstallDir` with no `Ghidra` folder in it.
- **`GhidraServer.StartAsync` returns once the JVM it spawned has answered.** It reads the port from the server's stdout and
  pings under `StartupTimeout`, so Ghidra's load is paid at the start, across a whole `GhidraServerPool` at once. If 120 seconds
  is short on a slow machine, raise `StartupTimeout`. A Ghidra that cannot load fails the start, and so does a server older than
  this client. ([B24](docs/bridge/decisions.md))
- **`dotnet publish src/GhidraSharp.Mcp` builds the Java server, and needs `GHIDRA_INSTALL_DIR` and `JAVA_HOME`.** It lays the
  server in `ghidrasharp-server/` beside the dll, with an argfile naming those copies, so a published copy runs on its own and a
  rebuild of the checkout cannot change it. Point a host at it with `--server-dir <copy>/ghidrasharp-server --ghidra <install>`,
  and drop any `--argfile` into a checkout's `server/build`. A `GHIDRASHARP_SERVER_DIR` in the host's environment wins over the
  folder beside the dll. The NuGet tool does not carry a server. ([D29, D30](docs/mcp/decisions.md))

#### The client

- **Function counts mean the functions the program defines.** `ProgramInfo.FunctionCount` and `FunctionsBeforeAnalysis`, and
  `BinaryExtractSummary.FunctionCount`, leave out imported functions, so they equal `ListFunctionsAsync().Count`. To get the old
  number, add the imports with `IsFunction` set. `ListFunctionsAsync`, those counts and `DecompileManyAsync(all: true)` also
  leave out the one-byte placeholder an ELF loader makes for each import, so a batch `.c` loses those stubs; `GetFunctionAtAsync`
  still answers there. ([D33, D36](docs/mcp/decisions.md))
- **`EntryPoint + Size` is not where a function ends.** `Size` is a count, and a split body can lie on both sides of its entry and
  around other functions. `GhidraFunction.Body` gives the runs of addresses it is made of, and
  `FunctionIndex.Of(functions).Containing(address)` says which function holds an address. `containing_fn` in `.anchors.tsv`
  follows the real body, so rerun what you kept. ([B15, B16](docs/bridge/decisions.md))
- **A name several functions have is refused.** `DecompileByNameAsync` and `GetFunctionByNameAsync` throw
  `AmbiguousFunctionNameException`, a `GhidraException` carrying `Name` and `Entries`, where they answered with the first in
  address order. Catch it and pick an entry, or ask by address. `RenameSymbolByNameAsync` still takes the first.
  ([B14](docs/bridge/decisions.md))
- **A server a `GhidraServer` started that dies under a call throws `GhidraServerDiedException`,** a `GhidraException` with
  `ExitCode`, `LastOutput`, `Server` and `KilledFor`. One still running that does not answer says that. Code reading the old
  message has to change. `GhidraException` is no longer sealed. ([B21](docs/bridge/decisions.md))
- **`CreateProjectAsync` takes `plan` before its `CancellationToken`,** so a token passed by position has to be named.
- **New `required` members break code that constructs these records:** `GhidraInstruction.MaskedRepresentation`;
  `GhidraFunction.CallEntries`, `ThunkTargetName`, `ThunkTargetEntry` and `Body`; `FunctionDetail.ThunkTargetEntry`;
  `ProgramInfo.CompilerSpec`; `AppliedDataType.ResolvedPath` and `Displaced`.
- **`BinaryExtractSummary.DecompiledFailed` is counted from `Failures` and has left the constructor,** which breaks code that
  constructs or deconstructs the record. It counts each function a sweep did not reach, and not the message that ended the sweep,
  so `DecompiledOk + DecompiledFailed` is `FunctionCount` whenever the sweep ran. ([B28](docs/bridge/decisions.md))
- **`AppliedDataType.Replaced` names all the defined data an apply took, wherever it started:** `int`, `int at 1100`, or several,
  comma-separated, with `and N more` past the first eight. Code reading it as one type name has to handle the longer text. It is
  `null` when the apply took none, over undefined bytes too. ([B20](docs/bridge/decisions.md))
- **`StringSearch.Truncated` means another match exists,** not that some defined string lay past the limit.
  ([D61](docs/mcp/decisions.md))
- **`GetReferencesToAsync` on an import's `ExternalAddress` also returns the calls through each stub analysis made a thunk of
  it,** so an import and its stub return the same references. If you ask for each symbol, keep one per from and to, as
  `BatchExtractor` does, and `api_addr` in `.anchors.tsv` is the address the reference names. ([D39, D88](docs/mcp/decisions.md))
- **`ListImportsAsync` lists an import that sits in a namespace,** as demangled C++ imports do, with the namespaces in its name:
  `std::ostream::put`. ([D35](docs/mcp/decisions.md))
- **`GetInstructionsAsync(address)` reads the whole function, whichever address names it,** and reads only in that address's own
  space. ([D37](docs/mcp/decisions.md))
- **A raw import with a stated entry where no instruction decodes is refused.** Pass the first instruction, not a vector table's
  address. A raw import marks only the blocks holding the file as executable, and an image with no code lists no function at its
  base. A language stated for a file with a format of its own does not make it a raw import, and `ProgramInfo.RawImage` says which
  loader placed a program. Projects imported before this keep what was done to them. ([D67, D75](docs/mcp/decisions.md))
- **A server embedding `GhidraEngine`** has a new `createProject` signature and two more fields on `OpenResult`, and answers the
  new RPCs below. The MCP tools call `GetFlowGaps` from `function`, `call_graph` and `survey_program`.

#### The MCP server

- **The command line is strict.** A flag it does not have, a flag with no value, and a number it cannot read stop it from starting,
  with a line on stderr and exit code 2. `--version` and `--help` print and exit. Check the arguments in your host's configuration.
- **`program_id` is `prog_` and the first sixteen hex digits of the binary's sha256,** not `prog_<n>`. Read it from
  `open_program`. An id this process has not opened is refused, and the refusal says how to find it in `list_store`.
  ([D52](docs/mcp/decisions.md))
- **A program's JVM that answers nothing for 30 minutes while a call waits on it is killed,** and the reply says which call was
  waiting and what went. Any answer starts the count again, and a script being waited on is not counted. If a call of yours can
  rightly take longer, raise `--call-limit-seconds`, or set 0 for no limit. ([D47, D51](docs/mcp/decisions.md),
  [B27](docs/bridge/decisions.md))
- **Every reply is snake_case.** `has_more`, `next_offset`, `returned_chars` and `total_chars` replace `hasMore`, `nextOffset`,
  `returnedChars` and `totalChars`. ([D55](docs/mcp/decisions.md))
- **Every tool refuses an option under a name it does not have,** and says which names it has. `detail`, `direction`, `encoding`
  and `commentType` refuse a value outside their `enum`, and a missing `direction` or `encoding` is refused by name. Every
  schema in `tools/list` has `additionalProperties: false`, each `limit` states its ceiling of 1000, and no order of tools is
  promised. ([D32, D38](docs/mcp/decisions.md))
- **`call_graph` returns paged edge rows, not a tree.** `root` is `{name, entry}`, and `items` holds
  `{from, from_entry, to, to_entry, level}`, from caller to callee in either direction, paged by `offset` and `limit`. There is no
  node cap, and functions are told apart by entry. `stopped_by` says why a walk ended, and a row with `edges_past_depth` says how
  many edges lead on from it. `path` drops `found` for `goal_status`: `reached`, `not_reached`, or `unknown` when the search could
  not finish, and an omitted `depth` searches to 50. `target` matches a name exactly, refuses a name several functions have and an
  unknown one, and is refused without `direction: "path"`. A thunk forwards along an edge marked `thunk`.
  ([D56, D58](docs/mcp/decisions.md))
- **`find_strings` pages:** it takes `offset` and gives `has_more` and `next_offset`, where it gave `truncated`, so every match can
  be reached. ([D61](docs/mcp/decisions.md))
- **`read_bytes` leaves `hex` out above 4,096 bytes,** with `hex_omitted` true. `dump` has every byte; read in pieces of 4,096 for
  the unbroken string. ([D63](docs/mcp/decisions.md))
- **`code_hash` is `v2:`, and a recorded `v1:` value cannot be compared with it.** It covers the whole body and masks what moves
  with the code, branch and call targets, other operands Ghidra prints as addresses, and values relative to the program counter,
  so the same function at another address hashes equal; `masked_operands` counts them, and `instruction_count` counts the whole
  body. `function_fingerprint` refuses an imported function and a function with no instructions.
  ([D34, D37, D57](docs/mcp/decisions.md))
- **`function`, `decompile` and `rename` refuse a name several functions or symbols have,** and list each with its address.
  `decompile` fails as a tool error when no function answers, and takes an address as `list_functions` and `imports` print it,
  `00401000` or `EXTERNAL:00000001`, as `function` does. An imported function, or a loader's placeholder for one, is refused as
  having no code in this program. ([B14](docs/bridge/decisions.md))
- **`functions` in `open_program`, `function_count` in `survey_program` and `total` in `list_functions` count the functions this
  program defines.** Imported functions are counted apart, as `external_functions` and `external_function_count`, and an ELF
  loader's placeholder for an import is left out. ([D33, D36](docs/mcp/decisions.md))
- **`listing` with no `count` reads the whole function, whichever address names it,** and reads only in that address's own space.
  ([D37](docs/mcp/decisions.md))
- **`function` with `detail: "full"` drops `decompilation` when the decompiler fails,** and carries `decompile_error`.
  ([D31](docs/mcp/decisions.md))
- **`survey_program` drops `text_bytes` and `data_bytes` when no block has that name,** and gives `initialized_bytes` and
  `executable_bytes`. ([D31](docs/mcp/decisions.md))
- **`anchors`' `matched_targets` counts every match,** and `targets` has a row per name, with `targetOffset` and
  `next_target_offset` past 200 targets. ([D62](docs/mcp/decisions.md))
- **`server_info` returns an object, not a line of text,** and gives its `version` as the package does, `0.8.0`.
  ([D54](docs/mcp/decisions.md))
- **`close_program` can answer more than `closed`:** after a JVM died it closes without asking for a save and says what went. With
  `force` it ends writes waiting on the program, and is refused as busy while a save has the turn and a caller, or while a running
  script's caller still waits. ([D44, D77, D79](docs/mcp/decisions.md))
- **`list_programs` says `resident` and `unsaved_changes` false for a dead JVM,** which no longer takes a slot, and `resumes`
  counts every new JVM, whatever ended the last.
- **`exports` lists a stated entry point,** and `xrefs` on it has a row from `Entry Point`, type `EXTERNAL`, as a container's entry
  has, which `call_graph` and `function`'s `callers` do not count. A defaulted entry stays out.
- **`save_program` saves nothing when the journal cannot take its `save_attempt` line,** on a read-only or full journal volume.
  ([D49](docs/mcp/decisions.md))
- **The server exits when its client goes, whatever is still running,** and its JVM's project lock with it. That takes up to ten
  seconds, and about forty when an edit already sent to an engine that does not answer first waits out the host's shutdown timeout.
  ([D42, D89](docs/mcp/decisions.md))
- **The server reads no settings and logs to stderr alone, at Information.** An `appsettings.json` in its working directory does
  nothing, and neither does a configuration variable, `DOTNET_ENVIRONMENT` and `Logging__*` among them. No line goes to the
  Windows event log, a debugger or EventSource. To change the level, change the code. ([D92](docs/mcp/decisions.md))

#### What reads the markup journal or `markup_history`

Nothing of yours moves or is rewritten, and old lines stay readable. ([D40](docs/mcp/decisions.md))

- **New lines go to `<journal-dir>/<sha>.jsonl`,** with no `<aa>/` folder and no byte order mark. A file under the old folder is
  still read, before the flat one.
- **Every new line opens with `v`, `ts`, `kind` and `actor`.** `tool`, `action` and the `sha256` on each edit are gone: read
  `kind ?? tool`. A line with no `v` is format 1, where `old: null` means not captured. `comment` records its `slot`, `bookmark`
  its `type` and `category`, and addresses have one spelling.
- **New kinds:** `set_type` and `define_function` edits, `script_result`, `import`, `writable_open`, `save_attempt`, `save`,
  `jvm_death`, `quarantine` and `replay`, and an `actor` of `replay`. [`docs/mcp/architecture.md`](docs/mcp/architecture.md)
  lists each kind's fields.
- **A script's source is not in its line.** It sits under `scripts/<sha256>.<ext>` beside the journal, and `markup_history` with
  `includeScriptSource` returns the text.
- **`markup_history` rows have `kind`, not `tool` and `action`,** with a kind's own fields beside the common ones; a format 1 edit
  with no recorded prior value says `old_captured: false`.
- **`prior_markup` on `open_program` counts edits as `edits`, not `entries`,** and script runs apart as `scripts`. It adds
  `unsaved`, `lost`, `save_unknown`, `before_last_import`, `freshly_imported`, `damaged_lines`, `quarantined` and `replayed`, each
  absent at zero. ([D49](docs/mcp/decisions.md))

### What is new

#### The client and the server

- **`DescribeAddressAsync`** returns the memory block and the function holding an address, where having neither is an answer.
  ([D60](docs/mcp/decisions.md))
- **`ReadMemoryAsync`** returns the bytes and `NextAddress`, the address just past them, which is where to go on: adding a byte
  count to an address is wrong where addresses count words. ([B17](docs/bridge/decisions.md))
- **`DefineFunctionAsync`** decodes at an address and makes a function there, with no re-analysis; a refusal comes back as a code
  and leaves the program as it was. `DecodingStopped` lists each place the new function's flow ran into what decoding could not
  follow, which the function ends short of. ([D68, D93](docs/mcp/decisions.md))
- **`FindBytesAsync`** searches initialized, loaded, unmapped memory for a pattern with wildcards, and says which blocks and how many
  bytes it covered and which it could not. ([D69](docs/mcp/decisions.md))
- **`CreateLabelAsync`** names an address no symbol stands on, and **`PreviewDataTypeAsync`** says what `ApplyDataTypeAsync` would
  take, with nothing written. ([B29](docs/bridge/decisions.md))
- **`GetFlowGapsAsync`** counts unresolved computed jumps, unresolved call sites and calls from code in no function, over the
  functions holding some addresses or over the whole program.
- **`GhidraServerOptions.CallLimit`** kills a server whose engine has answered nothing for that long while a call waits, off by
  default, and asks first whether a script holds the engine (`ServerInfo.ScriptRunning`). ([B22, B23, B27](docs/bridge/decisions.md))
- **`BatchExtractor` writes `<name>.failures.tsv` for every binary it finishes, and `BinaryExtractSummary.Failures`** holds the same
  rows: a function the decompiler refused or the sweep did not reach, a symbol whose references the server refused, or the whole
  binary. Read it before trusting that binary's `.c` and `.anchors.tsv`. ([B28](docs/bridge/decisions.md))
- **A failed script throws `GhidraScriptFailedException`,** whose `Effects` says what it did before it failed, and `ScriptOutput`
  gains `Effects`. A script's `monitor` reports a client caller's cancel, so a script that checks it ends.
  ([B25](docs/bridge/decisions.md))
- **`CreateProjectAsync` takes a plan**: memory ranges with their permissions, analyzer switches, and code and function seeds,
  with an `ImportReport` of what became of each.
- **More about a program and its server:** `ProgramInfo` gains `Entry`, `CompilerSpec`, `RawImage`, `CreatedWith`,
  `InstructionCount` and `ImportReport`; `GhidraMemoryBlock` gains `FileBacked`, `Loaded` and `Overlay`; `GhidraServer` gains
  `Info`, `Locate`, `DiesWithHost`, `CallGivenUp`, `ExitCode`, `LastOutput` and `KilledFor`. ([D53, D67](docs/mcp/decisions.md))

#### The MCP server

- **`replay_markup`** compares the journal's last word on each place with the program and, with `dryRun` false, writes the
  difference. It defaults to a dry run, reports every line under a count, leaves script runs unexecuted, and answers `baseline`,
  comparing the functions and instructions of the last two imports. A dry run on a program carrying its journal is the check to run
  before deleting a store. ([D84, D86, D87](docs/mcp/decisions.md))
- **`open_program` takes `memoryPlan`, `analyzerOptions` and `seedFile`,** and reads `<sha>.seeds.tsv` beside the journal. All
  three are part of the import's identity. A store wiped with nothing stated re-imports under the placement on the journal's last
  import line, and says `placement_from_journal`. ([D86](docs/mcp/decisions.md))
- **`define_function`, `find_bytes`, `verify_image` and `list_store` are new tools:** make a function with no re-analysis and journal
  it, search memory without a script, check that a raw import still holds its image where it was recorded going, and list every
  binary in the cache. ([D68, D69, D71, D78](docs/mcp/decisions.md))
- **`define_function` answers `decoding_stopped`:** each place, `{at, reason}`, where the new function's flow met a word that does
  not decode, defined data or memory that does not exist, so the function ends short of it. Empty when the flow ended in code.
  ([D93](docs/mcp/decisions.md))
- **When a program's JVM dies, its caller is told.** The next call through its id fails once, saying how many edits and script runs
  went, the exit code and the JVM's last output, and `open_program`, `close_program` and `list_programs` (`jvm_deaths`,
  `last_jvm_death`) report it. A damaged project holding a program is moved to `<store-dir>/quarantine/` rather than deleted, and
  reported until you take the folder away. ([D43, D44, D45, D50, D81](docs/mcp/decisions.md))
- **A program takes one write at a time,** so a line's place in the journal is the order the engine did things, and a cancel while
  waiting means the write never happens. ([D42](docs/mcp/decisions.md))
- **`function` and `call_graph` answer `unattributed_call_refs` and `unresolved_call_sites`, and `survey_program` answers
  `unresolved_computed_jumps`.** They count what is known to be missing, and zero does not mean complete.
- **`run_script` answers `effects`,** what the program's change events said, and the journal's `script_result` line keeps every row.
  It gives the compiler's diagnostic for a script that does not compile. ([D85](docs/mcp/decisions.md))
- **`run_script` answers `writable`,** and on a program opened read-only a `notice` that what the script changed will not be
  saved. The script still runs, and one that throws once it has started carries the notice in its error.
  ([D94, D96](docs/mcp/decisions.md))
- **Replies say where they stopped and what an empty one means:** `stopped_by` on `listing`, `read_bytes` and `read_string`,
  `next_address` to read on, `absence` on an empty `xrefs` or `find_strings`, and `requested_length` on `read_bytes`.
  ([D60, D61, D63, D65](docs/mcp/decisions.md))
- **Every program reports its `language`, `base_address` and `compiler_spec`** as it holds them, and `analyzed_under` and
  `running_under`, and an import reports `import.entry`; `decompile` and `function` with `detail: "full"` name their `language` and `compiler_spec`.
  ([D53](docs/mcp/decisions.md))
- **`set_type` says when it took the place of an instruction:** `type applied (was an instruction)`.
- **A long call reports progress** every ten seconds to a caller that sent a progress token, and `initialize` returns server
  instructions. ([D83](docs/mcp/decisions.md))
- **`--jvm-max-heap-mb` and `--startup-timeout-seconds`** reach the launch, and `server_info` says which Ghidra server wins, what it
  passes over and what each check found, with no JVM. ([D54](docs/mcp/decisions.md))

### Fixed

- `ReadBytesAsync` on a target whose addresses count words could splice a later block onto a read stopped by a gap.
  ([B17](docs/bridge/decisions.md))
- `ApplyDataType` cleared the listing before refusing a type that ran past memory or had no length, and a type whose length the
  bytes decide cleared one byte and failed. It refuses before clearing, and clears all of that length.
- A `LinkageError` from any call reached the client as a bare `UNKNOWN`; it carries its cause, and one a script throws is that
  script's failure.
- One caller's timeout stopped an import or a resume another caller was waiting on. ([D82](docs/mcp/decisions.md))
- `list_languages` kept a failed first fetch as its answer until the server restarted.
- A journal read beside an edit refused the edit. ([D41](docs/mcp/decisions.md))
- `run_script` on a read-only program marked it as holding unsaved changes that could never clear.
- An open that found a project lock held read it as another server's at once; it waits up to five seconds for the lock to go.
  ([D48](docs/mcp/decisions.md))
- `import` on `open_program` was repeated by a second open of the same program in one process.
- `xrefs` with no `direction` and `read_string` with no `encoding` answered with a `NullReferenceException`.
- `function_fingerprint` put a thunk of an unnamed function, `thunk_FUN_…`, in `named_callees`, so moved code that hashed equal
  had unequal `named_callees`.
- `xrefs` on a data import's `xref_address`, and `anchors` on its name, missed what reads its local symbol on Mach-O.
  ([D80](docs/mcp/decisions.md))
- `read_string` called a read that ended mid-character with no terminator `terminated`.
- `RenameSymbol` to the name a symbol already has did nothing; it makes that symbol's source `USER_DEFINED`.
- The MCP server could die unhandled on a rename in its working directory, and filed each failed tool call, with its arguments,
  in the Windows Application log. ([D92](docs/mcp/decisions.md))
- The MCP handshake gave `serverInfo.version` as the four-part assembly version, `0.8.0.0`; it gives `0.8.0`, as `server_info` and
  `--version` do.

### Under the hood

- ModelContextProtocol 2.3, which speaks the 2026-07-28 MCP revision and still accepts older clients. ([D90](docs/mcp/decisions.md))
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

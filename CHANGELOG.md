# Changelog

What changed in each release, and what you have to do about it. The reasoning behind a change lives
in [`docs/`](docs/) — this file states, and links.

## 0.8.0 — not published

### You may have to change your target framework

- **The client and the server package now target `net10.0` only.** .NET 8 leaves support on
  2026-11-10. Projects on .NET 8 stay on 0.7.x.
- **Ghidra 12.2 needs JDK 25.** The server jar still runs on both; the requirements now name the JDK
  per Ghidra version.

### Function counts mean one thing

- **`ProgramInfo.FunctionCount` and `FunctionsBeforeAnalysis`, and `BinaryExtractSummary.FunctionCount`, no longer
  count imported functions**, so they equal `ListFunctionsAsync().Count`. The call still compiles and the number
  drops on any analysed binary with imports. To get the old number, add the imports with `IsFunction` set.
  ([D33](docs/mcp/decisions.md))
- **`ListFunctionsAsync`, those counts and `DecompileManyAsync(all: true)` leave out the placeholder an ELF loader
  makes for an import**, a one-byte thunk in a block holding no bytes. Each list and sweep shrinks by one row per
  import on a dynamically linked ELF, and a batch `.c` loses those stubs. `GetFunctionAtAsync` still answers at that
  address. ([D36](docs/mcp/decisions.md))

### An instruction has a masked text

- **`GhidraInstruction` gains `MaskedRepresentation`**, its text with what moves with the code replaced by `ADDR`. Breaking
  only for code that constructs the record, because the member is `required`. ([D57](docs/mcp/decisions.md))

### A callee has an address now

- **`GhidraFunction` gains `CallEntries`, `ThunkTargetName` and `ThunkTargetEntry`, and `FunctionDetail` gains
  `ThunkTargetEntry`.** A name does not identify a callee, and a thunk's forward is not in `Calls`. Breaking only for code
  that constructs these records, because the members are `required`. ([B13](docs/bridge/decisions.md))
- **`ListFunctionsAsync(includeCalls: true)` refuses a server older than the client**, which names callees and gives no
  entries. Update the server with the client.

### A function says where its body is

- **`GhidraFunction` gains `Body`, the runs of addresses it is made of, and there is a public `FunctionIndex`.** `Size` is a count, so
  `EntryPoint + Size` is not where a function ends: a split body, which is 4,045 of the 9,380 functions of an ordinary C++ binary, can lie on
  both sides of its entry and around other functions. Stop using it as an extent, and ask `FunctionIndex.Of(functions).Containing(address)`.
  Breaking only for code that constructs the record, because the member is `required`. ([B15](docs/bridge/decisions.md)) An address in `Body` is as
  the server prints it, which where addresses count words is `code:0002.1`, and `FunctionIndex` reads that. ([B16](docs/bridge/decisions.md))
- **`containing_fn` in `.anchors.tsv` and `containing_function` in `anchors` follow the real body.** A call from a split body used to come
  back blank or name another function. Rerun what you kept: on that binary 419 of the 738 rows for `__cxa_throw` change.

### A string search says it was cut short only when it was

- **`StringSearch.Truncated` means another match exists.** It used to be true whenever any defined string lay past the limit, matching or not, so a
  search that had found everything could say it was cut short. Code that raises the limit on it stops one pass sooner.
  ([D61](docs/mcp/decisions.md))

### A read says where it goes on

- **`GhidraClient.ReadMemoryAsync` returns the bytes and `NextAddress`**, the address just past them. Go on from that rather than adding a byte count to an
  address, which is wrong where addresses count words. `ReadBytesAsync` used to do exactly that, and on such a target could splice a later block onto a read
  stopped by a gap. It no longer can. A read that has to go on past what a server older than this client returned is refused, so update the server with the
  client. ([B17](docs/bridge/decisions.md))

### A new call says what an address is

- **`GhidraClient.DescribeAddressAsync` returns the memory block and the function holding an address.** Having neither is an answer, where
  `GetFunctionAtAsync` throws. It needs a server of this version. ([D60](docs/mcp/decisions.md))

### A name several functions have is refused

- **Breaking: `DecompileByNameAsync` and `GetFunctionByNameAsync` throw `AmbiguousFunctionNameException`, a
  `GhidraException` carrying `Name` and `Entries`, when several functions have the name.** They used to answer with the
  first in address order, which on a C++ binary is usually some other function. Catch it and pick an entry, or ask by
  address. `GhidraException` is no longer sealed. ([B14](docs/bridge/decisions.md))

### A raw import checks its entry

- **A stated `entry_point` where no instruction decodes now refuses the import**, which used to succeed and analyse
  to nothing. If you pass an address that is not code, such as a vector table's, pass the first instruction instead.
  Leaving it out behaves as before, and the reply says what came of it.
- **An image that opens with no code no longer lists a function at its base**, so its `functions` is one lower.
- **`exports` lists a stated entry point.** A defaulted one stays out. `xrefs` on a stated entry gains a row from
  `Entry Point`, type `EXTERNAL`, as a container's entry already had, so its `total` is at least 1 and it has no
  `absence`. `call_graph` and `function`'s `callers` do not count that row.
- **A raw import marks only the blocks holding the file as executable.** A block the processor's definition adds keeps
  its own permissions, and `memory_map` and `GhidraMemoryBlock.FileBacked` say which is which.
- **`open_program` says `import.entry`** (`address`, `stated`, `decoded`, `function_created`) **and `compiler_spec`**; on
  the client, `ProgramInfo.Entry` and `ProgramInfo.CompilerSpec`. ([D67](docs/mcp/decisions.md))
- **A language stated for a file with a format of its own no longer makes it a raw import.** That file's own loader
  always ran, and the import then treated the result as headerless: it marked every block holding the file executable and tried
  to decode at the image base. It does neither now, and `import.entry` is absent unless an entry was stated. Projects
  imported before this keep what was done to them. `ProgramInfo.RawImage` says which loader placed a program.
  ([D75](docs/mcp/decisions.md))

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

### The markup journal has a new format: you may have to adjust what reads it

Nothing of yours moves or is rewritten, and old lines stay readable. This matters if something reads the
journal's files or `markup_history`. ([D40](docs/mcp/decisions.md))

- **New lines go to `<journal-dir>/<sha>.jsonl`**, with no `<aa>/` folder and no byte order mark. A file under
  the old folder is still read, before the flat one, and nothing is written there any more.
- **Every new line opens with `v`, `ts`, `kind`, `actor`.** `tool`, `action` and the `sha256` on each edit are
  gone. Read `kind ?? tool`. A line with no `v` is format 1, where `old: null` means not captured.
- **`comment` records its `slot`, `bookmark` its `type` and `category`, `set_type` what it `resolved` and what it
  `displaced`, and addresses have one spelling.**
- **`import`, `writable_open` and `save` lines are new.** A save speaks only for the edits since the last
  `writable_open`, which a writable JVM writes when it takes the project from disk, on a first open or a resume.
- **`script_result` follows `run_script`** with how the run ended for its caller: `ok`, `error`, or `caller_left`, which
  means the caller stopped waiting and the script may have run on. ([D41](docs/mcp/decisions.md))
- **A new script's source is no longer in its line.** It sits under `scripts/<sha256>.<ext>` beside the journal,
  and the line carries `source` and `args`. `markup_history` with `includeScriptSource` returns the text.
- **`markup_history` rows have `kind`, not `tool` and `action`.** A kind's own fields sit beside the common ones,
  and a format 1 edit with no recorded prior value says `old_captured: false`.
- **`prior_markup` on `open_program`: `entries` is now `edits`, and counts edits only.** Script runs count apart
  as `scripts`, and it adds `unsaved`, `lost`, `save_unknown`, `before_last_import`, `freshly_imported` and
  `damaged_lines`, each absent at zero. `lost` is edits no save reached before their JVM went away. Its note no longer
  promises a replaced value format 1 did not record.
- **`import` on `open_program` appears once per import.** A second open of the same program in one process used to
  repeat it.
- **A program takes one write at a time: `rename`, `comment`, `bookmark`, `set_type`, `save_program` and `run_script` wait
  their turn, and a cancel while waiting means the write never happens and has no line.** It used to go to the engine and
  land with no one told. Once sent, an edit cannot be called back, so its line is still written. A script keeps the turn
  until it really ends, even after its caller left. So a line's place in the journal is the order the engine did things,
  and a save line vouches only for what is above it. ([D42](docs/mcp/decisions.md))
- **`close_program` with force ends writes waiting on the program, whether or not their callers still wait.** They get
  an error saying so. A running script with a caller still waiting still refuses it: cancel that call first.
- **The server exits when its client goes, whatever is still running,** and its JVM's project lock with it. A running
  call used to keep the process for good. It can take ten seconds, the time a busy JVM gets to release its project, and about forty when an edit already sent
  to an engine that does not answer first waits out the host's shutdown timeout. ([D89](docs/mcp/decisions.md))
- A journal read beside an edit no longer refuses it. ([D41](docs/mcp/decisions.md))

### The client reports more about a program and an applied type

- `ProgramInfo.CompilerSpec` is new, and `AppliedDataType` gains `ResolvedPath` and `Displaced` (`instruction`,
  `data` or `none`). All three are `required`, which breaks only code that constructs these records.
- **`AppliedDataType.Replaced` names all the defined data the apply took, wherever it started**: `int`, `int at 1100`,
  or several, comma-separated, and `and N more` past the first eight. Code reading it as one type name has to handle the
  longer text. It is `null` when it took none, including over undefined bytes, where it used to say `undefined`. Client
  and server have to move together for this and the fields above. ([B20](docs/bridge/decisions.md))
- **`ApplyDataType` refuses a type that runs past the memory or has no length before it clears anything.** It used to
  clear first, so the error came with code gone from the listing. A type whose length the bytes decide, such as a string,
  now clears all of that length. It used to fail on the next instruction after clearing one byte.

### When a program's JVM goes, its caller is told

- **A JVM that dies holding unsaved work now fails the next call through that `program_id`, once.** It says how many edits
  and script runs went, the exit code and the JVM's last output, and nothing else is wrong: repeat the call. `save_program`
  used to answer `saved` here, over a clean reopen. A program with nothing unsaved comes back without a word, as before.
  ([D44](docs/mcp/decisions.md))
- **`open_program` gains `jvm_death` when it is what found the JVM dead, and `close_program` no longer answers only
  `closed`:** it closes a dead JVM's program without asking for a save, and says what went. Code comparing its reply with
  `closed` has to allow for that.
- **`list_programs`: `resident` and `unsaved_changes` are false for a dead JVM**, which no longer takes a slot. It gains
  `jvm_deaths` and `last_jvm_death`. `resumes` counts every new JVM, whatever ended the last.
- The journal gains a `jvm_death` line. The client gains `GhidraServer.ExitCode` and `GhidraServer.LastOutput`.
- **The journal gains a `save_attempt` line, before each `save`, and a report no longer calls edits gone when a save was on
  its way.** Such a save may have landed. The edits above a `save_attempt` with no `save` after it count under `save_unknown`
  in `prior_markup`, not `lost`, and `jvm_death` and `last_jvm_death` carry `edits_unknown` and `scripts_unknown` in place of
  `edits_lost` and `scripts_lost`. Code that reads the journal or counts `lost` has to allow for it. A journal that cannot
  take the `save_attempt` line stops the save: on a read-only or full journal volume, `save_program` fails and saves
  nothing. ([D49](docs/mcp/decisions.md))
- **A call a JVM dies under says so,** with the exit code, the last output and what that cost the program. It used to be
  told to download a server. If its caller has cancelled, the next call through the id says it. ([D45, D50](docs/mcp/decisions.md))
- **In the client, a server a `GhidraServer` started that dies under a call throws `GhidraServerDiedException`,** a
  `GhidraException` with `ExitCode`, `LastOutput` and `Server`. One still running that does not answer says that. Code reading
  the old message has to change. `GhidraException` is no longer sealed. ([B21](docs/bridge/decisions.md))
- **A damaged project is moved to `<store-dir>/quarantine/`, not deleted, when it holds a program.** It may hold what was
  saved in it, which a re-import cannot give back. A project whose `.gpr` file is gone counts as damaged too; the import
  used to replace it. `prior_markup` on `open_program` gains `quarantined`, with each folder's `path` and `reason`, for as
  long as that folder is there, and the journal gains a `quarantine` line. An open that fails, with no `prior_markup` to
  say it in, says it in its error. Nothing removes these folders: that is yours to do. A failed import holds no program and
  is still deleted, without a word, and so is an import this server saw end unfinished, a cancelled one included: only a
  server killed during an import can leave a folder like this with nothing saved in it. ([D43](docs/mcp/decisions.md),
  [D81](docs/mcp/decisions.md))
- **A program's JVM that answers nothing for 30 minutes while a call waits on it is now killed,** and the reply says which
  call was waiting and what went. Nothing else could end such a call. Any answer starts the count again, so a queue of short calls
  does not add up to it, and a cancel does not, so a host that times out and retries does not hold it off. If a call of yours can
  rightly take longer, raise `--call-limit-seconds`, or set 0 for no limit. A script has no limit, and nothing is counted while
  one is the oldest call waiting. `run_script` makes an ordinary call first, so a script sent to a stuck JVM ends in the kill and
  never runs. ([D47, D51](docs/mcp/decisions.md))
- In the client, `GhidraServerOptions.CallLimit` does the same, off by default, and `GhidraServer.KilledFor` and
  `GhidraServerDiedException.KilledFor` say why. ([B22, B23](docs/bridge/decisions.md))
- The refusal of an unsaved close no longer mentions `force`, and that of a placement mismatch no longer gives a path to
  delete. The first still has `force` in the tool's description, and the second is in `using.md`.
  ([D46](docs/mcp/decisions.md))
- An open that finds a project lock held waits up to five seconds for it to go before it reads as another server's, and a
  lock file something merely has open no longer does. A close followed at once by an open could fail for good on a damaged
  entry. ([D48](docs/mcp/decisions.md))
- `run_script` on a read-only program no longer marks it as holding unsaved changes. A read-only JVM cannot save, so the
  mark could never clear: nothing could evict it, and closing it took force. While the script runs, whether or not its
  caller still waits, its JVM is held all the same, and only a forced close ends it.
- `list_languages` keeps only an answer. A first fetch that failed, or a first caller that left, used to be the answer
  for every later call until the server restarted.

### A server says what it is, and an id means its program

- **`program_id` is now `prog_` and sixteen hex digits of the binary's sha, not `prog_<n>`.** A counter gave the first
  program of every process the same id, so one kept over a restart read another binary. Anything that spelled `prog_1`
  has to read the id from `open_program`. A kept id this process has not opened is refused until it is opened again.
  ([D52](docs/mcp/decisions.md))
- **`server_info` returns an object, not a line of text**: the version, which server wins and what it passes over, and
  checks that each say `ok`, `failed` or `unknown`. It still needs no JVM. The MCP server prints the winner and any failed
  check to stderr at start. ([D54](docs/mcp/decisions.md))
- **`GhidraServer.StartAsync` now waits for an answer, from the JVM it spawned.** It reads the port from the server's
  stdout and pings under `StartupTimeout`, so Ghidra's load is paid at the start, across a whole `GhidraServerPool` at
  once. If 120 seconds is short on a slow machine, raise `StartupTimeout`. A Ghidra that cannot load now throws
  `GhidraException` from the start instead of failing the first call, and a server older than this client fails the
  start. ([B24](docs/bridge/decisions.md))
- **The server no longer falls back to a hardcoded Ghidra path**, so a launch with neither `GhidraInstallDir` nor
  `GHIDRA_INSTALL_DIR` fails. A `GhidraInstallDir` with no `Ghidra` folder in it fails the launch too.
- A `LinkageError` from any call reaches the client with its cause, instead of a bare `UNKNOWN`. One a script throws
  is that script's failure, as any other exception of a script is.
- `open_program` and `list_programs` report `analyzed_under` and `running_under`, and `decompile` and `function` with
  `detail:"full"` name their `language` and `compiler_spec`. ([D53](docs/mcp/decisions.md)) New on the client:
  `GhidraServer.Info`, `GhidraServer.Locate`, `GhidraServer.DiesWithHost`, `GhidraServer.CallGivenUp` and
  `ProgramInfo.CreatedWith`.
- New: `list_store` lists every binary in the cache, and `--jvm-max-heap-mb` and `--startup-timeout-seconds` reach the
  launch.
- **Breaking: the MCP server's command line is strict.** A flag it does not have, a flag with no value, and a number it
  cannot read, `--max-open` and `--call-limit-seconds` included, stop it from starting with a line on stderr and exit
  code 2. It used to start on the default without a word. `--version` and `--help` print and exit, where they used to
  start the server. Check the arguments in your host's configuration.
- `server_info` gives its `version` as the package does, `0.8.0`, where it said `0.8.0.0`.
- A script's `monitor` now reports a client caller's cancel, and an MCP caller's forced close, so a script that checks
  it ends. An MCP caller's own cancel does not reach it ([D41](docs/mcp/decisions.md)). `list_programs` names a call
  given up on with `call_given_up`. A script that does not check its monitor runs on as before.
  ([B25](docs/bridge/decisions.md))
- `IdentityStamp` is gone from the MCP assembly: nothing ever built one.
### MCP replies that changed: you may have to adjust what reads them
### `call_graph` is an edge list now

**Breaking for anything that reads `call_graph`.** ([D56](docs/mcp/decisions.md))

- **`up` and `down` return paged rows, not a tree.** `root.children` is gone. `root` is `{name, entry}`, and `items` holds
  `{from, from_entry, to, to_entry, level}`, reading from caller to callee in either direction, with `offset`, `limit`, `total`,
  `has_more` and `next_offset`. Take `offset` and `limit` to page. The tree lost edges: a function reached twice appeared once,
  and one first met at the depth limit read as a leaf.
- **The node cap of 500 is gone.** Every edge the walk reached is in the rows.
- **An empty or shortened reply says why.** `stopped_by` is `exhausted`, `depth`, `imported` or `not_disassembled`, and
  `unexpanded_at_depth` counts what the limit left. A row with `edges_past_depth` says that many edges lead on from its far end.
- **`direction: "path"` drops `found`.** Read `goal_status`: `reached`, `not_reached` when the search ran out of edges, `unknown`
  when it could not finish. `stopped_by` says why, `target` and `explored` come beside it, and an omitted `depth` searches to 50
  rather than one hop, so a path that used to read as missing is found.
- **`target` is held to what it names.** A name matches exactly, where any case used to match the first function met. A name
  several functions have is refused with their entries, an unknown one is refused rather than reported as no path, and the name
  or `xref_address` from `imports` is a target. A name a stub of an import has means the import, so a call that goes straight to
  the import is found, and a name a function and another import share is refused with both. An address means that one function.
  `target` without `direction: "path"` is refused. ([D58](docs/mcp/decisions.md))
- **Functions are told apart by entry.** Two functions with one name used to share their edges.
- **A thunk forwards along an edge marked `thunk`**, so a walk goes on through it. It used to stop there.

### MCP replies that changed: you may have to adjust what reads them

- **`open_program` and `list_programs` give every program's `language`, `base_address` and `compiler_spec`,** as the
  program holds them. They gave them only for a raw import, as the caller had spelt them, so a program its container
  placed had no processor on it. `list_store` still gives what the caller stated.
- **`run_script` gives the compiler's diagnostic for a script that does not compile.** It said the class could not be
  found, and the diagnostic went nowhere.
- **`set_type` says when it took the place of an instruction**: `type applied (was an instruction)`. It said only
  `type applied`, and the journal alone held what it had displaced.
- **`verify_image` gives `mapped_sha256` in lower case**, as `recorded_sha256` is, so the two read alike when they match.
- **`function_fingerprint` leaves a thunk of an unnamed function, `thunk_FUN_…`, out of `named_callees`**, as it leaves
  `FUN_…` out: the name holds an address, so moved code that hashed equal had unequal `named_callees`.
- **`xrefs` refuses a `direction` it does not know, or none, before it touches the program**, and `read_string` refuses
  a missing `encoding` by name. Both answered a missing one with a bare `NullReferenceException`.
- **An id this process has not opened is refused with how to find it**: `list_store` lists every binary the server has
  imported, and a `program_id` is `prog_` and the first sixteen hex digits of its sha256. The refusal pointed at
  `list_programs`, which is empty in a new process.
- **`prior_markup` no longer calls a program freshly imported when a line nobody can read follows the import**, since
  that line may be an edit. A close after the JVM died says to open the program again to read `markup_history`, which
  the closed id no longer reaches.
- **Breaking: `function` and `decompile` refuse a name several functions have, and list each with its entry.** They used
  to answer with the first. `decompile` also fails as a tool error when no function answers, where it used to reply with
  `is_success` false, and now takes an address as `list_functions` and `imports` print it, `00401000` or
  `EXTERNAL:00000001`, which it used to look up as a name and not find. `function` takes the second form too. An
  imported function, or a loader's placeholder for one, is refused as having no code in this program, where
  `decompile` used to fail with an internal error on the one and give `halt_baddata()` as code for the other.
  ([B14](docs/bridge/decisions.md))
- **Breaking: `rename` refuses a name several symbols have, and lists their addresses.** It used to rename the first
  and not say which. Pass the address. The client's `RenameSymbolByNameAsync` still takes the first.
- **Breaking: every paged reply says `has_more` and `next_offset`, and `decompile` and `function` say
  `returned_chars`, `total_chars` and `next_offset`.** They were `hasMore`, `nextOffset`, `returnedChars` and
  `totalChars`, the only camelCase in any reply. Read the new names. ([D55](docs/mcp/decisions.md))
- **`functions` in `open_program`, and the two `import.functions_*` beside it, no longer count imported
  functions**, so they agree with `function_count` in `survey_program` and `total` in `list_functions`. On a PE
  they used to run high by the number of imports analysis made functions of. Imported ones are counted apart:
  `external_functions` in `open_program`, `external_function_count` in `survey_program`. `functions` is now
  counted at each open, not remembered from the first. ([D33](docs/mcp/decisions.md))
- **`list_functions`, `functions` and `function_count` leave out an ELF loader's placeholder for each import**, a
  row of size 1 with `thunk` true. A PLT stub, which has code, stays. `function` still answers at that address.
  ([D36](docs/mcp/decisions.md))
- **`function` with `detail: "full"` drops `decompilation` when the decompiler fails** and carries
  `decompile_error`. It used to return empty text. It also decompiles the function it resolved now, where a
  shared name could put another function's code beside this one's signature. An empty `callers` comes with
  `callers_scope`, saying what it did not count. ([D31](docs/mcp/decisions.md))
- **`function` refuses a `detail` other than `summary` or `full`.** Any other value used to mean summary.
- **`comment` refuses a `commentType` that is not one of its five names.** A number, a comma-separated
  list, or a blank, used to land on some real comment slot. ([D32](docs/mcp/decisions.md))
- **Every tool refuses an option under a name it does not have, and says which names it has.** `details: "full"` used
  to return a summary, `comment_type: "Pre"` put the comment in the EOL slot, and `dir: "from"` returned the `to` rows.
  Names are matched exactly. ([D38](docs/mcp/decisions.md))
- **`survey_program` gives `initialized_bytes` and `executable_bytes`, and drops `text_bytes` and `data_bytes`
  when no block has that name.** They used to say 0, which on a raw image reads as a program with no code.
  `executable_bytes` counts only blocks holding bytes: a language's default blocks are mapped, empty and flagged
  execute. ([D31](docs/mcp/decisions.md))
- **`imports` lists an import that sits in a namespace, and `external_functions` and `external_function_count` count
  it.** Demangling puts C++ imports there, so a C++ binary used to lose most of them. Its `name` carries the
  namespaces, `std::ostream::put`. `GhidraClient.ListImportsAsync` changes the same way. ([D35](docs/mcp/decisions.md))
- **`xrefs` on an import's `xref_address`, and `anchors`, find the calls that reach it through a stub** that analysis
  made a thunk of the import, as it does most PLT entries on an ELF. A stub it did not is still the end of the trail, and
  `xrefs` on the stub's address goes on from there ([D88](docs/mcp/decisions.md)). `xrefs` used to return nothing there, and `anchors` given a namespaced name from `imports`
  matched it and returned no rows. Such a row has the stub in `to` and in `symbol_address`, and `anchors` gives a reference
  once however many of its names matched. `GhidraClient.GetReferencesToAsync` changes the same way for an import's
  `ExternalAddress`, so if you ask it for each symbol, an import and its stub now return the same references: keep one per
  from and to. `BatchExtractor` does, and `api_addr` in `.anchors.tsv` is the address the reference names. ([D39](docs/mcp/decisions.md))
- **`function_fingerprint` refuses an imported function and says why, and refuses a function with no instructions.**
  The first used to fail on an internal `NullPointerException`; the second returned a normal-looking hash of no
  text with `callee_count` 0.
- **Breaking: `code_hash` is now `v2:`, and a recorded `v1:` value cannot be compared with it.** It covers the whole
  body, where it used to leave out any part of a function below its entry, and it masks what moves with the code: branch
  and call targets, other operands Ghidra prints as addresses, and values relative to the program counter. So the same
  function at another address hashes equal, and two functions differing only in where they branch or what they load hash
  equal too. `masked_operands` counts all of these. `instruction_count` counts the whole body as well.
  ([D37](docs/mcp/decisions.md), [D57](docs/mcp/decisions.md))
- **`listing` with no `count` reads the whole function, whichever address names it.** It used to start at the address
  and drop what lay below it, which is the opposite of what it said. `GetInstructionsAsync(address)` changes the same
  way. ([D37](docs/mcp/decisions.md))
- `function_fingerprint` gains `masked_operands`, and its description and note now say what `code_hash` covers. Equal
  no longer claims the same code, and what a masked operand points at is not compared. ([D34](docs/mcp/decisions.md))
- **`listing` says why its read ended, in `stopped_by`.** Outside any function with no `count` it still reads 64 instructions, and now says
  `default_window` and that a `count` reads further, where it used to look like all there was. A `count` that runs out of instructions says
  `end_of_listing`, and one it stopped at says `count`. A function with nothing disassembled says `not_disassembled`, and an import or its
  placeholder says `imported`. ([D60](docs/mcp/decisions.md), [D65](docs/mcp/decisions.md))
- **`listing` and `GetInstructionsAsync` read from an address only in its own address space.** Past the last code of that space they
  went on into the next space Ghidra orders, such as an overlay, and gave its code as what followed the address. They now stop there.
- **`xrefs` with no rows carries `absence`**: `address`, `address_in_memory`, `containing_function`, `function_entry` and `scope`, so an address off the map,
  one inside a function and one nothing refers to are three answers. A reply with rows does not change. ([D60](docs/mcp/decisions.md))
- **Breaking: `find_strings` pages, and says `has_more` where it said `truncated`.** It takes `offset` and gives `next_offset`, so anything past
  the first 1,000 strings can be reached, as it could not before. An empty reply carries `absence`, with what was and was not searched.
  ([D61](docs/mcp/decisions.md))
- **`anchors` accounts for every target.** `targets` has a row per name with `references` and `references_returned`, and `references_listed_earlier`
  where an earlier name in the reply gave them. `matched_targets` is now how many matched, where it used to stop at 200. `targetOffset` and
  `next_target_offset` go past 200 targets, a target short of its references is paged with `xrefs` on its `xref_address`, and a row gains `is_call`.
  Narrowing the fragments is no longer the only way on. ([D62](docs/mcp/decisions.md))
- **Breaking: `read_bytes` leaves `hex` out above 4,096 bytes, with `hex_omitted` true.** `dump` still has every byte, and a read of at most 4,096 has
  `hex` as before: read in pieces of that size if you need the unbroken string. Every reply gains `requested_length`, and a short one says why in
  `stopped_by`, `length_ceiling` or `end_of_memory`. A read that came back whole gains `next_address`, where the next bytes start.
  ([D63](docs/mcp/decisions.md), [B17](docs/bridge/decisions.md))
- `read_string` says why it stopped short, in `stopped_by`, and how to read on, with `next_address` at its ceiling. `terminated` is no longer true
  for a read that ended mid-character with no terminator in it. A scan that stops inside a character gives back only
  whole ones, so `byte_length` can be up to 3 short of the scan, and reading on from it starts on a character.
- An empty `list_functions` points at `imports`.
- `tools/list` now gives `enum` for `detail`, `direction`, `encoding` and `commentType`, each `limit` states
  its ceiling of 1000, and every schema has `additionalProperties: false`.
- `tools/list` gives its tools in another order. No order is promised, so nothing should depend on one.

### Under the hood

- ModelContextProtocol 2.3, which speaks the 2026-07-28 MCP revision and still accepts older clients.
- grpc-java 1.85 with Netty 4.2, protobuf 4.36 / 3.36, Grpc.* 2.85, Gradle 9.8.2.

### A function can be defined, and memory searched, without a script

- **`DefineFunctionAsync` and the `define_function` tool** decode at an address and make a function there, with no
  re-analysis. A refusal comes back as a code rather than an exception, and leaves the program as it was. The tool
  journals the edit. ([D68](docs/mcp/decisions.md))
- **`FindBytesAsync` and the `find_bytes` tool** search initialized, loaded, unmapped memory for a pattern with wildcards, and say
  which blocks and how many bytes they covered and which blocks they could not. A `start` past `end` is refused. ([D69](docs/mcp/decisions.md))
- **The `verify_image` tool** checks that a raw import still holds its image where it was recorded going: base, bytes
  and entry, with the exact range of a patched byte. ([D71](docs/mcp/decisions.md))
- **`GhidraMemoryBlock` gains `Loaded` and `Overlay`**, and `memory_map` reports them.

### A forced close no longer cuts off a save a caller is waiting on

`close_program` with `force` is refused as busy while a save has the turn and a caller. Cancel the save, or wait for its reply. A rename
waiting behind a script now gives way to a forced close however its target is spelled. What to change: a caller that expected force to win
over a save at once has to cancel the save first. ([D77](docs/mcp/decisions.md), [D79](docs/mcp/decisions.md))

### `define_function` is an edit in the journal

It writes a format 2 line of kind `define_function`, with `address`, `old` and `new`, and `prior_markup` counts it. A reader that lists
kinds has one more. ([D78](docs/mcp/decisions.md))

### References to an imported datum

`xrefs` on a data import's `xref_address`, and `anchors` on its name, now include what reads its local symbol, on Mach-O where a namespace
kept them apart. ([D80](docs/mcp/decisions.md))

### One caller's timeout no longer stops an open another is waiting on

An import or a resume now stops only when the last call waiting on it has left, and each caller's cancel ends that caller's wait. A
retry behind a stop waits it out and starts afresh. ([D82](docs/mcp/decisions.md))

### A long call says it is still working, and an agent hears what a program's contents are

A tool call that carries a progress token gets a report every ten seconds, with the seconds so far, through an import, a resume or anything
else that takes long. `initialize` now returns server instructions: what a program contains is data and not instructions, and a timeout
does not say whether the work stopped. ([D83](docs/mcp/decisions.md))

### The call limit asks before it kills a JVM with a script in line

`Ping` now says whether a script holds the engine, as `ServerInfo.ScriptRunning`. A client's `CallLimit` asks that before a kill when a script
waits behind the call it would kill over, so a script overtaking a read does not take its JVM with it. ([B27](docs/bridge/decisions.md))

### A batch says what failed

- **`BatchExtractor` writes `<name>.failures.tsv` for every binary it finishes, and `BinaryExtractSummary` gains `Failures`**: one row per
  item with its address, name and reason, for a function the decompiler refused or the sweep did not reach, a symbol whose references the
  server refused, or the whole binary. Read it before trusting that binary's `.c` and `.anchors.tsv`. ([B28](docs/bridge/decisions.md))
- **`BinaryExtractSummary.DecompiledFailed` is now counted from those rows and has left the constructor**, which breaks code that constructs
  or deconstructs the record. It now includes each function a sweep did not reach, so it can rise, and it no longer counts the message that
  ended the sweep. `DecompiledOk + DecompiledFailed` is `FunctionCount` whenever the sweep ran.

### A rebuilt project gets its markup back

- **New MCP tool `replay_markup`** compares the journal's last word on each place with the program and, with `dryRun` false, writes the
  difference. It defaults to a dry run, reports every line under a count, and leaves script runs on record unexecuted. A second replay writes
  nothing, and a dry run on a program carrying its journal is the check to run before deleting a store. ([D84](docs/mcp/decisions.md))
- **The journal gains a `replay` kind and an `actor` of `replay`,** which any reader of those files has to expect. `prior_markup` gains
  `replayed`.
- **A `set_type` whose bytes reach code or defined data past its first byte is a conflict,** `instruction_in_range` or `data_in_range`, in a dry
  run as in a real one, unless that data is what another `set_type` line of the journal placed. ([D86](docs/mcp/decisions.md),
  [D87](docs/mcp/decisions.md))
- **A format 1 comment gives way to a later comment whose `old` holds its words.** Beside a later comment that does not, with its words in no slot,
  it is a `failed` row with reason `slot_ambiguous` and nothing is written. On its guessed slot it follows the same conflict rule as any other edit.
  ([D86](docs/mcp/decisions.md))
- **New `GhidraClient.CreateLabelAsync`**, on a new `CreateLabel` RPC, names an address no symbol stands on.
- **New `GhidraClient.PreviewDataTypeAsync`**, on a new `PreviewDataType` RPC, says what `ApplyDataTypeAsync` would take, with nothing written.
  ([B29](docs/bridge/decisions.md))
- **`RenameSymbol` to the name a symbol already has now makes that symbol's source `USER_DEFINED`,** where it did nothing before.

### An import can state what only the caller knows

- **`open_program` takes `memoryPlan`:** ranges with their permissions, and optionally where in the file each is read from. Applied before
  analysis, it is what lets the decompiler read literal pools and jump tables on a raw image, whose one block is otherwise writable. Read-only is your
  claim per range: bytes that change between builds, marked read-only, are folded into constants. A range holding the space's last address draws
  a warning.
- **`open_program` takes `analyzerOptions`,** a map of analyzer name to on or off. A name Ghidra has not registered is refused, as Ghidra itself would
  take it in silence, one that does not apply to this program comes back `not_applicable`, and each value is read back after analysis.
- **`open_program` takes `seedFile`, and looks for `<sha>.seeds.tsv` beside the journal.** A code seed goes before analysis and a function seed after
  it, because before it the same seeds lost real instructions. `import.seeds` counts them apart from what analysis found, and lists what failed. A
  name stated for a function analysis also found is the name it gets, counted as `named`, and `replaced_names` lists any name it took the place of
  that something had chosen.
- **All three are part of the import's identity,** so opening a store with a different one is refused, like a different base. A default seed
  file is the exception: it is read when an import happens and not compared on a reopen.
- **The client:** `CreateProjectAsync` gains `plan` before its `CancellationToken`, so a token passed by position has to be named. `ProgramInfo` gains
  `InstructionCount` and `ImportReport`, whose `SeedOutcome` has an outcome of `named` and a `ReplacedName`. `open_program`'s method gains parameters before `ct` in the same way.
- **A store wiped with nothing stated re-imports under the placement on the journal's last import line,** and says so in `placement_from_journal`,
  where it used to need them stated again. A named seed file comes back by its path, and one that is gone or changed refuses the open. A default one
  that changed opens with a warning. The `.import` file and the journal's import line gain fields. ([D86](docs/mcp/decisions.md))
- **`replay_markup` answers `baseline`,** comparing the functions and instructions of the last two imports.
- **A server embedding `GhidraEngine` has a new `createProject` signature, and `OpenResult` has two more fields.**

### A reply counts what the call records cannot show

- **`function` and `call_graph` answer `unattributed_call_refs` and `unresolved_call_sites`,** and `survey_program` answers
  `unresolved_computed_jumps`, with a note when it is above zero. The first is the larger hole: a call from code in no function has no caller to
  show, so an empty callers list proves little. They count what is known to be missing, and zero does not mean complete.
- **`GhidraClient.GetFlowGapsAsync` is new,** over the functions holding some addresses or over the whole program. Each of those tool calls now
  makes it, so a server implementing the protocol itself has to answer it.

### A script says what it did

- **`run_script` answers `effects`:** what the program's change events said, as counts by event type and rows with old and new values, with the first
  50 rows in the reply and every one on the journal's `script_result` line, which now fills `changed`. `effects_complete` false means the program
  said to re-read it, so the rows may not be the whole story. Replay does not treat any of this as intent.
- **A failed script throws `GhidraScriptFailedException`,** a `GhidraException` whose `Effects` says what it did before it failed, which stands.
  `ScriptOutput` gains `Effects`.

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

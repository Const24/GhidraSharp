# Changelog

What changed in each release, and what you have to do about it. The reasoning behind a change lives
in [`docs/`](docs/) — this file states, and links.

## 0.8.0 — not published

The client, the server and the MCP tool move together in this release: a client of this version refuses a server that speaks
an older wire at its first call other than `Ping`, so update the server with the client. The MCP tool carries its own server
from this release, and the GitHub Release attaches no server zip: the server comes in the `Const24.GhidraSharp.Server` package
for a library, and inside `Const24.GhidraSharp.Mcp` for the tool.

### What you have to change

#### Platform and launch

- **The client and the server package target `net10.0` only.** .NET 8 leaves support on 2026-11-10; projects on .NET 8 stay
  on 0.7.x.
- **Ghidra 12.2 needs JDK 25.** The server jar runs on JDK 21 and 25; the requirements name the JDK per Ghidra version.
- **The server has no built-in Ghidra path.** A launch with neither `GhidraInstallDir` nor `GHIDRA_INSTALL_DIR` fails, and so
  does a `GhidraInstallDir` with no `Ghidra` folder in it.
- **A Release build needs a git checkout, and the server's Gradle build needs `GHIDRA_INSTALL_DIR`.** A Release build of the
  client or the MCP server, which `dotnet pack` and `dotnet publish` make unless told otherwise, sets
  `ContinuousIntegrationBuild`, and stops with an error outside a git checkout, as in an unpacked source archive: build and pack
  from a clone. A Debug build does not ask for one, except under GitHub Actions, where `ContinuousIntegrationBuild` is always
  set. The Gradle build has no built-in Ghidra path either, and fails at configuration, whatever the task, `test` included,
  when `GHIDRA_INSTALL_DIR` is unset or names no Ghidra install.
- **A pack needs the changelog's newest heading dated.** `dotnet pack` of the client, the server package or the MCP tool, in any
  configuration, stops with an error unless the newest heading of `CHANGELOG.md` is `## X.Y.Z — YYYY-MM-DD`, with the package's
  version, a prerelease's with its suffix, and a date the calendar has. The heading is the file's first line that starts `##`
  after at most three spaces, so a pack also refuses a line above it that starts `<`, a fence, a quote, a list item holding a
  heading, or an underline. A tree whose heading still says `not published` packs with `-p:ReleaseRehearsal=true`, which turns
  the check off and puts warning `GHS0001` in the pack's output: do not push what it packs.
- **`GhidraServer.StartAsync` returns once the JVM it spawned has answered.** It reads the port from the server's stdout and
  pings under `StartupTimeout`, so Ghidra's load is paid at the start, across a whole `GhidraServerPool` at once. If 120 seconds
  is short on a slow machine, raise `StartupTimeout`. A Ghidra that cannot load fails the start, and so does a server older than
  this client (see The client below). ([B24, B52](docs/bridge/decisions.md))
- **`dotnet publish src/GhidraSharp.Mcp` builds the Java server, and needs `GHIDRA_INSTALL_DIR` and `JAVA_HOME`.** It lays the
  server in `ghidrasharp-server/` beside the dll, with an argfile naming those copies, so a published copy runs on its own and a
  rebuild of the checkout cannot change it. Point a host at it with `--server-dir <copy>/ghidrasharp-server --ghidra <install>`,
  and drop any `--argfile` into a checkout's `server/build`. A `GHIDRASHARP_SERVER_DIR` in the host's environment wins over the
  folder beside the dll. ([D29, D30](docs/mcp/decisions.md))
- **A candidate of a release packs under `-p:VersionSuffix=rc.N`.** With `-p:ReleaseRehearsal=true` beside it, a pack of the
  client, the server package or the MCP tool is `X.Y.Z-rc.N`, and the tool installed from it reports that version; 0.7.x
  ignored the switch. No file changes for a candidate, and the Java server's own version keeps `X.Y.Z`. Without the rehearsal
  switch such a pack needs a heading of its own, `## X.Y.Z-rc.N — YYYY-MM-DD`. A candidate's pack builds: with `--no-build`
  after a build of another version, a pack stops with an error rather than name one version around an assembly of another.
  Each candidate that is handed out takes a new N, since a packages folder keeps the first package of a version it was given,
  and `source_revision` in `server_info` says which pack answered. ([D163, D165](docs/mcp/decisions.md))
- **`dotnet pack src/GhidraSharp.Mcp` needs `./gradlew installDist` run first, and again after a change under `server/` or
  `proto/`.** The tool's package carries that distribution's jars, and a pack of it or of the server package stops with an
  error unless `server/build/install/ghidrasharp-server/lib/` holds this version's server jar, built from the checkout's
  server sources as they were last committed. Pack with `dotnet pack`: it publishes into a folder of its own, so nothing an
  earlier publish or build left behind reaches the package, and `dotnet msbuild -t:Pack`, which publishes a server with an
  argfile naming this machine's Ghidra into the folder it packs, stops with an error. ([D162, D165](docs/mcp/decisions.md))
- **The Java server runs in a folder of its own, not in your process's working directory.** A start writes a small jar that
  carries the classpath into `ghidrasharp-launch` under the user's local application data, or into the folder the new
  `GhidraServerOptions.LaunchDirectory` names, makes a folder of the JVM's own there, `jvm-<hex>`, and runs java in it. A
  file a request names means what it did: the client of a started server sends each one by its full path, taken against your
  working directory. What moved is what java resolves itself: a file a JVM option names relatively, as
  `-Xlog:gc:file=gc.log` does, and a relative path a script reads or writes, one in its arguments among them.
  `RunScriptAsync` sends a script's arguments as given, so a script handed `in/data.bin` read it from your working directory
  and now looks for it in the folder java runs in. Name such a file by its full path. A start takes a launch folder in which
  a new folder can be made, on Windows one whose path has at most 234 characters: for any other, and where the jar cannot be
  written, it throws `IOException` before java runs, naming the folder and the option that moves it. A client from `Connect`
  or `FromChannel` sends paths as given, as before, so one you connect to a server you started yourself now names a relative
  path in the folder that server runs in: use the server's own `Client`, or send full paths.
  ([B55, B70, B71](docs/bridge/decisions.md))
- **What a JVM writes where it runs stays in its folder, and on Windows its temp folder is in it.** A start hands java `tmp`
  in the JVM's folder as `TMP` and `TEMP`, which java reads on Windows alone: what the JVM, Ghidra or a script puts in the
  temp folder there, which 0.7.x left in the one your process has, is in `tmp`, and goes when the `GhidraServer` is
  disposed, which now waits for the JVM to exit. Elsewhere a JVM's temp folder is the system's, as before. What the JVM
  writes in its folder stays there after the dispose, the folder with it: a crash's `hs_err_pid<pid>.log`, which the new
  `GhidraServerDiedException.CrashReport`, the exception's message and a start that fails on it name; the `.mdmp` dump a
  crash writes on Windows under `-XX:+CreateCoredumpOnCrash`; and a file an option or a script names relatively. A
  `-XX:ErrorFile` of your own in `JvmArgs` still wins. A start also removes from the launch folder the jars and the JVM
  folders no start has used for seven days, but the folder of a server not yet disposed.
  ([B69, B70, B71](docs/bridge/decisions.md))
- **The server prints one more line, and a start waits for it.** Started with its classpath in that jar, the server prints
  `[GhidraSharpServer] classpath from <name>.jar: <n> entries` before the line that says it listens, having written the jar's
  classpath into `java.class.path`, where Ghidra looks for its classes. A start that reads the second line without the first
  throws `GhidraServerTooOldException`. That is a server from before 0.8.0, which this release refuses by its wire anyway
  (The client, below), and a main class of your own that a start runs from an argfile: have it do both, as `LaunchClassPath`
  in the server does.
  ([B55](docs/bridge/decisions.md))

#### The client

- **A client refuses a server that speaks an older wire before its first call.** `GhidraClient.Connect`, `FromChannel` and
  `GhidraServer.StartAsync` with a port used to take a 0.7.0 server, which read an import plan's fields as nothing and reported
  the import as done. Now the first call other than `PingAsync` throws `GhidraServerTooOldException` with nothing sent, and so
  does `GhidraServer.StartAsync` given a port. A start given no port fails a 0.7.0 server as it did before, with
  `InvalidOperationException` on the port 0 that server names, so code that tells its user to update the server catches both.
  Use the server of the client's version, which the `Const24.GhidraSharp.Server` package of that version carries.
  `PingAsync` still answers, so `ServerInfo.ServerVersion` can be read from the refused server. A server newer than the client is taken.
  ([B52](docs/bridge/decisions.md))
- **On Windows a start refuses a command line java would not take, before it runs java.** The jars are no longer on that
  line (What is new, below), and what is left can still not fit it: a java under a folder the machine's ANSI code page cannot
  write, a JVM option holding a character that code page lacks, from `JvmArgs` or an argfile, and options that make the line
  longer than 32,766 characters throw `InvalidOperationException` naming the text, or the length, and what to change. The
  first used to fail as a server that exited before listening, on java's `could not find java.dll`; the second reached java as
  another text; the third failed as `Win32Exception` with error 206. `GhidraServer.MeasureCommandLine` answers the same with
  no process started. ([B53, B55](docs/bridge/decisions.md))
- **A start refuses three launches that java would run and Ghidra could not work from, before it runs java.** A server or a
  Ghidra under a folder whose name holds the character that parts a classpath, `;` on Windows and `:` elsewhere, where Ghidra
  finds none of its classes; a Ghidra install under a path that holds `!`, which Ghidra's own launchers refuse and where it
  finds no language; and on Windows a Ghidra install whose path is longer than 204 characters, which puts its decompiler past
  the 259 characters Windows starts a program by, so that no program opens. Each throws `InvalidOperationException` naming the
  path and where to move it, from `GhidraServer.StartAsync` and from `MeasureCommandLine`. The first failed in 0.7.x on java's
  `Could not find or load main class`, and the third as `Win32Exception` with error 206, long before that length.
  ([B55](docs/bridge/decisions.md))
- **On a client from `Connect` or `FromChannel`, the first call other than `PingAsync` waits at most two minutes for the server
  to say which wire it speaks,** and then fails with a `GhidraException`. A server someone else started loads Ghidra under its
  first `Ping`: where that takes longer, await `PingAsync` first, which waits as long as its token allows, and the call after it
  asks nothing more. A client from `GhidraServer.StartAsync` has asked already, under `StartupTimeout`.
  ([B52](docs/bridge/decisions.md))
- **A custom server or test double that answers `Ping` must set `wire_revision` in `PingReply`** to at least
  `GhidraClient.WireRevision`, which is 2 in this release, or every other call is refused. ([B52](docs/bridge/decisions.md))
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
  `ExitCode`, `LastOutput`, `Server`, `KilledFor` and `CrashReport`, the crash report its JVM wrote. One still running that
  does not answer says that. Code reading the old message has to change. `GhidraException` is no longer sealed.
  ([B21, B69](docs/bridge/decisions.md))
- **A server older than this client throws `GhidraServerTooOldException`,** a `GhidraException`, wherever the client finds
  one: first at the wire revision above, and past it, for a server that reports this client's wire but lacks part of it, at an
  RPC the server lacks, an open by hash it answered without the hash, callees without their entries, a function with no body,
  a read that does not say where it goes on, a `ReadDataAsAsync` answered with what the program holds, and a `FindBytesAsync`
  match that comes without its bytes. A catch of `GhidraException` still takes it; code that asks for exactly `GhidraException`
  there has to change. ([B34, B42, B52](docs/bridge/decisions.md))
- **A failed script throws `GhidraScriptFailedException`,** a `GhidraException`, from `RunScriptAsync`, where it threw
  `GhidraException` itself. A catch of `GhidraException` still takes it; code that asks for exactly `GhidraException` there has
  to change.
- **A type no name or spelling resolves throws `UnknownDataTypeException`** from `ApplyDataTypeAsync` and
  `PreviewDataTypeAsync`, a `GhidraException` carrying `DataType`, where they threw `GhidraException` itself; their other
  refusals still do. A catch of `GhidraException` still takes it; code that asks for exactly `GhidraException` there has to
  change. ([B63](docs/bridge/decisions.md))
- **`CreateProjectAsync` takes `plan` before its `CancellationToken`,** so a token passed by position has to be named. The
  signature of 0.7.0 is gone, so code compiled against 0.7.0 that calls it has to be rebuilt.
- **`ListLanguagesAsync` has a second overload, so the compiler no longer infers a delegate from its name alone:**
  `var list = client.ListLanguagesAsync;` fails with `CS8917`. State the type,
  `Func<string?, CancellationToken, Task<IReadOnlyList<GhidraLanguage>>> list = client.ListLanguagesAsync;`, or write a
  lambda. Its calls compile as they did, and code compiled against 0.7.0 that uses it needs no rebuild for it.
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
- **`BatchExtractor` names a binary's files by the SHA-256 of its bytes,** where it used the input's file name:
  `BinaryExtractSummary.OutputStem` is that hash, and `index.tsv` in the output folder has a row for each input path that
  says which hash is its. Code that built a file name from the input's name reads `OutputStem` or the index. Two paths with
  the same bytes are analyzed once and share their files, so `PoolProgress.Total` counts distinct binaries; a path that
  cannot be read has a row of the index, an empty `OutputStem` and no failures file. The first line of a `.c` names the
  hash. A binary whose bytes change between the start of the run and its import fails, as the hash would name other
  bytes than were analyzed. A path given twice has one row, the later, and two spellings of a path that differ in case
  alone are one path where its folder folds case; one file reached by two paths, as through a link, has a row for each.
  A `null` path throws `ArgumentException` before anything runs, and a cancel that comes once every binary is done does
  not stop the run. ([B47, B50](docs/bridge/decisions.md))
- **`GhidraServerPool.ForEachAsync` checks its token before each item only,** so a cancel once the last item has started
  reaches only the bodies still running, and a batch none of them throws for returns its results, where it threw
  `OperationCanceledException`. ([B50](docs/bridge/decisions.md))
- **`BatchExtractor.RunAsync` refuses a second run into an output folder a run is writing into,** with an `IOException`
  that names the folder, where the two used to lose each other's rows of `index.tsv`. Give each of two runs at once a
  folder of its own. A run leaves `.batch.lock` in the folder. ([B51](docs/bridge/decisions.md))
- **`ListImportsAsync` lists an import that sits in a namespace,** as demangled C++ imports do, with the namespaces in its name:
  `std::ostream::put`. ([D35](docs/mcp/decisions.md))
- **`GetInstructionsAsync(address)` reads the whole function, whichever address names it,** and reads only in that address's own
  space. ([D37](docs/mcp/decisions.md))
- **A raw import with a stated entry where no instruction decodes is refused.** Pass the first instruction, not a vector table's
  address. A raw import marks only the blocks holding the file as executable, and an image with no code lists no function at its
  base. A language stated for a file with a format of its own does not make it a raw import, and `ProgramInfo.RawImage` says which
  loader placed a program. Projects imported before this keep what was done to them. ([D67, D75](docs/mcp/decisions.md))
- **A server embedding `GhidraEngine`** has new signatures for `createProject`, which takes an `ImportPlan`; for `open`, which
  takes the binary's `programSha256`; for `listLanguages`, which takes `compareVariants`; for `runScript`, which takes a
  `BooleanSupplier` that says the call was canceled; and for `dataAt`, which takes a data type, with the program's own item when
  it is empty. The engine implements `scriptRunning()`, which `Ping` reports, and answers the new RPCs below. The MCP tools call
  `GetFlowGaps` from `open_program` on an import, `function`, `call_graph` and `survey_program`. `GhidraSharpServiceImpl`
  answers `Ping` with the wire revision from the `wire-revision` resource of its jar, and does not load without it; register the
  service as `GhidraSharpServiceImpl.definition(engine)`, as the server does, so that a `LinkageError` reaches the client with
  its cause. Records gain components:
  - These keep no constructor of their 0.7.0 shape, so an engine that builds them has to pass the new components:
    - `OpenResult`: `compilerSpec`, `createdWith`, `entry`, `rawImage`, `instructionCount`, `importReport` and `pathInProject`.
    - `FunctionSummary`: `callEntries`, `thunkTargetName`, `thunkTargetEntry` and `body`.
    - `ReferenceSummary`: `tailCall`.
    - `BytesResult`: `nextAddress`.
    - `InstructionInfo`: `maskedRepresentation`, `stackVariables`, `constants` and `operands`.
    - `FunctionDetailInfo`: `thunkTargetEntry`.
    - `MemoryBlockInfo`: `fileBacked`, `loaded` and `overlay`.
    - `FoundStringInfo`: `charset` and `length`.
    - `FindStringsResult`: `searchedStrings` and `blocksWithoutStrings`.
    - `ScriptResult`: `stack` and `effects`.
    - `ApplyDataTypeResult`: `resolved` and `displaced`.
    - `ImportInfo`: `slotAddress`.
  - These keep their 0.7.0 constructor, so an engine that still calls it compiles and gives each new component a default, an
    empty list, `false`, or `-1` for `skippedBytes`; pass the new components to answer with them:
    - `DecompileResult`: `ambiguousEntries`, `noFunction` and `inputs`.
    - `FunctionDetailResult`: `ambiguousEntries`.
    - `InstructionsResult`: `skippedBytes`.
    - `LanguageInfo`: `notDecoded`.
- **`GetDataAtAsync` says `Defined` false on undefined bytes,** for the one-byte item of type `undefined` Ghidra answers with
  there, as its documentation always said. Code that took `Defined` true with `DataType` `undefined` to mean undefined bytes has
  to change; a check on the type name still works. ([D106](docs/mcp/decisions.md))
- **`.anchors.tsv` names an import's row by the name `ListImportsAsync` gives it**, namespaces and all, so a C++ import's rows
  read `std::ostream::put` where they read `put`. A fragment is matched against that name too, so `ostream::put` finds the
  import, and an address two names lead to is one anchor, under the import's name.
- **`AnchorOptions.DefaultApis` names file I/O, crypto, registry and socket calls, and nothing else.** It also held the
  prefix of one device family's own API, which a batch matched inside every name and which no common data path has. A batch
  that wants that family's calls in `.anchors.tsv` names them beside the default set:
  `Apis = [.. AnchorOptions.DefaultApis, "<prefix>"]`. ([B64](docs/bridge/decisions.md))
- **A `.java` script compiles without the other files in its folder,** through `RunScriptAsync` and through `run_script` with
  `scriptPath`. A class it took from another `.java` file beside it is refused with `cannot find symbol`: move that class into
  the script's own file. A `META-INF/MANIFEST.MF` in the folder no longer applies to it. A `.properties` file beside it still
  answers its `ask` calls, and `getSourceFile()` still names it. ([B37](docs/bridge/decisions.md))
- **A decompile sweep no longer keeps the server to itself.** `DecompileManyAsync` holds the engine for one function at a
  time, so other calls on that server are answered between two functions, an edit or a close among them. A sweep whose
  program is closed under it ends with a failure that has no `EntryPoint`, and a function removed meanwhile has a failure
  at its entry; one renamed meanwhile is decompiled under its new name. Do not close or reopen the program until the sweep
  has ended, and edit during one only if a mixed result is acceptable. ([B45](docs/bridge/decisions.md))

#### The MCP server

- **The tool carries its own Java server: remove `--server-dir`, `--argfile` and `GHIDRASHARP_SERVER_DIR` from a 0.7.x host
  entry.** `dotnet tool install`, `update` and `execute` bring both halves in one package, and a start finds the server in
  `ghidrasharp-server/` beside the tool's dll with no flag. The 0.7.x tool carried none, so its install names one through
  `--server-dir`, `GHIDRASHARP_SERVER_DIR` or `--argfile`, and a server so named still wins over the tool's own. After
  `dotnet tool update`, the first call that starts a server, such as `open_program`, fails under such an entry: the error names
  the 0.7.x server and what chose it, `server_info`'s `server_wire` check fails it, and its remedy is to leave the flag out or
  unset the variable. `--server-dir` stays as the way to run another server than the tool's own.
  ([D162](docs/mcp/decisions.md), [B52](docs/bridge/decisions.md))
- **The GitHub Release attaches no `ghidrasharp-server-<version>.zip`.** What was unzipped from it is the `ghidrasharp-server/`
  folder the `Const24.GhidraSharp.Server` package lays next to an app, and the one `./gradlew installDist` builds from source;
  the launchers for running a server by hand are in both, and not in the tool's own folder, which holds the jars alone. The
  client's messages for a server not found, not reachable or too old name that package and no download.
  ([D162, D165](docs/mcp/decisions.md))
- **The command line is strict.** An argument that is not one of its flags, a bare word such as `stdio` included, a flag with no
  value, and a number it cannot read or one too small for its flag, such as `--max-open 0`, stop it from starting, with a line
  on stderr and exit code 2. 0.7.0 skipped each of them and started on its defaults. `--version` and `--help` print and exit,
  where they started the server. Check the arguments in your host's configuration.
- **`program_id` is `prog_` and the first sixteen hex digits of the binary's sha256,** not `prog_<n>`, and an import after the first adds a
  dash and its tag (see below). Read it from `open_program`. An id this process has not opened is refused, and the refusal
  says how to find it in `list_store`. ([D52, D123](docs/mcp/decisions.md))
- **An open stating another placement opens another import instead of being refused.** A `languageId`, `baseAddress`,
  `entryPoint`, `memoryPlan`, `analyzerOptions` or `seedFile` the binary's first import was not made with imports a program
  beside it, `prog_<16 hex>-<tag>`, in `<aa>/<sha>-<tag>/` in the store, with its own journal `<sha>-<tag>.jsonl` and default
  seed file `<sha>-<tag>.seeds.tsv`. `import_tag` in `open_program`, `list_programs` and `list_store` is the tag, null for the
  first import. The first import keeps its id, its folder and its journal, an open stating nothing or what it agrees with
  still opens it, and the same placement stated again reopens its import. A language, base or entry the caller left to
  the container or the loader agrees as what the import came to, the value `list_store` gives, so stating that back
  reopens the program. Code that took the refusal as the answer gets a second program.
  ([D123, D125, D144](docs/mcp/decisions.md))
- **`language` and `base_address` in `open_program` and `list_programs` are what the program holds,** its language id and its
  image base in lowercase hex with no `0x`, where they gave what the import stated, and null when it stated none. Code that read
  null as left to the container, or compared `base_address` with the text it passed, has to change. `entry_point` still gives
  what the import stated.
- **`PersistStore` and `MarkupJournal` take a store key where they took a sha256.** The key is the sha256 for a first import
  and `<sha256>-<tag>` for an import after the first, so a sha passed as before still names the first import; a parameter named `sha256` is
  named `key`, and a named argument has to change. `PersistStore.KeyFor`, `Sha256OfKey` and `ImportTagOfKey` convert, and
  `ProgramSession.StoreKey` is a session's. `PersistStore.SaveImport` takes `analyzedByServer`, `importedAs` and `importedBy`,
  all optional. The `SessionManager` constructor takes a `MarkupJournal` after `resolver`, then `environment` and `client`, both
  optional, so a call with the four arguments of 0.7.0 has to pass a journal. ([D123, D124](docs/mcp/decisions.md))
- **A program's JVM that answers nothing for 30 minutes while a call waits on it is killed,** and the reply says which call was
  waiting and what went. Any answer starts the count again, and a script being waited on is not counted. If a call of yours can
  rightly take longer, raise `--call-limit-seconds`, or set 0 for no limit. ([D47, D51](docs/mcp/decisions.md),
  [B27](docs/bridge/decisions.md))
- **Every reply is snake_case.** `has_more`, `next_offset`, `returned_chars` and `total_chars` replace `hasMore`, `nextOffset`,
  `returnedChars` and `totalChars`. A `markup_history` row gives the journal's camelCase fields in snake_case too, such as
  `engine_version`, `script_path` and `stdout_bytes`; the journal file keeps the names it was written with. A memory plan given
  back by `open_program`, `list_store` or `markup_history` says `file_offset` for the `fileOffset` that `open_program` takes.
  ([D55](docs/mcp/decisions.md))
- **Every tool refuses an option under a name it does not have,** and says which names it has, first the one nearest the name
  given where one is near, as `(nearest: 'nameFilter')` for a `nameContains`. So does a `memoryPlan` entry for a field it does
  not have, matched in any case as the entry binds it, where a `file_offset` was dropped and left an unmapped
  range with no bytes. `detail`, `direction`, `commentType` and `encoding` list the values they take in an `enum`, and the tool
  refuses an unknown value and names the ones it takes, where `function` in 0.7.0 answered an unknown `detail` as `summary` and
  `comment` took `1` or `Eol,Pre` as a `commentType`. A client that validates a call against `tools/list` sends only a
  spelling the `enum` lists and refuses any other itself, `FULL`, `eol` or `UTF8` among them, which 0.7.0 had no `enum` to
  refuse by: write a value as its `enum` lists it. Every schema in `tools/list` has `additionalProperties: false`, as does the
  schema of a `memoryPlan` entry. Each `limit` states its ceiling of 1000, and no order of tools is promised.
  ([D32, D38, D118, D160, D229](docs/mcp/decisions.md))
- **`decompile`, `function` and `rename` take the place they act on as `address`,** which 0.7.0 named `nameOrAddress` and
  `addressOrCurrentName`. A call in 0.7.0's spelling still binds, but `tools/list` lists `address` alone, so a client that
  validates a call against it refuses the older name itself: write `address`. `call_graph` and `function_fingerprint` take a
  function's name in `address` too, read as `decompile` reads one: a value that starts with `0x` is an address, any other is
  looked up as a name first, then read as an address, and a name several functions have is refused with their entries. In
  those two, an address without `0x` that is also a function's name now reads as that function: prefix it with `0x`.
  `listing` takes an address alone, reading a hex-shaped name as one, and refuses any other name saying so, where it said `bad address`.
  ([D228](docs/mcp/decisions.md))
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
- **`read_bytes` gives at most 8,192 bytes a read, not 16,384.** `stopped_by: "length_ceiling"` and `next_address` say where to
  read on. ([D131](docs/mcp/decisions.md))
- **`run_script`'s `stdout` and `stderr` hold at most 30,000 characters between them.** A stream that does not fit goes whole to
  a file under the system temp folder, and the reply holds its head, cut at the last line end that fits if there is one:
  `stdout_file` and `stdout_chars`, and the `stderr_` pair, say where the file is and how many characters it holds. Code that
  takes `stdout` as all a script printed reads `stdout_file` when it is there. A file older than seven days is deleted when
  the next one is written, and a stream whose file cannot be written comes whole. ([D130](docs/mcp/decisions.md))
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
  program defines.** The imports that are functions are counted apart, as `external_functions` and `external_function_count`,
  the rows of `imports` with `is_function` true, and an ELF loader's placeholder for an import is left out.
  ([D33, D36, D273](docs/mcp/decisions.md))
- **`imports` lists an import that sits in a namespace,** as demangled C++ imports do, which it left out, with the namespaces in
  its `name`: `std::ostream::put`. ([D35](docs/mcp/decisions.md))
- **`iat_slot` in `imports` is the address of the import's slot, and is left out where an import has none.** For a PE it held
  what the file has in the slot, the offset of the entry with the import's name or its ordinal, and it was `""` where Ghidra
  records no such value, as for an ELF import. Now it is the address of the pointer the program reaches the import through, the
  lowest where there are several, and `xrefs` on it gives the instructions that read it, and not the calls through a stub; the
  texts of `imports` and `xrefs` said it gives nothing. Test for an absent field where you tested for `""`; the old value is the
  client's `GhidraImport.ResolvedAddress`. ([D271](docs/mcp/decisions.md))
- **`listing` with no `count` reads the whole function, whichever address names it,** and reads only in that address's own space.
  ([D37](docs/mcp/decisions.md))
- **`function` with `detail: "full"` drops `decompilation` when the decompiler fails,** and carries `decompile_error`.
  ([D31](docs/mcp/decisions.md))
- **`survey_program` drops `text_bytes` and `data_bytes` when no block has that name,** and gives `initialized_bytes` and
  `executable_bytes`. ([D31](docs/mcp/decisions.md))
- **`anchors`' `matched_targets` counts every match,** and `targets` has a row per name, with `targetOffset` and
  `next_target_offset` past 200 targets. A target that does not fit after the rows before it starts the next reply whole, so a
  reply can hold fewer than 1,000 rows with more to come; only one that alone runs past the cap is cut. A row found under the
  targets of two replies comes in both, so a sum over replies counts it twice. ([D62, D111](docs/mcp/decisions.md))
- **`server_info` returns an object, not a line of text,** and gives its `version` as the package does, `0.8.0`.
  ([D54](docs/mcp/decisions.md))
- **`close_program` can answer more than `closed`:** after a JVM died it closes without asking for a save and says what went. With
  `force` it ends writes waiting on the program, and is refused as busy while a save has the turn and a caller, or while a running
  script's caller still waits. A forced close of a program holding unsaved work answers `closed, discarding` and what it
  discarded, `closed, discarding 2 edits and 1 script run with no save after them, for every caller of this program`.
  ([D44, D77, D79, D236](docs/mcp/decisions.md))
- **`list_programs` says `resident` and `unsaved_changes` false for a dead JVM,** which no longer takes a slot, and `resumes`
  counts every new JVM, whatever ended the last.
- **The next call through a program's id after its JVM died holding unsaved edits or script runs fails once,** where the program
  came back without a word. The error says what went, and the call did not run: repeat it, on the program as last saved.
  `open_program` and `close_program` carry that report in their reply instead, and a call the JVM died under says it there. A
  JVM that held nothing unsaved still comes back without a word. ([D44](docs/mcp/decisions.md))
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
- **`open_program` of a program a script is running on leaves `functions` and `external_functions` out.** It used to wait for
  the script to end before answering, since counting needs the engine the script holds. It answers at once now, with
  `not_counted` saying why; a reader taking `functions` as always there reads it as optional. The next open after the script
  ends counts again. ([D100](docs/mcp/decisions.md))
- **The store's layout, locks and repair are `AnalysisStore` in the client library, and `PersistStore` derives from it.**
  Source that calls those members through `PersistStore` compiles as it did, but for the parameters named `key` above. `Heal`
  moves a damaged entry that holds a program aside, where it deleted it, and returns the `AnalysisStore.QuarantinedEntry` it
  moved, or null, where it returned nothing; it can throw `AnalysisStore.PartlySetAsideException`.
  ([D154](docs/mcp/decisions.md))
- **The MCP server's own C# types are no supported API.** Its package is a .NET tool, which no project can reference from
  NuGet, and they change with the tool. A project that references its source meets more than the changes named here:
  `IdentityStamp` is gone, and so is `MarkupJournal.AppendAsync(sha256, actor, tool, action, ...)`; `MarkupEntry` has no
  `Tool`, `Action` or `Sha256` and no positional constructor; `ProgramSession.IsDirty` has no setter;
  `SessionManager.CloseAsync` returns a death of the JVM where it returned nothing; `ImportOutcome` takes more arguments; and
  it and `PersistStore.ImportSpec`, which is `ImportSpec` now, stand in the project's own namespace, `Const24.GhidraSharp.Mcp`.
  ([D291](docs/mcp/decisions.md))
- **`read_string` names encodings as `find_bytes` does.** Both schemas list `ascii`, `utf-8`, `utf-16le` and `utf-16be`, then
  the UTF names without their hyphen, `utf8`, `utf16le` and `utf16be`, and `utf-16` and `utf16`, which both tools read as
  `utf-16le`. So a 0.7.0 call with `utf8`, `utf16`, `utf16le` or `utf16be` still works, through a client that validates it
  against the schema too. The reply's `encoding` is one of the first four: `ascii`, not `us-ascii`; `utf-16le`, not `utf-16`;
  `utf-16be`, not `utf-16BE`. Code comparing it to the old names has to change. ([D118, D160](docs/mcp/decisions.md))
- **`open_program` without `writable` no longer takes a writable program read-only.** On a program this server has open
  writable it returns the program as it is, `writable` true, where 0.7.x swapped it to read-only under whoever was editing, or
  refused with advice to `save_program` when it held unsaved edits. To take a program read-only, `close_program` and open it
  again; to read it as saved beside its editor, `separateCopy`. ([D166](docs/mcp/decisions.md))
- **Re-import a raw image that was opened with a `baseAddress` under a language whose definition places memory blocks or
  names entry points.** Until this release the base moved those blocks, the labels in them and the processor's entry points
  with the image (Fixed, below), and the store keeps the programs imported that way. `open_program` now refuses such an
  import, naming a block or an entry point, where it is and where the processor has it, and the folder to move out of the
  store; the next open with the same placement imports it afresh under the same `program_id`, and `replay_markup` puts the
  journal's edits back. Entry points are named by ARM's languages (Cortex-M's vectors and the classic ones), AArch64, AVR,
  the 68HC05, 68HC08, HCS08 and HCS12 families, M16C, MSP430, PIC, SPARC V9, V850, Z80, the 6502, 8048, 8085 and MCS-96
  among others, so their raw imports with a base are refused too. Only an import that has a displaced block or entry point
  is refused: one under a language that places and names neither, SuperH and PowerPC among them, opens as before. A library
  reads the same from `ProgramInfo.DisplacedBlocks` and `ProgramInfo.DisplacedEntryPoints`, and is not refused.
  ([D205](docs/mcp/decisions.md), [B57](docs/bridge/decisions.md))
- **Under those languages a raw image at a base is no longer analyzed from the processor's entry points moved onto it.**
  The processor's entry points now stay where the processor has them, as Ghidra's own raw import at that base leaves them,
  so a Cortex-M image at `0x08000000` is no longer analyzed from its vector slots, which the old move put its entry points
  on. The base itself is still decoded as code, as before, unless `entryPoint` names another start. Where the image's own
  words say where code starts, say so: `entryPoint`, `code` rows in `seedFile` for code, one for each slot of a classic
  ARM vector table of branches, and a `pointers` row for a table of addresses, or `define_pointed_functions` on the open
  program.
  ([B57](docs/bridge/decisions.md))

#### What reads the markup journal or `markup_history`

Nothing of yours moves or is rewritten, and old lines stay readable. ([D40](docs/mcp/decisions.md))

- **New lines go to `<journal-dir>/<sha>.jsonl`,** with no `<aa>/` folder and no byte order mark. A file under the old folder is
  still read, its lines among the flat file's lines by `ts`. ([D117](docs/mcp/decisions.md))
- **Every new line opens with `v`, `ts`, `kind` and `actor`.** `tool`, `action` and the `sha256` on each edit are gone: read
  `kind ?? tool`. A line with no `v` is format 1, whose `old` is what the call read as it wrote, as on a new line; a format 1
  bookmark's `null` there is no bookmark or one with no note, as a new one's is. `comment` records its `slot`, `bookmark`
  its `type` and `category`, and an edit's `address` is the program's own print of it, lowercase, with no `0x` or leading
  zeros and with its space where the program prints one, so each address has one spelling.
  ([D217, D218](docs/mcp/decisions.md))
- **Every new line ends with `source_revision`,** the commit the server that wrote it was built from, 40 hexadecimal digits, or
  null where its build read none. A `markup_history` row has it too; a line from 0.7.x has none.
  ([D164](docs/mcp/decisions.md))
- **New kinds:** `set_type`, `define_function` and `define_struct` edits, `script_result`, `import`, `writable_open`,
  `save_attempt`, `save`, `jvm_death`, `quarantine` and `replay`, and an `actor` of `replay`.
  [`docs/mcp/architecture.md`](docs/mcp/architecture.md) lists each kind's fields. A `define_function` line carries `body`, the
  ranges the function had when it was made, unless they are more than 64, `pointer_table`, the `address` and `count` of the table,
  when a `define_pointed_functions` call made it,
  `instruction_set_bit` when the address's low bit named the instruction set, `made_with_stub`, a stub's address, when
  Ghidra made the function with that stub, and `stub_of` when the function is a stub, the entry of the function it jumps to,
  which `replay_markup` makes before it; an `import` line's `placement` carries
  `context` when the import stated context register values, and a `set_type` line carries `length`, the bytes of the data
  it laid.
- **A script's source is not in its line.** It sits under `scripts/<sha256>.<ext>` beside the journal, and `markup_history` with
  `includeScriptSource` returns the text.
- **`markup_history` rows have `kind`, not `tool` and `action`,** with a kind's own fields beside the common ones; a format 1 row
  has `v: 1`.
- **`prior_markup` on `open_program` counts edits as `edits`, not `entries`,** and script runs apart as `scripts`. It adds
  `unsaved`, `lost`, `save_unknown`, `before_last_import`, `freshly_imported`, `damaged_lines`, `quarantined` and `replayed`, each
  absent at zero. ([D49](docs/mcp/decisions.md))
- **`prior_markup` reads the store beside the journal.** An import the store's entry records and no line does, as a batch
  run makes into the same store, starts a new project as an import line does, and `unrecorded_import` says when and by
  whom; `quarantined` lists the folders in the store's quarantine that no line names and that hold anything, with a reason
  saying so. The `import` line carries `imported_at` for it, the time the store's record of the same import gives.
  ([D158](docs/mcp/decisions.md))
- **`run_script` on a program opened read-only writes no line and no copy of the script,** as on a snapshot, so `scripts` in
  `prior_markup` counts runs on a writable program alone. ([D129](docs/mcp/decisions.md))
- **A line of kind `analyze` records a run of `analyze`:** `start` and `end`, null for the whole program, `analyzers`,
  `functions_before`, `functions_after`, `instructions_before`, `instructions_after` and `elapsed_ms`. It is no edit to fold or
  replay. ([D138](docs/mcp/decisions.md))

### What is new

#### New in the client and the server

A released server older than this client is refused at its first call but `PingAsync` (The client, above), so where an item
below says what an older server answers, it is one that reports this client's wire but lacks part of it, as a custom server can.

- **A start from the client takes a server and a Ghidra install under folders it could not.** On Windows 0.7.x named every
  jar on java's command line, which java reads through the machine's ANSI code page and Windows cuts at 32,767 characters: a
  server or a Ghidra under a folder that code page cannot write, as a user profile named in another script, failed with
  `Could not find or load main class`, and a Ghidra path of about a hundred characters failed with `Win32Exception` 206.
  `GhidraServer.StartAsync` now carries the classpath in a jar's manifest, and both start: under a folder named in any
  script, and with a Ghidra install under a path of up to 204 characters, past which Windows cannot run Ghidra's decompiler.
  What a start still refuses, and now says, is under The client, above. A server you run yourself, by the launchers in the
  server package or by `java @file`, still names its jars on the line and fails from such folders as before.
  ([B55](docs/bridge/decisions.md))
- **`GhidraServerOptions.LaunchDirectory`** names the folder a start keeps its jar in and runs each JVM in a folder of its own
  in, for a user whose local application data cannot be written or lies too deep. `GhidraServer.PrepareLaunchFolder` answers
  which folder a start would use and what is wrong with it, as a `ServerLaunchFolder`, and `GhidraServer.LocateClassPath` the
  classpath a launch carries, an argfile's read as a start reads it; neither starts a process.
  ([B55, B70, B71](docs/bridge/decisions.md))
- **An argfile is read by the client, as UTF-8,** so `GhidraServerOptions.ArgFile` can name jars under any folder: the
  classpath it gives by `-cp`, `-classpath` or `--class-path` goes into that jar, and its other arguments go to java in their
  order, parted as the java launcher parts them. A file saved in the machine's ANSI code page, which is how java itself read
  one, is still read so, and Gradle's `writeServerArgs` writes UTF-8. A file that names no classpath is handed to java as
  `@file`, as before. ([B55](docs/bridge/decisions.md))
- **`DescribeAddressAsync`** returns the memory block and the function holding an address, where having neither is an answer.
  ([D60](docs/mcp/decisions.md))
- **`ReadMemoryAsync`** returns the bytes and `NextAddress`, the address just past them, which is where to go on: adding a byte
  count to an address is wrong where addresses count words. ([B17](docs/bridge/decisions.md))
- **`DefineFunctionAsync`** decodes at an address and makes a function there, with no re-analysis; a refusal comes back as a code
  and, except after `not_a_function`, leaves the program as it was; after `not_a_function` the code decoding made stays, with no
  journal line. `DecodingStopped` lists each place the new function's flow ran into what decoding could not follow, which the
  function ends short of. ([D68, D93, D113](docs/mcp/decisions.md))
- **`DefineFunctionOutcome.AlsoMade` and `SeedOutcome.AlsoMade` name what else a definition made,** a `MadeFunction` each:
  where Ghidra takes code that only jumps away for a stub, it makes a function of what the stub jumps to as well where none
  stands there, and so on along a chain of stubs. ([B77](docs/bridge/decisions.md))
- **`DefinePointedFunctionsAsync`** reads a table of code pointers at an address of the open program and makes a function
  where each leads, by the rule a pointer table of an `ImportPlan` is read by: a slot that holds 0 is unused, one with no
  bytes is a row, and code that already stands is not decoded again. It returns a `SeedOutcome` for each pointer, in the
  order they stand. ([B59](docs/bridge/decisions.md))
- **`DefineFunctionAsync` takes an odd address as Thumb** under a language that keeps its instruction set in an address's
  low bit: the function is made at the even address, decoded under the set the bit names, and refused with
  `other_instruction_set` where code decoded under the other set already stands there. `DefineFunctionOutcome` and a
  pointer's `SeedOutcome` carry `InstructionSetBit`, which says the code stands under that set. ([B59](docs/bridge/decisions.md))
- **`ImportPlan.Context` states context register values for an import, and `DecodeInstructionsAsync` takes `context`.**
  A `ContextValue` names a field of the language's context register, its value, and a range or none for everywhere the
  program has memory. An import sets them after the memory plan and before the first instruction is decoded; a decode
  reads the bytes under them, over what the program records or the named language starts with, and writes nothing. No
  language Ghidra ships starts with PowerPC's `vle` bit set, so a VLE image decoded as plain PowerPC under every one of
  them, and only a script could set the bit. A name the context register has no field of fails the call and lists the
  fields, and a value past the field's width fails it naming the width. `DecodeInstructionsAsync` gained the parameter before `ct`, so a call
  that passes the token by position names it now. ([B61](docs/bridge/decisions.md))
- **`DefineStructAsync` and `DefineTypesFromSourceAsync`** make data types on the open program: a struct from fields at
  stated offsets, or every struct, union, enum and typedef that C declarations declare, read by Ghidra's C parser.
  `ApplyDataTypeAsync` took a type by name only, so a struct the program lacked could be made only by a script. A
  definition that cannot be made is a `Refusal` on the outcome and writes nothing; a name standing with another layout
  is `differs` unless `replace` is set, which gives it the stated layout with its data following; `checkOnly` writes
  nothing; `keepStanding` names the types of a source stated again that keep the layout they stand with, as after one
  was replaced. ([B60](docs/bridge/decisions.md))
- **`FindBytesAsync`** searches initialized, loaded, unmapped memory for a pattern with wildcards, and says which blocks and how many
  bytes it covered and which it could not. ([D69](docs/mcp/decisions.md))
- **`FindBytesAsync` takes `alignment`, and each match carries its `Bytes`.** A match starts only at an address whose offset in
  its address space is a multiple of `alignment`, and a page the limit cuts names the next match it keeps. 0, the default, is
  the natural alignment of what is searched for: any address here, and the size of the value in `FindValuesAsync`. `Bytes` is
  what memory holds where the pattern matched, one byte per pattern byte. A page also ends before its matches hold 16 MiB of
  bytes, and a match that comes without its bytes throws `GhidraServerTooOldException`. ([B41, B42](docs/bridge/decisions.md))
- **`FindBytesAsync` and `FindValuesAsync` take `runs`.** Starts that overlap are each a match, so a fill matched at every
  address is a match per byte. With `runs`, matches that follow one another, each one `alignment` after the last, come back
  as one: `RunCount` says how many and `RunLast` where the last starts, the rest is the first's, and `limit` counts runs.
  Without it `RunCount` is 1 and `RunLast` the match's own address. ([D206](docs/mcp/decisions.md))
- **A `FoundValue` names what refers to it.** `Referrers` lists up to 32 references to the data item or undefined byte
  holding the match, each with the function whose body holds the referring address, and `ReferrerCount` says how many there
  are. A literal pool lies in no function's body, so this is where the code loading a pool word is named. It is empty for a
  match inside an instruction, and until analysis has made the references. ([D207](docs/mcp/decisions.md))
- **`FunctionIndex.Holding(start, end)`** gives the functions whose body holds an address between two bounds, both included,
  from an index already read, for bounds in the form the server prints. ([D135](docs/mcp/decisions.md))
- **`CreateLabelAsync`** names an address no symbol stands on, and **`PreviewDataTypeAsync`** says what `ApplyDataTypeAsync` would
  take, with nothing written: `Replaced` in words, the first eight items by name, and `Taken` with a row for every item, its
  length and the types it is made of by value. Where data cut short holds the type back it throws `DataHeldShortException`,
  whose `Held` is that data. ([B29, B79](docs/bridge/decisions.md))
- **`BeginPassAsync` holds several writes together.** What is written through `GhidraPass.Client` is kept by `KeepAsync`; a pass
  disposed without it is rolled back, and the program is as it was before the pass, with the edits made earlier and not saved.
  So a caller reads what a row of edits comes to on the program itself, one opened read-only or imported with no project too.
  Every other call waits on the server until the pass ends, one of the client it was opened from among them, but `PingAsync`.
  A save, an open, an import, a close, an analysis, a script and a second pass throw a `GhidraException` inside one, and a
  client that goes takes its pass with it. A program on which a script left a transaction open takes no pass, as it takes no
  save. Dispose a pass before the server it is on, whose own dispose otherwise waits ten seconds for it.
  ([B78](docs/bridge/decisions.md))
- **`GetFlowGapsAsync`** counts unresolved computed jumps, unresolved call sites and calls from code in no function, over the
  functions holding some addresses or over the whole program. `UndecodableFlowTargets` counts the places a decoded instruction's
  flow goes on to whose bytes the program's language does not decode, `UndecodableFlowSamples` gives the lowest ten, and
  `DecodedByVariants` how many of them each other language of the processor decodes. ([D126](docs/mcp/decisions.md),
  [B36](docs/bridge/decisions.md))
- **`GetFlowGapsAsync` also counts what was read wrong,** each count with its lowest ten addresses: `CallsIntoNoFunction`, calls
  to a known address where no function starts; `FlowsIntoInstructions`, flows that land inside an instruction; and
  `MisalignedInstructions`, starts off `InstructionAlignment`, the alignment the program's instructions keep. Of the
  undecodable places, `UndecodableFillTargets` says how many are fill, which no language is credited with, and
  `DecodedUnderContext` which settings of the language's context register decode them, tried at the lowest 1024 places, as
  `ContextTriedTargets` says; an overload takes `languageIds`, of any processor, each with a row in `DecodedByVariants`.
  Over the whole program `InstructionsOutsideFunctions` counts the decoded instructions no function holds,
  `RunsOutsideFunctions` the runs they make, and `RunsOutsideFunctionsSamples` gives the starts of the ten longest; the three
  are null where the call names addresses.
  **`ListFlowGapSitesAsync`** lists the instructions behind six of the counts, by kind and over a range, each with its
  function, and a call to an address where no function starts with the function whose body holds the target, when one
  does. ([D199, D200, D266](docs/mcp/decisions.md), [B56, B73](docs/bridge/decisions.md))
- **`FindUndefinedCodeAsync`** sweeps the executable blocks for runs of undefined bytes that decode from their start to a
  return or a jump, code no flow reached, a page at a time: a full page ends the sweep at `NextStart`, the next run, or
  where the sweep has read all one call reads before meeting one, and `NextStart` is then that place, which need not start
  a run. With `countAll` it counts on, to the end of the range or to what one call reads, and `Complete` false then comes
  with `StoppedAt`, where the sweep stopped and `Total` ends, while the next page starts at `NextStart`.
  **`GetInstructionCensusAsync`** counts the instructions of a range by mnemonic, the ones only a language you name reads,
  and the values loaded from addresses the instructions fix, over the listing or over the bytes. Both are leads the server
  walks under a bound, where a script was the only way. ([D201, D202](docs/mcp/decisions.md),
  [B56](docs/bridge/decisions.md))
- **`ListLanguagesAsync(nameContains, compareVariants: true)`** fills `GhidraLanguage.NotDecoded`: for each other language of
  the same processor, byte order and size, how many of 65,536 encodings tried it decodes and this one does not, and the
  mnemonics they decode to that this one has none of, most encodings first. ([D126](docs/mcp/decisions.md),
  [B36](docs/bridge/decisions.md))
- **`DecodeInstructionsAsync`** decodes the bytes at an address into instructions, in address order, under the program's
  language or another, writing nothing, and says for each what the listing holds there and where and why decoding stopped.
  **`DecompileFromAddressAsync`** decompiles from an address no function holds as if one started there, writing nothing, and
  `Decompilation.NoFunction` says so. A row carries the address its instruction is at, the even one where a language keeps its
  instruction set in the low bit of the address asked for; `StoppedAt` keeps that bit, so it is the address that decodes
  on in the same instruction set. A named language reads the bit the same way. An instruction in the delay slot of a branch
  the walk passed reads as the listing writes it, `_nop` for `nop`, under the program's language as under another. A count
  can end a walk on a branch, and then `StoppedAt` is its delay slot: a slot whose branch the walk did not read, as one it
  started in, takes the mark from the listing under the program's language, and reads unmarked under another or where the
  listing holds no instruction.
  ([D127](docs/mcp/decisions.md), [B36, B42](docs/bridge/decisions.md))
- **`ImportPlan.PointerTables`** reads tables of code pointers, such as a vector table, at import: each pointer is decoded
  before analysis and made a function after it, in the instruction set its low bit names where the language has one, as
  ARM's Thumb. Each pointer is a `SeedOutcome` of kind `pointer`, with `Target`, and a slot that holds 0 fails as
  `null_pointer`. ([D128](docs/mcp/decisions.md), [B36, B42](docs/bridge/decisions.md))
- **`GhidraServerOptions.CallLimit`** kills a server whose engine has answered nothing for that long while a call waits, off by
  default, and asks first whether a script holds the engine (`ServerInfo.ScriptRunning`). ([B22, B23, B27](docs/bridge/decisions.md))
- **`BatchExtractor` writes `<stem>.failures.tsv` for every binary it finishes, and `BinaryExtractSummary.Failures`** holds the same
  rows: a function the decompiler refused or the sweep did not reach, a symbol whose references the server refused, or the whole
  binary. Read it before trusting that binary's `.c` and `.anchors.tsv`. ([B28](docs/bridge/decisions.md))
- **`BatchExtractor` keeps its analyses when given `BatchExtractorOptions.CacheDirectory`,** and a later run over the same
  bytes opens the saved project: measured on a 2.6 MB binary of 6,395 functions, under 2 s where the analysis took 53 s.
  The folder is an `AnalysisStore`, the format of the MCP server's store, so a batch pointed at that store reads what is
  saved there, markup included, and the MCP server opens what a batch imported. `BinaryExtractSummary.FromCache` says
  which happened, and `CacheNote` says when a project was held by another process, and so analyzed again, or was damaged
  and moved aside. A relative folder is taken against the current directory once, when the run starts.
  ([B46, B50](docs/bridge/decisions.md))
- **`BatchExtractor` writes three more files when asked,** each off by default: `<stem>.functions.tsv`
  (`BatchExtractorOptions.Functions`), every function's fingerprint in the format of the MCP server's
  `function_fingerprints` file; `<stem>.listing.tsv` (`Listing`), every instruction of every function with its bytes, its
  text, the masked text the fingerprint hashes, a word for each operand that says whether that mask changed it, and
  each operand's text; and `<stem>.strings.tsv` (`Strings`), every defined string with its charset, its length in
  memory and the addresses that refer to it. A function whose instructions the server refused has a failure of the new
  kind `ExtractFailureKind.Listing`. A server older than the operands' separators fails the listing, and one older
  than the strings' charset and length fails the strings; neither refusal writes any of the three. ([B48, B49](docs/bridge/decisions.md))
- **`BinaryExtractSummary` counts what a run wrote:** `Size` is the binary's bytes, and `FingerprintedFunctions`,
  `ListedInstructions` and `StringCount` are the rows of its `functions.tsv`, `listing.tsv` and `strings.tsv`.
  `BatchExtractor.IndexFileName` is the index's file name, and `IndexHeader`, `ListingHeader` and `StringsHeader` are the
  columns of the index, the listing and the strings, for a reader of the files.
- **`CodeFingerprint.Of`** computes a function's code hash and shape from its instructions, the values the MCP server's
  `function_fingerprint` gives, and `CodeFingerprint.MaskedText` is the line the hash is of. ([D155](docs/mcp/decisions.md))
- **`CodeFingerprint.InstructionBytesHash`** is the hash of a body's instruction bytes with nothing masked, `b1:` and 16
  hex digits, and the `instruction_bytes_hash` column of `<stem>.functions.tsv`: equal means the same bytes, where an equal
  `CodeHash` means the same text once addresses are masked. ([D208](docs/mcp/decisions.md))
- **`GetFlowBodyAsync`** follows the code from an address no function holds by the rule Ghidra makes a function's body with,
  and writes nothing: the body's ranges and size, its instructions, the functions it calls, how many instructions it decoded
  because the listing had none there, and where decoding stopped. `CodeFingerprint.Of` takes that `FlowBody`, and refuses
  one cut at `maxInstructions`. Code that only jumps away is followed through its jump, where `DefineFunctionAsync` makes
  a thunk of it if Ghidra takes it for a stub. ([B58](docs/bridge/decisions.md))
- **`GhidraInstruction.Operands`** says of each operand whether it prints an address, has a number beside the program
  counter, or has a jump or a call that analysis recorded from it, which masks nothing; what prints before it; and its
  masked text: what a reader that masks by a rule of its own asks of it. ([B48, B50](docs/bridge/decisions.md))
- **`FoundString.Charset` and `FoundString.Length`** are Ghidra's name for a found string's charset and the bytes it takes
  in memory, terminator included. ([B49](docs/bridge/decisions.md))
- **`AnalysisStore`** is the store of analyzed projects by content hash that the MCP server keeps, for a caller that wants
  one of its own: where a binary's project is, the lock that makes one import of a new binary, the repair after a
  killed one, and `QuarantinedFolders`, where the repair put what it set aside. ([B46](docs/bridge/decisions.md),
  [D154, D158](docs/mcp/decisions.md))
- **A failed script throws `GhidraScriptFailedException`,** whose `Effects` says what it did before it failed, and `ScriptOutput`
  gains `Effects`. A script's `monitor` reports a client caller's cancel, so a script that checks it ends.
  ([B25](docs/bridge/decisions.md))
- **`CreateProjectAsync` takes a plan**: memory ranges with their permissions, analyzer switches, and code and function seeds,
  with an `ImportReport` of what became of each.
- **More about a program and its server:** `ProgramInfo` gains `Entry`, `CompilerSpec`, `RawImage`, `CreatedWith`,
  `InstructionCount` and `ImportReport`; `GhidraMemoryBlock` gains `FileBacked`, `Loaded` and `Overlay`; `GhidraServer` gains
  `Info`, `Locate`, `DiesWithHost`, `CallGivenUp`, `ExitCode`, `LastOutput` and `KilledFor`, `ProcessId`, the server JVM's
  process id: the process that holds the lock on whatever project it has open, and `CrashReport`, the full path of the crash
  report its JVM wrote, which stays readable after the dispose. ([D53, D67, D251](docs/mcp/decisions.md))
- **`GhidraServer.LocateJava` says which java a start runs**, why that one (`JavaSource`: `JavaExe`, `JAVA_HOME`, the first on
  `PATH`, or none), and its version and architecture, read from the runtime's `release` file and the executable's header without
  running it. The launch runs what it finds. ([D97](docs/mcp/decisions.md))
- **`FindStringsAsync` says what it read.** `StringSearch.SearchedStrings` counts the defined strings the search went through,
  matching or not, and `BlocksWithoutStrings` names the blocks `FindBytesAsync` walks (initialized, loaded, unmapped) that hold
  none, and is empty when the search was cut short. A block left out can still hold text no string was defined for. They are
  fields 5 and 6 of `FindStringsReply`. ([D102](docs/mcp/decisions.md))
- **`DescribeAddressAsync` says what the listing holds at the address:** `CodeUnit` is `instruction`, `data` or `undefined`, and
  `CodeUnitStart` says where that unit starts when the address is inside it. Both are null from an older server.
  ([D104](docs/mcp/decisions.md))
- **`DescribeAddressAsync` takes a length and says where that many bytes end:** `LastAddress` is where the last of them lies, printed
  as `Address` is, and null without a length and past the end of the address space. Where addresses count words a caller cannot
  add a length to one. ([D276](docs/mcp/decisions.md))
- **`ReadListingAsync`** reads what `GetInstructionsAsync` does and adds `SkippedBytes`: in a read in address order, how many bytes
  lie between the address and the first instruction. Null from an older server and in a read of a function.
  ([D105](docs/mcp/decisions.md))
- **`ReadDataAsAsync`** reads the bytes at an address as a type, value and pointer target included, with nothing written;
  `DataAtRequest.data_type` carries the type, and the item's `Defined` is false. A type whose bytes run past memory or into
  uninitialized memory is refused. A server older than the field answers with the program's item, and `ReadDataAsAsync` refuses
  that answer with `GhidraServerTooOldException` rather than pass it off as the reading. ([D106](docs/mcp/decisions.md),
  [B34](docs/bridge/decisions.md))
- **`GhidraInstruction.StackVariables`** gives each place in the stack frame a row's operands refer to, where the text gives
  `[EBP + -0x4]` and the frame `Stack[-0x8]:4`, as a `ListedStackVariable`: `FrameOffset`, the reference's own offset from the
  stack pointer at the function's entry, which in the middle of a buffer is not its start, and the `Name` and `Storage` of the
  local or parameter holding it, as `FunctionDetail` gives them, both null where no variable holds it; **`GhidraInstruction.Constants`**
  gives the constants in a row's operands as its text prints them: a scalar with no register beside it and no reference made
  from its operand. Both are empty where there are none, and from an older server.
  ([D107, D108, D235](docs/mcp/decisions.md), [B67](docs/bridge/decisions.md))
- **`ListProjectProgramsAsync(projectPath)`** lists every program in a project, in every folder, with its path, language and the
  SHA-256 of the file it was imported from. It reads the project under its lock, which it lets go before it returns; a project
  another process holds fails with `Unable to lock project`, as an open of it does, naming the user and host its lock file names.
  The project the server has open it reads from that open, under any spelling of its path that names the same folder, in
  another case on Windows or by a short name ([B33](docs/bridge/decisions.md)). **`OpenProgramAsync` takes a path in the
  project**, one that starts with `/`, as `ListProjectProgramsAsync` gives it, and so opens a program in a folder, which no bare
  name reached. A path that holds no program fails and says to ask `ListProjectPrograms`. ([B32](docs/bridge/decisions.md))
- **`OpenProgramBySha256Async(projectPath, sha256)`** opens the program in a project that records that SHA-256 of the file it was
  imported from, in whichever folder it sits. It takes the project's lock before it reads any program, so a project another
  process holds fails as any open of it does. None or several programs recording the hash fail, naming each with the hash it
  records. Against a server that answers without the hash, as one older than this client did with the first program in the root
  folder, it fails and says to update the server. **`ProgramInfo.PathInProject`** is the path in the project an open or an import put the
  program at, which `OpenProgramAsync` takes back. ([B33](docs/bridge/decisions.md))
- **`GhidraScriptFailedException` carries `Stdout`, `Stderr` and `ScriptStack`** for a script that threw once it had started:
  what it printed, and its frames down to its own deepest one. `RunScriptReply` has `stack`, and `stdout` and `stderr` on a
  failure too. ([B37](docs/bridge/decisions.md))
- **`ListCommentsAsync(start, end, limit)`** gives every address that holds a comment, with its comments of all five types, in
  address order, as a `CommentPage` of at most `limit` addresses whose `NextStart` is where the next page starts; with no
  bounds it covers the whole program. `ListAllCommentsAsync` reads every page. ([B43](docs/bridge/decisions.md))
- **`ListReferencesAsync(start, end, direction)`** gives every reference into an address range, in target order, or made from
  one, in source order, as a `ReferencePage` of at most `limit` references. A page can end inside one address's references;
  the next starts at `NextStart` with `NextSkip` passed as `skip`. **`ListDataItemsAsync(start, end, dataType)`** gives the
  data the program defines that starts in a range, or with a type the bytes read one item after another as that type,
  writing nothing, as a `DataItemPage`. **`FindValuesAsync(minValue, maxValue, valueSize, alignment)`** finds the integers
  of 1, 2, 4 or 8 bytes in a value range in the memory `FindBytesAsync` walks, read in the program's byte order whatever the
  listing holds on them; each `FoundValue` names its block, its function and the instruction, defined data or undefined
  bytes holding it, and the result says what it covered as `FindBytesAsync`'s does. ([B38](docs/bridge/decisions.md))
- **`GhidraReference.IsTailCall`** is true for a call made by a jump, a `bra` or `jmp @rN` Ghidra typed as a call because it
  does not come back, and for a jump to a PE's import through its slot, which Ghidra types as a jump, so `IsCall` is false there;
  the reference keeps the type Ghidra gave it. False from an older server. ([B38, B75](docs/bridge/decisions.md))
- **`GhidraImport.SlotAddress`** is the address of the slot the program reaches an import through, as a PE's import table gives
  it one, the lowest of several, or null where it has none; `GetReferencesToAsync` on it gives the instructions that read it.
  `ResolvedAddress` keeps its value, and its documentation says what it is: for a PE that is not bound, what the file holds in
  that slot. ([B74](docs/bridge/decisions.md))
- **`GetCallArgumentsAsync(address, offset, limit)`** gives, for a page of the recorded calls to a function, the caller and each
  argument as the decompiler passes it: its type, its name, and its value where it folds to a constant. **`Decompilation.Inputs`**
  names the registers and stack locations a function reads before it writes, leaving out the stack pointer, a register only
  saved and restored, and globals; empty from an older server. ([D137](docs/mcp/decisions.md), [B39](docs/bridge/decisions.md))
  **`GetCallSiteArgumentsAsync(callSite)`** reads one call instruction the same way, a call through a register or memory that
  no analysis resolved included. Each `CallArgument` says where the call passes it, `Storage` (`ECX:4`, `Stack[0x4]:4`), and
  `StorageSource` what gives that: the parameter the program records for the called function, or where it records none the
  place the site's `Convention` gives an argument there, which is that convention's rule and not a place the decompiler read.
  `FrameOffset` gives where in the caller's frame a pointer to its own stack points. ([D233](docs/mcp/decisions.md),
  [B66](docs/bridge/decisions.md))
- **`GetFieldAccessesAsync`** gives the memory each function reads and writes through an address it computes, as the
  decompiler keeps it: each access by the value the address is made from, the offset from that value and its size, with the
  address itself being passed on as a third kind. It reads the functions named or every one the program defines, a page of
  functions at a time, and keeps the accesses on one base, at one offset, or both. A row is at the instruction that makes
  the access, the one in a delay slot where it sits there, and its offset and size are what that instruction reads or
  writes: `MergedWith` names the other instructions the decompiler reads or writes with it as one value, and
  `IsWiderThanInstruction` marks a row that keeps the decompiler's wider bytes. An older server answers it as an unknown
  call. ([D150, D151, D157](docs/mcp/decisions.md), [B44](docs/bridge/decisions.md))
- **`AnalyzeAsync`** runs auto-analysis again on the open program, over all of it or over one range, with analyzers switched on
  or off for that run alone and put back after it. `AnalysisRun` counts functions and instructions before and after; what the
  run made is in memory until a save. The call limit does not count it. ([B40](docs/bridge/decisions.md))
- **`GhidraClient.WireRevision`** is the wire this client speaks, which `PingReply.wire_revision` gives for a server and the
  `wire-revision` resource in the server jar holds. ([B52](docs/bridge/decisions.md))
- **`MemoryRange.Volatile`** marks a range of an `ImportPlan` as changing without the program writing it, as peripheral
  registers do, and `GhidraMemoryBlock.Volatile` says which blocks carry the mark. The decompiler then assumes no value there,
  so a loop that waits on a register keeps its body; a read whose value the code does not use can still be absent from the C.
  ([D204, D263](docs/mcp/decisions.md))

#### New in the MCP server

- **`replay_markup`** compares the journal with the program and, with `dryRun` false, writes the difference: each place's last
  line, and each `define_struct` and `set_type` line as a step in the order written where the journal has a `define_struct`
  line. Of those, a line no save reached comes after the lines later sessions took without it, so the data those laid stays; a
  line that would take data the pass leaves standing, and that its own line does not name, is left, and counted `existing`
  though the program lacks its value; and the `replay` line in the journal names in `left` each of them the program lacks when
  the pass ends, one refused or in conflict too, and each `define_function` line whose function the pass did not make. It replays
  only lines in this version's own form, the form its tools write. A
  line 0.7.0 wrote, with no `v`, is never applied: a row of outcome `other_form` with reason `format_1` names it by its kind,
  its address and `line`, its offset in `markup_history`, and the report counts it by kind, so a journal 0.7.0 wrote changes
  nothing in the program, dry or wet. A line of another `v`, of a kind no tool of this version writes, or an edit without a
  field its kind always carries is named the same way, with reason `other_format`, `other_kind` or `missing_field`. The markup a
  0.7.x session made stays in the program it made it on, and `transfer_markup` carries names and comments from that program to
  another build. It defaults to a dry run, which is the pass itself, played on the program and rolled back at its end: its
  counts and rows are what writing gives, of every kind of line, and it takes the program's write turn and as long as writing
  does. It reports every line under a count, leaves script runs unexecuted, and answers `baseline`, comparing the functions and
  instructions of the last two imports. A line that is not clean has a row, and so has an applied line that replaces a value
  standing in the program, of reason `value_replaced` with that value in `current`, in a dry run as in a wet one. A dry run on a
  program carrying its journal is the check to run before deleting a store. Where the journal refuses the lines holding what a
  pass displaced, the pass is rolled back whole, with `completed` false and `notice` saying so, and where it refuses the pass's
  own line alone, `notice` says what the journal lacks. `prior_markup`'s `unsaved` and `replayed` count conflicts kept for the
  journal. A place whose data a later `set_type` took stays empty on a rebuilt store, as it was live. A `set_type` row that
  fails says `unresolved_type` only where no type has the name, as one a script made is missing from a store rebuilt without it,
  and `engine_refused` where the engine refused a type it has. A call the engine refuses on a line of any kind makes that line a
  `failed` row of reason `engine_refused`, and the pass goes on, where a refused write of a function, a comment or a bookmark,
  or a refused read of what stands at a place, ended the whole pass.
  ([D84, D86, D87, D119, D120, D214, D219, D275, D276, D277, D281, D282, D288](docs/mcp/decisions.md))
- **`open_program` takes `memoryPlan`, `analyzerOptions` and `seedFile`,** and reads `<sha>.seeds.tsv` beside the journal. All
  three are part of the import's identity. A store wiped with nothing stated re-imports under the placement on the journal's last
  import line, and says `placement_from_journal`. ([D85, D86](docs/mcp/decisions.md))
- **`define_function`, `find_bytes`, `verify_image` and `list_store` are new tools:** make a function with no re-analysis and journal
  it, search memory without a script, check that a raw import still holds its image where it was recorded going, and list every
  binary in the cache. ([D68, D69, D71, D78](docs/mcp/decisions.md))
- **`define_pointed_functions` is a new tool:** it reads a table of code pointers on an open writable program and makes a
  function where each leads, as a `pointers` row of the seed file does at an import. A table the code installs at run
  time is learned from the open program, and stating it in the seed file meant another import with its own journal.
  Each function made is journaled as a `define_function` line. The reply counts `created`, `existing` and `failed`, and
  lists a row for each pointer up to 256 or as many as its size holds, with `pointers_total` when it lists fewer. A stub's
  target made with it is no pointer's: `also_made` lists it, with the `stub`, and `also_made_total` counts them when it
  lists fewer.
  `open_program`'s `seedFile` description now says that no table is read unless a row states it.
  ([D210, D220, D279](docs/mcp/decisions.md))
- **`define_function` at a stub, and an import's seed at one, tell every function they made.** `also_made` gives the entry and
  name of each function Ghidra made of what the stub jumps to, `import.seeded` counts them, `import.seeds.also_made` lists
  them, with `also_made_total` when it lists fewer, and each function a call made has a `define_function` line. A name given
  for the stub is its own, but where the stub reads that name from its target: `define_function` renames it in the same call,
  with a `rename` line after the others, and an import gives a seed's stub the name its row states.
  ([D279, D280, D283, D284](docs/mcp/decisions.md), [B76](docs/bridge/decisions.md))
- **`define_function` takes an odd address as Thumb on ARM,** and journals it so: the line of a function whose code is
  Thumb carries `instruction_set_bit`, and `replay_markup` decodes it as Thumb again, where a line holding only the even
  entry made ARM code of it on a rebuilt store. `other_instruction_set` is a new refusal. ([D210](docs/mcp/decisions.md))
- **`open_program` and `decode` take `context`,** values for fields of the language's context register: each entry a
  `register`, a `value`, and `start` and `end` or neither for everywhere the program has memory. An image in an
  instruction set that a context bit names, and no language variant starts in, can now be imported and read: PowerPC VLE
  under a VLE language is `[{register: "vle", value: 1}]`, where the import decoded one plain branch and stopped. At an
  import it is set before anything is decoded and is part of the import's identity, so stating it opens another import
  beside the first, and an import made without it keeps its id and its folder. `open_program`, `list_programs` and
  `list_store` give it back, the journal's import line keeps it, and a wiped store is imported again under it. On
  `decode` it holds for that call and writes nothing. A register the context has no field of is refused, and the
  refusal lists the fields; a value past the field's width is refused naming the width, and one below zero or past 64
  bits names its entry before a server starts. ([D212](docs/mcp/decisions.md))
- **`define_struct` is a new tool:** it makes a struct in the program's data types, from `name` and `fields` at stated
  offsets or from `cSource`, so that `set_type` can name it; `set_type` refuses a struct written out in place of a name,
  and a table of records could be typed only one field at a time. A name that stands with another layout is refused as
  `differs` unless `replace` is true, and the reason names what differs: the sizes, a field or an enum's constant. A
  replace that changes the length of a type a struct or union holds by value, or the alignment of one a packed one
  holds, is refused as `holder_not_stated`, naming each holder, unless the same `cSource` states the holders too: state
  the type and its holders together. In `cSource`, a tag with no body, such as `enum Mode` as a field's type, names the
  program's type as it stands, and one the program lacks is refused as `unsized_type` where a field holds it by value,
  or a typedef names it as an enum or an array of it. Through a pointer, or as the struct a typedef names, it is made
  empty, as C's incomplete type, and a later definition of that tag completes it without `replace`, as C completes a
  forward declaration: the outcome is `completed`. A struct holding it by value takes `holder_not_stated`, as a replace
  does, and data already of it takes `replace`. The definition is journaled as a `define_struct` line, a new kind, and
  `replay_markup` states the type lines among the `set_type` lines in the journal's order, so a rebuilt store makes each
  type as it was made, before the data that names it; the replay report counts `define_struct` in its buckets. Data of
  a type a replace grows keeps its old length where a unit stands right after it, and a `set_type` over that unit is
  refused, naming the data, until it is typed again. In a journal with a `define_struct` line, each `define_struct` and
  `set_type` line replays as a step of its own in the journal's order, so the data stands as it stood when each type
  changed.
  ([D211, D213, D214, D215](docs/mcp/decisions.md))
- **`list_store` lists each placement and who made it:** a row per first import and per import after it, with its `program_id` and
  `import_tag`, the `language`, `base_address` and `entry_point` the import came to, what its caller stated of the rest,
  `imported_at`, and `imported_by` with the MCP client named in the handshake, the server process and machine, and
  `this_process`. A field an import from before this did not record is null. The language, base and entry a row gives
  reopen that row's program when an open states them. An entry whose `.program` marker went is listed with `program` null,
  and the next open finds the program in its project by the binary's SHA-256.
  ([D114, D115, D123, D124, D125](docs/mcp/decisions.md))
- **`define_function` answers `decoding_stopped`:** each place, `{at, reason}`, where the new function's flow met a word that does
  not decode, defined data or memory that does not exist, so the function ends short of it. Empty when the flow ended in code.
  ([D93](docs/mcp/decisions.md))
- **`define_function` refused with `not_a_function`** keeps the code decoding made as an unsaved change, and its `notice` says no
  journal line holds it, so `replay_markup` does not put it back. ([D113, D119](docs/mcp/decisions.md))
- **When a program's JVM dies, its caller is told.** After a death that took unsaved edits or script runs, the next call through
  its id fails once (see What you have to change), saying how many edits and script runs went, the exit code, the JVM's last
  output and, where it left one, the full path of its crash report, which `close_program`'s reply names too; `open_program` and
  `list_programs` (`jvm_deaths`, `last_jvm_death`) report it, the report as `crash_report`. A damaged project holding a program
  is moved to `<store-dir>/quarantine/` rather than deleted, and reported until you take the folder away.
  ([D43, D44, D45, D50, D81, D251](docs/mcp/decisions.md))
- **A program takes one write at a time,** so a line's place in the journal is the order the engine did things, and a cancel while
  waiting means the write never happens. ([D42](docs/mcp/decisions.md))
- **`function` and `call_graph` answer `unattributed_call_refs` and `unresolved_call_sites`, and `survey_program` answers
  `unresolved_computed_jumps`.** They count what is known to be missing, and zero does not mean complete.
- **The import and `survey_program` answer `undecodable_flow_targets`,** the places a flow goes on to that the program's language
  does not decode, and above zero `undecodable`, with the lowest ten in `samples` and `decoded_by_variants`, the other languages
  of the processor that decode them. **`list_languages` with a `filter` answers `not_decoded`** for each language it matches: what each
  other variant decodes that it does not, the first 12 mnemonics and `mnemonics_total`. ([D126](docs/mcp/decisions.md))
- **An import that found no code says where to look.** An import that decoded nothing adds `import.decode_sample`, and
  `survey_program` gives it for a program with no function: up to 16 places over the image, those that are fill, and those that
  start eight instructions in a row under the language. Runs point at the entry, none at the language. `open_program` no longer
  says that `entry.decoded` false means the image does not open with code: code of another language answers the same.
  ([D170](docs/mcp/decisions.md), [D221](docs/mcp/decisions.md))
- **`undecodable` says what its places are:** `constant_fill`, the ones that are fill and credited to no language, and
  `decoded_under_context`, the ones the program's own language decodes under another setting of its context register, as
  `TMode=1` for Thumb code imported as ARM: a lead, since data decodes under another mode too, and counted among the lowest
  1024 places, with `context_tried_targets` beside it where there are more. `survey_program` takes `languageIds`, languages
  of any processor to try beside the variants, and answers `flows_into_instructions` and `misaligned_instructions`, code
  that was read wrong. Each flow count comes with its lowest ten addresses, as `unresolved_computed_jump_samples` and
  `flows_into_instruction_samples` for two that had none. Above zero, `misaligned` gives the `alignment` the program's
  instructions keep and the lowest ten of those off it in `samples`. ([D199](docs/mcp/decisions.md))
- **`function`, `call_graph` and `survey_program` answer `calls_into_no_function`,** the calls to a known address where no
  function starts, which are no edge, with the lowest call sites in `calls_into_no_function_samples`, and an empty walk no
  longer says no call is recorded beside one. **`flow_gaps`** is a new tool: the instructions behind six of the flow counts,
  by kind and over a range, each with the function holding it as `function` and `function_entry`, and a call that lands in
  the middle of a function with that function as `target_function` and its entry as `target_function_entry`.
  ([D200](docs/mcp/decisions.md))
- **`find_undefined_code`** is a new tool: runs of undefined bytes in executable blocks that decode from their start to a
  return or a jump, code no flow reached, with a floor you set and a note that it is a lead. Each run says in `ends_with`
  what ends it. A full page ends its sweep, and `countAll` has it count on, with `stopped_at` where the count ended.
  `survey_program` carries the count as `undefined_code_runs`, from one such sweep in every call: it reads two million
  instructions at most, which takes seconds on megabytes of undefined bytes, and its `undefined_code` gives the lowest runs
  and says `complete` false and `stopped_at` when it did not reach the end.
  **`instruction_census`** is a new tool: the instructions of a range by mnemonic, with `instruction_bytes` and
  `mnemonics_total`, the ones only a language you name reads as `variant_only`, and the values loaded from fixed addresses
  as `loads.value_ranges`, ranges `valueBits` wide, each sample with the `read_address` it reads, `value_ranges_total`
  ranges in all and `without_value` loads in none, counted on the server, 100 rows a list at most. A walk of the bytes
  counts `undecodable_bytes`, `fill_bytes` and `data_bytes` apart. A page of any of the three ends where its size would
  pass what a host shows whole, and the census says in `left_out_for_size` how many rows its size kept out.
  ([D201, D202](docs/mcp/decisions.md))
- **`survey_program` counts the decoded code no function holds,** in `instructions_outside_functions`: a routine nothing calls
  at a known address is such code, and so is data something decoded as code. `list_functions`, `decompile_all` and
  `function_fingerprints` leave it out. Above zero, `code_outside_functions` gives how many `runs` those instructions make
  and where the ten longest start, in `samples`, with a note that they are a lead. ([D266](docs/mcp/decisions.md))
- **`decode`** is a new tool: the bytes at an address as instructions, in address order, under the program's language or
  `languageId`, with nothing written, each row's `in_listing` saying what the listing holds there. **`decompile` takes
  `asEntry`:** an address no function holds is decompiled from as if one started there, on a program opened read-only too,
  with `no_function` in the reply. ([D127](docs/mcp/decisions.md))
- **A seed file takes `address<TAB>pointers<TAB>count`,** a table of code pointers whose every entry becomes a function,
  and the import reply counts them under `seeds.pointer`, with `target` on a failed row. ([D128](docs/mcp/decisions.md))
- **`run_script` answers `effects`,** what the program's change events said, and the journal's `script_result` line keeps every row.
  It gives the compiler's diagnostic for a script that does not compile. ([D85](docs/mcp/decisions.md))
- **`run_script` answers `writable`,** and on a program opened read-only a `notice` that what the script changed will not be
  saved. The script still runs, and one that throws once it has started carries the notice in its error.
  ([D94, D96](docs/mcp/decisions.md))
- **Replies say where they stopped and what an empty one means:** `stopped_by` on `listing`, `read_bytes` and `read_string`,
  `next_address` to read on, `absence` on an empty `xrefs` or `find_strings`, and `requested_length` on `read_bytes`.
  ([D60, D61, D63, D65](docs/mcp/decisions.md))
- **Every program reports its `language`, `base_address` and `compiler_spec`** as it holds them (see What you have to change for
  the first two), and `analyzed_under` and `running_under`, and an import reports `import.entry`; `decompile` and `function` with
  `detail: "full"` name their `language` and `compiler_spec`. ([D53](docs/mcp/decisions.md))
- **`set_type` says when it took the place of an instruction:** `type applied (was an instruction)`, and over data and an
  instruction `type applied (was short, and an instruction)`, as the journal line does.
- **A long call reports progress** every ten seconds to a caller that sent a progress token, and `initialize` returns server
  instructions. ([D83](docs/mcp/decisions.md))
- **`--jvm-max-heap-mb` and `--startup-timeout-seconds`** reach the launch, and `server_info` says which Ghidra server wins, what it
  passes over and what each check found, with no JVM. ([D54](docs/mcp/decisions.md))
- **`--java <file>`** names the java each program's JVM runs, for a client that hands the MCP server no `JAVA_HOME`.
  ([D97](docs/mcp/decisions.md))
- **`server_info`'s `jdk` check reads the java a start would run, wherever it was found**, and names it with what chose it, its
  version and its architecture. A 32-bit java fails it; one whose files say no version stays `unknown`.
  ([D97](docs/mcp/decisions.md))
- **`server_info` gains `source_revision`,** the commit the tool was built from, beside `version`: two builds of one version,
  a release's candidates among them, differ in it. A build that read no commit, as one made outside a git checkout, leaves the
  field out, and a tree with changes not committed reports the commit it started from. ([D164](docs/mcp/decisions.md))
- **`server_info` gains the `server_wire` check,** which fails a server older than the tool with no start. A start refused for
  the server's wire, or failed with the server's port or an early exit, names the server's folder or argfile and what chose it
  (`--server-dir`, `--argfile`, `GHIDRASHARP_SERVER_DIR`, the folder beside the dll), and calls the server older only after the
  wire refusal. Where a server sits beside the dll, as in the installed tool and in a published copy, the remedy for one named
  by `--server-dir`, `--argfile` or `GHIDRASHARP_SERVER_DIR` offers it: leave the flag out, or unset the variable. Where none
  does, as in a build run from its output folder, the remedy names where this version's server is, beside the dll of the
  installed tool or of a published copy, or built by `installDist`; for an `--argfile` it says to write one for this version's
  server. ([B52](docs/bridge/decisions.md), [D162](docs/mcp/decisions.md))
- **A `--server-dir` or `--argfile` naming a server that is gone is told what to do with the flag:** point it at one that
  exists, or, where a server sits beside the dll, leave it out. `server_info`'s `server` check says so, and so does the open
  that fails on it. ([D162](docs/mcp/decisions.md))
- **The tool starts its server from under any user profile, and with Ghidra under a long path.** A tool installed under a
  profile whose name the machine's ANSI code page cannot write, or pointed at a Ghidra under a path of about a hundred
  characters, could not start its server on Windows in 0.7.x. A Ghidra install under a path of up to 204 characters now
  serves there: past that Windows cannot run Ghidra's decompiler, whatever starts the server.
  ([B55](docs/bridge/decisions.md))
- **`server_info` gains the `command_line` check on Windows,** which fails what a start still cannot run: a java under a
  folder the machine's ANSI code page cannot write, an `--argfile` whose own options that code page cannot write or
  Windows cannot carry, and an `--argfile` that names no classpath and lies under such a folder itself. Its remedy says what
  to change or point where, and an open that fails on the line says the same.
  ([B53](docs/bridge/decisions.md), [D195](docs/mcp/decisions.md))
- **`server_info` gains the `launch` check, and `--launch-dir` names the folder each JVM runs in a folder of its own in.**
  The check fails what a start refuses before it runs java, beyond the line: a server or a Ghidra under a folder named with
  the classpath's separator, a Ghidra under a path that holds `!` or too long for Windows to run its decompiler, and a
  launch folder that cannot be written, takes no new folder or, on Windows, has a path of more than 234 characters. That
  folder is `ghidrasharp-launch` under the user's local application data, and the remedy for it is `--launch-dir`, which an
  open refused for the folder ends with too. The `decompiler` check now fails a decompiler that exists at a path Windows
  cannot run, where it read `ok`. ([B55, B70, B71](docs/bridge/decisions.md), [D195, D264](docs/mcp/decisions.md))
- **`server_info` reads an `--argfile` as a start does:** a `folder/*` entry as that folder's jars, and a file saved in the
  machine's ANSI code page through it. Its `server_wire` check called such a server older than the tool, and it started.
  ([D195](docs/mcp/decisions.md))
- **`dotnet publish` of the tool lands in a folder the machine's ANSI code page cannot write.** It failed there on Windows,
  in Gradle, which was handed the folder on its command line. ([B55](docs/bridge/decisions.md))
- **`tools/list` lists 54 tools, 53 without `--dangerously-allow-scripts`,** where 0.7.0 listed 31 and 30, and its result grows
  from about 20 KB of JSON to about 126 KB. A host that caps how many tools it takes, or loads every schema into context, has to
  allow for both.
- **`docs/mcp/using.md` says three more things a caller otherwise meets without warning.** A host entry through
  `dotnet tool execute` or `dnx` unpacks a version at its first start, and first starts of one version at the same time
  race there: unpack a new version once before a host starts several sessions together. The C of `decompile` leaves out
  a write to a register nothing later reads, a status register's interrupt mask among them, and `instruction_census`,
  `find_bytes`, `listing` and `instruction_detail` show those instructions; the reply does not list them, since on
  compiled code the list is mostly compares ([D203](docs/mcp/decisions.md)). And the base of a table in the C can be the
  table less a folded offset, or a negative constant where a high address has no data defined.
- **`docs/mcp/using.md` says what to give a client that passes on only part of the environment**: `JAVA_HOME` and
  `GHIDRA_INSTALL_DIR` in the entry's `env`, or `--java` and `--ghidra`, and a timeout for a call in minutes.
- **An open refused because another process holds the project says who holds it.** Each open writes `.holder` beside the
  project, naming the GhidraSharp server and the JVM that opened it, with their start times. A refusal names that server and JVM,
  how long ago it opened the project, read-only or writable, whether both still run, and what Ghidra's lock file says; a JVM
  whose server has exited is named as the process to end. ([D98](docs/mcp/decisions.md))
- **`open_program` takes `snapshot`,** which opens a read-only copy of a project another process holds: what that process last
  saved, without waiting for it. The reply's `snapshot` says when the copy was taken and of which project, `list_programs` marks
  it, `close_program` deletes it, and `run_script` on it writes no journal line. An open without `snapshot` is refused while the
  copy is open. A program this server had suspended, or whose JVM died, is opened again if it can be, and if another process took
  the project meanwhile the copy takes its place under the same `program_id`, with `jvm_death` saying what a dead JVM took with
  it. ([D99](docs/mcp/decisions.md))
- **`find_bytes` finds text.** `text`, given instead of `pattern`, is searched as the bytes `encoding` writes for it: `ascii`,
  `utf-8`, `utf-16le` or `utf-16be`, named as `read_string` takes them, with no terminator and no byte order mark; an
  `encoding` omitted or null, a value its `enum` lists, is `ascii`. `ignoreCase` matches its ASCII letters in either case and every other
  character exactly. It finds the text whether or not Ghidra defined it as a string, in the loaded blocks `find_bytes` walks.
  `ascii` refuses a character outside it, and `encoding` or `ignoreCase` beside a hex `pattern` is refused.
  ([D103, D118, D160](docs/mcp/decisions.md))
- **`find_bytes` takes `alignment` and says what each match holds.** `alignment` keeps the matches that start at an address a
  multiple of it; 0, the default, is the natural alignment of what is searched for, which for bytes is any address, and a
  negative one is refused. `bytes_hex` on a match gives the value of each wildcard, and is left out when the pattern leaves no
  bit open. ([D141, D145, D146](docs/mcp/decisions.md), [B41](docs/bridge/decisions.md))
- **An `anchors` reply with no row says what it looked in,** once it has looked at every match: `absence` gives in `scope`
  the names, where none matched, or the references the program records, with what makes none, bytes nothing has decoded and a
  call through a value analysis did not resolve. ([D267](docs/mcp/decisions.md))
- **An empty `find_strings` says what it searched.** Its `absence` carries `searched_strings` and `blocks_without_strings`, the
  loaded blocks holding no defined string. Its scope says that only defined strings were read, that text no string was defined for
  can sit in any block, a listed one or not, that `find_bytes` with `text` reads the raw bytes of the loaded blocks, and that the
  strings a format keeps in tables of its own, as a PE image's resource strings, are outside the search where Ghidra defined none
  over them, and found by `find_bytes` with `text` and `encoding` `utf-16le`. With no defined string in the program, the scope
  says the search is no evidence either way. ([D102](docs/mcp/decisions.md), [B65](docs/bridge/decisions.md))
- **A reference names the function it sits in.** An `xrefs` row carries `from_function` and `from_function_entry`, and a row
  without them comes from outside every function. A `find_strings` row lists in `xref_functions` each function that references
  the string, once, with its entry, and counts in `xrefs_outside_functions` the references from outside every function.
  ([D101](docs/mcp/decisions.md))
- **`function` with `detail` `summary` gives `size`,** how many addresses the body holds, as `list_functions` does.
- **`function` takes `detail` `calls`:** what the code calls, the data it refers to, with names, types and values, so a string
  reads as its text, and the constants in its operands, without decompiling. An import a jump through its slot reaches is
  among the calls. The first 100 places are named. ([D108, D272](docs/mcp/decisions.md))
- **`function`'s `calls` and `call_graph` say which callee holds no instruction.** `code_unit` on a row of `calls` and of a
  search's `path`, and `to_code_unit` on an edge's row, is `data` or `undefined` where no instruction starts at the callee, as
  where Ghidra read a call's target out of a table and it is not code; a row of code or of an import has none.
  ([D274](docs/mcp/decisions.md))
- **`listing` from an address no instruction starts at gives `first_row_at` and `skipped_bytes`,** and its notice says what is at
  the address: undefined bytes nothing disassembled, defined data, the inside of an instruction, or no memory. A row gives in
  `stack_variables` each place in the stack frame its operands refer to: `frame_offset`, and the `name` and `storage` of the
  local or parameter `function` gives that holds it, both left out where no variable holds it. A row that refers to none has
  no `stack_variables`. ([D105, D107, D235](docs/mcp/decisions.md))
- **`data_at` takes `asType`,** which reads the bytes as that type with nothing written, as `ReadDataAsAsync` does. Its notice says
  what the program holds on every byte the type covers: a data item that starts below the address or further in, or code. On
  undefined bytes `data_at` points at `asType`. ([D106](docs/mcp/decisions.md))
- **A journal older than the `placement` field gets it back by an appended line.** Only an import line's `placement` is read
  when a wiped store is opened, from any `actor`; `docs/mcp/using.md` shows the line to append.
- **`call_graph` with `direction` `path` has `functions_not_disassembled`:** the start, or the functions the search reached with
  no call out of them, that have no code decoded. It is there only with `stopped_by: "not_disassembled"`.
  ([D112](docs/mcp/decisions.md))
- **A `run_script` that throws says where and what it printed first:** its frames down to its own deepest one, a run of one
  frame folded to a count, and what it wrote to stdout and stderr before it threw. An inline snippet keeps its line numbers in
  javac's errors and in the frames. A stack past 7,500 characters is cut there, with its length said.
  ([D130, D146](docs/mcp/decisions.md))
- **`xrefs` takes a range, `start` and `end`, end included:** in place of `address`, `to` or `from` gives every reference into
  the range or made from it, in the rows `xrefs` gives for one address, at most `limit` a page, going on from `next_start` and
  `next_offset` passed as `start` and `offset`. `function` with a range is refused, and so are `address` with either end and
  one end alone. ([D132, D228](docs/mcp/decisions.md))
- **`xrefs` and `anchors` rows carry `tail_call`,** true for a call made by a jump, a `bra` or `jmp @rN` Ghidra typed as a
  call because it does not come back, and for a jump to a PE's import through its slot, which keeps the type of a jump,
  `is_call` false. A jump overridden to a plain call is not one. ([D132, D272](docs/mcp/decisions.md),
  [B42, B75](docs/bridge/decisions.md))
- **`list_data`** lists the data a program defines in a range, or with `asType` reads its bytes one item after another as that
  type, writing nothing, paged by `next_start`. A pointer's row, there and in `data_at`, names `pointer_target_function` and
  `pointer_target_function_entry`, the function whose body holds the target, so a slot of a method table read as `pointer`
  names its method. ([D133](docs/mcp/decisions.md))
- **`find_values`** finds the integers of 1, 2, 4 or 8 bytes from `min` to `max`, hex, at a multiple of `alignment`, in the
  memory `find_bytes` walks, whatever the listing holds on those bytes. An `alignment` of 0, the default, is the size of the
  value. Each match gives its `value`, its function, and in `code_unit` whether an instruction, defined data or undefined
  bytes hold it, and `searched` says what was covered. ([D134, D145](docs/mcp/decisions.md))
- **A `find_values` match names the functions that refer to it.** `in_function` is about the body, and a literal pool lies in
  no body, so a pool word came back with no function at all. A match that data or an undefined byte holds now carries
  `xref_from`, the referring addresses, and `xref_functions`, the functions they sit in, as `find_strings` does, with
  `xrefs_total` when there are more; both are empty until `analyze` has made the references. The description also says
  what a value search cannot find: a value is searched as the bytes store it, so one the code sign-extends from a shorter
  word is found at that size, as an empty reply's `absence` says in `stored_form`. For one value `shorter_forms` names those
  forms, each the `min` and `size` to search with, beside its matches as without any.
  ([D207, D268](docs/mcp/decisions.md))
- **`find_bytes` and `find_values` take `runs`.** With it, matches that follow one another, each one `alignment` after the
  last, are one row with `run_count` and `run_last`, and `limit` counts runs: a fill or an erased region is one row, where
  it was a row per address and a call per thousand of them. ([D206](docs/mcp/decisions.md))
- **A reply of `find_bytes` or `find_values` ends where its size does,** and stays under the 50,000 characters a host shows
  whole. A page ends before `limit` where its rows would pass their room: `next_start` is then the first match left off, and
  `searched` still says what the server walked, which reaches past it. Its lists of blocks take what the rows leave, the
  skipped lists first and `blocks` last, each its first blocks, with `<list>_total` beside one cut short; `bytes` counts every
  block walked. An empty `find_strings` cuts `blocks_without_strings` so too. ([D242, D252](docs/mcp/decisions.md))
- **`list_functions` takes `start` and `end`,** and lists the functions whose body holds an address between them, both included,
  one that starts below `start` and runs into the range among them. A bound reads as an address does in any tool, bare hex in
  the default space. A range across two address spaces, or one whose start lies past its end, is refused.
  `FunctionIndex.Holding` in the client answers the same question for bounds in the form the server prints.
  ([D135](docs/mcp/decisions.md))
- **`function` takes `decompile`:** with `detail` `full`, false gives parameters, locals and callers without running the
  decompiler. ([D135](docs/mcp/decisions.md))
- **`function_fingerprints`** gives `function_fingerprint` for every function the program defines, a paged row each, or with
  `toFile` all of them in one tab-separated file, whose `named_callees` are joined by a space. A function with no
  instructions disassembled has a row and no `code_hash`. The tool is not declared read-only, since it writes that file.
  Each call writes a file of its own, named by kind and time, and the reply gives the time as `written_at`.
  ([D136, D146, D169](docs/mcp/decisions.md))
- **`function_fingerprint` and `function_fingerprints` give `instruction_bytes_hash`**, a hash of the body's instruction
  bytes with nothing masked, and a column of the `toFile` file beside `code_hash`: equal means the same bytes, so it tells
  apart two functions `code_hash` holds equal because only an address in them differs. ([D208](docs/mcp/decisions.md))
- **`function_fingerprint` takes `asEntry`:** where no function holds the address, it fingerprints the code followed from
  it as if a function started there, writing nothing, so on a read-only program too. The reply says `no_function` and
  counts in `decoded_instructions` the instructions decoded for it, and its values are the ones `define_function` there
  would lead to, except for code that only jumps away and that Ghidra takes for a stub, which it makes a thunk of and
  `asEntry` follows through the jump. ([D209](docs/mcp/decisions.md))
- **`transfer_markup`** carries function names and the comments on functions' instructions from one open program to another
  build of it. It writes where one function on each side holds a `code_hash`, both call the same number of functions and
  the function has at least `minInstructions` instructions. Functions that share a hash, or are shorter than that, are matched
  only where the matches of what they call, or the call sites of matched callers that all agree, tell them apart, counted as
  `matched_by_callees` and `matched_by_call_sites`. Every other source function that carries markup has a row saying
  why it stayed, with the candidates still unpaired on both sides. A comment's text is written with the default labels it
  cites placed in the target, and with `translateNumbers` the numbers too: the row lists them as `cited_addresses` and keeps
  the source's text as `source_value`, an address inside a longer name is listed and left as it is, and a comment whose
  label has no place in the target stays behind with reason `cites_unplaced_label`. It defaults to a dry run, `onConflict`
  keeps the target's value unless told `keep_source`, except that a comment the target's journal says an earlier transfer
  wrote, in which this pass places more addresses, is written over, and each write is a `rename` or `comment` line in the
  target's journal with `from_program` and `from_address`.
  A name another function of the target holds when the pass ends is written under neither setting and has a `name_taken`
  row, or a `pass_stopped` row where a journal that refused a line stopped the pass first and the name is free there or a
  write the pass did not make could have freed it. Two programs in any two languages
  are compared, with `language` on `source` and `target`, and the tool needs `--max-open` 2 or more. With `includeMatched`
  each matched function no other row is of has a row too, of kind `function` and outcome `matched`, after all the others. A
  page of rows ends where its size would pass what a host shows whole, before `limit`, with `next_offset` the first row left
  off. ([D147, D148, D149, D156, D192, D193, D194, D270](docs/mcp/decisions.md))
- **`decompile_all`** writes every function's C to one file, and the functions it lacks, with the reason, to a tab-separated file
  beside it, and replies with their paths and counts. It is not declared read-only. Other calls on the program are answered
  while it runs, and an edit made meanwhile shows only in the functions decompiled after it. Each call writes files of its
  own, named by `written_at`. ([D136, D146, D153, D169](docs/mcp/decisions.md))
- **`--export-dir`** names the folder those two and `read_bytes` with `toFile` write in, a folder per program; by default
  `exports` under `--data-dir`. No call replaces a file there, so a reader holding an earlier export costs the next call
  nothing, and a write deletes the exports of every program there older than seven days. It deletes only the names these
  three tools write, in the folders a `program_id` names: a folder or a file of your own there stays.
  ([D136, D169, D174, D196](docs/mcp/decisions.md))
- **`call_arguments`** gives what each recorded call to a function passes, a page of call sites at a time, with what is at a
  constant read as an address, and the signature the arguments follow; `signature_note` says where the program records no
  parameters, so that the decompiler guessed them. **`decompile` and `function` `full` give `inputs`**, what the function reads
  at entry. ([D137](docs/mcp/decisions.md)) `callSite`, in place of `address`, reads one call instruction, a call through a
  register or memory that no analysis resolved included. Each argument gives `storage`, where the call passes it, and
  `storage_source`: `recorded` for the parameter the program records, or `convention` for the place the site's `convention`
  gives an argument there where it records none, which is that convention's rule and not a place the decompiler read; and
  `frame_offset` where it points into the caller's own frame. ([D233](docs/mcp/decisions.md))
- **`field_access`** gives the instructions that read and write a field: each access through an address a function computes,
  as the value the address is made from and the offset from it, in the functions named or over every function the program
  defines, a page of functions at a time. `fieldOffset`, `fieldSize` and `base` keep the accesses that match. A row says
  where the address itself is passed on, where an index was added, and where the base came past a call or a store that may
  have changed it. A row is at the instruction that makes the access, the one in a delay slot where it sits there, and
  its `offset` and `size` are the bytes that instruction reads or writes: two instructions the decompiler reads or writes
  as one value are a row each, with `merged_with` naming the other, and `wider_than_instruction` marks a
  row that keeps the decompiler's wider bytes. ([D150, D151, D152, D157](docs/mcp/decisions.md))
- **`analyze`** runs Ghidra's auto-analysis again on a writable program, as its import ran it, so that what code
  `define_function` or a script decoded calls is made functions. `start` and `end` bound it to one range, `analyzerOptions`
  switches analyzers for that run alone, and the reply counts functions and instructions before and after. It writes a
  journal line of kind `analyze`, which `replay_markup` does not run again and `prior_markup` counts as `analyses`.
  ([D138](docs/mcp/decisions.md))
- **`open_program` takes `separateCopy`,** a read-only copy of what the program's project last saved, on a JVM of its own and
  under a `program_id` ending in `_copy` and a number, beside the session this server has of the program. That session keeps
  its unsaved work, so the program as saved can be read without `close_program` with `force`. `list_programs` marks the copy
  with `separate_copy`. Each call takes another copy, one repeated after a timeout too. ([D139, D146](docs/mcp/decisions.md))
- **`listing` and `instruction_detail` say how Ghidra prints a delay slot and a nop.** An instruction in a branch's delay slot
  has a leading underscore on its mnemonic, `_mov.l` for `mov.l`; the branch's own pcode holds the slot's operations as well;
  and a nop's pcode can be a `COPY` of a register onto itself, as SuperH's is of `r0`.
- **`markup_history` takes `kinds`, `since`, `until`, `fromProgram` and `newestFirst`.** The first four keep only the journal
  lines of those kinds, written between two UTC instants, both included, or written by `transfer_markup` from one program;
  a date alone is its whole day, from its first instant as `since` and through its last as `until`.
  `total` then counts the lines kept and `unfiltered_total` the whole journal. `newestFirst` pages from the last line back.
  Any filter can leave out the `import`, `writable_open`, `save_attempt` and `save` lines that say whether an edit reached
  the project, one by kind or source always and a bound in time where they lie outside it, so read the journal unfiltered,
  or those kinds too over a span wide enough to hold them, before calling an edit saved or lost.
  ([D179, D189](docs/mcp/decisions.md))
- **`compare_bytes`** is a new tool: two byte ranges of one length, in one program or two, compared where they are. It
  answers `equal`, the SHA-256 of each side, `differing_bytes` and the first 64 runs that differ, each with its offset and
  its address on both sides, and stops at a block's end with `stopped_by` `end_of_memory` and `ended_in`, which says
  whose range ended: `first`, `other` or `both`. Two programs each hold a program slot while it reads, so comparing two
  takes `--max-open` 2 or more, and a server with one slot refuses the call with that. A range that starts where no
  bytes are is refused, with which range it is and `memory_map` to look in. **`read_bytes` answers
  `sha256`,** the hash of the bytes its reply holds, **and `range_sha256`** where it was asked for more than a reply
  holds: the hash of the whole range asked for, with `range_length`, so a range of any length compares by its hash with
  nothing written. **It takes `toFile`:** the raw bytes, with no 8192-byte ceiling, go
  to `bytes_<address>_<length>-<UTC time>.bin` in the program's export folder, and the reply gives the path, the hash and
  `written_at` instead of a dump. Each call writes a file of its own, so a range read again is another file and the one
  another tool holds open never changes under it, and the file ages out with the other exports. As it can write that
  file, `read_bytes` no longer declares itself read-only, as `function_fingerprints` does not: a host that runs only
  read-only tools in some mode does not call it there.
  ([D180, D190, D196](docs/mcp/decisions.md))
- **`clear_data`** is a new tool: it takes a type off bytes. The defined data at or around `address`, or with `start` and
  `end` every item that starts from `start` through `end` and the one that holds `start`, goes back to undefined bytes,
  and the reply names each item with its type and length. An instruction there refuses the call with nothing cleared
  unless `includeInstructions` is true. On a processor with delay slots a branch and the instruction in its slot go
  together, as Ghidra clears them: the reply counts the slot and names it in `delay_slots_cleared` where the call did
  not, and a clear that would start in a slot is refused. `set_type` with the type `undefined`, the only way until now,
  clears an instruction without asking, and its description now says what it clears. Each item or instruction cleared
  is journaled as a `set_type` line to `undefined`, so `replay_markup` clears it again, with no conflict over the code
  analysis decodes again at an import, and the journal gains no kind.
  ([D181, D187, D188](docs/mcp/decisions.md))
- **A type that another type took does not come back on a replay.** A `set_type` line names each type its own took, and
  the journal's fold now drops the line of a type taken that way: an array placed over a word and cleared later leaves
  neither on a project built again, where a replay put the word back. A line names at most 8 of the types it took, the
  one at its own place among them. A line `set_type` or `clear_data` writes now also holds `length`, the bytes of the
  data it laid, so no place the journal typed inside them comes back either.
  ([D186, D214](docs/mcp/decisions.md))
- **A replay finds a clear already made.** A `set_type` line to `undefined` over bytes that hold nothing counts as
  `existing`: it was counted `applied` and written again at every pass, so a second replay did not write nothing.
  In a journal with a `define_struct` line, whose lines replay in order, the code such a line took where it starts at
  its place now clears again with no `conflict` too. And a clear leaves the code that came to its place since, where the
  program holds the clear; code no call at its place took; the code of a function a later line made; and the code such a
  function calls or jumps to directly: `existing`, with no row. A replay cleared the first instruction of a function
  defined where the clear had made room, on the program that carries the journal as on one built again.
  ([D187, D214, D286](docs/mcp/decisions.md))
- **A replay finds `undefined4` a line laid.** Data that gives only a size claims nothing about its bytes: a line that
  laid it counts `existing`, where it was counted `applied` and written again at every pass, and a line wanting another
  type still writes over it with no `conflict`. ([D214](docs/mcp/decisions.md))
- **Lines at one address in two spellings are one place.** 0.7.0 kept each call's spelling, so `0x1000` and `ram:1000`
  read as two places. An edit's line now holds the program's own print of its address, and a replay reads each address as
  the program prints it, so lines the program reads as one address meet, and the same offset in two spaces stays two.
  ([D218](docs/mcp/decisions.md))
- **`define_function` says when a jump took another routine into the body.** Ghidra follows a jump into code no function
  holds, so a routine the new function ends by jumping to, a tail call, becomes part of it. The reply shows that as a
  second range in `body`, and `notice` names where each further range starts and how to take it out,
  `define_function` at that start or `analyze`, as the description says. ([D182](docs/mcp/decisions.md))
- **`xrefs` takes `byFunction` with a range, and names the function at the `to` end.** With a range and `byFunction` the
  references of a region come as one row per function that holds a source, with its `references`, `calls`,
  `tail_calls`, `jumps`, `data` and `other` counts, a tail call among the calls whatever type its reference has, and its
  first 5 `sites`, and `outside_functions` for the sources no
  function holds, so a caller does not count that from pages of rows. One call reads at most 50,000
  references and says `partial` and `next_start` past that; one address with more is refused, with the flat call that
  pages its references. Every `xrefs` row carries `to_function` and `to_function_entry` beside `from_function`.
  ([D183](docs/mcp/decisions.md))
- **`list_comments` and `list_bookmarks`** are new tools, and read-only: the comments a program stores, over the whole
  program, a range or one address, each row with the text of every slot the address has and the function that holds it;
  and the bookmarks at an address, of every type, the Error bookmark decoding left among them. Until now a comment was
  written and never read back except where `decompile` printed it, and a bookmark not at all.
  ([D184](docs/mcp/decisions.md))
- **A start that finds no Java server says what a user of the tool does about it.** The tool carries its server in a
  folder beside its dll, and an update, an uninstall or a cleaned packages folder can take that folder from under a
  running server. The error of `open_program`, and of any call that starts a JVM, then opens with the folder that holds
  no server, says how it can have gone, and gives the fix: install the version again or restart the server, or point
  `--server-dir` at a server of this version. The client library's words, a package to install and an option to set,
  follow, marked as for a program built on the client, and `server_info`'s `server` check gives its remedy in the same
  order. ([D185](docs/mcp/decisions.md))
- **Every tool declares all four MCP hints,** `readOnlyHint`, `destructiveHint`, `idempotentHint` and `openWorldHint`, where
  0.7.0 left most of them to the protocol's defaults: destructive, not idempotent, open world. Every tool but `run_script` now
  says it is closed world: it reaches this machine's files and a JVM on loopback and nothing else. A host has nothing to
  change, and one that asks its user before an open-world call asks less. ([D159](docs/mcp/decisions.md))
- **`rename`, `comment`, `bookmark`, `set_type`, `save_program` and `close_program` say they are idempotent,** and stay
  destructive: the same call again changes nothing more in the program or its project. `open_program` says it is not
  destructive, and stays not read-only and not idempotent. `run_script` reads as it did: destructive, not idempotent, open world.
- **`server_info` says it is not destructive and is idempotent, and is not read-only, as in 0.7.0,** where it declared no hint
  and a host read the default. Its `store` and `journal` checks create each folder where it is missing and write and delete an
  empty probe file there, which its description now says. A host that calls only read-only tools in some mode does not call it
  there, as before.
- **A read tool's `destructiveHint: false` and `idempotentHint: true` change nothing for a host:** the protocol gives those two
  a meaning only for a tool that is not read-only. For a read, the closed world is the one hint that reads differently.
- **An open that makes a program writable says so, and `run_script` takes `expectReadOnly`.** A `program_id` serves every
  caller of one server, so `open_program` with `writable: true` on a program open read-only makes it writable for all who hold
  the id: its reply has `made_writable` with `at` and `by_this_open`, and later opens and `list_programs` (`made_writable_at`)
  repeat the time. `run_script` with `expectReadOnly: true` is refused on a writable program before the script is stored,
  journaled or run, and the refusal names `separateCopy`; without it, the reply's `notice` says when the program was made
  writable. ([D166](docs/mcp/decisions.md))
- **`open_program` takes `asImported`,** a read-only copy of the program as its import left it, under a `_copy` id like
  `separateCopy`'s: the analysis alone, with none of the edits, script runs or analyses saved since. The store copies a
  project aside before its first save, so a program that was saved takes its room in the store twice. `list_store` says
  under `as_imported` what the option would open, and `list_programs` marks such a copy. A program a 0.7.x server
  imported has no such copy, saved or not, and its first `save_program` in a session says so; the refusal names a second
  import under an `import_tag` of its own as the way to the analysis alone. ([D167, D176](docs/mcp/decisions.md))
- **The store keeps the binary of each import,** under `binaries/` at its root, so `open_program` by sha makes another
  placement of a binary the store holds with no path and no `--source-dir`. `list_store` says `binary_kept`. An entry a
  0.7.x server imported has no binary until its first open by path, which keeps it. A store grows by the size of each
  binary. The part of a binary that a server killed while copying it left goes at the next import or open by path of
  that sha, once it is an hour old. ([D168, D176, D198](docs/mcp/decisions.md))
- **`open_program` takes `placementFrom`,** the `program_id` of another import, open or in the store: the open takes that
  import's `languageId`, `baseAddress`, `memoryPlan` and `context` wherever it states none, so a second image of the same
  hardware gets the same blocks and decodes in the same instruction set without the plan stated again. What the call states
  wins, and the import is the one those values stated by hand open; an open stating a `languageId` other than that import's
  takes no `context` from it. The reply's `placement_taken` names what was taken, with a note when the base came from another
  image's import, since a wrong base imports and analyzes to almost nothing rather than failing.
  ([D171, D177, D243, D249](docs/mcp/decisions.md))
- **A `memoryPlan` entry takes `volatile: true`,** for a range whose bytes change without the program writing them, such as
  peripheral registers. Without it a loop that waits on a register decompiles to "Do nothing block with infinite loop" and the
  code after it is dropped, and a register write from a function that never returns is lost once the code is marked `rx`. It is
  part of the import's identity: a plan that differs only in it is another import, and a plan stated without it, or with
  `false`, opens the import it always did. `memory_map` gives `volatile` for each block. ([D204](docs/mcp/decisions.md))

### Fixed

- `DecompileManyAsync` read slower than the decompiler produced left the rest of the sweep's output in the server's heap. The
  server decompiles the next function once the reader can take the last. ([B45](docs/bridge/decisions.md))
- `ReadBytesAsync` on a target whose addresses count words could splice a later block onto a read stopped by a gap. The
  server now says where a read goes on, and only a client of this version reads that: a 0.7.0 client goes on from its own sum
  against a 0.8.0 server too, so the client is what has to be upgraded. ([B17](docs/bridge/decisions.md))
- `ApplyDataType` cleared the listing before refusing a type that ran past memory or had no length, and a type whose length the
  bytes decide cleared one byte and failed. It refuses before clearing, and clears all of that length.
- `ApplyDataType` over a unit that held the data before it short of its type's length, as after that type grew, cleared
  the unit and then failed with the data grown over the place, or applied with the data left short where an earlier
  read of it had come first. It refuses before clearing, naming that data, and `PreviewDataType` alike.
  ([D215](docs/mcp/decisions.md))
- A `LinkageError` from any call reached the client as a bare `UNKNOWN`; it carries its cause, and one a script throws is that
  script's failure.
- Servers started at the same moment on a machine where Ghidra has never run could fail their first project on
  `Failed to init global cache`: a server now makes those folders of Ghidra's cache as it starts, in a way that takes a
  folder another server made. ([B72](docs/bridge/decisions.md))
- One caller's timeout stopped an import or a resume another caller was waiting on. ([D82](docs/mcp/decisions.md))
- `list_languages` kept a failed first fetch as its answer until the server restarted.
- A journal read beside an edit refused the edit. ([D41](docs/mcp/decisions.md))
- `run_script` on a read-only program marked it as holding unsaved changes that could never clear.
- A script that did not compile left a writable program marked as holding unsaved changes, though it never started. Its
  attempt stays in the journal, and the program stays as clean as it was. ([D166](docs/mcp/decisions.md))
- `open_program` by sha with a placement the store did not hold was refused as "is not cached" for a sha `list_store`
  listed. The refusal says how many imports of the sha the store holds, that none is placed as the open states, and that
  the new import needs the binary. ([D168](docs/mcp/decisions.md))
- On a `snapshot` or `separateCopy`, `prior_markup` sent its reader to `unsaved_changes` on the copy for edits no save
  followed, which a copy never holds. Its `note` says what the copy holds of the counts, and the unsaved line names the
  program whose `list_programs` row shows them. On a `snapshot` both say whether another process held the project as the
  copy was taken: if one did, those edits are alive only in it; if none did, they are gone; and where the server cannot
  tell, on macOS or where the user may not write Ghidra's lock file, the line says so. A line of its own counts the edits,
  script runs and analyses saved after the copy was taken, which it does not hold, and says how a newer copy is had.
  ([D167](docs/mcp/decisions.md), [D197](docs/mcp/decisions.md), [D225](docs/mcp/decisions.md),
  [D262](docs/mcp/decisions.md))
- A server killed while it saved could leave a program no open could read. Ghidra writes a database file's header last and
  opens the newest file, so the killed save's file, with no header, stood in front of the save before it, and every open
  failed with `Unrecognized file format`. The next open drops that file and opens the program as the save before left it:
  `prior_markup.save_unknown` counts the killed save's edits, and `replay_markup` puts back those the project lacks.
  `AnalysisStore.Heal` does the same for the client library. ([D172](docs/mcp/decisions.md),
  [B54](docs/bridge/decisions.md))
- A server killed as it finished an import could leave an entry with no program name and no placement, and the same
  `open_program`, sent again, imported the binary a second time beside it. An import's markers are written whole, its
  record before its name, and an entry such a kill left earlier is set aside and imported again.
  ([D172](docs/mcp/decisions.md), [B54](docs/bridge/decisions.md))
- A `snapshot` or a `separateCopy` of a project that is open copied Ghidra's buffer of its holder's unsaved changes, a
  file as large as the program's database that no copy reads. It is left out. ([D172](docs/mcp/decisions.md))
- A `GhidraServerPool` batch ended by three failed restarts threw the last restart's failure alone, without the count of
  items that had completed. It ends with that count, `N of M items had completed`. ([B5](docs/bridge/decisions.md))
- An open that found a project lock held read it as another server's at once; it waits up to five seconds for the lock to go.
  ([D48](docs/mcp/decisions.md))
- `import` on `open_program` was repeated by a second open of the same program in one process.
- `xrefs` with a `null` `direction` and `read_string` with a `null` `encoding` answered with a `NullReferenceException`; each
  refuses it as an unknown value and names the ones it takes. An omitted `direction` still means `to`, and an omitted
  `encoding` `ascii`.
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
- A start that failed for want of a usable java said only `exited with code 1 before listening` and the JVM's last lines, and
  `server_info` called a java found on `PATH` `unknown` and advised setting `JAVA_HOME`, which the machine had and the client had
  not passed on. A start that exits before listening, runs out of time, or cannot start the java now names the java it ran and
  what chose it, and the MCP server adds which of `JAVA_HOME` and `GHIDRA_INSTALL_DIR` neither a flag nor its environment gives.
  ([D97](docs/mcp/decisions.md))
- Any other `Error` a script throws, a `StackOverflowError` among them, reached the client as a bare `UNKNOWN` with "Application
  error processing RPC". It is that script's failure, with the error's name in its text, and the engine answers the next call. An
  `OutOfMemoryError` still ends the JVM.
- `open_program` on a folder, and on a path where no file is, both said "neither an existing file nor a 64-character sha256". A
  folder is called a folder, and a missing file names the full path that was looked for.
- A second caller joining an import already running for the same binary with another placement (`languageId`, `baseAddress`,
  `entryPoint`, `memoryPlan`, `analyzerOptions` or `seedFile`) was handed the first caller's program with no word of it. It
  gets the import its placement names, as a cached open naming another placement does, and so does an open on another
  server that finds the first import made meanwhile. ([D123](docs/mcp/decisions.md))
- `open_program` of a program already open waited behind any script running on it, for as long as the script ran. It answers
  without the counts (see What you have to change). ([D100](docs/mcp/decisions.md))
- An open that reached for the import lock as another opener let go of it could fail with `UnauthorizedAccessException` on
  Windows. It waits that out, five seconds at most for each release it races, however long it waited behind holders in between,
  after which a store this process cannot write still fails the open. Why a release refuses an open: the comment in
  [`AnalysisStore.AcquireImportLockAsync`](src/GhidraSharp/AnalysisStore.cs).
- A `find_bytes` match outside every function came back with no `function` and no `function_entry`, since the transport leaves
  out a null, so it read like a match whose function was left out. Each match now says `in_function`.
- `function`, `decompile`, `function_fingerprint` and `call_graph` at an address no function holds said only `GetFunction failed:
  no function found`. They now refuse with what is there: an instruction no function covers, or the one the address is inside,
  defined data, undefined bytes, or no memory, and point at `define_function` where code is; `decompile` names its own
  `asEntry` first, which reads that code on a program opened read-only too. ([D104, D178](docs/mcp/decisions.md))
- The same tools given an import's name said only that no function was found at it. A name no function has and an import does is
  now refused with the import's library and its `xref_address`, which `call_graph` and `call_arguments` take; for an import that
  is no function the refusal, by its name or at that address, names `xrefs` and `anchors`. ([D273](docs/mcp/decisions.md))
- `listing` from an address no instruction starts at listed from the next one without a word, so rows hundreds of bytes on, past
  undefined bytes nothing disassembled, read as code at the address asked for. ([D105](docs/mcp/decisions.md))
- `data_at` at an address no item starts at said only that no data item starts there, even where `function` had sent the caller
  to it. It now says what is there: the inside of a data item, with where it starts, or an instruction.
- An edit or a save that landed answered as a failure when the journal refused its line, on a read-only or full volume or with
  another process holding the file shut, which invited making it again. It answers as done and says what the missing line costs;
  `define_function` says it in a new `notice` field. ([D22](docs/mcp/decisions.md))
- A save that waited for its turn while its JVM died wrote `save_attempt` first, so the edits that went with the JVM counted as
  `save_unknown` instead of `lost`. A save on a JVM already gone writes no line and fails as any call on a dead JVM does.
  ([D110](docs/mcp/decisions.md))
- A save whose `save_attempt` line the journal refused failed with the bare I/O error, which read as a save that failed on its way
  and may have half landed. It says nothing was saved, why, and to make the journal writable and save again.
  ([D110](docs/mcp/decisions.md))
- A project moved to `quarantine/` whose other files could not follow left no `quarantine` line, so later opens did not name the
  folder that may hold its saved markup. The line is written before the error.
- An open of a cached project whose structure is whole and whose database Ghidra cannot read failed with Ghidra's words alone, such
  as `Unrecognized file format`, on every open. The error names the store entry's folder and says to move it out. A server
  older than the MCP server's client, or one that died, is not taken for such a project, and its words come alone.
  ([B34](docs/bridge/decisions.md))
- Lines a session of an earlier version still wrote under the old `<aa>/` layout were all read before the flat file's, so the fold
  and the counts took them out of order. They are read among the flat file's by `ts`. ([D117](docs/mcp/decisions.md))
- A format 1 line whose `address` held a symbol name, such as `Loop_Start`, read back lowercased, as if it were an address. Only an
  address is lowercased and stripped of `0x` and leading zeros.
- `open_program` with a base named with its space, such as `ram:1000`, refused the store a bare `1000` had imported. It opens that
  store now, and an entry point still compares with its space. Why: the comment on `SameBase` in
  [`SessionManager.Importing.cs`](src/GhidraSharp.Mcp/Session/SessionManager.Importing.cs).
- `call_graph` refusing a target name several imports share listed each import twice: as itself and as the loader's placeholder.
- A `call_graph` search that met a function with no code decoded read it as a function that calls nothing, and could answer
  `not_reached`. It answers `goal_status: "unknown"` with `stopped_by: "not_disassembled"`. ([D112](docs/mcp/decisions.md))
- An MCP store entry that lost its `.program` marker was taken for an unfinished import: it went to `quarantine/`, and the next
  open re-imported and left the project's saved markup in that folder. With its `.import` record there the entry is whole, and
  the next open takes the project's lock, opens the program that records the binary's SHA-256 and then writes the marker again;
  a snapshot opens its copy that way. While another process holds the project, that open is refused with the holder named and
  writes nothing into the entry. A project with no program, or more than one, recording the SHA-256 fails the open, naming each
  program and the hash it records. ([D114](docs/mcp/decisions.md), [D115](docs/mcp/decisions.md))
- A Java script was compiled with every file in its folder: a file beside it declaring the same class refused it, every error
  in the folder came back as its own, and each run left a compiled bundle under Ghidra's user settings that nothing deleted. It
  compiles alone from a copy, and its bundle goes after the run, whether the script ran or did not compile. What that changes
  for a script that took a class from a file beside it is under What you have to change. ([B37](docs/bridge/decisions.md))
- `decompile` and `function` cut a page of code that has no line break in reach between the two halves of a character outside
  the BMP, such as an emoji. The transport sent each half as U+FFFD, so following `next_offset` lost the character. That cut
  ends a character earlier. ([D31](docs/mcp/decisions.md))
- The docs said a write needs a program opened with `writable: true` and fails on a read-only one; it does not. The server
  runs a write on any open program. On a project's program opened read-only, by name or by `OpenProgramBySha256Async`, or on a
  binary imported with no project, each write succeeds and shows in later reads until the program closes. `SaveProgram` is the
  call that fails, and nothing reaches the project. 0.7.0 made the promise for `RenameSymbol`, `ApplyDataType`, `SetComment`
  and `SetBookmark`, and its server ran them on a read-only program as this one does. `CreateLabel`, `DefineFunction` and
  `Analyze`, new in this release, run the same way. The client's XML docs and the README now say what happens. No reply says
  how a program was opened, so a caller that must not change a read-only program remembers how it opened it and holds back the
  write itself; the MCP server already refuses these writes there ([B40](docs/bridge/decisions.md),
  [D138](docs/mcp/decisions.md)).
- `writable` on `OpenProgramAsync` is ignored for a binary imported with no project. Such a program takes writes either way
  and can never be saved; use `CreateProjectAsync` for one that can. The docs no longer call that import a scratch project: none
  is created.
- A script cannot save the program it runs on. Its own save of the current program throws on every open, on a program
  opened writable too, where a script runs inside a transaction. What it changed stays in memory; save with `SaveProgramAsync`
  once `RunScriptAsync` has returned.
- The XML doc of `CreateProjectAsync`'s `entryPoint` and the proto comment said an import with no entry point finds no code; a
  headerless import with none stated is decoded from its base.
- **A raw import with a base keeps the processor's own blocks where the processor has them.** `CreateProjectAsync` with a
  `baseAddress`, and `open_program` with one, moved every block of the default address space by the base, the blocks a
  language's definition places among them: under `tricore:LE:32:tc29x` at base `0x80000000` the timer registers the processor
  has at `f0000000` sat at `70000000` with their labels, so a peripheral access resolved to another block's names or to no
  block. The image's block now goes to the base and the processor's blocks, labels and entry points stay; one the image lies
  over is not made, and the import's warnings say so. The reported base is still the stated one. A program imported before
  the fix is not repaired: import it again (What you have to change, above). ([B57](docs/bridge/decisions.md))
- **`decompile` reads a bare hexadecimal `nameOrAddress` as an address when no function has that name,** as `function`
  already did: 0.7.0's `decompile` answered that it found no function of that name, so `nameOrAddress: "0000cafe"` now gives
  the function at `0000cafe` there too. ([D228](docs/mcp/decisions.md))
- **`close_program` said nothing of what a forced close discarded for every caller of the program.** A close of a program
  holding unsaved work was refused as `has unsaved changes; save_program first`, and with `force` answered `closed`. The
  refusal now counts the edits and script runs no save has reached and names `open_program`'s `separateCopy` and
  `asImported` for working apart from them; a forced close that discarded any answers `closed, discarding` and their count,
  and the description says that callers share a program's unsaved work. A close that discarded nothing still answers
  `closed`. ([D236](docs/mcp/decisions.md))
- The MCP server's session manager disposed a second time, or by two callers at once, threw `ObjectDisposedException` on a
  lock its first dispose had disposed, and a call that reached it after its end was refused in that lock's words. Every
  dispose returns the one end, and a call after it is refused naming the session manager. ([D240](docs/mcp/decisions.md))
- A call that left out an option the tool requires was answered in the MCP SDK's words, `ArgumentException: The arguments
  dictionary is missing a value for the required parameter 'address'`. It is refused in the shape an option the tool does not
  have is, naming what it left out and the options the tool takes: `'listing' needs option 'address'; it takes programId,
  address, count, offset, limit`. So is a call that gives such an option as `null`, or no arguments at all, and an entry of
  `memoryPlan`, `context` or `define_struct`'s `fields` that leaves out a field the schema lists as required, which was taken
  with that field's default. ([D241](docs/mcp/decisions.md))
- A call with a text that holds half of a surrogate pair, as a JavaScript or a Python client sends one cut in the middle of an
  emoji, was answered with a JSON-RPC error, "An error occurred.", naming neither the tool nor the option. It is refused as a
  tool result, as every other refusal of an option is: `'comment' cannot read option 'text': character 1 of it is \ud83d, half
  of a surrogate pair with no other half`. The tool does not run. ([D269](docs/mcp/decisions.md))

### Under the hood

- ModelContextProtocol 2.3, which speaks the 2026-07-28 MCP revision and still accepts older clients. ([D90](docs/mcp/decisions.md))
- grpc-java 1.85 with Netty 4.2, protobuf 4.36 / 3.36, Grpc.* 2.85, Gradle 9.8.2.
- `bench/GhidraSharp.HeldProjectView` reruns the measurement of a held project listed beside its holder, against this
  server or, built in the tree from before the list took the lock, against that one; `bench/README.md` says how.
  ([B33](docs/bridge/decisions.md), [D121, D161](docs/mcp/decisions.md))
- `bench/verify.py` excuses decompiler nondeterminism per function, and by name. It excused a target's whole decompile dump
  when two pyghidra runs differed anywhere, so a bridge difference at one function passed behind a flap at another. A function
  is now excused only when the two pyghidra runs differ at it and the bridge's text equals one of them, with the same functions
  in all three dumps; `bench/REPORT.md` names each excused address, and a flap the bridge matches over unequal dumps is
  named as one in the target's note, which still fails the run. Two runs can miss a function that differs rarely: run again before reading a
  decompile mismatch as a bridge bug.
- `TrackedFilesTests` refuses a NUL byte in any tracked file but the Gradle wrapper jar, on disk and in the staged copy. A raw
  NUL inside a string literal had made git keep `ImportPlanIntegrationTests.cs` as binary, outside the line-ending rule; the
  literal now says `\0`, and the compiled string is the same.
- The test suite keeps what it puts in the temp folder in one folder of its own, and removes it when it ends, with what the
  servers and builds it starts put there: a run had left behind each `ghs_` folder a test made and did not remove. The servers
  it starts keep their launch folder and, on Windows, Ghidra's cache in that folder too: a run had written jars into your own
  launch folder and rewritten your Ghidra cache's map. ([D230, D231, D253](docs/mcp/decisions.md))
- A test skipped for want of a prerequisite says what it lacks in one message for each server it starts, the source build,
  the stub engine, the installed dist or 0.7.0's server, where nine wordings said it before. ([D255](docs/mcp/decisions.md))
- `gradlew installDist` installs over its own last install. It refused every install after the first, because Gradle looks for
  a `bin/` folder, and this dist keeps its launchers at its root.
- The integration tests refuse a server build that is not of the sources the tree holds, which they ran on before with
  nothing said. `gradlew writeServerArgs` writes, beside the argfile, the SHA-256 of each file the build is made from, and
  `gradlew installDist` the same beside the dist; a test that starts the source build, or the installed dist, checks that
  build's record and fails, naming the files that differ and `cd server && ./gradlew writeServerArgs installDist`. A build
  from before this has no such record: run that once. ([D237, D248](docs/mcp/decisions.md))
- The integration tests run in parallel, at most three classes holding servers at once, beside a serial core of the classes
  that change the process's environment, kill processes, hold locks or launch packages, which runs alone: the whole suite took
  38 minutes where it took 70 one test at a time. `--parallel none` still runs it so. ([D256](docs/mcp/decisions.md))

### Known issues

- **Over a `volatile` range the decompiled C can leave out a read and shorten a mask.** A read whose value the code
  does not use can be absent from the C with no warning. `x & M`, with `M` loaded from memory and the result written back
  to the byte `x` was read from, can be printed as `x & 1` for an odd `M` and as `0`, with the read gone, for an even one:
  seen where the code also masks the processor's status register with the register that holds `M`. Both are Ghidra's
  decompiler, seen on SuperH code under Ghidra 12.1.2 and 12.2; `listing` shows every access and the address the mask is
  loaded from, where `read_bytes` gives its value. ([D263, D278](docs/mcp/decisions.md))
- **A call through a table that analysis resolved into data counts as resolved:** `unresolved_call_sites` leaves it
  out. Two builds of the same code can differ there, which `transfer_markup` then reports as `shape_differs`.
- **`replay_markup` can bring code back otherwise than it stood, with no row that says so,** on a program built again from its
  journal or after a crash that took edits no save held. A function can come back cut short, without a block that another one has
  now, with one it had lost, or as a stub where it was an ordinary function: the replay makes the functions first and lays the
  types behind them, and Ghidra ends a body at what stands decoded then. Code that a clear took can stand again where a function
  made after the clear goes to it. And code that no line of the journal holds can be gone: what an analysis, a script, a refused
  definition or a function lost in the crash had decoded. The decisions name the cases known. What a save holds is not played
  again, so save as you go and keep the store. ([D276, D285, D286, D287](docs/mcp/decisions.md))
- **A function made where code stands decoded can end with that code.** Ghidra does not decode on from an instruction that stands, so
  where an earlier decoding had stopped short, `define_function` makes the function that short and `decoding_stopped` does not name
  the place. The reply's `body` shows where it ends.
- **`decoding_stopped` is of the function asked for alone:** what a stub jumps to, made by the same call, can end short with no word
  of it. `also_made` names that function, and `function` at its entry gives its body.
- **`transfer_markup` holds a match to the calls of the two functions and not to a jump to an import,** a tail call to one among them.
- **`define_struct` can answer that it replaced a type twice before it answers unchanged:** where the C source states a type again that
  another type of the program holds, together with a new type around that other one. The layout is right from the first call on.

## 0.7.0 — 2026-08-04

### You have to change five calls

Each break was chosen so the compiler stops you rather than the behavior changing under a call that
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

Three behavior changes with no signature to warn you:

- **A rename is screened before it is applied.** Ghidra accepts `FUN_00001000` as a user-applied name,
  and the symbol then reads as named while carrying nothing the placeholder did not. Names with
  illegal characters and Ghidra's own placeholder forms (`FUN_`/`LAB_`/`SUB_`/`DAT_`/`EXT_` plus an
  address) are refused rather than applied. A duplicate now says which name is taken.
  ([D23](docs/mcp/decisions.md))

- Canceling a call throws `OperationCanceledException`, not `RpcException`. Every
  `catch (OperationCanceledException)` a .NET caller writes used to miss. ([B2](docs/bridge/decisions.md))
- Server JVMs exit on `OutOfMemoryError` by default (`GhidraServerOptions.ExitOnOutOfMemory`). HotSpot's
  own default leaves a process that is alive but may hold its engine lock forever — the one state
  nothing can recover from. ([B4](docs/bridge/decisions.md))

### Fixed in 0.7.0

- **A failed edit no longer erases the session.** A program opened writable through `GhidraProject`
  holds an outer transaction for its lifetime, so every engine edit is a nested entry, and ending one
  as aborted marked the whole transaction aborted. The next `SaveProgram` rolled back to the last save,
  persisted the wiped state, and reported success. ([B1](docs/bridge/decisions.md))
- **`OpenProgram(projectPath:)` matches the program's name inside the project.** It used to fall back
  to the first program and report success, so a caller keying on success analyzed the wrong binary.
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

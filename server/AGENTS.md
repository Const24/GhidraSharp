# The Java server

Rules for `server/` and for the client code that starts it, beside the root [`AGENTS.md`](../AGENTS.md).
Why each trap is handled the way it is: [`docs/bridge/decisions.md`](../docs/bridge/decisions.md).

## Building it

- **Gradle needs `GHIDRA_INSTALL_DIR`**, and `build.gradle` stops at once when it is unset or holds no
  Ghidra install.
- **`options.release = 21` is load-bearing for a release.** Without it the class files carry whatever JDK
  Gradle ran on, and a build on JDK 25 fails on the JDK 21 the README promises, with
  `UnsupportedClassVersionError: class file version 69.0`. After a toolchain change, read the major version
  out of a class in the jar (65 is Java 21): the build succeeds either way.
- **The source-build loop:** `./gradlew writeServerArgs` writes the `@argfile` `build/ghidrasharp-java.args`;
  launch with `java @build/ghidrasharp-java.args`, or hand it to `GhidraServerOptions.ArgFile`. The tests
  take this path, and `installDist` produces the shippable dist. Beside the argfile it writes
  `build/ghidrasharp-sources.sha256`, a line for each file of `src/main`, `../proto` and `build.gradle`, and the tests
  refuse a build those files no longer match ([D237](../docs/mcp/decisions.md)). Gradle writes the file in UTF-8, which is how
  the client reads it; java itself reads an argfile through the ANSI code page of Windows, so by hand it
  wants a checkout under a path that code page writes as UTF-8 does, plain ASCII for one.
- **The dist is a build artifact.** After a new RPC, `./gradlew installDist`; without it a consumer calling
  the RPC fails at run time with "server does not implement 'X'", not at compile time. It installs over its
  own last install, and refuses a non-empty folder with no `lib/`, which is not one. The jar's manifest names
  the commit this folder and `proto/` last changed at, as `Server-Sources-Commit`, and a `dotnet pack` refuses
  a dist whose jar names another than git gives: after a commit here, `installDist` again before a pack or
  the tests that pack ([D165](../docs/mcp/decisions.md)). It writes the sources record beside the dist, in
  `build/install/`, and the tests that start the dist refuse one whose sources differ ([D248](../docs/mcp/decisions.md)).
- **Ghidra's jars are on the main classpath only, never the test set**, so the Gradle tests run no Ghidra
  code; they still compile against it, and need the install above.
- **Protobuf is a pair.** C# `Google.Protobuf` 3.36.x and Java `protobuf-java` 4.36.x are one protobuf
  release, pinned together, and `Ghidra/Debug/**` is off the classpath because it ships 4.31. Move one side
  alone and the wire breaks.
- **Check a Ghidra API with `javap` against the jars before writing to it.** It is not what an LLM
  remembers: `DefinedDataIterator.definedStrings(Program)` does not exist, and the working call is
  `DefinedDataIterator.byDataInstance(program, StringDataInstance::isString)`.

## Running it

- **`Ping().ServerVersion` is empty in a source build**, and that is correct: it is
  `getImplementationVersion()`, read from the jar manifest, and an `@argfile` launch runs loose classes.
  From the dist, which both packages carry, it reports the version. A hardcoded constant would let an unversioned
  build claim one.
- **`GHIDRASHARP_ENGINE=stub`** runs a real gRPC server over the transport-only `StubEngine`, with no Ghidra
  install; any other value selects `GhidraLibraryEngine`.
- **`GHIDRASHARP_PORT`** sets the listen port (default `50080`; 0 takes a free one). The line the server
  prints is a contract: the client reads its port from it.
- **A start puts no jar of the server or of Ghidra on java's command line.** Java on Windows reads that line
  through the ANSI code page, and Windows cuts it at 32,767 characters, so `GhidraServer` writes the classpath
  into the manifest of a small jar in the launch folder, `ghidrasharp-launch` under the user's local application
  data or the one `LaunchDirectory` names, and runs `java -cp ..\<name>.jar <main>` from the JVM's own folder there
  (`../` elsewhere); an argfile it reads itself, as UTF-8, and takes the classpath out of. Three things follow, and
  each breaks a start when dropped ([B55, B70](../docs/bridge/decisions.md)):
  - `main` calls `LaunchClassPath.expandProperty()` before anything of Ghidra runs. Ghidra finds its classes
    through `java.class.path`, which under this launch names the one jar.
  - `main` prints `[GhidraSharpServer] classpath from …` before the listening line. That line is a contract
    too: a start that gave java a jar refuses a server that listens without it as older than the client.
  - Java's working directory is the JVM's own folder, not the client's. A path the server is sent arrives whole
    from the client of a started server (`GhidraClient.OnDisk`), so a new request field that names a file goes
    through it; whatever else the server reads from its environment has to be a full path.
- **Each started JVM has a folder of its own in the launch folder,** `jvm-<hex>`, where java runs and so writes its crash
  report, and its temp folder `tmp` in it, handed to java as `TMP` and `TEMP`. On Windows that is java's temp folder, so
  Ghidra's load, which deletes every cache file in its temp folder, reaches no other JVM's. A start refuses a launch folder
  that cannot give a JVM both, before java runs: on Windows one of more than 234 characters, past which java does not read
  `TMP` whole, and on every system one in which no new folder can be made. `PrepareLaunchFolder` takes the same steps, so a
  check of the folder and a start agree: change them in that one place. The server's dispose waits for the JVM, removes
  `tmp`, and removes the folder unless the JVM wrote anything else there, and a start removes jars and folders older than a
  week but a folder a live server holds. A new place a JVM writes goes there, by a relative path or through the environment,
  never as an absolute path on the line ([B69, B70, B71](../docs/bridge/decisions.md)).
- **Server resolution** in `GhidraServer.StartAsync`: an explicit `ServerDirectory`, then an explicit
  `ArgFile`, then `GHIDRASHARP_SERVER_DIR`, then `AppContext.BaseDirectory/ghidrasharp-server`, which must
  contain `lib/`. Explicit options beat the environment, and `GhidraServer.Locate` says which won.
- **Spawned JVMs sit in a Windows job object** (`ProcessJob`), so they die with the host even on a hard
  kill. Elsewhere only orderly disposal stops them, and a force-killed host leaks JVMs holding project
  locks.

## Pool memory

`GhidraServerPool` runs N independent server JVMs: a server holds one program by design, so corpus-scale
work means N instances, not N threads. Constants in `GhidraLibraryEngine.java` keep an N-way pool alive
under memory pressure:

- **`DECOMP_RECYCLE_EVERY = 1500` is the control on resident memory.** One `DecompInterface` owns one
  native `decompile.exe`, whose memory only grows across a sweep, to several GB per server on a
  90k-function binary. Disposing and rebinding the interface every 1500 functions resets it. The counter
  is per engine, not per sweep, because that process outlives any one call: thousands of single
  decompiles need recycling as much as one whole-program sweep.
- **`DECOMP_MAX_INSTRUCTIONS = 50_000`**, below Ghidra's 100k default, is the only bound on one
  pathological function. Its peak is in the native process, outside the JVM heap, where one such function
  committed about 18 GB, so `-Xmx` cannot touch it. A function over the limit yields a failure marker, and
  ordinary functions stay well under 20k instructions. Lower it to 20–30k if one still gets through at
  high N.
- **`DECOMP_MAX_PAYLOAD_MB = 50`** equals Ghidra's own default, so it adds no protection beyond the two
  above; it is not the memory lever.
- **`recycleDecompiler()` never throws.** On failure the binary's stream ends with `onCompleted`, not
  `onError`, because `BatchExtractor` writes the `.c` only after the loop, and an abort would discard a
  large binary's whole decompile. Each function the sweep did not reach still gets a row in
  `.failures.tsv`.

`GhidraServerOptions.JvmMaxHeapMb`, which every server in a pool starts with, is a ceiling, not a
reservation (there is no `-Xms`), so a small target stays well under 1 GB. On a small host, lower it
toward host RAM divided by N.

## Ghidra traps

Each was invisible from the call site and expensive to find.

- **Never end a transaction as aborted** (`GhidraLibraryEngine.mutate`). A writable program opened through
  `GhidraProject` holds an outer transaction for its lifetime, so engine transactions nest, and aborting
  one marks the whole transaction aborted: the next `SaveProgram` rolls back to the last save, persists
  that, and reports success. The one way to take edits back is a pass's end, `endPass`: `GhidraProject.checkPoint` before
  the edits and `GhidraProject.rollback` after them end the outer transaction itself and open the next, and what stood
  unsaved before the check point stays (B78). A save, an open, a close, a script or an analysis between the two would end
  or leave that transaction, so the service refuses them there.
- **`OpenProgram(projectPath:)` matches the program's name inside the project**, not the project's, and
  fails when none matches; a name that starts with `/` is a path in the project's folders, the form
  `ListProjectPrograms` gives. With `program_sha256` instead it takes the project's lock and only then reads
  the project for the program that records that hash. `ListProjectPrograms` reads under that lock too and
  refuses a project another process holds: Ghidra's lock-free view, read beside a holder that saves, made the
  holder's deletes fail, once came back short, and writes a folder into a project that lacks one (B33). Do not
  read a held project's files in place; read a copy, as the MCP layer's snapshot does (D99).
- **`Ping` takes no engine lock.** An import or an analysis holds the lock for its whole length, so a liveness
  check that took it would block for hours; the Ghidra version is cached after the first init.
- **A decompile sweep takes the lock for one function at a time, and never while it hands a result over.**
  The stream's handler waits there for the client to read, and a wait under the lock stops every other call
  on the server. So between two functions of a sweep anything can happen to the program, a close included:
  the sweep walks the entries it listed at its start and checks the program is still the one it began on (B45).
- **Offsets from different address spaces do not compare.** On a Harvard target a data-space reference
  can fall numerically inside a code-space function; `AddressText` keeps the space, so `BatchExtractor`
  leaves the attribution blank rather than naming the wrong function.
- **Where addresses count words, the printed number is not a byte offset.** AVR8's code space prints byte 5
  as `code:0002.1`, and every function body ends in that form. The text does not say how wide a word is,
  so the client can order such addresses and only the server can add to one (B16, B17).
- **Ghidra makes the two folders of its file cache by a check and then a make,** on a JVM's first import, and fails the
  import whose make finds a folder another JVM made in between. So `ensureInitialized` makes both first, through
  `FileCacheFolders`, in the folder `Application.getUserCacheDirectory()` answers. The two names are copied from Ghidra: a
  version that renames them brings the race back, and `GhidraCacheFoldersTests` then names the folder it made (B72).
- **`PseudoDisassembler.disassemble(address, context, isInDelaySlot)` never reads its flag** (Ghidra 12.2). An instruction
  read through it in a delay slot comes back unmarked, `nop` where the listing writes `_nop`, so `DecodeInstructions`
  parses a slot itself with `Language.parse(..., true)` after `setTargetContextForDisassembly` (B42).

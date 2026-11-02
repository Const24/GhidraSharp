# GhidraSharp — maintainer guide

Guidance for anyone (human or agent) **maintaining** GhidraSharp: a typed **C#
client for Ghidra** over a small gRPC bridge. This file captures the decisions
and traps that are not obvious from the code.

`README.md` owns everything a *consumer* needs — architecture diagram,
prerequisites, install, quickstart, running the server, `GhidraServerPool` /
`BatchExtractor` usage, the full RPC list, build/test commands, scope, and the
loopback security posture. This file does **not** restate those; it points at
README and covers what README does not.

## Which file a thing goes in

Pick by what would force the text to change.

| | owns | changes when |
|---|---|---|
| `README.md` | what it is, install, one quickstart, **the list of what is bridged**, links out | the pitch, the first five minutes, or the surface changes |
| `CHANGELOG.md` | what changed per release, and what a consumer must fix | a release |
| `SECURITY.md` | the posture, and where to report | the posture changes |
| `docs/<subject>/using.md` | how to do a thing that is too long for the README | the surface changes |
| `docs/<subject>/architecture.md` | how it is built — present tense, edited in place | the shape changes |
| `docs/<subject>/decisions.md` | why — append-only, `Proposed` until code confirms it | never; supersede instead |
| this file | rules for whoever maintains it | a rule changes |

Two subjects: [`bridge/`](docs/bridge/) (client, wire, Java server) and [`mcp/`](docs/mcp/) (the
agent-facing server).

**The changelog and the decisions do not overlap, because the changelog never argues.** It states the
change, says what to do about it, and links `Bn`/`Dn` for the reasoning. A rationale that appears in
both will rot in one of them.

**The bridged-surface list lives in the README and nowhere else.** It was briefly split into a
`docs/bridge/api.md`; two lists of the same thing drift, and the README is the one an evaluator
actually reads. A new RPC adds its line there in the same commit that adds the RPC.

**The README ships inside all three NuGet packages** (`PackageReadmeFile`), and nuget.org does not
resolve repo-relative links. Links to files in this repo must be absolute
`https://github.com/Const24/GhidraSharp/blob/main/…`. It is ugly and it is the only thing that works
in both places.

## Three artifacts that must move together

| Artifact | Built from | Ships as |
|---|---|---|
| C# client | `src/GhidraSharp/` (`net10.0`) | NuGet `Const24.GhidraSharp` |
| Java server | `server/` (Gradle, Ghidra-as-library) | NuGet `Const24.GhidraSharp.Server` + a GitHub Release zip |
| MCP server | `src/GhidraSharp.Mcp/` (stdio, over the client) | NuGet dotnet tool `Const24.GhidraSharp.Mcp` |

`proto/ghidrasharp.proto` is the single source of truth for the wire contract —
both sides generate from it, nobody hand-writes DTOs. On the C# side the
generated types are `Access="Internal"` and reach the tests through
`InternalsVisibleTo`; the only public surface is the hand-written result records
in `Model.*.cs`.

**Version them in lockstep.** Four files carry the same version and move
together:

- `src/GhidraSharp/GhidraSharp.csproj` (`<Version>`)
- `src/GhidraSharp.Server/GhidraSharp.Server.csproj`
- `src/GhidraSharp.Mcp/GhidraSharp.Mcp.csproj`
- `server/build.gradle` (`version = ...`)

`CHANGELOG.md` gets that version's section in the same breath, before the tag.

A client and a server from different versions can disagree about the proto. The
`Ping` handshake (→ `server_version`, and gRPC `UNIMPLEMENTED` → "update your
server") exists precisely to make that skew *loud* instead of mysterious. `GhidraServer.StartAsync` pings under
its deadline and reads the port from the server's `listening on` line, so a server too old to report a port it
picked fails the start ([B24](docs/bridge/decisions.md)).

## Adding an RPC — the full stack, in order

Miss a layer and it either won't compile or will silently no-op in tests:

1. `proto/ghidrasharp.proto` — the rpc + its request/reply messages.
2. `GhidraEngine` (Java interface) + any result records.
3. `GhidraLibraryEngine` — the real implementation against the Ghidra API.
4. `StubEngine` — the no-Ghidra stub.
5. `GhidraSharpServiceImpl` — proto ↔ engine mapping (+ imports).
6. C# `Model.<subject>.cs` — the public record, and `GhidraClient.<subject>.cs` — the async method, under
   the subject whose group the README lists the RPC in.
7. `FakeEngine` / `FakeServer` (tests) — canned responses.
8. Tests: a Java service test, a C# contract test against the fake, and — if it
   touches real Ghidra behaviour — an integration test.
9. Rebuild the server dist (see below).

**The tests project does not generate its own proto stubs** — it reaches the
generated types via `InternalsVisibleTo`. Adding a `<Protobuf>` item there
produces a duplicate-type build break.

**Verify the Ghidra API before writing against it.** Ghidra's API is not what an
LLM remembers it to be: `DefinedDataIterator.definedStrings(Program)` does not
exist in 12.1 — the working call is
`DefinedDataIterator.byDataInstance(program, StringDataInstance::isString)`.
Confirm signatures with `javap` against the Ghidra jars rather than guessing.

## Rebuild the server dist (the trap that bites hardest)

Adding an RPC to the client and the proto is **not** enough. The on-disk server
distribution (`server/build/install/ghidrasharp-server`, and the packaged zip)
is a build artifact — if you don't rebuild it, a consumer calling the new RPC
fails at **run time**, not compile time, with "server does not implement 'X'".

```sh
server/gradlew -p server installDist    # needs GHIDRA_INSTALL_DIR
```

If Gradle refuses because the install dir is non-empty, delete it first. This has
already broken a downstream consumer once — treat rebuilding the dist as the
final mandatory step of adding an RPC.

## Build & test — and the silent-skip trap

README lists the commands. The maintainer-critical subtlety it doesn't spell out:
**a green `dotnet test` can mean nothing was really tested.** The integration and
pool tests are gated by `Prerequisite.Require` and **skip silently** when
prerequisites are absent:

- `EngineIntegrationTests` needs `GHIDRA_INSTALL_DIR` + `JAVA_HOME` + the argfile
  `server/build/ghidrasharp-java.args`.
- `ServerPoolTests` uses the stub engine and needs only `JAVA_HOME` + that argfile.
- `PublishedCopyTests` needs `GHIDRA_INSTALL_DIR` + `JAVA_HOME` + the build in the source tree it
  publishes, which a build under `--artifacts-path` does not leave.

Run `cd server && ./gradlew writeServerArgs` first, then — before believing a
green run touched real Ghidra — turn a missing prerequisite into a failure:

```sh
GHIDRASHARP_REQUIRE_INTEGRATION=1 dotnet test --solution GhidraSharp.slnx   # anything but unset, empty or 0 turns it on
```

Every gate goes through `Prerequisite.Require`, and `PrerequisiteTests` refuses a new test
that skips on its own. A platform limit — no job objects off Windows, no byte-range locks on
macOS — stays a plain skip with `OperatingSystem` as its whole condition, because no install
would cure it.

**A filter can no longer be silently ignored.** `global.json` selects the
Microsoft.Testing.Platform runner, so a filter matching nothing exits 8 instead of
running the suite. That leaves the skip above as the one false picture, and CI cannot
cover it: a runner has no Ghidra install.

**The correctness tier is `[Trait("Tier","Correctness")]`:** exact answers on images whose every
instruction is written in the test, with controls that must be refused. It needs the same prerequisites,
and runs alone with `dotnet test --project tests/GhidraSharp.Tests --no-build --filter-trait "Tier=Correctness"`.

## Server pool memory knobs

`GhidraServerPool` runs **N independent server JVMs** — the server is
single-program by design, so corpus-scale work means N instances, not N threads.
Four constants in `GhidraLibraryEngine.java` keep an N-way pool alive under
memory pressure; none is arbitrary:

- **`DECOMP_RECYCLE_EVERY = 1500`** (`:77`) — the **primary RSS control** for a
  whole-program decompile. One `DecompInterface` owns one native `decompile.exe`
  whose resident memory only *grows* across a sweep; on a ~90k-function binary it
  creeps to multiple GB per server and breaks any RAM-bounded pool. Disposing +
  rebinding the interface every 1500 functions (`:197`) resets it. This — not any
  size cap — is what keeps each pooled server within a predictable budget.
- **`DECOMP_MAX_INSTRUCTIONS = 50_000`** (`:84`, below Ghidra's 100k default) —
  the only lever that bounds a single pathological function. Its peak lives in the
  **native** `decompile.exe`, entirely outside the JVM heap: one such function
  once committed ~18 GB, and `-Xmx` cannot touch it. A bailed function yields a
  failure marker; legitimate functions (well under 10–20k instructions) are
  unaffected. Lower it to 20–30k if a monster still slips through at high N.
- **`DECOMP_MAX_PAYLOAD_MB = 50`** (`:78`) — a belt-and-braces per-function
  payload ceiling. It equals Ghidra's own default, so in practice it adds no
  protection beyond the two controls above; do not mistake it for the RSS lever.
- **`recycleDecompiler()` is best-effort and never throws.** On failure the
  binary's stream ends via `onCompleted`, not `onError` — `BatchExtractor`
  buffers and writes the `.c` only *after* the loop, so a hard abort would have
  discarded the entire decompile of a large binary. Each function the sweep did
  not reach still gets a row in `.failures.tsv`, read against the function list.

`GhidraServerPool` also has a `JvmMaxHeapMb` ceiling (not a reservation — there is
no `-Xms`), so small targets still use well under 1 GB. On a constrained host,
lower it toward host-RAM/N.

## Environment & build traps

- **Gradle needs `GHIDRA_INSTALL_DIR`.** `server/build.gradle` stops at once when the
  variable is unset or does not hold a Ghidra install. It used to fall back to a hardcoded
  path, which surfaced as a wall of `cannot find symbol: ghidra.*`.
- **The Java build pins `options.release = 21`, and it is load-bearing for a release.** Without it
  the class files carry whatever JDK Gradle ran on: built on JDK 25, the shipped zip fails on the
  JDK 21 the README promises, with `UnsupportedClassVersionError: class file version 69.0`. Verify
  after a toolchain change by reading the major version out of a class in the jar (65 = Java 21),
  not by trusting that the build succeeded — it succeeds either way.
- **`Ping().ServerVersion` is empty in a source build**, and that is correct: it comes from
  `getImplementationVersion()`, which reads the jar manifest, and an `@argfile` launch has loose
  classes and no manifest. From the dist or the Release zip it reports the real version. Do not
  "fix" it by hardcoding a constant — an unversioned build saying `0.7.0` is worse than one saying
  nothing.
- **`GHIDRASHARP_ENGINE=stub`** runs a real gRPC server backed by the
  transport-only `StubEngine` — no Ghidra, no `GHIDRA_INSTALL_DIR` needed. Useful
  for exercising the wire without an install. Anything else selects the real
  `GhidraLibraryEngine`.
- **`GHIDRASHARP_PORT`** overrides the listen port (default `50080`), and 0 takes any free one. The line the server
  prints is a contract: the client reads its port from there.
- **Source-build loop:** use `./gradlew writeServerArgs` (emits a Java `@argfile`
  at `server/build/ghidrasharp-java.args`) and launch with
  `java @build/ghidrasharp-java.args`, or feed the argfile to
  `GhidraServerOptions.ArgFile`. This is the path the integration/pool tests take;
  `installDist` is for producing the shippable dist.
- **Server resolution** (`GhidraServer.StartAsync`): explicit `ServerDirectory`
  → explicit `ArgFile` → env `GHIDRASHARP_SERVER_DIR` →
  `AppContext.BaseDirectory/ghidrasharp-server` (dir must contain `lib/`).
  Explicit options beat the ambient env; callers should not have to know paths. `GhidraServer.Locate` says which won.
- **MSBuild output is locale-dependent here** (currently emits Russian-locale
  text). Scrape **exit codes**, not stdout, for "error"/"warning" when scripting a
  build.
- **A running consumer locks the build output.** An MCP server (or any app holding
  `Const24.GhidraSharp.dll`) makes `dotnet build` fail with `MSB3026 … being used by
  another process`, naming the PIDs. Stop it, or build elsewhere with
  `dotnet build --artifacts-path <dir>` — but then re-check the skip counts: the
  integration gate needs the repo, and anything that moves the output moves the
  walk-up (`RepoLayout` anchors it on the source path for exactly this reason).
- **Spawned server JVMs are tied to a Windows job object** (`ProcessJob`), so they die
  with the host even on a hard kill. On Linux/macOS only orderly disposal applies — a
  force-killed host there still leaks JVMs holding project locks.

## The enforced contract — four root files

The build *is* the gate; there is no separate lint step to drift from it. Nothing
in the chain sits above the repo root, so a clone builds identically on a fork or
a runner. Marked `shared-core v1` — byte-identical to RomForge.Lab's copy; sync by
hand when either changes.

- **`Directory.Build.props`** — `LangVersion`/`Nullable`/`ImplicitUsings`,
  `AnalysisLevel=latest-recommended`, `EnforceCodeStyleInBuild`,
  `GenerateDocumentationFile`, and `TreatWarningsAsErrors` **unconditionally** (one
  bar locally and on CI). Tune noise through `.editorconfig` severities, never by
  making `TreatWarningsAsErrors` conditional. WIP escape hatch:
  `dotnet build -p:TreatWarningsAsErrors=false`.
- **`.editorconfig`** (`root = true`) — the style canon at **warning** severity, so
  the language server and the build push the same way. Carve-outs live here:
  `CS1591` off for what isn't shipped (tests/bench/sample), `CA1707`/`CA1711` off
  for xUnit naming. NB the glob is `[{tests,**/tests}/**.cs]` — `**/tests/` alone
  does **not** match a repo-root `tests/` folder.
- **`Directory.Packages.props`** — central package versions; csprojs carry a
  `PackageReference` with no version.
- **`global.json`** — floors the SDK at 10.0.100 and floats across 10.0 bands
  (`rollForward: latestFeature`), and selects the Microsoft.Testing.Platform runner.
- **`nuget.config`** — clears the machine's feeds and names nuget.org. With Central
  Package Management and `TreatWarningsAsErrors`, a second HTTP feed in someone's user
  config is otherwise a hard `NU1507` restore error on a clean clone.

Deliberately absent: lock files (contributor and dependabot friction; consumers
are pinned by the nuspec).

## Conventions the tooling does not enforce

- File-scoped namespaces under `Const24.GhidraSharp`. The public surface is the
  hand-written records in `Model.*.cs`; a missing XML doc there is a build error. A record carries a `Ghidra`
  prefix only where its bare name would collide in a consumer's namespace (`Function`, `Symbol`, `Instruction`).
- **Tests:** xUnit **v3** on Microsoft.Testing.Platform — the test project is an
  `Exe`, there is no `Test.Sdk`/VSTest runner, and skip is native, reached through
  `Prerequisite.Require`. The integration gate is `[Trait("Category","Integration")]`.
  Java: JUnit 5.
- **Ghidra jars are on the main compile/runtime classpath only, never the test
  set** — that is why `server/gradlew test` runs on any machine.
- **Paired protobuf versions.** C# `Google.Protobuf` 3.35.x and Java
  `protobuf-java` 4.35.0 are the *same* protobuf release and a deliberate set;
  `Ghidra/Debug/**` is excluded from the classpath because it ships 4.31. Bump one
  side alone and the wire breaks.
- **`.gitattributes` forces LF** for source and `gradlew`; only `*.bat` stays
  CRLF.
- **`src/GhidraSharp.Server/build/` is a *tracked* MSBuild folder** (it holds the
  `.targets` that copy the server into a consumer's output). A past `.gitignore`
  once swallowed it — don't let a blanket `build/` ignore re-hide it.

## Ghidra traps that already cost us

Written down because each was invisible from the call site and expensive to find. Full reasoning in
[`docs/bridge/decisions.md`](docs/bridge/decisions.md).

- **Never end a transaction as aborted** (`GhidraLibraryEngine.mutate`). A writable program opened via
  `GhidraProject` holds an outer transaction for its lifetime, so engine transactions are *nested* —
  and aborting one entry marks the whole transaction ABORTED, which makes the next `SaveProgram` roll
  back to the last save and persist the wiped state, reporting success. One failed edit used to erase
  a whole session's markup.
- **`OpenProgram(projectPath:)` matches the program's name inside the project**, not the project's.
  It used to fall back to the first program silently; it now fails. **Three callers were living off
  that fallback** — the integration fixture and `bench/GhidraSharp.Parity`, which passed the PROJECT
  name and got the program anyway, and the MCP layer, which is why it stores the real name in a
  `.program` marker. The bench was found a week later, by running it (B12). There is no RPC that
  answers "what programs are in this project", which is why every caller has to carry the name.
- **The decompiler recycle counter is per engine, not per sweep.** The RSS it bounds belongs to the
  native `decompile.exe`, which outlives any one call — an interactive session of thousands of single
  decompiles needs recycling as much as a whole-program sweep does.
- **`Ping` must not take the engine lock.** The lock is held for the whole of a streaming sweep, so a
  liveness check that takes it blocks for hours; the Ghidra version is cached after first init.
- **Offsets from different address spaces are not comparable.** On a Harvard target a data-space
  reference can fall numerically inside a code-space function; `AddressText` keeps the space so
  `BatchExtractor` blanks the attribution instead of naming the wrong function.
- **Where addresses count words, the printed number is not a byte offset.** AVR8's code space prints
  byte 5 as `code:0002.1`, and every function body ends in that form. The text does not say how wide a word
  is, so the client can order these and only the server can add to one (B16, B17).

## Proving a test bites

A green test proves nothing until it has been seen to fail. Revert the fix, run the one test, confirm
it fails, restore. Two traps found doing exactly that here:

- **`Copy-Item`/`Move-Item` preserve the timestamp**, so restoring a backup leaves the source *older*
  than `obj/` and MSBuild skips the rebuild — the next run measures the stale binary. It cost an hour
  and a nearly-published wrong conclusion ("the cancellation fix does not work"). Edit files in place,
  or touch them after restoring.
- **A test can pin a different fix than its name claims.** The pool's cancellation test cancels through
  a real RPC, so the call itself throws and the test passes with or without the drain-loop check it was
  written for. Check *which* revert makes it red, not just that some revert does.

## Settled decisions — do not re-litigate

- **The server is not embedded in the client NuGet, and is not auto-downloaded at
  run time.** Both were considered and rejected: auto-download breaks on
  read-only directories, mismatches `dotnet publish` output, and is
  non-deterministic. The ship path is the **`Const24.GhidraSharp.Server`
  package**, whose MSBuild `.targets` copy `ghidrasharp-server/` into the
  consumer's build output. One `dotnet add package Const24.GhidraSharp.Server`
  brings the client with it.
- **`FindStrings` is a server-side RPC, not client-side composition.** An earlier
  client filtered on Ghidra's sanitized `s_`/`u_` label instead of the decoded
  text, so it silently dropped multi-word, punctuated, renamed, and imported
  strings. Match on the text, server-side.
- **The server binds loopback only and is unauthenticated** — it exposes
  `RunScript` (arbitrary GhidraScript) plus file/memory access, so it must never
  be reachable off the host. This is a load-bearing safety property, not a
  default to relax.
- Ghidra **12.1+** and the JDK it needs (**25** for 12.2+, **21** for 12.1.x) are hard
  external prerequisites — same as for any Ghidra tool. Don't try to engineer them away.

## Release process

Published NuGet versions are **immutable** — they cannot be overwritten or
deleted, only unlisted. A mistake means bumping the version, so get it right
before pushing.

Order matters:

1. `dotnet nuget push` the **client** first (`.snupkg` alongside it is picked up
   automatically). The server package *depends* on the client; publish it first or
   its dependency won't resolve.
2. `dotnet nuget push` the **server** package.
3. `dotnet nuget push` the **MCP tool** (`Const24.GhidraSharp.Mcp`); it depends on the
   client, not the server, so it only needs the client already up.
4. `git push` main + the `vX.Y.Z` tag.
5. Create the **GitHub Release** for that tag and attach
   `server/build/distributions/ghidrasharp-server-X.Y.Z.zip`. This step is not
   optional — the README and the client's runtime error message both point users
   at Releases to download the server. If the `gh` CLI isn't available, use the
   web UI.

Before step 1, in order:

- `CHANGELOG.md` has this version's section, and its heading says the date rather than `unreleased`.
- `GHIDRASHARP_REQUIRE_INTEGRATION=1 dotnet test --solution GhidraSharp.slnx` is green on **this** build,
  so the integration tier ran rather than skipped.
- The server jar's class files read major 65 (see the Java trap above).
- `python bench/verify.py` has been re-run on **this** build — the README's correctness claim is
  about the code being published, and a report from the previous release does not support it.
- **The packed assembly says `/_/src/GhidraSharp/...`, not a machine path.** The packable csprojs set
  `ContinuousIntegrationBuild` for Release, because 0.7.0 shipped with
  `D:\Dev\GhidraSharp\...\Const24.GhidraSharp.pdb` embedded when the flag depended on the command
  line. The shared props keep only the `GITHUB_ACTIONS` form, so they stay byte-identical to
  the consumer's copy.
- `dotnet pack -c Release` into a scratch folder, then install from it into a throwaway project and
  run the README quickstart, and `dotnet tool install --tool-path <scratch>` the MCP tool and speak
  one `initialize` + `tools/list` to it (D18: the install path is rehearsed, not reasoned about).
- Every commit the remote lacks is scanned for downstream terms, in its message, identity, added lines
  and file names, and the maintainer approves the result. This comes last, because a commit made after it
  goes out unread.

  ```sh
  git fetch && git -c core.quotePath=false log -p -m --text --format=fuller origin/main..HEAD | grep -a -n -i -E -f <list>
  ```

  Without `core.quotePath=false`, git escapes a non-ASCII file name and the list cannot match it.
  `<list>` is the maintainer's, and stays out of this repository because it names what must not appear here:
  one extended regular expression per line, `\bWORD\b` for a word that is a fragment of others, generic words
  left off so that a hit means something. Without it there is no scan and no publish. Save it as UTF-8 with no
  BOM: grep reads a UTF-16 list, and the first line after a BOM, as patterns that match nothing, and no hits
  then looks clean, so see it hit a line you know holds a term first. An annotated tag has a message and an
  identity of its own; read those too.

Publishing is outward-facing and irreversible: do it on an explicit instruction,
never on an ambiguous signal.

## A copy for running sessions

A long-lived MCP host keeps the dll it started from, but a server launched through
`server/build/ghidrasharp-java.args` runs whatever that folder holds *now*. A Java rebuild changes the
server under every open session, and a client from one commit ends up talking to a server from
another. So the copy a host runs from carries its own server:

```sh
dotnet publish src/GhidraSharp.Mcp -c Release -o <new folder>   # needs GHIDRA_INSTALL_DIR and JAVA_HOME
```

`ghidrasharp-server/` lands beside the dll, holding the server's jar, its dependencies and
`ghidrasharp-java.args`, which names those copies and Ghidra's jars and nothing in this tree. A host
starts it with `--server-dir <new folder>/ghidrasharp-server --ghidra <install>`. Two other launches work:
`--ghidra <install>` alone finds the server beside the dll, unless the host's environment sets
`GHIDRASHARP_SERVER_DIR`, which wins over that folder without a word
([D30](docs/mcp/decisions.md)), and `--argfile <new folder>/ghidrasharp-server/ghidrasharp-java.args`
states the classpath, and still needs `--ghidra` or `GHIDRA_INSTALL_DIR` to find the engine. `PublishedCopyTests` pins all three, and reads the JVM's class-load log to see where
the classes really came from.

The argfile is the least forgiving, because it is frozen at publish time:

- **Its paths are absolute.** Moving the folder leaves `Could not find or load main class`.
- **Its Ghidra jars are the ones `GHIDRA_INSTALL_DIR` named then.** A new Ghidra needs a new publish.
- **The java launcher reads it in the ANSI code page and Gradle writes UTF-8**, so a publish folder
  with non-ASCII characters fails the same way. The other two launches build the classpath at launch, which
  frees them from the Ghidra jars above, and from this limit only for characters the code page holds, because
  the launcher reads its command line in ANSI too. Moving the folder does break `--server-dir`, whose flag has
  to follow it as the dll's path does.

Always publish to a new folder: a session running from the old one holds its jars open, and the task
replaces `ghidrasharp-server/` wholesale. Why the MSBuild target `PublishJavaServerBesideApp` runs after
`Publish`, and what it had to stay out of: [D29](docs/mcp/decisions.md).

## Repo hygiene

Apache-2.0 (matching Ghidra, which the server links). The repo is **public**: no
binaries, no firmware, no ROMs, no third-party definition files, no private
paths, no customer or downstream names — `bench/` is deliberately clean-room and
says so. A leak in git history is not something you can quietly undo.

## No CI, and not for want of a workflow

**GitHub Actions is not available on this account.** `.github/` is absent deliberately;
a workflow file was written and removed rather than left to fail. Do not propose one
again without checking that first — it is an account limitation, not an oversight.

So local commands are the only safety net, which is why the silent-skip trap above
matters more here than it would elsewhere. Everything a CI job would have enforced is
already unconditional in the build: `TreatWarningsAsErrors` and
`EnforceCodeStyleInBuild` make the build the analyzer and style gate, and
`VersionAgreementTests` catches the version drifting between the five places it is
stamped. Releases are manual by the same constraint.

## Backlog

- Stream backpressure in `DecompileFunctions` (B11), when a consumer's load makes it real.
- An RPC that lists the programs in a project. Three callers have now had to carry the program name
  because there is no way to ask; the MCP layer pays for it with a marker file. Not built yet, but
  this is the third occurrence rather than a speculative need.
- A possible future RPC: bulk typed `DataItem`s + an address-keyed xref graph.
  Deliberately **not** built — it waits for a real consumer need, not a
  speculative one.

# GhidraSharp — maintainer guide

Rules for anyone, human or agent, maintaining GhidraSharp: a typed C# client for Ghidra over a small
gRPC bridge, and an MCP server over that client. `README.md` owns what a consumer needs; this file
holds what every change needs, and the rest sits beside the files it is about:

|                                                              | holds                                                               |
| ------------------------------------------------------------ | ------------------------------------------------------------------- |
| this file                                                    | the three artifacts, build and test, settled decisions, hygiene     |
| [`server/AGENTS.md`](server/AGENTS.md)                       | the Java server: building and running it, pool memory, Ghidra traps |
| [`.claude/rules/docs.md`](.claude/rules/docs.md)             | which document a thing goes in                                      |
| [`.claude/rules/build.md`](.claude/rules/build.md)           | the root build files, and the conventions they do not enforce       |
| [`.claude/skills/add-rpc/`](.claude/skills/add-rpc/SKILL.md) | adding an RPC, every layer in order                                 |
| [`.claude/skills/release/`](.claude/skills/release/SKILL.md) | publishing a release                                                |

An agent reads this file at every start, and the others when it touches what they cover or calls the
skill, so a rule that every change needs belongs here and nowhere else. The `CLAUDE.md` beside it, and the one
in `server/`, only import the `AGENTS.md` of their folder: a rule never goes there.

## Three artifacts that move together

| Artifact    | Built from                                      | Ships as                                                                |
| ----------- | ----------------------------------------------- | ----------------------------------------------------------------------- |
| C# client   | `src/GhidraSharp/` (`net10.0`)                  | NuGet `Const24.GhidraSharp`                                             |
| Java server | `server/` (Gradle, Ghidra as a library)         | NuGet `Const24.GhidraSharp.Server`, packed by `src/GhidraSharp.Server/` |
| MCP server  | `src/GhidraSharp.Mcp/` (stdio, over the client) | NuGet dotnet tool `Const24.GhidraSharp.Mcp`, its server inside          |

Three NuGet packages and nothing else: the GitHub Release has its notes and no file attached
([D162](docs/mcp/decisions.md)). `src/GhidraSharp.Sample/`, a console client that exercises the API, builds with the
solution and is packed into none of them.

`proto/ghidrasharp.proto` is the one source of the wire contract: both sides generate from it, and
nobody hand-writes a DTO. On the C# side the generated types are `Access="Internal"` and reach the tests
through `InternalsVisibleTo`; the public surface is the hand-written records in `Model.*.cs`.

**One version, written in five places:** the `<Version>` of the three packed csprojs under `src/`, `version` in
`server/build.gradle`, and the newest heading of `CHANGELOG.md`. `VersionAgreementTests` fails when they
disagree with each other or with what the MCP server reports in `server_info` and in its handshake.

**A candidate changes none of the five.** `-p:VersionSuffix=rc.N` on a build or a pack makes `X.Y.Z-rc.N` of
the three packages and of what the tool reports; Gradle's version takes no suffix. A candidate packs with
`-p:ReleaseRehearsal=true` beside it and is never pushed. Its pack builds: with `--no-build` the assembly keeps
the version of the last build, and a pack whose assembly is of another version is refused. One pack, one N: a
packages folder keeps the first package of a version it was given, so a candidate packed again under its
suffix never reaches a host through `dotnet tool execute`; hand out a new N, or use a fresh packages folder.
Two builds of one version are told apart by `source_revision`, the commit, in `server_info` and on every
journal line, and that is the check of which pack answered ([D163, D164, D165](docs/mcp/decisions.md)).

**The heading is `## X.Y.Z — not published` until the release, and a pack refuses it.** A release dates it,
as `## X.Y.Z — YYYY-MM-DD`, and `dotnet pack` in any configuration stops with an error on any other newest
heading, one that names a version other than the package's among them. Between releases a pack of this tree
takes `-p:ReleaseRehearsal=true`: the tests that pack this tree's changelog pass it themselves, a rehearsal
passes it by hand, the pack then warns `GHS0001`, and nothing packed with it is pushed (the release skill
has the order).

A client and a server from different versions can disagree about the proto, and the wire revision makes
that loud: `Ping` answers a whole number, and a client asks for it before its first other call and refuses
a server whose number is lower or absent with `GhidraServerTooOldException`, at a start, through `Connect`
and on a channel alike ([B52](docs/bridge/decisions.md)). **A change to what the proto sends raises the
number in two places**, `WireRevisionGate.Revision` and `server/src/main/resources/wire-revision`, and
`WireRevisionTests` is red until it does: the add-rpc skill has the step. A revision no release has published yet
stays as it is, since no released client or server speaks it: the change goes inside it, and only the test's pinned
pair is pinned again to the proto. One start fails a server from
before 0.8.0 earlier and by another name, the start that gives it no port: asked to pick one, such a server
names the 0 it was given, and the start throws `InvalidOperationException` before any `Ping`
([B24](docs/bridge/decisions.md)).

## Build and test, and the silent skip

```sh
dotnet build GhidraSharp.slnx
GHIDRASHARP_REQUIRE_INTEGRATION=1 dotnet test --solution GhidraSharp.slnx --no-build
cd server && ./gradlew test
```

**A green `dotnet test` can mean nothing real ran.** The integration and pool tests skip through
`Prerequisite.Require` when a prerequisite is missing:

- `EngineIntegrationTests` needs `GHIDRA_INSTALL_DIR`, `JAVA_HOME` and the argfile
  `server/build/ghidrasharp-java.args`, which `cd server && ./gradlew writeServerArgs` writes. Beside it that task records
  the SHA-256 of each file the build is made from, and a test that starts the source build fails, strict or not, when a
  file differs: run it again after any change under `server/src/main`, `proto` or `server/build.gradle`
  ([D237](docs/mcp/decisions.md)).
- `ServerPoolTests` runs the stub engine and needs only `JAVA_HOME` and that argfile.
- `PublishedCopyTests` needs `GHIDRA_INSTALL_DIR`, `JAVA_HOME` and the build in the source tree it
  publishes, which a build under `--artifacts-path` does not leave.
- `ToolPackageTests` needs what `PublishedCopyTests` does, and the dist the tool packs,
  `server/build/install/ghidrasharp-server/`, which `cd server && ./gradlew installDist` builds. A pack
  refuses a dist built before the last commit under `server/` or `proto/`, so run it again after one. The
  three classes that pack need `git` on `PATH`, which a pack asks for that commit. `installDist` records the dist's
  sources beside it as `writeServerArgs` records the argfile's, and a test that starts the installed dist, this one and
  `ServerLaunchPathTests`, fails on a dist whose sources differ, a change not committed among them; one command makes both
  builds again, `cd server && ./gradlew writeServerArgs installDist` ([D248](docs/mcp/decisions.md)).
- `ReleasedOlderServerTests` needs `GHIDRA_INSTALL_DIR`, `JAVA_HOME` and `GHIDRASHARP_V070_SERVER_DIR`, the
  unzipped `ghidrasharp-server` of release 0.7.0: the folder holding `lib/`, from that release's zip or
  from `installDist` at tag `v0.7.0`.

A test takes the server it starts from `TestEngine`, which checks what each needs by one `Prerequisite.Require` and says
it in one message: `Real`, the source build on real Ghidra; `Stub`, that build for the stub engine; `Dist`, the installed
dist; `ReleasedOlder`, 0.7.0's server. Its session manager comes from `ToolBench.NewSessions`, the one place a run can
route the servers sessions start, and `SessionFactoryTests` refuses one made elsewhere ([D255, D257](docs/mcp/decisions.md)).

The suite runs in two parts ([D256](docs/mcp/decisions.md)). The classes that change the process's environment or folder, kill
processes, hold locks or time what they start, or launch packages are the serial core, `[Collection(SerialCore.Name)]`, which runs
alone once every other collection has ended. Every other class runs in parallel, and one that starts servers takes `IEngineGated`,
whose tests each hold a slot of `EngineGate` while they run, three at once. `TestEngine` refuses a server to a test outside the core
whose class holds no slot, and `SerialCoreTests` refuses a class outside the core whose source changes the environment.
`--parallel none` runs the whole suite one test at a time.

`GHIDRASHARP_REQUIRE_INTEGRATION`, set to anything but empty or `0`, turns a missing prerequisite into a
failure: run that way before believing a green run touched Ghidra. `PrerequisiteTests` refuses a test
that skips on its own. A platform limit (no job objects off Windows, no byte-range locks on macOS) stays a
plain skip with `OperatingSystem` as its whole condition, because no install would cure it.

A test takes a temporary folder the usual way, `Directory.CreateTempSubdirectory`: the suite points the temp variables at a
home of its own, which it removes when it ends, so what outlives a run, a report, goes to `SuiteTemp.Machine`
([D230](docs/mcp/decisions.md)). A start that names no launch folder runs its JVMs in `launch` in that home, and an MCP server a
test starts as a process takes it as `--launch-dir` through `SuiteTemp.McpServerArguments`; on Windows the JVMs keep Ghidra's
cache there too, through `LOCALAPPDATA` ([D253](docs/mcp/decisions.md)). The home is given no folder of that cache: each
server makes, as Ghidra loads, the two that JVMs starting at once race to make ([B72](docs/bridge/decisions.md),
[D265](docs/mcp/decisions.md)).

`global.json` selects the Microsoft.Testing.Platform runner, so a filter that matches nothing exits 8
rather than running the suite. Several `--filter-class` options in one `dotnet test` are an OR, so the classes a change
touches run as one command, `--filter-class "*FirstTests" --filter-class "*SecondTests"`. The correctness tier,
`[Trait("Tier","Correctness")]`, gives exact answers on images whose every instruction is written in the test, with
controls that must be refused. It needs the same prerequisites, and runs alone with
`dotnet test --project tests/GhidraSharp.Tests --no-build --filter-trait "Tier=Correctness"`.

The replay sweep, `ReplaySweepIntegrationTests`, is a release check, `[Trait("Tier","Release")]`: it gates a release
candidate only, never a step or a landing (D216). `GHIDRASHARP_REPLAY_SWEEP`, on as the strict variable is, runs it;
without it its tests skip, in a strict run too. It takes live sequences of `define_struct`, `set_type`, `clear_data`, `bookmark` and `comment`
calls over its letters, in tiers: its named rows; every sequence of the core letters up to `GHIDRASHARP_REPLAY_SWEEP_LENGTH`
(3) and of the data letters up to one call less, every one of all letters that takes a bookmark, comment or spelling letter up to one
call less than `GHIDRASHARP_REPLAY_SWEEP_ANNOTATED` (3), and every one of the bookmark letters at 0x20a0, and of the comment
letters there, up to it; every sequence of the core letters up to `GHIDRASHARP_REPLAY_SWEEP_HELD` (5) that holds data short, as
its layout model reads it, and `GHIDRASHARP_REPLAY_SWEEP_HELD_SAMPLE` (300) of those that do through the other data
letters; every sequence of the data letters up to `GHIDRASHARP_REPLAY_SWEEP_RETYPED` (4) that types a place twice around a
replace; each line of `ReplaySweepRegressions.txt`; and `GHIDRASHARP_REPLAY_SWEEP_SAMPLE` (300) longer ones over the data letters and
`GHIDRASHARP_REPLAY_SWEEP_ANNOTATED_SAMPLE` (150) over all letters that take a bookmark or comment letter, drawn on each run
from a seed the log names, which `GHIDRASHARP_REPLAY_SWEEP_SEED` sets. A file `GHIDRASHARP_REPLAY_SWEEP_LIST` names holds
sequences to take instead. It runs `GHIDRASHARP_REPLAY_SWEEP_PARALLEL` benches at once (6, at most 8), replays each journal
on the live program and on a rebuilt store, and writes each sequence that breaks one of its eight properties to the TSV
`GHIDRASHARP_REPLAY_SWEEP_TSV` names, and each the model reads otherwise than live took it to a `.model.tsv` beside it;
either fails it. Its `.log` names the commit, the seed and the list and gives each row's verdict as it ends. Its last whole
runs, on 6 benches, took 3 h 03 min cold and 1 h 04 min kept. Run it whole, unattended, before each release candidate,
and add each sequence it finds to the regression list:
`GHIDRASHARP_REPLAY_SWEEP=1 dotnet test --project tests/GhidraSharp.Tests --no-build --filter-trait "Tier=Release"`.

Every take appends its record to `<tsv>.rows.tsv` as it ends, with its role and the servers it ran on, and its row line
carries the record's digest. A run that stopped, the whole sweep of a candidate among them, is resumed in place, not
finished by a second run: the same command with `GHIDRASHARP_REPLAY_SWEEP_RESUME` naming its TSV and every variable it
ran with, its seed taken from its log where none is set. It refuses another commit, seed, list, servers or order seed,
takes only the rows its records lack, goes on in the same log and record file, and writes the whole run's TSV and
`.model.tsv` at its end; a fresh run refuses a TSV that holds a run's records (D245).
A list or the whole sweep runs kept unless `GHIDRASHARP_REPLAY_SWEEP_SERVERS` says `cold`
([D260](docs/mcp/decisions.md)): each bench serves its rows from two JVMs it keeps, one for the live laps and one for
the rebuild laps, beside cold twins of every named row, regression row and letter alone and of 3% of the rest, each
compared inline, and `GHIDRASHARP_REPLAY_SWEEP_ORDER_SEED` orders the takes; set it beside the command above. `cold`
takes each row on JVMs of its own. Kept, `GHIDRASHARP_REPLAY_SWEEP_KEPT_HEAP_MB` (2048) sets a kept JVM's heap ceiling
and `GHIDRASHARP_REPLAY_SWEEP_RECYCLE` (150) the rows a pair serves before it is recycled, and a pair is recycled sooner
once its two JVMs pass a bench's share of `GHIDRASHARP_REPLAY_SWEEP_MEMORY_GIB` (24) less
`GHIDRASHARP_REPLAY_SWEEP_TWIN_PEAK_MB` (1024), the room a cold twin's JVM takes at its peak. Kept is the sweep of
record by the maintainer's word, given once a release check had run the cold and the kept whole sweeps at one commit and
sample seed and compared their records. A change to the kept host or its stand-in, to the record or its digest rules, or
a new Ghidra version calls for that again: the cold whole sweep, with the variable set to `cold`, then
`GHIDRASHARP_REPLAY_SWEEP_COMPARE`, naming the cold run's record file and the kept run's with the path separator between
them, and `--filter-method "*Two_runs_records_agree*"`. Each row that differs is taken again with
`GHIDRASHARP_REPLAY_SWEEP_RETAKE`, naming the kept run's TSV and the row with the path separator between them, and
`--filter-method "*taken_again_on_demand*"`: its pair's history replayed in order on a fresh pair, and the row alone
three times cold and three times kept. The comparison then rules it field by field: a field stable cold that differs in
any kept take, the history replay included, blocks kept; where the retakes match kept and not cold, or a field flips
between cold takes, it is cold noise for that field alone; a row that differed once kept and agrees with cold in every
retake is unreproduced, and one whose difference touches Marked, the broken list, misread or P0 goes to the maintainer;
more than 5 unreproduced rows in a run block. A stopped run resumes only at the commit it ran at, where the switch reads
as it did then, so no run crosses the change of the default. A landing that changes the switch checks it by a list run
of the named rows in each mode, from a file of the sequences `ReplaySweepIntegrationTests.Named` holds, one a line, the
run adding their partners; the whole sweep stays a release candidate's. Outside the sweep the kept host, `KeptJvm`, serves
`LostLineReplayTests`, one JVM for the class: a session closed by force leaves its program open there with the unsaved
edits, so the fixture closes it before the next session opens the project.

- **MSBuild prints in the machine's locale.** Script a build on its exit code, not on "error" or
  "warning" in its output.
- **A script that builds and runs the tests sets `MSBUILDDISABLENODEREUSE=1` and `DOTNET_CLI_USE_MSBUILD_SERVER=0`, and
  builds with `-p:UseSharedCompilation=false`,** as `CommandLine` does for the builds the suite runs
  ([D231, D254](docs/mcp/decisions.md)): its build then leaves no MSBuild node or compiler server running, which would
  outlive the run and the temp folder it gave the run.
- **A running consumer locks the build output.** An MCP server, or any process holding
  `Const24.GhidraSharp.dll`, fails `dotnet build` with `MSB3026`, naming the PIDs. Stop it, or build with
  `--artifacts-path <dir>` and then re-check the skip counts: the integration gate needs the source tree,
  which is why `RepoLayout` anchors on the source path rather than the output's.

## Proving a test bites

A green test proves nothing until it has been seen to fail: revert the fix, run the one test, see it
fail for the reason it names, restore. Two traps:

- **`Copy-Item` and `Move-Item` keep the timestamp**, so a restored backup is older than `obj/` and
  MSBuild skips the rebuild: the next run measures the stale binary. Edit in place, or touch the file
  after restoring.
- **A test can pin a different fix than its name claims.** The pool's cancellation test cancels through
  a real RPC, so the call itself throws, and the test passes with or without the drain-loop check it was
  written for. Check which revert turns it red, not only that some revert does.

## Settled decisions — do not re-litigate

- **The server is neither embedded in the client package nor downloaded at run time.** A download breaks
  on read-only directories, disagrees with `dotnet publish` output, and is not deterministic. The ship
  path is the `Const24.GhidraSharp.Server` package, whose MSBuild `.targets` copy `ghidrasharp-server/`
  into the consumer's build output; one `dotnet add package Const24.GhidraSharp.Server` brings the client
  with it.
- **The MCP tool carries its own server, and the Release attaches none.** The tool's package holds the jars of
  `installDist`'s distribution in `ghidrasharp-server/lib/` beside the dll, so an install, an update or
  `dotnet tool execute` brings both halves of one version and a start needs no `--server-dir`. Never the
  folder a publish lays there: its argfile names the publishing machine's Ghidra
  ([D162](docs/mcp/decisions.md), which replaces the last bullet of D29).
- **`FindStrings` is a server-side RPC.** Composed on the client, it filters on Ghidra's sanitized
  `s_`/`u_` label instead of the decoded text, and drops multi-word, punctuated, renamed and imported
  strings.
- **The server binds loopback only and is unauthenticated.** It exposes `RunScript` (any GhidraScript)
  and file and memory access, so it must never be reachable off the host: a safety property, not a
  default to relax.
- **Ghidra 12.1 or later, and the JDK it needs** (25 for 12.2 and later, 21 for 12.1.x), are hard
  prerequisites, as for any Ghidra tool. Do not engineer them away.
- **A format GhidraSharp writes for a client to parse is contract from the release that first ships it:**
  the TSV headers and the batch's files, the masked text a fingerprint hashes, the export files and the
  markup journal's lines. A published one changes only with a What you have to change line and, where it
  carries a version of its own, that version raised ([D222](docs/mcp/decisions.md)).
- **Published surface leaves or changes only as a defect,** with its changelog line, and 0.7.0's option
  spellings keep binding. Unpublished surface that gives a caller more than Ghidra loads, decodes or
  analyzes leaves before the release that would publish it ([D223](docs/mcp/decisions.md)).
- **GhidraSharp reports what Ghidra decodes under named languages,** as counts and samples worded as
  leads, and adds no identification heuristic of its own over raw bytes ([D224](docs/mcp/decisions.md)).

## Hygiene

Apache-2.0, matching Ghidra, which the server links. The repository is public: no binaries, no firmware
or ROM images, no third-party definition files, no private paths, no customer or downstream names.
`bench/` is clean-room and says so. What reaches the remote stays in its history, so the release skill
scans every outgoing commit for downstream terms before anything is pushed.

## No CI, and not for want of a workflow

GitHub Actions is not available on this account, so `.github/` is absent on purpose: check that before
proposing a workflow. Local commands are the only net, which is why the silent skip above matters more
here than elsewhere. What a CI job would enforce is already unconditional in the build:
`TreatWarningsAsErrors` and `EnforceCodeStyleInBuild` make the build the analyzer and style gate, and
`VersionAgreementTests` catches a version drifting. Releases are manual for the same reason.

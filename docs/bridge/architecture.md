# The bridge — architecture

How the C# client, the wire contract and the Java server fit together. Present tense; this file is
edited in place and its history is in git. *Why* any of it is shaped this way is in
[`decisions.md`](decisions.md); the MCP server built on top has its own pair in [`../mcp/`](../mcp/).

Last checked whole against the code at 0.8.0's close, 2026-12-22.

## The shape

Ghidra is a Java application. Everything worth having — the loaders, the analyzers, the decompiler,
the language definitions — is reachable only from inside a JVM with `GHIDRA_INSTALL_DIR` on hand.
This repository does not reimplement any of it. It runs Ghidra as a library in a JVM it owns, and
puts a typed .NET API in front of it.

    C# caller
      └── GhidraServer            spawns and owns one JVM, hands back a connected client
            └── GhidraClient      typed async API; records in, records out
                  └── gRPC over loopback
                        └── GhidraSharpServiceImpl    wire glue, no logic
                              └── GhidraEngine        the Ghidra-facing interface
                                    └── GhidraLibraryEngine   the real one

Interceptors sit on both sides of the wire. The client's, outermost first: `MissingOrStaleServerInterceptor`, which turns
the statuses whose raw form misleads into what to do; `ServerCallWatch`, on a client `GhidraServer` started; and
`WireRevisionGate`, next to the transport. The order matters: the watch reads the transport's own status before it turns
into advice to start a server, and a `Ping` the gate could not get answered fails the call that waited on it as that
call's own failure would. The server's two wrap the service: `LinkageFailureInterceptor`, so a Ghidra jar missing or of
another version reaches the client named, where gRPC alone answers a bare `UNKNOWN`; and `PassTurnInterceptor`, which holds
each call that is not of the pass that is open until that pass ends ("Mutation", below).

`proto/ghidrasharp.proto` is the single source of truth for that boundary: both sides generate from
it, and a field's documentation lives there rather than being written twice and drifting.

## The three seams, and what each is for

**`GhidraClient`** is the public .NET surface. It owns no process. It holds the channel and the wire gate's answer, and
a client `GhidraServer` started also sends each file by its full path and watches its calls for that process, which a
client from `Connect` or `FromChannel`, to a server someone else runs, does not. Everything it returns is an immutable
record from `Model.*.cs`, so a caller can hold, compare and serialize results without thinking about the wire. It is the
layer that turns Ghidra's vocabulary into one a .NET caller expects: addresses are hex strings everywhere (B7), a
truncated result carries its own flag (B6), and "nobody asked" is null while "genuinely none" is empty (B8).

**`GhidraServer`** owns a process. It launches the JVM two ways — a distribution folder
(`ServerDirectory`, what the server package and the MCP tool carry) or a `@argfile` from the `writeServerArgs` Gradle task
(a source build) — waits for the port to answer, and keeps a bounded tail of what the JVM printed so
a death mid-call can say why (B10). Disposing it shuts the server down. The java it runs is `JavaExe`, else
`JAVA_HOME`'s, else the first on `PATH`, searched here rather than by the OS, so `LocateJava` names the one a
launch runs, and a start that fails says which it was and what its files say about it. Either way the classpath
reaches java in the manifest of a small jar the start writes, never on the command line, which Windows reads
through the ANSI code page and cuts at 32,767 characters. That jar is in the launch folder, the user's own under
local application data or the one `LaunchDirectory` names, and java runs in a folder of each JVM's own there, so the client of a
started server sends each file a request names by its full path, and the server's `main` writes the jar's
classpath back into `java.class.path`, where Ghidra looks for its classes, and says so before it listens (B55, B70).
The JVM's folder holds what it writes where it runs, a crash report among it, and `tmp`, handed to java as `TMP` and `TEMP`,
which is its temp folder on Windows, the one system where java reads them. A launch folder in which no JVM's folder can be
made, or whose path on Windows is longer than 234 characters, past which java would not read `TMP` whole, is refused before
java runs, by a start and by `PrepareLaunchFolder` through the same steps (B71). The server's dispose removes the temp folder
once the JVM has exited, and the folder unless the JVM left anything else there; a start removes the jars and folders no
start has used for a week (B69, B70).

**`GhidraEngine`** is the Java interface the service talks to. `GhidraLibraryEngine` is the real
implementation; `StubEngine` answers the transport without Ghidra present, and the tests' `FakeEngine`
answers with canned data. That seam is what lets the wire contract be tested without a Ghidra install,
which is most of what the Java test suite does. As it loads Ghidra, for the `Ping` a start waits for, the real engine makes
the two folders of Ghidra's file cache, which JVMs importing for the first time at once race to make (B72).

## One program per JVM

Ghidra's `GhidraProject`/`Program` model is not built for several programs open at once in one
process, and the engine does not pretend otherwise: an engine instance holds **one** open program,
guarded by one lock. Every RPC that touches Ghidra takes it. Concurrency comes from running more
JVMs, not from sharing one — which is why `GhidraServerPool` exists, and why the MCP layer's session
model (D3, D14) is built the way it is.

The practical consequences are worth stating, because they are not obvious from any single file:

- A long call (an import, a whole-program analysis) holds the lock for its whole duration. Nothing
  else on that server proceeds meanwhile. So no RPC carries a deadline on how long it takes: the
  honest answer to "it is taking minutes" is that it legitimately does. What `CallLimit` bounds is how
  long the engine answers nothing while someone waits (B30).
- The decompiler timeout a caller supplies is clamped server-side, so one pathological function
  cannot pin the lock for as long as it asks.
- A decompile sweep is the one long call that does not hold the lock throughout. `DecompileFunctions` takes it
  for one function at a time and hands each result to the stream with the lock released, where it waits until
  the transport can take another message. So a sweep goes no faster than its reader, the server's heap holds
  one result that waits and not the rest of the program, and other calls are answered between two functions,
  an edit or a close among them. A sweep whose program is closed under it ends with a failure that names no
  function (B45).
- While a pass is open the turn for the program is the pass's: a call that does not carry its id waits until it ends,
  before it asks for the lock, and `Ping` alone does not. A sweep takes its turn for one function at a time as it takes
  the lock, so a pass opens between two of its functions (B78).
- Shutdown drains the gRPC server and *then* closes the program, because the JVM halts as soon as the
  hooks return and a program closed by process death leaves its on-disk lock for the next opener to
  reclaim.
- `ListProjectPrograms` reads a project other than the open one as a view, the way Ghidra opens another
  user's project, read-only (B32), but under the on-disk lock Ghidra's open takes, let go before the reply, so a
  project another JVM holds is refused, naming the holder its lock file records, and nothing reads beside a
  holder's saves (B33). `OpenProgram` with `program_sha256` opens the project, taking that lock, before it
  reads any program in it (B33).
  Each program comes with its path in the project's folders, which `OpenProgram` takes, so a caller no
  longer has to carry a program's name to reopen it.

## Mutation

A program opened writable through `GhidraProject` carries an outer transaction for its whole
lifetime, so every edit the engine makes is a nested entry. All of them go through one helper,
`mutate()`, which ends its transaction as **committed unconditionally** — never as aborted, because a
nested abort marks the entire outer transaction aborted and the next save persists the rolled-back
state while reporting success. B1 is the whole story; it is the most expensive bug this codebase has
had and the reason the helper exists at all.

**A pass** holds a client's writes together, to be kept or rolled back whole (B78). `BeginPass` makes a check point: the
outer transaction ends as committed and the next opens, so what stood unsaved before the pass is behind it. `EndPass` makes
another, which keeps what the pass wrote, or ends the outer transaction as aborted, which takes the program back to the
first: the one abort of an open program, and it ends the outermost entry, never a nested one. A program with no outer
transaction, opened read-only or imported with no project, gets one of the pass's own. A program that holds one more than it
was opened with, as a script can leave it, is refused a pass, since neither end would do what it says. The writes inside a
pass are the calls of any other time, through `mutate()`.

`BeginPass` answers once, with the pass's id, on a stream that stays open as long as the pass, and a stream that ends
without `EndPass`, as a client's that has gone, rolls the pass back. The pass's own calls carry the id in the metadata
key `ghidrasharp-pass`. `PassTurn` holds the order, which `PassTurnInterceptor` asks of each call: others wait, one
canceled before its turn does not run, a call of a pass that has ended is refused, and an end waits for the pass's calls
on their way. A save, an open, an import, a close, an analysis, a script and a second begin are refused inside a pass.
`GhidraPass` is the client's side: `Client` is a client on the same channel that sends the id, `KeepAsync` keeps, and a
dispose without it rolls back.

Mutations report what they replaced. The prior value comes back in the mutation's own reply rather
than from a read before or after, because the engine already holds it at the moment it writes.
`ApplyDataType` also reports the full path of the type that landed and what its bytes held, because a name
means whatever the program's types made of it, and `replaced` has nothing to say about code. It is the one
multi-step mutation, so it refuses what `createData` would refuse before it clears anything, and `replaced` names
all the defined data the clear takes, wherever that started (B20). `PreviewDataType` answers the same questions
with nothing written (B29), and gives each item the type would take as a row, with its length and the types it is made of
by value, and, where data cut short holds the type back, that data (B79).

## Transport and process model

The server binds **loopback only**. It is unauthenticated and exposes `RunScript` — arbitrary
GhidraScript — plus file and memory access, so it must never be reachable off the host. It listens on port 50080
unless `GHIDRASHARP_PORT` names another. `GhidraServer` passes the port its options name, or 0, on which the JVM takes any free
port and prints it, and the start reads the port from that line of the JVM's own output (B24).

Messages are capped at 256 MiB inbound. Large reads are paged rather than streamed in one message:
`ReadBytes` answers from at most 1 MiB per request and the client stitches, asking until the caller's
byte count is satisfied, so a short result means only what it says (B6). Each reply names the address to
go on from, because the client cannot work it out where addresses count words (B17). The reads over an address range,
`ListReferences`, `ListDataItems`, `ListComments` and `FindValues`, page the same way by `next_start`, and a page of references, which
can end inside one address's, adds `next_skip`, how many of that address's references came before (B38).

A client asks a server which wire it speaks before it sends anything but `Ping`. `PingReply.wire_revision` is a
whole number the server reads from its `wire-revision` resource, and the client's own is `GhidraClient.WireRevision`.
The first call on a client waits on one `Ping`, shared by the calls made meanwhile and run under its own limit of two
minutes, not a caller's token; a lower or absent number throws `GhidraServerTooOldException` with nothing sent, a
higher one is taken, a `Ping` that failed is asked again by the next call, and so is the server after any call or sweep
that found none there. A caller's own `PingAsync` is under no such limit, and its answer is taken as the gate's own. A
start asks as it ends, so `GhidraServer.StartAsync` refuses such a server itself (B52).

Cancellation is a .NET `OperationCanceledException`, not an `RpcException` — set on the channel
`Connect` builds, and documented as the caller's job for a channel they supply (B2). `MissingOrStaleServerInterceptor`
translates only the statuses whose raw form misleads; everything else keeps its status code. A client that
`GhidraServer` started asks its process first, so a server that died says that, with its exit code, last output and the crash
report it left, which `GhidraServer.CrashReport` gives too (B21, B69, D251).
Given `CallLimit`, the same client ends a server that answers nothing for that long while a call waits on it, because nothing
else can, and with a script in line it first asks whether a script holds the engine (B22, B23, B27).

## Batch

`GhidraServerPool` runs N servers over one queue of binaries; `BatchExtractor` is the shape most
callers want on top of it (open, extract, write, next). The rules that matter are all failure rules:
one batch at a time per pool, because a second batch's open swaps the program under the first batch's
item; a failed slot *restart* is an environment failure rather than an item failure, and three
consecutive ones end the batch; and ending it means stopping the other workers promptly through a
linked cancellation source, not letting them drain the queue for hours and then discarding a nearly
complete result (B5).

A failed item, whether a binary, a function or a symbol, is a row in `<stem>.failures.tsv`. The decompile sweep is read
against the function list, so a function it never answered for has a row just as one it refused does (B28).

A binary's files are named by the SHA-256 of its bytes, which is also its key in a store for its first import, a later
import's key adding a dash and its tag, and the source of its program id in the MCP server, `prog_` and the first
sixteen hex digits (D52, D123); `index.tsv` joins the hash to the paths it was given under (B47). `AnalysisStore` is
that store: analyzed projects by content hash, with the lock that makes one import of a new binary and the repair after
a killed one. The MCP server's `PersistStore` derives from it and the batch caches into it, so each opens what the other
saved (B46). `CodeFingerprint` is shared the same way: the batch's `<stem>.functions.tsv` and the MCP server's
`function_fingerprints` are one computation and one file format (B48). One run at a time writes into an output folder,
and a second is refused (B51).

`ProcessJob` attaches spawned JVMs to a Windows job object so they die with the parent instead of
outliving a crashed run (D9 covers the same ground from the MCP side).

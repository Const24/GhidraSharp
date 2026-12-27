# The MCP server — architecture

How the agent-facing server is built. Present tense; this file is edited in place and its history is
in git. *Why* any of it is shaped this way is in [`decisions.md`](decisions.md); the client and Java
server it sits on have their own pair in [`../bridge/`](../bridge/).

Last checked whole against the code at 0.8.0's close, 2026-12-22.

## What it is

A stdio MCP server. An agent gets 53 tools over one binary at a time, 54 with `run_script` enabled, keeps a `program_id` across
the whole conversation, and never sees a JVM, a project directory or a port.

    agent  ──stdio(MCP)──▶  GhidraSharp.Mcp
                              ├── Tools/         the agent-facing verbs
                              ├── SessionManager one program_id ↔ one server JVM
                              ├── PersistStore   content-addressed .gpr cache
                              └── MarkupJournal  append-only log of what happened to a program
                                    │
                                    └── GhidraServer + GhidraClient (the bridge)

The drawing is who serves whom. What may use what is one order of the project's folders (D291):

    Program.cs     wires them, and uses any
    Tools/         the verbs an agent calls
    Session/       a program_id, its JVM and the persist store
    Markup/        the journal, and what folds, replays and transfers it
    Payload/       the shape of a reply
    the top        what all of them take: options, addresses, ids, what an import stated, this machine

A folder uses only what stands below it in this drawing, however far below. The files at the top, in no folder, are the
lowest and use no folder, and `Program.cs` alone stands above all. A new folder gets its place in the order before it gets
a file.

The top is the project's own folder and namespace: the launch options (`McpOptions`), the form of an address (`AddressForm`)
and of a `program_id` (`ProgramIds`), what an import stated and came to (`ImportSpec`, `ContextEntry`, `MemoryPlanEntry`,
`ImportOutcome`), a tool's files (`ExportFiles`), this build and this machine (`ThisBuild`, `ServerDiagnostics`), and what
`Program.cs` makes the host and its filters of (`ServerHost`, `ToolOptions`, `CallProgress`, `LoneSurrogate`). The build
holds each file's namespace to its folder (IDE0130), so the order is told by folder and read by namespace: `LayeringTests`
reads each source for the folders it names.

stdout carries the protocol framing, so **every** log line goes to stderr. A stray `Console.Write`
corrupts the session. So `Program.cs` writes to stdout only for `--help` and `--version`, which exit before the
session starts; a refused option and the startup report go to stderr, and `ServerHost` then configures logging
before any service is registered.
Its host is the empty builder, with the console as the only log provider and no settings source, so nothing
watches the working directory and nothing reaches the Windows event log (D92).

## Sessions

Ghidra holds one program per JVM (see `../bridge/architecture.md`), so the manager's job is mapping a
durable handle onto a scarce process.

- `open_program` resolves its argument to a content sha — a path is hashed, a 64-hex string is taken
  as a sha and nothing else, because that value lands in filesystem paths and a model can be steered
  into passing a path fragment by the very binary it is reading.
- An import's order is fixed, and all of it happens inside one call, so the cached project does not depend on what was called later: rebase,
  raw execute bits, memory plan, context register values, reading the pointer tables, entry decode, code seeds, decoding
  where the pointers lead, analyzer options, analysis, reading the options back, function seeds highest first, functions
  where the pointers lead highest first, save (D85, D128, D212).
- The first open of an uncached binary imports and analyzes it, which takes minutes and blocks. That
  work happens **outside** the manager's gate, so it never blocks a read on another program; only the
  registration at the end retakes the gate. Every call that wants the program meanwhile joins that one import, as it
  joins the resume of a JVM let go, a `SharedStart`, and the work stops only once the last of them has left, since a
  host's tool timeout reaches this server as a cancel (D82).
- `MaxOpen` bounds resident JVMs (~1.1 GB each). Over that, the least-recently-used session is
  **suspended**, not closed: its `program_id` stays valid and the next call through it pays a few
  seconds to bring the JVM back. A `program_id` an agent wrote down hours ago still works (D14). It comes from the binary's content, so one
  kept over a restart means that program or nothing (D52), and that of an import after the first from its placement too (D123).
- A dirty session is never evicted, because its markup is not yet on disk (D5). Nor is one running a script, with or
  without a caller, because that would end the script.
- Calls hold a lease on their session for the duration; a session is only safe to evict, reopen or
  dispose at zero leases, since the client call runs outside the lock (D12). A forced close is the
  exception, and only over edits: not over a read, nor a save or a script that has started while its caller waits (D77).
- A JVM that died is not resident and takes no slot. The next call through the id brings it back, and if it held unsaved
  work that call is refused once, saying what went and where its crash report is kept. An open or a close takes that report
  in its reply (D44, D251).
- A JVM that answers nothing for `--call-limit-seconds` while a call waits on it is killed, and the path above follows. Any
  answer restarts the count and a cancel does not. Nothing is counted while the oldest call waiting is a script, an
  import, a run of analysis, an open, a decompile sweep, a language list or a `Ping`, whose length says nothing of the
  engine's health (`ServerCallWatch.NoLimit`). A script and a run of `analyze` are sent only once an ordinary call has
  been answered (D47, D51, D138). A read a script overtook does not end the script, because the limit asks first (B27).
- A write, a save or a script takes the session's one turn before it goes to the engine, and keeps it until
  its line is down (D42). A script keeps it until it really ends, whether or not its caller is still there.
- The host stops when the transport ends, because stopping it is what cancels the calls still running.
- The manager ends once: its first dispose makes the end and every dispose returns it. The gate outlives the end, and a call
  that takes it after the end is refused as made on a disposed manager (D240).

## Two stores, and only one of them is disposable

**The persist store** (`--store-dir`) is a content-addressed cache of analyzed `.gpr` projects, keyed
by the binary's sha, `<aa>/<sha>/`, for its first import. Another placement of the same binary is another import beside it,
`<aa>/<sha>-<tag>/`, the tag eight hex digits of the hash of what its caller stated, and an open goes to the first import
or the later one that agrees with all it states (D123), a field its caller left to the loader agreeing as what the import
came to (D125). The format is the client library's `AnalysisStore`, which `BatchExtractor` caches into as well, so either
opens what the other imported (D154). It is regenerable in that the next open re-imports, though only a
project holds what was saved in it. Beside each project sit three markers — `.program` for the domain-file name,
`.import` for how the image was placed (what the caller stated, the compiler spec read back, and the language, base and
entry point the import came to, with when, by which client, server process and machine: D124), and `.holder` for the
server and JVM that last opened it, with their start times. Either of the first two says the import finished. An import
writes `.import` and then `.program`, each beside itself as `<marker>.new` and then renamed, so a server killed meanwhile
leaves an import that is not finished or one with its placement on record, and a `.program` with nothing in it, which a
kill once left, says nothing (D172). The name is
a copy of what the project holds, so an entry that lost `.program` is whole: the next open takes the project's lock,
opens the program that records the binary's hash and only then writes the marker again, and a snapshot opens its copy
that way (D115). It is still written, because an older server takes an entry without it for
an unfinished import (D114). Ghidra's own lock file names a user, a host and a time and no process,
so an open refused because another process holds the project reads `.holder` to name that process and say whether
it still runs. `Heal` runs under the import lock before the cache is
trusted, clearing a lock whose owner is gone and clearing away an entry too damaged to open, so one crash cannot make a
binary permanently unopenable. A lock counts as an owner only if it stays held for five seconds (D48). An entry holding a program goes to
`quarantine/` in the store, reported in the journal
and on every open while it is there, in `prior_markup` or, if the open fails, in its error. One holding none, which is what a failed import
leaves, is deleted (D43). So is one an import left that this server saw end before its markers, whatever it holds, canceled imports among
them (D81).

A held project can still be read as a copy: `open_program` with `snapshot` copies the `.gpr` and `.rep` under the import
lock into `snapshots/<sha prefix>.<server pid>.<time>` in the store and opens the copy read-only, under the program's
usual `program_id`. A save the holder makes during the copy shows as a changed file list, and the copy is taken again.
Nothing in the copy reaches the project, so `run_script` on it writes no journal line, which among the holder's lines
would read as a script run on the project. `close_program` and shutdown delete the copy; one whose server is gone is
deleted by the next snapshot taken. A session of the project itself whose JVM this server let go, suspended or dead, is
resumed first; a resume refused as held ends that session as `close_program` would, and the copy takes its `program_id`
with any death of its JVM nobody has been told of. `separateCopy` takes the same copy beside a session this server has of the
program, under `prog_<16 hex digits>_copy<n>` (`prog_<16 hex digits>-<tag>_copy<n>` for an import after the first), which an
open by content never finds, and leaves that session as it is (D139).

Two more folders at the store's root hold what no project keeps, and neither is an entry: no key is under them, and
`list_store` reads the two-letter folders alone. `as-imported/<aa>/<key>/` holds a `record` of the database files
an import left, by name and length, and of the import it was, written before the import's markers so that a finished
import always has one (D172). While the project's files are those, the project is the
program as imported; `save_program` copies it to `project/` there before the first save replaces them, and `asImported`
opens a copy of whichever of the two holds it, as `separateCopy` opens one of the project. A record of an import the entry
no longer is of counts for nothing, and the next import of that key deletes it with its copy (D167).
`binaries/<aa>/<sha>/<file name>` is the binary of the first import of a sha, kept once the import is recorded, or at the
first open by path of a binary the store holds an import of. An import that has no path and no `--source-dir` file reads
it, after hashing it again: a kept file that no longer hashes to its sha is deleted and named in the refusal (D168).

**The markup journal** (`--journal-dir`) is append-only JSONL, one flat `<sha>.jsonl` per program, `<sha>-<tag>.jsonl` for an
import after the first, in its own root — physically separate, so wiping the cache cannot lose it (D6, D40). A line records something that
happened to the program through this server, opens with `v`, `ts`, `kind` and `actor`, and ends with `source_revision`, the
commit the server that wrote it was built from (D164):

| `kind`            | adds                                                                                            |
| ----------------- | ----------------------------------------------------------------------------------------------- |
| `rename`          | `address`, `old`, `new`, and from a transfer `from_program`, `from_address`                     |
| `comment`         | `address`, `slot`, `old`, `new`, and from a transfer `from_program`, `from_address`             |
| `bookmark`        | `address`, `type`, `category`, `old`, `new`                                                     |
| `set_type`        | `address`, `resolved`, `displaced`, `old`, `new`, `length` (the bytes of the data laid)         |
| `define_function` | `address`, `old` (a function carved), `new`, `body`, and the four fields below                  |
| `define_struct`   | `name`, `fields` and `size`, or `source`; `types`, `old` (a replaced layout), `new`             |
| `analyze`         | `start`, `end`, `analyzers`, `elapsed_ms`, and the four counts below                            |
| `run_script`      | `source`, `scriptPath`, `args`                                                                  |
| `script_result`   | `source`, `outcome`, `changed`, `effects_complete`, `effects`, `stdoutBytes`, `stderr`, `error` |
| `import`          | the twelve fields below                                                                         |
| `writable_open`   | nothing                                                                                         |
| `save_attempt`    | nothing                                                                                         |
| `save`            | `engineVersion`                                                                                 |
| `jvm_death`       | `exitCode`, `killedFor`, `edits`, `scripts`                                                     |
| `quarantine`      | `path`, `reason`                                                                                |
| `replay`          | `journalSha256`, `reportSha256`, `onConflict`, `completed`, `applied`, `conflicts`, `left`      |

The table gives the names in the file. `markup_history` replies with every field in snake_case, as every reply is (D55):
`engineVersion` reaches a caller as `engine_version`, and a range's `fileOffset` in `placement.memory_plan` as `file_offset`.
`placement.context` holds the context register values an import stated, each `register`, `value` and, for a range, `start`
and `end`; a line written before the field has none, and states none.

What the lines say beyond their fields:

- `script_result`: `effects` is what the program's change events said, and no record of intent (D85).
- `import` adds `engineVersion`, `sha256`, `program`, `processor`, `compiler`, `base`, `entry`, `functions`, `instructions`,
  `function_entries` (the sha256 of the sorted entries), `placement`: what the caller stated, which a later open of a
  wiped store takes back, and absent when the container said it all, and `imported_at`, the time the store's record of
  the same import gives. A record whose time no line has, later than the last import line, is an import another process
  made, and `prior_markup` reads it as one (D158).
- `writable_open`: a new writable JVM took the project from disk.
- `save_attempt`: a save was sent, and until a `save` follows nobody knows how it ended.
- `jvm_death`: a writable JVM found dead, why if this server killed it, and how much had reached it with no save after it.
- `quarantine`: a damaged project moved out of the store, which the next line replaces.
- `replay`: a `replay_markup` that was no dry run. `left` is the `define_struct` and `set_type` lines the program lacks when
  the pass ends, counted from 0 as `markup_history` read unfiltered counts them, whatever kept them back (D276); in a
  journal with no type line, the `set_type` lines refused or kept back for a conflict. A line whose pass left none has an
  empty `left`; one with none, as an earlier candidate wrote it, does not say what its pass left (D286). With them are the
  `define_function` lines whose function the pass did not make (D288).
- `define_function`: `old` is the function it took its body from, and `body` the ranges it had when the call ended, each a `start`
  and an `end`; a function of more than 64 has none on its line (D288). The four others stand only on a line they say something of.
  `instruction_set_bit`: its code stands under the instruction set an address's low bit names. `made_with_stub` is on the line of
  a function nobody asked for by its address: Ghidra made it with the stub at that address, whose own line stands above, as what
  the stub jumps to (D279). `stub_of` is on a stub's own line: the entry of the function it jumps to, one link on, whoever made
  that; a stub of an import has none (D283). `pointer_table` is on each line a `define_pointed_functions` call wrote: the table's
  `address` and the `count` of pointers it was told to read, as the lines are of one call and stand in the table's order (D288).
- `from_program` and `from_address` on a `rename` or `comment`: `transfer_markup` wrote it, from that address of the program
  with that store key (D149). A comment's `new` is the source's text with its cited addresses placed in the target (D194).
- `analyze`: a run of analysis. `start` and `end` are null for the whole program, `analyzers` is what it was told, and
  `functions_before`, `functions_after`, `instructions_before` and `instructions_after` count the program either side of it.
  The fold keeps no intent from it, and a replay does not run it (D138).

A null means nothing there, or not known yet. Every address read from a line goes through one normalizer (`AddressForm`), and
a format 1 `address` that does not read as one, such as a symbol name a caller passed, is left as it was written. An
edit's line holds the program's own print of its address, and a replay reads every line's address as that print before
the fold, so spellings the program reads as one address are one place and one offset in two spaces is two (D218).
An import starts a new project, so an edit above it cannot be in the current one. A writable JVM writes
`writable_open` before any caller can reach it, on a first open or a resume, and a save vouches only for the edits
between it and that line. So an edit above a `writable_open` with no save in between is lost, whatever ended its
JVM, unless a `save_attempt` with no `save` after it stands below the edit, when nobody knows (D49). One below the last
save may still be held by a running JVM. That is what `prior_markup` on `open_program` reports, counted by
`MarkupSummary`; on a copy it also counts what a save reached after the copy was taken (D262). A script's source sits
out of line under `scripts/<sha256>.<ext>` beside the journal.

`MarkupFold` turns the lines into intent, one last word per place, and `MarkupReplay` compares each with the program and
writes what differs (D84). It does so in a pass on the program (B78), so that each line meets what the lines ahead of it
left: a wet pass is kept at its end and a dry one rolled back, and the two say the same (D281). The functions come first,
highest first, but that what a stub's line names is made just before the stub, and ahead of both those between the two whose lines
stand above the target's (D283). One made before what it jumps to was decoded is made before it again, and one that meets the bytes
of a `set_type` line above it goes just behind that line: the pass finds that out as it goes, and is played again (D285, D287). In
a journal with a
`define_struct` line, each `set_type` line is a step of its own instead, which `MarkupReplay` replays with the type lines in
the order the program took them (D214, D276). The fold reads that order from the `save`, `save_attempt`, `writable_open`,
`import` and `replay` lines: the journal's own, but that a line no save reached comes behind the lines taken without it, or
is superseded by one of them, and with it the lost lines whose data its own word had taken. At each `set_type` line's turn
the engine says what it would take, and one that would take data that is another line's word is left, and asked again once
the last line has had its turn; where a line was laid because one behind it takes what is in its way, and that one does not,
the pass is rolled back and played again without that trust (D276). Where a line's bytes end the engine says too, asked with
the line's address before the fold. A line in a form this version does not write folds into no intent: format 1, another
`v`, a kind no tool writes, as the `correction` line two release candidates documented, or an edit without a field this
version writes on every edit of its kind, as a `set_type` line without `length`. `MarkupReplay` names each by an
`other_form` row and applies none (D219). Only `agent` edits are intent, and of a `define_function` the name only where
somebody gave it: one Ghidra computes for the place, a thunk's among them, is none (D86, D261). A line with actor `replay`
records what a replay displaced, under the edit's own `kind`.

Lines with no `v` are format 1 and are never rewritten: a reader takes `kind ?? tool`, and `old` there is what the
call read as it wrote, as on a new line (D217). A file under the earlier `<aa>/` folder is still
read, and this version never writes it, though a session of an earlier version still can. Its lines are read among
the flat file's by `ts`, each file keeping its own order and a line with no time staying after the line above it, so
an edit made there after this version's `import` reads as after it. A new file has no byte order mark, and the reader tolerates one.

No tool writes here except by doing what it records. That is not a security boundary: an agent with a shell or
`run_script` can edit these files, and reverting is a human operation on them. A torn line is surfaced as a
damaged-line entry rather than silently dropped or made fatal — this is the store that cannot be regenerated.

Mutations, imports and saves journal **after** they succeed, deliberately: an entry for an edit that never
happened actively lies, while a missing entry merely omits (D22). `run_script` on a writable program journals its source and the
attempt before, because there the record is forensic and a failed run is exactly what must be kept, and its
outcome after. On a program opened read-only it journals nothing, as on a snapshot: nothing it changes there reaches the
project (D129). That outcome is `ok`, `error`, or `caller_left`, which says only that the caller stopped waiting:
nothing stops the script. A save writes `save_attempt` before as well, because a missing `save` line does not merely
omit: it reads as those edits being gone.

`SessionManager` writes the import line, before the marker that makes the project count, `quarantine`, `jvm_death` and `writable_open`;
`MarkupReplay` writes the lines of what a replay displaced, an edit's and a replaced layout's, all at once before its pass is kept, and
rolls the pass back where the journal refuses them (D282); the tools write the rest. Holding the write's turn across its RPC and its line is
what makes line order engine order, for edits, saves and script runs (D42). A write that gives up while it waits for the turn was never
sent. The RPC that writes takes only the token of the session's closing, so a caller going away cannot cost the line of an edit the engine
does anyway. A read takes the journal's lock and shares the file, so it refuses no append, and an append waits out a
moment's refusal from another server on the directory or a tool reading the file (D41).

## The tools

Composed where composition saves the agent a turn, not mapped 1:1 onto the client (D7).

Every tool declares all four MCP hints, because a hint left out reaches a host as the protocol's default, which is
destructive, not idempotent and open world (D159). A tool is `ReadOnly` when a call of it writes nothing on its own
account, at its worst over its options. Such a read can still make the server write its record of an open made earlier:
a read of a program whose JVM was suspended or found dead starts one, which rewrites the holder marker beside the
project and, for a program opened writable, appends a `writable_open` line to its journal, after a `jvm_death` line for
a JVM found dead. Four that a caller might take for reads are not `ReadOnly`: `decompile_all` and
`function_fingerprints` write a file under the export folder (D146), `read_bytes` writes one there when given `toFile`
(D180), and `server_info` creates the store and journal folders where they are missing and writes and deletes a probe
file in each, and in the launch folder writes the jar that carries java's classpath where it is missing and makes and
removes a JVM's folder, as a start does (D264), so a host that calls only read-only tools in some mode does not call it
there. The startup report runs the same checks, so every start of this server writes there too. Those four and
`open_program` are not `Destructive`: an export replaces no file, and deletes only what the three tools that export
wrote more than seven days before, in the folders a program_id names, any program's (D169, D174, D196). The markup tools
but `markup_history`, which only reads, `save_program`, `close_program` and `run_script` are `Destructive`. A call with
the same arguments again changes nothing more in a program or its project for every tool but `open_program`, `analyze`
and `run_script`, which are not `Idempotent`; a repeated export writes one more file. `run_script` alone is `OpenWorld`:
every other tool reaches this machine's files and a JVM on loopback and nothing else.

The tools, by group:

- **Program**: `open_program`, `close_program`, `save_program`, `list_programs`, `list_store`, `list_languages`, `memory_map`,
  `verify_image`, `server_info`
- **Navigate**: `list_functions`, `list_symbols`, `imports`, `exports`, `xrefs`, `find_strings`, `find_bytes`,
  `find_values`, `read_bytes`, `compare_bytes`, `read_string`, `data_at`, `list_data`, `data_type`, `instruction_detail`,
  `decode`, `list_comments`, `list_bookmarks`
- **Read code**: `decompile`, `decompile_all`, `function`, `listing`
- **Reason over structure**: `call_graph`, `call_arguments`, `field_access`, `anchors`, `function_fingerprint`,
  `function_fingerprints`, `survey_program`, `flow_gaps`, `find_undefined_code`, `instruction_census`
- **Mark up**: `rename`, `define_function`, `define_pointed_functions`, `define_struct`, `analyze`, `comment`, `bookmark`,
  `set_type`, `clear_data`, `markup_history`, `replay_markup`, `transfer_markup`
- **Gated**: `run_script`

Output shape is the discipline (D13). Anything a caller would otherwise have to *remember* is expressed in the return
value instead: a truncated list says so, a paginated one carries its window, "nobody asked" is distinguishable from
"genuinely none", and a mutation says what it replaced. A cap has a continuation or names what it left out, a reply that
stopped early says why, and a value nobody observed is absent rather than 0 or empty (D31). An empty reply whose
emptiness could mislead carries `absence`, saying what the address is or what was searched (D60, D61). `Payload/` holds
what shapes a reply: a page and its cursor (`Paginate`), a long text cut at a line (`Truncate`), and rows and the lists
beside them cut by their size as JSON where a count does not bound them (`SizeCut`, D131).

A function count has one meaning in every reply (D36): the functions this program defines, the set
`list_functions` lists. Imported functions are always counted apart.

A function is identified by its entry address, and a name is for reading. `call_graph` walks entries, and a read given a
name several functions have refuses it with their entries (B14). Every tool that acts on a function reads the `address` it
is given one way, in `CodeTools.ResolveFunctionAsync`: a value that starts with 0x is an address, and any other is looked
up as a name first, then read as an address (D228). A name no function has is looked for among the imports before it is
refused, so the refusal gives the import's `xref_address` or, for one that is no function, the tools that take it (D273). The
walk is `CallEdges`, built from one `ListFunctions` and tested without Ghidra: breadth-first, each function expanded once,
every edge reached in a paged row. A row and the reply say what the walk left out and why, so an empty answer is never just
empty (D56). A search's `target` is looked up among functions and imports both: a stub's name means its import, and a name
that still stands for several is refused (D58).

`run_script` is off by default and **not advertised** in `tools/list` when off — a gated capability
should be invisible, not merely refused (D1). Enabling it prints a one-time banner to stderr: a
binary's own content can steer an agent into executing code.

## Failures

The SDK reports anything that is not an `McpException` as "An error occurred invoking 'X'" with the
cause dropped, so "that address is not inside a function" would reach the agent as a dead end to spend a
turn guessing at. A call-tool filter translates every other exception into an `McpException`
so Ghidra's own diagnosis reaches the agent (D16). This is a local single-user tool; the diagnosis is
the useful part.

A JVM dying under a call is the filter's other job: the caller hears how it died, with the exit code and last output, and
what that cost the program (D45). A caller who has canceled gets no reply, so the report waits for the next call (D50).

An option under a name the tool does not have is refused in the same filter chain, before the tool runs,
with the names it does have, the one nearest the name given first (D38, D229). After it, the filter refuses in the same shape
an option or an entry's field the schema lists as required that the call left out or gave as null, a call with no arguments
included (D241). One filter holds all the tools to their schemas, so a new tool needs nothing. The same filter takes a name
0.7.0 published for an option as the name the schema lists, so a published spelling keeps binding while `tools/list` gives
each option one name (D228).

A text that holds half of a surrogate pair stops a call sooner: the SDK reads a call's parameters ahead of every call filter,
and that reading throws. So `LoneSurrogate`, an incoming message filter, stands ahead of it: it leaves an empty text in place of
each such text and the place of the first among the message's items, and the filter above refuses that call before anything
else, naming the option, the character and the half (D269).

A call that came with a progress token gets a report every ten seconds from another filter, so a new tool needs nothing there
either (D83). What an agent should know before its first call is sent at `initialize`, as the server's instructions.

Where an error is worth more than a stack trace, the tool spends words: an import that fails on a
headerless binary names `list_languages` and the shape of the id it needs, rather than passing on
`LoadException: No load spec found` (D19). A JVM that does not start names the java it ran, as the client
says it, and `SessionManager` adds which of `JAVA_HOME` and `GHIDRA_INSTALL_DIR` neither a flag nor this
process's environment gives, since a client may start the server with only part of the user's.

## Configuration

Flags only, parsed in `McpOptions` — no config file, no environment-variable layer. `--data-dir` sets
the root, and the store, the journal and the export folder default under it; `--store-dir`, `--journal-dir`, `--export-dir`,
`--source-dir`, `--max-open`, `--call-limit-seconds`, `--jvm-max-heap-mb`, `--startup-timeout-seconds`,
`--server-dir` / `--argfile` / `--ghidra`, `--java`, `--launch-dir`, `--dangerously-allow-scripts` override individually. The export folder
holds what `decompile_all`, `function_fingerprints` and `read_bytes` with `toFile` write, a folder per program and a
file per call, named by its time, and like the store it is rebuilt by asking again (D136, D169, D196).

The Java server is located by the bridge's resolution chain. `dotnet publish` of this project lays one
in `ghidrasharp-server/` beside the dll, and the argfile written there names only those copies and the
Ghidra install, so a published copy shares nothing with the source tree it came from (D29). The chain finds
that folder with no flag, but it reads `GHIDRASHARP_SERVER_DIR` first, so a host that must run the copy's own
server names it with `--server-dir` (D30). The tool's package holds the same folder in the same place, filled
from `installDist`'s distribution and with no argfile, since one written on the packing machine would name that
machine's Ghidra: an installed tool starts on its own server with no flag (D162).

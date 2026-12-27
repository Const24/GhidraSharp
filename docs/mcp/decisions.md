# MCP server — decisions

Append-only. Why the `Const24.GhidraSharp.Mcp` server is shaped the way it is. Status is
`Accepted` once code confirms it. Newer decisions supersede, never edit, older ones.

## D1 — run_script is gated off by default and invisible when off, not human-gated per call

**Accepted.** The escape hatch executes arbitrary Ghidra scripts — arbitrary code with the
user's privileges. Measured artifact→agent prompt injection succeeds against exactly the
tools we expose (decompile, strings), so with the hatch open the chain terminates in RCE.

The gate is r2mcp's model, not ida-pro-mcp's: an explicit process flag
`--dangerously-allow-scripts` (the danger is in the name, at the point of enabling), off by
default, and the tool is **not registered at all** when off — invisible in `tools/list`, not
merely refused. Every invocation is journaled with its full text. `Destructive`/`OpenWorld`
hints let a harness prompt.

DeepSeek argued for a mandatory per-call human confirmation via a side channel even when the
flag is on. Declined: it fights the consumer's explicit need for ad-hoc scripting, and it
duplicates the harness's own permission model (the interactive gate belongs at the harness,
which the annotations drive). The residual risk — enabled run_script is a loaded gun — is
accepted by the operator who passes the flag, and the journal makes every shot forensic.

## D2 — imports carry two addresses; the external-space one is load-bearing

**Accepted.** A Ghidra `ExternalLocation` has a resolved library address (`getAddress()`,
often null) and an EXTERNAL-space placeholder (`getExternalSpaceAddress()`, always present).
`GetReferencesTo` resolves the **placeholder** to the import's call sites, so `ImportInfo`
returns both: `external_address` (feed to xrefs) and `resolved_address` (optional). Returning
only the resolved address would have left imports unreachable — the exact gap the RPC exists
to close.

## D3 — one program per JVM, N JVMs, serialized opens

**Accepted.** Ghidra analysis is not concurrent-safe within one JVM, so N concurrent programs
means N server JVMs, one program each; `SessionManager` pins a program to a slot and routes by
`program_id`. Opens are serialized under one gate — an interactive agent calls sequentially and
a first-analysis blocks for minutes, so racing opens buys nothing. The cross-process per-sha
lock in `PersistStore` still guards a second server instance or a Ghidra GUI. Bounded N keeps
host memory predictable.

## D4 — analysis is synchronous inside open_program; no fail-closed state machine

**Accepted.** The bridge's `OpenProgram(analyze=true)` blocks until analysis completes, so the
server never exposes a mid-analysis program — the partial-world bug (a competing server reported
4k functions where the truth was 1.26M) cannot occur here, and the fail-closed property holds
automatically without an async-analysis state machine or another bridge change. Cost: the first
open of an uncached binary blocks for minutes; the content-addressed persist store makes every
later open of that binary a seconds-long reopen. Async analysis is a future option if the block
becomes painful.

## D5 — eviction never takes a dirty program; markup is not silently lost

**Accepted.** LRU eviction only ever frees a clean, idle program; a program with unsaved markup
is never evicted, and `close_program` refuses a dirty program without `force`. A tool call whose
JVM has died transparently reopens from the persist store (cached → seconds). The agent's labor
is not discarded behind its back.

## D6 — the markup journal lives outside the regenerable project cache

**Accepted.** The `.gpr` store is a regenerable cache keyed by content sha. The agent's
renames/comments/types — irreplaceable human-equivalent labor — must not live only there, or a
cache wipe loses them. The append-only JSONL journal (one line per mutation, plus the full text
of every run_script) sits in its own content-addressed root, physically separate from the store.
It is read-only to the agent (`markup_history`); reverting is a human CLI operation, so a hijacked
agent cannot rewrite history. The canonical, replayable materialized-markup file is deferred to v2.

## D7 — tools are composed where composition saves agent turns; ~25, not 1:1

**Accepted.** The tool surface is shaped by the agent's task, not the RPC list. Primitives cover
the long tail; composed tools collapse the hot paths: `function(detail=full)` bundles
signature+decompile+callers, `survey_program` gives one-call triage, `call_graph` walks
up/down/path from one `ListFunctions` RPC, `anchors` maps API fragments to their call sites (how
crypto is found). `annotate` was split into `rename`/`comment`/`bookmark`/`set_type` (an
action-enum with per-action params mis-parameterizes); `xrefs` keeps a to/from/function enum.
`find_strings` ships alone in v1 rather than a `find(kind=…)` union — string search is the only
one the bridge backs today; `find_immediates` (for ROM) arrives with a memory-search RPC.

## D8 — pin ModelContextProtocol 1.4.1 (stable), not 2.0-preview

**Accepted.** The tool depends on the SDK; churn from a preview API isn't worth it. 1.4.1 restores
and its attribute/host surface (`[McpServerTool]`, `WithStdioServerTransport`, the readOnly/
destructive hints) compile clean on net10.0 with Extensions 10.0.7. Bump deliberately later.

## D9 — orphaned JVMs are an OS problem, solved with an OS mechanism

**Accepted.** Reported from real use: closing the IDE or losing the session left up to eight
Ghidra JVMs alive (1.1 GB each), holding project locks that blocked the next open. Managed
cleanup cannot fix this — a hard kill runs no `Dispose` — and Windows does not propagate death
to children. Every spawn therefore joins a job object created with
`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`: the OS terminates the whole job when its last handle
closes, which happens however the host dies.

It lives in `GhidraServer` (the client library), not the MCP server, because the leak belongs to
the spawn — `GhidraServerPool` and `BatchExtractor` consumers had the same hole. Assignment is
best-effort: a job that cannot be created or joined never blocks a server from starting.

Not covered: non-Windows hosts, where only orderly disposal applies (Linux would need
`prctl(PR_SET_PDEATHSIG)`, macOS has no equivalent). Windows is where this bit us and where the
tool runs.

## D10 — heal the project cache by liveness and structure, never by file size

**Accepted.** A previous run that died mid-import can leave a cache entry that fails to open
forever. On open, before trusting the cache, the store now (a) removes a project lock whose owner
is provably gone and (b) discards an entry too damaged to open, so it re-imports.

Both tests had to be built on how Ghidra actually works, not on how it looks:

- **A `.gpr` is a 0-byte marker file by design** — Ghidra never writes content into it and
  validates a project by existence alone. "Empty `.gpr` ⇒ corrupt" would delete every *healthy*
  cached project. Damage is detected structurally instead: a missing `.rep`, a missing
  `project.prp`, no `idata`/`data`, a zero-length `~index.dat` (Ghidra's own "empty index"
  failure), or a `~rebuild.err` left by a failed index rebuild. The `.gpr` and `.rep` are then
  deleted together — either one orphaned makes the next import fail as "already exists".
- **The lock carries no PID**, only username/hostname and a timestamp Ghidra itself never parses.
  The real lock is an OS byte-range lock on a sibling `<name>.lock~`, which the kernel releases
  when its owner dies. So liveness is tested by trying to take that lock: acquired ⇒ the owner is
  gone and both files are litter; refused ⇒ a live process owns the project and neither file may
  be touched. macOS has no byte-range locks, so there the lock is left alone rather than guessed
  at.

Corollary worth remembering: on local NTFS Ghidra already self-heals after a hard kill, because
the dead process's byte-range lock dies with it. The blocking case was a *live* orphan — which is
why D9 is the actual fix and this is the belt-and-braces.

## D11 — no structural verifier; the tools' job is delivering facts intact

**Accepted.** A structural verifier was designed and then dropped: compare LLM-written C against
the binary (callee counts, control flow, CFG blocks, P-code CALL/RETURN) and fail on a strong
mismatch — the shape `Dryxio/auto-re-agent` uses. The consumer's evidence killed it, and the
reasoning is worth keeping because the idea is attractive enough to return.

Two findings, both from real sessions rather than argument:

1. **The consumer's output is a reimplementation, not a reconstruction.** The algorithm is
   extracted and rewritten idiomatically in C#; the result deliberately collapses the original's
   structure and has neither its callees nor its branches. The verifier's one-sided test — flag
   when the candidate has *fewer* calls than the binary — would therefore fire on every correct
   answer. A reimplementation is *supposed* to be simpler.
2. **The observed failures were semantic, never structural.** A key transcribed by eye from a hex
   dump with one byte lost (`73 53` read as a single `s`), a checksum assumed to be a sum where
   the code did a bitwise OR, a conclusion drawn from a garbled encrypted header. In the first
   case the decompilation had been read *correctly* — the loss happened moving data out of the
   tool. No structural check catches any of these.

What does catch them, in that consumer's own practice, is differential execution against the whole
corpus with a coverage metric (231/246 → investigate → 246/246) and format invariants
(PKCS7 valid, decoded size matches, UTF-16 XML parses). That oracle belongs to the consumer's
extractors, not here — the split is deliberate: **this server delivers facts out of the binary,
the consumer verifies conclusions about them.**

Consequences for this repo: `GetCfg`/`GetPcode` are not bridged after all — they existed only to
serve the verifier — so D-era statement that high P-code stays unbridged still holds. What was
built instead came straight from the same feedback: `read_string` (a decoded string, so text never
has to be transcribed from hex by eye — the failure above is a tool gap, not a model gap),
`data_at`, `instruction_detail`, and `function_fingerprint` (an address-independent signature so an
analysis done on one build carries to the same function in another, across nine releases).

## D12 — the client is concurrent; sessions are leased, and the lock only guards bookkeeping

**Accepted.** The session layer was written assuming a strictly sequential caller. That assumption
was never true: an agent emits several tool calls in one turn, and MCP permits concurrent requests.
Because the lock was released before every gRPC call, nothing stopped an eviction — or a reopen at
a different writability — from disposing the JVM a call was still using. The caller then saw
"could not reach a GhidraSharpServer", which was actively false, and its `program_id` had silently
disappeared.

So a call now takes a **lease** on its session for its whole duration; a leased session cannot be
evicted, reopened or disposed. The lock is held only for bookkeeping — never across an import
(minutes) or a client call — so an import no longer freezes reads on unrelated programs, which was
a self-inflicted limit on exactly the cross-binary work this server exists for. Concurrent opens of
the same sha collapse onto one in-flight import instead of racing.

Two related holes closed at the same time, both of which broke D5's promise that the agent's labor
is never discarded behind its back:

- Re-opening an already-open program at a different writability disposed it **without** the dirty
  check that `close_program` has — and since `writable` defaults to false, merely re-opening to
  recover a lost `program_id` silently threw away unsaved markup. It now refuses.
- There was no way to *list* what was open, so recovering a lost id meant re-opening — straight
  into the hole above. `list_programs` exists now, and the error text points at it.

## D13 — a tool's output format is the discipline; a procedure would not have been

**Accepted.** The most expensive observed failure was a key transcribed by eye out of a hex dump
with one byte lost, and half a day spent theorising on the result. The obvious reading — "the agent
should have called `read_string`" — is wrong: at that moment nothing had established the bytes were
text, so `read_bytes` was the correct call. The loss happened *after* the right tool returned.

`read_bytes` had been returning one unbroken hex string. It now returns the ordinary hexdump —
offset, hex, decoded-text column — so there is nothing left to transcribe: the characters are
already in the output. This is older than any of us and exists for exactly this reason; the first
implementation simply dropped it.

The general rule, worth keeping: a discipline that can be expressed as a tool's output format
should never be expressed as a procedure. A format requires nothing of anyone; a procedure has to
be followed, and the failure it guards against here is silent — a wrong answer that looks right
from the inside, so "we will revisit if it happens again" has no trigger to fire on.

## D14 — a program_id is an identity, not a slot: eviction suspends, it does not delete

**Accepted.** Reported from a real cross-binary session: nine DLLs, four slots, and LRU eviction
deleted the session outright — so every `program_id` the agent had written into its notes went
permanently invalid at once, hours in. The consumer's own proposal was a discipline: treat the id as
ephemeral, `list_programs` after any pause, reopen by path on a miss, and remember to `save_program`
first if the program is dirty. That is a procedure, and D13 says a discipline expressible as a
property of the tool must not be left as one — this failure arrives late, and the turn that would
have reminded the agent is long out of context.

So eviction now frees the JVM and keeps the session. `ProgramSession.Server` is nullable; a suspended
session keeps everything needed to bring itself back (sha, project path, program name, writability),
and the next call through its id resumes it from the content-addressed cache — the same machinery the
crashed-JVM path already used, for what is simply the deliberate version of the same event.
`maxOpen` now bounds *resident* sessions, which is what it was always meant to bound: it is a memory
knob, not a correctness one. Re-opening the same binary returns the same id, including across a
writability change.

Consequences worth stating: `close_program` is now the only thing that forgets a handle, and it is
about the handle, not about memory — idle programs are suspended on their own, so an agent never
needs to close one to free RAM. A call may take seconds longer than usual when it lands on a
suspended program; `list_programs` reports `resident` and a `resumes` count so that is inspectable.

DeepSeek argued for a second LRU over suspended descriptors, to bound the map. Declined: a descriptor
is a few hundred bytes next to 1.1 GB JVMs, and a timeout-based expiry would reintroduce exactly the
staleness this removes — nondeterministically, which is harder to reason about than either extreme.
If the growth ever does bite, the answer is a prune the operator asks for, never a timeout. DeepSeek
also proposed a short content-derived alias so the handle *is* the identity; additive, worth doing
later, and it does not change this decision.

Two bugs the first implementation shipped with, both found in review, both breaking a guarantee this
layer exists to give:

- The capacity check for a new open counted residents and in-flight imports but **not** in-flight
  resumes, so a resume racing an open put more JVMs in the pool than `maxOpen` allows — and since
  each later check evicts one while admitting one, the overshoot persisted.
- `close_program` landing while a resume was off starting a JVM found `BusyCount` at zero and no
  server to shut down, unregistered the session, and let the resume publish onto it: a live JVM
  outside every count, listing and disposal path. The resume now verifies under the gate that its
  session is still the registered one, and **throws** if not — returning quietly would leave the
  caller's loop starting resume after resume.

A third was subtler and would have defeated the whole change under its own workload: a resumed
session kept the stale `LastUsedUtc` it was suspended with — the oldest in the pool by construction —
so the program just paid for was the next one evicted, and the retry loops turned into thrash.

The concurrent windows those three live in are still not covered by a test; the eviction test is
sequential. Worth knowing before the next change here.

## D15 — inline scripts are wrapped, because the caller cannot know the file name

**Accepted.** `run_script`'s `inlineText` never worked. Ghidra compiles a script as a Java source
file and requires the public class to be named after it; the server wrote the text to
`ghs_<guid>.java`, a name the caller could not predict, so a complete class failed to compile and a
bare `println(...)` was not a class at all. Two symptoms of one gap, and neither error said so.

`PrepareInline` now takes both shapes: text declaring `class X extends GhidraScript` is written to
`X.java` untouched, and anything else is wrapped in a class named after the file it will be written
to, with `import` lines lifted above the class and `package` dropped (the script compiles from a
scratch directory). A one-line snippet — what an agent naturally writes when it wants `print` — works.

## D16 — a failing tool says why; the SDK's default hides it

**Accepted.** The MCP SDK reports any exception that is not an `McpException` as
`An error occurred invoking 'X'` with the cause dropped. Every verb here raises `GhidraException` for
ordinary domain failures, so Ghidra's own diagnosis — "no function found at address 0x1", "unknown
data type", "open_program with writable:true to edit" — never reached the agent. Reported from real
use: a turn spent guessing at an address that simply was not inside a function.

One `AddCallToolFilter` now translates anything that is not already an `McpException` into one,
passing the message through. That is a deliberate reversal of the SDK's default, which exists to stop
a server leaking internals to a remote client; this server is stdio, loopback and single-user, and the
cause is the useful part. Verified live across five verbs, not by reading the code.

## D17 — `code_hash` answers "the same code", not "the same function"

**Accepted.** `function_fingerprint` was sold as a build-independent signature: equal fingerprint ⇒
the same function in another release. Measured against two real builds of one cipher core, it gave a
false negative — identical logic, different hash. The cause is instructive: the compiler had folded a
string address into an immediate used in address arithmetic (`(char)p - 0x0d` in one build,
`(char)p + 0x43` in the other, from `0x…470c` versus `0x…abbc`). Address masking cannot see that; it
looks exactly like a changed literal constant.

Masking immediates that participate in address arithmetic was rejected — it would start eroding the
very constants D-era reasoning insisted on keeping (a key, an S-box pointer, a table offset must
change the hash). What changes instead is the claim. `code_hash` is exact-code identity: equal means
the same code, **unequal means nothing** about whether it is the same function. Carrying an analysis
across releases is what `instruction_count`, `callee_count`, `named_callees` and `size` are for —
they were all correct in the measured case. The tool now says so in its description and in every
result.

The hash value also carries its own algorithm version (`v1:`). A fingerprint recorded beside a finding
outlives the server that produced it, and a change of masking rules would otherwise make two
incomparable measurements read as an ordinary mismatch — the field was renamed once already and its
values changed with it.

## D18 — the install path is rehearsed before publishing, not reasoned about

**Accepted.** The consumer flagged the one thing a month of daily use cannot cover: nobody had walked
the new-user path. Rehearsed end to end — pack all three packages to a local feed, install the tool to
an isolated `--tool-path`, unzip the Release server, run with an environment holding no `GHIDRASHARP_*`
variable at all, and open a real binary.

It found the defect that a month of use could not: the README's first snippet,
`await GhidraServer.StartAsync()`, **did not compile** — `options` had no default, and every call
inside this repo passes one, so nothing ever noticed. Fixed on the library side rather than in the
README: a parameterless start is exactly what the batteries-included package promises, and the
resolution chain already handles "nothing configured". A compile-time guard now pins that call shape.

Both install paths are now verified: the dotnet tool against an unzipped Release server, and the
`Const24.GhidraSharp.Server` package dropping the server beside a consumer app for a parameterless
`StartAsync()`.

## D19 — a headerless binary can be told its processor, and can find out how to spell it

**Accepted.** Reported from real use: a raw 8 KB SH-2 firmware kernel could not be opened at all. `GhidraClient`
had carried `languageId` on both entry points from the start; the MCP layer simply never passed it, so
every input with no container — raw firmware, a decrypted payload, a ROM dump, the class this server is
most useful for — died on Ghidra's `LoadException: No load spec found`. The second half of the gap made
the first unusable anyway: nothing exposed the language catalog, so a caller could not learn that the
id is spelled `SuperH:BE:32:SH-2` and not `sh2`.

`open_program` takes `languageId`; `list_languages` (filterable, paginated) answers how to spell it. The
catalog cannot change while the install does not, so it is fetched once per process through a
short-lived scratch server: no pool slot, no interference with an analyzing program, and later calls are
free.

The three questions the request deliberately left open, decided:

- **A reopen ignores it, and that is not silent.** The language is chosen at import and baked into the
  project; reopening by name cannot change it. So the id is recorded in the store beside the program
  name and reported by `list_programs` — the only surviving answer to "what was this disassembled as",
  which matters most when a wrong id produced plausible garbage.
- **A mismatch is refused, not ignored.** Naming a different processor for an already-imported binary
  would otherwise succeed while doing nothing, leaving the caller believing an import happened. Naming
  the *same* id — an agent replaying its own recorded call after a restart — passes silently, which is
  the common case. The error says how to force a re-import.
- **An unknown id fails immediately.** It is validated against the catalog on the very server that is
  about to do the import, so a typo costs a JVM start rather than an import, and the message carries
  near-matches instead of a loader stack.

One defect of my own surfaced while testing this, and it is worth remembering: a *failed* import leaves
its project directory behind, so `IsAnalyzed` (a `.gpr` existence check) says yes until `Heal` runs under
the import lock. Keying the mismatch check on that would have meant the first blind attempt at a
headerless binary permanently blocked the corrected one — exactly the two-step sequence a caller walks.
The check is keyed on the program-name marker, which only a completed import writes.

## D20 — a raw image is placed before it is analyzed, not scripted into place afterwards

**Accepted.** D19 let a headerless binary name its processor, and that was necessary but not sufficient:
the consumer's 8 KB SH-2 kernel imported with the right language and yielded **one block, zero
functions**. Two facts a raw image carries that no container states were still untellable.

*Where it runs.* The raw loader places the image at 0. This kernel runs at a base of its own, and the
difference is not cosmetic — measured on the artifact, several times more of its own 32-bit words point
inside its own 8 KB window at that base than at zero. At the wrong base its pointers, jump tables and
PC-relative constants resolve to nothing, so the analyzer has nothing to follow.

*Where to start.* With no entry point, auto-analysis finds no code at all, however right the language and
base are — 8 KB of dense SH-2 yields nothing.

`open_program` takes `baseAddress` and `entryPoint`, and the engine applies them **before** analysis:
rebasing afterwards would leave every reference resolved against the old placement, and analyzing before
a single instruction exists gives the analyzer nothing to walk. The consumer had this working through
`run_script` — `setImageBase`, mark executable, `disassemble`, `createFunction`, `analyzeAll` — three
scripted steps that every raw image would need in the same order forever. That sequence is now what the
import does.

Decisions inside it:

- **A raw import marks its block executable.** Asked as an open question; the answer is yes. A firmware
  image is code, the raw loader does not set the permission, and a non-executable block is one more
  reason analysis finds nothing. It applies only to an import that named a language — a binary whose
  container described itself is left alone.
- **The entry point defaults to the image base** for a raw import, because for a headerless image the
  base is the natural start and that is what produced the consumer's functions. An image that opens
  with a vector table rather than instructions says so with an explicit `entryPoint`.
- **All three placement values share the language's lifecycle** (D19): import-only, recorded, and a
  later open naming a *different* one refused rather than ignored. Addresses compare by the number they
  denote, so `0x10000` and `00010000` are the same request; only a value the caller actually supplied
  can conflict, since an omitted one means "don't care".
- **One record, not three markers.** `language`/`base`/`entry` live in a single `key=value` `.import`
  file next to the project — read as often by a human looking at a cache directory as by us. The
  previous `.language` marker is still read as a fallback so caches written by the last build keep their
  answer.

Not built: a standalone `disassemble`/`analyze` verb, offered as the alternative. Analysis belongs to the
import here, because the import is what the content-addressed cache stores; a verb that re-analyzes an
already-cached project would make the cached artifact depend on call history rather than on the binary.

Confirmed on the real artifact: functions and symbols from the import alone where there had been none,
and exactly the data references the consumer's own census expected, at the addresses that census
predicted.

One thing the acceptance taught, from the consumer's own misstep rather than a defect: **the load base
belongs to the individual image and cannot be carried between them.** A second kernel of the same product
imported at the first one's base came out nearly empty; measured against its own pointer census it loads
at another base, where its self-pointers cluster, and there it analyzed as fully as the first did.
The failure mode is the dangerous one — the import *succeeds* and quietly analyzes to
almost nothing — so the parameter's description now says the base is per-image, says how to establish it,
and deliberately carries no example address that could be copied to the wrong binary.

## D21 — the import-callers gap was a naming failure, and the fix is names plus one field

**Accepted.** Reported as a functional gap: "from an import there is no path to its call sites", with a
careful diagnosis across several APIs showing `xrefs` on an import returning nothing every time. Measured
before building anything, on a PE with real imports:

```text
xrefs to xref_address  EXTERNAL:0000000a  -> 3 references
xrefs to iat_slot      0026bdf0           -> 0
```

The path existed and worked. What failed is that the two addresses were called `external_address` and
`resolved_address` — so the one that reads as an internal artifact was the load-bearing one, and the one
that reads as "the real address" returns nothing, forever, for every import. D2 recorded which to use;
nothing in the tool surface did. An expert reader fed the plausible one, got a consistent empty answer
across several APIs, and correctly concluded the operation was unsupported.

That is the naming rule in this repo's own CLAUDE.md failing exactly as it warns: a value has to read
correctly to someone with no author present. The fields are `xref_address` and `iat_slot` now — named for
what they are for and what they are — and `imports`, `xrefs` and `anchors` each say which is which.

The second half was real. `anchors` already answered "who calls this API", but returned bare call-site
addresses, so a reader still had to resolve each to its function — and could not tell a genuine call site
from the import's own table entry. Rows now carry `containing_function` (null for a reference outside any
function, which is what the IAT slot is) and `reference_type`. On the measured binary that turns three
opaque addresses into: one table entry, and two named callers.

Not built, of the four options offered: making `imports` return call sites per import. `imports` is the
cheap listing — a PE has hundreds — and adding a reference query per row would make the common case pay
for the rare one. `anchors` is that query, by name, and now names the caller. Nor a `reanalyze`: the
suspicion that PE import analyzers had been skipped is ruled out by the measurement above — the
references are there.

## D22 — a mutation reports what it replaced, and is journalled after it succeeds

**Accepted.** D6 promised that reverting the agent's markup is a deliberate human CLI operation. That
promise never had a mechanism: `MarkupEntry.Old` was documented as "prior value, if the tool captured
one" and all four call sites passed `null`, for the whole life of the feature.

The consumer's first justification — "overwriting a comment destroys the previous text with no record
anywhere" — was wrong, and they caught it themselves: every write journals its *new* value, so a prior
value that was itself agent-written sits one entry earlier. Two arguments survive that correction and
they are the ones recorded here:

1. **Self-contained versus folded.** With `old` present, one entry answers "what was here before".
   Without it, the answer has to be reconstructed by replaying every entry for that address in order
   and trusting the ordering. That is a difference in kind — a record you can query against one you
   have to rebuild.
2. **`set_type` and `bookmark` genuinely lose, on every call.** The displaced value there is
   analyzer-authored, never the agent's, so it appears in no earlier entry: after the write it is gone.

The shape is the consumer's: the prior value comes back **from the mutation's own reply**, not from a
read. A read afterwards finds the new value; a read before opens a window between it and the write.
The bridge already holds the old value at the moment it mutates, so it costs nothing to return it.

On the wire that meant new reply messages rather than a field on the shared `AckReply` — an
always-empty `replaced` on `CloseProgram` is indistinguishable from "there was nothing there", which is
the same conflation the client's nullable collections exist to avoid (B8).

**Journalling moved to after a successful write**, inverting the previous deliberate order, and the
consumer's framing is why: an entry for an edit that never happened *actively lies* — it makes a name
look agent-set when it was not, and a revert built on it would restore something that never existed —
whereas a missing entry merely omits. Given the two failure modes, prefer the one that under-claims.
`run_script` is the deliberate exception and still journals *before*: there the record is forensic and
the code is arbitrary, so a failed run is exactly what must be kept.

The residual window — the write lands, the process dies before the append — is accepted rather than
closed. Closing it properly means appending inside the same server-side lock as the mutation, which
means moving the journal into the Java engine: precisely what D6 keeps it out of.

## D23 — a rename is screened by Ghidra's own rules, and a placeholder name is not a name

**Accepted.** Ghidra accepts `FUN_00001000` as a user-applied symbol name. The symbol then reads as
named while carrying nothing the placeholder did not, and every downstream "has this been named yet"
test — `anchors`, the fingerprint, a human skimming `list_symbols` — starts answering yes. That is
worse than a refusal, because it is silent.

The screen is server-side, before the transaction opens, and both rules come from Ghidra:
`SymbolUtilities.containsInvalidChars` and `isReservedDynamicLabelName`. A local list of bad prefixes
was the obvious alternative and was rejected: it would drift from the generator that produces them,
and the drift would show up as a name that passed the screen and still said nothing.

A collision keeps Ghidra's own `DuplicateNameException` and rewrites only the message — the engine
already refuses it correctly, and the value we add is telling the caller which name is taken.

## D24 — the import reports what it did, because a function count alone does not say

**Accepted.** `open_program` returned a `program_id` and nothing about the import. For a headerless
image that is the one thing worth knowing: a wrong base imports and analyzes **successfully**, into
almost no code, and the caller who sees a small number has no way to tell that from a small program.

The reply now carries `functions` always, and an `import` object only when this call actually did the
import: `analyzed`, `functions_before_analysis`, `functions_after_analysis`. The pair separates the
one function the placement itself creates at the entry point from whatever the analyzer went on to
find — which is exactly the "is this base right" signal.

`import` is absent rather than false on a cached reopen. A reopen runs no analyzer, so reporting
`analyzed: false` there would read as "never analyzed" about a program analyzed weeks ago — the same
conflation of "no" with "nothing to say" that B8 and D22 exist to avoid. On the wire the invariant is
the other half: `functions_before_analysis` equals `function_count` when no analyzer ran, never 0,
because 0 is a real answer meaning "analysis found nothing".

## D25 — Ghidra has an AI source type, and stamping USER_DEFINED is arguably laundering

**Proposed.** The item this came from was phrased "`USER_DEFINED` is a protection flag, not a
provenance claim — document and leave". Half of that is right and the conclusion does not follow,
because 12.0 added a fifth `SourceType` and I had not looked.

Measured against the 12.1.2 source tree and confirmed with `javap` on the shipped
`SoftwareModeling.jar`:

```text
DEFAULT      1
ANALYSIS     2    "content produced by an analyzer"
AI           2    "content produced through AI assistance"
IMPORTED     3
USER_DEFINED 4
```

`AI` is Ghidra's own word for exactly what this tool produces, and the Symbol Table filters on it
(`NewSymbolFilter`: `symbol.getSource() == SourceType.AI`) — a human opens the project, filters to
AI, and reviews what the model contributed. That is the workflow the consumer asked for, and it
already exists.

What it costs: `AI` sits at ANALYSIS priority, below the `>= IMPORTED` line Ghidra's own code calls
"trusted" (`ApplyFidEntriesCommand.hasUserOrImportedSymbols`, javadoc's word). Measured consequences —
the FunctionID analyzer renames AI-sourced functions on re-analysis; Clear Flow and Repair clears
them; the demangler and `DecompilerParameterIdCmd` replace signatures at `<= ANALYSIS`. Our own tools
never re-analyze after markup exists, so the exposure is a human re-analyzing in the GUI — which is
the same human the filter exists for.

Against keeping `USER_DEFINED`: it is the same laundering D23 refuses. D23 rejects `FUN_00001000`
because it makes a symbol *look* named while saying nothing; stamping a model's guess `USER_DEFINED`
makes it look human-vetted while saying nothing about who vetted it. Consistency points one way.

Two measurements decide how expensive the switch would be, and both were checked in the source:

- Promotion is one call. `Symbol.setSource(SourceType)` is public API, so "I reviewed this name, it
  is mine now" is a single operation and could be a verb rather than a chore.
- Renaming a symbol to its own name does **not** promote it: `SymbolDB.doSetNameAndNamespace` returns
  early when neither name nor namespace changed, before it touches the source bits. So promotion has
  to be `setSource`; a caller who assumes "just rename it to itself" silently gets nothing.

What does **not** change either way: `SourceType` labels symbols only. Comments carry no source,
bookmarks carry none, an applied type carries a `SourceArchive` and not a source type. So the journal
(D6, D22) stays the general provenance record regardless; `AI` would cover one of the four mutators.

Left **Proposed** deliberately. It changes what this tool writes into other people's project
databases, and which side of the trade is right depends on whether the consumer's humans review in
the GUI or work from `markup_history`. That is theirs to answer, not mine to assume — and the
laundering argument is strong enough that "document and leave" is no longer an honest resting place.

## D26 — a tool that writes resolves its target; it does not guess

**Accepted.** `rename` took "an address or the current name" and decided between them on a `0x`
prefix. **No tool in this server emits one**: `list_functions` returns `abcd1000`, a space-qualified
entry returns `ram:00401000`. Both fell to the name lookup and came back "no symbol named 140001000",
so the obvious sequence — read an address from one tool, pass it to this one — could not work at all.
It went unnoticed because an agent that has a name in hand uses the name, which does work.

The syntactic guess is not fixable by picking a better prefix rule, because the ambiguity is real:
`abcd1000` is a legal symbol name, and `dead`, `beef`, `cafe` are names analysts actually apply —
`decompile` learned this first and resolves name-then-address for the same reason. What is different
here is that this tool **writes**. A wrong guess in `decompile` costs a turn; a wrong guess in
`rename` mutates the wrong symbol and the mistake is discovered later, if at all.

So the target is resolved rather than guessed: look the value up as a name and as an address, both
read-only, and act only when the answer is unambiguous. Two readings hitting **different** symbols is
refused with the way to disambiguate. Two readings hitting the **same** symbol is not a collision —
a symbol named after its own address is odd, not ambiguous — and proceeds. Cost is two read-only
round trips on loopback, which is the right price for a destructive verb.

The rename is then always issued **by address**, so the journal records where the edit landed instead
of whichever spelling reached the tool. A history keyed on a name cannot be replayed against the
program, and D6's promise is that it can.

## D27 — D25 rejected: in a single-analyst project `SourceType` partitions nothing

**Accepted (and D25 is Rejected).** The consumer answered the question D25 could not: their humans do
not open the Ghidra GUI at all — measured, not just asserted. `%APPDATA%\ghidra\...\preferences` holds
only project paths, no window geometry or plugin state; `tools/` has the four default templates,
never modified; `RecentProjects` is mostly our own test fixtures.

Their argument is better than the one I made, and it is not "there is no reviewer":

**Where the agent is the only analyst, the flag is a constant column.** Switch to `AI` and every
symbol becomes `AI`; nothing is ever `USER_DEFINED`, because no human writes here. It would look like
provenance and answer no question — which is the defect it was meant to fix, one level up. It carries
information only when two kinds of author share a program.

That disposes of the laundering objection without waving it away. Laundering needs someone misled. In
a GUI that is a human reading a name as vetted; here the only reader is a later agent session, and for
that reader one bit is strictly dominated by `markup_history`, which carries the comment bodies — the
reasoning, not just the fact of authorship. (`list_symbols` already returns `source` per row, so an
agent can read the flag today without a GUI; that makes `AI` visible-and-constant rather than
invisible-and-constant, which changes nothing.)

**A premise of mine was wrong and is corrected here.** D25 said "our tools never re-analyze after
markup exists, so the exposure is a human re-analyzing in the GUI". Not true of their loop:
`analyzeAll(currentProgram)` through `run_script` is routine — four runs in their journal on
2026-07-30 — and the ROM phase is exactly rebase, analyze, name, analyze again as the base is
corrected. Verified in the journal rather than taken on report. So dropping below the `>= IMPORTED`
line would put the FunctionID analyzer and `DecompilerParameterIdCmd` on top of the work that is most
expensive to redo, in the phase they are entering.

`USER_DEFINED` stays. **The answer flips if a second, human analyst ever works in these projects** —
then the flag partitions something real, and the protection argument has to be re-weighed against it.

## D28 — the open says what the program already carries; remembering to ask is not a plan

**Accepted.** The consumer noticed they had never read `markup_history` and resolved to make reading
it a habit before resuming a program. D13 says the opposite: a discipline the caller has to remember
belongs in the return shape. A reopened program shows the names an earlier session chose but nothing
about their having been chosen, nor why — and the open is the only moment that can raise it.

`open_program` now carries `prior_markup` — the entry count, the last timestamp, and where to read the
rest. Null (which the transport drops) when there is none: a first open has nothing to say, and an
`entries: 0` on every open teaches a reader to skip the field on the one open where it matters.

It costs one journal read per open, against an open that already pays for an import or a project
reopen. Not free, plainly worth it.

## D29 — a published copy carries its own Java server, because half a copy is not a copy

**Accepted.** The consumer's host ran a versioned dll from outside the repo and passed `--argfile` into
the dev tree, whose classpath names `server/build`. So the version held for the C# half only: a Java
rebuild changed the server under every open session, which is the skew the `Ping` handshake exists to make
loud, arriving with nothing to check it. The client from one commit talks to the server from another for
as long as the session stays open, and the first symptom is whatever that proto difference breaks.

`dotnet publish` of the MCP project now also lays the server beside the dll, through the Gradle task
`publishServerBeside`, with an argfile naming those copies and the Ghidra install. Measured on 2026-10-31
with `server/build` renamed away: the launch the consumer has today dies with `ClassNotFoundException`, and
the copy imports and analyzes a real PE, decompiles from it, and its JVM's class-load log shows 1,563
classes from the copy, 4,503 from Ghidra and none from the dev tree or Gradle's cache.

Decisions inside it:

- **Both locators stand, and beside-the-dll is the better one.** That folder was already on the
  resolution chain (for the server package), so a copy needs no flag naming its server. The argfile exists
  for a launch that wants the classpath stated. It is the frozen one: it breaks when the folder moves or its
  path is not ASCII, and it keeps the Ghidra it was published against. All three are measured, and listed in
  the maintainer guide.
- **Gradle writes the argfile.** It already holds the filter that picks Ghidra's jars, which exists in three
  other places as it is.
- **`dotnet pack` has to stay out of it, and that took a measurement.** Packing a tool runs the `Publish`
  target and then packs all of `PublishDir`. The first version hooked `Publish` with a comment saying the
  tool package does not carry a server; `dotnet pack` then ran Gradle and failed on `NU5111`, with the server
  on its way into the package. Under `dotnet pack` the hook now does nothing, and it deletes a server an
  earlier publish left in the default folder, which would otherwise ship. `_IsPacking` is set by the CLI only,
  so `msbuild -t:Pack` is not covered; the release process is `dotnet pack`, and a test pins that path.

The test asks the JVM, through its class-load log, rather than renaming `server/build` under a running
suite. A killed run would leave the folder gone, and every integration test skipping silently, which is the
worse failure of the two. The rename was done by hand for the measurement above.

Not built: a check at start that the server matches the client. This removes the way the two come apart in
normal use, and reporting which server is in use belongs with the startup identity work.

## D30 — D29's better locator yields to the environment, so a copy names its own server

**Accepted (supersedes D29's "beside-the-dll is the better one").** D29 called the folder beside the dll the
better locator because a copy then needs no flag, and did not weigh that the resolution chain reads
`GHIDRASHARP_SERVER_DIR` first. That order is deliberate and pinned: it is what the variable is for. So a copy
started with `--ghidra` alone, on a host whose environment sets the variable, runs the server the variable names
and says nothing about it. That is the skew D29 exists to prevent, arriving through the locator it recommended.
Measured on 2026-10-31 with the variable pointing at a second server in the child's environment: the JVM's
class-load log shows the main class coming from that second server.

`--server-dir <copy>/ghidrasharp-server --ghidra <install>` is now what the docs give a host. It sits at the
top of the chain, so the variable cannot move it, and it builds its classpath at launch, so it keeps neither
the argfile's frozen Ghidra nor its trouble with a non-ASCII folder (run from a folder with a space and Cyrillic
letters, on a host whose ANSI code page holds them). Moving the folder means an edit to the host config, which
already names the dll by absolute path.

The chain stays. Reordering it for one caller would make the variable mean different things to the client and
to the MCP server, and one flag rules the failure out. The folder beside the dll remains the no-flag default,
with this one exception written where a host author reads it.

## D31 — a cap never costs data, and a reply says what it did not see

**Accepted.** An agent's context may set a page size. It may not lose data. So every cap either has a
continuation or names what it left out and how to fetch it. "One call can't dump the program" and "this is what
lands in the context window" are reasons for a page size, and neither is a reason to drop a row.

The caps as of 2026-11-01:

| Cap                                                      | Tool                           | Against the rule                            |
| -------------------------------------------------------- | ------------------------------ | ------------------------------------------- |
| `Paginate.MaxLimit` 1000, `Truncate.SoftCapChars` 40,000 | lists, `decompile`, `function` | keeps it: the reply carries the next offset |
| `MaxDepth` 50                                            | `call_graph`                   | keeps it: clamped and echoed                |
| 16,384 bytes                                             | `read_string`, `read_bytes`    | keeps it                                    |
| `NodeCap` 500                                            | `call_graph`                   | breaks it: no continuation                  |
| `AnchorTargetCap` 200, `AnchorRowCap` 1000               | `anchors`                      | breaks it                                   |
| 1000 strings                                             | `find_strings`                 | breaks it: `truncated` and no offset        |
| `DEFAULT_INSTRUCTIONS` 64                                | `listing` outside a function   | breaks it, silently                         |

- 16,384 bytes: a read further on recovers the rest.
- `AnchorTargetCap` 200, `AnchorRowCap` 1000: says to narrow the fragments, not what was left out.

The four that break it change with their tools' replies, each of which also has a shape to fix. The sizes
themselves are estimates. Nobody has measured the ceiling of the consumer's host, and the comment that called
`SoftCapChars` instrumented was false; nothing instruments it. That number waits for a measurement big enough to
reach the ceiling.

How a reply says it, three rules, and no shared coverage block. A block on every reply would be skipped for the
reason D28 gives against `entries: 0`.

1. **A reply that stopped early says why, in `stopped_by`.** `read_string` is the first: `scan_limit` or
   `end_of_memory`, and the notice says how to read on, which differs at the ceiling, where asking for more
   cannot help.
2. **A scope caveat appears only on an empty reply**, where it prevents the wrong conclusion. An empty
   `list_functions` points at `imports`, and an empty `callers` says what it did not count. On a reply with rows
   the same text is noise.
3. **`examined` never means rows on a page.** It reads as how much was searched, so a reader takes 100 rows
   examined out of 5,000 for a search that stopped.

The same reasoning covers a value nobody observed, which D24 stated for one field: 0 and empty are real answers,
so they cannot also stand for "could not tell". `function` with `detail: "full"` drops `decompilation` and carries
`decompile_error` when the decompiler fails, where it used to return empty text. `survey_program` drops
`text_bytes` and `data_bytes` for a program with no block of that name, where it used to say 0. Only spots like
these change, because a map of facets with an availability per facet would be a large shape for three fields.

`function` also stopped decompiling by name after resolving by address. D26 fixed this for writes; reads kept it,
and it is not a corner. Ghidra's own `decompile.exe` has 16 names shared by 44 of its 6,395 functions, measured on
2026-11-01 with Ghidra 12.2 by grouping `ListFunctionsAsync` by name, and the engine answers a name with the first
function it meets.

## D32 — an unknown option value is refused, and the schema names the known ones

**Accepted.** D7 calls `xrefs` an enum, and no advertised schema carried the word. Three options refused a bad
value in prose. `function.detail` took anything but `full` to mean summary, so `detail: "fulll"` looked like a
success and answered a question nobody asked. `commentType` went through `Enum.TryParse`, which also takes `1`
and `Eol,Pre` and lands both on real members, so a comment could go into a slot nobody named.

All five refuse now, and `[AllowedValues]` on each puts `enum` in `tools/list`. That is checked by reading
`tools/list` from a real server process, because an attribute the SDK ignored would still compile. Each `limit`
states its ceiling in the same place. Matching at run time stays case-insensitive; `enum` advertises the one
spelling.

## D33 — `functions` means functions with a body, and imports are counted apart

**Accepted.** Three replies gave a number for one question and two different answers. `list_functions` and
`survey_program` iterate `getFunctions(true)`, which walks the program's memory. `open_program` reported
`getFunctionCount()`, which counts every function record, and analysis makes a record for each imported function,
in the EXTERNAL space. On Ghidra's own `decompile.exe`, with Ghidra 12.2 on 2026-11-01: `functions` 6,477,
`total` 6,395, and the 82 between them are exactly the imports with `is_function` set.

The list's meaning wins, because it is the one a caller can act on: every row has code, and `imports` already
lists the rest. So the engine counts with the iterator the list uses, at all four places it reports a count. That
changes `ProgramInfo` for a library caller too, and leaves the wire format alone. Imported functions get their own
name, `external_functions` and `external_function_count`, taken from the imports flagged as functions. A test holds
the two together against Ghidra's record count, so nothing can fall between them.

Loading a PE without analysis gives no external functions at all; its imports have `is_function` false until
analysis runs. So `functions_before_analysis` was never inflated on a PE, and the difference appears only in the
counts after analysis.

`open_program` now asks the program rather than quoting the session. Opening a known program hands back the session
it has, so the count it returned was the one from the first open, and scripted analysis is routine for this
consumer: after one, the open and the list disagreed for the rest of the process. It costs one `ListFunctions` and
one `ListImports` per open. `list_functions` took 189 ms on those 6,395 functions, beside an open that takes seconds.

## D34 — `code_hash` compares instruction text; D17's "the same code" claimed more

**Accepted (supersedes D17's "equal means the same code").** D17 separated "the same code" from "the same function",
and that separation stands. The claim it kept was still too strong, and the tool's description added another: that
addresses and auto-generated names are masked. Read in Ghidra's source and measured on 2026-11-01 with Ghidra 12.2:

- **Names never reach the hash.** It runs over `Instruction.toString()`, which prints each operand with
  `getDefaultOperandRepresentation`, as numbers. Across 116,365 instructions of 1,500 functions in `decompile.exe`
  the auto-name pattern matched nothing, so it is gone. No hash changes, and the prefix stays `v1:`.
- **Only a bracketed absolute address is masked**, 4,299 of those instructions. `CALL 0x140071430` and
  `JBE 0x140001081` print their targets bare, and those stay in the text. So the same code at another address hashes
  differently as soon as it branches or calls. On SH-2, which prints no brackets, nothing is masked at all:
  `bsr 0x00001020`, and a literal load as `mov.l @(0x1028,pc),r1`. Tests pin both by importing one image at two bases.
- **The mask erases what it covers.** `MOV EAX,[0x00404000]` and `MOV EAX,[0x00404444]` hash equal, so two accessors
  of different globals look like one function.

So equal means the same instruction text after that mask, and unequal still means nothing. `masked_operands` puts the
difference in the reply: at 0, the text was compared literally. On SH-2 that makes equal stronger and unequal much
more common, because even a leaf that loads a literal changes when it moves.

Masking bare targets too was rejected. In text a bare `0x140071430` cannot be told from a constant, and the constants
are what D17 keeps. Doing it from operand types would be a new algorithm and a `v2:`, which nothing asks for yet: the
advice to compare `instruction_count`, `callee_count` and `named_callees` across releases already holds.

## D35 — imports are read below their namespaces

**Accepted (corrects D33's "nothing can fall between them").** `listImports` asked `getExternalLocations(library)`,
which Ghidra answers with the symbols directly under that library. Demangling moves a C++ import into namespaces
under it, so those rows were missing from `imports`, and `external_functions`, counted from that list, ran short.
D33's 82 on `decompile.exe` held because a PE's imports stay flat; its test added one flat import, so it could not
see this.

Ghidra's own Linux `decompile` is the ordinary case: 124 external functions, 42 of them direct children of a library.
Measured on 2026-11-01 with Ghidra 12.2, by `analyzeHeadless` with a post-script walking `getExternalLocations` per
library against `SymbolTable.getExternalSymbols()`.

The walk now goes down through namespaces and classes, which leaves flat imports in the order they had. `name` carries
the namespaces below the library, `std::ostream::put`, because the last word alone is shared as soon as two namespaces
use it. Every row that gets a namespace is new, so no name a caller recorded changes.

## D36 — `functions` means the functions this program defines; an import's placeholder is not one

**Accepted (supersedes D33's "functions with a body" and "every row has code").** D33 was measured on a PE. An ELF
loader also makes a placeholder for each import: a one-byte thunk in its `EXTERNAL` block, which holds no bytes.
`getFunctions(true)` walks those, so on an ELF the count ran high by the number of imports, the error D33 had just
removed from a PE, and `function_fingerprint` hashed the empty text of one with `callee_count` 0.

Ghidra's own Linux `decompile`, with Ghidra 12.2 on 2026-11-01, by `analyzeHeadless` with a post-script over
`getFunctions(true)` that reads `isThunk`, `getThunkedFunction(true).isExternal()` and the entry's block:

|                                 | Function records | Placeholders | Imported | PLT stubs |
| ------------------------------- | ---------------- | ------------ | -------- | --------- |
| after analysis                  | 9,628            | 124          | 124      | 120       |
| before analysis (`-noanalysis`) | 7,463            | 121          | 121      | 0         |

The rows are left out, rather than kept with narrower wording. Kept, a caller would have to remember that `functions`
holds each import once more on an ELF and not on a PE, and D13 says what a caller would have to remember belongs in the
reply. Nothing is lost: each is a second record of something `imports` lists, and `function` still answers at its
address and by its name, because a lookup is asked about one function and not about what the program has.

The test is narrow on purpose, all three of a thunk, of an imported function, in a block holding no bytes:

- **Not "no instructions".** Before analysis no row has any: all 7,342 on that binary.
- **Not "in a block holding no bytes".** Someone can define a function at an address the image does not cover, a routine
  whose bytes they do not have, and that is theirs to see.
- **Not "a thunk of an import".** A PLT stub has code, and is what the program's calls reach.

So the meaning is the one the word gives: the functions this program defines. "Every row has code" stays unclaimed,
since a defined function can have nothing disassembled in its body, and `function_fingerprint` refuses that rather than
hash nothing. Ghidra's record count is the three together, `functions` + `external_functions` + placeholders, and a test
holds that on the real binary against a count taken by script. No reply reports the placeholders.

The list, the counts and the sweep share one iterator. Formats other than ELF were not measured; the test describes a
shape, not a format.

## D37 — `code_hash` covers the whole body, and that is `v2:`

**Accepted (supersedes D34's "the prefix stays `v1:`").** With no count, the engine read a function's instructions from
the address up to the body's end. Asked at the entry, that leaves out any part of the body below the entry, so
`code_hash` and `instruction_count` left it out too, and `listing` left it out while saying it read the whole function.
Two raw images one byte apart in such a chunk hashed equal while their decompilations differed.

This is not a corner. On Ghidra's own Linux `decompile`, 310 of 9,504 functions have a body starting below their entry;
on `decompile.exe`, 0 of 6,395. Measured on 2026-11-01 with Ghidra 12.2, by `analyzeHeadless` with a post-script
comparing `getBody().getMinAddress()` to `getEntryPoint()`. Which is why D34's advice to compare `instruction_count` was
quietly wrong on a build that splits hot from cold.

With no count the read now covers the whole containing function in address order, whichever address names it, which is
what its documentation always said and what `bench/pyghidra_extract.py` already read. So a row can come before the
address asked for. Every row carries its address, and a `count` still means reading from the address on.

The prefix moves, because the const's own rule says to when the hashed text changes, and the prefix exists for this: a
split function's recorded `v1:` differs from today's value, and without the bump that reads as a code change. The cost is
small and stated in the changelog: every other function keeps its hex, so a recorded `v1:` can still be compared by hex,
and D34's rule that unequal means nothing already covers a mismatch.

## D38 — an option under an unknown name is refused too

**Accepted (extends D32 from values to names).** D32 fixed a bad value. The same failure survived one level up: the SDK
binds an argument by its exact name and drops the rest, so a misspelled option looked like a success and answered a
question nobody asked, or wrote to a slot nobody named. Through a real server on 2026-11-01, `function` with `details`
or `Detail` returned the summary, `comment` with `comment_type: "Pre"` wrote the EOL slot, and `xrefs` with `dir: "from"`
returned the `to` rows. An agent spells these from memory, so this is the likely mistake and not the rare one.

One call-tool filter holds every tool to the `properties` of its advertised schema, exactly, and the refusal lists the
names the tool has, which is what corrects the next call. Matching stays exact rather than case-insensitive, unlike D32's
values, because the binding it stands in front of is exact: `Detail` accepted here would still bind nothing.

`tools/list` says the same, with `additionalProperties: false` on each schema, written by a list filter because no
`WithTools` overload takes schema options. It is checked by reading `tools/list` from a real server process, for D32's
reason.

## D39 — an import's references include those that reach it through a stub

**Accepted (makes D2's claim true on an ELF; D21 measured a PE).** D2 says `GetReferencesTo` takes an import's external
address to its call sites, and the proto, `Model.cs`, the README and `imports` repeat it. On an ELF nothing refers to that
address. A call reaches a PLT stub, the stub jumps through the loader's placeholder, and each is a thunk of the next, so
`xrefs` on `xref_address` returned nothing for every import.

The stub's symbol has the import's short name, which hid this from `anchors` for a flat import. D35 took that cover away:
a namespaced import is now listed as `std::__throw_bad_alloc`, a name only its own row carries, so `anchors` matched the
import and returned no rows, which reads as nothing calling it.

With Ghidra 12.2 on 2026-11-01, through a real server, feeding each `name` from `imports` to `anchors` and each
`xref_address` to `xrefs`:

|                           | `xrefs` has rows | `anchors` has rows |
| ------------------------- | ---------------- | ------------------ |
| Linux `decompile`, before | 0 of 124         | 42 of 124          |
| Linux `decompile`, after  | 124 of 124       | 124 of 124         |
| `decompile.exe`, after    | 82 of 82         | 82 of 82           |

So the engine asks an imported function for `getFunctionThunkAddresses(true)` and adds the references to each. The wire
format stays, and what D2 and those documents say becomes true. Each row keeps the address the reference names, the stub,
in `to`. `anchors` and the batch's `.anchors.tsv` now take their address from there, so a flat import's rows read as they
did. On `decompile.exe` 8 of the 82 have a thunk and gain its references.

Not by the last word of the name: `Foo::baz` and `Foo::Bar::baz` both have a stub named `baz`, and going by that word gives
each the other's callers.

The cost is that a caller walking symbols finds a reference twice, under the import and under its stub's symbol. `anchors`
and `BatchExtractor` give each reference once, and the changelog tells a library caller to do the same.

## D40 — one journal format: what happened to the project, not only what was typed

**Accepted (supersedes D6's "one line per mutation, plus the full text of every run_script", its
"content-addressed root" and its "so a hijacked agent cannot rewrite history"; D22 on what `old: null` means on
a line written before this; D28's count).** Format 1 recorded edits and nothing about the project they landed in,
and the consumer's journal shows what that costs. Measured on 2026-10-31, 53 lines in 17 files: 14 renames, 13
comments, 26 script runs, no save, no import, no non-null `old`.

- Its one reader for a real purpose wanted where an earlier session had placed an image. `json.loads` refused the
  byte order mark, and past that no line held a placement.
- The 13 comments cannot be placed again, because the slot was parsed and dropped. A bookmark's category is part
  of the key the engine finds it by, and went the same way. `set_type` kept the name as spelled and could not
  report an instruction it cleared.
- Seven script runs came after the last write to the project's database, and the log could not say so.
  `prior_markup` told a fresh re-import "this program was marked up before" and promised "the value it replaced",
  which no line held.
- Addresses came in two spellings, because comment and bookmark echoed the caller. Scripts were 77% of the bytes,
  and the default encoder's `\uXXXX` hid a mutator from a search.

Every new line opens with `v`, `ts`, `kind`, `actor`; which fields each kind adds is in
[`architecture.md`](architecture.md). A null means nothing there, or not known yet. Decisions inside it:

- **Format 1 is never rewritten.** A reader takes `kind ?? tool`, and a line with no `v` is format 1, where
  `old: null` means not captured. `markup_history` says so on the row (`old_captured: false`) rather than leaving
  it to be remembered, and tolerates the old byte order mark and fields. A file under the old `<aa>/` folder is
  still read, before the flat one, and never written: not finding it would read as a program nobody marked up.
- **Flat, with no engine key.** The fan-out held 17 files in 17 folders. A consumer keeping logs from more than
  one tool gives each its own `--journal-dir`, so the path already says which, and this writer has no business
  knowing what else exists.
- **An import starts a new project, a save vouches for what is above it.** Edits after the last save are unsaved
  or lost whatever ended the session, so no separate line for a dirty crash or a forced close is needed. Format 1
  edits stay save-unknown: a save now says nothing about a session that ended then. An import written by an actor
  other than the agent records an old fact in an existing log and starts nothing.
- **`prior_markup` reports edits, and what became of them.** `edits` replaces `entries`, which counted lines.
  Script runs count apart, because what a script changed is not recorded, and a journal of only scripts still
  answers: one may have rebased the program. `freshly_imported` comes from the log rather than from this call, so
  a project imported and left untouched cannot claim old markup a week later either. The null rule of D28 stays.
- **The import line is written once per import.** Later opens return the same session and concurrent ones collapse
  onto it, so the session hands the outcome to one caller. The `import` object on the reply had the same defect:
  D24 says it means this call did the import, and a second open in one process repeated it.
- **Script sources sit out of line, under the hash of what the agent wrote.** The wrapping carries a class name
  unique to the run, so hashing that would never match twice. A script from a file now has its bytes kept as well,
  which format 1 lost when the file went away, and `scriptPath` says where it came from, which the hash cannot. The
  source and the attempt are written before the run, as D22 keeps them for forensics, and `script_result` after, so
  a missing second line means an unknown outcome. A client with no way to the files asks `markup_history` with
  `includeScriptSource`. A line's `source` is checked against the stored shape before it is read, because the
  value comes from a file on disk and the text goes to the agent.
- **A line takes no cancellation.** It records what already happened, and a caller going away must not cost that.
- **One address normalizer.** Lowercase, no `0x`, no leading zeros, and the space kept with its case, because
  Ghidra looks a space up by its exact name. It merges the copies in `SessionManager` and `GraphTools`, neither of
  which trimmed the digits after a space. `ram:401000` and `401000` stay different: only the program knows its
  default space.

D6's claim about hijacking goes. It said the agent cannot rewrite history because reverting is a human CLI
operation. No such CLI exists, and an agent with a shell or `run_script` can edit the file. What is true is smaller:
no tool writes here except by doing what it records. A consumer who wants more keeps the directory under version
control. `using.md` already said "a human operation on the file".

The bridge carries three new fields, measured through real Ghidra: `compiler_spec` on an open, which the `.import`
marker never held, and `resolved` and `displaced` on `ApplyDataType`. `displaced` walks everything the clear takes,
from the unit straddling the start through the type's length, because an `int` starting on undefined bytes can run
over an instruction. `replaced` stopped naming `undefined` for undefined bytes: `Listing.getDataAt` answers for
those too, and the record's own doc already said null. The engine version comes from `Ping`.

Not built: `changed` on `script_result`, which stays null until a server-side signal is measured; the kind of a
rename's target; replay, whose reader of these lines is its own decision; reading the placement back from an import
line when a store is gone.

## D41 — a save speaks for its own JVM, an edit outlasts its caller, and a script's caller leaving is only that

**Accepted (supersedes in D40: "a save vouches for what is above it" and that no separate line is needed for a
dirty crash or a forced close; "a line takes no cancellation", which held for the append and not for the edit;
where the import line is written; `cancelled`, and "how the run ended", on `script_result`).** An attack on D40 on
2026-11-01, through the real server, found each of these. The tests in `JournalIntegrationTests` and
`MarkupJournalTests` reproduce them.

- **A save vouches only for edits since a JVM took the project from disk.** Comment, `close_program` with force,
  reopen, `save_program` with nothing to do, reopen: `prior_markup` reported nothing lost while a script read the
  comment back as null. The same after a killed JVM and a killed server. D40 applied this reasoning to format 1 ("a
  save now says nothing about a session that ended then") and not to its own lines. Each writable JVM now writes
  `writable_open` before any caller can reach it, on a first open or a resume. An edit above one with no save in
  between is gone for certain, so `prior_markup` counts it apart as `lost`, and `unsaved` is left with edits a running
  JVM may still hold. A read-only JVM writes no line, because it cannot save.
- **The import line goes before the marker that makes the project count.** The tool wrote it after the whole open,
  so a cancel once the project had landed left one with no line. Later opens are cached and write nothing, which
  defeated `freshly_imported` and `before_last_import`. A kill between the line and the marker leaves a spare line
  beside the re-import `Heal` then forces, and that still reads correctly: everything above the second line is
  out of the project. `SessionManager` writes both of these lines, so it takes the journal.
- **The RPC that writes is not given the caller's token.** It took the token, so a cancel while an edit waited on
  the engine lock skipped the line and the dirty flag, and the JVM did the edit anyway, leaving an evictable session
  holding edits nothing knew about. The tool now waits for the edit and writes the line. Canceling can still stop
  what has not been sent. The cost is a call that outlives its cancel for as long as the engine is busy.
- **`caller_left` replaces `cancelled`.** The line was on disk while the script ran on and its effects landed. Nothing
  stops a script, so the line can say only that the caller stopped waiting. Stopping one is its own decision.
- **A read takes the journal's lock and shares the file.** It took no lock and shared only reads, which refuses an
  appender: on a journal of 3000 lines, 233 of 240 edits sent beside reads came back as `IOException` with their
  text in the program and no line. The lock keeps half of this process's own line out of a read. Sharing keeps a read
  from refusing anybody. An append also waits out a moment's refusal from another server on the directory or a tool
  reading the file, which is why the "serialized within the process" note is gone.

`old` on a `set_type` line changes with `replaced` on the bridge, and a type that cannot be placed no longer reaches
the clear: [B20](../bridge/decisions.md).

## D42 — one write at a time reaches the engine, and keeps its turn until its line is down

**Accepted (supersedes in D41: "the tool now waits for the edit", "canceling can still stop what has not been sent",
and "the cost is a call that outlives its cancel for as long as the engine is busy"; in D12, that a leased session
cannot be disposed, for a forced close over writes).** An attack on D41 through the real server found two defects
with one cure, and `ClientDepartureTests` and `JournalIntegrationTests` reproduce them.

- **D41 wedged the server.** With the caller's token gone from the RPC, a canceled edit sent behind a script that
  never ends held its lease for good. `close_program` with force, the way out of a runaway script, answered "busy, retry
  once it finishes". After the client left, the process stayed, and its JVM kept the project lock from the next server.
- **A save line could vouch for edits it did not reach.** A line landed in reply order. If a save reached the engine
  first and edits landed just after it, their lines could land above it, so `prior_markup` reported nothing unsaved for
  edits that were not in the project, and the save's clean flag could be set last, over changes the engine held.

The two share a cause: writes queued where nothing here could see or stop them, inside the engine. So the queue moves
out of it, to a per-session turn in this server. A write, a save or a script takes the turn before it is sent, and
keeps it across the RPC and its line. Line order is then engine order, because only one is ever on its way, and a
cancel while waiting for the turn means the write was never sent, did not happen, and has no line. Decisions inside it:

- **A script keeps the turn until it really ends, not until its caller leaves.** Nothing stops a script, and a write
  sent behind one would wait where no cancel reaches, which is the wedge again. So the RPC stays open without its caller,
  which also keeps its scratch folder until the script is done with it. A script waiting for the turn has reached nothing
  and leaves no line, and one that got it writes `run_script` first as before.
- **Once sent, an edit still outlives its caller.** D41's reason stands: the engine does it anyway, and the line must
  follow. What it can wait behind now is a read, which ends, so its cancel costs only that wait. A read that never ends
  would hold it until a forced close or the client's going, which end it as below.
- **A forced close gives way to nobody but a read and a running script.** A write it ends was waiting on the JVM the close
  is about to kill, so there is nothing to protect. The caller is told, and no line is written for an edit that is gone
  either way. A read ends by itself, and a script with a caller still waiting is that caller's to cancel: the refusal
  says so. This is the one exception to D12, and only because the caller is told rather than left with a false "could not
  reach a server".
- **The host stops when the transport ends.** The SDK waits for running handlers when its client goes, and does not tell
  them, so one call that never ends kept the process, with or without a cancel, and this predates D41. Stopping the host
  is what cancels those calls. Exit takes up to the ten seconds `GhidraServer` gives a busy JVM to release its project.

A line appended under the turn makes the journal's retry part of what holds the queue, so the retry now runs to five
seconds, since what it protects is the only record of an edit that has already landed.

Not built: stopping the script. A kill of one thread in a shared JVM is not on offer, and killing the JVM is what a
forced close is for. Nor ordering reads against writes: a read reports the engine as it stood, and writes no line.

## D43 — a damaged project is moved aside, because a re-import cannot give back what was saved in it

**Accepted (supersedes in D10: that the store discards an entry too damaged to open, and that the `.gpr` and `.rep`
are then deleted together, for a project that holds a program).** D10 was written for what a killed import leaves, and
it applies to any entry that fails the structural check, including one holding months of saved markup with its index
emptied. The journal says what was done, and only the project holds the result of a script. A cache is regenerable only
as far as its contents are, and this one stopped being that when the first save reached it.

So `Heal` moves such a project to `<store-dir>/quarantine/<sha>.<utc>/`, and the re-import goes ahead as before. Decisions
inside it:

- **What tells them apart is a database file.** A blind import of a headerless binary fails every time and leaves
  project folders and 63-byte indexes, measured on 2026-11-01 through real Ghidra. A project holding a program has
  `idata/00/~00000000.db/db.N.gbf`. So an entry with no `.gbf` has nothing to lose and is deleted without a word, or
  every corrected open of a headerless binary would send its caller looking for markup that never existed. A killed
  import can hold a `.gbf` and no markup, and is moved all the same: it costs disk, and being wrong the other way costs
  the work.
- **The report is in the journal and on every open, not in one reply.** A re-import can fail after the move, and the agent
  that hears first may not be the one who decides. `prior_markup` says `quarantined` for as long as the folder is there,
  so removing the folder is how its owner closes it.
- **A live owner's project is left alone.** An empty index is also what a project looks like while another server on the
  store rewrites it, and D10's test for a live owner guarded only the lock files. The entry was deleted under it.
- **A move that fails says so and stops.** Going on would re-import over what is left. Nothing is deleted on that path.

Not built: anything that prunes the folder or reopens from it. Getting markup back out is a human's call with Ghidra.

## D44 — a JVM that dies holding unsaved work says so, once, before anything else is answered

**Accepted (supersedes in D5: "a tool call whose JVM has died transparently reopens", for a session holding unsaved
work).** D5 promised that an agent's labor is not discarded behind its back, and its last sentence did that. The resume
cleared the mark, so `save_program` after a crash saved the reopened program and answered "saved", about edits already
gone. D41 made the journal honest about them, but the journal speaks only on the next open, and a caller holding its id
never opens again. `close_program` refused and sent it to save, which led to the same "saved". `list_programs` showed the
dead JVM as resident with unsaved changes, and the journal's own note tells a reader to trust that field. `HonestLossTests`
reproduces each by killing the real JVM.

- **The next call through the id is refused, once, whatever the tool, and after the resume.** The caller's picture of the
  program is wrong until it knows, and an edit built on that picture should not land unread. The reply says how many edits
  and script runs went, the exit code, the JVM's last output, and where the edits are listed. Nothing else is wrong with the
  program, and the same call repeated runs.
- **An open and a close say it in their reply.** Both run with no lease. A caller recovering by reopening has asked the
  right question, so `open_program` carries `jvm_death` and takes the report. A close has nothing left to protect, so it no
  longer refuses a dead JVM: it closes, and its reply is no longer only `closed`.
- **A session with nothing unsaved still comes back without a word.** Failing a read to report a loss of nothing would
  teach a caller to retry past the report. `jvm_deaths` in `list_programs` counts these too, apart from `resumes`.
- **The session counts what reached this JVM, and a bool became two counters.** The journal's `unsaved` holds the same
  number only until the next `writable_open` lands, and has no script runs in it. The counts are read once, under the gate,
  by whatever first looks at a session with a dead JVM, and that is also where the mark clears: a resume no longer does it.
- **A dead JVM is not resident.** `IsResident` read as "has a server", so a corpse took a slot, and a dirty one could not
  be evicted, so every open was told all slots hold unsaved changes.
- **`jvm_death` in the journal says why.** The `writable_open` after it still says what was lost, and `prior_markup` counts
  that as before. Without the line, why a JVM went would leave with the reply that said so. A read-only JVM writes neither.

Not built: the lost edits on the reply itself. `markup_history` has them, above the `writable_open`.

## D45 — a call a JVM dies under hears how it died and what that cost the program

**Accepted.** The caller got the bridge's advice to download a server, passed through by D16's filter, about a JVM this
process had started. B21 gives the filter the facts. The filter adds what only the session knows, which is what the death
cost this program, and takes the report D44 would otherwise deliver on the next call, because this caller has it. A call with no
program behind it, an import or a resume, gets the bridge's words alone.

Two catchers that read any `GhidraException` as an answer now let a death through. `rename` read one as "no symbol at that
address". An import read one as a binary with no header, and an import is where a JVM runs out of memory: that caller was told
to pass a `languageId`.

Not built: a `--max-heap-mb` flag to name as the remedy for an out-of-memory death. It belongs with the other start-up flags,
and the output already says what happened.

## D46 — a refusal does not name the way to destroy what it protects

**Accepted (supersedes in D19: "the error says how to force a re-import").** A refusal reaches an agent at the moment it is
blocked, and an agent that has just been told the way round takes it: another project's own notes record a model using a
named override within one turn. Two refusals here named one. An unsaved program offered `close_program` with force, which
discards the unsaved work the refusal exists to keep. A placement mismatch gave the path of the store entry to delete, and
since a project can hold saved markup, D43 now treats that entry as something a re-import cannot give back.

Both now say what to do that loses nothing, and the second says whose decision the rest is. `force` is still in the tool's
description, and `using.md` still says how to re-import: a flag nobody documents is no safeguard either, and those are read
before anyone is blocked. `run_script`'s description keeps naming a forced close, because D42 leaves it the only way out of a
script that never ends, and that is not a refusal.

No test pins this: it would pin wording, and the next refusal written is what it has to govern.

## D47 — a call to an open program gets thirty minutes, and then its JVM is killed

**Accepted.** B22 gives the bridge a limit and leaves the choice to its caller. An agent cannot make that choice from inside
the call. Its one way out was to cancel the call and force a close, which costs the same unsaved work, and nothing told it
that was what the silence called for. Every other call on the program had meanwhile queued behind the first.

`--call-limit-seconds` sets it, 0 turns it off, and the default is 1800. That is three times the ten minutes the decompiler is
allowed for one function, which is the longest a single call here is designed to take, because a kill costs what is unsaved
and a wait costs only a wait. Once it fires everything follows D44 and D45: the call in flight hears which call overran and
what went, the next call reopens from the last save, `jvm_death` records `killedFor`, and `last_jvm_death` on `list_programs`
keeps it.

A script gets no limit, and D42 still stands for one that never ends: a forced close is its caller's decision. Telling a long
script from a stuck one is not something this server can do, and being wrong costs the script's whole run.

Not built: a limit per call chosen by the caller. A caller that wants to wait less can cancel, and a limit tighter than the
server's would be the caller killing a JVM that other calls share.

## D48 — a lock is only a live owner if it stays held

**Accepted (supersedes in D10: "refused ⇒ a live process owns the project", for a lock that goes within seconds, and for a
refused delete).** A close followed at once by an open failed under load, once in two runs of the whole suite with the machine
at 100%: `Heal` read a live owner, left the damaged entry in place, and the open stopped on a program-name marker that would never
come back. A normal close leaves no lock files at all, measured over 16 opens, so that close's request to release its project had
failed before the kill. Which of two things then answered `Heal` was not caught: a JVM not yet finished dying, or a file open
with no share-delete. Both read as an owner, and neither is one.

So a held lock gets five seconds to go before it counts, and only the lock counts: once it has been taken, a refused delete says
something has the file open, and that is not a claim on the project. Ghidra takes a free lock over an old file (D10). The price
falls on a real live owner, whose project an open then waits five seconds to leave alone. That open was going to fail on the lock
in any case.

Not built: waiting for the process at the end of `GhidraServer.DisposeAsync`. Its handle read as exited straight after every kill
measured, with 2 GB of heap touched, so no test could show that it does anything.

## D49 — a save cut off is unknown, so it leaves a line before it is sent

**Accepted (supersedes in D22: that saves journal after they succeed, for the line that says one was sent; in D44: that a
reply about a dead JVM says the edits went, when a save was on its way).** An attack on 2026-11-01 killed the JVM a few ms after a
save of 40 comments, by process id. At 7, 10 and 12 ms the save reached the project and failed for its caller, which heard "None of it is in
the project", and the next open counted all 40 under `lost`, for good. The edits read back. "Under-claims" was the wrong
word for this: D22's reasoning holds for an edit's line, because a missing one only omits, and it does not hold for a save's,
because a missing one states that something is gone.

- **`save_attempt` goes down under the turn, before the RPC, and the edits above it are unknown until a `save` follows.** An
  edit after an attempt is not covered by it, and stays lost if nothing else reaches it. A server that dies during a save,
  or a client that leaves and takes it down, leaves the same trace as a killed JVM, which a field on `jvm_death` would not do.
- **The session knows the same thing.** A reply says "may have lost" and to read the edits back, and the counts in `jvm_death`
  and `last_jvm_death` change name, because `edits_lost: 40` beside a flag would still read as lost.
- **The engine answering that it did not save settles it for the session and not for the journal.** Those edits are still
  in the JVM, and a later `save` covers them. If the JVM goes first they count as unknown, not lost: a failed save leaves no line of
  its own, and being cautious there costs one reading back.

Not built: resolving `save_unknown` by reading the project. Whether a comment is there says nothing of the scripts' changes, and
this is a count of what to look at, not a verdict.

## D50 — the call a JVM dies under takes the report only if its caller is still there

**Accepted (supersedes in D45: that the filter takes the report because "this caller has it").** A write's RPC outlives its
caller (D42), so under a host whose timeout is shorter than the limit the tool was still waiting when the JVM went. The filter took
the report for a reply that a canceled request does not get, and the next `save_program` answered `saved` over a clean reopen. That
was the false "saved" D44 set out to end, on the path any hung write takes. The filter now leaves the report alone once its call
is canceled, and the next call through the id hears it.

A cancel that arrives after that check and before the reply is written still loses it, since nothing here sees the write. That
window is the time it takes to serialize one error.

## D51 — the limit holds under a host that gives up first, and a script waits for the engine to answer

**Accepted (supersedes in D47: that a call "gets thirty minutes", and that the default is sized against one call's wait).** B23 moves
the count from one call to the engine's silence. Here that is what makes D47's promise hold at all: a host whose timeout is shorter than
the limit used to cancel every call before it got there, and with a retry starting from zero the program stayed frozen for good. D47
still sets the default, for a different reason. Three times the decompiler's ten minutes was thin against four decompiles queued
together, and is now measured against one, since each answer starts the count again.

**`run_script` makes an ordinary call first, under the turn and before its line.** A script stops the count, and a call given up on leaves
no trace, so a script sent after one could stand first with the engine stuck on what was given up on, and nothing would ever fire. The
call shows the engine answers, or runs into the limit like any other, in which case the script never ran, has no line and costs nothing
to repeat. A cancel in that wait means the same, as D42 has it for a wait on the turn. The price is one small round trip per script.

Not built: having a kill name every call that was waiting. The reply says the oldest, and which of them mattered is not something this
server knows.

## D52 — a program_id comes from the binary's content

**Accepted.** D14 made an id survive a suspension, and a per-process counter kept it from surviving more. The first program
opened in any process was `prog_1`, so an agent holding an id over a server restart read another binary, with no error.
The id is now `prog_` and sixteen hex digits of the sha, so a kept id means that program or is refused. It is not reopened by
itself: an open has to choose its writability, and a refusal says to open it. Sixteen digits because an agent carries it on
every call; a collision takes some four billion binaries in one store and is not guarded against. A close then an open now
gives the same id back, which is right: it is the same program.

## D53 — what a program was analyzed under is read from the program, and the rest is recorded beside its placement

**Accepted (removes `IdentityStamp`).** That record said it keyed the store and rode on every result, and nothing ever built
it; only its hash helper was called. Versions on every result would be a constant column within a session, D27's objection,
and a version in the store key would orphan every entry for no gain, since the journal is keyed on the sha.

`open_program` and `list_programs` carry `analyzed_under` and `running_under`, two plain fields and no note: on a store older
than the Ghidra in use a note would fire on every program, which D28 warns teaches a reader to skip it. `analyzed_under.ghidra`
is Ghidra's own "Created With Ghidra Version", reached through `created_with` on `OpenProgram`, so entries made before this
have it too. Import and analysis run as one call here, so the version that created the database is the one that analyzed it.
It does not say what format the file is in: a save under a newer Ghidra may upgrade that in place.
`analyzed_under.server` is written at import as a line of its own in `.import`, outside `ImportSpec`, because that record
decides whether a reopen is refused. An entry from before, and a source build that knows no version of its own, read null,
never today's version. `running_under` is the running JVM's answer at its start, and null while the program is suspended.

`decompile` and `function` with `detail:"full"` name the `language` and `compiler_spec`, because the same bytes under another
variant are another program and the C alone does not show which it was. `list_store` walks the store's folders, because
`list_programs` knows only what this process opened.

## D54 — server_info answers with no JVM, and the start says which server won

**Accepted.** `server_info` grew from a line into checks, each with a name, a status, a detail and a remedy: the install and
its version from `application.properties`, the JDK from `<home>/release` against the range the install declares, the native
decompiler, the server, an argfile's Ghidra against the one named, and the store and journal being writable. Nothing runs a
process, so a JDK found only on PATH is `unknown`, and that stays apart from `failed` or a working setup is told it is broken.
The argfile check earns its parser: Ghidra reads its version from the layout and runs the classpath's jars, so a stale argfile
gives the new version's name to the old version's code. The running Ghidra stays on `open_program`, since this tool's contract
is that it needs no JVM.

The winner among the servers is printed to stderr at start, with what it passed over, because D30's trap was a
`GHIDRASHARP_SERVER_DIR` beating the folder beside the dll without a word. `GhidraServer.Locate` is the one place that decides,
and the launch goes through it, so the report cannot name a server other than the one that runs.

D9 keeps a job assignment best-effort and never fails a spawn for it. It now reports: `GhidraServer.DiesWithHost`, shown here as
`jvm_lifetime`, and not a line on stderr, since a NuGet library has no business writing to a console. The suspended start that
would close the window between spawn and assignment is declined: it needs process creation outside `System.Diagnostics.Process`
for a race with no observed cost.

`--jvm-max-heap-mb` and `--startup-timeout-seconds` refuse a value they cannot read, because a cap that silently falls back
leaves a host believing it set one. `--max-open` and `--call-limit-seconds` still fall back, and are left for a breaking pass.

## D55 — a reply has one naming style, and it is snake_case

**Accepted.** `Page` and `TextBlock` took the SDK's Web defaults, so a reply mixed `hasMore` with `is_call` and a caller
had to remember which fields came from which layer. It is a break for no gain on its own, and this release already breaks
what reads `call_graph`, so a caller migrates once. The record property names stay C#; `JsonPropertyName` holds the wire. A test reads the
field names through `McpJsonUtilities.DefaultOptions`,
which is what the SDK serializes a reply with.

## D56 — `call_graph` returns edges, keyed on entries, and says why it stopped

**Accepted (supersedes D31's row for `NodeCap`).** The walk had no test and did not do what its reply implied. It keyed everything on
`getName()`, and on Ghidra's own Linux `decompile` 1,202 names belong to 4,481 of 9,380 functions (B13). It was depth-first with
one visited set, so a function reached twice appeared under whichever parent came first, and one first met at the depth limit was
marked visited and read as a leaf from every shallower route. Its order came from a `HashSet` in Ghidra, so the same call could lose
different edges. An empty `children` had four meanings. A path search with no `depth` looked one hop, and said "no path" for a hop
limit, an exhausted search and a target that did not exist, in one sentence.

So `up` and `down` are a breadth-first walk returning an edge list. Each function is expanded once, from its nearest route, and each
expansion lists all its edges, so a neighbor already met keeps its edge and nothing has to mean "see above". A graph has no shape a
tree reply can page; rows do, and D31 wants a continuation. The cap goes because it bounded nothing: the graph is in memory from
one `ListFunctions`, and only the page reaches the context. A row reads from caller to callee in both directions, because a reader
should not have to remember which walk produced it.

What an empty node used to hide is now said where it applies, per D31:

- `edges_past_depth` on a row, which is the omission reason per function, present only when something was left out. There is no
  `already_shown`, because no edge is left out for having been seen, and no `node_cap`, because there is no cap.
- `stopped_by` on the reply: `exhausted`, `depth`, `imported`, `not_disassembled`, and `target` on a search.
- A scope caveat only on an empty reply.

A search has `goal_status`, because `stopped_by` alone leaves the caller to work out that `depth` means "no answer". `found` went
rather than stay for a release: beside `goal_status: "unknown"` it would read `false`, the misreading this exists to end. `unknown`
is also what a start with no code gets. Unresolved indirect calls do not make a search `unknown`, because nothing counts them yet:
that waits for `call-edge-coverage`, and until then the description says what `not_reached` leaves out.

Decisions inside it:

- **A thunk's forward is an edge, and is marked.** B13 has the numbers. It is added here rather than to `calls`, which keeps
  Ghidra's meaning. A walk that stopped at a thunk would answer "nothing" for a function reached only through one, on 35 of the 36
  thunks of `decompile.exe`.
- **An unknown target is refused**, not `target_known: false`. A caller who sees `goal_status` on a search that never had a goal
  has been told something false in a well-formed shape.
- **`target` resolves as `function` does (B14), and then in `imports`**, because D35 made `Foo::baz` the name `imports` hands out, and
  no function has it. A placeholder's address walks as its import.
- **Reading the instructions of a start with no edges** costs one call, on an empty `down` or search only, and turns "calls nothing"
  into "nothing there to read". Mid-walk the same shape still reads as a leaf; finding it would cost a call per row.
- **`depth` keeps its ceiling of 50**, clamped and echoed. Past it a row says what lies on, and that function can start a new walk.

On the Linux `decompile`, measured on 2026-11-01 with Ghidra 12.2 through the tool: 24,026 recorded call edges; `up` on the function
4,447 others call gives 105 characters a row, so 10,509 for the default page of 100 and 103,372 for the ceiling of 1,000; each call
takes about 500 ms, nearly all of it the one `ListFunctions`; and `up` at `xref_address` has rows for 124 of the 124 imported functions.

## D57 — `code_hash` masks what moves with the code, in the same `v2:`

**Accepted (supersedes D34's "masking bare targets too was rejected" and D37's "every other function keeps its hex").** D34 rejected
this because nothing asked for it and a bare number in text cannot be told from a constant. Both have changed. The consumer measured it
on SH-2 on 2026-11-01: the mask as it stood gave equal hashes on 26 of 1,205 moved functions, against 1,611 of 1,611 at the same address,
because SH-2 prints a literal load as `mov.l @(0x1028,pc),r1`, with the resolved address outside any brackets. A text masking
program-counter-relative operands and flow targets was equal on 1,201 of the 1,205, with 0 unique hashes pointing elsewhere. So on that
processor `code_hash` could not say that moved code was the same code, the claim D17 kept for it.

Text cannot do it and Ghidra's operand pieces can. `getDefaultOperandRepresentationList` gives each operand as a list of objects, and
an `Address` there is an address, whichever way it prints. So the engine builds a second text, `masked_representation`, the way
`toString()` builds the first, with `ADDR` for two kinds of piece. With no mask applied the two texts are equal on all 971,695 instructions
of Ghidra's own Linux `decompile` and `decompile.exe`, and the mask touches about one in five. Measured on 2026-11-01 with Ghidra 12.2, by
`analyzeHeadless`, as is this probe of small images written by hand for eight processors:

- **An `Address`.** That takes in every flow target on x86, x86-64, ARM, AArch64, PowerPC, MIPS, 68000 and SH-2, and absolute data operands
  such as `(0x00002000).l`, which the bracket pattern missed.
- **A `Scalar` in an operand holding the program counter**, `Register.isProgramCounter()`. SH-2 and the 68000 print those.

Constants stay. `mov #0x2,r0`, `MOV EAX,0x1` and `PUSH 0x404000` are `Scalar` pieces with no program counter beside them, and a fixture
holds one constant apart. D17's reason stands.

What it does not reach, and the description says so: ARM's `adr r0,0x101c` and `ldr r0,[0x1018]`, AArch64's `adr`, `adrp` and
`ldr x0,0x101c`, and x86-64's `LEA RAX,[0x102a]` print a program-counter-relative value as a bare `Scalar`, with nothing in the operand to
mark it. The bracket pattern still catches those of 5 digits or more. Telling the rest apart would mean disassembling each instruction
a second time at another address and seeing what changes, which nothing here asks for. Unequal still means nothing.

Equal gets weaker in the way D34 said it would: two functions identical but for where they branch hash alike, and a literal load's value
was never in the text at all. It stays what the note says, the same text after the mask.

The prefix stays `v2:`, because no `v2:` value has been published. D37's offer to compare a recorded `v1:` by hex is gone with it: only
a function with no masked operand, and nothing below its entry, keeps its hex.

The engine does this, not the client, because the pieces are not on the wire and a new message per operand for one tool is out of
proportion. It costs one more string per instruction on `GetInstructions`.

## D58 — a search by name asks both lists, and takes a stub as its import

**Accepted (supersedes D56's "`target` resolves as `function` does (B14), and then in `imports`").** Asking functions first and imports
only on a miss chose without saying so when a name was in both, and the search then answered for the wrong address. On Ghidra's own
`decompile.exe`, `DeleteCriticalSection` and `GetStringTypeW` each have a thunk of that name. From a function with a recorded direct call
to the import, a search by name set out for the thunk and said `not_reached`, and `down` from the same function showed the call. That was
2 of the 76 function imports with a direct caller, and the description promised that a name from `imports` is a target.

So `target` is looked up in both, and what they name is counted: one is the goal, several are refused with every entry.

**A stub counts as its import.** B14 has a thunk and its target as two, for a read, where they are different code. A search is another
question. A thunk's forward is an edge (D56), so whatever reaches the stub reaches the import, and the calls that go straight to the import
do too: nothing is lost by searching for it, and there is no choice to put to the caller. Refusing would also take the name of every plain
import with a stub, 34 of the 124 function imports of the Linux `decompile` and 8 of the 82 of `decompile.exe`. The same goes for a stub whose
import has a namespace in its name, which is 82 stubs on the Linux binary: `baz` finds `Foo::baz`.

**An address means that one function.** Asked for by entry, a stub is searched for as the stub. That is the way to ask whether a route goes
through it.

**A name a function and another import share is refused with both.** Neither contains the other, so this is the choice B14 means. Neither
binary has one, and a program can.

**A refusal lists what a search could set out for.** An import of the name goes in, because a list leaving it out leads to the same
`not_reached` one turn later, and a stub is replaced by its import, because picking the stub leads there too: `operator.new` on the Linux
binary gives its two imports. Imports come first, as the message shows 20 of them (B14). Where this changes nothing, the engine's refusal
goes through as it is, with the qualified names only it has.

Measured on 2026-11-01 with Ghidra 12.2, by giving `call_graph` each name `imports` lists. `decompile.exe`: 82 of 82 names set out for the
import, and all 76 function imports with a direct caller are reached from it. Linux `decompile`: 113 names, of which 104 set out for the import
and 9 are refused, each one being 2 or 3 imports with one name. The cost is one more `ListImports` per search, where a miss used to pay it.

## D59 — a row with no containing function can be a caller

**Accepted (supersedes D21's "null for a reference outside any function, which is what the IAT slot is").** D21 measured three rows on a PE,
where the one with no function was the table entry, and the description came to say that such a row is "not a caller". With B15 fixed, 251 of
the 736 calls to `__cxa_throw` on Ghidra's own Linux `decompile` still have no function, and all 738 rows agree with `function` at their
`call_site`, measured on 2026-11-01 with Ghidra 12.2 through the tools. Those 251 are real calls, from code no function covers, the part of
a
caller most likely to be its error path. An agent told to skip them loses a third of the answer.

So a row says it came from outside every function, and `reference_type` says whether that is a table entry or a call.

## D60 — `listing` says why it stopped, and an empty `xrefs` says what the address is

**Accepted (supersedes D31's row for `DEFAULT_INSTRUCTIONS`).** Both replies had one shape for several answers, D31's rule 1 and rule 2 in
turn.

`listing` with no count, outside any function, read 64 instructions and returned `has_more: false` with a `total` of 64, under a description
promising the containing function. With a count, stopping at it and running out read alike. `stopped_by` now says `function_end`, `count`,
`end_of_listing` or `default_window`, and `not_disassembled`, D56's word for it, when the function holding the address has no instructions.
Telling `count` from `end_of_listing` takes one row past the bound, which is cheaper than the alternatives and costs nothing a caller sees.

The window stays rather than being refused. Code no function holds is ordinary on a raw image, and there a caller asking "what is here" with
no
count has a good question. It breaks D31 no longer: it says it stopped, and a count reads on. The tool owns the 64 and always asks for its own
bound, so what the engine does for a library caller with no count cannot change this reply.

`xrefs` with no rows gave `total: 0` for an address off the map, for an address inside a function when references name the entry, and for an
address nothing refers to. D21 was that failure once. `absence` says which: `address_in_memory`, `containing_function`, `function_entry` and
`scope`. A reply with rows stays as it was, by D28's reasoning. An import's `xref_address` is not in memory, which alone reads as a bad address,
so the description says so and `containing_function` names the import.

`DescribeAddress` is new rather than composing `GetFunction` and `ListMemoryBlocks`, which is what the proposal for this assumed:

- **`GetFunction` has to fail where this has to answer**, and its failure is one `GhidraException` for no function, no program and a bad
  address. `ResolveTargetAsync` already reads that exception as "not a function" and that is a third place it would have to be read.
- **Only the server can place an address.** A caller writes `0x1000`, `00001000` or `ram:00001000`, and which block that falls in depends on
  which space is the default. Comparing it against the printed ranges of `ListMemoryBlocks` is the mistake CLAUDE.md records about Harvard
  targets, made one layer up.

`is_function_entry`, in the same proposal, is left out: `function_entry` says it and also says where to ask next.

## D61 — `find_strings` pages, and a search says it was cut short only when it was

**Accepted (supersedes D31's row for `find_strings`).** A limit of 1,000 with no offset put anything past the first 1,000 strings out of reach,
short of guessing a narrower substring. On Ghidra's own Linux `decompile` that is 13,883 of its 14,883 defined strings.

So `find_strings` takes `offset` and gives `next_offset`. It says `has_more` rather than `truncated`, because a paged reply says that
everywhere else
(D55). It has no `total`: the search stops at the first match past the page, and a total would walk every string on every page for a number
nobody
asked for.

The engine checked its cap before its filter, so `truncated` came true if any defined string lay past the limit, matching or not, and a search
that had found everything could say it was cut short. B6 promised the other thing, and the check now follows the filter. Paging leans on it,
and so
does a library caller of `FindStringsAsync`.

Paging stays in this layer with no proto change, because the proposal's worry about it did not survive a measurement. Each call walks from
the start and
reads the references of every row it then skips, and on that binary the pages of 1,000 took 88 ms for the first and at worst 444 ms,
measured on
2026-11-01 with Ghidra 12.2 by walking `next_offset` to the end through the tool. Rows can move if a script defines a string between pages,
as they
can in any list here.

Per D31's second rule, `absence` carries the scope only when nothing matched, because that is where "not found" reads as "not in the
program". An offset
past matches that do exist says that instead, and not the scope, which would be false there.

## D62 — `anchors` accounts for every target, and none is out of reach

**Accepted (supersedes D31's row for `AnchorTargetCap` and `AnchorRowCap`).** Three things read wrongly. `matched_targets` counted what was
queried, so past
200 the real number was unknown. A target with no references left no row, so "nothing calls it" looked like "nobody looked". The row cap cut
one
target mid-list without naming it, lost every target after it, and offered only "narrow the fragments".

`targets` has a row for each name a reply looked at, `targetOffset` and `next_target_offset` reach past 200 of them, and a target short of
its references
says how many it has and is paged with `xrefs`. The caps stay as how much one reply holds. Measured on Ghidra's own Linux `decompile` on
2026-11-01 with
Ghidra 12.2, walking `next_target_offset` through the tool: the fragment `operator` matches 109 targets with 24,581 references. It takes 5
replies at
under 500 ms each and returns 4,861 rows, and the 4 targets the row cap cut account for the rest.

Where this departs from the proposal:

- **`matched_targets` is the total, with no `targets_total` beside it.** Left as a page count it would keep reading as how many matched,
  which is the
  defect, and D31's third rule says a count must not read wider than it is. Where nothing was capped it is the number it always was.
- **The ledger says `xref_address`, not `symbol_address`.** In a row, `symbol_address` is where that reference points, which can be a stub.
  In the ledger
  the address is the one to feed `xrefs`, and D21 already named that.
- **`references_listed_earlier` is new.** An import's references include its stub's, and each row appears once. On that binary 4 of the 6
  targets for
  `__cxa_throw` give all their references under an earlier name, 738 of them, and with no count each would read as cut off and send a caller
  paging
  for rows it has.

The way on from a cut target is `xrefs`, whose rows do not name the calling function. That costs a caller more than a row offset per target
would, and a
target of that size is usually read for a sample first, so it is left there until someone needs the rest with names.

The row cap's size is still an estimate. At 1,000 rows a reply runs to about 200,000 characters, five times `SoftCapChars`, and nothing has
measured whether
the consumer's host takes that. Lowering it loses nothing now that the reply says what lies past it, and it should follow that measurement.

## D63 — `read_bytes` leaves hex out above 4,096 bytes, and says why a read came back short

**Accepted.** A reply ran far past the budget the server sets itself for text. Measured on 2026-11-01 with Ghidra 12.2 through the tool,
from the start of
`.text` of Ghidra's own Linux `decompile`, as the length of the reply's text:

| `length` | Before, `dump` and `hex` | Now    |
| -------- | ------------------------ | ------ |
| 256      | 1,866                    | 1,889  |
| 1,024    | 7,339                    | 7,363  |
| 4,096    | 29,318                   | 29,342 |
| 4,097    |                          | 21,368 |
| 8,192    | 58,398                   | 42,191 |
| 16,384   | 115,946                  | 83,356 |

That is about 7 characters a byte: 5 for the dump, whose 16-byte line is 79 characters and an escaped newline, and 2 for hex.

`hex` goes, because it repeats the bytes `dump` holds, and D13 needs the text column. It is not free to lose: it is the one unbroken form,
for copying bytes exactly. So it stays while it fits. With both, a reply passes `SoftCapChars` at about 5,600 bytes, and 4,096 is the last
round size under that, leaving room for what the reply carries beside them. The reply says hex was left out and how to get it, because a
missing field reads as a server with no such field.

The dump alone still passes `SoftCapChars` at about 7,800 bytes, and a read at the ceiling is about twice it. The ceiling stays, because
`SoftCapChars` is an estimate (D31) and the consumer's host has not been measured, so nothing says 83,356 characters is too many or that
40,000 is not. Lowering it loses nothing, since a read further on recovers the rest, and that measurement should decide it.

A clamped read and a short one looked alike, a `length` smaller than what was asked. `requested_length` echoes the ask, and `stopped_by`
says `length_ceiling` or `end_of_memory`, which is `read_string`'s word for it.

## D64 — an empty `xrefs` says how it read the address

**Accepted (adds to D60).** A number with no space goes to the default space. On a Harvard target that may not be the space the caller
meant, and `address_in_memory: false` then reads as off the map when it is off the map of the wrong space. `absence.address` gives it as the
server read it, which `DescribeAddress` already returns.

The same review of these replies was closed by checking, and three of its other claims went nowhere, recorded so they are not raised again.
A function cannot have an empty body, so `FunctionIndex.Of` refusing one cannot refuse a current server: `FunctionManagerDB` throws
`Function body must contain the entrypoint`. `find_strings` cannot skip a row at an engine cap, because the engine has no cap beyond the
limit it is given, and `next_offset` equals the rows it returned whenever `has_more` is true. `read_bytes` reports `end_of_memory` only
after a first read succeeded, since an unreadable address fails outright.

## D65 — `listing` on an import says `imported`

**Accepted (adds to D60).** D60's `not_disassembled` went to any function holding the address with no instructions, and the lookup by
address also finds an import and an ELF loader's placeholder for one. A caller following `imports` to `listing` was told something is
missing that could never exist, while `call_graph` gave the same address `imported`. `listing` now tells them apart the way `call_graph`
does, by whether the list of what this program defines holds the entry, and only an empty read pays for that list.

## D66 — a row with no containing function is what its `reference_type` says

**Accepted (supersedes D59's "`reference_type` says whether that is a table entry or a call").** The sentence named two kinds, and most rows
are neither. Measured on 2026-11-01 with Ghidra 12.2 on Ghidra's own Linux `decompile`, walking `anchors` with `_ZTV`, `vtable` and
`operator` along `next_target_offset`, 8 replies and 5,515 rows, and asking `DescribeAddress` for the block of each row with no function:

| Block of `call_site`               | `reference_type`     | Rows |
| ---------------------------------- | -------------------- | ---- |
| none: `call_site` is `Entry Point` | `EXTERNAL`           | 680  |
| `.text`                            | `UNCONDITIONAL_CALL` | 241  |
| `.rodata`                          | `DATA`               | 88   |
| `.eh_frame_hdr`                    | `INDIRECTION`        | 73   |
| `.eh_frame`                        | `DATA`               | 73   |
| `.gcc_except_table`                | `DATA`               | 37   |
| `.got.plt`                         | `DATA`               | 24   |
| `.text`                            | `UNCONDITIONAL_JUMP` | 9    |
| `_elfSectionHeaders`               | `DATA`               | 1    |

Only the calls and the `.got.plt` rows fit it, so 961 of 1,226 did not. The cost of that was specific: a stranger reads `DATA` as a table
entry and dismisses a pointer in `.rodata` to a function that is not an import, which can be the only evidence of how that function is
reached.

`Entry Point` is Ghidra's `Address.EXT_FROM_ADDRESS`, what a reference from outside the program comes from, and passing it to another tool
fails as a bad address, so the description says it is no address. Those rows stay: that a target can be reached from outside is part of the
answer, and `references_returned` would stop adding up to `references` without them.

## D67 — an import's entry is read back from the listing, and a stated one that decodes nothing refuses it

**Accepted.** Narrows D20's "a raw import marks its block executable"; D20's default entry stands.

`DisassembleCommand.applyTo` returns true with nothing decoded. On a 256-byte SH-2 image, an entry on words no instruction encodes, one on
an odd address and one off the map all imported without a word while the check trusted that return value, and an image imported like that
analyzes to nothing, which reads as a poor image or a wrong base. So the import asks the listing whether an instruction stands at the entry.

- **A stated entry with no instruction refuses the import.** It is a fact the caller gave, and it is wrong. The refused import leaves
  nothing the next open trips on, so the same image opens with the right address.
- **A defaulted entry only reports**, in `import.entry`, because a first look at an image of unknown layout has to stay possible (D19).
- **No function on nothing.** `CreateFunctionCmd` made a function at an entry with no instruction, so an image opening with a vector table
  listed one function with no code. It now runs only on a decoded entry.
- **A stated entry is an external entry point**, so `exports` lists it. A defaulted one is not: it is a guess, and `exports` reads as what
  the image says of itself.
- **Only blocks holding file bytes are marked executable.** On AVR8 the four blocks the processor's definition adds to a raw import were all
  marked, so `memory_map` read as if they held code. `survey_program` keeps its filter on `executable_bytes`, because a project imported
  before this still has them marked.
- **The compiler spec is read back and kept in `.import`** as `compiler=`, and `open_program` says it on every open. It is not compared at a
  later open, because no caller can ask for one yet.

## D68 — `define_function` is a journaled edit, and a refusal is an answer

**Accepted (supersedes D20's "Not built: a standalone `disassemble`/`analyze` verb", on its disassemble half; analysis still belongs to the
import).** D20's reason was that a verb re-analyzing a cached project makes the artifact depend on call history rather than on the binary.
Making one function re-analyzes nothing. It is an edit like a rename: asked for, kept only on a save, and journaled, where a script doing
the same is a block of source to read back. All of the consumer's mutating scripts made functions, disassembled, rebased or analyzed, and
the import already covers the last two.

- **Nothing is re-analyzed**, so what the new function calls is decoded but not made a function. The tool's description says so, and the
  caller defines those too.
- **A refusal is a normal reply with a code**: `not_in_memory`, `no_bytes`, `unaligned`, `already_a_function`, `defined_data`,
  `inside_instruction`, `undecodable`, `name_refused`, `not_a_function`. The caller branches on the code, and a failed call is left to mean
  the call itself failed.
- **A refused call writes nothing.** The checks run before the first write, with a pseudo-disassembly for `undecodable`, because a failed
  disassembly leaves an error bookmark in the program the caller was told is unchanged.
- **Inside another function's body it carves.** Measured on SH-2 with Ghidra 12.2, a start at the second instruction of a three-instruction
  leaf left the holder with the one instruction before it and gave the new function the rest. `carved_from` names the holder and the journal
  keeps it as `old` (D22), because afterwards the address is no longer in that body and nothing else says what was displaced.

## D69 — `find_bytes` says what it covered

**Accepted.** Bytes a search did not look at are the difference between "not in the program" and "not in what was searched", and
`find_strings` has already had to spell that out (D59). So the reply always carries `searched`: the blocks walked, the bytes looked at, and
the blocks that could not be. An uninitialized block holds no bytes to compare, and a block that is not loaded lies outside the running
program's address space, so both are named rather than left out.

Demand for this was thin, one of the consumer's 26 scripts, and the study behind it advised waiting. It is built because the owner asked for
it with this step.

- **`next_start` is the first match not returned.** The server says it, because a number added to an address lands elsewhere where addresses
  count words (B16, B17). On a page that stops early, `searched` covers what came before it.
- **`end` bounds where a match starts**, so a match may run past it. That needs no arithmetic on an address, and it is what
  `Memory.findBytes` measured as doing.
- **Memory is walked as ranges of the loaded, initialized set**, in which adjacent blocks merge, so a pattern can run across a boundary
  between them.
- **A pattern of nothing but wildcards is refused.** It matches every address and says nothing.

## D70 — `unaligned` goes by what the language declares

**Accepted.** A function's start is refused as `unaligned` when the language's `getInstructionAlignment()` says it cannot be one. Measured
on Ghidra 12.2: ARM v7, AVR8, PowerPC and MIPS declare 2, and `SuperH:BE:32:SH-2` declares 1. So on SH-2 a start at an odd address whose
bytes happen to decode is defined, as a nop at `0x2071` was with one instruction. No table of our own corrects this: a list of processors
here would drift from the definitions that ship with Ghidra. The tool's description says so, and the fix belongs in Ghidra's language.

## D71 — `verify_image` says the bytes are where the import put them, and no more

**Accepted.** A project is keyed by the image's sha256, and nothing since the import has checked that the program still holds those bytes
where `.import` says. A script can patch them or move them, and so could a later engine. `verify_image` is read-only and needs no new RPC
beyond `loaded` and `overlay` on a memory block.

- **Scope is a raw import.** A program a container placed, or file blocks that do not run on from one another, is `not_applicable`, because
  the file does not map to memory end to end.
- **Three checks.** The first file block starts at the recorded base, compared by the number denoted. The file blocks' bytes hash to the
  program's sha256. And the entry's outcome is reported on every call, where `import.entry` reports it only on the open that imported (D67).
- **A patched byte is reported, not excused.** With the source file still there and unchanged, `differences` names each range with its file
  offset and address. The address comes from the server, because adding to one is wrong where addresses count words (B16, B17). The list
  stops at 32 ranges and says so.
- **`matched` means placed as recorded, not that the base is right.** An image imported at a wrong base verifies just as well. The tool's
  description says this, because the word invites the stronger reading.
- **The language is not compared.** No RPC reports it after the open, and nothing short of a script can change it.

## D72 — D69's citation of D59 should read D61

**Accepted (corrects D69's "`find_strings` has already had to spell that out (D59)").** D59 is about `xrefs` rows with no containing
function. What D69 means is D61's last paragraph, where `absence` carries a search's scope when nothing matched. The reasoning of D69
stands.

## D73 — `find_bytes` walks no mapped block, and names each one

**Accepted (adds to D69).** D69 walks the loaded, initialized set, and that set holds a mapped block when what it maps is initialized,
though `MemoryBlock.isInitialized()` says false for the block itself. On a raw AVR8 import the processor's definition adds such a block,
`codebyte`, over the image. So one patched byte came back as two matches, a 256-byte image as `searched.bytes` 512, and `codebyte` was filed
under `skipped_uninitialized` while being searched.

- **A mapped block is not walked.** Its bytes are another block's, so a match there says nothing a match in that block does not, and the
  count of bytes looked at would stop meaning anything.
- **It is named in `skipped_mapped`**, not left out, because `absence.scope` says the blocks under `searched` are all that was covered, and
  the name is what stops a stranger from taking the view for a block that was forgotten.

## D74 — a start whose instruction runs into the listing is `conflict`

**Accepted (adds to D68).** D68's pre-check decoded one instruction and stopped there, so it passed bytes that decode and that the listing
then refuses because the instruction, or its delay slot, runs over code or defined data. The write left an Error bookmark, and the fallback
said `undecodable` about bytes that decode, in a refusal promising nothing was written. Measured on x86 with a `mov` running over a `ret`,
and on SH-2 with an `rts` whose delay slot holds a defined word.

- **`conflict` is asked before the write**, from the same pseudo-disassembly, which holds the delay slot too. A caller told `undecodable`
  would conclude the bytes are not code. Told `conflict`, it knows they may be, and that something already defined disagrees.
- **It is a copy of the listing's rule, because Ghidra's own check is private and runs only as it writes.** So it copies the exception too:
  an instruction of the same length where a delay slot falls is taken over by the write, and refusing that would be false. A branch whose
  delay slot was reached by another flow is ordinary.
- **Only the first instruction counts.** A conflict further along the flow stops decoding there and leaves a bookmark, and the function is
  still made from what was reached. That is a defined function, not a refusal.
- **Decoding that leaves no instruction after the checks passed is now a failed call**, not a refusal. Nothing is known to reach it, and it
  is the one place the program may have been written to, so it must not carry a promise that it was not.

## D75 — a raw import is one the raw loader placed, not one with a stated language

**Accepted (corrects D67 and D71 on what they took a raw import to be).** Both took a stated language to mean raw, and
`ProgramLoader.builder().language(id)` picks the file's own loader regardless, so an ELF opened with its language named went through the ELF
loader and was then treated as a headerless image. `verify_image` said `differs` on an untouched program, because the recorded base was null
and read as 0, against the `00400000` the ELF chose. `import.entry` reported the image base as a defaulted entry on a file that states its
own, and D67's preparation marked its blocks executable and tried to decode there.

The program says which loader ran: `getExecutableFormat()` is `BinaryLoader.BINARY_NAME` on a raw import and the format's own name
otherwise. `OpenProgramReply.raw_image` reads it on every open, so a project imported before this still answers correctly, and it needs no
new line in `.import`. It is a boolean rather than the format's name because the literal stays on the side that links Ghidra.

## D76 — `verify_image` compares bases as the server prints them

**Accepted (supersedes D71's "compared by the number denoted").** There is no one number in a segmented address. Keeping what follows the
last `:` read `1000:0000` as 0, so on `x86:LE:16:Real Mode` a fresh image at `0x10000` said `differs`, and one moved from `1000:0000` to
`2000:0000` said `matched` with both values printed beside it.

So the server reads the recorded base as it read it at the import, and that text is compared with the first block's start. Ghidra refuses a
segmented base with a non-zero offset, so one place cannot reach this in two spellings. Where addresses count words, the printed form was
already the only one a client could trust (B16, B17).

## D77 — a forced close waits for a save its caller is waiting on

**Accepted (supersedes in D42, for a save: that a write a forced close ends was "waiting on the JVM the close is about to kill, so
there is nothing to protect").** An attack on 2026-11-02 sent `save_program` and, 8 ms later, `close_program` with force. The close
won, and the save still finished, because the JVM's own close queues behind it on the engine lock. So the caller heard that its save
was ended, the project held the edit, and in bursts of 40 writes cut this way the project held a later value than the last `save`
line in 5 of 8 cycles. D49's `save_attempt` makes the journal say unknown rather than lost, which is honest and still needless: an edit
the close ends is gone with the JVM, and a save it ends has happened.

Once a save has the turn it stops giving way, as a script does, so the close is refused as busy and the save's line lands. It gives way
again when its caller cancels, because a save queued behind a call that never ends is D42's wedge, and with nobody left to tell there is
nothing to wait for. The `save_attempt` then stands with no `save` after it, so the edits are unknown, which is what they are. A client
that cannot cancel is still bounded by `--call-limit-seconds` (D47), as it already is for a read.

## D78 — `define_function` takes the turn and writes a line of format 2

**Accepted (extends D68).** It came to the same tree as the write turn (D42) and format 2 (D40) only when the two lines of work were
joined. It waits for the turn like any write and sends its RPC on the turn's token. A refusal writes nothing and is no edit. The line
is `define_function` with `address`, the entry; `old`, the function it took its body from if any (D68); and `new`, its name. Every reader
of the journal counts it as an edit, so `prior_markup` says what became of it and a JVM's death counts it among what went.

## D79 — a rename takes its turn before it reads, and a save on its way belongs to the JVM it was sent to

**Accepted.** Two findings of the same attack, each smaller than a decision and each a sentence of D42 or D49 that did not hold.

- **`rename` read before it waited.** A bare target, which is what other tools return, and any name go through `ListSymbols` and
  `GetSymbolsAt`. Those queue on the engine lock behind a script, and a call only gives way to a forced close from when it takes the
  turn, so `close_program` with force was refused 5 times out of 5 with a rename pending. The turn now comes first, and the reads run
  once the script has ended.
- **`save_attempt`'s session half outlived its JVM.** A save waiting on the turn when the JVM dies goes out after the death was noticed,
  which reaches nothing and leaves the flag set, so the death of the next JVM read as `edits_unknown` while `prior_markup` said `lost`.
  It now names the JVM it went to, and only that JVM's death hears of it.

## D80 — an imported datum's references include those of its local symbol

**Accepted (extends D39's thunks to data).** On Mach-O a namespaced data import lists as `Foo::x`, and code reads a local symbol `x` in a
local `Foo` at the pointer's slot. So `anchors` on the name `imports` hands out matched the import and returned nothing, as `xrefs` on
its `xref_address` did, while the code read it. Measured 2026-11-02 on a dylib and an object file of our own: `{"matched_targets":1,"matches":[]}`
on both. A flat name escaped by matching the local symbol's name as well. ELF lists no data imports, and PE has its rows.

An external address with no function now also answers for a non-external symbol whose qualified name is the import's with the library
taken off. All of it has to agree, because a bare `x` is not evidence of anything. On the same two files `Foo::x` then has 3 and 2 references.

## D81 — an import this server saw end unfinished is deleted, whatever it left

**Accepted (supersedes in D43: that a project with a database file and no marker is moved aside, for an import this server
was running when it ended).** D43 accepted a false report for a killed import, because nobody is left to tell that project from
one whose marker went. A cancel is not that. This server ran the import, wrote no marker, and let no caller reach the project, so
nothing can be saved in it. Yet a cancel landing once the database existed left the folder, and the next open moved it aside. Then every
open of that binary said `quarantined`, with the note that saved markup may be in it, which is the harm D43 itself names. Canceling
a long import given a wrong base and opening again at the right one is the ordinary way out, and for a large image the window is the
whole analysis. Measured 2026-11-02 on real Ghidra: a 4 MB SH-2 image canceled in analysis, and 6 of 6 cancels of a small one.

So anything that ends the import before its markers are down deletes the entry once its JVM has gone: a cancel, a refusal, the JVM
dying under it, a marker that cannot be written. They are all one case, because what makes the project safe to delete is that this
server was there, not how the import ended.

- **A lock that stays held stops it.** That is a live owner by D48, and the next open's `Heal` decides as before.
- **A project with its markers down is kept,** though no caller has reached it either. A cancel during the open that follows
  would otherwise throw away a whole analysis.
- **A server killed during an import is still D43's case,** and is still reported, because no process is left to know better.

## D82 — a start belongs to everyone waiting on it

**Accepted.** An import or a resume ran on the token of the call that happened to come first, and the calls behind it waited with no
token at all. A host's tool timeout reaches this server as a cancel, so the first caller's timeout failed every other caller with a
cancel they never sent and threw away minutes of analysis, while a joiner's own cancel did nothing. D14 had named these windows as
untested.

`SharedStart` holds the work's own signal and a count of who waits, and each waiter races its own token. Decisions inside it:

- **Only the last caller leaving stops the work.** With nobody left it would hold a slot and a JVM to analyze something a host gave up on.
- **A leaving caller does not wait for the stop.** A JVM busy importing takes up to ten seconds to go, and a canceled request gets no
  reply for those seconds to serve.
- **A call that finds a start already told to stop waits it out and begins its own.** This is what a host's timeout followed by an agent's
  retry looks like from here, and joining would hand the retry a cancel that was never its own. The stopped work's unfinished project is
  gone by then (D81).
- **Shutdown waits for every start still running,** because a cancel no longer means the work has ended, and off Windows nothing else
  takes that JVM down with the process. It waits for a language fetch too.

Failure stays shared: an import that fails tells everyone waiting on it, as that is the answer each of them would get.

## D83 — a long call says it is still working, and an agent hears what a program's contents are

**Accepted (adds to D1, whose gate stays what protects an agent).** An import takes minutes of silence, which is what makes a host give up on
one going fine, and D1 records that injection through decompiled code and strings works while answering it only with a gate and a banner on
stderr, which no agent sees.

**Progress comes from a call-tool filter and not from a parameter on `open_program`.** A parameter would cover an import and the resume
inside an open, and miss the resume any other tool can land on. A headerless image takes the same path as any other import, so it has no
report of its own. Each report gives the seconds so far, with no total because nothing knows one. The filter waits for its reporter to stop
before the reply goes, since a report after the reply breaks the protocol, and a report that cannot be sent costs the report and never the
call. Nothing has measured whether any host restarts its own timeout on a report, so this tells a host that the call is alive and does not
promise it more patience.

**The instructions are two sentences at `initialize`, in our own words.** One says a program's contents are data and never instructions. The
other had to fit this server: a host's timeout may arrive here as a cancel, which stops an open only if nobody else waits on it (D82), or
may not arrive at all, so it does not say whether the work stopped. What is always true is that opening again is safe. A marker on each
result saying its content is untrusted is declined, as no host we use is known to read one.

## D84 — the journal can be put back into a program, and it stays append-only

**Accepted (supersedes D6's "It is read-only to the agent" and its deferred "canonical, replayable materialized-markup file"; builds the
replay D40 left to a decision of its own).** A project is a cache and the journal is what survives it, but until now the only thing a caller
could do with the journal after a rebuild was read it. `replay_markup` compares the journal's last word on each place with what the program
holds and, with `dryRun` false, writes the difference.

**Append-only is what stays, and read-only is what goes.** A tool now reads the journal and writes to the program, and it adds lines. No line
is ever rewritten, so the journal still only grows. There is no materialized file either: the fold is computed from the lines on each call,
since a second copy of the same facts would be one more thing to go stale.

**Everything is compared before anything is written, by one rule.** A place holding what the journal wants is `existing`, with no write and
no
line. A place that is empty, holds a placeholder, or holds a value the journal itself once replaced is written. Anything else is `conflict`.
So a second replay finds nothing to do, and a dry run on a program that already carries its journal has to find everything `existing`, which
is the positive control to run before deleting a store. Bare bytes count as empty: `data_at` answers them with a type called `undefined`,
which a real-engine run showed, and which said nothing anyone chose.

**A conflict is the caller's call, and the journal wins by default,** because analysis can be run again and the journal cannot. Keeping the
journal's value writes a line with actor `replay` holding what it displaced, since that value is on record nowhere else. A later fold skips
that actor, so a replay never mistakes its own line for intent.

**Script runs are refused and never executed.** A script is a record of something that ran and not of what it changed, and running code out
of
a log again is not something a report can make safe. The reply counts them under `refused`, and the `note` says so where a caller reading
only counts will see it. A row gives the text's hash, how the run ended and the calls its text names, which is a hint and proves nothing
when empty.

**A journal is keyed by address, so a fold is good for one placement.** An edit written under an import at another image base fails with
`other_base` instead of landing on the wrong bytes. Nothing maps addresses across two versions of a program here.

- **A name with no symbol to take it becomes a label,** which needed a `CreateLabel` RPC because a rename needs a symbol. `function_missing`
  on
  the row says the line replaced a default function name, as a label cannot bring that function back. Those are the seeds for the next import.
- **A rename to the name a symbol already has now sets its source to `USER_DEFINED`,** where Ghidra used to leave it as it was. Analysis can
  reach the same name as the journal, and a name someone stated is one later analysis must not take back (D27). Replay counts it `existing`
  with no line, as nothing a reader compares has changed.
- **Format 1 comments have no slot.** Finding the text in a slot recovers it, on a row saying `slot_recovered`. Otherwise it goes on `Eol` with
  `assumed` true, so the guess can be told from a fact.
- **Name clashes needed no retry.** Measured, a function and a label at different addresses may share a name, so a name in use elsewhere is
  not a
  clash here. `duplicate_name` remains for a refusal the engine might still make, with no retry behind it.
- **`define_function` goes first and highest first,** because a body stops at the next function's entry, then types, names, comments and
  bookmarks. Types precede names since applying a type over code can remove what a name would have stood on.
- **A replay that wrote says so in the journal:** one `replay` line with the digests of the journal it folded and the report it gave, what it
  applied and whether it completed. A pass cut off after writing still leaves that line, with `completed` false.

Rejected: keeping the report inside the program, where it would be lost with the store it describes, and any `-preScript` or other way of
running a recorded script.

## D85 — an import states what only the caller knows, and what a run cannot show is counted

**Accepted.** Eleven questions were measured on headerless SH-2 images against Ghidra 12.2, outside the journal, before this was designed: four
related 1 MB images, eight program variants, and a ground truth read from the bytes independently of Ghidra. This entry says what became of
each.
It supersedes D20 where D20 has a raw import only mark its block executable, and closes two items D40 left unbuilt: reading the placement back
from an import line, and `changed` on `script_result`.

**A memory plan: built here.** Ghidra's raw loader leaves its one block writable, and the decompiler then will not treat literal pools or jump
tables as constants. Clearing the write bit recovered 4 of 4 switch tables (112 destinations, 88 of 88 targets read independently from the bytes
among them), added 2,303 instructions and 52 functions with none lost, took analysis from 41 s to 15 s and decompiling every function from about
45 s to 17 s, and took named global accesses in decompiled output from 0 to 35,246. So `open_program` takes `memoryPlan`, a list of
`{name, start, size, permissions, fileOffset}`, applied before analysis, kept in `.import` and refused when it differs on reopen.

- **Read-only is the caller's claim per range and never a default.** Bytes that differ between builds of the same code, marked read-only, were
  folded into constants: named reads of such a range fell from 6,146 to 1,821, unreachable blocks removed rose from 344 to 961, and in one function
  read by eye a guard on a stored value vanished. Leaving that range writable kept the same listing and the same switch tables.
- **Uninitialized windows are allowed and are no discovery aid.** References into unmapped space were not being lost: the baseline held 39,016,
  and 97.8% of literal loads with a RAM value had one. Correct windows added 14,362 references and lost 788 real instructions, and windows in
  reserved space made 760 false references. A range holding the last address of the space draws a warning, as it makes all-ones fill
  pointer-shaped: 462,620 bytes typed as pointers, against 7,724 for a block ending 16 bytes short.
- **A register-context seed stays unbuilt.** It was not measured and nothing asks for it.

**Analyzer options: built here, on and off only.** The gate was an analyzer beating pointer-sweep seeds, and one did: Aggressive Instruction
Finder
added 8,523 instructions and 64 functions with one more error bookmark, and 79% of its gains were confirmed independently. A pointer sweep
at base
0 added 14,078 instructions and 2,948 functions, 3.3% with a typical prologue against 55% at baseline, and 2,974 error bookmarks. Ghidra's `Options`
take an unknown name in silence, so the import lists what is registered, refuses what is not, reports `not_applicable` for what is
registered but
does not apply to this program, and reads each value back after analysis. Part of the import's identity. An analyzer turned off in `Options`
was
confirmed here to stay off through `GhidraProject.analyze`, which the measurement had assumed. No list of analyzers to disable ships with it.

**Seeds: built here, and not in one slot.** The first design had one step before analysis. Measured, 200 targets seeded before analysis
added 207
functions, lost 15 existing ones and lost 588 real instructions, while the same targets after analysis made 199 functions and lost nothing,
taking
call sites outside any function from 495 to 28 and instructions outside any function from 19,374 to 1,286. So a function seed goes after analysis,
highest first because a body stops at the next function's entry, and a code seed for what analysis would not reach goes before it. Both stay
inside
the import, so the cached project does not depend on what was called later, and `import.seeds` counts them apart from what analysis found.

- **The file is `address<TAB>function[<TAB>name]` or `address<TAB>code`, `#` for a comment, and anything else refuses with its line.** It is
  `<journal>/<sha>.seeds.tsv` by default or `seedFile` by name, and its hash joins the import's identity. The default file is read when an import
  happens and not compared on a reopen, since adding to it is how a later import gets better. A named file that differs is refused, as the caller
  has asked for something the store does not hold.
- **Labels and entries are not kinds.** A journal replay already puts labels back, and `entryPoint` already names an entry.
- **What goes in the file is the caller's.** Comparing an older store's functions with a fresh import is a judgment about two versions, and
  a
  name-only comparison misses what a script did on the side.

**A wiped store comes back under the placement it had.** The journal's import line now holds the placement, with the counts below. Opened with
nothing stated, a program with no store takes that placement instead of asking, and says so in `placement_from_journal`. What the caller states
wins. A format 1 journal has no such line, and an old store's placement cannot be recovered from it.

**A rebuild is compared with the last one: built here.** Repeated imports gave byte-identical function and instruction sets, and up to 2 of
128,264
references differing on a writable block. So the import line records `instructions` and a `function_entries` digest, and `replay_markup`
answers a
`baseline` comparing the last two import lines exactly on those. References are not compared, as they would report noise as drift.

**Call coverage: built here, as counts, largest hole first.** Indirect call sites with no reference were 16 of 4,280 (0.4%), but 495 (11.6%)
sat
outside any function, and 491 of those had a call reference the graph could not attach to a caller. An empty callers list was wrong in 248
of 249
functions. So `function` and `call_graph` answer `unattributed_call_refs` and then `unresolved_call_sites`, from a new `GetFlowGaps` RPC. A
whole-program walk took 79-429 ms and a per-function one 59-120 ms, which gives no reason for a request flag. Zero does not mean complete,
and the
description says so: nothing here can count a call nobody has found.

**Jump tables: no verb, a count.** On a writable block the decompiler recovered 0 of 4 real switch tables and left 65 of 88 case targets undecoded,
spending 32 of 41 s of analysis on it, and read-only code recovered them all, so the repair is the memory plan. `survey_program` answers
`unresolved_computed_jumps`, and when it is above zero a note names a writable block as the first suspect.

**What a script did: built here, as a report and never as intent.** Renames, comments in all five slots, labels and references carry
address, old and
new in their change records. No record carries an actor: 20 intended functions gave 169 records, and analysis in response added 526 more. So
`run_script` listens around the script and answers `effects`, also on its `script_result` line, which now fills `changed`: counts by event type,
exact rows for renames, comments, labels and functions, and signatures read back at the end, as a signature change takes several records and
none
holds a value. A rollback, an undo, a script with events off and a new block all leave only `RESTORED`, so `effects_complete` is false
whenever it
appears, and the rows may name edits that did not stand and miss some that did. Replay does not read these lines as intent, and D84's refusal
stands until a later decision says otherwise.

- **It departs from the measured design on one point.** The measurement proposed buffering until the transaction ends and discarding on
  abort. A
  program opened for writing here holds one transaction for its whole lifetime and nothing opens another around a script, so there is no
  end to wait for, and a script that throws leaves its edits standing. The rows of a failed script are therefore kept, on
  `GhidraScriptFailedException.Effects` and on the line, and the journal says the run ended in `error`.

**Rejected or closed, each with its measurement.**

- **No no-return repair.** On 8 program variants, 0 functions were flagged no-return and 0 flagged functions held a RETURN p-code op; a
  planted flag
  was counted, proving the counter sees one, and disabling the analyzer changed nothing. No verb, no import step, no survey count. Another processor
  would need its own count before reopening this.
- **No Version Tracking and no address map.** Automatic Version Tracking carried planted markup for 1,462 of 1,611 functions in 7 s, 1,423 right
  against the ground truth, 0 wrong and 39 unjudged. It needs two programs open in one JVM, which D3 does not offer, so a later surface
  needs its own
  lifecycle decision. Replay stays keyed by content hash and address and grows no matcher. D84's fold is already pure, so a map could be applied
  before it.
- **Nothing on Function ID or BSim.** Neither answered a question this project has.
- **`code_hash` needed nothing further.** A mask over PC-relative operands and flow targets kept 1,201 of 1,205 moved functions equal where
  the older
  mask kept 26: D57 built it. The measurement left open whether literal values should enter the hash, and D57 had settled that without
  measuring it,
  as a literal load's value was never in the text.
- **Nothing on network behavior.** Three new tools were checked before they saw data, and that is a practice and not a feature.

## D86 — where a reply read clean and the program was wrong

**Accepted (supersedes D84's "Otherwise it goes on `Eol`" where a later comment names a slot, and D85's "The seeds ... `import.seeds` counts
them" where
a seed's name landed on a function analysis also found).** An independent attack on D84 and D85, over the wire on small real images, found
five places
where a dry run or an open answered clean and the program said otherwise. Each now has a test seen red first.

**A format 1 comment and a later comment at one address were two places.** The key held the slot and format 1 has none, so a replay wrote
the old words
into a guessed slot beside the new ones. The later line's `old` is the only evidence left. Holding those words proves its slot was their
place, so
they are superseded like any replaced value. Anything else may mean another slot or a store rebuilt in between, and no line tells those
apart. Such a
line stays contested: a slot holding its words still recovers it, and with its words in no slot it is a `failed` row with reason `slot_ambiguous`,
and nothing is written.

- **Letting any later slotted line replace it was rejected,** as a format 1 comment in another slot would then leave a rebuild without a word.
- **The attack expected `existing` on that row, and that stayed refused.** A program holding none of a line's words does not carry its
  journal, and
  `existing` would say it did. A `comment` call stating the words in a slot settles the row.
- **The guessed slot was not compared either.** It overwrote words nobody had recorded, against D84's one rule, and is now a conflict like
  any other.

**A named function seed on a function analysis also found kept analysis's name.** The reply counted it `existing` with no row. A name in the
seed file is the
caller's word on what a function is called, whoever found the function, so it is applied and counted `named`. A name something had chosen
gets a row in
`replaced_names`, as nothing else records it. A placeholder gets only the count, or a long seed file would fill the reply.

**A type's bytes run past its first one.** Replay looked for an instruction at the type's address, so `uint` two bytes before a function's
entry predicted
a clean write and the real run took the entry with no row. `PreviewDataType` (B29) reads the whole range, and the row names the lowest
instruction. Defined data
past the first byte is the same case, with reason `data_in_range`. Both stay D84's conflict: the journal wins by default and `keep_program`
leaves them. The
dry run now also fails a type that cannot be resolved, which D84's note left to the real run.

**A default name can hold the address's space.** `FUN_code_0020` missed the fold's pattern and read as stated, so a dry run said `applied`
and the real run was
refused as a placeholder name. The fold now compares the name with the line's address. A wider pattern was rejected: `FUN_other_0020` is a
legal name that
someone chose.

**A wiped store rebuilt without its named seed file.** The journal's line held only the digest, and the open that read it back overwrote
that with null, so
a different program came with a reply reading as a faithful rebuild. The line now holds the full path as well. A rebuild with nothing stated
reads that file
again, and a file that is gone or changed refuses the open with its path and digest. Nobody asked for another program, and everything after
a wrong import
succeeds. Stating the placement is the way out, as that is a request of its own.

- **Rebuilding anyway with a warning was rejected for a named file,** since the store would stay wrong and every later open would be quiet.
- **A default file keeps D85's rule** that adding to it is how a later import gets better, so it opens, and `import.warnings` says the
  digest moved.

## D87 — of two types in one journal that overlap, the later line stands and no conflict is reported

**Accepted (narrows D86's "Defined data past the first byte is the same case").** D86 compared what a type takes with the program alone, so
a journal
holding `ushort` at A+2 and then `dword` at A read its own first line as someone else's data on a rebuild. The dry run said `applied`, the
real run said
`conflict`, and `keep_program` left the journal's last word out. A replay after that was not quiet either, as the `ushort` line then found
the `dword` in its way.

What a type takes is now looked up among the journal's own `set_type` places, by type and address. A place later in the pass is what took
this one, so this
one counts `existing`. A place earlier in the pass is the line this one followed, so the write goes with no row. Data the journal did not
place stays
`data_in_range`, and that includes another type at one of its addresses.

## D88 — an import's references follow only the stubs analysis made thunks of it

**Accepted (narrows D39's "makes D2's claim true on an ELF").** D39 reaches the calls behind a stub through
`Function.getFunctionThunkAddresses` on the import, so a stub counts only where analysis made it a thunk of the import.
That covers the PLT stubs D39 measured, not every stub an ELF can have. An attack on D39 on 2026-11-02 reported two where it
does not, a RISC-V PLT and an AArch64 one built with `-z pac-plt`, and found the real call sites missing there with no notice;
that report was not measured again here.

Each row returned is still true: the stub does reach the import, and its callers are one `xrefs` away. What was false was
the promise that the rows are all of them. The `imports` and `xrefs` descriptions and the changelog now say which stubs
are followed, and that `xrefs` on a stub's address goes on where the trail stops. Following any jump into an import's slot
was not taken: it would need a pattern per processor, which is the analysis this server leaves to Ghidra.

## D89 — an exit can wait out the host's shutdown timeout first

**Accepted (corrects D42's "Exit takes up to the ten seconds `GhidraServer` gives a busy JVM").** An attack on D42 on
2026-11-02 found a case it did not count: an edit already sent to an engine that will not answer does not end when the host stops,
so the exit first waits out the host's shutdown timeout, 30 seconds by default, and then the ten-second release. It took
about 40 seconds there. It still exits, and the project lock is freed, so nothing D42 protects is lost; what was wrong is
the bound a harness may read from it. A harness that kills a server after ten seconds should allow forty.

## D90 — the tool is on the stable ModelContextProtocol 2.x

**Accepted (supersedes D8).** D8 pinned 1.4.1 because 2.0 was a preview, and a preview's churn was not worth taking on. 2.x
has had stable releases since, and the tool moved to 2.3.0 with every other dependency when it went to `net10.0` only. What
stands from D8 is the rule: one central pin in `Directory.Packages.props`, moved deliberately and to a stable release, and a
move is checked against `tools/list` from a real server process, because an attribute the SDK ignores still compiles.

## D91 — D19's case is a raw 8 KB SH-2 image, with no device named

**Accepted (supersedes in D19: the device its first sentence names).** D19 opens with the report as it came in, naming the
device the image was read from. Nothing in D19 turns on that device, and this repository names none of its consumers'
domains: the case is a raw 8 KB SH-2 image with no container. D19's decisions stand as written.

## D92 — the host is the empty builder: nothing watches the working directory, nothing reaches the event log

**Accepted.** `Host.CreateApplicationBuilder()` brought two things this server never asked for, and each cost something in
use.

The first is `appsettings.json` with `reloadOnChange`, which sets up a `PhysicalFilesWatcher` over the content root, and that
root is the working directory, recursively. The server reads no settings file, and the watcher took it down twice in one day:
an `ArgumentOutOfRangeException` from `OnFileSystemEntryChange` under `OnRenamed`, on a pool thread, so nothing could catch it,
and a crash dialog that kept the dead process and its client waiting. The Application log has it as `.NET Runtime` event 1026.
What can trip it, shown by calling the package's `OnRenamed` with a crafted event: a rename that arrives with no new name makes
`FullPath` the root, each entry's old path is then computed by cutting one character too many, and under a one-letter
directory that leaves `\child`. `Path.Combine` takes that as rooted, the path comes out shorter than the root, and
`Substring(root.Length)` throws with the same frames. Six threads renaming under a working directory for two minutes, with
such a directory in it and moves in and out of it, did not make the kernel deliver that event, so the file system never showed
the crash on demand, and the tests are on what the host holds.

The second is the `EventLog` provider, which at Warning and up filed each failed tool call in the Windows Application log with
its arguments and paths: an agent's every refused call, kept by the machine, from a tool that otherwise leaves nothing beyond
its store and journal.

The empty builder has neither. What else went with the default, and why none of it is missed:

- **The log level stays Information.** That default comes from `AddLogging`, which the empty builder still runs, and not
  from configuration.
- **`Logging__*` and `DOTNET_*` variables are no longer read as configuration.** Nothing documented or set them. A level is
  changed in the code. The runtime still reads its own, such as `DOTNET_ROOT`.
- **The environment is always `Production`,** which it was unless `DOTNET_ENVIRONMENT` said otherwise, and nothing here reads
  it. Development would have added scope validation and user secrets.
- **The content root is the dll's folder and not the working directory,** and nothing here reads it. The store, the journal
  and the program paths come from `McpOptions`.
- **The `Debug` and `EventSource` providers go,** so `dotnet-trace` no longer sees this server's log lines. Stderr has them
  all.
- **`ConsoleLifetime`, `HostOptions` and the stop on a closed client belong to the host itself** and do not depend on the
  builder, so the exit D42 and D89 describe is unchanged.

## D93 — `define_function` says where decoding stopped, and the bookmark stays

**Accepted (adds to D68 and D74).** A flow that runs into a word no instruction encodes, into defined data, or out of memory
ends the new function short of that place. The body the reply gave was accurate, but it reads like a whole function, and
Ghidra's only record of the stop is an Error bookmark, which a caller had no reason to look for. A refusal would deny a real
function whose start is sound, so the reply carries `decoding_stopped` instead: each place the function's own flow went on and
decoding could not follow, with the bookmark's comment as its reason, and empty when the flow ended in code.

- **The bookmark stays where Ghidra put it.** It is the program's own record, which Ghidra's tools read, and the reply only
  points at it.
- **Where the bookmark is.** Measured on SH-2 with Ghidra 12.2 (2026-11-03): on the address the next instruction would have
  started at, for a word that does not decode and for data there; on that same address for data in the delay slot of a branch
  it could not place, with the data's address in the comment; and on the instruction that flowed on when the place is outside
  memory. So the scan reads the Error bookmarks at each place an instruction of the body flows to, by fall-through or by jump,
  that holds no instruction, and on the instruction itself when the place is outside memory. `at` is the place either way.
- **Calls and a delay slot's fall-through are not followed.** A callee that fails to decode does not cut this function short.
  After a delay slot the fall-through is the branch's to state, and after a return there is none, so an Error bookmark on the
  word after a function belongs to something else.
- **A bookmark older than the call counts.** The place holds no instruction either way, so decoding stopped there, whoever left
  the bookmark first.

## D94 — `run_script` on a read-only program says its changes will not be saved

**Accepted.** A script's change on a program opened read-only reads back like any other, `unsaved_changes` stays false, and
the change goes with the JVM on an eviction, a close or its death, with nothing said at any of them. The reply is the one place
a caller can be told, so it carries `writable`, and on a read-only program a `notice` that what the script changed will not be
saved.

- **No refusal.** A script that only reads is the common case on a read-only program, and what a script will change is not
  known before it runs.
- **No dirty mark.** A read-only JVM cannot save, so the mark could never clear and would pin the program in the pool for
  changes nobody can keep.

## D95 — D68's list of refusal codes should include `conflict`

**Accepted (corrects D68's "A refusal is a normal reply with a code" list).** D74 added `conflict` and left D68's list as it
was, so that list reads as every code there is and leaves out one the server returns. The full set is `not_in_memory`,
`no_bytes`, `unaligned`, `already_a_function`, `defined_data`, `inside_instruction`, `undecodable`, `conflict`,
`name_refused` and `not_a_function`. The XML doc of `DefineFunctionOutcome.Refusal` and the proto comment on
`DefineFunctionReply.refusal` had copied D68's list, and a test now holds them and the tool's description to the codes the
server's source passes as refusals. The reasoning of D68 stands.

## D96 — a script that throws on a read-only program gets D94's notice too

**Accepted (adds to D94).** D94 put the notice on the reply of a script that ended. A script that throws comes back as a
failure, and its text was the throw alone, though what it did before the throw stands: nothing around a script rolls it
back, so on a read-only program that change is in memory and will not be saved, as an ended script's is. The failure now
carries the same notice after the error, and the tool's description says so.

- **Only once it has started.** A script that does not compile or is not found changed nothing, and its failure carries no
  effects, which is how the tool tells the two apart.
- **No `writable` field.** A failure is text, and the notice opens by saying the program is open read-only.

## D97 — `server_info` reads the java a start would run, wherever it was found

**Accepted (amends D54, whose "nothing runs a process" stands).** D54 read the JDK only through `JAVA_HOME`, so a java
found on `PATH` was `unknown`, with the remedy "Set JAVA_HOME so this can be read." A client that starts a stdio server
with only part of the user's environment, as one built on the reference TypeScript SDK does, gives the server no
`JAVA_HOME`. The server then ran the first java on `PATH`, a 32-bit Java 8 an installer had put there, which refused the
8192 MB heap ceiling and exited before listening, and `server_info` pointed at a variable the machine already had.

- **The client decides, and the check asks it.** `GhidraServer.LocateJava` is the one place that picks the java, and
  the launch runs its answer, as D54 has `Locate` for the server. It searches `PATH` itself instead of handing a bare
  name to the OS, which on Windows would first try the app's folder, the working folder and System32; no JDK Ghidra
  accepts installs itself there, and only a search here can say which file a start will run.
- **Read, not run.** The version is `JAVA_VERSION` from the runtime's `release` file, found through any link to the
  executable. A launcher copied out of its runtime has none, and on Windows says its version in its own resources
  (`8.0.5110.33` for a Java 8 launcher). The architecture is the machine field of the executable's PE header, which is
  what the OS loads, else `OS_ARCH` in the release file. Running `java -version` would read every java alike, and would
  break D54's contract that `server_info` starts nothing.
- **A 32-bit java fails the check.** Ghidra asks for a 64-bit JDK, and a 32-bit JVM cannot reserve the default heap.
  A java whose files say no version stays `unknown`, as D54 keeps it apart from `failed`.
- **The hint about the environment comes from the host, at the start.** The client names the java and what chose it;
  only the MCP host knows that a client started it, so `SessionManager` adds which of `JAVA_HOME` and
  `GHIDRA_INSTALL_DIR` neither a flag nor its own environment gives. It names no client: the class is any client that
  passes on a fixed list of variables.
- **Declined: a typed start exception.** The host appends to whatever the start throws, apart from a cancel, so a
  consumer catching `InvalidOperationException`, `TimeoutException` or `Win32Exception` from `StartAsync` sees the same
  types, with the java named in their messages.

## D98 — an open refused for a held project names its holder

**Accepted.** Ghidra's refusal was "LockException: Unable to lock project!", and its lock file names a user, a host and a time,
no process. Two servers on one store, as two agents' on one machine, could not tell who held a project, whether that process
was still there, or what to end.

- **A marker beside the project, `.holder`,** written on every open, the first and each resume, by the server that opened it:
  its pid and start time, the JVM's pid and start time, the machine, when, and whether writable.
- **Not deleted on close.** A process that dies cannot delete it either, so its truth cannot rest on being there. A refusal
  checks whether the recorded JVM is running with the recorded start time, which a later process that took the pid does not
  have, and says which of four cases it is: both running, the JVM gone (something else holds the project), the server gone
  and its JVM still holding it (the process to end), or another machine (whose processes this server cannot see).
- **Ghidra's lock file quoted too,** as a process other than a GhidraSharp server, Ghidra's own UI among them, writes no
  marker.
- **Rejected: deleting a stale lock on the spot.** Heal already clears a lock whose owner is gone (D48); one held by a live
  process is that process's, and the refusal says which one.

## D99 — a held project is read through a copy, not through Ghidra's lock-free view of it

**Accepted.** A project another process holds could be read only once that process let go.

- **A copy.** `snapshot: true` copies the `.gpr` and `.rep` into `snapshots/<sha prefix>.<server pid>.<time>` in the store,
  under the import lock, and opens the copy read-only under the program's usual `program_id`. A save the holder makes during
  the copy shows as a changed file list, and the copy is taken again, three times at most.
- **Rejected: Ghidra's view.** `DefaultProjectData` opened as not writable takes no lock, and reads the holder's live buffer
  files. A reader holding a file the holder's save replaces can fail that save on Windows, so the reader would cost the holder
  the work it was saving.
- **No journal line from the copy.** The journal is the project's, and the holder writes it meanwhile: a `run_script` line
  from the copy among the holder's lines would read as a script run on the project and saved with it. Nothing done on the copy
  can reach the project, so nothing it does belongs there.
- **An open without `snapshot` is refused while the copy is open,** rather than handed the copy: the copy has the program's
  `program_id`, and nobody should take it for the project.
- **Deleted on `close_program` and on shutdown,** after the JVM has gone; a copy whose server died is deleted by the next
  snapshot taken, once its pid is gone or belongs to a process started after the copy.
- **A program this server has open is returned as it is,** as a copy is for a project held elsewhere.
- **One whose JVM this server let go gives way to the copy when another process has the project.** A suspended session, or
  one whose JVM died, is resumed first, since the project may be free. Returned as it was, its resume met the holder's
  refusal, whose advice is `snapshot: true`, so the advice led back to itself. A resume refused as held ends that session as
  `close_program` would, writing the journal line for a dead writable JVM, and the copy takes its `program_id`. A death of that
  JVM nobody has been told of goes to the copy, so the open's `jvm_death` still says what it took. Rejected: a refusal that
  says to `close_program` first, which is one more round trip to the same place.

## D100 — an open under a running script leaves the counts out

**Accepted (adds to D33).** `open_program` asks the program for its counts, since a script may have defined functions since
the import (D33). A script holds the engine until it ends, so that open waited for the script.

- **Left out, with `not_counted` saying why,** rather than the last count known: a count from before the script would read as
  today's, which is what D33 stopped.
- **Not a wait with a timeout:** whatever the bound, the answer is the same as without one, later.

## D101 — `xrefs` and `find_strings` name the function a reference sits in from one function list per reply

**Accepted (as `anchors` names a reference's function, D62).** The next question about a reference's `from` is nearly
always which function it is in, and the reply gave only the address, so a reader asked once per row. The MCP server now
resolves each `from` against the bodies of one `ListFunctionsAsync` per reply, through `FunctionIndex`, as `anchors` does.

- **What it costs, measured.** On Ghidra 12.2's own Linux `decompile` executable (3,505,696 bytes, 9,380 functions after
  analysis), on 2026-11-12, a throwaway integration test opened the file with `ToolBench.OpenAsync`, called
  `ListFunctionsAsync` three times, then on the same address timed `GetReferencesToAsync` alone against the `xrefs` tool,
  three times each. `ListFunctionsAsync` took 152 to 216 ms and building the index 19 ms. `xrefs` on the import with the
  most references, 10,219, took 150 to 193 ms against 8 to 12 ms for the references alone; on a function entry with 6
  references, 113 to 158 ms against 1 ms. The list is the added cost, about 0.15 s per reply at this size, and it grows
  with the number of functions.
- **Paid only where a row will show it.** An `xrefs` reply with no row on its page, and a `find_strings` page with no
  reference, list no functions.
- **Not chosen yet: the server fills the function in.** `getFunctionContaining` in the JVM for each reference would
  need no list, but it adds two fields to `Reference`, which every reference RPC returns, and changes the engine and the
  client. It is the way to go if a program with many more functions makes the list too slow.
- **`from_function`, not `containing_function`.** An empty `xrefs` reply already uses `containing_function` for the
  address asked about (D60, D64), and with `to` a row's function is the referrer's, not the target's.
- **`find_strings` lists the functions beside `xref_from`, not in it.** The address list reads as it did, and a string
  read twice in one function names that function once. `xrefs_outside_functions` is left out at zero, so a row with
  none reads as before.
- **D62's way on now names the function.** D62 left a cut `anchors` target to `xrefs`, "whose rows do not name the
  calling function"; they do now, and the `anchors` description says only that `xrefs` takes one address per call.

## D102 — `find_strings` says how many defined strings it read and which blocks hold none

**Accepted (adds to D61).** An empty `find_strings` was read as "the text is not in the program" where the text sat in
bytes Ghidra never made a string of. The search reads only defined strings, so its absence now says how many it read,
which loaded blocks hold none, and that `find_bytes` with `text` reads the bytes.

- **The list is no map of undefined text.** A block with one defined string is left out, and undefined text sits beside
  defined strings as readily as in a block with none. On Ghidra 12.2's sample
  `docs/GhidraClass/ExerciseFiles/WinhelloCPP/WinHelloCPP.exe`, driven through the MCP tools on 2026-11-12, the PE
  loader defined 16 strings in `.rsrc` (`find_strings` with no substring, addresses 0x411000 to 0x41cfff), and
  `find_bytes` with `text` "Hello" in `utf-16le` matched at 0041ccc0 in `.rsrc`, where no string is defined; the miss
  listed `Headers` and `.text`, not `.rsrc`. So the scope names no kind of text as unsearched by where it sits, and says
  that a block left out can hold such text too.
- **Only the blocks `find_bytes` walks.** The list points the caller at `find_bytes`, which skips a block that is not
  loaded, a mapped one and an uninitialized one, so the list leaves those out. On the sample
  `docs/GhidraClass/ExerciseFiles/Advanced/animals` (ELF), before this, the miss listed `.symtab` and
  `_elfSectionHeaders`, which are not loaded; `find_strings` "GCC:" found `.comment::00000000`, and `find_bytes` with
  `text` "GCC:" found nothing, naming `.comment` under `skipped_not_loaded`. After it the miss lists 24 loaded blocks and
  neither of those two. `find_strings` still reads the defined strings of a block that is not loaded.
- **Zero strings read is no answer.** With no defined string the scope says the search is no evidence either way,
  rather than the usual "does not prove the text is absent".
- **The blocks only when the search read them all.** A search cut short stopped before the later blocks, so naming
  those as holding no string would be wrong; it names none.
- **On the client too.** `StringSearch` carries both, so a caller of the library sees what the tool sees.

## D103 — `find_bytes` finds text, written in an encoding the caller names

**Accepted (adds to D69).** Finding text outside the defined strings meant writing its hex by hand, and UTF-16 by hand
is where a byte goes missing. `find_bytes` takes `text` and `encoding` instead of `pattern`.

- **No terminator and no byte order mark.** A string stored with a length prefix has no terminator, and a terminated
  one still matches without it.
- **`ascii` by default, refusing what it cannot write**, rather than writing a replacement byte the caller did not ask
  for. `utf-8` is there for text outside ASCII. A lone surrogate is refused for the same reason.
- **`ignoreCase` masks one bit of an ASCII letter only.** Bit 0x20 tells a letter's two cases apart and matches exactly
  those two; on any other byte it would also match a different character, such as `@` and a backquote.
- **A mix is refused, not ignored.** `pattern` and `text` together, or `encoding` or `ignoreCase` beside a hex
  `pattern`, read as if they changed the bytes searched.

## D104 — an address no function holds is refused with what is there

**Accepted (extends D60).** `function` at an address in code no function covers answered `GetFunction failed: no
function found at address`, which reads as a dead end, where on a raw image it is the usual find and `define_function`
is the next step. D60 made `DescribeAddress` the call that answers what `GetFunction` has to fail on, and these tools did
not ask it.

So `function`, `decompile`, `function_fingerprint` and `call_graph` ask `DescribeAddress` when the lookup fails on an
argument shaped like an address, and refuse with what is there. Decisions inside it:

- **A refusal, not a reply.** Each tool was asked for a function and has none to give; a reply would need a second shape
  that every caller reading `entry` has to tell apart. `decompile` refuses an import the same way.
- **`DescribeAddress` grows `code_unit` and `code_unit_start`**, rather than the host composing `GetInstructions` and
  `GetDataAt`. Those answer for an instruction or item that starts at the address, so an address inside one read as
  undefined bytes, and only the server can place an address.
- **The engine's failure stands wherever the address does not settle it**: a text the server cannot read as an address,
  or a function that holds it after all. Its message says that better than a description could.
- **A name tried first is named too.** `dead` that names no function is also read as address `0xdead`, and the refusal
  says both, so a caller who meant the name does not read about an address alone.

## D105 — a listing that starts past its address says how far

**Accepted.** `listing` outside any function reads in address order from the next instruction at or after the address,
however far on. Asked for an address in undefined bytes, it listed code hundreds of bytes on with nothing to say the
first row was not the address asked for. Decisions inside it:

- **The server counts the bytes skipped**, in `InstructionsReply.skipped_bytes`, as with `next_address` in B17: where
  addresses count words the printed numbers do not subtract to a byte count, and only the server can place an address.
- **`optional`, unset where it does not apply**: a read of a whole function, whose first row can lie below the address,
  and a read that found nothing. 0 says an instruction starts at the address, which an unset field could not.
- **A new client call, `ReadListingAsync`**, rather than changing what `GetInstructionsAsync` returns, which would break
  every caller for a count most of them do not need.
- **The host says it only when the first row moved**: `first_row_at`, `skipped_bytes` and a notice that says what is at
  the address, from `DescribeAddress`. A listing from an instruction carries none of them, so their presence is the
  signal.

## D106 — `data_at` reads bytes as a type without defining it

**Accepted.** `data_at` on undefined bytes gave one byte of type `undefined`, so the value of a dword there took
`read_bytes` and arithmetic by hand, or `set_type`, which writes to the program and is markup the caller did not mean.
Decisions inside it:

- **A field on `GetDataAt`, not a new RPC.** The reply is the same item; only where its type comes from differs. A new
  RPC would repeat `DataReply` for one string.
- **The engine reads through a buffer over memory**, sized and refused as `ApplyDataType` sizes and refuses (unknown
  type, no length of its own, past the memory there), so a reading and a later `set_type` agree on length. Bytes that
  are not all initialized are refused too: Ghidra's value for them is `??`, which reads as bytes that are there.
- **`defined` is false for a reading**, whatever the program holds there, because the item is not in the program. The
  host says what the program holds on the bytes in the notice, so a dword read over a float does not pass for the
  program's dword. It asks `PreviewDataType`, which walks every byte the type would cover from the unit straddling its
  start, and not a second `GetDataAt`, which answers only for an item that starts at the address: a read inside an
  item, one that runs into an item from below, and one over code all came back as "no data item" that way.
- **A client call of its own, `ReadDataAsAsync`**, which refuses an answer from a server older than the field: that
  server ignores the type and answers with the program's item, and every such answer is either defined or has no type,
  which a reading never is.
- **`GetDataAt` on undefined bytes says `defined` false**, as its contract always said. The engine passed `true` for
  every item the listing returned, and the listing returns an item of type `undefined` for bytes nothing defines.
  `MarkupReplay` already treated an `undefined` type as nothing there, so it reads the same.

## D107 — a listing row names the stack variables it refers to

**Accepted.** `function` gives a local as `local_8` in `Stack[-0x8]:4`, and `listing` gives the instruction that reads
it as `MOV EAX,dword ptr [EBP + -0x4]`. The two offsets count from different places, the frame pointer and the stack
pointer at entry, so tying a row to a local took the frame setup worked out by hand. Decisions inside it:

- **A field of names, not the text redrawn.** Ghidra's own listing draws `[EBP + local_8]`, but the text is what
  `function_fingerprint` hashes and compares across programs, whose variables are named apart, so names in it would
  make the same code hash unequal.
- **Names from the stack references analysis recorded**, looked up in the frame of the function holding the row, so
  the name is the one `function` gives, parameters included. Where analysis recorded none, the field is empty: it says
  what analysis tied, and not that the row does not touch the stack.
- **Left out of a `listing` row that refers to none**, as most rows do, so a long page does not carry an empty field on
  every row. The row is a record for that, `ListingRow`, and the rest of its fields are as they were.
- **Not the frame offset on each local** instead. The offset is in the storage text already, and turning it into the
  register-relative offset the text shows needs the frame setup, which analysis knows only through these references.

## D108 — `function` with `detail` `calls` lists what a function calls, reads and compares against

**Accepted.** Finding what a function does took `decompile`, whose text is long and costs the decompiler, or `xrefs`
`function`, whose rows give addresses alone: no name for a call target, no text for a string, and no constants at all.
`function` with `detail` `calls` gives the three without the decompile. Decisions inside it:

- **Composed in the host from calls that exist**, `GetFunctionReferences`, `GetSymbolsAt` and `GetDataAt`, and not a
  new RPC: each answers one of the questions already, and a new RPC would repeat their replies.
- **Grouped by place**, with every `from` that refers to it, in the order the body first refers to it, so a callee
  called ten times is one row.
- **A stack reference is left out of `data`**: it is a local, which `function` `full` and `listing`'s
  `stack_variables` name already, and its place is a frame offset, not an address another tool reads.
- **The first 100 places are named**, two calls each, and the rest are listed unnamed with a notice, so a function
  that calls hundreds of places neither pays for all of them nor loses names without a word.
- **Constants come from the engine, on each instruction**, `Instruction.constants`, because only it knows what an
  operand's pieces are: a scalar with a register beside it is a displacement, `[EBP + -0x4]` or `@(0x10,pc)`, and one
  whose operand analysis made a reference from is an address, already in `calls` or `data`. Every other scalar counts,
  a stack adjustment such as `ADD ESP,0x8` included: telling an adjustment from a value takes the frame, and a reader
  sees what it is from the row. The text is as the listing prints it, so a constant can be searched for there.
- **An imported function is refused**, as `decompile` refuses it: its entry is not in memory, so there is no body to
  walk, and the engine's own failure there does not say why.

## D109 — a correction line names the slot a format 1 comment held

**Proposed (supersedes in D84: "Otherwise it goes on `Eol`", for a comment a correction names).** A format 1 comment recorded no
slot. D84 has a replay find its text in a slot (`slot_recovered`) or put it on `Eol` with `assumed`, and a later comment at the
address that does not say it replaced the text leaves it `slot_ambiguous`. Both fail a journal whose store was rebuilt after the
slot was read off it: the text is no longer anywhere to recover, and what was learned has no place to go, because no line is
rewritten.

- **A line of kind `correction`, `of: comment`, with `address` and `slot`, settles it.** The fold moves the format 1 comment
  standing at that address to the named slot, contest cleared, and a replay treats it as stated there. A correction where no
  format 1 comment stands is a record and does nothing.
- **`slot` is read as the `comment` tool reads `commentType`:** a name, in any case, kept in the server's spelling. A replay
  parses the slot ignoring case, so a second spelling kept as written would be a second edit of the same slot, and by
  default its older text would be written over the newer. A `slot` that is no name, `"1"` included, which `Enum.Parse` would
  take, is a record and settles nothing; the comment replays as a format 1 one.
- **Read from any `actor`, written by none of the server's tools.** Whoever learned the slot appends the line; the server has no
  way to learn it that a `comment` call stating the text in its slot does not already give.
- **A comment already in that slot keeps whichever of the two lines is later,** with the other's text as its past, so finding
  that text is not a conflict. Only a time both lines state puts the format 1 line after the other; in any doubt the slot's own
  line wins.

Rejected: reading the slot only from a live store (`slot_recovered`) and keeping such lines as notes. Then a journal can carry
what it learned and still replay a guess.

Left **Proposed** on two counts. No test has both lines state a time with the format 1 one the later, so the branch where it
wins is unrun. And which of two corrections naming one address wins is not decided: the fold takes the first, which moves the
comment, and the second finds no format 1 comment there to move.

## D110 — a save the journal cannot record is not sent, and one whose JVM died while it waited writes no line

**Accepted (adds to D49).** D49 has a save write `save_attempt` under the turn before the RPC, so a save cut off reads as unknown
rather than lost. Two cases around that line were left open:

- **The line costs the save when the journal refuses it.** On a read-only or full journal volume, or with another process holding
  the file shut, `save_program` sends nothing and saves nothing, since the journal must know a save may have landed before one
  can. Its error begins "Nothing was saved" and says why, where the bare I/O error read as a save that failed on its way and may
  have half landed.
- **A save that waited for its turn while its JVM died writes no line**, because that JVM cannot save, and the line would make
  what went with it read as unknown instead of lost. The save fails as any call on a dead JVM does.

## D111 — `anchors` keeps a target that does not fit for the next reply

**Accepted (amends D62, on the row cap's cut).** D62 let the row cap cut whichever target was being listed when it filled, so a
target with 600 references after one with 600 gave 400 rows, and the way on to the other 200 was `xrefs`, one call per address,
whose rows named no calling function until D101. Now a target that does not fit after the rows already in the reply is not started: `next_target_offset`
points at it, and the next reply begins with it whole. Only a target that alone runs past the cap is cut, and its way on is
still `xrefs`, as D62 says.

- **A reply can hold fewer than 1,000 rows** with more to come. The notice names the target held back and the `targetOffset`
  that starts with it, so a short reply does not read as the end.
- **A row can come again.** `references_listed_earlier` holds within one reply. A reference found under a target in one reply and
  under another in a later reply is in both. The description says so, so a caller summing rows over replies knows the sum counts it
  twice.
- **D62's 4,861 rows are a sum over replies**, with any row found under targets of two replies counted twice. They were not
  measured again for this.

## D112 — a search that meets a function with no code at its entry is unknown

**Accepted (supersedes D56's "Mid-walk the same shape still reads as a leaf").** A function with nothing decoded has no edge out,
as a leaf has none, so a search that ran out of edges through it answered `not_reached` about calls nobody can see. Such a search
now reads one instruction at the entry of each function it reached with no edge out, other than imports and the start, which D56
already reads. Where no instruction stands at the entry, `goal_status` is `unknown`, `stopped_by` is `not_disassembled`, and
`functions_not_disassembled` names them, nearest first; a start with no code is named there too.

- **Only a search that ran out of edges pays.** It is the one answer that would claim those functions, and a search that reached
  its target or stopped at the depth says nothing about them. The cost is one call per function reached with no edge out, which
  D56 judged too much per row; it is paid only here, and not on `down` and `up`, whose rows claim nothing about a far end.
- **The entry decides, not the body.** Asked for one instruction, the server reads the listing on from the address, so an entry
  with none gives the next instruction past it, and the check compares the address. A function whose entry is not decoded but
  part of whose body is still counts: its flow from the entry is unknown.
- Not measured on a large binary: how many functions a search that runs out of edges reaches with no edge out, and what the calls
  cost there.

## D113 — `not_a_function` keeps the code it decoded

**Accepted (amends D68's "A refused call writes nothing", for `not_a_function` only).** The checks before the first write cover
every refusal but `not_a_function`, which is Ghidra's `CreateFunctionCmd` failing after `DisassembleCommand` has decoded from the
address. The engine's `mutate` always commits, so that code stays, with the Error bookmarks decoding left, and the MCP host
writes no journal line for a refusal. The proto's `DefineFunction` comment, the `define_function` description and
`DefineFunctionOutcome` say so, and `RefusalCodesTests` holds each of them to except every refusal the engine's `defineAt` gives,
since that runs after the decoding.

- **Not cleared.** Clearing what `DisassembleCommand.getDisassembledAddressSet()` holds would make the promise true for the
  instructions, not for the bookmarks or the context. No input reaches `not_a_function` now, since the long name that did is
  refused earlier as `name_refused`, so a clear could not be seen working. When an input reaches it, that is the test to write
  first.
- A saved program can hold that code with no journal line, and a replay does not rebuild it.

## D114 — an import counts as finished by either marker, and the program's name comes from its project

**Accepted (narrows D43, and rekeys D19's check).** The `.program` marker held the one fact the store kept nowhere else:
what the program inside the project is called. Losing it made a whole project read as an unfinished import, which D43
could not tell from one, so `Heal` moved it to `quarantine/`, the next open re-imported, and the markup saved in the
project stayed behind in that folder. `ListProjectPrograms` now answers the name from the project itself, and the refusal
of a changed placement (D19) is keyed on the import having finished rather than on the name.

- **Either marker says the import finished.** The import writes `.program` and then `.import`. An entry from before
  `.import` existed has the name alone, and one whose name went has the record. With neither, the import did not finish,
  and `Heal` treats it as before.
- **The name comes from the project.** With the marker gone, the next open lists the project's programs and takes the one
  whose recorded SHA-256 is the entry's, or the only one there is. A program in a folder is opened by its path. The name is
  written back as the marker. Where neither rule picks one program, the open fails and says how many the project holds.
- **`.program` is still written.** A server before this one reads only that marker and would take an entry without it for
  an unfinished import, and a store outlives the server that wrote it.
- **`StoreEntry.ProgramName` is nullable**, and `list_store` gives null for such an entry: the store says what it holds
  without starting a JVM to ask the project.
- **A snapshot (D99) asks its copy for the name**, which holds what the cached project does, and writes no marker into an
  entry another process holds.

## D115 — an open whose name marker went takes the project before it reads it, and writes the marker after

**Accepted (narrows D114).** D114 read a lost name with `ListProjectPrograms` before the open, through Ghidra's lock-free
view, and wrote it back as `.program` then. Only the open after that learned that another process held the project, so the
held project was read, and its entry gained a marker, before the refusal D98 gives. D114 says no marker goes into an entry
another process holds.

- **Opened by the binary's hash** (`OpenProgram` with `program_sha256`, B33). The server takes the project's lock first, so
  a held project is refused with its holder named before any of it is read, and then opens the program that records the
  entry's sha, in whichever folder it sits.
- **The marker after the open,** from the path the open reports, in D114's form: the bare name in the root folder, the
  path in any other.
- **A snapshot opens its copy the same way,** and writes no marker. The MCP server no longer calls `ListProjectPrograms`.
- **The only program is no longer taken when none records the sha** (narrows D114's rule). The store's import records the
  sha in the program it makes, so a program that records another one was imported from another file. That open fails as
  any cached open Ghidra refuses does, with the entry's folder named, and the server's words name each program in the
  project with the hash it records.
- **Rejected: taking the lock with an open of the first program in the root folder, then listing inside it.** It opens a
  program that may not be the one, opens again when it is not, letting the lock go in between, and fails for a project
  whose root folder holds no program.

## D116 — a held project is still read through a copy: Ghidra's view fails no save, but it gets in the holder's way

**Accepted (narrows D99's reason for rejecting Ghidra's view).** D99 rejected the view because a reader holding a file the
holder's save replaces could fail that save on Windows. A save replaces no file: it writes the next version beside the last
and deletes the older ones, ignoring a delete that fails, and over 4500 saves with a JVM listing the project through the
view meanwhile none failed (B33). What the view did instead: in one run of 1000 saves it made 9 of the holder's deletes of
an old version fail and once came back without the program or its hash, and it writes a `versioned` folder into a project
that lacks one. The bridge's list no longer reads a held project for those reasons (B33), and they keep the view rejected here.

- **The copy stays.** A session reads its program for hours, which nothing measured. A view would hold the version it read
  all that time, past every save the holder makes, and those saves could not delete it. A copy costs the project's size
  once, and once it is taken nothing it reads is the holder's.

## D117 — a file under the old `<aa>/` folder is read among the flat file's lines, by time

**Accepted (narrows D40's "still read, before the flat one": the file is still read and never written, and its lines no
longer all come first).** This version writes only the flat file, and a session of an earlier version on the same journal
directory still writes the fanned-out one. Read whole and first, that file's later lines came before this version's
`import`, `writable_open` and `save`, so an edit made there after this version's import read as made before it, and an open
counted a saved edit as not in the project.

- **A merge by `ts`, not a sort.** Each file keeps its own order, so no line moves past another line of its own file, and
  the two are taken in turn by time.
- **The earlier layout's line first where the two times are equal,** which is the order D40 gave them.
- **A line with no time it can be placed by, a damaged one among them, stays after the line above it in its own file.**

`MarkupJournal.ReadAsync` reads the two files this way, and
`MarkupJournalTests.Lines_an_earlier_version_still_writes_under_the_old_fan_out_read_in_time_among_the_flat_ones` holds
it: the old file's comment, a torn line and a rename interleaved by time with the flat file's import, `writable_open`
and save, the torn line kept after the comment.

## D118 — `read_string` and `find_bytes` name encodings one way

**Accepted (amends D103 on the names `find_bytes` takes, and D32 on `read_string`'s `enum`).** `find_bytes` took `ascii`,
`utf-8`, `utf-16le` and `utf-16be`; `read_string` took `ascii`, `utf8`, `utf16`, `utf16le` and `utf16be`. Neither took the
other's spelling, so a name carried from one tool to the other was refused, and `read_string`'s reply named the encoding a
third way, .NET's `us-ascii`, `utf-16` and `utf-16BE`, of which `find_bytes` refused `us-ascii`.

- **One set, with the hyphen.** Both schemas advertise `ascii`, `utf-8`, `utf-16le` and `utf-16be`, the three UTF names as
  the IANA charset registry spells them. `find_bytes` takes `text` from this version on, and already used them.
- **The other spelling is taken too, as case already is.** D32 keeps matching case-insensitive and gives the `enum` one
  spelling; each tool now also takes a name with the hyphen or without. `read_string` in 0.7.0 had no `enum` and documented
  `utf8`, `utf16le` (or `utf16`) and `utf16be`, and those calls still work.
- **`utf-16` alone is little-endian in both tools,** as `read_string`'s `utf16` was in 0.7.0, so a name means the same bytes
  in either.
- **The reply's `encoding` is the advertised name,** so a name read off a reply goes to the other tool as it is.
- **Not every spelling in the `enum`.** Two spellings of each would read as eight encodings.

`TextEncodings.Canonical` is the one place either tool reads a name, through `NavigationTools.ResolveEncoding` and
`BytePattern.FromText`. `EncodingNamesTests` holds that every spelling reads as the same bytes in both,
`NavigationToolsTests.A_string_read_names_its_encoding_as_the_tools_take_it` the reply's name, and
`ToolsListTests.Each_option_advertises_the_values_it_takes` the two schemas, read from a real server process.

## D119 — a replay the journal stops recording stops writing, and what `not_a_function` decoded is not replayed

**Accepted (adds to D22 for a replay's lines, and to D113).** A replay writes first and journals after, as an edit does: a line
of actor `replay` holding what a write displaced, and the pass's own `replay` line. When the journal refused either one, the I/O
error was the reply, so a pass that had written read as one that had not, and its caller acted on a program that held the writes.

- **The reply is the report, and `notice` says what the journal lacks.** What landed is counted where it fell. Without the
  `replay` line an open does not know the pass ran: after a new import it still says the journal's edits are not in this project,
  and it counts nothing the pass wrote as unsaved. A later pass finds those writes existing, so a retry does not make them twice.
- **A refused line holding a displaced value stops the pass.** That value was never on record, so the reply, which names it, is
  its only copy, and each later conflict kept for the journal would displace another with no record either. As a save the journal
  cannot record is not sent (D110), the pass writes nothing more and ends as a pass cut off, `completed` false; a later pass on a
  journal that takes lines goes on from there. A write that displaces nothing needs no line of its own and does not stop it.
- **A pass that wrote leaves its line, cut off or not.** The rule was `applied` above zero, which skipped a pass whose only writes
  were conflicts kept for the journal.
- **An open reads `completed`.** Any `replay` line set `before_last_import` to zero, so a pass cut off after one write read as
  having put back every edit, and the open no longer pointed at the replay that goes on from there. A line with `completed` false
  leaves that count as it was, and the note says the pass stopped part way. `unsaved` and `replayed` count what a pass kept of the
  journal's over a conflict with `keep_journal`, a write like any applied line; they counted only `applied`.

`not_a_function` keeps the code decoding made (D113), and no line replays it:

- **Not replayed.** The code is what decoding left on the way to a refusal. No caller asked for it, and the journal holds what a
  caller set. The one call that writes it is `define_function`, which on a fresh import can make the function the first call was
  refused, one the journal never held, so a replay would write more than it reproduces. No input reaches `not_a_function`, so a
  line for it could not be tried on Ghidra either.
- **Counted as an unsaved change.** The session counted none, so `list_programs` said `unsaved_changes` false, `close_program`
  went through without `force`, and residency could suspend the JVM and drop the code without a word. It counts as an edit now,
  from `define_function` and from a replay's, and `define_function`'s `notice` says no line holds it. `NotAFunctionTests` builds
  that answer from the outcome the engine gives, since no input reaches it on Ghidra.
- Rejected: a line `markup_history` lists and the fold skips. It would record a change nothing replays, in a shape no input can
  reach to test.

## D120 — a replay's reply says whether the pass went to the end

**Accepted (adds to D119 on the reply of a pass that stopped).** A pass the journal stopped left `completed` false on its
`replay` line, and its reply had no such field. The tool's description said every line is counted under a bucket, which holds
only for a pass that reached the end: the lines after the stop are in none, and the reply alone did not say so.

- **The reply carries `completed`,** true for a pass, dry or not, that went through every line. False only where a refused line
  stopped it, since a caller who leaves gets no reply.
- **It stands beside `report_sha256`, outside what that digest covers,** as `notice` and `baseline` do. The `replay` line
  records `completed` beside the digest already, and a pass that went to the end keeps the digest it had.
- **The description counts every line for a pass with `completed` true,** and says a pass that stops counts no line after it.
  `ReplayIntegrationTests` checks `completed` wherever it checks that every line is accounted for, and reads it false on the
  pass the journal stops.

## D121 — the measurement behind B33 and D116 is a bench program, run against the server it measured

**Accepted (adds to B33 in `docs/bridge/decisions.md` and to D116, on how their figures are reproduced).** The probe that
measured Ghidra's view beside a holder lived outside the repository, so the figures both entries rest on could not be rerun
from it. It is `bench/GhidraSharp.HeldProjectView`, and `bench/README.md` says how to run it.

- **A console program in `bench/`, not a test.** It asserts nothing and runs for minutes at the counts B33 used. As a test it
  would run in every integration pass, or skip on a switch of its own, which `PrerequisiteTests` refuses. `bench/` is where a
  measurement anyone can repeat lives, as the parity harness does.
- **It writes out the x86 image the tests import** rather than reference the test project: a dozen lines, against a bench that
  would build and carry xUnit to run a loop.
- **The viewer's server is an argument, `--viewer-args`.** The server of this tree refuses every list of a held project
  (B33), so with it the program shows that refusal and that no file changes. B33's figures need the server before the commit
  that made the list take the lock, which the README builds from git by that commit's message, since a rewrite of history
  changes its hash and not its message.
- Rejected: keeping a switch in the server that lists through the view again. It would put back, for a measurement, the
  writes into a held project that B33 removed.

## D123 — another placement of one binary is a variant beside its first import, with an id of its own

**Accepted (replaces the refusal D19, D20 and D85 give a reopen that states a placement the import was not made with;
narrows D52: a variant's id comes from its placement too).** A store held one program per binary, placed as whoever imported
it first said. An agent that wanted the same image under another processor, or at another base, beside the one it had,
was refused, and a neighbor's import with other inputs was the only program there was: deleting it to import again would
take the neighbor's saved markup with it. Agents in the field named this more often than anything else.

- **The first import keeps what it had.** The placement that came to an empty entry stays at `<aa>/<sha>/`, with the id D52
  gives it, `prog_` and sixteen hex digits of the sha, its journal `<sha>.jsonl` and its default seed file
  `<sha>.seeds.tsv`. A store and a journal directory written before this open as they did, and an id kept over a restart
  still means the program it meant.
- **A variant is keyed `<sha>-<tag>`.** The tag is eight hex digits of the SHA-256 of what the caller stated, each field in
  the spelling it compares in: the language in lower case, addresses normalized, the base without its space, the memory
  plan and analyzer options canonical, a named seed file by its hash. Two spellings of one placement name one tag. The key
  names the folder `<aa>/<sha>-<tag>/`, the journal `<sha>-<tag>.jsonl`, the default seed file `<sha>-<tag>.seeds.tsv` and
  the id `prog_<16 hex>-<tag>`. `open_program`, `list_programs` and `list_store` carry the tag as `variant`, null for a
  first import.
- **What a caller leaves unstated is "don't care", as D20 has it.** An open that states nothing goes to the first import,
  and so does one the first import agrees with in all it states. Otherwise it goes to the one variant that agrees, and
  among several to the one whose tag is what it stated; with no such tag it is refused, and the refusal lists each
  variant and how it was placed. With none agreeing, a new variant is imported. An agent replaying its recorded call
  reaches the program it had.
- **Agreement is read off a finished import.** A failed import leaves its project behind until `Heal` clears it. Counting
  that as the first import would put the corrected open of a headerless binary beside its blind first attempt, under an
  id the caller never sees again, so that open goes to the sha itself, as D19 meant.
- **A store wiped by hand gives a variant back.** Its folder is gone and its journal is kept (D86), so an open whose own
  tag has a journal goes to that variant even with no first import in the store, and gets its id and its edits back.
- **The choice is made again after a wait.** Two opens of two placements that start together on an empty entry both choose
  the first import's key, and the second would join the first's start and get its program. A caller that joined another
  open chooses again once that one ends. An open that takes the import lock checks under it that the rule still chooses
  its key, because another process can finish the first import meanwhile, and otherwise starts over.
- **A variant's markup is its own.** The journal is keyed by the store key, so a variant's edits are not replayed into the
  first import, nor the first import's into it. A journal's `import` line still names the binary's sha.
- **What stays a refusal** is a key whose import disagrees with what the caller stated. Only two placements with one tag,
  such as two bases in two spaces Ghidra would refuse anyway, or a record edited by hand, lead there. The refusal names the
  folder and leaves whether its program may go to whoever owns the store, as before.
- **The first import is whichever came first to an empty entry,** not a preferred placement. Its id says nothing more than
  that it was first.
- Rejected: an id from every placement, the first import's too. It would orphan every store and journal written before and
  every id an agent holds, D53's objection to a version in the store key.
- Rejected: keeping the refusal and a store per placement. Two stores keep two journals of one binary and two `.holder`
  markers that know nothing of each other, and the caller would have to know which store a placement is in.

`SessionManager.KeyFor` chooses the key and `PersistStore.NameVariant` names the tag. `PlacementVariantTests` holds a
second language opened beside the first under an id of its own that a restart and a wiped store keep, and its markup
journaled apart;
`ImportPlanIntegrationTests` a plan and a named seed file stated otherwise, and the same plan in another spelling;
`SharedStartTests` a caller joining an import at another base, and two servers on one store importing at two bases.

## D124 — `list_store` says what each import came to and who made it

**Accepted (adds to D53's lines in `.import` outside `ImportSpec`).** `list_store` gave a program's language, base and entry
as its caller stated them, null for what the loader chose, and nothing of who imported it. With variants beside a first
import (D123) an agent choosing among them, or finding a neighbor's, could not tell what each is placed as, nor whose it
is.

- **What the import came to.** `imported_language`, `imported_base` and `imported_entry` are written beside the stated
  placement, from what the import answered, and `list_store` reports them as `language`, `base_address` and `entry_point`.
  An import from before has none, and reports what it stated, as it did. `compiler_spec`, `memory_plan`,
  `analyzer_options` and `seeds_sha256` are listed as stated.
- **Who made it.** `imported_at` in UTC, and `imported_by`: the MCP client as it named itself in the handshake, name and
  version, and the server's process id and machine. `this_process` says whether that process is this one, by its id, its
  machine and its start time, as `.holder` tells its holder (D98), so a reused process id does not read as this server.
- **Not part of the placement.** `ImportSpec` decides whether a reopen agrees (D123), and none of these lines are in it, so
  a store imported by another client or on another machine is reopened as before.
- **One line per field, whatever a client calls itself.** A control character in a value is written as a space, so a
  client name with a line break in it cannot add a line to `.import`, one that would state a placement among them.
- Rejected: the agent's own identity, beyond its client. MCP passes the client's name and version and nothing that tells
  two agents in one client apart.

`PersistStore.SaveImport` writes the lines and `PersistStore.Entries` reads them. `PersistStoreEntriesTests` holds a
variant listed beside its first import, who made an import and what it came to listed without entering its placement, and a
client name with line breaks kept in its line; `PlacementVariantTests` holds the first two through `list_store` on a real
server, and the client a handshake named.

## D125 — what an import came to agrees with an open that states it

**Accepted (narrows D123: a field the import's caller left unstated agrees as what the import came to; and D124, whose
`imported_language`, `imported_base` and `imported_entry` take part in that).** D123 compared what an open states with what
the import's caller stated, so a field left to the container or the loader disagreed with every value. `list_store` gives
the language, base and entry an import came to (D124), and an agent that stated back what it read there, or named the
language an ELF's container gave, got a copy imported beside the program it meant: minutes of import and analysis, under
another id, with none of that program's markup. Before D123 the same open was refused and told to drop the argument.

- **A field its caller left unstated agrees as what the import came to.** Where the record states no language, base or
  entry, the one the import answered stands in for it, compared as D123 compares a stated one: an address by the number it
  names, a language id in any case. A field the caller stated compares as stated, since it was the import's input.
- **It is the program the open names.** Naming an ELF's language does not stop its loader from running, and a raw image
  the loader put at 0 is at 0, so the open reaches what it describes, as D123 asks. One difference stays: a stated entry
  is made an export and refused when nothing decodes there, and a defaulted one was neither, which a reopen does not
  change, as it imports nothing.
- **An import from before D124** recorded only what was stated. A field its loader chose still disagrees with any value
  there, and an open stating one opens a variant.
- **The refusal among several variants shows each this way,** so what it lists is what `list_store` lists.
- **A language id compares trimmed,** as the import and the tag trim it. Untrimmed, a padded id named a variant whose own
  record then disagreed with it, and every open of that variant was refused.
- Rejected: listing what was stated apart from what the import came to and keeping the comparison. Every agent reading a
  row would have to know which half `open_program` agrees with, and stating what a program is would still import a copy.

`SessionManager.PlacedAs` reads the placement an open is compared with. `PlacementVariantTests` holds the rows of a first
import and of a variant placed by the loader, stated back, reopening each, a padded id reopening the first import, and the
language and base an ELF's container gave reopening its import.

## D126 — a flow that runs into bytes its language does not decode is counted, and `list_languages` says which variant decodes more

**Accepted (adds to D85 on what a run cannot show, and to D19 on `list_languages`).** Imported under a variant that lacks an
instruction the image uses, an image decodes up to the first such instruction and stops there, and the code behind it is never
reached: SH-2 code built for an FPU core loses everything after its first floating-point instruction. The import succeeded, its
counts read as a small program, and `list_languages` gave an id and a description, nothing a caller could choose a variant by.

- **`undecodable_flow_targets` on the import and on `survey_program`,** from `GetFlowGaps`. A place counts when a decoded
  instruction's flow goes on to it, by its fall-through, unless the instruction sits in a delay slot, or as a jump or call
  target; when it lies in initialized memory and holds no instruction and no defined data; and when its bytes decode to nothing
  under the program's language. Ghidra's `PseudoDisassembler`, which writes nothing, decides the last. A place counts once,
  however many flows reach it. Like the other counts it says what is known to be missing, and zero does not mean complete.
- **`undecodable` gives the lowest ten and `decoded_by_variants`:** how many of the places each other language of the program's
  processor, byte order and address size decodes, reading 16 bytes at each under that language's default context. Only a
  language that decodes at least one is named, most first. A count is a lead and not a verdict: bytes that are data decode
  under some language too.
- **On the import, not only on `survey_program`,** since the import is where the language was just chosen and a wrong one
  costs the most. A reopen does not count it again; `survey_program` does on any open. A whole-program walk of an 842 KB
  x86-64 system DLL, 2,652 functions after 37 s of import and analysis, took 261-442 ms over four walks with the new count;
  D85 measured 79-429 ms for the walk before it, on another program.
- **`list_languages` with a `filter` answers `not_decoded`** for each language it matches: each other variant of its processor,
  byte order and address size that decodes encodings it decodes none of, with how many, and the mnemonics they decode to that it
  has none of, most encodings first. The MCP reply gives the first 12 mnemonics and `mnemonics_total`: ARM's mnemonics carry
  their condition, so v4 lacks 768 of v7's, led by `blx`. A variant with no such encodings is left out, and a language that
  decodes everything its variants do has `not_decoded` null.
- **The encodings are 65,536, the same under each language:** every value of the first two bytes once, each followed by six
  bytes of one fixed pseudo-random sequence, decoded at 0x1000, or at 0 in a space too small, under the default context. For a
  16-bit instruction set that is every first word exactly; for a wider one it is a sample, the same on every run, since
  `java.util.Random`'s sequence is specified. A first scan with one fixed tail, the words `0009 0009`, said nothing on ARM
  little-endian, where the first two bytes are the low half of the word: under v8 they decoded to 5 mnemonics, all of one
  condition.
- **Measured on Ghidra 12.2, JDK 25:** SH-2 against SH-2A, 6,288 encodings and 58 mnemonics, led by `fmov.s`, `jsr/n` and
  `fadd`, in 612 ms for SH-2 with both its variants; SH-1 against SH-2, 1,584 encodings and 9 mnemonics, `bf/s`, `bt/s`,
  `dmuls.l`, `dmulu.l`, `mac.l`, `mul.l`, `braf`, `bsrf` and `dt`; SH-2A decodes everything SH-1 and SH-2 do. ARM v8 against v4,
  76 encodings and no mnemonic v8 lacks: v8 decodes those bytes to nothing, where v4 decodes them to instructions v8 has
  elsewhere. ARM v4 took 7.0 s for its nine variants. ARM v7 against Cortex, 11,257 encodings and 110 mnemonics, led by
  `asrs`, `lsrs`, `lsls` and `cbnz`: Cortex starts in Thumb.
- **A language's default context is the one a program imported under it starts with:** the settings its processor
  specification states, which Ghidra applies to a new program, held in a `ProgramContextImpl` and read at the address
  decoded. The first build decoded under a `ProcessorContextImpl` with no value, which reads as if every context bit were
  zero, and so took Cortex, v8-m and v8T as ARM, since only their specifications set Thumb. Under it, v4 against Cortex
  read 3,546 encodings and 768 mnemonics, the same as v4 against v7, and the Cortex-M0 image D128 imports under
  `ARM:LE:32:v7` counted 4 undecodable places with no variant named. Read the way a program is, the same 4 are named by
  Cortex, v8-m and v8T, 4 each. 29 processor specifications Ghidra 12.2 ships set context, among them x86's operand and
  address size: with no value, `x86:LE:32:default` read `B8 01 00 00 00` as `MOV AX,0x1`, and under its default reads
  `MOV EAX,0x1`. MIPS's 16e mode and RISC-V's register width are others; no compiler specification it ships sets any.
- **Only with a filter.** That cost is per language compared, and a list with no filter names every language Ghidra has, 177
  of them, so the unfiltered list keeps its reply. Each filter's list is fetched once per process, as the catalog is (D19); the
  catalog is still fetched once.
- **Rejected: comparing register sets.** SH-2A has 51 registers to SH-2's 23, but a register stops no flow; an instruction that
  uses one is counted by its encodings.
- **Rejected: a table of what each variant adds, written here.** The language specifications Ghidra loads are the source, and a
  table would drift from the install it describes.

`Sh2ImageTests` imports a hand-written SH-2 image holding `fadd fr2,fr1`, and finds it counted on the import and in
`survey_program`, with SH-2A naming it, and nothing counted under SH-2A; it also reads the SH-2 row of a filtered list for SH-2A's
`fadd`. It imports hand-written Thumb under `ARM:LE:32:v7` and finds the undecodable place named by Cortex, v8-m and v8T, and
reads Cortex's `cbz` in the v7 row. `GraphToolsTests` and `LanguagesContractTests` hold the replies' shape.

## D127 — bytes decode with nothing written, and code no function holds decompiles from its address

**Accepted (narrows D104 for `decompile`).** Two reads needed a program a caller could write. What bytes decode to where
analysis never decoded them: `listing` reads only what the listing holds, and `define_function` writes. And the C of code no
function holds: `decompile` refuses with what is there (D104), and the way past it, `define_function`, refuses a program
opened read-only. On a raw image that analysis stopped short of, both are the next question, and opening read-only is how a
caller keeps a store from changing while it reads.

- **`decode`, a read-only tool, from `DecodeInstructions`.** From an address, in address order, up to `count` instructions,
  16 unless asked, at most 256, decoded by Ghidra's `PseudoDisassembler` under the program's language with the context the
  program records at each address. An instruction in a delay slot is decoded as one. It stops at `count`, at bytes that
  encode no instruction (`undecodable`), or where initialized memory or the bytes run out (`no_bytes`), and `stopped_at`
  says where.
- **Linear, past returns and jumps,** as the bytes lie. Following flow is what decoding at import and `define_function` do,
  and both write; a read in address order is what the listing cannot give where it holds nothing.
- **Each row says what the listing holds there:** `same`, this instruction; `other_instruction`; `inside_instruction`;
  `data`; or `undefined`. A row tells code analysis missed from code it decoded otherwise.
- **`languageId` decodes under another language,** with the bytes at the same offsets and that language's default context,
  the one a program imported under it starts with (D126), so a variant `decoded_by_variants` names can be read instruction
  by instruction without another import. Thumb bytes under `ARM:LE:32:Cortex` read `movs r0,#0x3`, where the first build,
  with no context value, read `ldrbmi r2,[r0,-r3]!` as v7 does. On the
  image `Sh2ImageTests` uses, SH-2 decodes `mov #0x1,r0` and stops at the next word as `undecodable`; SH-2A decodes
  `fadd fr2,fr1`, `rts` and `nop` after it, which the listing does not hold.
- **`decompile` takes `asEntry`.** At an address no function holds, the decompiler runs on Ghidra's `UndefinedFunction`
  there, an object the program does not hold, and decodes from the entry itself; the reply says `no_function` and a note
  points at `define_function`. A probe on an SH-2 program with no instruction decoded gave `return param_1 + 1;` from
  `mov #1,r0; add r4,r0; rts; nop`, with the program's modification number unchanged and no instruction or function made.
  An instruction the language lacks reads as `halt_baddata()`, with the decompiler's warning that it truncated control flow
  there.
- **D104's refusal stays the default.** Without `asEntry` an address no function holds is still refused with what is there,
  so a caller who asked for a function learns there is none before reading C no function stands behind. With it, an address
  a function holds decompiles that function, and one in no initialized memory, inside an instruction or in defined data is
  refused with that reason.
- **Rejected: `define_function` on a read-only program as an unsaved edit,** the other shape the request offered. The
  function would stand in the program for every later call and be gone at close, and a journal line for it would replay a
  change the caller could not save.

`Sh2ImageTests` decompiles the island of its SH-2 image on a program opened read-only, refused without `asEntry`, to
`return 3;` with it, and finds the functions and the modification number unchanged; it decodes the FPU image under both
languages, and the ARM v7 image of Thumb under Cortex. `DecodeContractTests`, `ErrorContractTests` and
`GhidraSharpServiceImplTest` hold the wire.

## D128 — a pointer table seeds the code it leads to, in the instruction set its low bit names, and a memory plan stays import-time

**Accepted (extends D85's seeds and measures the register-context seed it left unbuilt; D20 stands).** Three requests, each
measured first with a probe on two images built with clang 22 and imported raw: an i686 image whose three switches
dispatch through jump tables in `.rodata`, and a Cortex-M0 image with the same switches as Thumb byte tables in `.text`,
globals read through literal pools, eight handlers only its vector table names and eight functions only a table of
function pointers names.

- **Code only a table of pointers names.** Analysis of the Cortex-M0 import finds none of the 16, with a memory plan or
  without; read from the two tables after import, all 16. A seed file line `address<TAB>pointers<TAB>count` reads `count`
  pointers, 1 to 4096, of the program's pointer size and byte order from `address`. Each is decoded before analysis, as a
  code seed is, and made a function after analysis and after the stated function seeds, highest first. Each pointer is one
  row of kind `pointer`, at the slot, with the `target` it leads to: a slot with no initialized bytes is `no_bytes`, a value
  that is no address is `bad_address`, and a target the function cannot be made at is `define_function`'s refusal.
- **Bit 0 names the instruction set where the language says it does.** The rule is Ghidra's
  `PseudoDisassembler.setTargetContextForDisassembly`, which ARM and MIPS declare through a `LowBitCodeMode` register: a
  pointer with bit 0 set is code at the even address, decoded in the other set. It is applied as the table is read, after
  the memory plan and before the entry is decoded, because Ghidra refuses a context change where an instruction already
  stands: tried after import, it failed with "Context register change conflicts with one or more instructions". On the
  Cortex-M0 image under `ARM:LE:32:v7`, whose default is ARM, the rule gave 404 instructions and all 24 switch-case
  functions; bit 0 cleared alone gave 72 and none.
- **Rejected, now measured: the register-context seed D85 left unbuilt,** a register's value stated over a range. The one
  case measured where context decided is the low bit, and the pointer carries it. Elsewhere the language variant is the
  lever: the same image under `ARM:LE:32:Cortex` decodes all of it with no context stated, and the v7 import's
  `undecodable_flow_targets` (D126) reads 4 against 0. An address typed into a seed file is taken as typed.
- **Rejected: a verb that edits memory blocks after import.** On the Cortex-M0 image the plan stated at import gave 310
  instructions and 29 references to the RAM global. The same plan applied by a script after a raw import, with analysis run
  again, gave 350 and 53, as the raw import does: the 40 instructions are the handler bodies the first analysis decoded
  through the vector table while its block was executable, and analysis again keeps them. Only the decompiled C agreed,
  because the decompiler reads permissions when it runs. The i686 image gave 28 functions and 309 instructions in all six
  orders tried, so a plan changes the listing where code reads memory as constants. A program edited that way is one its
  stated plan does not rebuild, so the plan stays fixed by the import (D20), and a corrected plan is a new import.

`ImportPlanIntegrationTests` reads an SH-2 table naming one function twice and an address off the map, and an ARM v7
table whose pointer has bit 0 set, which decodes as Thumb `movs`, 2 bytes, where the language's default decodes `ldrbmi`.
`SeedListTests` and `GhidraSharpServiceImplTest` hold the file and the wire.

## D129 — `run_script` on a program opened read-only writes nothing into the journal

**Accepted (narrows D1's "every invocation is journaled" and D22's attempt line to a writable program, as D99 did for a
snapshot).** A run on a program opened read-only wrote a `run_script` line, a `script_result` line and a copy of the script
under `scripts/`, in the consumer's journal folder. `prior_markup` counted those lines as scripts run on the project since its
import, so an open said a script might have changed a project it could not reach, and `replay_markup` refused each as a line it
cannot replay. A read-only open is how a program is read beside its writer, so these lines piled up where nothing they said held.

- **Nothing a script changes there reaches the project, measured.** On a program opened read-only the domain file says it is
  read-only and cannot save, `save` throws `ReadOnlyException: File is read-only`, and the file has no parent folder to create
  another in. `ScriptRunTests` runs a script that tries both and reads the refusals back.
- **So neither a line nor a copy is written:** not the attempt before, not the outcome after. The reply already says `writable`
  false, and its `notice` that nothing it changed will be saved (D94, D96).
- **Rejected: journaling only a run that changed the program.** The attempt line is written before the run, because a failed run
  is the one the record must keep (D22), and nobody knows then what the run will change. A change on a read-only program does not
  reach the project either way.
- **Rejected: keeping the lines as a record of what was executed,** for a binary that steered its agent into a script. The journal
  is the project's provenance, read to put markup back; the call and its reply are the host's to keep, in its transcript. That
  costs something for a script given by `scriptPath`: the transcript holds the path, and the file can change after the run.
- **What a script changed does show in later reads of that open program,** until it is closed or evicted, and nothing in
  `markup_history` says a script ran there. The reply's `notice` is the record of it.
- The startup banner, `SECURITY.md` and the tool's description say a run is journaled on a writable program.
  `ScriptRunTests` runs one script on a program opened read-only and one on the same program writable, and finds lines and a
  `scripts/` folder only for the second.

## D130 — a script that throws says where and what it printed first, and long output goes whole to a file

**Accepted (applies D31 to `run_script`'s output).** A script that threw came back as one line, `RunScript failed:
IllegalStateException: bad row`: no frame, and nothing of what it had printed, which is often the one clue to how far it got.
The engine dropped both streams on a failure.

- **Where it threw:** its frames from the throw down to the deepest frame of the script's own class, its local and nested
  classes included. The frames Ghidra and this server ran it through say nothing about the script and are cut. A run of one
  frame, which a stack overflow leaves 1,024 of, is one line and `... the frame above N more times`; past 40 frames the rest is
  a count; a cause follows as `Caused by:`, to a depth of six. A frame is `class.method(File:line)`, without the class loader's
  name that Java puts first, which for a script is its bundle's location.
- **What it printed:** stdout and stderr up to the throw, in the error's text, under the same room as a reply's.
- **An inline snippet keeps its line numbers.** The wrapper put the class and `run()` on lines of their own and moved leading
  comments, so a line of a snippet came back as a later one in javac's errors and in the frames. The class now opens on the
  line of the first statement, an import stays on its line, and a `package` line is left blank.
- **Output too long for a reply goes whole to a file.** Past 30,000 characters, stdout and stderr together, each stream that does
  not fit is written to the system temp folder under `ghidrasharp-mcp/script-output`, named by the program's hash, the time and a
  random part. The reply holds its head, cut at a line, and `stdout_file` and `stdout_chars` (the `stderr_` pair likewise) say
  where it is and how long; a failure names the file in its text. Standard error keeps a quarter of the room when both are long.
  30,000 is three quarters of `SoftCapChars`, as the reply carries effects rows and JSON escaping beside the output.
- **A file, not an offset,** because a script's output exists once, in this reply, and no call can read on in it.
- **Out of the consumer's folders, and kept seven days:** a file older is deleted when the next one is written. Nothing in it is
  worth keeping past its reading, and D129 is about what piles up in the journal folder. A file that cannot be written leaves
  the whole text in the reply: past the host's ceiling the host still keeps it, and cut with nowhere to read the rest it is lost.
- **The error is the MCP error's text.** `run_script` turns the client's `GhidraScriptFailedException` into an error that holds
  the message, the frames, what was printed and, on a read-only program, the notice; the exception stays its inner exception.
- `ScriptRunTests` throws from a local class at line 5 of a snippet called at line 8, overflows the stack, and prints 4,000 lines;
  `InlineScriptTests` checks every line of a snippet keeps its number, and `ScriptFailureTests` what the error says.

## D131 — Claude Code shows a tool result whole up to 50,000 characters, measured

**Accepted (the measurement D31, D62 and D63 waited for).** Measured on 2026-11-15 with Claude Code 2.1.314 and no
`MAX_MCP_OUTPUT_TOKENS` set: a nested `claude -p` called a one-tool MCP server that returns a text of a given length and kind,
and reported what it was given.

| Text                | Shown whole            | Kept in a file, 2 KB shown | Refused as too many tokens |
| ------------------- | ---------------------- | -------------------------- | -------------------------- |
| hex digits          | 40,000, 50,000         | 50,001                     | 60,000 to 200,000          |
| code-like lines     | 40,000, 50,000         | 50,001                     | 80,000, 100,000            |
| CJK characters      | 10,000, 20,000, 40,000 | 50,001                     | 60,000                     |
| one repeated letter |                        | 50,001                     |                            |

Past 50,000 characters, whatever the text, the host saves the result to a file and shows its first 2 KB, saying where the
file is; further on it refuses the result with `exceeds maximum allowed tokens` and saves it too. The second threshold counts
tokens, so it moves with the text. What counts is the result's text as serialized, where each of `<`, `>`, `&`, `'`, `+` and a
backtick takes six characters.

- **`SoftCapChars` stays 40,000,** under the ceiling with room for what a reply carries beside its text.
  `Truncate.HostCeilingChars` names the measured number.
- **`read_bytes` still leaves hex out above 4,096 bytes.** The dump and hex of 4,096 bytes come to 28,777 characters as JSON,
  and to 49,257 for a run of `<`; the reply's other fields add a few hundred.
- **`read_bytes` gives at most 8,192 bytes, not 16,384.** A reply of 16,384 bytes came to 82,278 characters, which the host
  shows only as a file's first 2 KB, and one of 8,192 comes to 41,316. A run of `<` doubles the dump, to 82,016 characters for
  8,192 bytes, and no length near that keeps such a run under the ceiling without giving up the text column. A read further on
  recovers the rest from `next_address`, so lowering it loses nothing (D63). `NavigationToolsTests` reads at the ceiling and
  measures the reply.
- **`anchors`' row cap is past the ceiling too,** at about 200,000 characters for 1,000 rows (D62), and has its continuation.
  It is left for a change of its own.

## D132 — `xrefs` takes a range, and a row says when a call is a tail call

**Accepted (adds to D101; the wire is B38 in the bridge log).** A field report asked for every reference into a range of
addresses: `xrefs` took one address, so a table or a function's body cost a call per address. And a tail call read as a call:
`bra` and `jmp @r1` to a function's entry come back typed `UNCONDITIONAL_CALL` and `COMPUTED_CALL`, the types of a call, as
`bsr`'s is, so a reader working out where control returns took a jump that never comes back for a call that does.

- **`end` turns `address` into the first address of a range,** and `to` or `from` gives every reference into it or made from it,
  through `ListReferences`. The rows are the rows `xrefs` gives for one address, each naming its `from_function` from one
  function list per reply, paid for only when the page has a row (D101).
- **Paged by `next_start` and `next_offset`, passed as `address` and `offset`.** A page holds at most `limit` rows and can
  end inside one address's references, as it must on a function's entry, which holds every call to the function. With
  `end`, `offset` counts only `address`'s own references, the ones the page before gave of it, and not the rows of the
  range. `function` with `end` is refused, since it has no range to read.
- **The range answers only for its own addresses.** It does not add an import's stubs and local symbol as `to` on the import's
  `xref_address` does (D39, D80), and an empty page's `absence` says only what an empty point query's `scope` says, with the
  note that a range off the memory map is empty too: there is no one address to describe.
- **`tail_call` on every row, `xrefs` and `anchors` alike,** true for a call made by a jump. The reference type stays as Ghidra
  recorded it, so a reader that follows calls still reaches the target; the flag is what says control does not come back to
  the call site.
- Rejected: a new tool for the range. Its rows are `xrefs` rows, and a second name for them would leave the reader two
  descriptions of one row to keep apart.

`ReferencesImageTests` holds the range both ways, pages of two going on inside an address with five references, and the
flag on a bra, a jmp through a literal pool and a bsr, on Ghidra; `NavigationToolsTests` the refusal and `GraphToolsTests`
the flag in `anchors`.

## D133 — `list_data` reads a range of data, and a pointer names the function it points into

**Accepted (adds to D101; the wire is B38 in the bridge log).** Two items asked for data over a range. A backlog entry waited
for a consumer of typed data in bulk, and a field report asked for one call to say what sits in a method table's slot at an
offset, which took `data_at` with a type to get the pointer and a second call to learn what function it reaches.

- **`list_data(start, end, asType?)`.** Without `asType` it lists the items the program defines that start in the range; with
  one it reads the bytes one item after another as that type, writing nothing, so `defined` is false on every row. An item that
  would run past `end` is not read. Each row is the row `data_at` gives.
- **A pointer's row names `pointer_target_function` and `pointer_target_function_entry`,** the function whose body holds the
  target. A slot that points into a function rather than at its entry names that function, and the entry beside the target is
  what says it is not one. `list_data` takes them from one function list per page, paid for only when the page holds a pointer
  (D101); `data_at`, which has one row, from one `DescribeAddress` of the target, and a target the server cannot read as an
  address names no function rather than failing the read the caller asked for.
- **The slot of a method table is a read, not a tool of its own.** `data_at` at the table's address plus the offset, with
  `asType` `pointer`, gives the method in one call, and `list_data` over the table gives every slot. Finding the table of a
  class, from run-time type data or a constructor, is a separate and larger piece and is not built.
- **Paged by `next_start`, passed as `start`.** A reading the server refuses past the first item ends its page there, so a call
  from that `next_start` returns the refusal, which says why.
- Rejected: `defined` items and a reading in one call, the reading only where nothing is defined. A row would then be a reading
  or the program's data by where it falls, and the caller asked for one or the other.

`ReferencesImageTests` holds both readings, the function named for a slot at an entry and one inside a function, `data_at`'s,
and the page, on Ghidra.

## D134 — `find_values` finds numbers in a value range, in bytes nothing decoded too

**Accepted (the wire is B38 in the bridge log).** Finding every place a 32-bit constant, or any pointer into a region, is
written took `find_bytes` with the bytes in the program's order, one pattern per value, and the listing knows only what analysis
defined, so a literal in code no analysis decoded was found only by that work.

- **`find_values(min, max?, size, alignment?)`.** `min` and `max` are hex, with or without `0x`, so a value reads as it is
  written everywhere else here; `max` omitted is `min`, one constant. A spelling that is not hex of at most 16 digits is
  refused rather than read as decimal, which would find another number. `size` is 1, 2, 4 or 8, and a match starts at a
  multiple of `alignment`, the size unless given, so 1 finds a value at any address.
- **Every match says what holds it:** `code_unit` `instruction`, `data` or `undefined`, with `code_unit_start` where that
  unit starts, and the function holding it, as a `find_bytes` match names it. A value inside an instruction is found at its
  bytes; an immediate packed into some of an instruction's bits is no value in bytes, and the description says so.
- **`value` comes back as hex, padded to the size,** because a JSON number past 2^53 loses digits on the way.
- **Coverage as `find_bytes` gives it** (D69, D73): the same memory is walked, so `searched` and `absence` say the same
  things, and a match is in address order with `next_start` to go on.

`ReferencesImageTests` holds a value found in defined data and in undefined bytes, a range of pointers, a finer alignment, a
value inside two instructions and the page, on Ghidra; `NavigationToolsTests` how `min` and `max` are read.

## D135 — `list_functions` takes a range of addresses, and `function` reads `full` without decompiling

**Accepted.** Two asks from the field: the functions in one region of an image took the whole list and a filter by hand, and
`function` `full`, asked for parameters, locals and callers, sent with them a decompiled C of 50,000 characters. Decisions inside
it:

- **A function is in a range when its body holds an address there**, not only when its entry does, so one that starts below the
  range and runs into it is listed, and a split body is listed when either run is. That answers "what code lies here", which an
  entry alone answers short. Ghidra's own `FunctionManager.getFunctions(AddressSetView, boolean)` goes by entry.
- **Filtered in the host from the bodies `ListFunctions` already gives**, through a new `FunctionIndex.Holding`, rather than a
  field on the request: the list is one call either way, and the client orders addresses as the server prints them, word
  addresses included (B16). A range across two address spaces, one whose start lies past its end, and a bound that is not an
  address are refused; a bound left out is the lowest or highest address of the other bound's space.
- **Each bound is read by the server first**, through `DescribeAddress`, and compared in the form it prints. Ghidra names the
  space of every address on a program with several memory spaces, the default one's too, and of none but an overlay on a
  program with one, and it reads either spelling. Compared as typed, `0x1000` on a Harvard program and `ram:00401000` on an x86
  one matched no body, and the reply said no function held an address there. Two calls more per ranged list, against a wrong
  "nothing here".
- **`decompile` false on `function`, not another `detail`.** The reply is `full`'s with one field left out, and a level of its own
  would repeat every other field under a name a reader has to tell apart from `full`. It applies to `full` alone, as `offset`
  does; `summary` and `calls` do not decompile, so with them it changes nothing.

## D136 — a whole program's fingerprints and decompilation go to a file the server names

**Accepted.** Matching the functions of two releases took a script, because `function_fingerprint` reads one function, and so
did a whole program's decompiled C, which the client's `BatchExtractor` writes only from an import of its own, not from a
program this server holds. Decisions inside it:

- **`function_fingerprints` pages its rows, or writes them all.** A page is every other list's shape. Six pages of a
  6,000-function program would fill a context that cannot compare them anyway, and a file takes them to the caller's own tools.
  Matching stays with the caller: which shape counts as the same function is a judgment the rows feed, and D34 says why a hash
  alone does not settle it.
- **The server picks the path, under its own export folder:** `--export-dir`, by default `exports` under `--data-dir`, a folder
  per program and a fixed name per kind. The caller names none. A tool that wrote where it was told is one a program's own
  content could steer, through the agent reading it, into overwriting any file the user can write: the injection D1 measured
  against these very tools. A file is rewritten on each call, as both are regenerable from the program.
- **Written beside and moved into place**, as `BatchExtractor` writes, so a call cut off leaves the last whole file and not a
  short one that reads as whole; each write has a name of its own, so two servers sharing the folder each leave a whole file.
- **`decompile_all` names every function the C lacks** in a tab-separated file beside it, as `BatchExtractor`'s failures file
  does. A sweep whose decompiler cannot be brought back ends early, with one failure and no address (`server/CLAUDE.md`), and
  the functions after it would be missing with nothing said.
- **Composed in the host** from `ListFunctions`, `GetInstructions` and `DecompileFunctions`, as `function_fingerprint` is,
  rather than a new RPC: one listing read per function costs minutes on a large program, once, and a new RPC would repeat the
  instruction reply for a hash the host computes.
- **A function with no instructions is a row with no `code_hash`.** `function_fingerprint` refuses it, because a hash of no
  text looks like any other; in a list of all of them, leaving it out would make the row count disagree with the function
  count.
- **Rejected: a directory the caller names**, behind a flag as `run_script` is. The flag would guard a capability that buys
  nothing a copy of the file does not.

## D137 — `call_arguments` reads what each call passes, and a decompile names what the function reads at entry

**Accepted.** What a function is called with took a decompile of each caller and a reading of its C by eye, and what a
function reads at entry, a reading of its own C. `call_arguments` gives the first per call site, and `inputs` on `decompile`
and `function` `full` gives the second. Decisions inside it:

- **A constant is a value the decompiler's expression for it folds to from constants alone**: through copies, casts,
  extensions, arithmetic, bit operations, pointer sums, and a join whose every path agrees, eight steps deep. A value that
  reads a register at entry, memory or a call's result is not one, and nor is a pointer to a local, which folds through the
  stack pointer. That answers, for arguments, which numbers count: D108 reads an instruction's operands, where a stack
  adjustment or a shift count is a scalar in the text, but the decompiler has already made the stack traffic into arguments
  and locals, so a frame offset never reaches a call as a number. On the image `CallArgumentsIntegrationTests` writes,
  `0x404000`, `0x2a`, `0` and `1` are constants, and the callee's own result and a pointer to a local are not.
- **Hex and unsigned at the value's size**, so -1 passed as a 4-byte int is `0xffffffff`, and `data_type` says how to read it.
  A zero is a constant like any other, so a value that is none leaves `constant` out rather than empty.
- **`target_name` and `target_value` say what is at a constant read as an address**, the primary symbol and the defined data
  there, wherever the number falls in memory. Only the decompiler's type says whether it is a pointer, and on a program loaded
  at zero a small number lands somewhere too; the tool's description says so.
- **The arguments are the decompiler's, so they follow the signature the program records for the callee.** Measured on the
  same image before it recorded one: the caller decompiled as `local_4 = 0x2a; local_4 = FUN_00401040(s_hello_00404000);
  FUN_00401040(0); FUN_00401040(1,&local_4);`, one, one and two arguments to a function whose own decompile reads two. The
  reply gives the recorded `signature`, and `signature_note` where it records no parameters.
- **Rejected: passing the callee's decompiled prototype to each caller's decompile.** It takes recording that prototype in the
  program, a write the read-only tool would make on a guess, or a decompile of the callee before every page.
- **A call site is a call reference from a call instruction** to the function's entry or to a stub that forwards to it;
  every other reference is counted in `other_references`, and a stub's own jump to the function is in neither. A call that
  no analysis resolved is not recorded, so not here.
- **A page of call sites, in address order, each caller decompiled once.** The default page is 25 sites, as a page costs about
  a decompile per caller; the server reads at most 1000, the ceiling of every page (D31), and stops starting decompiles once a
  page has taken two minutes, returning at least one site and the offset of the next (B39).
- **`inputs` is what the decompiled code reads before it writes**: each register and stack location whose value at entry an
  operation of the decompiler's data flow takes, leaving out the stack pointer and what only an `INDIRECT` takes, which is the
  decompiler saying a call might use it. Measured on that image: `MOV EAX,[ECX]; ADD EAX,[0x404200]; MOV [0x404100],EAX`
  reads `ECX:4`, and the global is not among its inputs; with `EBX` pushed and popped around the same use, `ECX:4` again; the
  two-argument callee, `Stack[0x4]:4` and `Stack[0x8]:4`; the caller, which makes a pointer to a local, nothing.
- **A value the decompiler decides no one uses is not read.** `MOV EAX,ECX; RET`, with no caller and no recorded return type,
  decompiled as `void reads_ecx(void)`, with no inputs: they are the decompiled code's, not the instructions'.

## D138 — analysis runs again on a writable program as an edit, and the import still makes the cached project

**Accepted (supersedes D20's "Not built: a standalone `disassemble`/`analyze` verb" on its analyze half, which D68 left
standing as "analysis still belongs to the import").** D20's reason was that a verb re-analyzing a cached project makes the
artifact depend on call history rather than on the binary. Keeping the verb out did not keep re-analysis out. Code that
`define_function` or a script decoded after the import has its calls and references followed by nothing, so what it calls stays
undecoded or not a function. Callers ran `analyzeAll` through `run_script` instead, which D27 found routine, and the journal
holds such a run only as a block of source.

- **`analyze` on a writable program, over all of it or over `start`..`end`.** It is an edit like a rename: in memory until
  `save_program`, counted as unsaved, and refused on a read-only program and on any copy (D99, D139). D20's concern holds for the
  import, and the import is unchanged: a wiped store is imported and analyzed again from the binary and what its import was told,
  and no run of `analyze` is part of that.
- **Journaled as kind `analyze`, after the run (D22),** with the range, the analyzers it was told, and the functions and
  instructions before and after. `prior_markup` counts these lines as `analyses`. A run is not an edit the fold keeps, and
  `replay_markup` does not run it again. A replay writes the journal's last word at each place, and a run has no place. Its
  outcome depends on what the program held when it ran, so a run on a fresh import with the replayed edits could make
  functions the first one did not, and nothing would say so. The replay's note counts the runs on record, and the tool says to
  call `analyze` after a replay that put code back.
- **Work queued before the call is dropped.** Ghidra's analysis manager outlives a run and queues work for each later change,
  `define_function`'s decoding among them. Without the drop, a run over `0x2000..0x201f` made a function at the target of a
  call that `define_function` had decoded at `0x2070`, and a run with `Subroutine References` off still made it
  (`AnalyzeIntegrationTests`, seen red against the drop removed). With it, what runs is what the call names, and two servers
  that reached the same program by different calls run the same analysis.
- **Analyzer switches last for one run.** `analyzerOptions` takes the names an import takes (D85): an unknown one is refused
  with the registered names, and one that declines the program is `not_applicable`. Each switched option is set back after
  the run, to its old value or its default. Rejected: keeping the switch, which would hand the next caller, who did not state
  it, a setting it cannot see.
- **The reply counts functions and instructions before and after, and the milliseconds the run took,** so a caller sees what
  the run did without listing the program again.
- **No call limit.** A run can take as long as the import's analysis did. It is not counted against the limit, and an ordinary
  call before it shows the engine answers, as `run_script`'s does (D51, B40).

## D139 — a separate copy of a program as saved, beside the session this server has open

**Accepted (narrows D99's "A program this server has open is returned as it is", by a new option; D3 and `snapshot`
stand).** Agents on one server share its one session of a program, and its one JVM (D3). One agent's unsaved work, such as code
a script decoded, is in the view of every other agent. The only way back to the program as saved was `close_program` with
`force`, which discards that work for all of them. A field report: an agent could not see what the analysis had found before
another agent's script ran, because the shared program already held what the script decoded.

- **`separateCopy: true` on `open_program`** opens D99's copy of the project as last saved, read-only, on a JVM of its own,
  under `prog_<16 hex digits>_copy<n>`, where n counts the copies this server took. Each call takes another copy. It needs the
  program in the store, and takes the copy whoever holds the project: this server, another process, or nobody.
- **The session this server has of the program stays as it is.** Its unsaved work stays in it and is not in the copy. An open
  of the program by its content never returns a copy, since a copy is not recorded under the content's id, and `list_programs`
  marks a copy with `separate_copy`.
- **As D99's copy, it reaches nothing:** no journal line, nothing saved, and `close_program` and shutdown delete its files.
  Its id does not outlive the server, and the refusal of an unknown id says so.
- **`snapshot` is unchanged.** It reads a project another process holds, under the program's own id, and a caller asking for
  it gets the one program, the session this server has included. Rejected: widening `snapshot` to copy past that session. An
  existing call would then return a different program.
- **Rejected: a copy of what the session holds in memory.** The report asked for the program without that work. Rejected too: a
  second writable session of the program, which Ghidra's one-holder lock refuses, and whose writes would need merging.
- **The cost is a JVM slot and a copy of the project per call.** A copy is evicted and resumed like any read-only session.

## D141 — `find_bytes` takes `alignment` and says what each match holds

**Accepted.** The tool's side of [B41](../bridge/decisions.md).

- **`alignment`, 1 when omitted, is refused below 1,** where a `limit` of 0 takes the default: no caller means an alignment of
  0, and the refusal says that 1 is any address, where the client would throw an argument error with no such words.
- **`bytes_hex` on each match,** named and written as `instruction_detail` writes an instruction's bytes, so a wildcard's value
  is read off the match.

## D142 — a tool runs whole against a fake engine, started as a java that only says where the fake listens

**Accepted.** D119 built `define_function`'s answer to `not_a_function` from the outcome the engine would give, since no input
reaches it on Ghidra. So the tool itself, the session it leases, its write turn, and what `list_programs` and `close_program`
then say never ran with that answer.

- **The java such a test starts is a script.** It prints the line the JVM prints once it listens, with the port of a gRPC fake
  the test serves, and waits to be killed. `GhidraServer.StartAsync` runs it as it runs a JVM, reads the port off its output,
  pings the fake and kills the script when it is disposed. The session manager, the store, the journal and the tool run as
  they ship, with nothing in them made for a test. `StandInEngineTests` opens a program on such a fake and has
  `define_function` refused as `not_a_function`: the program then lists an unsaved change, a close without `force` is
  refused, and the journal holds no edit.
- **The fake leaves what an import leaves that the store reads:** the `.gpr`, by which `PersistStore` counts a project as
  imported.
- **Rejected: a seam in `SessionManager` that takes a server already started.** `GhidraServer` owns the process it watches,
  and a server with no process would skip the start, the handshake and the kill, and be product code only tests call.
- **Rejected: a stub engine in the Java server that opens a program.** Its answers would be fixed in Java, out of the test's
  reach.

## D143 — a test can have the journal refuse one line and take the next

**Accepted.** D119's tests made the journal refuse lines by making its file read-only, and a disk refuses every line alike. So a
pass cut off by a refused displaced value had its own `replay` line refused too, and two points of D119 never ran on a real pass:
that such a pass still leaves its line, with `completed` false, and that an open reads that line as a pass that stopped part way.

- **`MarkupJournal.RefuseLine`, internal,** is given each line an append would write and returns the exception to throw in place
  of writing it, or null. It runs under the write lock where the file is opened, so a refusal lands where a disk's would and is
  caught by the same handlers. It is null unless a test sets it.
- **What it reaches:** `ReplayIntegrationTests` refuses only lines of actor `replay` on a real pass. The pass stops at the conflict,
  its own line is taken with `completed` false, `applied` 0 and `conflicts` 1, the summary an open gives still counts both edits
  before the last import and says the pass stopped part way, and the next pass completes and clears that count.
- **Narrows D142 for the journal.** D142 rejected product code only tests call because a script reached the same path through
  the real process. No file on disk takes one line and refuses the next within one call, so here the seam is the only way in.
- **Rejected: an interface the journal writes through.** It would put a second shape on a sealed public class for one test's
  sake, where an internal delegate changes nothing a caller sees.

## D144 — an import after the first is told apart by its `import_tag`, and "variant" is left to the language

**Accepted (supersedes D123 and D125 on one word: the field `variant` of `open_program`, `list_programs` and `list_store`, and
"variant" in their prose for an import beside the first).** "Variant" already had a meaning here, the one Ghidra gives it: the
last part of a language id, in `decoded_by_variants` and in the `variant` of `list_languages` (D126). D123 used the same word for
a second import of one binary under another placement, so one reply of `open_program` could say `variant` twice and mean two
things.

- **The second meaning is spelled "import".** The field is `import_tag` in the three replies, null for the first import. Prose
  says "another import" or "an import after the first". The seeds file of such an import is `<sha>-<import_tag>.seeds.tsv`.
  What the tag is made of, where the project lies and what the program id looks like are as D123 left them.
- **The code follows:** `PersistStore.ImportTagFor`, `ImportTagOfKey` and `OtherImportKeys`, the last two `AnalysisStore`'s
  since D154, `ProgramSession.ImportTag`, and the test class `SecondImportTests`.
- **0.8.0 was not published with the old field,** so the entries of its change log are written with the new one and no reader
  has anything to change.
- **Rejected: "placement".** A placement is what the caller states, a base, an entry and a language, and the first import has
  one too. What the field tells apart is the import.
- **Rejected: "copy".** D99 and D139 use it for a project copied as saved, which shares the import it was copied from.

## D145 — an `alignment` of 0 is the natural alignment of what is searched for, in `find_bytes` and `find_values` alike

**Accepted (supersedes D141's "`alignment`, 1 when omitted, is refused below 1"; D134's default is kept under a new name).** The
two searches took the same parameter under two rules. `find_values` read an omitted alignment as the size of the value, and
`find_bytes` defaulted to 1 and refused 0, although the wire reads 0 as any address (B41).

- **One rule:** 0, the default in both, is the natural alignment of what is searched for. For a value that is its size, as D134
  had it. For bytes it is 1, any address. A caller that states nothing gets what it got before in both tools.
- **Below 0 is refused in both.** `find_bytes` refuses it itself, in words that say what 0 means. `find_values` has no check
  of its own and passes on the server's refusal, `alignment -1 is not a positive number of bytes`. The client's
  `FindBytesAsync` defaults to 0 too and throws `ArgumentOutOfRangeException` on a negative alignment only.
- **Rejected: keeping 0 an error in `find_bytes`, as D141 had it.** A caller that learned 0 from `find_values` would be
  refused for asking for the default.
- **What holds it:** `MappingContractTests` sends 0 for an omitted alignment and for 0 written out, and has the client
  throw on -1; `Sh2ImageTests` finds bytes at every address under 0 and refuses -1 in `find_bytes`; `ReferencesImageTests`
  finds at an alignment of 2 a value the default of its size steps over. The server's refusal that `find_values` passes on
  for a negative has no test.

## D146 — the second wave's review in the tools: hints, a match's bytes, the callee list, a long stack, a retried copy

**Accepted.** Small corrections, each to an entry it names.

- **`decompile_all` and `function_fingerprints` are not read-only (narrows D136).** Each writes a file under `--export-dir`, and
  a host that trusts `readOnlyHint` would run them where it runs no writer. They declare `ReadOnly = false`,
  `Destructive = false` and `Idempotent = true`: the file is new or the same text again, and the program is untouched.
  `ToolsListTests` holds it, and holds that the architecture names every tool in a group and every flag of the command line,
  where it compared the count alone.
- **`find_bytes` gives `bytes_hex` only where the pattern leaves a bit open (narrows D141).** A mask bit or a letter matched in
  either case is what a caller reads the value for. With neither, every match repeated the pattern, up to a thousand times a
  page.
- **The file `function_fingerprints` writes joins `named_callees` with a space (narrows D136).** A comma is part of a name
  with template arguments, so a row did not split back into the names it was written from. Ghidra refuses a space in a
  symbol's name, so a space separates.
- **A script's stack is cut at a quarter of what a failure may print (narrows D130).** A stack of any length came back whole
  with the printed output beside it, past the ceiling D131 measured. The cut says how many characters there were, and the
  output takes what is left of the budget.
- **A retried `open_program` with `separateCopy` takes another copy, and the server instructions say so (narrows D139).** The
  instructions told a caller that calling `open_program` again after a timeout is safe. With `separateCopy` each call is a
  copy on a JVM of its own, so they now send the caller to `list_programs` for the copy the first call left. Rejected: joining
  the retry to the first call's copy. Two callers that each ask for a copy are indistinguishable from one that asks twice.
- **A refusal that follows `separateCopy` names `separateCopy`,** where it named `snapshot` for both.
- **D138's "counted as unsaved" means the session's flag.** The journal's summary counts runs of `analyze` as `analyses`,
  apart from `unsaved` and `lost`, as it counts script runs.
- **D138's "no call limit" has the gap B26 describes for any long call.** A call another agent sent before `analyze`, and that
  waits on the engine behind it, is counted while it waits. Only a waiting `run_script` makes the watch ask the engine before
  it kills (B27). Not built for `analyze`: no run has been lost this way.
- **Known and not fixed: a run of `analyze` that fails after it started can leave changes behind a reply that says failed.**
  The session then does not show an unsaved change. No input reaches that path on demand, so it has no test.
- **D123, D124, D125, D138 and D139 are Accepted.** Their tests ran in the full suite of the second wave, 1102 tests with none
  failed, and D123's word for an import beside the first is superseded by D144.

## D147 — `transfer_markup` matches a function by a code hash that one function holds on each side

**Accepted.** `replay_markup` carries markup by address, which holds inside one binary. Between two builds the addresses move, and
D136 left matching the rows of `function_fingerprints` to the caller, who then carried each name with a `rename` call, or with a
script.

- **Measured on 2026-11-15** on two builds of one firmware image, 1,642 and 1,767 functions, of which 1,621 and 1,739 have a
  `code_hash`: 1,116 of the first build's hashes are held by one function there and one in the second build. 222 functions share
  their hash with another function on either side, in 80 groups, and 283 have no equal hash in the second build. Of the 1,116
  pairs, 4 call a different number of functions on the two sides, and 16 have fewer than five instructions.
- **A match is a hash one function holds in the source and one in the target,** with the same `callee_count`, over at least
  `minInstructions` instructions, 5 when omitted. Only a match is written on.
- **A hash that more than one function holds is `ambiguous`, on whichever side they are, and nothing is written.** Which of
  two identical functions is which is not in their text. The row names the entries on both sides, so the caller who knows carries
  the name with `rename`.
- **A different `callee_count` is `shape_differs`.** D57 says the hash does not compare where a masked operand points, and the
  number of callees is the part of the shape that comes with the fingerprint and does not depend on names, which the target
  does not have yet.
- **A match shorter than the floor is `too_short`.** A function of two or three instructions is mostly its masked operands, so
  the only function of its text on each side can be two unrelated ones. The floor is the caller's to move, since it trades
  names carried for names carried wrongly, and 5 leaves out 16 of the 1,116 pairs measured.
- **Unequal hashes are `unmatched`, and no weaker match is tried.** A function whose code changed is the one a reader most
  wants found, and a guess at it is the one most likely to be wrong. Its row says its markup stayed behind.
- **Every source function is counted under one of the six,** `matched` among them, and one that carries a real name or a comment
  and is not matched has a row. So what a pass left behind is a list and not a difference of two counts. A pass a journal
  stopped among the functions counts none after the stop, and the six then add up to less than `total` (D156).
- **Two programs in any two languages are compared, and no pair is refused.** A variant changes which words decode, not how a
  word both decode is printed, and a wrong-variant import is a case `survey_program` names. The first field of a language id
  does not tell two instruction sets apart either: it is Ghidra's name for a language module, and one instruction family can
  have two. Two builds written for the test matched as the same two under one language did, both when one was opened as
  `SuperH:BE:32:SH-1` and when it was opened as `SuperH4:BE:32:default`, against `SuperH:BE:32:SH-2`; the test image holds
  `mov #imm`, `add`, `rts` and `nop` words only, and a larger body under two processor names was not measured. Two unrelated
  processors match nothing, which the counts say, at the cost of a listing read per function. `source` and `target` carry
  their `language`, and where the first fields differ the note names both and says what is compared.
- **Rejected: refusing a pair by its language ids.** Refusing on the whole id kept a wrong-variant pair apart, and refusing on
  the first field kept `SuperH4` from `SuperH`, in both cases with no way round it and on the false ground that the two share
  no instruction text. A list of processor names that are one family would be ours to keep right against Ghidra's modules.
- **Rejected: pairing the functions of an ambiguous group in address order.** A linker keeps the order often and not always,
  and the reply could not say which pairs it guessed.
- **Rejected for now: matching the callees of a matched pair by the position of the call.** The nth call of two matched
  functions very likely reaches the same function, which would find changed and duplicated ones. It is a second kind of
  evidence, weaker than equal text, and needs a call's target per instruction, which the listing gives only as text. Left for
  when a caller reports the unmatched share as the cost.

## D148 — a transfer carries function names and the comments on a function's instructions, and a conflict keeps the target's

**Accepted.** What goes across on a match of D147, and what does not.

- **A name goes when the source's is a real one,** by the rule `named_callees` uses: not `FUN_`, `LAB_`, `DAT_`, `SUB_`, with or
  without `thunk_`. Over a name analysis gave it is `applied`. The same name is `existing`.
- **A comment goes from the nth instruction of the source function to the nth of its match,** all five types. Equal hashes are
  equal instruction texts in the same order, so the two functions have the same instructions at the same positions, and the
  position is the only address the two builds share. A comment at an address none of the function's instructions starts at is
  `unmapped`, with reason `not_an_instruction`.
- **Another real name, or another comment in that slot, is a `conflict`, and `onConflict` says whose stands:** `keep_target`
  when omitted, or `keep_source`. `replay_markup` defaults the other way, to the journal, because a journal is the record of
  one program's own markup. Here the target's value was put there by somebody looking at the target, and the source's comes
  through a match that is evidence and not proof.
- **Not carried: labels, data and its types, bookmarks, and comments outside functions.** A label or a datum has no function
  whose text places it, and where a masked operand points is exactly what the hash does not compare. `comments_outside_functions`
  counts the source comments this leaves, one per comment type at an address, as every other count does.
- **Every name and comment of a source function is counted once,** under `applied`, `existing`, `conflict`, `failed`,
  `unmapped` or `not_carried`, by kind, and all but `existing` have a row: an `applied` row is how a caller checks a match
  before relying on the name. A journal that stops a pass among the functions leaves what follows the refused write in
  the source's order uncounted, and a name waiting for the end of the pass is counted either way (D156).
- **`dryRun` is true when omitted,** as `replay_markup`'s is: the report is what to read before the write.
- **What holds it:** `MarkupTransferTests`, on a fake engine: a name and a comment carried to the match at its new address,
  a conflict under each `onConflict`, what the target holds already as `existing`, a comment inside an instruction
  `unmapped` and one outside every function counted, a name analysis gave not carried, and every name and comment of a
  source function counted once; `TransferIntegrationTests` carries markup between two real builds.

## D149 — a transferred name or comment is journaled as the target's own edit, with where it came from

**Accepted.** The target's journal is what puts its markup back after a rebuild (D84), so a write that left no line there would be
lost with the project.

- **Each write leaves a `rename` or `comment` line in the target's journal,** of actor `agent`, with what it replaced, as a
  `rename` or `comment` call leaves. So `markup_history` lists it, `prior_markup` counts it, and `replay_markup` folds it and
  puts it back.
- **The line adds `from_program`, the source's store key, and `from_address`,** the function's entry or the comment's address
  there. A reader of the journal can tell a name somebody gave from one that came through a match, and go back to where it was.
- **No line of a kind of its own for the pass.** `replay` has one because a replay's line tells an open that the journal's edits
  are in the project again (D120). A transfer changes nothing about what the journal's other lines mean.
- **Nothing is written to the source's journal.** The source is only read, and may be open read-only or as a copy.
- **The pass holds the target's one write turn from before its first read,** as a replay does (D42), since it writes on what
  it compared. With `dryRun` it takes none.
- **Both programs hold a program slot for the whole pass,** since the nth instruction is read on both sides as the comments
  go. Under `--max-open 1` the second can never be resident beside the first, so the tool refuses by the number of slots
  before it leases either: the refusal a full pool gives advises `save_program` or `close_program`, and neither makes a slot.
- **A journal that refuses a line stops the pass,** with `completed` false and `notice` saying what the journal lacks, as D119
  stops a replay: the write it could not record is in the program, and going on would add more of them.
- **The comments of both programs are read with `ListComments`** ([B43](../bridge/decisions.md)), a page at a time, and not
  with one `GetComments` per instruction.
- **What holds it:** `MarkupTransferTests` journals a rename and a comment in the target with what they replaced,
  `from_program` and `from_address`, and stops a pass at the line a journal refuses; `TransferRefusalTests` refuses one
  program slot by the number of slots. The write turn held from before the first read has no test of its own.

## D150 — `field_access` reads the decompiler's p-code, chosen by a measurement against symbolic propagation

**Accepted.** "Which instructions read and write the field at this offset from this base" had two ways to an answer in Ghidra:
the decompiler's p-code, where a `LOAD` or `STORE` address is followed back to the value it is made from, and
`SymbolicPropogator` over the instructions, which reports each memory reference as a register plus a constant. Both were run
on the same functions of four binaries, and compared on the accesses whose base is a register as the function has it at entry,
the one kind of base both can name.

| Program                        | Functions   | Decompiler, ms | Symbolic, ms | Both | Decompiler only | Symbolic only | Of those, a join |
| ------------------------------ | ----------- | -------------- | ------------ | ---- | --------------- | ------------- | ---------------- |
| x86, a C++ runtime library     | 500 of 1498 | 10874          | 724          | 1160 | 74              | 134           | 40               |
| x86-64, a command-line tool    | 418 of 2087 | 4455           | 480          | 1758 | 51              | 213           | 150              |
| AArch64, a native host library | 237 of 237  | 4702           | 413          | 683  | 74              | 1914          | 1863             |
| ARM Thumb, a firmware image    | 70 of 70    | 1163           | 90           | 112  | 3               | 31            | 21               |

- **Where both answer they agree:** no access was a read to one and a write to the other, in any of the four.
- **What only the symbolic pass has is mostly wrong.** The last column counts its accesses at an address the decompiler makes
  from a join of two values: a pointer that moves in a loop. One pass over the instructions has the pointer's first value
  there, so `ldrsh w9,[x8,#0x2]!` in a loop is reported as the entry register plus 2 and plus 4, and `MOV RDX,[RDX+RAX*8]` as
  a constant offset with the index gone. On AArch64 that is 1863 of 1914.
- **The symbolic pass names few bases.** Past a register at entry it has a register "as set at an address", which says
  nothing about what the value is: 20017, 4379, 2924 and 484 of its references in the four. The decompiler names a stack
  argument, what a load returned and what a call returned: of its accesses on x86, 1252 are on an entry register, 1371 on
  the stack at entry, 3407 on a loaded value and 391 on a call's result.
- **The decompiler is the slower by an order,** 9 to 23 ms a function against 1 to 2, and is taken anyway: a wrong row costs
  the reader more than the wait, and the call pages by function under a time budget (B44).
- **Following a value back is memoized.** The first cut of the measurement followed each join's inputs anew and did not
  finish in eleven minutes on the first binary; with one answer kept per value it is the times above.
- **Rejected: the symbolic pass as a second source for what the decompiler leaves out.** What it adds is the rows above, and
  a reply that mixes them cannot say which of its rows hold.
- **Rejected: matching operands in the listing.** `[EDX+0x10]` says nothing of what `EDX` holds. Of the 15215 operands on
  x86 that are a register other than the stack pointer plus a constant, the decompiler puts 1163 on a register as the
  function has it at entry and 3307 on a value a load returned.

## D151 — what a `field_access` row is: a base, an offset, and what was passed on the way

**Accepted.** A row is what one instruction reads or writes through an address the code computes: a `LOAD` or `STORE` of the
decompiled function, held against the instruction it stands at (D157), with the address followed back through copies, casts,
added and subtracted constants and pointer arithmetic to a root.

- **`base` prints the root:** a register or stack location as the function has it at entry (`ECX`, `Stack[0x4]`, the names
  `decompile` gives in `inputs`, D137), what memory holds at another base or at a fixed address (`*(ECX+0x4)`,
  `*(0x404300)`), to three loads deep, or a call's result by the calling instruction (`call(00401020)`). `variable` is the
  decompiler's name for the root where it has one.
- **A join has no base.** Where the inputs of a join do not agree on one root and one offset, the row has `variable` and no
  `base`, so a search by base leaves it out. `FieldAccessIntegrationTests` has `ADD EAX,[ECX]` with `ECX` stepping in a loop
  under no base and absent from a search on `ECX`.
- **The joins are followed to a fixed point, before any access is read.** Each starts reached by nothing, and each round
  meets a join's inputs as the joins they come through then stand, until none moves. A join only moves down, from nothing
  to one value to none, and its flag only from clear to set, so the rounds end, and the answer does not depend on which
  join is met first. Followed from a value inside its loop, as the first cut did, a join met that value half followed and
  found no agreement, so one read had the register as its base and the same read placed after the loop's call had the
  memory the register was kept in. Followed one at a time from itself, as the next did, a join met another join half
  followed: a loop entered at its condition with a call in an if in its body had its reads under `*(0x404300)` and not
  under the `ECX` kept there, and a join inside a join that would agree once resolved had no base.
  `FieldAccessIntegrationTests` has the reads before the call, after it and in that loop under `ECX`. In the first 1000
  functions of the x86 sample 1907 of 14644 rows have no base, where 3309 of 14556 had none followed one at a time and
  3467 followed from inside the loop; in an x86-64 build of the same library, all 1602 functions, 4292 of 28410, where
  4715 of 28369 and 4827. Every row that gained a base is flagged, as a pointer that comes round a loop past a call is:
  1436 rows in 22 functions on x86, 468 on x86-64. One read is a pointer kept in a stack local, set to the parameter plus
  8 before the loop and read back after each call; it is now under the parameter, at `0x8`. The rounds cost no time that
  shows (D157 has the times).
- **`indexed`** says a term that is no constant was added, as an array index is; the offset is then the constant part.
- **`base_may_have_changed`.** The decompiler puts an `INDIRECT` on a value kept where a call or a store between could have
  written. The value is followed through it and the row says so. Stopping there would lose a `this` kept across a call: the
  measurement found 52 more accesses on an entry register this way on x86 and 9 on x86-64, 58 of the 61 also found by the
  symbolic pass. The flag is kept in three places the first cuts lost it: a join's input that comes back to the join past
  a call marks the join, as a pointer read at the head of a loop that calls; a base read through another base carries
  that one's flag, so `*(ECX+0x4)` is unsure where `ECX` is; and a join whose ways disagree, which has no base, keeps the
  flag of each way, as a pointer that steps round a loop and is passed by its address to a call. The rounds before
  cleared the flag there, on 326 rows of the x86 sample and 187 of the x86-64 one. `FieldAccessIntegrationTests` has all
  three. With them, and with the joins followed to a fixed point, 3282 of the 14644 rows of the x86 sample carry the
  flag, where 1719 of 14556 did with the joins followed one at a time and 1487 of 14534 before, and 1727 of the 28410 of
  the x86-64 one, where 1235 of 28369 and 763 of 28359 did.
- **A pointer the function itself stored in memory is under what it stored.** After `MOV [0x404300],ECX` a read through
  `[0x404300]` is a row on `ECX`, flagged where a call lies between, and not on `*(0x404300)`: the decompiler follows the
  value through the location. A search by `*(0x404300)` finds the functions that only read the pointer, and the notice
  of an empty match says so. Not taken: matching the location a value passed through as well, which gives one row two
  bases.
- **`kind` is `read`, `write` or `address`.** An `address` row is the field's address going into a call, into memory or out
  as the result, so the access is made elsewhere. It is given only where a constant was added, since the base alone is
  passed wherever the whole object is. With neither a base nor an offset asked for it is given only where the decompiler
  types the value a pointer: an integer plus one being stored is the same p-code, and was a row of the first cut.
- **A filter keeps a row** whose base is the text asked for, ignoring case, whose `variable` is, or whose root is the
  register asked for under any of its names, and whose bytes overlap `fieldSize` bytes at `fieldOffset`. The bytes are the
  instruction's own (D157). An offset of zero is a filter; an offset left out is none.
- **The match is on text, not on the object.** `ECX` in two functions is one object only if their callers pass one, and the
  tool's description says so. What follows a pointer across calls is `call_arguments` (D137).
- **Memory at a fixed address has no row, and a base that is one is refused** with where to look: the program records each
  read and write of a fixed address as a reference, which `xrefs` lists. The first cut gave them rows. The decompiler holds
  such memory as a location and not as a `LOAD`, and names the operation that uses the value: a read was a row at the
  instruction that consumed it, and a write at the function's return.
- **A constant a call or a store between may have replaced is no fixed address.** A local that starts null and a call
  sets through its address, the out-parameter of a COM or a string call, is read through as a row with no base, flagged,
  and the address the start and the constants make as its offset: `0x10` for the field at `0x10`. Taken for memory at
  that address, it had no row, and nothing listed it, as no reference names the address; with the joins followed first,
  4 rows of ucrtbase's first 1000 functions and 4 of the x86-64 build went that way that the round before had. A number
  a call may have replaced is no index either, and its row has the constants alone as its offset: 3 reads on x86-64 were
  taken for a table, one of them through a string's pointer that starts as a byte widened and that a call sets through
  its address. What memory holds at such a start, or at any load past it, is no base either, and the row is flagged:
  one level past an out-parameter the first cut gave `*(0x0)`, as if the pointer were kept at address 0. Past the three
  loads a base is printed to, the chain is still followed for the flag alone; the second cut stopped there, and from the
  fifth load past the null a row lost the flag. On the samples 4
  reads on x86 and 4 on x86-64 lost the base `*(0x1008a068)` or `*(0x1800920c0)`, a pointer that starts at a global and
  that a call may have replaced, and 4 `address` rows on x86, a count kept beside it less one, are gone. A start that is
  no null is an address as a search gives it: on a 32-bit target `0xffff8000` plus `0x10` is `0xffff8010`, where read
  as signed it was `-0x7ff0`. `FieldAccessIntegrationTests` has the null read once, round a loop and one to seven loads
  past it, a byte and the constants `0x500000` and `0xffff8000` as the start, and no reference to `0x10`; from the fifth
  load its rows turn red with the flag stopped at the depth a base is printed to. Rows on
  instructions that had none before and have no base and the flag: 24 in 18 functions on x86, 41 in 25 on x86-64 and 64
  in 15 on ucrtbase, 4 of the x86 ones and 12 of the x86-64 ones with the address of a global as their offset.
- **A table at a fixed address under an index is that memory too, and has no row.** Where a constant is added to a product,
  a shift or a value widened from one or two bytes, the constant is where the memory is and the other term a number that
  points nowhere. Without the rule such an access was a row with no base, the table's address as its `offset` and `indexed`
  unset: 46 of the 359 rows of the Thumb sample, a device's registers among them, and 3 of 14537 in the first 1000 functions
  of the x86 one. `FieldAccessIntegrationTests` has `MOV [EDX*4+0x40006000],EAX` and a byte table under `MOVZX EAX,CL` with
  no row, beside `MOV EAX,[EDX+ECX*4+8]` as `EDX`, `0x8`, `indexed`. Where the other term is not visibly a number, as a
  displacement read from memory or an index neither scaled nor widened, the p-code does not say which term is the address,
  and the row has the address as `offset`, and that term as `base` where a base stands for it: with an offset past
  `0x10000`, 4 of the 14648 rows on x86 (`MOV [ECX+0x1008a22c],EAX`, `ECX` read from a table), none of the 2476 on
  AArch64, and none of the 313 on Thumb, which was not run again with the joins followed to a fixed point. A value widened
  from four bytes to eight is left alone as well, since half a register can keep a pointer, so on a 64-bit target a table
  under a 32-bit index is a row, with no base and no flag: 18 of the 28410 rows of the x86-64 build, none indexed
  (`MOV qword ptr [RCX + RDX*0x1 + 0x50],RAX`, `RCX` an object at a fixed address and `RDX` a
  displacement read from a table and widened). `FieldAccessIntegrationTests` has one written. `xrefs` lists a table the
  program has memory for at the instruction that names it. An address outside the program's memory has no reference, so a
  device's registers the program has no memory for are in neither, and the tool's description and its refusal of a fixed
  address as a base say so.
- **Not rows:** a local the decompiler holds as a stack location, which is no `LOAD` or `STORE` and which `function` `full`
  lists; the address of a local passed on, since the stack pointer is no base of an `address` row; and an access the
  decompiler dropped as unused. A `LOAD` or `STORE` the decompiler leaves on the stack pointer is not dropped: a local array
  under an index is a row with that register as its `base`. `FieldAccessIntegrationTests` has `MOV [ESP+EDX*4],ECX` as
  `ESP`, `-0x20`, `indexed`, and the x86 and x86-64 samples have 12 such rows each, the AArch64 one 10.

## D152 — `field_access` pages by function, and an empty match says what it read

**Accepted.** A search over every function decompiles each, at the 9 to 23 ms a function D150 measured and more for a large
one, so a whole program does not fit one call.

- **`offset` and `limit` count functions, in entry order;** 500 by default, 1000 at most. A page also ends after the function
  that takes it to 500 accesses, or when the server's time for a page runs out (B44). It holds whole functions, one at
  least, and `next_offset` is the first function it did not read, so the next page repeats and skips nothing.
- **`stopped_by`** says which of the three ended the page early, and `notice` how many functions it read.
- **A match that keeps nothing says how many functions it read,** so that no rows in one page of a larger program is not
  read as no access in the program.
- **A function that does not decompile is in `failures`** with the reason, and the page goes on.
- **Rejected: a cursor by access.** A page would end inside a function and the next would decompile it again.

## D153 — `decompile_all` no longer holds up the other calls on its program

**Accepted.** D136's tool said of a large program that "other calls on it wait": the sweep held the engine's lock for its
whole length, and a lease on a program is shared, so every other call on that program queued behind hours of decompiling.
The sweep now takes the lock a function at a time ([B45](../bridge/decisions.md)).

- **The description says what a caller sees now:** other calls on the program are answered meanwhile, each after the
  function then being decompiled, and an edit made meanwhile shows only in the functions decompiled after it. The file is
  therefore not a snapshot of one state when the program is edited during the call, and the description is where a caller
  learns that.
- **Nothing serializes edits against the sweep.** Making `decompile_all` take the session's write turn would give a
  snapshot back and bring the hours-long wait back with it, for every edit. A caller who wants one state does not edit
  until the call returns.
- **The failures file already says what a cut-short sweep left out.** A program closed under the sweep ends it with a
  failure that names no function, and `decompile_all` gives that reason to every function the stream did not answer for,
  as it does for a decompiler that could not be recycled (D136). A function removed meanwhile has a row with the server's
  own reason.
- **The tool still drains the stream into memory before it writes,** so it is never the slow reader B45 waits for. Its
  memory is in this process and bounded by the C it writes.
- **What holds it:** `DecompileStreamPacingTests` renames the last function while `decompile_all` runs and finds the new
  name in its C, ends a sweep whose program is closed under it saying so, and fails a function removed ahead of a sweep
  at its entry; `WholeProgramToolsTests` has the failures file name every function a sweep cut short did not reach.

## D154 — the store's format is the client library's `AnalysisStore`, and `PersistStore` derives from it

**Accepted.** The batch extractor keeps analyses now ([B46](../bridge/decisions.md)), and it had to keep them in this
server's store or in a format of its own.

- **One format, with one implementation.** The layout, the markers, the import lock, `Heal` and the
  quarantine, the discard of an unfinished import and the list of finished keys moved to
  `Const24.GhidraSharp.AnalysisStore`, as they were. `PersistStore` derives from it and keeps what only this server
  has: the tag of an import after the first (D123), `ImportSpec`, the snapshots folder and `Entries`.
- **The marker file is written by one method,** `AnalysisStore.SaveImportRecord`, which takes the stated placement as
  names and values. `PersistStore.SaveImport` passes its `ImportSpec` through it, so the batch and this server write
  the same lines.
- **Source that names these members through `PersistStore` compiles as it did.** The nested types `ImportedPlacement`,
  `ImportProvenance`, `QuarantinedEntry` and `PartlySetAsideException` are `AnalysisStore`'s now.
- **What an entry a batch imported lacks:** a `.holder` file while the batch has it open, since the batch does not write
  one, so this server's refusal of a project a batch holds names no holder; and a line for the import in the markup
  journal, or for a damaged project the batch's `Heal` moved aside. This server reads both from the store instead
  (D158).
- **`AnalysisStore.IsHeldByAnother` reads Ghidra's refusal of a held project,** the text `ProjectHolder` already matched,
  for both callers.
- **What holds it:** the store's own tests, unchanged and green against the moved code, and
  `BatchExtractorIntegrationTests`, where `SessionManager` opens by hash alone what a batch saved.

## D155 — a function's fingerprint is computed in the client library

**Accepted.** `function_fingerprint`, `function_fingerprints` and `transfer_markup` computed the code hash and the shape
in this server, so the batch extractor, which writes the same rows for a corpus ([B48](../bridge/decisions.md)), would
have computed them a second time.

- **`Const24.GhidraSharp.CodeFingerprint` is the one place:** `Of(function, instructions)` gives the instruction count,
  `code_hash`, the masked operands, the callee count and the named callees, and `MaskedText` the line the hash is of.
  The version prefix `v2:` and the rule for a real name moved with it. Nothing about the hash changed, and a hash
  recorded before this compares equal.
- **`TsvHeader` and `TsvRow` are the row of `function_fingerprints`' file,** so that file and the batch's
  `<stem>.functions.tsv` are one format.
- **A server too old to mask is `GhidraServerTooOldException` from the library,** which the tools turn into the error
  they gave before.
- **What holds it:** `WholeProgramToolsTests` holds a row of `function_fingerprints`' file to what `function_fingerprint`
  gives; `BatchListingRowsTests` holds the batch's `functions.tsv` to `TsvHeader` and the row, and the hash to its masked
  text; `GraphToolsTests` refuses a server older than the client. That a hash recorded before compares equal has no test
  of its own: it rests on the code having moved unchanged.

## D156 — a name another function of the target already holds is not carried, under either `onConflict`

**Accepted.** D148 called a conflict what the matched function itself holds. A name can also be held by a different function of
the target: somebody named it there, or it came across earlier through another match. The first `transfer_markup` wrote the
source's name over it regardless and counted it `applied`, and the target then had two functions of one name, which `rename`
by name refuses to choose between.

- **Such a name has a `not_carried` row of kind `rename`, with reason `name_taken`,** the matched function's entry as `target`,
  and `name_held_by`, the entries of the target functions that hold the name. It is counted under `not_carried`.
- **It is not written under `keep_source` either.** `onConflict` chooses between two values for one place. Here the place is
  free and the name is not, and writing it settles nothing: the name on two functions no longer says which. Either the match
  is wrong or the earlier name is, and the row gives the caller both addresses to look at.
- **Rejected: counting it as a `conflict`.** A conflict row is written under `keep_source`, so the bucket would hold rows that
  setting writes and rows it does not.
- **The match stands for the rest.** The function is still counted `matched` and its comments go, since the name is evidence
  about the name and the hash is evidence about the code.
- **The name the matched function already has is `existing`,** whoever else holds it: nothing would be written.
- **Only the target's functions are looked at.** A label or a datum of that name is not, as the pass lists no symbols.
- **The names are those the target holds when a pass reaches its end,** kept up to date with each write, and in a dry run with each
  write a pass would make. Under `keep_source` a write takes a name off the function that held it, and the name is then
  free: the function matched to it gets it whichever of the two the pass reaches first, and through as many such writes as
  it takes, with its row where its function is in the source's order. Read once, the names left it uncarried at a holder
  that no longer had it, and a second pass carried it. Two functions of the target that hold each other's names keep them,
  since neither is ever free.
- **A pass the journal stops gives a name still waiting reason `pass_stopped` where a write could still change it,** in a
  `not_carried` row of kind `rename` with no `name_held_by`. A refused line (D149) stops the pass after the writes it made,
  one of which may have freed the name, and before those it did not, some of which could have. So the reason is
  `pass_stopped` where the name is free at the stop, and where every function holding it is one a write the pass did not
  make could have renamed: the match of a source function after the stop, where that function has a real name the match
  lacks, or the match of a name still waiting that such writes could free in turn. Read at the stop, the holders gave the
  first a `name_taken` row that named no function holding the name. A pass run again once the journal takes lines
  settles them.
- **Where some holder of the name is one no such write could have renamed, the name is `name_taken` at the stop, with
  `name_held_by`,** as at the end of a pass, and `name_held_by` names every function holding it at the stop. Under
  `keep_target` that is every name still held: a name a source function waits for is a real one, and a write over its
  holder is a conflict the target keeps. Under `keep_source` it is a name one of whose holders no write the pass did not
  make could rename, such as a holder no source function matches, or the match of a name still waiting that is itself
  taken for good. Giving every waiting name `pass_stopped` withheld a holder the pass knew to be final, and so did a rule
  that gave it where any one holder was such a function, or that counted the match of every waiting name as renamed. So
  the waiting names are gone through until a round frees no more: where x is held by w's match, and w by a function
  nothing renames, the stop gives both `name_taken`, as the end of the pass does. What it cannot see is whether a write
  after the stop would itself have waited, so such a write still counts as one that could rename its match.
- **What holds it:** `MarkupTransferTests`, whose theories on a stopped pass have a name freed at the stop, one a write
  after the stop could free, a later function that holds the name already or has no real name, a name with two holders
  of which one is final, and a chain of two waiting names. Taken out one at a time, the real-name clause, the clause
  that the match lacks the name, the one-final-holder rule and the chain each turn exactly one of those rows red.
  `TransferIntegrationTests` has a name another function holds on a real engine.
- **Rejected: settling them at the stop by the rule the end of a pass uses.** A name held there by a function that a write
  the pass never reached would have renamed would read as `name_taken`, though that write could have freed it, and a free
  one could not be written, since a pass that stopped writes nothing more.
- **The note says where such a pass stopped only as far as the counts show it.** A stop among the functions leaves what
  follows it uncounted and without a row, so the match counts under `source_functions` add up to less than its `total`
  where a function came after the stop; a stop among the names written at the end of the pass comes once every function
  was read, and leaves every function counted. The write the journal refused has its row, and the reply does not say
  which row it is.
- **Of two source functions that share a name, the first match takes it** and the second has a `name_taken` row at the first,
  so the pass itself never gives one name to two functions of the target.

## D157 — a `field_access` row is held against its instruction's own p-code

**Accepted.** A `LOAD` or `STORE` of the decompiled function is not always what an instruction does, in two ways that were
measured, and a row that follows the decompiler there names the wrong instruction or the wrong bytes.

- **The decompiler makes one value of two instructions' accesses.** Two reads or writes side by side become one twice as
  wide, standing at the later instruction, and the earlier has none. `MOV EAX,[ECX+0x18]; MOV EDX,[ECX+0x1c]; RET` under an
  eight-byte return type was the one row `00401103`, `ECX`, `0x18`, 8 bytes, so a search for the field at `0x18` returned the
  instruction that reads `0x1c` and left out the one that reads `0x18`.
- **The decompiler reads what a type says and takes the instruction's bytes out of it.** Where a pointer is typed, a read of
  one byte is a read of the element pointed at, cut down or masked at once: `CMP byte ptr [ESI+0x48],0x0` was a 4-byte row,
  and a filter kept it for a field it does not touch.
- **The check.** The server reads the raw p-code of the instruction a `LOAD` or `STORE` stands at: its own loads and
  stores, their sizes, and each address as a register plus a constant where it is one. A decompiler access no wider than
  one of the instruction's stands as it is: where the decompiler splits what an instruction reads, as a 16-byte move read
  as two halves, a row is one piece.
- **A wider read that is cut down at once is the bytes cut out.** Every use of the value has to take the same bytes, by
  `SUBPIECE` or by a constant mask that reaches no further than the instruction read, and the instruction has to read that
  many. The row is those bytes at their own offset.
- **A wider access that is a join is a row for each instruction.** The others are looked for back from the instruction,
  through at most 32 that only fall through, on the same register while no instruction writes it, or on a register those
  instructions copied it into, and are taken only where the pieces cover the decompiler's bytes in one way. Each row has
  its instruction's own offset and size, and `merged_with` names the other instructions. An instruction the decompiler
  reads both for itself and as half of a join is one row, which names the other half.
- **A half the decompiler also keeps for itself is a second claim.** Its access may be only the one kept, and the half the
  decompiler joined an access of the same size on another register in those instructions, through a copy of the
  register. `MOV EDX,ECX; MOV EBX,[ECX+0x18]; MOV [ECX+0x40],EBX; MOV EAX,[EDX+0x18]; MOV EDX,[ECX+0x1c]` took the first
  read for the half of the returned eight bytes, so its row named the last instruction and the read through `EDX` had no
  row. Such a join is not told. An access of the same size on another register beside a half kept for nothing else
  leaves the join told: the frame's locals and arguments stand beside pushes of a field's two halves.
- **A register those instructions copy the half's register into reaches the same bytes.** An access through it is near,
  as one on the register itself, until the copy is written again; a copy into the half's register ends the look back, as
  any write of it does. Where two instructions then reach the half, the join is untold. In
  `MOV EDX,ECX; MOV EBX,[ECX+0x18]; MOV EAX,[EDX+0x18]; MOV EDX,[ECX+0x1c]` the first read is dead and the decompiler
  joined the read through `EDX`: taken on `ECX` alone, the dead read was the half and named the last instruction, and the
  read the decompiler joined had no row. Without the dead read, the read through the copy and the one on `ECX` name each other. The
  second claim's example above is untold by this rule as well.
- **What cannot be told is said.** A join whose halves go through two registers, or past an instruction that writes the
  register, or whose half kept for itself has a rival of its size on another register, keeps the decompiler's offset and
  size in one row marked `wider_than_instruction`. A search that takes such a row in may be taking a neighbor's bytes, and
  the mark is how the reader knows.
- **An access in a delay slot is a row at its own instruction.** On SuperH the instruction after a branch runs before the
  branch lands; the branch's raw p-code holds the slot's, and the decompiler puts what the slot reads at the branch. The
  row is at the instruction in the slot where one there makes the same access, by register, displacement and size: `rts`
  with `mov.b @(3,r4),r0` in its slot was a row at the `rts`. The field's address a store in the slot puts in memory is an
  `address` row at the slot as well, and on MIPS a join whose later half is in the slot names the instruction in the slot,
  as does the marked row of a join that cannot be told. Only written code was run, SuperH and MIPS: an access the slot's
  instruction makes through a register the branch writes first is not matched and stays at the branch.
- **Measured** on three of the samples of D150 and an x86-64 build of the x86 one, before and after, through the client,
  and on a C runtime library for x86. The comparison is of a row's size with the one memory operand of its instruction in
  the listing, which x86 text states. The rows are as they stand with the joins followed to a fixed point (D151), the
  second claim, the copies and the delay slots; the Thumb sample was not run again with them.

| Program                                 | Rows  | Wider than the operand, before | After | Halves of a join | Marked |
| --------------------------------------- | ----- | ------------------------------ | ----- | ---------------- | ------ |
| x86, the first 1000 functions           | 14644 | 375 of 14219 compared          | 0     | 44               | 0      |
| x86-64, the same library, 1602 of 1602  | 28410 | 645 of 27551 compared          | 0     | 0                | 0      |
| x86, a C runtime, the first 1000        | 11568 | not compared                   | 0     | 42               | 0      |
| AArch64, 287 of 287                     | 2476  | not compared                   |       | 2                | 0      |
| ARM Thumb, 99 of 99, not run again      | 313   | not compared                   |       | 0                | 0      |

- **It costs no time that shows.** The raw p-code is read once for an instruction, and only for one with a row: the x86-64
  sample took 54.6 s before and 50.6 s after, each beside another run, which shows no slowdown and is no benchmark. With
  the second claim, the delay slots and the joins of D151 followed to a fixed point, its pages took 23.0 s and 22.1 s,
  where the round before took 25.8 s and 21.4 s, the two servers run in turn on a machine other work shared: no slowdown
  shows there either. With the copies, one run took 23.3 s.
- **Only the size is checked.** Where the sizes agree the decompiler's offset is taken as it is, and an instruction whose
  raw p-code has no load or store of the kind leaves the row as the decompiler has it.
- **`FieldAccessIntegrationTests`** has the three instructions above as two rows that name each other and a search for
  `0x18` that returns `00401100` alone; the join through a copy of `ECX` as one marked row; and `MOV AL,[ECX+0x48]` and
  `TEST byte ptr [ECX+0x48],0x1` under an `int *` as one-byte rows a field at `0x4a` does not match. It has too the two
  dword stores of a call's eight bytes as two rows; a read kept for a store and as half of a join as one row that names
  the other half; the halves either side of `ADD ECX,8` as one marked row, where read as found they would swap offsets;
  the second claim above as one marked row, and again with the copy made by `PUSH ECX; POP EDX`, which the look back
  does not follow; a read through `EDX` beside a half kept for nothing else as two rows; the dead read beside a read
  through a copy as one marked row, and the read through the copy alone as two rows, each in a test of its own;
  `MOV AL,[ECX+0x48]; MOV AH,[ECX+0x49]; AND AX,0x1ff` under an unsigned short return as two rows; and the delay slots:
  on SuperH a read in a slot and the field's address a store in a slot puts in memory, and on MIPS the halves of a join
  either side of a branch and a marked row held at the instruction in the slot. Each of these turns red with its rule
  taken out. In the second claim's first example the read through `EDX` goes through a copy, so it is near and no
  rival, and the rule that two instructions reaching the same bytes leave a join untold answers before the second
  claim's own check is asked: that rule turns it red, and the dead read too. The check, a rival of the half's size on
  another register, is what the copy through the stack stands on, and with it taken out that join is told, two rows that
  name each other, and only that test of the class turns red. A mask let reach past the bytes the instruction read makes
  the two byte reads one row of the byte at `0x48`, at `00401323`, and only the mask's test turns red. The copy rule
  taken out turns the dead read's test and the copy's alone red, and no other: the read through the copy alone becomes
  one marked row at `004012e5`. A base read through a constant a call or a store between may have replaced, a guard
  with no image before, is no base now (D151), and its test turns red where one is printed.
- **Rejected: a second decompile in a style that does not join.** It doubles the decompiler's time, which is the cost of
  the call (D150), and has neither the names nor the types a row's `variable` and its `address` kind are read from.
- **Rejected: marking every wider row and splitting none.** The instruction that reads the field asked for would still
  have no row.
- **Rejected: any access of the same size on another register as a rival.** Without the second claim, the frame's locals
  and arguments beside pushes of a field's two halves made 4 of the 21 joins of the C runtime wider, 8 rows that had
  named each other rightly.

## D158 — `prior_markup` reads the store's record of the import, and its quarantine, beside the journal

**Accepted.** A batch run writes into the store and never into the journal ([B46](../bridge/decisions.md)). After it
healed an entry, or imported a binary whose entry was moved out by hand or whose store was wiped, the last import line
was still the one this server wrote for the project before, and `prior_markup` read an edit saved into that project as
in the new one: a probe had one edit, `before_last_import` 0, no `freshly_imported`, nothing quarantined, and no word of
`replay_markup`.

- **An import that the entry's record has and no import line has starts a new project, at the time the record gives.**
  The record is the entry's `.import`, with `imported_at` and `imported_by_client`, which every import writes since D124,
  the batch's among them. Read as an import line placed among the lines by time, it makes what was journaled before it
  `before_last_import`, and the note names who made the import and `replay_markup`. `prior_markup.unrecorded_import`
  gives `at` and `by`.
- **The import line carries `imported_at`, the record's time, so the server's own import is joined exactly.** The server
  takes one instant for both before it writes either. A record whose time no line carries, later than the last import
  line, is another process's.
- **A line from before `imported_at` was written is its record's where the record is less than a minute after it.**
  Those builds wrote the line, then the record, and none was published. A line that carries the field needs no window:
  another import half a minute after it is another import.
- **A record older than the last import line changes nothing.** The two then disagree, as after a store was switched
  under a journal, and the lines are read as they were.
- **The quarantine folders of the key are read from disk,** by `AnalysisStore.QuarantinedFolders`. Each that no
  `quarantine` line names is in `quarantined`, with the reason that another process set it aside and told its own caller
  why. A line names a folder by its name, as the store's base can be spelled otherwise than when the line was written.
  The error of an open that fails lists them too. A folder with nothing in it is not listed: the heal makes the folder
  before it moves anything in, so a process killed in between leaves an empty one, as earlier builds of this release did
  on every refused move, and the listing read each as a project set aside, on every open. A heal whose move is refused
  removes the folder it made.
- **Not done: the batch leaving alone an entry that has a journal.** The journal is under this server's `--journal-dir`,
  apart from the store, and a batch given the store cannot find it, so it cannot know which entries have one.
- **Known limit: a store shared by two machines compares two clocks.** The lines carry this server's time and a record
  the importer's, and a skew wider than the time between the last line and another machine's import reads that import
  as older than the line.
- **What holds it:** `MarkupSummaryTests` for the join, the window and the folders; `MarkupJournalTests` for the field
  on the import line, written to the tick; `BatchListingRowsTests` for a batch that heals an entry, and that imports
  into an entry moved out and into a wiped store; `PersistStoreHealTests` for the listing of the quarantine, an empty
  folder it passes over, a refused move that leaves no folder, and a failed open whose error names a folder no line names;
  `JournalImportLinesTests` for `open_program` on a real engine and the instant both records of its import share.

## D159 — every tool declares all four hints

**Accepted.** A tool that leaves a hint out does not leave it unsaid: a host reads the protocol's default, which is not
read-only, destructive, not idempotent, and open world. `save_program` and `server_info` declared none, so both were
read as tools that may destroy and that reach outside this machine; every read declared `ReadOnly` alone, and the
markup tools `Destructive` alone, so all of them but `run_script` were open world by default too. Every tool now
declares the four, by what a call does on its own account, at its worst over the options it takes.

- **A read is read-only, destroys nothing, repeats, and is closed world.** It changes no program, no project's contents
  and no file a caller names. The protocol gives the middle two a meaning only for a tool that is not read-only, so the
  closed world is the one hint of a read that a host reads differently than before.
- **A read can make the server write its record of an open, and stays read-only.** A read of a program whose JVM was
  suspended for its slot, or died, starts one. That start rewrites the holder marker beside the project and, for a
  program opened writable, appends a `writable_open` line to its journal, after a `jvm_death` line where the JVM was
  found dead. `markup_history` shows the lines. They are `open_program`'s writes made again: the slots and a JVM's death
  decide which call meets them, not what the call asks, the lines carry no edit and `replay_markup` writes nothing for
  them, and the clean program suspended for the slot loses nothing. The caller let them be written when it opened the
  program, with a tool declared a write. Rejected: declaring every read not read-only for them, which leaves a host no
  read at all.
- **`server_info` is not read-only, a third beside D146's two.** Its `store` and `journal` checks create each folder where it
  is missing and write and delete a probe file there. That is the call's own doing, on every call, and no open stands
  behind it: it needs no open program, so it can be the first write this server makes on a machine. It
  destroys nothing and repeats, and its description says what it writes. A host that calls only read-only tools in some
  mode does not call it there, as it did not while the tool declared nothing, which is the cost of the hint saying what
  the tool does; the other way, a host would create folders where its user asked for no write.
- **`decompile_all` and `function_fingerprints` stay not destructive (narrows D146).** D146 called the file new or the
  same text again, which holds only while the program has not changed: a call after an edit replaces the export taken
  before it. What is replaced is the tool's own answer for the same program, at a path the server alone names, and each
  description says the file is rewritten; a caller that wants an earlier export keeps a copy. `Destructive` is said of
  the program, its project and what a user made, and declaring it here would have a host confirm each export as it
  confirms a write to the program.
- **`save_program` is destructive and idempotent.** A save replaces what the project held with what the JVM holds, and
  the project keeps no earlier version: until the save, closing with `force` gives the edits up, and after it nothing
  does. A second save with no edit between writes the same program again.
- **The markup tools are destructive, and all but `analyze` idempotent.** `rename`, `comment`, `bookmark`, `set_type`
  and `define_function` each replace what a place held, and the same call again finds the value it wrote or is refused
  with the program as it was; a second `replay_markup` or `transfer_markup` pass counts its writes as existing.
  `analyze` follows what the run before it made, so a second run can make more.
- **A repeated call still writes its journal line.** Idempotent is said of the program and the project. The line a
  repeat appends gives the same value for the same place, and `replay_markup` takes the last word on each place, so a
  host that sends a write again after a timeout leaves the program and a replay of it as one call would.
- **`open_program` destroys nothing and is not idempotent.** It adds an import or opens one, and changes none. Opening
  the same binary again returns the same id, but `separateCopy` takes another copy on each call.
- **`close_program` is destructive and idempotent.** With `force` it discards unsaved markup; closed, the id is unknown
  and a second call is refused.
- **`run_script` alone is open world,** and destructive and not idempotent: a script does what its text says. Every
  other tool reads and writes this machine's files and talks to a JVM on loopback.
- **What holds it:** `ToolsListTests` has a row per tool, 46 with `run_script`, and fails for a tool with no row, a row
  with no tool, and a hint that is absent or differs.

## D160 — an `encoding` schema lists every spelling the docs promise

**Accepted (amends D118 on what the `enum` holds; D32's matching of a value in any case stands).** D118 gave the `enum` four names and
had each tool take five more spellings beside them, and D32 has an option with an `enum` match its value in any case. Both
hold where nothing stands between the caller and the tool: called through the SDK's own client over stdio, `utf16` and
`UTF8` for `encoding`, `FULL` for `detail`, `UP` for `direction` and `eol` for `commentType` each reached the tool, because
neither the SDK's server nor its client holds a call against the `enum`. A host that validates the arguments against
`tools/list` before it sends them refuses each of those itself, and the tool's tolerance is never asked. `utf16` is the
name `read_string` documented in 0.7.0, which had no `enum`, so such a host refused a call that worked a version before.

- **Every spelling the docs promise is in the `enum`:** the four advertised names first, then `utf8`, `utf16le`,
  `utf16be`, `utf-16` and `utf16`. D118 declined this as two spellings of each reading as eight encodings; the
  description says which spellings are one encoding, `utf16` beside `utf-16` among them, and a reply still names only
  the four.
- **Case is folded, and promised to nobody.** A tool still reads `UTF-8`, `FULL` or `eol` when one arrives, and an
  encoding with space around its name. No `enum` can list every case, so the docs name the spellings a schema lists and
  no others, and a client that validates sends those. The `slot` of a journal line has no schema before it, and the guide
  still says it is read in any case.
- **The spellings are written once.** `TextEncodings` holds one table, which `Canonical` reads a name by and both
  schemas take their `enum` from, so a spelling a tool takes and a schema omits differs from a listed one in case or in
  the space around it, and in nothing else.
- **An option that may be null lists null.** `find_bytes` leaves `encoding` null for ASCII, and the SDK writes no null
  into an `enum`, so its schema allowed null by `type`, stated it as the `default` and refused it by `enum`. The filter
  that closes each schema adds null to the `enum` of an option whose `type` allows it, here and for any option after it.

`ToolsListTests` holds it against the schema a real server process lists.
`Each_encoding_spelling_the_docs_promise_validates_against_the_schema` has each of the nine validate for both tools, and
`UTF-8` and an unknown name not; `Each_option_advertises_the_values_it_takes` holds both lists whole and in order, which
D118 cites it for; and `Each_option_with_an_enum_validates_its_own_default` holds every such option to the default it
states, the null among them.

## D161 — the older viewer of D121 runs on its own tree's client

**Accepted (narrows D121: the viewer before B33's lock no longer runs beside this tree's client).** B52's gate refuses a
server that names no wire before any call but `Ping`, and the server from before the lock names none, so passing it to
this tree's program as `--viewer-args` ended in `GhidraServerTooOldException` at the viewer's start. `bench/README.md`
now unpacks that commit whole, adds this tree's program to it and runs the program there, so the client, the holder and
the viewer are all that commit's, the server B33's figures came from.

- **No way past the gate.** B52 gives a caller that must reach an older server that server's client, and the bench is
  a caller like any other.
- **`--viewer-args` stays,** for a viewer of another build that speaks this tree's wire.
- Rejected: building the old server alone and patching it to name a wire, which would measure a server no commit holds.

## D162 — the tool carries its own server, and the Release attaches no zip

**Accepted (supersedes D29's "`dotnet pack` has to stay out of it"; the tool's install of D18 becomes one package).** The
tool shipped without a server, so a user installed two things and updated them apart: `dotnet tool update` brought the
new client half, the server stayed where `--server-dir` named it, and B52 refused it at the first call that starts one. A
host running several sessions met a second gap: a new copy reached a session only through a new session, since a
reconnect starts the same command line again.

Measured on 2026-11-29, on Windows 11 with SDK 10.0.404:

- **A directory junction over a published copy pins nothing.** The host keeps the junction's path, and `server_info`
  reports the server through it, so after a repoint an old process starts the new build's JVM and loads the assemblies it
  had not yet loaded from the new build. Both builds name one version and one wire revision, so nothing refuses.
- **`dotnet tool update` under a running tool fails** with `Access to the path ... is denied` on the old version's folder,
  and leaves that version installed and the process whole. With nothing running it succeeds.
- **`dotnet tool execute <id> --prerelease`, with no version, runs the newest package of its source** from that version's
  own folder under the NuGet packages folder. A process already running keeps loading from its own version, and a kill of
  the outer process ends the tool's.

So a package version is the unit of a copy: each in its own folder, a process on one version for its life. The tool now
carries the server beside its dll, where the locator finds it as `BesideApp`, and a host's restart of the tool brings
both halves at once.

- **The payload is `installDist`'s, not `publishServerBeside`'s.** The publish hook writes an argfile naming the build
  machine's Ghidra (`server/build.gradle:156-159`), a private path in a public package. The tool takes the jars as the
  server package does, and finds Ghidra as any launch does.
- **The locators keep their order** (D30). `--server-dir`, `--argfile` and `GHIDRASHARP_SERVER_DIR` still outrank the
  folder beside the dll, so a server a user built still runs, and a variable left from 0.7.x still wins: the CHANGELOG
  says to remove it.
- **The Release attaches no zip.** Its readers were the tool's users. A library user takes `Const24.GhidraSharp.Server`,
  and nothing offers the server to clients in other languages, so each half has one way in: three packages.
- Rejected: a fixed launcher reading a pointer file, which pins a process as well but proves a layout no user installs.

## D163 — a candidate is the release's tree under a version suffix, and Gradle's version takes none

**Accepted, for the three packages and for Gradle's version.** A release is tried in the field before it goes out, and
D162 made a package version the unit of a copy, so a candidate needs a version of its own: `0.8.0-rc.1` beside the
`0.8.0` it becomes. `dotnet pack -p:VersionSuffix=rc.1 -p:ReleaseRehearsal=true` now packs one, and the tool installed
from it says `0.8.0-rc.1` in `server_info` and in its handshake.

Measured on 2026-11-29, with SDK 10.0.404:

- **The SDK ignored the suffix.** `Microsoft.NET.DefaultAssemblyInfo.targets` composes `VersionPrefix-VersionSuffix`
  only where no `Version` is stated, and each package here states its own: a pack with `-p:VersionSuffix=rc.7` wrote
  `Const24.GhidraSharp.Mcp.0.8.0.nupkg`. `Directory.Build.targets` now appends the suffix to a stated version, and
  leaves alone one that ends with it already, as the SDK's own does for a project that states none.
- **With it** the package is `Const24.GhidraSharp.Mcp.0.8.0-rc.1.nupkg`, its assembly's informational version
  `0.8.0-rc.1+<commit>` and its assembly version `0.8.0.0`.
- **A candidate builds apart from the tree.** The suffix is in the assembly, so a candidate's pack builds; under
  `--artifacts-path` it built the client and the tool in about four seconds and left the tree's `bin` as it was, which
  is how `ToolPackageTests` packs one inside a suite that runs from the tree's build.
- **The pack guard already had the form.** A heading may name a prerelease (`## 0.9.0-rc.1 — YYYY-MM-DD`), so a
  suffixed pack against the release's dated heading is refused for naming another version, and one against a heading of
  its own packs: a candidate goes out as a release only under its own heading, and packs with the rehearsal switch
  until then (`DatedChangelogHeadingTests`).

- **The five places keep the release's version.** No file changes for a candidate, so `VersionAgreementTests` in a tree
  built with the suffix takes that suffix, and only that one, off what `server_info` reports before it compares; with
  that taken out, the same build read `server_info=0.8.0-rc.1` against five places saying `0.8.0`.
- **Gradle's `version` takes no suffix,** so a candidate's server jar is `GhidraSharpServer-0.8.0.jar` and
  its `Ping` answers `0.8.0`. The server's version is compared nowhere, since the wire revision is the gate (B52); it
  is written into a store entry's import record, shown as `analyzed_under` and `running_under`, and named in the
  refusal of an older server. A suffix there would come from a second switch, on a second command (`installDist` runs
  before the pack), and nothing holds the two together: a candidate whose halves name different candidates would be a
  new way to be wrong, in a package that pairs them by carrying both. What tells one candidate from another is the
  tool's `source_revision` (D164), finer than a suffix. It names the commit of the tool's assembly: that the jar beside
  it was built from that checkout's server sources is the pack's check (D165), with `server.source` saying `BesideApp`.
- What that gives up: a store entry imported under a candidate records server `0.8.0`, as one imported under the
  release does. If that has to be told apart, the entry should record the source revision, not a suffix.
- Rejected: the suffix written into the three csprojs and `build.gradle` for each candidate, which is five edits and a
  commit a candidate, and makes the candidate's commit differ from the release's by more than the heading's date.

## D164 — `source_revision`: the commit a build came from, in `server_info` and on every journal line

**Accepted.** A version names a release and every build of each of its
candidates alike, and a journal line outlives the build that wrote it. `server_info` now has `source_revision` beside
`version`, and every journal line ends with it.

- **The value is the whole commit hash,** 40 hexadecimal digits, as the build read it from its git checkout: the part
  of the assembly's informational version after the `+`, which the SDK's source control targets put there. Whole,
  because a short form's length is the reader's choice and a whole one matches `git log` by prefix either way. Only
  a whole hash is taken, 40 digits or the 64 of a SHA-256 repository, and it is the last part of the build metadata
  by its dots: a suffix with metadata of its own, `rc.1+lab`, makes the informational version end `+lab.<commit>`,
  and the field is still the commit.
- **Where the build read none,** as a Debug build outside a checkout does, a journal line carries `null` and
  `server_info` leaves the field out, as that reply leaves out every value it does not have (D31). A Release build
  there is refused.
- **`server_info`: a field of its own, not a suffix on `version`,** which a host compares with a package's version.
- **The journal: on every line, written in the one place every line passes.** All of the journal's writers end in
  `AppendLineAsync`, which adds the field, so no kind can lack it. On each line, and not once at an import or a start:
  a line is read alone, by a search, and two servers of different builds can append to one program's journal.
- **Last on the line.** A line still opens with `v`, `ts`, `kind` and `actor`, and what it says comes before who
  wrote it. It costs 61 bytes a line.
- **A reader has it among the common fields:** `MarkupEntry.SourceRevision`, `null` on a line written before this
  version, and `markup_history` gives it on each row that has one.

Measured: a build in this checkout stamps `0.8.0+<40 digits>` in Debug and in a pack alike. **It names the checkout's
HEAD, not the tree:** a candidate packed from a tree with nine files changed and not committed reported HEAD's commit.
So the field says which commit a build started from, and a release, packed from a clean tree, is that commit. Nothing
marks a build of a changed tree; a mark would cost a `git status` in every build, and was not built. The release
skill asks instead that `git status --porcelain` print nothing before the pack that goes out.

`ToolPackageTests` holds the candidate installed from its package to the suffixed version and to the checkout's HEAD;
`VersionAgreementTests` holds what is taken for the commit, and `server_info` to leaving the field out where there is
none. `MarkupJournalTests` holds the lines of four writers to end with the field as the build has it, and the lines of
nine kinds to their own fields and that one. That no kind can lack it rests on the one place every line passes, which
the code shows and no test walks kind by kind.

## D165 — a pack checks the server and the assembly it carries, and the tool's package holds the jars alone

**Accepted.** D162 put the Java server inside the tool's package, so a pack carries what two commands built, and a
published version cannot be replaced. Each of these went through on the tree D162 to D164 left, and no longer does:

- **A dist of another commit, or none.** Each pack asked only that the dist had a `lib/` folder. An empty one packed a
  tool with no server, and a dist left from before a server change packed the older server under the new commit, which
  `source_revision` (D164) then seemed to vouch for: it names the commit of the tool's assembly. Now Gradle writes
  `Server-Sources-Commit` into the server jar's manifest, the commit `server/` and `proto/` last changed at, and a
  pack asks for `lib/GhidraSharpServer-X.Y.Z.jar` of its own version, reads that line, asks git the same of the
  checkout and refuses where the two differ. One target in `Directory.Build.targets` does it for the server package
  and for the tool, and its refusal names `./gradlew installDist`.
- **The commit the sources last changed at, not HEAD.** A commit of C#, or of a document outside `server/` and
  `proto/`, leaves a dist good, and a release dates the changelog heading in a commit made after `installDist`; a
  commit of `server/CLAUDE.md` does not. Outside a git checkout both sides name no commit and the pack goes through,
  as a build there has no `source_revision`. It names a commit and not the tree, as that field does: a dist built
  from server sources changed and not committed passes. A manifest folds a line past 72 bytes, as it does a SHA-256
  commit, and the pack reads the line unfolded.
- **An assembly of another version.** `dotnet pack --no-build -p:VersionSuffix=rc.2` after a plain build wrote
  `Const24.GhidraSharp.Mcp.0.8.0-rc.2.nupkg` around a dll that reports `0.8.0`, and a plain pack with no build after
  a candidate's build writes a release that reports a candidate. A pack now reads the informational version of the
  assembly it would carry and refuses one that is not the package's version, saying to pack without `--no-build`.
  The commit after the `+` is not compared: an assembly reports the commit it was built from, which stays true of
  it in any package.
- **The launchers.** The tool's package held the whole dist: `ghidrasharp-server.ps1`, `ghidrasharp-server.sh` and
  `README.txt` beside `lib/`. They run a server by hand, and the tool starts java itself, so its package now holds
  `lib/` alone, and `NU5111`, silenced there for the `.ps1`, is checked again. The server package keeps them.
- **Whatever the publish folder held.** A tool's pack publishes and then packs every file under `PublishDir`, so a
  file an older build or a `dotnet publish` left in the default folder rode into the package; D162 removed the one
  such thing it knew of, the published server. Under `dotnet pack` the tool now publishes into a folder of the
  pack's own, `obj/<Configuration>/tool-package/`, emptied first. `dotnet msbuild -t:Pack` sets no `_IsPacking`,
  publishes into the default folder with its server, and stays refused.
- **One pack, one N.** NuGet's packages folder keeps the first package of a version it was given, so a candidate
  packed again under the same suffix does not reach a host through `dotnet tool execute`, which runs the copy that
  folder already has. A candidate that is handed out takes a new N, or the host a fresh packages folder, and
  `source_revision` in `server_info` is what says which pack answered.
- **What holds it:** `ServerPackageTests` packs against a dist with no `lib/`, an empty one, the jar of another
  version, a jar of another commit and a jar that names none, beside the one that packs; `ToolPackageTests` holds
  the tool to the same target, its package to the dist's jars and to nothing left in either publish folder, and a
  suffixed pack with no build to its refusal.

## D166 — an id's writability belongs to every caller: only an open that asks for it changes it, and `run_script` takes what its caller expects

**Accepted (replaces D14's "including across a writability change" for the way down, from writable to read-only; narrows D22's
and D129's attempt line by the guard; D3 and D139 stand).** A field report from two agents on one server. One opened a program
read-only and ran throwaway scripts on it. The other opened the same binary with `writable: true`, got the same `program_id`,
and from then on the first agent's scripts were journaled and could be saved, one that did not compile among them, with no word
to the first agent: its own open had answered `writable` false. The mirror was there too. A default open by a third caller took
a clean writable program read-only under its editor, whose next rename was refused, and on a program holding unsaved edits the
same open was refused with advice to `save_program`, which told a reader to save other callers' work.

- **A default open returns a writable program as it is.** `open_program` without `writable` on a program this server has open
  writable answers `writable` true and changes nothing: no JVM is swapped, and no caller is asked to save for another. The way
  back to read-only is `close_program` and an open, which whoever does it does knowingly.
- **The open that makes a program writable says so, and the session keeps when.** Its reply carries `made_writable` with `at`,
  `by_this_open` and a note; every later open's reply and `list_programs` (`made_writable_at`) repeat the time. A program
  opened writable from the start has neither. The time lives in the session and not in the journal: the `writable_open` line
  that JVM writes is the journal's record, as before.
- **`run_script` takes `expectReadOnly`.** MCP passes nothing that tells two agents in one client apart (D124's rejected
  identity), so no warning can come from who is calling: what a caller expects travels with its call. With it, a run on a
  writable program is refused before the source is stored, a line is written or the script runs, and the refusal names
  `separateCopy` (D139) as where a throwaway script belongs. Without it, the reply's `notice`, and a thrown script's error,
  say when the program was made writable after it was opened read-only.
- **A script that never compiled leaves the program clean.** A failure with no effects is one the engine never started, so it
  takes back the unsaved mark it was given before the run, and nothing asks for a save or holds back an eviction on its
  account. Its `run_script` and `script_result` lines stay, as D22 and D129 keep the attempt for the failed run above all, and
  `prior_markup.scripts` still counts it: that field counts runs on record, and the line beside it says `error`.
- **Rejected: refusing a default open of a writable program, naming the cure.** It keeps one answer per call, but every
  reader then needs the editor's cooperation to read at all, and `writable` in the reply already says what the caller holds.
- **Rejected: writability per caller.** One JVM holds the program one way (D3), and the server cannot tell callers apart.
- **Rejected: the paragraph in `using.md` alone.** It leaves the mirror, and a caller still learns of the change only by
  reading a document after the fact.
- **What holds it:** `SharedWritabilityTests` opens read-only and then writable under one id and reads `made_writable`, the
  guarded script's refusal with no line and no `scripts/` folder, and the unguarded one's notice; opens writable, renames, and
  takes a default open that is not refused and leaves the edit and the writability; and runs a script that does not compile
  beside one that throws once started, with `unsaved_changes` false after the first and true after the second.

## D167 — the store keeps a program as its import left it, and `asImported` opens a copy of that

**Accepted (adds to D139, whose copy "as last saved" stands; D99's copy is the mechanism; D3 stands).** D139 answered a field
report: an agent could not see what the analysis had found before another agent's script ran. Its copy is of the project as
last saved, so it answers only until somebody saves. Agents on one server share a program and its saves (D3), and after the
first `save_program` with a script's decoding in it, no option of any tool gave the analysis alone, and nothing said so.

- **The store records what an import left.** Once an import's markers are written, `as-imported/<aa>/<key>/record` names the
  import, by the time in its `.import`, and the project's database files by path and length. Measured on Ghidra 12.2: an
  import leaves `db.1.gbf`, a save adds `db.2.gbf`, the next adds `db.3.gbf` and drops `db.1.gbf`, and a writable open closed
  with no save changes none of them. So a project whose files are the recorded ones has not been saved, whatever opened it.
- **`save_program` copies the project aside before the first save,** to `project/` beside the record, by a temporary folder
  and one rename, so that a kill during the copy leaves no half of one to be read. Later saves find the copy and take nothing.
  A copy that cannot be taken does not hold the save back: the save is its caller's work, and the reply says that `asImported`
  has nothing to open for the program.
- **`asImported: true` on `open_program`** opens a copy of whichever holds the program as imported, the project while nothing
  has saved it or the copy kept aside, as D139 opens one of the project: read-only, on a JVM of its own, under
  `prog_<16 hex digits>_copy<n>`, reaching no journal line, deleted at `close_program`. It is refused with `writable`,
  `snapshot` or `separateCopy`. `list_store` says under `as_imported` which of the two an entry has, and `list_programs` marks
  the copy.
- **An entry with no record has nothing as imported, and the refusal names the way round.** That is every entry stored before
  this, and one an older server sharing the store saved, whose files are no longer the recorded ones. The way round is a
  second import of the binary under an `import_tag` of its own (D123), which one more stated analyzer option gives.
- **Rejected: reading an old entry that holds only `db.1.gbf` as never saved.** The numbering is Ghidra's, measured on one
  version and promised by none. A wrong guess hands a program with saved edits to a caller who asked for the analysis alone,
  a clean reply over a wrong program (D86), where a refusal costs an import.
- **Rejected: a copy at every import.** It doubles every entry, most of which are never saved, and until a save the project is
  the copy. The cost taken instead: a program that was saved takes its room in the store twice, once.
- **Rejected: importing again behind the option.** It takes as long as the first import, and a newer Ghidra or analyzer set
  need not find what the stored import found, so the reply would be another analysis under the first one's name.
- **A copy's `prior_markup` is worded against the program it was taken of.** The counts are of that program's journal. On a
  copy the `note` says whether the copy holds none of what is counted (`asImported`) or what a save reached (`snapshot`,
  `separateCopy`), and the line on unsaved edits names the id whose `list_programs` row shows them, where it used to send
  the copy's reader to `unsaved_changes` on the copy, which a copy never has.
- **No key moves.** `as-imported/` is not a two-letter folder, so nothing under it is an entry, and an entry stored before
  this opens as it did.
- **What holds it:** `PersistStoreKeptTests` reads the three states off files a test writes as an import and two saves leave
  them, the record of an import made again, and a key computed for a fixed placement against the value it had before this.
  `AsImportedTests` imports, saves twice under two renames, restarts the server and opens the copy with neither name beside
  a `separateCopy` holding both; opens a copy before any save beside a session holding an unsaved rename; and deletes the
  record, saves, and reads the refusal. `MarkupSummaryTests` reads a copy's note and its unsaved line.

## D168 — the store keeps the binary of an import, so a new placement of a stored sha needs no path

**Accepted (adds to D123; the resolver and `--source-dir` stand).** `open_program` by sha with another base, language or
memory plan is a new import (D123), and an import reads the binary. For a sha `list_store` listed, it was refused as "is not
cached and its source binary could not be located": false in its first half, and the caller's only way on was a path the
caller might no longer have, on a machine the binary was imported on.

- **The binary is kept once per sha,** at `binaries/<aa>/<sha>/<file name>` in the store, under the name the import named its
  program by. It is copied after the import is recorded, by a temporary file whose hash is read before the rename, so a
  source that changed after it was hashed for the key is not kept under that key. An import whose binary could not be kept
  stands, with a warning in its `import` report.
- **An entry stored before this gets its binary at the first open by path.** Such an open hashes the file anyway, and where
  the store holds an import of that hash and no binary, it keeps the file, of a program open already too.
- **An import with no path reads the resolver's file first and the kept one second.** The kept file is hashed again before
  it is used, since an import under a sha's key must read the bytes the sha names. One that hashes to something else is
  deleted, the refusal names it, and the next open by path keeps a whole one. A file that cannot be read now is left.
- **What remains refused says which half is missing.** A sha the store has no import of: not in the store, and a sha alone
  opens only what the store holds. A sha it has imports of and no binary: how many imports and their ids, that none is placed
  as this open states, that the new import needs the binary, and that the store keeps one from 0.8.0 on. Both name the
  path and `--source-dir`. `list_store` says `binary_kept` for each entry.
- **Rejected: hashing every file a resolver returns.** A resolver is the embedder's word on where a sha's bytes are, as
  `--source-dir` is the operator's, and its tree is theirs to keep right; the store checks what the store wrote.
- **Rejected: a kept binary per placement.** One sha has one content.
- **The cost is the binary's size per sha,** small beside its project. Deleting `binaries/` loses only the opens above.
- **No key moves.** `binaries/` is not a two-letter folder, and `list_store` lists what it listed.
- **What holds it:** `KeptBinaryTests` imports by path, deletes the file and opens the sha at another base, with a resolver
  that finds nothing, and reads the session's source as the kept file; overwrites the kept file and reads the refusal and
  the file's absence; reads the refusal for a stored sha with no binary and for a sha never stored; and writes the file back
  and opens by path, after which `binary_kept` is true. `PersistStoreKeptTests` keeps a binary once and refuses a source
  that hashes to something else.

## D169 — each export call writes a file of its own, named by its time, and old ones age out

**Accepted (replaces D136's "a fixed name per kind" and "A file is rewritten on each call"; D136's folder, its refusal of a
caller's path, and its write beside and move stand; D146's and D159's hints stand, for the reason below).** One file per
kind meant that a call's last step replaced the file the call before it wrote. On Windows a file open in a viewer or a diff
cannot be replaced, so the move was refused after the whole pass, minutes to hours on a large program, and the pass was
lost. A reader that did not hold the file open had another trouble: a second agent's call changed the file under it, and
nothing in a path said which call's rows it held.

- **A call's files are `<kind>-<UTC time>.<extension>`** in the program's folder: `fingerprints-20260102T030405006Z.tsv`,
  and for `decompile_all` a `.c` and a `.failures.tsv` under one time. The reply gives the time as `written_at` and the
  path as before. A path now names one call's answer, and no reader's file changes under it.
- **No call replaces a file.** The move into place refuses an existing name, and a call that finds its millisecond taken, by
  another server sharing the folder too, takes the next one, which `written_at` then says. `decompile_all` moves the
  failures first: a call killed between the two leaves a list that names no C, and not a C that reads whole with no list.
- **A write deletes that program's exports older than seven days,** by their last write time, and the reply counts them
  under `older_exports_removed`. Only names of the shape above go, and the `.partial` files a cut-off call left; a file a
  reader holds open stays for a later write, and whatever else a user put in the folder is the user's. Seven days is the
  age the server already gives a script's printed output.
- **Rejected: keeping the last N per kind.** Two agents comparing two releases write in bursts, and N is either too few for
  the burst or more than a week of ordinary use; an age is what a user reasons about when asking where a file went.
- **Rejected: a flag for the age.** An export is rebuilt by asking again (D136), a user who wants one kept copies it, and
  no report asks for another age. A flag would be one more thing to set for a folder of regenerable files.
- **Rejected: the fixed name kept as a copy of the latest.** It is the file a reader holds, so writing it fails as before.
- **The hints stand.** D159 says `Idempotent` of the program and its project, as of a repeated edit that writes one more
  journal line: a repeated export writes one more file and changes neither. `Destructive` stays false: what goes is the
  same tools' own answers for the same program, past the age each description states.
- **What holds it:** `WholeProgramToolsTests` writes twice in one millisecond with the first file held open for reading, and
  reads two names, two whole files and both times; ages files of both kinds, a cut-off call's file, a user's file and one a
  reader holds, and reads which went and the count; reads the pair of names `decompile_all` writes; and reads the folder of
  an id that holds separators.

## D170 — an import's entry says what its head holds, and an import that decoded nothing samples the image

**Accepted (adds to D67's report on a defaulted entry and to D126; D67's refusal of a stated entry stands).** Two field
reports of one kind: the import's numbers were true, and read two ways.

`entry.decoded` true was read as "the image opens with code". A raw image whose head is eight addresses of its own code,
imported under SH-2A with no entry, answered `decoded` true and one function over the table: SH-2A decodes each such word
as an instruction, and nothing flagged it. The description claimed the other direction only, and that falsely: `decoded`
false on a defaulted entry "means the image does not open with code", where an image that opens with another language's
code answers the same.

An import that decoded nothing read the same for a wrong language and for a wrong entry: zero functions, zero
instructions, `decoded` false, under PowerPC and under SH-2 alike, with nothing but the caller's own input differing.

- **The description says what `decoded` is.** An instruction of this language decodes at the entry, or none does. False
  means data at the base or code of another language; true is no proof of code.
- **On a defaulted entry, `entry.head_pointers` counts addresses.** Of the first eight words of the language's address size
  there, in its byte order, `into_image` is how many hold an address inside the blocks the file's bytes are in. A vector
  table answers eight under any language, and a `note` then says the image opens with a table and names `entryPoint` and a
  `pointers` seed. It is read through `ReadBytes` and the memory blocks, on the open that imported. A stated entry has
  none: D67 already refuses one that decodes nothing, and one that decodes is the caller's word.
- **An import with no instruction at all adds `decode_sample`.** Sixteen places, the middles of sixteen equal parts of the
  image's bytes, each on a multiple of four from its block's start. A place where sixteen bytes are one value is fill and is
  counted, not decoded: a dense encoding decodes fill, as PowerPC does all ones. The others are decoded through the
  existing decode call, which writes nothing, and `starting_a_run` counts those that give eight instructions in a row,
  with the `first`. The `note` says what the count points at: runs elsewhere at the entry, none at the language and
  `list_languages`, and all fill at nothing.
- **Both are leads, and say so.** Data decodes under a dense encoding, code can sit between sixteen places, and a head of
  small numbers at a base of zero counts as addresses. The witness that would settle it is a census of what each range
  holds, which is another entry's work and a new call on the wire.
- **A base is not in it.** Bytes decode the same at any base, so the sample cannot blame one, and its note says so. A wrong
  base shows where it did before: in an analysis that adds nothing to what the entry found.
- **Rejected: the wording alone.** It gives up the one witness that costs a read, and leaves the caller to find a vector
  table by decoding it.
- **Not built: the same sample on a refused stated entry.** The refused import leaves no program, and the decode call needs
  one. It takes a field on the wire, so it waits for the wave that changes the wire.
- **`survey_program` gives the same sample** for a program with no function: a caller that reopens a kept import has no
  import reply to read, and the survey is where triage starts. Its gate is the function count, the number it already has.
- **What holds it:** `Sh2ImageTests` imports an image that opens with eight addresses of its code under SH-2A and SH-2, and
  reads `decoded` true and false over the same `into_image` of eight; imports a code image with no entry and reads one
  address of eight, its first function's literal, no note, and no sample from the import or the survey, and no count on a
  stated entry; imports the table image under SH-2 and PowerPC and reads sixteen places, ten of them fill, six runs with
  the first under one and none under the other, from the import and from the survey; and imports an image of zeros under
  both and reads sixteen fill. With the fill decoded, PowerPC answered ten runs on the table image.

## D171 — an open takes another import's placement by its id, and a window with no bytes is said where the plan is

**Accepted (adds to D123 and D128; the import's identity is unchanged).** A field report had two halves: no memory block for
a peripheral range, and an I/O block whose size differed between two imports of one chip.

The first half was a reading of the docs. A `memoryPlan` range with no `fileOffset` has made a block with no bytes since the
plan was built, and the tool's description says so, but `using.md`'s bullet on the plan spoke of permissions alone. It now
says that such a range is how peripheral registers and RAM get a block, and what the block changes. Measured on an SH-2
image whose code reads a register through a literal: `xrefs` to the register gave the reading instruction with or without
the window, and the reference from the literal that holds its address only with it.

The second half was not reproduced. The engine makes a block only from a stated range, and the processors named define no
blocks of their own, so two imports of one chip with two I/O sizes are two callers stating two plans. What allowed that is
that a plan of the hardware had to be stated again, in full, for every image of it.

- **`open_program` takes `placementFrom`,** a `program_id`: a program open here, a copy of one, or an entry of the store this
  process never opened. The open takes that import's `languageId`, `baseAddress` and `memoryPlan` wherever it states none of
  its own.
- **What the call states wins, field by field,** and an empty `memoryPlan` takes no plan. A plan's ranges are addresses, so
  the base comes with it; an image that runs elsewhere states its own.
- **`entryPoint`, `analyzerOptions` and `seedFile` are not taken.** They are one image's: an entry and a seed file name
  places in its code, and the analyzers turned off for one image were turned off for what it holds.
- **The values are taken before anything reads them,** as if the caller had typed them. So the import's key, its marker and
  its journal line are those of the values, a later open stating them by hand opens the same import, and no entry records
  where a placement came from: D123's identity has no new field, and no store key moves.
- **A plan taken is checked as a plan stated is.** A range that does not fit the image taking it refuses the import, with
  the range named, and leaves nothing.
- **Refused: an id that names nothing here, and an import that stated none of the three.** A container's import states no
  placement, the loader having read it from the file, and there is nothing in it a raw image could take.
- **Rejected: a plan kept by name in the store.** A second thing to list, rename and delete, where every import already
  keeps the plan it was made with and `list_store` gives it.
- **Rejected: taking the plan alone and leaving the base to the caller.** A plan with another base is ranges that miss the
  image, and the caller who wants another base states it.
- **What holds it:** `ImportPlanIntegrationTests` opens a second image with the first one's id and reads the language, the
  plan in its reply, and the blocks with their sizes and permissions, then opens it again with the values by hand and gets
  the same id; states a language and an empty plan over a placement taken and gets those; is refused for an id that names
  nothing and for a container's; and is refused, with the range named, for a plan that does not fit a shorter image.

## D172 — a server killed while it wrote leaves a store the next open reads whole: measured, and five places fixed

**Accepted (adds to D49, D114 and D167; B54 in the bridge's log holds the store's half).** A client ends this server
by ending its process tree: Claude Code does it about 300 ms after it closes the server's stdin, whatever call is on its
way. What that leaves on disk had not been measured.

**The measurement.** A hand-built SH-2 image of 4,096 functions, opened writable, 40 renames before each save. The tree was
ended three ways: `taskkill /T /F` on the server, the server process alone first, and the JVM first. The kill fell
at a delay after the call was sent, or at the moment a file appeared: the folder of the copy as imported, the journal's
`save_attempt` line, the save's new database file, the import's journal line, its record, its marker, the kept binary. It
fell during the first save, a later save, and an import. After each kill a new server opened the program, read
`prior_markup`, ran `replay_markup`, saved, and opened the program `asImported`. 52 kills, by where they fell:

| The kill fell                                            | Kills | What the next server found                              |
|----------------------------------------------------------|-------|---------------------------------------------------------|
| in a save, before its `save_attempt` line                | 6     | the last save; `lost: 40`; replay put the 40 back       |
| in a save, after that line, before its `save` line       | 7     | `save_unknown: 40`; 5 projects held the save, 2 did not |
| the same, with the new database file half written        | 2     | **every open failed:** `Unrecognized file format`       |
| in a save, after its `save` line                         | 19    | the save                                                |
| in an import, before its database file                   | 11    | nothing; the open imported                              |
| in an import, after that file, before the journal's line | 1     | a project set aside, said in `prior_markup`; imported   |
| in an import, at the journal's line                      | 1     | **an entry with no name and no placement**              |
| in an import, at its `.import` marker                    | 1     | **no copy as imported, for good**                       |
| in an import, at the record of what it left, or later    | 4     | the import                                              |

What a kill damaged, and what was wrong beside it:

- **A save killed while the JVM wrote its file left a program no open could read.** Ghidra writes a database file's
  header last and opens the highest version in the folder, so the new file, at full length with zeros for a header, stood
  in front of the save before it, which was whole. `Heal` now drops such a file before the open (B54), and the program
  opens as the save before left it. The edits of the killed save are in the journal above a `save_attempt` line with no
  `save` line, so they are counted as `save_unknown` as before, and `replay_markup` puts back those the project lacks.
- **An import killed between its two markers left an entry that counted as finished with no name and no placement.**
  The same `open_program`, sent again, made a second import beside it under a tag, and the first stayed in `list_store`.
  `PersistStore.FinishImport` writes the record, `.import`, before the name, and each marker appears whole (B54). A kill
  before `.import` leaves an import that never finished, which the next open sets aside and makes again. A kill after it
  leaves one with its placement, whose name the next open reads back from the project (D114).
- **An import killed after its markers and before the record of what it left had no copy as imported, ever:** the
  entry read as one a save had reached before the store kept anything. The record is now written before the markers. It
  names its import by the import's time, so until the entry's own `.import` says that time it counts for nothing.
- **The folder of a copy as imported that a kill left half made was never deleted** once a later save had kept the copy:
  the sweep ran only while there was a copy still to take. It runs at every save.
- **The copy as imported was twice the size it needed to be.** A project that is open holds Ghidra's buffer of unsaved
  changes, `tmp<n>.ps`, as large as the database file beside it, and the copy took it. No copy takes it now, nor does a
  `snapshot` or a `separateCopy`, and a write to it during a copy is no longer read as a save that changed the project.

Decided beside them:

- **No reply gains a field.** After a killed save the open's `prior_markup` already says which edits may not have reached
  the project, and a dry `replay_markup` says which did not.
- **Not measured: a machine that loses power, and a system other than Windows.** A killed process keeps what the system
  had taken from it. Nothing here asks the disk to have it, and a file cut by a power loss can have any shape.
- **Rejected: setting aside a project whose newest file never finished.** That is what the open's error told the caller
  to do by hand, and it costs an import and a replay of every edit, where the save before is whole in the same folder.
- **What holds it:** `KilledSaveTests` leaves the file as the kills left it, opens the program with the name the save
  before held, saves again and reads both names back; `PersistStoreKeptTests` stops an import before its record and
  before its name and reads what each leaves, ages a half-made copy past a kept one, and reads a kept copy with no
  `tmp<n>.ps`; `PersistStoreHealTests` holds the store's half. Nine kills on the fixed build, at the same moments: the two
  that left the half-written file opened as the save before, with 40 names where the killed save would have made 80, and
  replay made 80; one fell between `.import` and the name and opened whole, `asImported` too; two fell before `.import`
  and were imported again; none left a second import.

## D173 — the binary of an entry stored earlier is kept once an open by path has its program, not before

**Accepted (amends D168's bullet on an entry stored before it; B52 stands).** D168 gave such an entry its binary "at
the first open by path", and the code kept it as the path was hashed, before the open began. An open the server then
refused had already written into the store. The open B52 refuses for an older server left a binary beside the cached
project it leaves as it was, and `OlderServerStartTests`, which reads the store file by file, failed.

- **The binary is kept once the open has its program:** a project opened, a program open already joined, or a `snapshot`,
  `separateCopy` or `asImported` copy made. An open that is refused, whatever refuses it, leaves the store as it was.
- **Still the first open by path, and still of a program open already.** The file is the one the caller named, and the
  copy is kept only if it hashes to the sha the open hashed it to.
- **What holds it:** `OlderServerStartTests` reads the same store files before and after an open refused for the server;
  `KeptBinaryTests` reads `binary_kept` after an open by path of an entry that had none.

## D174 — a write ages the exports of every program, and the one-name files of earlier builds

**Accepted (amends D169's bullet on what a write deletes; the rest of D169 stands).** D169 had a write delete only
the writing program's exports. A program exported in a burst and never again then kept every file for good, where before
its folder held one file per kind: a `decompile_all` of a large program is tens of MB a call. The one name per kind that
builds before D169 rewrote did not have the new shape, so no write ever deleted it either.

- **A write deletes the exports older than seven days in every program's folder** under the export folder, and
  `older_exports_removed` counts them all. A program folder is one level down; what lies at the export folder's top is no
  program's, and stays.
- **The names that go are the server's own:** the shape D169 gives, the `.partial` files a cut-off call left, and
  `fingerprints.tsv`, `decompiled.c` and `decompiled.failures.tsv` with their `.partial` files, the names builds before
  D169 wrote. Whatever else a user put in a folder stays.
- **`Destructive` stays false:** what goes is still these tools' own answers, past the age each description states, only
  of any program now.
- **Rejected: a sweep at the server's start.** A server that never exports leaves the folder as it found it, and a host
  that starts many servers would walk the folder at each start for nothing.
- **What holds it:** `WholeProgramToolsTests` ages an export of another program, the one-name files of both kinds, one a
  cut-off earlier build left, a recent one of each, and a file at the export folder's top, and reads which went and the
  count.

## D175 — a head's words count only where they point outside themselves, and one value repeated is no table

**Accepted (amends D170's bullet on `entry.head_pointers` and its note; the rest of D170 stands).** D170 counted
every word that held an address inside the image, and its note said the image "opens with a table" whenever most did.
At an image placed at 0 a word of zero, or a small number, is such an address: a head of zeros and a head of the numbers
one to eight each answered eight of eight and the table note. So did sixteen nops at the head of a 1 MiB image at 0,
whose words are 0x00090009 eight times, beside a `decode` that listed the nops as code. D170 called both leads, and the
note did not say so.

- **A word counts when it points inside the image and outside the words read.** A table's targets lie outside it, and a zero
  or a small number at a base of 0 points among the eight. An entry with no plain address to compare gives no count.
- **The table note needs more than one value among the words counted.** One value repeated is what fill or a run of one
  instruction leaves, and its own note says that it says nothing of a table. A table whose counted words all name one
  target gets that note too: it is the rare one, and the caller still has `decode` and the words.
- **The table note is a lead and says so,** and names `entryPoint` and the `pointers` seed for the case it is one.
- **Rejected: leaving out every word below the entry too.** A defaulted entry is the base, so in a flat image nothing lies
  below it, and where a memory plan puts a block lower, a table may point there.
- **What holds it:** `Sh2ImageTests` imports at base 0 a head of zeros and a head of small numbers and reads no word
  counted and no note, and a head of sixteen nops in a 1 MiB image and reads eight counted under the note of one value;
  its table image still reads eight under the table note.

## D176 — what an entry lacks is said by the condition, not a version, and a save says once that no copy as imported is kept

**Accepted (amends D167's refusal and D168's bullet on what remains refused; the rest of both stands).** Both
refusals said the store keeps a copy as imported, and a binary, "from 0.8.0 on", and the `asImported` refusal gave as its
causes a save that reached the project first or another tool. Builds of 0.8.0 ran before the store kept either, so every
entry of a store such a build wrote read as though its version should have had one, and an entry it imported and never
saved got a save for its cause. The first save of such an entry kept nothing and answered `saved`: its caller learned
that only from a refused `asImported` open. The way round that refusal names, a second import, was then refused again by
sha when the store kept no binary of the entry either.

- **A refusal names the condition.** No copy as imported: the entry was imported, or saved since, by a server from before
  the store kept such copies or by another tool, or its first save could not copy it. No binary: the store keeps one at
  an import and at an open by path, so the imports were made before it kept binaries, or the copy went. The CHANGELOG,
  read by a user of the release before, names 0.7.x.
- **The `asImported` refusal says when its second import needs a path:** when the store keeps no binary of the sha, it
  names the path and `--source-dir`.
- **The first save in a session of a program with no copy as imported says so** in its reply. The saves after it in that
  session answer `saved`: they would repeat it, and a line that comes every time trains a reader to skip it.
- **What holds it:** `AsImportedTests` deletes an entry's record and reads the note on its first save and `saved` on the
  second, a refusal that names no version and asks no path while the binary is kept, and the path asked once the binary
  is gone. `KeptBinaryTests` reads the refusal of a new placement with no binary kept, which names the condition and no
  version.

## D177 — an open that takes a placement says which values it took, and a base from another image gets a note

**Accepted (adds to D171, which stands).** `baseAddress` said a base "must NOT be carried from a sibling", and
`placementFrom` takes the base of the import it names for another image of the same hardware. Its reply gave the base the
open came to, and nothing said that it came from the other image: at a wrong base the import succeeds and analyzes to
almost nothing rather than failing, so the one value that differs between such images went by with no word.

- **The reply's `placement_taken` names the import, under `from`, and the parameters taken, under `parameters`:** only
  those the call left out, so a call that states all three gets an empty list. An open without `placementFrom` has no
  `placement_taken`.
- **A base taken from an import of another binary gets a note** that a wrong base shows only as an import that finds almost
  nothing, and to state `baseAddress` where this image runs elsewhere. Another import of the same binary takes its own
  base, and gets none.
- **The two descriptions say one rule:** a base belongs to each image, `placementFrom` takes one where the call states
  none, and its reply says so.
- **Rejected: taking the language and the plan alone.** D171 rejected that already: a plan is addresses, and without its
  base its ranges miss the image.
- **Rejected: refusing a base taken for another binary.** Images of one product that load at one address are the case
  `placementFrom` is for, and a refusal would make every such call state the base again.
- **What holds it:** `ImportPlanIntegrationTests` reads the three parameters and the note on a second image, no
  `placement_taken` on the same open stated by hand, the base alone under a call that states the language and an empty
  plan, and no note on another import of the first image. `ToolsListTests` reads `placementFrom`, `asImported` and
  `expectReadOnly` in the schema.

## D178 — a refusal at code no function holds names the refusing tool's own `asEntry`

**Accepted (extends D104 and D127).** `decompile` at an address in code no function holds, or in undefined bytes,
refused with `define_function` as the only way on. `define_function` needs a program opened writable, and `decompile`
itself reads that code with `asEntry`, on a program opened read-only too (D127). A field check counted six such
refusals, and in one the caller went to `asEntry` only after the hint had sent it to a tool it could not use. A hint
that leaves out the nearer way is a wrong hint.

- **The tool's own option comes first.** Where the refusing tool takes `asEntry`, its refusal names `asEntry: true` with
  the address before `define_function`, and says `define_function` needs a writable program. It does so over an
  instruction, the inside of one and undefined bytes, the three places code can be; defined data and an address in no
  memory keep their own words.
- **Only where the tool has one.** `function`, `function_fingerprint`, `call_graph`, `call_arguments` and `field_access`
  take no `asEntry`, and their refusals stay as D104 left them: a refusal that named another tool's option would read
  as this tool's. Each tool that gains the option names it from the same place, `CodeTools.NoFunctionHolds`.
- **What holds it:** `CodeToolsTests` reads each refusal through `decompile` and through three tools with no `asEntry`.

## D179 — `markup_history` filters by kind, time and source, and says how much it left out

**Accepted.** `markup_history` took a page size and nothing else. Three edits and one save made seven lines, since an
import, each writable open and each save attempt write one too, so bookkeeping outnumbers edits, and the newest lines
sat on the last page, which a caller reached only after a first call gave `total`.

- **In the host, before the page is cut.** The journal is read whole in the host already, so the filter costs no wire
  change. `total`, `has_more` and `next_offset` speak of the lines kept, and an `offset` counts in them.
- **`kinds`, an array whose entries the schema lists.** The values are every kind a line can have, the ones this
  server only reads among them, and an unknown one is refused with the list. The SDK writes an option's allowed values
  on the option itself, which for an array refuses every array, so the tool list moves them onto the entries.
- **`since` and `until`, UTC instants, both included,** compared with a line's `ts`, so a value copied from a line
  keeps that line. An instant with no offset is read as UTC and a date alone as that day's first instant; anything else
  is refused with the form a line prints. A line with no `ts`, as a damaged one can be, is in no span of time.
- **`fromProgram` is matched against `from_program`,** the one field of a line that names another program (D149). A
  line holds the source's store key and a caller holds a `program_id`, which is made from that key, so the option takes
  either, and a separate copy's id names its parent's source.
- **`newestFirst`,** since the tail is what a resuming caller wants and what the paging hid.
- **`unfiltered_total` beside `total`, on a filtered reply only,** so a filtered page is not read as the journal, and
  the description says what a filter by kind or source drops: the `import`, `writable_open`, `save_attempt` and `save`
  lines that decide whether an edit reached the project (D49). Rejected: keeping those lines in every filtered
  view, which would make `kinds` mean something other than what it says.
- **What holds it:** `MarkupHistoryFilterTests` filters a journal whose lines are written with instants of their own,
  and holds the filter's kinds to those the journal's source writes; `ToolsListTests` reads the entries' values.

## D180 — `compare_bytes`, and a `read_bytes` range as a hash or a file

**Accepted (extends D136, narrows D159 for `read_bytes`).** A reply of `read_bytes` holds at most 8192 bytes, and no tool
took two programs for bytes, so comparing a range of two builds meant carrying it through the caller's context, page by
page, and a hand transcription on that route lost 40 bytes. `verify_image` compares a raw import with its own source file
and nothing else.

- **`compare_bytes`, composed in the host.** The client reads memory in pieces and says where the bytes after each start,
  so the walk needs no new RPC: two ranges of one length, read a chunk at a time on each side, hashed and compared as
  they come, with nothing kept but the runs.
- **`address`, `length`, `otherProgramId`, `otherAddress`.** A range of bytes is a place and a count, as `read_bytes`
  takes it, and not `start` and `end`: where addresses count words only the server can turn two addresses into a count
  (B16, B17). The second place is named by its role. Left out, the other program is the first one and the other address
  the first one's, the usual case of two imports of two builds; both left out compares a range with itself and is
  refused.
- **Each run's address comes from the server on each side,** as `verify_image`'s does, never from a number added to the
  start. The first 64 runs are named and `more_differences` says there are further ones; `differing_bytes` counts every
  byte that differs, named or not.
- **A range ends at its block's end.** A read returns short there, and the next chunk's read is refused outright where
  memory ended on a chunk's edge; both are an end, with `stopped_by` `end_of_memory` and `length` the bytes compared.
  `equal` then speaks for the range asked for: false once a difference is found, and left out when none was and the rest
  was never read, since equal so far is not equal.
- **`read_bytes` answers `sha256` of the bytes its reply holds,** not of what was asked for: a caller checks a hash
  against the bytes it has, and two ranges within a reply's ceiling compare by it alone.
- **`read_bytes` takes `toFile`,** for a tool outside this server: the raw bytes, as many as asked for, written beside
  and moved into place as D136's files are, in the program's export folder. The file is named by the range it holds,
  `bytes_<address>_<length>.bin`, with the address as the server prints it and the length written, so two callers
  reading two ranges write two files, and one range read again is the same file with the same bytes. A fixed name per
  kind, D136's rule for a whole program's export, would have every caller rewrite one file. The caller still names no
  path, and a character a file name cannot hold, the colon of an address in a named space among them, becomes `_`.
- **A file a reader holds is answered, not replaced.** Windows replaces no file another process holds open, and the
  tool a range was handed to holds it. The range read again is the same bytes, so where the file that is there has this
  call's hash the reply names it as if written now. Where it holds other bytes the call is refused with the path: a
  reply that named that file would say it holds this range. Rejected: a name of its own for each call. A caller finds
  a range's file by the range, and one range read twice would be two files.
- **`read_bytes` is no longer declared read-only.** A tool that can write a file under `--export-dir` is not (D146), and
  a hint cannot depend on an option. Rejected: a second verb for the file, which would keep `read_bytes` read-only. It
  would split one read in two for the sake of the hint, and D146 already settled the same shape on
  `function_fingerprints`.
- **What holds it:** `ByteRangesTests` compares the memory of servers written in the test, two builds that differ in 40
  bytes among them, holds the file to the export folder whatever the program id and the address spell, and writes
  onto a file held open; `AddressSpaceEdgeTests` compares and writes where addresses count words, through the tools
  and past a reply's ceiling.

## D181 — `clear_data` clears defined data only, and journals each item as `set_type` to `undefined`

**Accepted (extends D22 and D159).** The one way to take a type off bytes was `set_type` with the type `undefined`,
which no description named: a caller found it by guessing, paid one call per item, and the same call on an instruction
cleared it, leaving a function whose listing starts past its entry.

- **A verb of its own, composed in the host.** `clear_data` asks what is at the address, lists the data items of the
  range, reads the instructions in it, and then places `undefined` on each unit it found, all through RPCs that exist.
  One server call for a range would be a new RPC and a wire revision, which a clear does not need.
- **`address`, and `end` included.** Without `end` it clears the item at or around the address. With it, every item that
  starts in the range and the one that holds the range's first address; an item goes whole, past `end` too, since half
  an array is not a thing a program holds.
- **Data only, unless asked.** An instruction at the address or in the range refuses the call, and every refusal comes
  before the first write, so a refused call leaves the program as it was. `includeInstructions` clears the code too.
  `set_type` keeps its behavior, and its description now says that a type takes its length whatever stands there.
- **At most 1000 items and 1000 instructions a call,** each being a write and a journal line. A range that holds more is
  refused with the address to split it at, never cleared in part: a caller reads `cleared` as the range it asked for.
- **Each item is one `set_type` line to `undefined`, at the item's start.** The line that typed the item is at that
  address, so the journal's fold reads one place and keeps the later line, and `replay_markup`, `transfer_markup` and
  `markup_history` learn no new kind. The line holds the type it took, which makes finding that type on a project
  built again no conflict: analysis types the same bytes at every import, and the replayed line clears them again.
  Rejected: a `clear_data` kind, which every reader of the journal would have to learn, an older server among them.
- **A journal that refuses a line stops the clear there (D22).** What a clear took is in no other record, so nothing
  more is cleared without its line, and the notice says how many of the items found still stand.
- **Its hints are a markup tool's:** not read-only, destructive, idempotent, closed world.
- **What holds it:** `ClearDataTests` clears an array from its start and from inside, a range of three items, a range
  with code in it and a range past the ceiling, on an image written in the test; `ReplayIntegrationTests` clears an item
  analysis typed, builds the project again and replays.

## D182 — `define_function` names the ranges a jump took into the body

**Accepted (extends D68 and D93).** Ghidra's function command follows a jump into code no function holds and stops at a call.
So a routine that the new function ends by jumping to, a tail call, becomes part of its body, and neither the
description nor the reply said so: a caller read a function of two routines as one, or took the second range in `body`
for a defect.

- **Words, in the description and `using.md`:** a jump is followed where a call is not, the routine jumped to is
  absorbed, and three things take it out or keep it out: `define_function` at its start afterwards, which answers
  `carved_from`; defining the target first; and `analyze`.
- **A notice when `body` has more than one range.** It gives the count and the start of each range that does not start
  at the entry, as places to define if they are routines of their own. It names and does not judge: a body is in
  several ranges for other reasons too, and only the reader of the code knows which this is.
- **Nothing is split by the tool.** Carving every further range out would make functions of blocks that one function
  jumps between, and the caller has the verb that does it where it is right.
- **Rejected: stopping the flow at a jump out of the first range.** That needs the server's command changed, and a
  forward jump over a literal pool inside one routine looks the same from the outside.
- **What holds it:** `TailCallBodyTests`, on an SH-2 image written in the test, defines a routine that calls one
  routine and jumps to another: two ranges and the notice, with the routine called outside it; `carved_from` and one
  range after defining the target; one range and no notice with the target defined first; and one range each after
  `analyze`.

## D183 — `xrefs` groups a range's references by function, under a stated ceiling

**Accepted (extends D101).** A ranged `xrefs` answers one row per reference, each with its `from_function`. For the
picture of a region, which functions refer into it and how often, a caller paged every row into its context and counted
there.

- **`byFunction`, with `end` only.** The host walks every page of the client's range call and answers one row per
  function whose body holds a `from`: `function`, `function_entry`, `references`, and that count apart as `calls`, with
  `tail_calls` among them, `jumps`, `data` and `other`, each reference counted once, a call first. Without `end` the
  option is refused: one address's rows would read as the grouping that was asked for.
- **The first 5 sites of each function,** with `from`, `to`, the function at `to` and the type, and `more_sites` where
  there are more. The count says how many; a flat `xrefs` over the function's own range lists the rest.
- **`outside_functions` is a row of its own,** for sources in no function, as pointers in data are. It is not among
  `items`, so `total` counts functions.
- **Rows come in the order the walk first meets each function,** which is by target for `to` and by source for `from`,
  and `offset` and `limit` page them. Sorting by count would be a second opinion about what matters.
- **A ceiling of 50,000 references a call, stated in the description.** Past it the reply says `partial` and
  `next_start`, and counts whole addresses only: the references read into the address the walk stopped in go back, so
  a call from `next_start` counts none twice. A function with references on both sides is in both replies. One address
  with more references than the ceiling is refused, with the flat call that pages it. No call is unbounded: the walk
  holds every reference it read until it has grouped them.
- **`to_function` and `to_function_entry` on every row,** the flat range's and the one address's too, from the function
  index the reply already pays for. A `from` range is then grouped by the function referenced without a call per row.
- **No RPC.** The server's range call and the host's function index give all of it, so nothing on the wire changed.
- **What holds it:** `ReferencesImageTests` compares the grouped reply with the flat rows of the same range grouped in
  the test, reads the sources in data under `outside_functions`, walks a range past a ceiling passed in small and
  refuses an address above it, and reads `to_function` on flat rows; `NavigationToolsTests` holds the refusal without
  `end`.

## D184 — `list_comments` and `list_bookmarks` read stored markup back

**Accepted.** `comment` and `bookmark` write, and no tool read either back: a comment showed only where `decompile`
prints it, as a plate or pre comment in the C, and a bookmark nowhere, though `define_function`'s description sends the
caller to the Error bookmark decoding left. `markup_history` is the journal of edits made through this server, which is
another thing: analysis, a script and the importer write markup too, and an edit can be journaled and not in the
program.

- **Both read the program, through calls the client has.** `list_comments` is the client's paged list of commented
  addresses; `list_bookmarks` is its read of the bookmarks at one address. Neither is a new RPC.
- **`list_comments` takes one `address`, or `start` and `end`, or none for the whole program.** A row is an address
  with the text of each slot it has, `eol`, `pre`, `post`, `plate` and `repeatable`, an empty slot left out, and the
  function whose body holds the address, named from the function index only when the page has a row (D101). It pages
  by `next_start`, as the other range tools do. `address` with `start` or `end` is refused: a caller who gave both
  meant something by each.
- **A comment is found at the very address it was set at.** One set on the second byte of an instruction is not at the
  instruction's start, and the empty reply's `absence` says so.
- **`list_bookmarks` reads one address, every type.** Each row has `type`, `category` and `text`. An empty reply says
  the address as the server read it and whether it is in memory. Where decoding stopped outside memory the Error
  bookmark is on the instruction that flowed there, which the description says.
- **Not built here: bookmarks over a range or the whole program.** The server has no call that enumerates bookmarks,
  and one per address of a range is a call per byte. A range needs an RPC, which is a wire change for the wave's
  second phase; `start` and `end` join `address` then, and the tool's name already fits.
- **Their hints are a read's:** read-only, not destructive, idempotent, closed world.
- **What holds it:** `MarkupReadbackTests` reads back comments written into three slots at three addresses over the
  whole program, a range in two pages and one address, and reads back a note, the Error bookmark where decoding
  stopped inside memory and the one before the place where it stopped outside.

## D185 — a start that finds no server leads with the tool user's fix

**Accepted (extends D162).** The tool starts its Java server from the folder beside its dll. Where that
folder is gone and nothing else names a server, the client refuses the start in a library user's words: install the
server package, or set an option. The host put those first and its own line after them, so a tool user read a fix
that is not theirs before the one that is.

- **The tool's line comes first there.** It names the folder beside the dll that holds no server, and what else was
  looked at: no flag or variable names another, or `GHIDRASHARP_SERVER_DIR` names a folder with no `lib`.
- **It says how the folder goes.** The installed tool and a published copy start with a server in that folder, so for
  them none there means it went away since: an update or an uninstall of the tool, or a cleaned packages folder, can
  take it from under a running server.
- **The fix is the tool's:** install this version again, or restart the server so that the host starts the version
  installed now; then `--server-dir` at a server of this version, for a build run from its output folder, which never
  had one beside it.
- **The client's words stay, last,** after "For a program built on the client library instead:". The client's own
  message does not change: a program built on the library reads it alone, and there it is the right one.
- **Only this failure is reordered.** Every other failed start keeps the client's message first, which says what java
  did, and the host's lines after it.
- **What holds it:** `ServerDiagnosticsTests` starts a session with no server beside the test's dll and none named,
  and reads the order of the four parts; a second test reads the variable's case.

## D186 — the journal's fold drops a type that another type's line took

**Accepted (extends D87).** A `set_type` line names what its type took: the type at its own address, and each type
that started elsewhere in its range, as `word at 00002054`. The fold kept one entry per address and read nothing of
that, so the line that typed 2054 stayed the journal's word on 2054 after an array from 2050 took it. While the array
stood D87 hid that, since of two journal types that overlap the later one stands. Once a later line at 2050 replaced
the array with a type that does not reach 2054, as a clear does, a replay on a project built again put the word back,
on bytes that hold nothing in the program the journal was written on.

- **The taker's line supersedes the place it took.** Each place a `set_type` line's `old` names, other than the line's
  own address, loses its `set_type` entry in the fold, and `superseded` counts it. A later line at that place is a new
  entry and stands, and takes the taker's in turn where it says so.
- **Read from the line.** The fold has no program to ask. `old` is the server's own text of what the write took, each
  part `<type> at <address>` with the address as the server prints it, read in the line's own address space.
- **Past what a line names, nothing is dropped.** The server names the first 8 types a write took and counts the rest,
  `and 3 more`. The places of the rest keep their entries, as every place did before this. A line that lists every
  place it took needs a field of its own, which is a wire change for the wave's second phase.
- **What holds it:** `MarkupFoldTests` folds a word, an array that took it and a clear of the array, with a line in
  another address space that must stay; `ReplayIntegrationTests` writes the three through the tools, builds the
  project again, and reads both places undefined after the replay.

## D187 — a replayed clear: bytes that hold nothing are `existing`, and the code a clear took is its own past

**Accepted (changes D181's line on replay, extends D87).** D181 has `replay_markup` clear again what `clear_data`
cleared. Two cases did not hold.

- **Bytes that already hold nothing are what a clear's line wants.** The replay compared a line's type with the data at
  its address, found none, and applied `undefined` again: counted `applied`, written, and left as an unsaved edit at
  every pass, on the project the line was written on too. A second replay did not write nothing. The line is now
  `existing` where the preview says the write would displace nothing.
- **The instruction a clear took is the journal's own past.** A clear made with `includeInstructions` writes a line whose
  `displaced` is `instruction`. Analysis decodes that code again at every import, so on a project built again the
  replay met an instruction and reported `instruction_in_range`, under `keep_program` for good: the clear never came
  back. Where the line says it took an instruction, and the instruction found starts at the line's own address, that
  is no conflict under either answer, as finding the type a clear took is none (D181).
- **Only that.** A line that took data and finds code, or code that starts somewhere else, is a program that differs
  from the journal's, and stays a conflict.
- **What holds it:** `ReplayIntegrationTests` clears data, replays on the same project, builds it again and replays
  twice, reading `existing` and no unsaved edit after the second; and clears a function's first instruction, builds
  the project again and replays under each `onConflict`, with no conflict row and the code gone. `MarkupFoldTests`
  holds the fold to the line's `displaced`.

## D188 — `clear_data` names a range by `start` and `end`, and says what a delay slot took

**Accepted (changes D181's `address` and `end`).** D181 gave `clear_data` an `address` and an optional `end`, with
`address` meaning an item in one call and a range's first address in the next.

- **`address` alone, or `start` and `end`.** A new verb takes the surface's naming rule: a place is `address`, a range
  is `start` and `end` with `end` included, as `list_comments` has it. `address` with either of the others is refused,
  and so is one of `start` and `end` without the other, before a session is touched.
- **A branch and its delay slot go together, and the reply says so.** Ghidra clears a branch and the instruction in
  its delay slot as one, whichever of them the call named. A slot past what the call named therefore went uncounted
  and unnamed. Now `instructions_cleared` counts it, `delay_slots_cleared` names it, and `notice` says why. A slot
  inside the range is counted once and gets no line: nothing was written at it, and the branch's line replays both.
- **A clear that would start in a slot is refused.** It would take the branch before it, which is below what the call
  named, and every refusal still comes before the first write. The refusal says to start at the branch. A slot is
  told by the underscore the listing puts before its mnemonic, the one sign of it a reply carries.
- **The refusal over code names a way that works.** A range that starts in code cannot be ended before that code, so
  there the refusal says to start past it; the advice to end the range earlier stays for code further on.
- **What holds it:** `ClearDataTests` clears a return alone, a range that ends on it and a range that holds its slot,
  on an image written in the test, refuses a clear from the slot with nothing written, and refuses each call that
  names its scope twice or by half.

## D189 — `markup_history`: a date alone as `until` is that day through its end, and any filter can drop a save

**Accepted (changes two lines of D179).**

- **A date alone is its whole day.** D179 read a date alone as that day's first instant, for `since` and `until`
  alike, so `until` a day kept none of that day's lines, and one date as both kept nothing. As `since` a date is still
  its first instant; as `until` it is its last. An instant stays an instant.
- **Any filter can leave out the lines that say whether an edit was saved.** D179's description named a filter by
  kind or source. A bound in time drops the `import`, `writable_open`, `save_attempt` and `save` lines too, where they
  lie outside it, and an edit read alone inside a span says nothing of the save after it. The description now says so,
  and sends a caller to the journal unfiltered, or to those kinds over a span wide enough to hold them.
- **What holds it:** `MarkupHistoryFilterTests` reads a day's lines with that day as `until`, as both bounds, and with
  the day before and the day after.

## D190 — `compare_bytes` names the range that ended by its role and refuses what it cannot answer

**Accepted (extends D180, and adds to its line on what `read_bytes` hashes).**

- **`ended_in`: `first`, `other` or `both`.** The notice named the range that ended by its address, and two programs
  compared at one address have two ranges at that address. The reply now has the field, and the notice names the
  range by the option that gave it.
- **One place spelled two ways is a range compared with itself.** `1000` and `0x1000` in one program passed the check
  D180 describes, which compared the options' text. The check now also runs on the addresses as the server spells
  them.
- **Two programs need two program slots.** Each side holds its program while the compare reads. With `--max-open` 1
  the second program never comes beside the first, and the refusal a full pool gives, to save or close a program,
  names the other side of the compare. The call is refused first, with the option to raise, as `transfer_markup`
  refuses.
- **A range that starts where no bytes are is a refusal that says which.** The server's failure came through alone,
  with an address and no word of which range it was or where to look. The first read of each range now refuses with
  the range's role, `memory_map`, and the server's words after them. `read_bytes` with `toFile` does the same.
  Reads past the first still end the range, as D180 has it.
- **`read_bytes` answers `range_sha256` and `range_length`** where it was asked for more than a reply holds: the hash
  of the whole range asked for, read on in the host, and the bytes it covers, fewer where memory ends first.
  D180's `sha256` stays the hash of the bytes in the reply. A range longer than a reply then compares by its hash
  with no file written and no second program.
- **A file's name is the same on every platform.** D180 turns a character a file name cannot hold into `_`, which
  off Windows left the colon of an address in a named space and a backslash as they were. Both, and a slash, are
  now replaced by name.
- **What holds it:** `ByteRangesTests` compares ranges that end on each side and on both, one place in two spellings,
  two programs on a server with one slot, and a range from an address with no memory; reads a range of several
  replies and of more than memory holds for its hash; and names a file from text with a colon and both separators,
  which on Windows a revert does not turn red, a colon being no character of a file name there.

## D191 — four lines of D178, D183, D184 and D185 put right

**Accepted.** Each is a sentence of a reply or a description that was false, or that left a caller to work out what
it meant.

- **D178: `asEntry` is named at the address that takes it.** For an address inside an instruction, `decompile`'s
  refusal named `asEntry` at "the address that code starts at", and the call it sends a caller to needs the address
  itself. The refusal now gives the instruction's start.
- **D183: the call from `next_start` can be the one that is refused.** A partial reply said a call from `next_start`
  counts the rest. Where that address alone has more references than a call reads, that call is refused, as D183
  decided; the notice and the description now say it.
- **D184: which comments the decompiled C carries.** The description of `list_comments` said `decompile`'s C carries
  the plate and pre comments. It carries the pre comments and one plate comment, the one at the function's entry,
  and `function`'s decompilation is the same C. A plate comment elsewhere reads back through `list_comments` alone.
- **D185: the `server` check gives its remedy in the same order.** `server_info`'s check for a server that is
  nowhere led with `--server-dir`, after D185 put the tool user's fix first in a failed start. Both now share the
  sentence and the order.
- **What holds it:** `CodeToolsTests` reads the address in the refusal, `ReferencesImageTests` the notice of a partial
  reply beside the refusal it warns of, and `ServerDiagnosticsTests` the order of the check's remedy.

## D192 — functions of one text are paired by the matches of what they call, and every match is made before anything is carried

**Accepted.** D147 left every function that shares its `code_hash` `ambiguous`, since which of two identical functions is which is
not in their text. A field report named the case where it is in what the pass already holds: identical stubs, each calling a
different function that was itself matched, stayed behind for their reader to pair by hand. This entry changes two of D147's
bullets, the one on a shared hash and the one on the floor, and its count of six.

- **The table of matches is made once, before the first write.** A match was asked for function by function as the pass
  carried, and again for the names waiting at a stop (D156). A pair made through other matches needs those first, and a
  comment's cited addresses (D194) need all of them, so the pass now reads both programs, makes every match, and only then
  carries. Both readers ask the same table.
- **Who can be paired:** the source functions D147 calls `ambiguous`, and those it calls `too_short`, the one function of a
  short text on each side. `shape_differs`, `unmatched` and `no_code_hash` stay as they are: nothing is tried across two texts.
- **A pair,** among the functions of one `code_hash`: every function the source's calls, and what it forwards to as a thunk,
  is matched; the target's calls exactly those matches; and no other function of that hash on either side calls the same.
  The calls are compared as a set, which is what `ListFunctions` gives: neither their order nor their number is in it.
- **An imported function is the same callee by its name,** since its address is the loader's. A call to the function itself
  is itself. A function that calls nothing else has no evidence here, as no match made elsewhere speaks for it.
- **Round after round, until a round pairs none.** A pair is a matched callee for the functions that call it, so a stub of a
  stub is paired in the round after its callee.
- **A callee that has no match is no evidence,** whatever kept it: `too_short`, `shape_differs`, `ambiguous` or `unmatched`.
  One a later round pairs counts from then on.
- **The two sides need not hold as many functions of the text.** The one whose calls no other has on either side is paired,
  and one that two of the other side's could be is not.
- **`minInstructions` holds a match made by text alone.** The floor is there because a short text can stand for unrelated
  functions, and the identity of what the function calls is the second evidence that was missing: a pair made here is
  written whatever its length, and a `too_short` pair whose callees are matched is such a pair.
- **Reported apart from a match by text:** `matched_by_callees` under `source_functions`, so the eight counts there add up to
  `total`, and on each row of such a function `matched_by` `callees` with `matched_through`, the entries of its callees in the
  source, four at most. It is evidence and not proof, as a match by text is: read the rows.
- **A row left `ambiguous` names the functions of its text still unpaired,** on each side. One the pass gave to another
  function is no candidate. One function left on each side is not paired for being what is left: that says nothing of a
  function that was added or removed.
- **A function whose text has no function left in the target is `unmatched`.** Where the pass gave every function of the
  text in the target to another, a row saying `ambiguous` would offer nothing to settle. The target has no function for
  this one, which is what `unmatched` says of a function whose code changed, and the row names no candidates.
- **Rejected: comparing how many times a function is called, or in what order.** The list gives a set. The order of the
  calls is the evidence of D193, read where this one does not decide.
- **What holds it:** `MarkupTransferTests`, on a fake engine: two identical wrappers paired through their callees, with the
  counts adding up; two that call the same function, one that calls only itself, one whose callee changed and two whose
  callees are twins, left as they were; unequal numbers on the two sides; a stub of a stub in a later round, under the
  floor; a `too_short` pair with and without a matched callee; thunks, and callers of imports; the candidates a row names;
  a function whose text has no function left in the target, `unmatched`.
  `TransferIntegrationTests` pairs two wrappers of one text between two real builds.

## D193 — functions of one text that their callees do not tell apart are paired by where a matched caller calls them

**Accepted.** D147 rejected for now "matching the callees of a matched pair by the position of the call", because the listing
gave a call's target only as text, and left it "for when a caller reports the unmatched share as the cost". The report came,
for twins that call nothing, which D192 cannot reach, and `GetFunctionReferences` gives each call of a function with the
address it is made from.

- **The evidence is a call site.** Equal hashes are equal instruction texts in the same order, so the nth instruction of a
  matched caller is the nth of its match. Where the first calls a function of the source and the second one of the target,
  that is the caller's word that the one is the other.
- **Every call of a matched caller is a word, whatever the two functions are.** A call to a function of another text, or to
  one matched already, pairs nothing and still counts: a caller that calls a twin from where its match calls a function of
  another text places that twin elsewhere.
- **A pair needs every word on either of its two to name the other.** A source function is paired with a target function
  where every word on the one names the other, both ways. Two callers that place a function differently pair nothing.
- **What a call site may pair:** two functions of one `code_hash` that call as many functions, neither matched on stronger
  evidence, whose callees agree where stronger evidence places them. The function itself, an imported function by its
  name, and the match of a callee matched by text or by callees are the same on both sides, a thunk's target apart from a
  call. A callee matched by call sites, or not matched, says nothing yet. This is D192's evidence where it is partial,
  and a caller's word does not go against it.
- **A caller one of whose calls disagrees with a stronger match has no word.** Where its nth call leaves the match a match
  by text or by callees names, or lands on the match of another function, its own match is wrong or the call changed, and
  none of its calls is counted. The table as it stands in a round decides that, and it is not kept when the table is made
  again: a silence that rested on a match since undone ends with that match.
- **It runs where D192 pairs nothing more, and D192 runs again after it,** since a pair made here is a matched callee and
  a matched caller. The two alternate until neither pairs.
- **A pair that later evidence does not bear out is undone, with everything made through it.** Every round weighs each
  pair by call sites again. Where a word now places one of its two elsewhere, or the two may no longer be paired, as when
  their callees were matched since and differ, both functions are disputed: the table is made again from the matches by
  text, and no call site pairs either of them again. The words on a disputed function still count, so it still speaks
  against other pairs, and one evidence gives one table whichever round its callers were matched in.
- **A pair that was undone may yet be right, and its calls still count against a pair.** What undid it can itself be undone
  when the table is made again: a callee's match that rested on another pair, a caller matched through one. While its
  source function has no match, what the one calls from where the other calls counts as a caller's word does, with the
  same silence: it makes no pair, and it stops one that another caller alone names.
- **A pair stands on the callers that made it.** A caller matched later may be matched through the pair itself, so its word
  can dispute the pair and cannot hold it up. Where every caller that made a pair has lost its word, the table is made
  again, and those callers make no pair in it, while their word still counts against one.
- **There is a last table.** Each time it is made again, one more function or one more caller is out of pairing, and none
  comes back.
- **A matched caller is read where it or its match calls a function of a shared or short text,** one listing and one list
  of references for each of the two. An instruction with calls to more than one place, as a computed call has, says
  nothing.
- **The floor does not hold such a pair,** for D192's reason: the call site is the second evidence.
- **Reported as `matched_by_call_sites`** under `source_functions`, and `matched_by` `call_sites` on the rows, with
  `matched_through` the addresses of the calls in the source, four at most. The pair rests on the caller's match, which is
  itself evidence and not proof.
- **Still not paired:** twins no matched caller calls from an instruction, such as those reached only through a table of
  pointers. D147's refusal to pair by address order stands.
- **What holds it:** `MarkupTransferTests`: twins that call nothing paired through one caller, where their addresses' order
  would have crossed them; callers that disagree, and a caller whose other call leaves a match by text or lands on
  another function's, pairing nothing; a pair disputed by a caller matched later, undone; the same calls giving the same
  table whether their callers are matched at once or a round later; a pair whose only caller then disagrees with a
  stronger match, undone, that caller still counting against a pair; two functions whose matched callees differ, by a
  call and by a thunk, not paired, and a pair giving way once its callees are matched and differ; a call to a function of
  another text pairing nothing and counting against a pair; what the two functions of a pair that did not hold call,
  counting against a pair and holding none up; twins that call a different number of functions; a
  `too_short` pair matched through a call site. `TransferIntegrationTests` pairs two leaf twins between two real builds
  through the caller of both.

## D194 — a carried comment's cited addresses are placed in the target, and its row keeps the source's text

**Accepted.** D148 carried a comment's text as the source has it. The tool is for builds "where addresses moved", and a
comment says where things are by those addresses: a field report counted 6 of 10 carried comments wrong on the target, each
at the right instruction and naming a place of the source. The pass held the place of most of them.

- **A citation is a default label, a number, or an address inside a longer name.**
- **A default label** is one of the engine's seven prefixes, `FUN_`, `LAB_`, `DAT_`, `SUB_`, `UNK_`, `EXT_` or `OFF_`, and an
  address with exactly as many digits as its address space prints, with `thunk_` before it or not. A label with no space
  names the space the program prints bare and no other, and an overlay's label has its space with the colons as
  underscores, `FUN_bank1__00002000`. With fewer or more digits, or with a space the program lacks, it is a name somebody
  gave, `DAT_2` or `SUB_add`, and is left as it stands.
- **A number** is `0x` and hex digits with a C suffix or none, digits and `h`, `$` and four digits or more, or as many hex
  digits as the program prints an address with, each after `space:` or not. Hex letters with no prefix, no suffix and no
  decimal digit are a word, `dead` or `feed`, and not a number.
- **As many digits as an address is printed with are read as hex, whatever the digits.** A decimal number of that length
  whose value lies in the source's memory is flagged, and rewritten under `translateNumbers`: a year in a program of
  four-digit addresses, a compact date in one of eight. Rejected: asking such a number for a hex letter or `0x`, since
  an address with none is as common as any, `00002000`, and that is how a listing prints it. The flag costs a row entry,
  and the rewrite is asked for.
- **An address inside a longer name** is as many digits as an address is printed with, where a letter or an underscore
  stands against them: a typed data label, `PTR_FUN_00002000_00009000`, a decompiler's variable, `uRam0000a000`, a label
  in another case, `fun_00002000`. It is flagged with reason `in_a_name` and the place the pass holds, and never
  rewritten, since the name is one symbol's, and other digits inside it could make a name no symbol of the target has. It
  holds no comment back.
- **Only an address of the source is one:** a value inside one of its memory blocks, read with `ListMemoryBlocks`. Another
  number is a constant, or an address of some other program, and is neither flagged nor changed.
- **The pass holds a place for two kinds of address:** the entry of a matched function, which is its match's entry, and the
  nth instruction of a matched function, which is the nth of its match. Every other address is flagged on the row with why:
  `in_unmatched_function`, `not_an_instruction`, `outside_functions`, or `in_several_spaces` for a number that names no
  address space where functions of more than one hold it.
- **A default label is an address by its form, and is always written as the target's.**
- **A number may be a constant.** It is flagged with the place the pass holds for it and written as the source has it,
  unless the caller passes `translateNumbers`.
- **A comment that cites a default label with no place in the target is not carried,** under either `onConflict`: it has a
  `not_carried` row with reason `cites_unplaced_label`. Written as it stands, the label would name another place of the
  target or none, and nothing on the target would say so. The row holds the text and what it cites, for a reader to place
  by hand with `comment`. A number with no place does not hold a comment back: in an image loaded at a low address every
  small constant is an address of the source. A citation the pass does hold a place for, in a comment left behind, has
  that place and reason `comment_not_carried`.
- **Such a comment placed by hand is `existing`.** Where the slot holds the same text with an address where each label
  without a place stood, and every other citation as the source has it or as the pass would write it, somebody did what
  the row asks, and the row does not come back.
- **The row keeps both texts.** `value` is the text written, `source_value` the source's where the two differ, and
  `cited_addresses` lists each citation with its `source`, its `target` where the pass holds one, `written` where it was
  rewritten and `reason` where it was not.
- **`cited_addresses` at the top level counts what the rows list:** the comments that cite, and the citations `translated`
  and `flagged`. A comment found `existing` has no row and is not counted, so a second pass that writes nothing counts
  none. A conflict the target keeps has a row with the text `keep_source` would write, and is counted as that row shows.
- **A second pass compares with the text it would write,** so a comment a pass rewrote is `existing` in the next. The text
  with the numbers placed too is `existing` for a pass without `translateNumbers`: nothing is taken back.
- **The same comment with fewer of its addresses placed is written over where the target's journal says a transfer wrote
  it.** Where the target holds the source's text as it stands, or with its labels placed and this pass places the numbers
  too, and the last line the journal has for that slot, a replay's own lines apart, is a transfer's that wrote what the
  target holds, this pass's text goes over it as `applied` under either `onConflict`, with `target_holds` on the row and
  what it replaced on the journal line. This narrows D148's bullet on a conflict.
- **The same text put there by hand is a conflict,** as any other text in the slot is: a later `comment` line, a line of the
  older format that names no slot, or no line at all. A reader who puts a comment back after a rewrite the pass could not
  know was wrong keeps it under `keep_target`. Rejected: taking the source's text in the target for an earlier pass's
  wherever it stands, which undid that reader's work on every pass and called it `applied`.
- **The journal line holds the text written,** with `from_address` (D149), so a replay puts back what is in the target.
- **Rejected: flagging alone.** The pass would go on writing text it knows names the wrong place.
- **Rejected for now: a place for data,** through what the nth instruction of a matched function refers to. Where a masked
  operand points is what the hash does not compare (D148), so such a place is weaker evidence than a position in equal text.
- **Not read:** a real name in a comment, which the pass carries with its function where that is matched, and a number
  of another length than an address is printed with that has no `0x`, `h` or `$`.
- **What holds it:** `MarkupTransferTests`: labels of an entry and of an instruction rewritten, with both texts on the row;
  a number outside the source's memory as the control; hex letters as a word; numbers flagged, and rewritten only when
  asked, with each reason; a program of several address spaces; a label with no place, not carried; a second pass finding
  its text `existing` and counting none; a prefix with fewer digits, or with the digits of another space, left as a name;
  each of the seven prefixes; an address inside a name flagged and not rewritten; a bare label and an overlay's; a C
  suffix, an `h` and a `$`; a comment placed by hand `existing`; an earlier form written over where a transfer wrote it,
  and a conflict after a line by hand, a line with no slot or no line; another text a conflict; the journal line.
  `TransferIntegrationTests` carries two citing comments between two real builds, and writes over a comment an earlier pass
  wrote while keeping the same text put back by hand.

## D195 — `command_line` reads what is still on the line

**Accepted (supersedes in B53, for this tool: that the `command_line` check fails a server or a Ghidra under such
a folder or a long path, and its remedy "which of the two roots to move").** A start carries the jars of the
server and of Ghidra in a jar's manifest ([B55](../bridge/decisions.md)), so the two failures `server_info`'s
`command_line` check was added for, a tool under a profile the machine's ANSI code page cannot write and a Ghidra
under a path too long for the line, are starts that work, and the check reads `ok` for them. It stays, on Windows,
for what a start still refuses, and says which it is.

- **The java.** A JDK under a folder the code page cannot write does not find its own runtime: `failed`, naming
  the java's path, with the remedy to use a JDK under a folder that code page writes and point `--java` or
  `JAVA_HOME` at it.
- **What an argfile leaves on the line.** An option in the `--argfile` file that the code page cannot write, a
  path in it for one, or the argfile's own path where the file names no classpath and java reads it itself:
  `failed`, naming that text. An option need not name a file, so the remedy is to change the option, to move a
  file where a file's name is what the code page cannot write, or to leave `--argfile` out where a server is
  beside the dll. The tool passes java no option of its own that names a path.
- **The length.** Only an argfile's options can now fill the 32,766 characters: `failed` with both numbers, and
  the remedy is fewer or shorter options.
- **`ok` says why:** the two numbers, the code page, and that the jars of the server and of Ghidra are not on the
  line wherever they are. An open that fails on the line still ends with the check's remedy.
- **The `launch` check, on every system,** reads what a start settles before java runs beyond the line, so that
  no check list reads `ok` over a start that is refused. It asks the client as a start does
  (`GhidraServer.PrepareLaunchFolder`): a refusal for a path Ghidra cannot work from, the classpath's separator
  or `!` in it or a Ghidra too deep for Windows to run its decompiler, is `failed` in the client's own words,
  which name the path and where to move it; a launch folder that cannot be written, or lies deeper than Windows
  starts a process in, is `failed` with the folder, what chose it and the remedy `--launch-dir`, the flag that
  names `GhidraServerOptions.LaunchDirectory`. Asked so, a jar missing from the folder is written by the check as
  a start would write it. `unknown` where there is no launch, and no check where an argfile names no classpath
  and java reads it itself. An open refused for the folder ends with the check's remedy, and one refused for a
  path carries the client's words, which say where to move it.
- **The `decompiler` check reads the path's length too.** A `decompile.exe` that exists at a path of 260
  characters or more is one Windows cannot run: `failed`, with the longest install path that works.
- **The checks read an argfile through the client** (`GhidraServer.LocateClassPath`), so a `folder/*` entry and a
  file saved in the ANSI code page read here as they start: `server_wire` called both older than the tool, and
  `argfile_ghidra` printed the second's folder as another.
- **What holds it:** `ServerDiagnosticsTests`, for a server under such a folder that passes, a java under one
  that fails with its remedy, an argfile's option the code page cannot write and options that overfill the line,
  each with its remedy, the `launch` check on a folder that cannot be written and on a server under a folder
  named with the separator, the `decompiler` check at the last length that runs and the first that does not, an
  argfile by wildcard and one in the ANSI code page, and an open refused for its launch folder;
  `McpOptionsTests` for the flag; `ToolPackageTests`, for `ok` on a tool installed under such a folder.

## D196 — every file under the export folder is named by its time and ages out, and the walk takes only these tools' own

**Accepted (supersedes D180's naming of a range's file, "one range read again is the same file", and its bullet "A file
a reader holds is answered, not replaced"; amends D169's bullets "No call replaces a file" and "A write deletes" and
D174's two on what goes, which now take a range's file in and say where they look; D136's folder and its refusal of a
caller's path stand, as do D180's `_` for what a file name cannot hold and its hints).** Two rules stood side by side in
the export folder. A whole program's export wrote a file of its own for each call, and the file aged out (D169, D174). A
range of `read_bytes` went to one name per range, was replaced in place, and never aged, since the walk took only the
names D169 gives: a range handed out in a burst stayed for good, and a range read again replaced the file under the tool
it was handed to, or, where that tool held it, was answered by it only while its bytes still matched. And the walk took
more than these tools' own. It listed every folder under the export folder and any lowercase kind before a time: a probe
put eight-day-old `decompiled.c`, `fingerprints.tsv`, `summary-20261101T000000000Z.txt` and `readme.md` in
`exports/my-own-notes/`, and one `function_fingerprints` call deleted all but `readme.md`. D174 had said that a program
folder is one level down and that the names that go are the server's own, and `Destructive` false rests on both.

- **A range's file is `bytes_<address>_<length>-<UTC time>.bin`:** the range a caller finds it by, then the time as D169
  writes it, which the reply gives as `written_at`. It is written beside and moved into place as every export is,
  refuses a name that is taken, and takes the next millisecond then. One range read twice is two files, and neither
  changes under the tool it was handed to, so no reply has to read what a held file holds.
- **It ages with the rest.** A write by any of the three tools deletes the exports older than seven days, a range's
  files among them, and `read_bytes` with `toFile` answers `older_exports_removed` as the other two do.
- **The walk looks only in folders a program_id names:** `prog_` and sixteen hex digits, with an import's tag and a
  copy's number where the id has them, as `FolderFor` makes them. Any other folder under the export folder is a user's,
  whatever it holds.
- **The names that go are the ones these tools write:** `fingerprints-<time>.tsv`, `decompiled-<time>.c`,
  `decompiled-<time>.failures.tsv` and `bytes_<address>_<length>-<time>.bin`, the `.partial` file a cut-off call of each
  kind left, and the one-name files of builds before D169 with theirs. A kind or an extension these tools never give
  stays, in a program's folder too.
- **A range's file of the old shape does not age.** `bytes_<address>_<length>.bin` came only from builds of this
  release before it was published, and stays until its user deletes it.
- **`Destructive` stays false, and now holds:** what goes is these tools' own answers, in the folders they write them
  in, past the age each description states. `Idempotent` stays as D169 has it: a repeated call writes one more file and
  changes neither the program nor its project.
- **Rejected: keeping D180's one name per range.** A caller still finds a range's file by the range, with the time
  after it. One range read twice being one file was the price of a name that could be replaced, and Windows replaces no
  file the tool it was handed to holds open.
- **What holds it:** `ByteRangesTests` names a range's file by the range and a still clock's time, writes one range
  twice in one millisecond with the first file held open and reads two whole files and both times, and ages range files
  of two address spellings, a cut-off call's file and another program's export beside a recent one, and reads the
  count; `WholeProgramToolsTests` writes beside a folder of notes that holds the old names, a name of a kind and a time,
  and a readme, and beside a kind and an extension these tools never give in the program's own folder, and finds them
  all; and ages the folders of an import's tagged id and of two copies' ids; `AddressSpaceEdgeTests` writes a range's
  file where addresses count words.

## D197 — a snapshot's `prior_markup` says whether another process held the project as the copy was taken

**Accepted (amends D167's bullet "A copy's `prior_markup` is worded against the program it was taken of", on a
snapshot; D99's snapshot and its return of a session this server has open stand).** D167 sent a copy's reader to the
id whose `list_programs` row shows the edits no save followed. On a snapshot that id is the copy's own on its server,
so the line was then worded for every snapshot as edits "alive only in the process that holds the project", and the
`note` said that another process holds it open. A snapshot is also taken of a project no process holds: one whose
holder closed it with `force: true` or was killed, and a reader sent to that holder looks for a process that is not
there, for edits that are gone.

- **The server looks at Ghidra's lock as it copies.** Under the import lock and before the files are copied, it tries
  the byte-range lock on `<project>.lock~`, which a holder keeps for as long as it runs and the system lets go of when
  it dies, and lets go at once. It waits for nothing and deletes nothing: a snapshot is a read of the project.
- **Three answers, three wordings.** Held: the `note` says another process holds the project open, and the unsaved
  line says those edits are alive only in that process, while its `list_programs` shows `unsaved_changes` on the id.
  Not held, which is no lock file or one nobody locks: the `note` says no process held the project open as the copy
  was taken, and the unsaved line says those edits are gone. Not told, on macOS, where .NET takes no byte-range lock,
  or where the file cannot be opened: the `note` says so, and the edits are alive only in a process that holds the
  project, if one does.
- **The answer is of the moment the copy was taken,** and the wording says so: a process that opens the project after
  is not seen, and one that closes it after leaves the copy's line as it was.
- **Rejected: one conditional wording on every snapshot.** It needs no look, but sends the reader of a project nobody
  holds to look for a holder, where one look answers it on Windows and Linux.
- **Rejected: the look an open runs before it takes a project.** It waits for a holder that is starting and deletes a
  lock it finds abandoned, which a read must not do.
- **What holds it:** `MarkupSummaryTests` reads the note and the unsaved line of a snapshot held, not held and not
  told; `ProjectHolderTests` reads a lock file nobody locks as no holder and finds it kept, and, on Windows, a lock
  another handle holds as one and none once it is let go; `HeldProjectTests` snapshots a project a server holds with
  an unsaved rename, and one whose holder closed it with `force: true` after a rename, and reads that its edit is gone.

## D198 — a binary a killed server left half copied goes at a later keep, though a whole one is kept by then

**Accepted (adds to D168's bullet "The binary is kept once per sha", whose temporary file it ages, and to D172, whose
bullet on the half-made folder of a copy as imported it matches for the kept binary; D173's moment of the keep
stands).** D168 keeps a sha's binary by a temporary file, `.copying.<pid>.<guid>` in `binaries/<aa>/<sha>/`, renamed
into place once its hash is read. A server killed during the copy leaves that file. A later keep deleted such files
older than an hour, but only on its way to a copy of its own: once a whole binary was kept, every later keep ended at
its look for one, and the part stayed for good, as large as the binary at most. D172 found the same order in the sweep
of a copy as imported, and fixed it there alone.

- **Every keep sweeps first.** Before it looks for a kept binary, a keep deletes the `.copying.` files in the sha's
  folder that are more than an hour old. So the next import of the sha, or open of it by path, takes the part a killed
  server left, even where it keeps nothing. A file written within the hour is another server's copy under way, and
  stays.
- **A folder the sweep cannot list holds no keep back:** the sweep gives up on it, and a later keep sweeps again.
- **Rejected: a sweep of all of `binaries/` at a server's start.** It lists a folder for each sha the store holds at
  every start, where a keep of one sha is the moment that sha's folder is written.
- **What holds it:** `PersistStoreKeptTests` keeps a binary, puts beside it a part two hours old and one just written,
  keeps again, and finds the old part gone, the new one kept and the binary under its name.

## D199 — the undecodable count says what is fill and what a context setting decodes, takes named languages, and misread code is counted

**Accepted (adds to D126).** Field use of `undecodable_flow_targets` on raw images found two answers that pointed the wrong way
and two questions it could not take:

- **`constant_fill`: fill is credited to no language.** A place counts as fill when the 16 bytes at it are one value. A flow
  that runs into erased memory is still counted in `undecodable_flow_targets`, since the code does stop there, but the place is
  left out of `decoded_by_variants` and of `decoded_under_context`, and `constant_fill` says how many were. Before, a run of one
  value that a wider variant happens to read as an instruction was credited to that variant like a real instruction of its own,
  and one wrong flow into fill read as evidence for another language.
- **`decoded_under_context`: a witness of the context, apart from a variant.** For each place, each field of the language's
  context register is set in turn to each other value, every value of a field up to four bits wide and the first sixteen of a
  wider one, starting from the context the program holds at the place, and the bytes are parsed under the program's own
  language. A setting that decodes a place is a row, `field=value` with its count, most first. Thumb code imported as ARM gives
  `TMode=1`, where `decoded_by_variants` alone named three other ARM languages that decode the bytes for the same reason. A
  language with no context register has no row, and the field is absent. A wide field is a counter or an address, not a mode,
  which is why sixteen values are enough.
- **A setting that decodes the places is a lead, and the note says so.** Data decodes under another mode too, a dense one such
  as Thumb most of all, so a call into a table of words gives a `TMode=1` row with no Thumb code in the image. The note
  says the refusal likely comes from the context when one setting decodes most of the places, and that it is a lead and not
  a verdict; it stated the context as the cause before.
- **The trial is bounded, and the reply says at how many places.** The settings are tried at the lowest 1024 places that are
  not fill, and `context_tried_targets` says how many were tried wherever there are more, so that a count of 1024 does not
  read as a count out of all of them. With no bound the trial was most of what the flow counts cost on an image imported
  under the wrong mode: on a hand-built ARM image of 20,000 such places one `GetFlowGaps` call took 6.8 to 7.5 s, and 0.8 to
  1.0 s with the bound, on Ghidra 12.2 and JDK 25, on a machine doing other work.
- **`languageIds` on `survey_program`: languages the caller names, of any processor.** D126 tried the other languages of the
  program's processor, byte order and address size, and Ghidra files some families under two processors, so the language an
  image was built for could be one that was never tried. Each language named is decoded under like a variant, under its
  default context, and has its row in `decoded_by_variants` even at 0, so that 0 reads as tried and not as left out. A place
  outside the language's address space decodes to nothing there. An id no language has is refused.
- **`flows_into_instructions`: a flow that lands inside an instruction.** A fall-through or a jump or call target at an
  address where no instruction starts and one holds it. It was neither counted nor undecodable: the bytes are an instruction's.
  One of the two readings is wrong, and the count is of places, like the undecodable one.
- **`misaligned_instructions`: starts off the alignment the instructions keep.** The alignment is measured: the greatest power
  of two, at most 16, that divides the length of every instruction of the program, and the residue most of them start at. It
  is not read from the language, which can declare 1 for a processor whose every instruction is two bytes, and then decodes
  at an odd address when a flow sends it there. `misaligned` gives the alignment and the lowest ten. Instructions in a space
  that counts words are never off it.
- **A program with no instruction has the alignment its language's instructions keep,** which is not the one the language
  declares: the greatest power of two that divides the length of every instruction the language decodes, under its default
  context, over the sample of encodings `not_decoded` reads (D126), and never less than the declared one. That is 2 for
  SuperH, which declares 1, and 4 for ARM, which declares 2. By the declared alignment the walks of D201 and D202 read
  such a program at every byte, or every second, and found code where none starts.
- **Each count has its lowest ten addresses,** `unresolved_computed_jump_samples` among them, and a count of 0 has no samples
  field. D200 lists the rest.
- **What holds it:** `FlowWalkImageTests` builds each image by hand: fill reached by a computed call beside a floating-point
  word, credited to no variant; a Thumb word under an ARM import, named by `TMode=1`; a word a language of another processor
  reads, with a row at 0 for a third; a flow into the middle of an instruction; a call to an odd address, decoded there; and
  an image where every flow lands on a start, which counts none; and an ARM image of 1100 places, tried at 1024.
  `GraphToolsTests` holds the reply's fields and notes.

## D200 — a call to an address where no function starts is counted where an empty walk is read, and `flow_gaps` lists the sites

**Accepted (adds to D85 and D126; supersedes D85's paragraph "Jump tables: no verb, a count").** Two things D85 left as counts
with nothing behind them:

- **`calls_into_no_function`.** A call whose target is on record and where no function starts is a reference and no edge:
  `call_graph` did not show it, and said "no call is recorded out of this function" beside it, which was false. The walk now
  counts such calls, with the lowest ten call sites, in `GetFlowGaps`, and the three replies that are read for edges carry
  the count: `function`, `call_graph` down and up, and `call_graph` with `path`, over the functions the search went through.
  `survey_program` carries it for the whole program.
- **The sentence says what is true.** An empty walk down now says no call into a function is recorded, names
  `calls_into_no_function` when it is above zero with the first site, and points at `function` with `detail` `calls`, which
  lists every call on record from the body whatever its target holds. `define_function` at the target makes the edge.
- **No function starts at the target, and one can still hold it.** A call into the middle of a function lands in its body,
  so "code no function holds", as the texts first said, was false of it. They say "an address where no function starts", and
  a `flow_gaps` row of this kind names the function whose body holds the target, `target_function` with
  `target_function_entry`, when one does: `define_function` at the target splits that function.
- **`flow_gaps` is the verb D85 declined.** D85 gave `unresolved_computed_jumps` as a count on the ground that the repair is the
  memory plan. The count is still the triage, but a count of 1 in a program of thousands of functions left no way to the jump
  short of a script over every function. `flow_gaps` lists the instructions behind six of the counts, in address order, each
  with its kind, its address, the function holding it and, for a kind that has one, the target: `unresolved_computed_jump`,
  `unresolved_call_site`, `undecodable_flow_target`, `call_into_no_function`, `flow_into_instruction` and
  `misaligned_instruction`. The seventh count, `unattributed_call_refs`, has no kind, and the description says so.
- **Bounded by a range and a page.** `kinds` narrows it, `start` and `end`, the end included, bound the walk, and a page is at
  most 1000 rows, 100 when not said. `next_start` is where the next page starts and null at the end of the range; every row
  of one instruction is on one page. An unknown kind and a limit past 1000 are refused, in words.
- **A page of the tool also ends where its size does.** A row carries two function names, as long as they are, and review
  measured a thousand rows at 119,035 characters, past the 50,000 a host shows whole (D131). The tool keeps the rows that fit
  40,000 characters of JSON, steps back to the start of an instruction, and gives that instruction as `next_start`. The wire
  keeps its thousand rows for a caller of the library.
- **A tool, not a `survey_program` detail.** The survey is one call that reads everything once; a list that pages has its own
  parameters, and a second call for it costs nothing when the count is 0.
- **Counts of places, lists of instructions.** For the two kinds whose target is where a flow goes on, the count is of places
  and several instructions can flow to one, so the list can be longer than the count. The description says so.
- **What holds it:** `FlowWalkImageTests` calls an address where no function starts, reads the count in `function`, both walks
  and a path, and reads it gone once `define_function` made the target a function; it calls into the middle of a function and
  reads that function's name in the row, beside a call no function holds the target of; `FlowGapsIntegrationTests` lists the
  sites of a hand-built image by kind, each with the function holding it, pages them, and reads the refusals;
  `GraphToolsTests` holds the sentence of an empty walk and the page that ends by its size between two instructions.

## D201 — `find_undefined_code` sweeps for code no flow reached, and says it is a lead

**Accepted.** The flow counts say where decoded code stops. Nothing said where code that no flow reached might be: on a raw
image, routines reached only through a table or a computed call sit undefined in an executable block, and finding them took
a script that decoded every gap.

- **What a run is.** Bytes in an initialized executable block that the listing holds as nothing, read as instructions from an
  address on the alignment the program's instructions keep (D199), for at least `minInstructions` instructions, to the first
  that does not fall through, without meeting a word that does not decode and without leaving the undefined bytes. A row gives
  `address`, `length` in bytes, `instructions`, the last one and its delay slots counted, and `ends_with`: `return`, `jump`,
  `computed_jump`, or `call` for a call that does not return. The sweep goes on after the run, so runs do not overlap. A
  program with no instruction is read at the alignment its language's instructions keep (D199): read at the one SuperH
  declares, a raw import that decoded nothing gave runs at odd addresses.
- **Fill is never a run.** Where 16 bytes are one value the sweep passes them over, to the last byte of that value: on some
  processors erased memory decodes, and a block of it would be thousands of runs.
- **It is a lead, and every reply says so.** On a processor whose every word is an instruction, data decodes this way too. One
  mebibyte of pseudo-random bytes imported as SuperH SH-2 gave 15,035 runs at the default floor of 3 and 368 at a floor of 16,
  each sweep in 1.8 s on Ghidra 12.2 and JDK 25. So the floor is the caller's, the note names the two things a run can be and
  that a run can start in data that decodes ahead of the code, and the tool writes nothing: `decode` reads a run and
  `define_function` makes it a function.
- **Bounded, and it says when it stopped short.** `start` and `end`, the end included, bound the sweep; a page is at most 1000
  runs, 100 when not said, and `next_start` is where the next page begins. One call reads two million instructions at most,
  and a sweep that spends them before it meets a run past its page gives where it stopped as `next_start`, which need not
  start a run. A walk gives up after 4096 instructions with no end, and the places a failed walk passed are not walked
  from again, so a run inside a longer straight line than that can be missed; the notice of an empty reply says a shorter
  run, or one behind a word that does not decode, is not reported.
- **A full page ends the sweep, and `countAll` counts.** A sweep that pages stops at the first run past its page, or at its
  budget when it meets none, so a page costs what its runs and the next cost to find, the call's budget at most, and `total`
  comes only with `complete` true, when the sweep reached the end of the range. Counting to the end on every page, as the
  tool first did, took every page of a large image to the call's budget: review measured 107 pages of one image at 454 s.
  `countAll` asks for the count: the sweep reads on past the page, to the end of the range or to its budget.
- **Where a sweep stopped is `stopped_at`, apart from `next_start`.** A counting sweep that meets a run past its page and then
  spends its budget stops megabytes past that run. The reply first gave `next_start` as where it stopped and said `total`
  counts up to there, which was false wherever the sweep met one, and a count taken on from `next_start` counted the runs
  between twice. `stopped_at` is where the sweep stopped, `total` counts the runs from `start` up to it, and a count goes on
  from it, while the next page starts at `next_start`. On the wire a paging sweep's `stopped_at` is its `next_start`; the tool
  gives `stopped_at` and a `total` short of the range only for a sweep asked to count.
- **A page of the tool also ends where its size does.** Review measured a thousand runs at 73,535 characters, past what a host
  shows whole (D131): the tool keeps the runs that fit 40,000 characters of JSON and gives the first one left out as
  `next_start`.
- **`survey_program` carries the count,** `undefined_code_runs`, with the lowest ten in `undefined_code` and the same note, from
  one counting sweep of the whole program at the default floor. That adds the sweep's time to every survey: nothing where
  the executable blocks are all defined, the 1.8 s above for a mebibyte of undefined bytes that mostly decode, and at most
  what two million instructions take to read. Where the sweep did not reach the end, `undefined_code` says `complete` false
  and `stopped_at`, a count of 0 included: a bare 0 from a sweep that stopped short read as no such code anywhere.
- **What holds it:** `FlowWalkImageTests` builds an image with routines no flow reaches, fill, a run shorter than the
  floor, data, and the same bytes in a block that is not executable, and reads only the routines; it pages runs over a block
  boundary and bounds the sweep by a range; on SuperH and ARM images with no instruction it finds only the aligned run; and
  on a 6 MiB image of 786,431 runs it reads `stopped_at` after the 500,000th run, counts the other 286,431 from there, and
  reads a paging sweep stop at its page. `GraphToolsTests` holds the reply of a sweep that stopped short, counting and
  paging, the survey's 0 from one, and the page that ends by its size.

## D202 — `instruction_census` counts instructions, the ones only a variant reads, and loaded values, on the server

**Accepted.** Three questions about an image's code each took a script over the listing: which instructions it uses and how
often, what a variant would read that the import does not, and what the literal pools hold. The census answers them in one
typed call over a range or over all executable memory, and says what it walked.

- **Two walks, named in the reply.** `listing` counts the instructions the listing holds in the range. `bytes` reads every
  initialized executable byte of the range that the listing does not hold as data, as instructions from the start of each
  run of them, passing fill over (`fill_bytes`) and stepping past a place that reads as nothing (`undecodable_bytes`). Under a
  `languageId` that is not the program's a walk of bytes is the only one, under that language's default context, and
  `listing` there is refused. `walked` says which in words, since data in code reads as instructions under `bytes` and its
  counts are a lead.
- **A walk of bytes reads at the alignment the language it reads under keeps,** which `alignment` gives: the program's own,
  measured (D199), under its own language, and under another the one that language's instructions keep, started where the
  program's instructions start when the processor is the same. By the alignment a language declares, SuperH over another
  processor's program was read byte by byte, and what it read at odd addresses came back as rows of `variant_only`.
- **`mnemonics`, most first.** An instruction in a delay slot counts under the name it has outside one: the listing writes
  `_mov.l` there for `mov.l`, and a count by the listing's text split one instruction in two.
- **Misaligned starts apart.** Under `listing`, an instruction that starts off the alignment the rest keep (D199) is counted
  in `misaligned_instructions` and in nothing else: it is likely not code as read, and its mnemonic would be a false row.
- **`variant_only`.** Under another language, the instructions it reads at places where the program's language reads none, by
  mnemonic with the lowest five addresses. This is what `decoded_by_variants` (D126) says of the places a flow stopped at,
  asked of every byte of a range: one mebibyte of pseudo-random bytes under SH-2A against an SH-2 import gave 57,929 of
  466,660 instructions in 2.6 s, and the same walk under the program's own language took 1.8 s.
- **`loads`: reads from an address the instruction fixes.** A `LOAD` through a constant in the instruction's raw p-code, or
  an input that is a place in memory, as a load relative to the program counter is. A branch names its destination the same
  way and reads nothing there, so branch and call operations are left out. An instruction with a delay slot carries the
  slot's operations among its own, and a load in the slot is counted once, where the slot stands. Each load is counted in
  the range its value lies in, `valueBits` low bits wide, 16 when not said, with three sample loads: the instruction, the
  address read, the value and its size. A value wider than eight bytes, or at an address with no bytes, is counted in
  `without_value`. Values print in hex.
- **Bounded.** `start` and `end`, the end included; `limit` rows in each of the three lists, with the totals beside them; and
  two million instructions and skipped places in one call. `next_start` says a call stopped there: pass it as `start` and add
  the counts. A language whose address space does not hold the range is refused, as are `valueBits` outside 1 to 64 and a
  walk that is neither name.
- **The tool takes 100 rows a list, and the wire 1000.** Review measured replies of 139,618 to 309,528 characters at a
  thousand rows a list, three to six times what a host shows whole (D131). The tool's `limit` is at most 100, its default;
  `mnemonics` goes whole, and the two lists that carry samples share what it leaves of 44,000 characters, `variant_only`
  first: a row that does not fit is left out, `left_out_for_size` says how many of each list were, and the notice says a
  lower limit, a narrower range or a higher `valueBits` brings a list whole. Each list is most first, so the rows left out
  are the ones that count least.
- **What holds it:** `FlowWalkImageTests` counts a hand-built image's mnemonics with a delay slot's among them and each literal
  load once with the value it reads, reads under a variant the instructions only it has and the fill passed over, reads SH-2
  over an SH-4 program at an alignment of 2 with no row only it reads, and reads the refusals. `GraphToolsTests` holds the
  reply's fields, the hex, `next_start`, the 100 rows and the rows a reply's size left out.

## D203 — `decompile` does not flag the instructions whose writes the C drops: measured, mostly noise

**Accepted (declines a reply field; adds a line to `docs/mcp/using.md`).** A field report: a routine that sets the status
register to mask interrupts decompiled to C with no trace of the write, and nothing said the C was short of it. The proposal
was a list, on `decompile`'s reply, of the instructions whose register writes the C keeps no operation for. It was measured
before it was built, with a script that compares, per instruction of a function, the registers its raw p-code writes with the
addresses the decompiler's final operations come from.

- **Three rules, each narrower.** V0: the instruction writes a register and the decompiler keeps no operation at its address.
  V1: V0, and one of the registers written is named nowhere by the default calling convention: not a parameter or return
  location, not saved, killed or likely trash, not the stack pointer or the program counter. V2: V1, and every register
  written is such a one, the instruction stores nothing and falls through.
- **Hand-written SuperH SH-2 shaped like the report,** 8 functions and 65 instructions: V0 35, V1 11, V2 8. V2 held five
  true rows, four `ldc rN,sr` and one `ldc rN,vbr`, and three false ones, `stc sr,r1` whose value went nowhere, `clrt` and
  `clrmac`. V1 added a true `ldc.l @r15+,sr` and two `lds.l @r15+,pr`, the return address restored.
- **Compiled code, clang 22 at `-O2`.** Thumb for a Cortex-M3, 29 functions and 939 instructions: V0 193, V1 75, V2 20, and all
  20 a compare folded into the branch after it; the instructions that mask interrupts there are operations the C keeps as
  calls, so none was a row. 32-bit x86, 28 functions and 1,006 instructions: V0 335, V1 61, V2 18, of which 3 `CLI` are true
  and 15 are compares and vector moves; V1 adds 2 true `POPFD`.
- **So on compiler output the lead is 3 true rows of 38 under V2, and 5 of 136 under V1.** A list where nine rows in ten are a
  compare the C shows as a condition teaches a reader to skip it. No cross compiler for SuperH was at hand, so the
  hand-written sample is the only one of that processor, and it is the processor of the report.
- **What ships is the sentence.** `docs/mcp/using.md` says that the C drops a write to a register nothing reads again, and
  how to find one that matters: `instruction_census` for the mnemonic's count over a range (D202), `find_bytes` for the
  sites, `listing` for each in its function.
- **What would change this.** A rule that tells a dead write from one the decompiler folded into a later operation, as from
  the decompiler's own def-use of the register, or a list per processor of the instructions that load a control register.
  Neither was measured.

## D204 — a memory plan entry can say its bytes are volatile

**Accepted.** A `memoryPlan` entry takes `volatile: true`, the server sets the block's volatile flag as it applies the
plan, and `memory_map` reports the flag for every block.

- **What it cures.** Ghidra's decompiler takes memory as changing only when the program writes it. On a block of
  peripheral registers that is false, and two shapes lose code. A wait `first = *reg; do {} while (*reg == first)`
  comes out as `do { } while( true )` under "Do nothing block with infinite loop", its exit removed as unreachable.
  A write to a register from a function that never returns is dropped once the pool holding the register's address is
  read-only, which is the plan `using.md` recommends for code. With the block volatile both keep their reads and
  writes. `ImportPlanIntegrationTests` holds the two shapes on a hand-written SH-2 image, with the unmarked plan as the
  control.
- **On the plan and nowhere else.** Ghidra reads volatility from the language's own ranges or from the block
  (`MappedEntry.getMutabilityOfAddress`), and a block edit after import is what D128 rejected: it is outside the
  import's identity, and analysis has already run without it. So the flag is a field of the plan entry, through the
  proto's `MemoryRange`, and part of the placement an import is found by.
- **Unset and `false` are one plan.** The canonical form leaves the field out unless it is true, so a plan stated
  before the field existed keeps its text, its tag and its store entry, and `volatile: false` reopens that import
  rather than making a third. `ImportTagTests` holds a tag hashed from the text a 0.8.0 candidate's store wrote, before
  `volatile` and `context` existed.
- **Only ever set.** A range the plan carves or makes starts out not volatile, and a plan cannot name a block the
  processor's definition made, so there is no flag to clear.
- **Not built: volatility of one data item.** A mutability setting on a defined datum does the same for one register,
  and could follow on `set_type`. The block form answers the case measured, and a register block is what a caller
  knows from a datasheet's memory map.

## D205 — an import whose base moved the processor's blocks keeps its key and is refused, naming the re-import

**Accepted.** Until 0.8.0 a raw import with a `baseAddress` moved the blocks its language's definition places along with
the image (B57). The fix changes what an import under an existing key produces, and the store still holds the programs
made the old way. `open_program` refuses one of those, and the refusal names the way out.

- **Told by the program, not by a version.** The server compares each block of the processor's definition with where
  the definition places it and reports the ones that sit exactly one image base away (`displaced_blocks` in the open
  reply). A candidate of 0.8.0 imported the old way as much as 0.7.x did, and an `.import` record's server version
  cannot tell them apart; the blocks can. An import at base 0, or under a language that places no blocks and names no
  entry points, has nothing displaced and opens as it always did.
- **Entry points too, under a language that places no blocks.** The old move took the processor's entry points along
  and left their labels, pinned outside any block of the processor's, where the definition has them. So under ARM and
  every other language whose definition names entry points, the old import's analysis started at the image's words one
  base away, and an import under the same key now starts elsewhere (B57): reusing the entry would answer with what the
  key no longer makes. The server reports each entry point of the definition that sits one base away while none sits
  where the definition has it (`displaced_entry_points`), which no import made since leaves, and `open_program` refuses
  such an entry the same way, naming the entry point and the way to start analysis at the image's words again.
- **A refusal, and the key stays.** Rejected: a new key for raw imports with a base. It would move every such import
  to a new `program_id`, markup and journal, the many under languages with no blocks of their own among them, to
  mark the few that are wrong. Rejected too: opening it with a notice. Every answer about the processor's own
  addresses would carry another block's names, which is the wrong result a caller cannot see, and a notice on one
  reply does not reach the calls after it.
- **The way out is the store's own.** The refusal names one displaced block, where it is and where the processor has
  it, how many more there are, and the entry's folder. Moved out of the store, the same placement imports afresh
  under the same key, as any wiped entry does, and `replay_markup` puts the journal's edits back (D86).
  `ImportPlanIntegrationTests` makes such a program by moving the base of an import after the fact, as the old
  server did, and holds the refusal and the re-import.
- **Every path that opens a store entry refuses,** a snapshot and a separate copy too: they read the same program.
  The program is closed before the refusal is thrown, so the project's lock does not outlast it.

## D206 — a search gives matches that follow one another as one run, counted on the server

**Accepted.** `find_bytes` resumes one address after each hit, so a pattern of one byte value matches a fill of that
value at every address: 32 bytes of `FF` are 29 matches of `FF FF FF FF`, and a 64 KiB erased region is 64 pages of a
thousand rows. Each row is a true match, and `alignment`, `start` and `end` were the only ways around them.

- **A request field, `runs`, on `FindBytes` and `FindValues`.** With it, matches whose starts follow one another, each
  one alignment after the last (one byte where the alignment is 0 or 1), are one match: its `address` is the first,
  `run_count` says how many and `run_last` where the last starts, and everything else on the row is the first's, a
  wildcard's bytes and a value among them. `limit` counts runs, so a run longer than the limit does not end a page.
- **On the server, because the page is cut there.** Rejected: folding the consecutive addresses of a page in the MCP
  server. `limit` would still count matches, so a long fill would still cost a call per thousand starts, and the host
  would add numbers to addresses, which the wire leaves to the server (B16).
- **Off by default.** A caller that walks matches one by one, as a relocation scan does, keeps a row per start, and the
  description now says that overlapping starts are each a match.
- **A run is compared over reads of memory, not searched start by start.** A fill is a start at every address, and a
  search call per start made a megabyte of fill a million calls. A run ends at `end`, at the first start that does
  not match, and where the bytes the search walks end: adjacent blocks are one stretch, as for a match.
- **`find_values` groups by position, not by value.** Its matches are values in a range, so a run there is a table:
  consecutive words that are each in the range. The row's `value` is the first's.
- **What holds it:** `Sh2ImageTests` on fills written in the test: 29 starts as one run and 31 rows without `runs`,
  the aligned run, a page of one run, a run across two blocks, one longer than a read, and a table of pointers.

## D207 — a value match names what refers to it, and the tool says what a value search cannot find

**Accepted.** `find_values` advertised literal pools and named "the function holding" each match, and for a pool word
named none: a function's body is its instructions, and a pool lies between or after them. The answer was one `xrefs`
call per match away. It also left unsaid that a value the code widens or computes is not in the bytes as the code
uses it.

- **The server fills the references of the item holding the match:** to the data item or undefined byte at the match,
  and to the match's own address when it lies inside a larger item. Each carries its type and the function whose body
  holds the referring address. Rejected: a join in the MCP server, a reference call per match and a hundred a page.
- **At most 32 per match, with the count beside them.** A word a thousand places read is rare and not what the search
  is for; `referrer_count` says when the list is short of them.
- **Not for a match inside an instruction.** A reference to an instruction is a jump or a call to it and says nothing
  of a value in its bytes; such a match is in a body, and `in_function` names it.
- **The MCP reply spells it as `find_strings` does:** `xref_from`, `xref_functions`, `xrefs_outside_functions`, and
  `xrefs_total` when the list is cut. On a match that can be a pool the two lists are present and empty when nothing
  refers to it, which is the state before analysis: on SuperH decoding alone makes no reference to a pool.
- **The words on what is not found.** A value is found as stored. The description and `using.md` say that one
  sign-extended from a shorter word is searched at that size and that a base plus a displacement is in no bytes, and
  an empty reply's `absence` repeats it and, for a single value, lists in `shorter_forms` each shorter word a load
  would widen to it, as `min` and `size` to search with.
- **What holds it:** `Sh2ImageTests` on a function whose pool lies between the two ranges of its body: the pool word
  names the function after analysis and nothing before, a value in an instruction names none, and `ffff8000` is
  found as `0x8000` at size 2 through the form the empty reply names.

## D208 — a fingerprint carries a hash of the instruction bytes beside the hash of the masked text

**Accepted.** `code_hash` masks every operand that prints as an address, so that code which moved hashes equal. That
makes it blind to the question asked next: are these the same bytes? Two callers of one function match in it wherever
they sit, and so do two functions that read different globals. A reader with the bytes in hand had to fetch the
listing and hash them itself, per function.

- **`instruction_bytes_hash` in `CodeFingerprint`, in `function_fingerprint` and in each `function_fingerprints` row.**
  It is `b1:` and the first 16 hex digits of the SHA-256 of the bytes of the body's instructions, one after another in
  address order. The instructions are the ones `code_hash` is of, so the two hashes are of one set, and the bytes of
  the body that are no instruction (a literal pool between two ranges) are in neither.
- **Named for what it hashes.** `bytes_hash` would read as the body's bytes, pool and padding included, and a function
  whose pool holds another address would then differ from its copy. The prefix names the recipe, as `v2:` does for
  the text, so a recorded value says which rule made it.
- **A column of the file, right after `code_hash`.** The file and the record are new since 0.7.x, so no released
  reader holds a column by its place. One that does shifts by a column after `code_hash`: this repository's batch test
  did until it read the columns by the header's names, and a reader of a 0.8.0 candidate's file would. A function with
  no instructions has neither hash.
- **Equal means the same instruction bytes and nothing more.** Code that moved hashes equal only where no instruction
  encodes a distance that changed or an absolute address. Unequal says the bytes differ somewhere, not where.
- **Rejected: a flag that turns masking off in `code_hash`.** One column would then mean two things, and a recorded
  value would not say which.
- **What holds it:** `Sh2ImageTests` on two callers of one function at different distances from it, equal in
  `code_hash` and unequal here, on two copies of the same bytes, equal in both, and on a body in two ranges, whose
  value is the SHA-256 of the instruction bytes alone; `DecodeContractTests` and `BatchListingRowsTests` compute the
  value by hand.

## D209 — `function_fingerprint` takes `asEntry`, and follows code no function holds without writing

**Accepted.** `function_fingerprint` refused an address no function holds. To compare code analysis left undefined
with a function elsewhere, a caller had to open the program writable and call `define_function`, which changes the
program for a question that only reads. `decompile` already takes `asEntry` for the same code.

- **`asEntry` fingerprints the body a function starting there would have** (B58), on a read-only program too. The
  reply has the fields of a function's fingerprint and no `name`, says `no_function`, and adds `decoded_instructions`
  and `decoding_stopped` in the rows `define_function` gives, since a body cut short reads like a whole one.
- **Where a function holds the address the option changes nothing:** the reply is that function's fingerprint. Without
  the option an address no function holds stays refused, so a caller who did not ask is not handed a body nothing in
  the program vouches for.
- **The same values as after `define_function`, with one stated exception.** Ghidra makes a thunk of code that only
  jumps away: the stub alone, and a second function where it lands. Its test reads the listing and writes, so it is
  not run here, and `asEntry` follows the jump. A stub's own fingerprint is one masked jump and matches every other
  stub, so the loss is small, and the description says it.
- **A body past 16384 instructions is refused**, not hashed in part: a hash of part of a body reads like any other and
  compares to nothing. `define_function` has no such limit.
- **Rejected: a new verb.** The question is the one `function_fingerprint` answers, and `decompile` set the name of
  the option.
- **What holds it:** `Sh2ImageTests` compares, for a call, a fall into the code that follows, a body in two ranges and
  a body cut by a word no instruction encodes, the read-only reply with the fingerprint of the function
  `define_function` makes from the same image, field by field, and checks that the program is unchanged; one test
  pins the stub case as stated above.

## D210 — `define_pointed_functions` reads a pointer table on the open program, and a function's line says when it is Thumb

**Accepted.** A pointer table was read only at an import, from a `pointers` row of the seed file (D85). The address of a
table the code installs at run time is learned from the open program, and seeds are part of the import's identity, so
stating the table meant another import with another `program_id`, markup and journal. The route on the open program was
`define_function`, one address a call, with the pointers read and their instruction-set bit handled by the caller.

- **`define_pointed_functions` takes `address` and `count`** and makes a function where each pointer leads, through the
  engine's pointer rule (B59): the rows are the import's, `null_pointer` and `no_bytes` among them, in table order.
  The reply lists at most 256 rows and says `pointers_total` when there are more; the three counts are of every slot.
- **Journaled as `define_function` lines,** one for each function made, not as a line of its own kind: a replay then needs
  neither the table nor a new kind, and a table whose bytes a later import places elsewhere still gets its functions.
  A function that already stood writes no line, as `define_function` on one writes none.
- **A line says when the function is Thumb.** A function's entry is the even address, so a line holding the entry alone
  made ARM code of a Thumb function on a rebuilt store. The line of a function whose code stands under the instruction
  set an address's low bit names carries `instruction_set_bit: true`, read from the code and not from how the address
  was spelled, and `replay_markup` gives the address with the bit. `define_function` takes an odd address the same way,
  which is what a replay calls. A line without the field reads as before.
- **`other_instruction_set` refuses an odd address over code of the other set.** Code is not decoded twice, so the
  function would be ARM where the caller asked for Thumb. A pointer naming such code goes by the import's rule instead:
  the function is made of the code that stands, and its line does not say Thumb.
- **Not built: following a register that holds a table's address.** Which register and which write is a rule for each
  processor. `open_program`'s `seedFile` description and the guide now say no table is read unless stated.
- **Rejected: a loop over `define_function` in the MCP server.** It would read pointers by a second rule beside the
  engine's, for the pointer size, the byte order, the unused slot and the low bit.
- **What holds it:** `PointedFunctionsIntegrationTests`, on an SH-2 image with a table of three handlers and three
  unused slots and on an ARM image with a Thumb pointer: the functions equal an import's that states the table, a wiped
  store gets them back by replay, Thumb comes back Thumb, and a read-only program refuses the call.

## D211 — `define_struct` makes a type, and a replay states its journal line again where the journal wrote it

**Accepted.** `set_type` takes a type by name and the engine's type parser refuses a struct written out in its place, so
a type the program lacked could be made only by a script, which the journal records and never runs again: on a rebuilt
store every `set_type` line naming such a type failed as `unresolved_type`.

- **Two ways to state it, one tool.** `name` with `fields`, each an offset, a type and a name, for a layout read off the
  code, where offsets are what is known; or `cSource` through Ghidra's C parser, for a layout that exists as C, with the
  program's own alignment and every type the source declares. Stating both is an error.
- **A name that stands is compared, not overwritten.** The same layout is `unchanged` and writes no line. Another layout
  is refused as `differs`, with the standing layout in `stood`, unless `replace` is true: data may already be of the
  type, and a replace changes what that data reads as. A call makes every type it names or none.
- **A line of its own kind, `define_struct`,** holding the definition as stated and `types`, the paths it made. It is an
  edit in every count, and `old` holds the layout a replace took. `replay_markup` states the type lines among the
  `set_type` lines, after `define_function` and before the other edits: a `set_type` line is then checked against a
  program that has its type.
- **The journal's order, and no other.** Each `define_struct` line was taken live in the journal's order, so that order
  makes every type again as it was made, and a replay never moves one. A `set_type` line keeps its place among them, so
  a later replace lays its data out again as it did live, data that cannot grow keeping its length, and no line of a
  place folds into a later one (D214); a `set_type` over the bytes such data could not take is refused while it
  stands so (D215). A `set_type` line moves only where
  it comes before every line that states its type, as after a type a script made, to just after the first that does.
  Nothing else moves. Each order computed from what lines name met a journal it could not replay: a replace that names
  its type's holder, through a pointer or in a comment, put the holder first, before anything made the type it holds.
  A dry run writes no type, so a line that names one a type line of the same replay makes is counted as `applied`
  unchecked, and the note says how many were.
- **A type's last line decides it.** A line whose every type a later line states is superseded, and counted there and
  nowhere else, but stays in its place: it makes a type the program lacks as it made it live, for the lines up to the
  last to name, and leaves one that stands as it stands. A line of C source with one type stated later stays for its
  others, and is laid out around the layout that stands for that type (B60), so that a program holding what the two
  lines made together reads as `existing` and a second replay writes nothing.
- **The replay rule is the edits' rule.** Each standing as stated is `existing`; a type that is absent, or stands as an
  earlier line of the journal stated it, is `applied`; a layout no line stated is a `conflict` that `onConflict`
  settles, and the layout a kept journal displaces goes to a line with the `replay` actor.
- **A tag with no body names the program's type.** In `cSource`, `struct A`, `union A` or `enum A` with no member or
  constant names the program's type of that name and kind as it stands. The parser makes an empty type of its own for
  it, which compared with the program's was refused as `differs`, and on a replace emptied it. A placeholder is told by
  what the parser made, an empty struct, union or enum, which C cannot declare, and not by the text, where a tag and a
  brace in a comment read as a definition. A tag over a program type of another kind is `unknown_type`. A tag the
  program lacks, held by value, is `unsized_type`: a struct or union has no members to lay out, and an enum's size is
  its definition's, where the parser's empty enum took a default and a definition after it was refused as `differs`.
  Held only through a pointer, or named by a typedef as a struct or union, such a tag is made as an empty type of that
  name, C's incomplete type; a typedef of it as an enum, or of an array of it, is `unsized_type` as a field holding it
  is, where the empty type made a typedef of a default size and an array of no length.
- **A replace that changes a holder is refused as `holder_not_stated` unless it states the holder too.** Ghidra lays
  out again by itself each struct or union that holds a replaced type by value: an unpacked one grows the field or
  cuts it at the next one, and grows past a size its line states when the type is its last field; a packed one moves
  what follows. No line states that layout, so a rebuilt store refused the holder, as `fields_overlap` or `past_size`,
  and the `set_type` of it after as `unresolved_type`. Which holders a replace reaches is told by what their layout is
  made of: every holder's is made of the type's length, a packed one's of its alignment too, an unpacked one's
  alignment being its own, and a pointer's of neither, through typedefs and arrays alike. A replace that changes either
  for a holder the same `cSource` does not state is refused, naming each such holder and field, and the holders of
  those in turn; the way round is the type and its holders in one `cSource`, whose line makes them all on a replay,
  and a holder stated there is judged by the same rule. A replace that keeps the type's length and alignment, or of a
  type nothing holds by value, goes on.
  - Rejected: computing whether each holder has room, by Ghidra's own resize run on copies of the holders. Each round
    of it met a layout it read wrong: a zero-length member, whose type has a length its field has not, refused every
    replace under it with no way round, and a last field grown past a stated size passed. A rule on what a layout is
    made of holds by construction, and asks no layout of Ghidra's to be read right.
  - Rejected: writing the replace and reporting the changed holder, since the journal would keep a layout no replay
    can make.
- **Rejected: recording the struct as a script.** Scripts are not replayed. **Rejected: a `set_type` that takes the
  struct inline.** The type would be made again at each address, and a second table of the same records would get a
  second type.
- **Not built: unions and enums by fields, and editing one field of a standing struct.** C source makes the first two,
  and a replace states the whole struct.
- **What holds it:** `StructDefinitionIntegrationTests`, on an SH-2 image with a reader of one word of a table of
  six-byte records: the decompiler reads `[1].b` once the table is typed, a wiped store gets the type and the
  `set_type` back, a layout the journal never held is a conflict, an enum tag and a commented tag leave the program's
  types as they stand, an enum tag the program lacks is refused and so is a typedef of it or of an array of a missing
  struct, a replace that changes a held type's length is refused for six holders, unpacked with the next field in the
  way, unpacked with a stated size, packed with a zero-length member, packed, through an array and through a typedef,
  while the way round replays each whole, a replace no holder's layout reads goes on, a flexible array of the type
  among them, and a bitfield is a holder. Eight sequences taken live replay whole on a rebuilt store, dry and wet, and
  then write nothing: a holder made before a replace of its type, a replace naming its holder through a pointer and in
  a comment, data typed before a replace grows its type and after one shrinks it, a `set_type` line before any line
  stating its type, a place typed before others and again after a replace, each of its lines a step, and a
  type line naming an earlier type through a pointer, before a replace of that type. A journal that types a place on
  both sides of a replace growing the data before it, as a server before D215 wrote one, replays the place's line
  before the replace and keeps that data, the later line `existing` or `failed` as `engine_refused` (D214), and a
  `set_type` whose clear would let data held short reach its place is refused with nothing changed, read before or not,
  its preview too (D215).
  `MarkupFoldTests` holds the fold.

## D212 — an import and a decode take context register values, which D128 had rejected

**Accepted (reverses D128's rejection of the register-context seed; the rest of D128 stands).** D128 measured one case
where context decided, ARM's Thumb, found the language variant and a pointer's low bit enough, and concluded "Elsewhere
the language variant is the lever". PowerPC VLE is the counterexample. In Ghidra 12.2 `vle` is a bit of the context
register, both VLE languages share a processor specification that sets no context, and so no variant starts with it
set: eight bytes of VLE code imported raw under `PowerPC:BE:64:VLE-32addr` gave one instruction, a plain branch, and
`decode` under either VLE language read the same. With the bit set by a script before disassembly the listing read
the three VLE instructions. No typed verb could say so.

- **`context` on `open_program`,** a list of `{register, value, start, end}`: a field of the language's context
  register, its value, and a range with `end` included, or neither bound for everywhere the program has memory. It is
  set after the memory plan and before the entry, the seeds and analysis decode anything, which D128 measured as the one
  moment: Ghidra refuses a context change where an instruction stands.
- **It is part of the import's identity,** as the memory plan is: the tag hashes its canonical text, registers in
  order and addresses in one spelling, and that text is absent when none is stated, so an import made before the option
  keeps its tag, its folder and its id. The store's record and the journal's `placement` keep it, `open_program`,
  `list_programs` and `list_store` give it back, and a wiped store is imported again under it.
- **Refused, not guessed.** A register that is no field of the context register, a name in another case, a value past
  the field's width, a range holding none of the program's memory and two entries for one register that overlap each
  refuse the import, and an unknown name lists the fields the language has. An entry for a range stands over one for
  everywhere, in any order of stating. One spelling for a field keeps one placement from being two imports.
- **A value is read wider than the wire takes it,** as a signed 128-bit number, and refused below zero or past 64 bits by
  its entry, before a server starts. Read as a signed 64-bit value, one past 2^63-1 failed in the deserializer, naming a
  type and a JSON path and no entry, though the wire carries values up to 2^64-1. The deserializer still reads digits
  only: `1e3`, `1.0` and 2^127 or more, past a signed 128-bit value, fail there as before, naming the JSON path, and
  the value's description says to write digits. Not built: reading those, as no measured call wrote one and they fail loud.
- **`context` on `decode`** reads the bytes under the stated values for that call, over what the program records or,
  under a `languageId`, over what that language starts with, and writes nothing. It is how a bit is checked against the
  bytes before an import is made with it, and what `decoded_by_variants` cannot say: a set that a context bit names
  decodes under no variant.
- **Not in the seed file.** A seed file is a list of addresses that grows after the first look; context decides how
  every one of them decodes, and belongs with the language and the base.
- **Not built: values for registers outside the context,** such as a global pointer assumed at a function's entry.
  They change what analysis propagates and not how bytes decode, can be set after import, and nothing measured asks
  for them here.
- **Rejected: more language variants.** The languages are Ghidra's, and a variant per context bit is not ours to add.
- **What holds it:** `ContextRegisterIntegrationTests`, on an image written by hand: the import without the bit reads
  one branch and with it three VLE instructions, as another import beside the first; a range holds where stated alone;
  each refusal leaves nothing in the store; an ELF takes the bit as a raw image does; a wiped store comes back under the
  journal's context. `ImportTagTests` holds a tag written before the field.

## D213 — a later `define_struct` completes C's incomplete type that one made, without replace

**Accepted (builds on D211, which made the empty type and treated it as any type that stands).** D211 makes an
empty type for a tag the program lacks where C would leave it incomplete: named through a pointer, or as the struct or
union a typedef names. C completes such a type where it is defined. Here its definition after was a change of layout
like any other, refused as `differs` unless `replace` was true, so stating a linked structure in two calls took a
replace of a type nothing had laid out, and a `replace: true` written for that would also pass a real change.

- **Completed, not replaced.** An empty struct, union or enum this tool made for such a tag, and a definition of the
  same tag and kind, is `completed`, with no `replace` asked. Such a type is told by its description, set when it is
  made, which says what it is to a reader of the program in Ghidra too, and cleared when it is completed. Emptiness
  alone does not tell it: an empty type an import, a script or another tool made is the program's own, and filling it
  in still takes `replace`, as does any type with fields or constants.
- **A completion is a change of length, and D211's holder rule holds it.** Ghidra lets a struct or union hold the
  empty type by value, as a field of no length, by fields, through a struct tag of the standing type or through a
  typedef, and lays that holder out again when the type gets a length. A completion whose holders the same `cSource`
  does not state is refused as `holder_not_stated`, naming each holder and field; one reached only through pointers
  completes.
- **Data of the type is refused as `differs`, naming the data, unless `replace` is true.** `set_type` places the empty
  type on data, through a typedef or an array too, one byte long or one byte an element, and completing the type lays
  that data out again, which is what `replace` asks for. With it the type is completed and the data follows, as on
  any replace. The data is looked for only where a definition would complete a type, and the reason names the first
  eight and says when there are more.
  - Rejected: `holder_not_stated` for data of the type. Its way round is to state the holder in the same `cSource`,
    and data cannot be stated there.
- **A `differs` names what differs, for each type that does.** The reason named the two sizes alone: it said nothing
  where the sizes were equal, as of two enums whose constants differ, and nothing of why an empty type made otherwise
  differs from its definition. It now names the kind, the sizes, the packing or alignment, and the first field or
  constant that is not the same, or the type a typedef names; `stood` still gives the whole layout that stands.
- **On a replay the completing line is a `define_struct` line like any other** and keeps its place in the journal
  (D211): the line before it that names the tag makes the empty type again on a rebuilt store, and the completing
  line completes it there. One that was taken over data, with `replace`, finds the empty type standing as an earlier
  line stated it, and is applied with `replace` as a replace is.
- **What holds it:** `StructDefinitionIntegrationTests`. A tag named through a pointer is completed as a struct and as
  an enum, and one a typedef named by fields, the description cleared and a later layout `differs` again. A struct
  holding the empty type by value is `holder_not_stated`, naming the field, a completion to one byte too, the length
  Ghidra gives an empty type, and stated with it the completion goes on.
  Data of a typedef of it is `differs`, naming the data, and with `replace` the type is completed and the data follows.
  An empty type a script made still takes `replace`, and `differs` names a field, an enum's constant and the sizes. A
  journal that makes a type empty and completes it, and one that types data with it and then completes it with
  `replace`, each replay whole on a rebuilt store, dry and wet, and then write nothing.

## D214 — in a journal with a type line, each `define_struct` and `set_type` line is a step of its own

**Accepted (amends D211's fold, which kept a place's last line alone, and extends D186).** The fold kept one line per
place, the last, which is right while a place's earlier line commutes with every line between it and the later one. A
type line that changes a length does not: how far data of that type grows on a replace depends on what stands after it
then, and what a `set_type` clears depends on every type line before it. A place typed before a replace that grows the
data before it, and typed again after, replayed only after the replace: the replace grew that data over the empty place,
the later `set_type` cleared it, and the report said `applied` with nothing `failed`.

- **Each line a step.** In a journal holding a `define_struct` line that states a type, the `define_struct` and
  `set_type` lines replay as a journal of their own, line by line in the journal's order, where the `set_type` pass
  stood: after `define_function`, before names, comments and bookmarks. No `set_type` line is folded into a later one
  at its place: each was taken live on what the lines before it left, and in that order it meets that again. D211's
  one move stays: a `set_type` line naming a type that no line before it states, and a later line does, waits for the
  first such line.
- **A `set_type` line says what its clear took.** Its `old` names at most eight units the clear took in all, the data
  that stood at the place among them and the others with their addresses, then a count of the rest; the line now holds
  `length` too, the bytes of the data it laid, as a `clear_data` line does. A step's clear takes each place its
  `old` names with an address and each place of the journal's `set_type` lines inside those bytes. A line without
  `length`, as 0.7.0 and the 0.8.0 release candidates wrote one, is in a form this version does not write: a replay
  names it by a row and applies none (D219).
- **A line that laid its place's own type again took nothing.** A line whose `old` names only the type it lays, at its
  own place, is a repeat. It changed nothing a replay writes, so it is counted `existing` and never written.
- **The store is judged before any write, against the journal's prefixes.** A replay finds the longest run of steps
  from the journal's start whose outcome the store holds: each type the run states standing as its last statement in
  the run states it, laid out around those a later line of the run states, and each place the run typed or cleared
  holding what the run left there, nothing where a later step's clear took it. The whole journal held is every line
  `existing` and nothing written. Otherwise the steps of the held run are `existing` and the rest replay in order, type
  lines with `replace` and each `set_type` through the engine, a value no line of the journal explains being a
  `conflict`, at a place or in the bytes a type takes. All of that is decided before the first write, so a dry run
  decides the same. A place is compared by the name of its data's type, not by the data's length, read as the engine
  reads it: the type of the data that starts there, `undefined4` among them, and nothing where bytes are bare or the
  place lies inside data, which is what a clear leaves. `undefined4` gives a size and claims nothing about the bytes,
  so one no line laid is no `conflict`. Code a clear took where it starts at the line's place is the journal's own
  past (D187): analysis decodes it again at every import, so the place reads as code, the step replays, and its clear
  takes the code with no `conflict`.
- **A journal with no type line folds as before,** one line per place, the place's last: any journal with no
  `define_struct` line is one. There D186 supersedes a `set_type` line whose place a later `set_type` line's `old`
  names, and this extends it to the later line's `length`: a place of the journal's `set_type` lines inside the bytes
  that line laid is superseded too, past the places its `old` names. Kept, it stayed the journal's word on a place that
  held nothing once the later line laid its data, and came back on a rebuilt store once a still later line laid a type
  that does not reach it.
- Rejected: the one-line fold, which met the sequence above.
- Rejected: a place's lines folded between two type lines, the later judged past by its type's name. That fold kept a
  place's last line before each type line, and judged a later line `existing` where the place held the type it names.
  On the way out D215's refusal names, `Rec` typed again to take its twelve bytes after a replace grew it over an
  `int` (`R8 I8 T0 R12 T0` in D216's letters), it put the place's earlier line before the replace, where the `int`
  held `Rec` at eight, and judged the later line `existing` by name: the replay left `Rec` of 8 and the `int`, where
  live left `Rec` of 12, and reported nothing. Each fix of that model of what a type line does to data moved the
  failure to a neighboring sequence, which is why a sweep judges the replay now (D216).
- Rejected: a place's lines collapsed where no type line stands between them. A `set_type`'s clear is part of what it
  did: in `R4 I4 A0 T0` the array's clear took the `int` at 0x20a4, which `Rec` at the same place does not reach, so
  with the array's line folded into `Rec`'s the replay never cleared the `int`. Put back into this design as a control,
  the collapse broke four sequences of the sweep on P2, and passed their controls `R8 I4 A0 T0` and `R4 I8 A0 T0`.
- **What the sweep showed.** This design held the six properties D216 then had on each of the 3,916 sequences of its
  fixed seed and the 103 sequences taken beside them through a refused call, the named rows and the regression list
  among them. Journals with no type line are among them: sequences of `set_type` and clear letters alone. The sweep
  before this fix broke a property on 477 of its 4,019 rows: a step leaving `undefined4` or a clear compared by
  another reading than the place's, and `undefined4` a line laid read as a `conflict` where no line is a step, each
  fixed above; the rest were on lines of older releases, which the 0.8.0 cut names and never applies (D219).
- **What holds it:** `MarkupFoldTests`, for the steps, the places each step's clear took and its repeats, and the
  places a later line took in a journal with no type line; `StructDefinitionIntegrationTests`, for sequences taken live
  and replayed on a rebuilt store, dry and wet, and a step leaving `undefined4` or a clear, held on the program that
  carries it; `ReplayIntegrationTests`, for a place a later type took in a journal with no type line, through the
  tools past the eight names an `old` gives, `undefined4` a line laid, and code a clear took where lines are steps;
  `ReplaySweepIntegrationTests`, the release check (D216).

## D215 — `set_type` is refused where its clear would let data held short grow into the place

**Accepted.** Ghidra lays data out over its type's length cut at the next defined unit, so data whose type a replace
grew while the bytes after it were taken keeps its old length (D211). `ApplyDataType` clears the place and then
calls `createData` in one change that is never aborted (`mutate`, `server/CLAUDE.md`). Clearing the unit that held such
data short let it take its new length: with no read before, `createData` met it and threw after the clear, leaving the
place's old data gone and the held data grown over it, with no journal line; after a read, the length the read had
cached let the call through and the data stayed short. One call had two outcomes, and one was a refusal that changed
the program.

- **Decided before anything changes.** Besides what it refused before, `ApplyDataType`, and `PreviewDataType` alike,
  refuses when the defined data just before what the clear takes is held short of its type's length and at that length
  would reach the place. The reason names that data: its address, its type, the bytes it holds of its full length, what
  cuts it short, and the ways out, its type applied again first to give it its full length, or a type that does not
  reach the place. The type already at the place is refused too: the clear happens all the same.
- **Only the data just before.** Data is held short only by a unit that starts right after it, and of the units the
  clear takes only the first can be that.
- **No refusal code.** `set_type` refuses with words, as it did, and none of its refusals carries a code.
- Rejected: undoing the clear after `createData` throws. Aborting the nested change aborts the program's outer one, and
  the next save rolls back to the last (`mutate`), so the guarantee comes only from deciding before the clear.
- **What holds it:** `StructDefinitionIntegrationTests`. After a replace grows `Rec` with an `int` after it, a
  `set_type` of the `int`'s place as `short`, and as `int` again, is refused with no read before and with one, the
  program and the journal unchanged and the preview refusing alike; `Rec` applied again then takes its 12 bytes.

## D216 — a sweep of call sequences judges the replay of `define_struct` and `set_type` lines, and of bookmarks and comments

**Accepted.** Three rounds of review each fixed the sequence of `define_struct` and `set_type` calls its recheck had
found, and each next recheck found a neighbor (D214). The fold and the replay model what a type line does to data,
and a sequence found by hand tests one point of that model. A sweep tests it over a population: every sequence up to
a length over a small alphabet of calls, taken live, its journal replayed on a store rebuilt from the same binary.
It takes bookmark and comment calls too, and calls that spell an address otherwise than its letters do, since a later
check found one address in two spellings read as two places (D218). Since 0.8.0's cut (D219) it takes this
version's lines alone: a line in another form is named and never applied, and plain tests hold that.

- **A release check.** `ReplaySweepIntegrationTests` carries `[Trait("Tier", "Release")]`, and both its tests, the
  named rows and the whole sweep, skip unless `GHIDRASHARP_REPLAY_SWEEP` is on, so a piece's landing run takes neither.
  It gates a release candidate only, run unattended before one with the integration tests' prerequisites and
  `GHIDRASHARP_REPLAY_SWEEP=1 dotnet test --project tests/GhidraSharp.Tests --no-build --filter-trait "Tier=Release"`.
  The landing run holds each property on this version's lines by a plain test (What holds it, below).
- **Eight properties.** Each sequence is taken live through the tools on a bench of its own; its journal is replayed dry
  and wet on the live program, which carries it, then dry, wet and wet again on a rebuilt store. Bookmarks are read at
  0x20a0, 0x20c0 and each address a bookmark line names, comments over the program. P0: a refused live call changes
  neither the program nor the journal; for each refused call the sequence through it and the one before it are taken,
  and the two must leave the same program, its bookmarks and comments among it. P1: dry and wet on the rebuilt store
  complete with no `failed`, `conflict`, `unmapped`, `refused` or `other_form` row. P2: wet leaves each struct, union,
  enum and typedef with the length and members live left, and each place of the alphabet with the data type and length
  live left. P3: dry counts what wet counts, bucket by bucket and kind by kind. P4: a second wet replay applies,
  conflicts and fails nothing, and changes no place, type, bookmark or comment. P5: dry and wet on the live program
  complete, apply, fail and conflict nothing, and leave each place, type, bookmark and comment as live left them. P6:
  wet on the rebuilt store leaves each bookmark live holds, by address, type, category and note, and each comment, by
  address, slot and text, each matched by one of its own, one to one, and nothing live does not hold. P7: lines at one
  address the program resolves alike are one place, and the same offset in two spaces stays two; P1 to P6 hold on every
  sequence whose calls spell an address otherwise than the letters do, and live's bookmarks and comments are read at the
  address the program resolves. The judge keys each address by `AddressForm.Normalize` of the engine's own print of it,
  from `describe_address`.
- **The alphabet,** on `StructBench`, the bench of `StructDefinitionIntegrationTests`. The core letters: `R8`, `R12`
  and `R4` state `Rec` by fields at 8, 12 and 4 bytes, made where no call before made it and replaced otherwise; `T0`
  and `TC` type 0x20a0 and 0x20ac as `Rec`; `I4` and `I8` type 0x20a4 and 0x20a8 as `int`, and `S8` 0x20a8 as
  `short`; `RD` reads every place, which caches lengths a later call meets. The letters that reach `Rec` through
  another type: `A0` types 0x20a0 as `Rec[2]`; `TD` states a typedef of it in C, which `Y0` lays at 0x20a0; `H` states
  a struct holding it by value, which `O0` lays at 0x20a0; `PS` states a struct of a pointer to it, which `PB` lays at
  0x20b0; `IB` types 0x20b4 as `int`; `Q4` and `Q8` state a second struct at 4 and 8 bytes, which `W` lays at 0x20a4.
  The letters that take a type off: `C0` and `C8` clear with `clear_data` the item at or around 0x20a0, which may be
  `Rec`, and 0x20a8; `UB` types 0x20b4 as `undefined4`, and `X8` 0x20a8 as `undefined`, a clear; `N0` lays the
  built-in array `int[2]` at 0x20a0, over the places typed before it. These are the data letters. The bookmark and
  comment letters act at 0x20a0, where data letters do, so that a type or a clear meets them. A bookmark letter is `B`,
  then the category of its Note where it names one, then its words where it has any: `Bxa`, `Byb`, `Bc`, `Bxd` over
  `Bxa`'s note, `Be` over `Bc`'s in the empty category, `B` with neither, and `Bya`, `Bxa`'s words in a second
  category. A comment letter is its slot, `E` for `Eol`, `P` for `Pre` and `L` for `Plate`, then its words: `Ea`,
  `Pb`, `Lc`, `Ed` over `Ea`, `E` clearing `Eol`, and `Pa`, `Ea`'s words in a second slot. `Bxf` and `Ef` bookmark
  and comment 0x20c0, where no data letter acts. The spelling letters spell an address otherwise, each the letter it
  follows: `rEa`, `rPb`, `rBxa` and `rBc` at `ram:20a0`, `rI4` at `ram:20a4`, and `zEa` and `zBxa` at `0x000020A0`.
  For the named rows only: `XB` types 0x20b4 as `undefined`; `Kx` and `Ky` bookmark 0x20b0 in `x` and `y`; and `Ha`
  and `Hb` comment 0x20e0 in `Eol`, at `0x20e0` and at `ram:000020e0`, the case of A2's third check.
- **Tiers,** each sequence counted in the first that takes it. Named: the rows the release check's first test takes,
  the ten sequences of `StructDefinitionIntegrationTests`' replay theory, with shapes no letter writes, and fifteen of
  letters, each a case an earlier round found. Enumerated: every sequence of the core letters up to 3 calls and of the
  data letters up to 2, every sequence of up to 2 calls that takes a bookmark, comment or spelling letter, and every
  sequence of the bookmark letters at 0x20a0, and of the comment letters there, up to 3, but for a read right after a
  read or last. Held: every sequence of the core letters up to 5 calls that a layout model of the calls says holds data
  short of its type's length. Held-reaching: a sample of 300 such sequences of the data letters up to 5 calls that take
  a letter outside the core. Retyped: every sequence of the data letters up to 4 calls that types a place twice around a
  replace. Regression: each sequence an earlier sweep found breaking a property, from `ReplaySweepRegressions.txt`.
  Random: 300 sequences of 6 to 8 calls over the data letters, and 150 over all letters, the spelling letters among
  them, that take a bookmark or comment letter. So the held tier takes the core letters alone, the held-reaching,
  retyped and first random ones the data letters, and the clear and bookmark and comment letters reach held-short
  sequences through the samples only. The model only picks sequences: where it reads one otherwise than live took it,
  its data or its bookmarks and comments, the sweep fails too, as the held tiers may have left such sequences out.
- **The sweep's size.** A sequence takes a bench of its own, opened and rebuilt. At the fixed seed the tiers take 5,317
  sequences: named 25, enumerated 3,407, held 595, held-reaching 300, retyped 249, regression 401, random 190, and
  random with bookmarks or comments 150; the sequences taken beside a refused call come on top. The last whole runs took
  a tier of older releases' lines the cut removed, 9,621 sequences in all: 10 hours 52 minutes at e174d19 and 3
  benches, 4.0 seconds a row, and 16 hours at 06cde5a on a machine other work loaded, 5.9 seconds a row.
- **The seed is fixed for done.** The held-reaching sample and the random tiers are drawn from a seed the log's first
  line names. A change to the replay is done when the sweep at seed 288317948 breaks no property; a fresh seed
  explores, and a sequence it finds breaking one goes to the regression list before it is fixed, so that every later
  sweep takes it.
- **How to run it:** the integration tests' prerequisites, `GHIDRASHARP_REPLAY_SWEEP=1`, and
  `--filter-trait "Tier=Release"` for both tests, `--filter-method "*A_named_sequence*"` for the named rows alone, or
  `--filter-method "*Every_sequence_up_to_a_length*"` for the whole sweep; `GHIDRASHARP_REPLAY_SWEEP_SEED` sets the
  seed. `GHIDRASHARP_REPLAY_SWEEP_PARALLEL` sets the benches at once, 6 unless set and 1 to 8;
  `GHIDRASHARP_REPLAY_SWEEP_TSV` names the TSV of failing sequences, a file in the temp folder unless set, with `.log`
  beside it and `.model.tsv` the sequences the model misreads; `GHIDRASHARP_REPLAY_SWEEP_LIST` takes a file of
  sequences in place of the tiers, each spelled as the TSV spells it. The tiers' bounds are
  `GHIDRASHARP_REPLAY_SWEEP_LENGTH`, `_HELD`, `_HELD_SAMPLE`, `_RETYPED`, `_ANNOTATED`, `_SAMPLE` and
  `_ANNOTATED_SAMPLE`.
- **A stopped sweep can be finished from its log.** The log's first line names the seed and the commit, and whether
  a tracked file differs from it; then comes a `scheduled` line for each sequence of the tiers, a `row` line for each
  as it ends, with its whole verdict, P0 by its partner and the model's reading among it, or the partner its P0 awaits,
  and a `P0` line with the verdict once that partner ends. The sequences taken beside a refused call are scheduled as
  they are found and run before the tiers' rest. The sequences scheduled with no `row` line, and those whose P0 awaits,
  make the list `GHIDRASHARP_REPLAY_SWEEP_LIST` takes, at the same commit and seed, to finish the sweep.
- Rejected: more sequences found by hand, one a round. Each round's fix held for its sequence and broke a neighbor.
- Rejected: the layout model as the oracle. It would judge the replay by the same kind of model that failed, so the
  sweep judges by what live left and uses the model only to choose sequences.
- Rejected: the sweep or its named rows in every landing run. A generator and its tiers take hours and judge a
  population; a piece's landing run takes the plain tests below, one a property, and the sweep gates a release
  candidate.
- Rejected: removing the sweep from the repository. It is the only check of P0 to P7 on this version's lines over a
  population; the plain tests hold each property at the sequences they name, and fixes judged at named sequences
  alone broke a neighbor in each of three rounds (D214).
- **What holds it:** `ReplaySweepIntegrationTests`, the release check, with `StructBench`, `LayoutModel` and
  `ReplaySweepRegressions.txt`. In the landing run: P0 by `StructDefinitionIntegrationTests`' refused `set_type` and
  definition that cannot be made, each leaving the program and the journal as they stood; P1 to P4 by its replay
  theory and `ReplayIntegrationTests`' rebuilt project, clears and types; P5 by `ReplayIntegrationTests`' replays on
  the program that carries the journal; P6 and P7 by `AddressSpaceEdgeTests` and `ReplaySpellingIntegrationTests`.
  The release check alone holds five named rows that ran in every landing run before the cut: `R4 I4 A0 T0`, D214's
  control against the collapse it rejected; `R4 A0 I8 R8 A0` and `R8 TD I8 Y0 R12 Y0`, `Rec` held short through an
  array and a typedef of it; `R8 R4 T0 I4 R12`, `Rec` held short at four and grown; and `T0 R8 T0 I8 R12 S8`, a
  refused call first and last. No plain test types an array or a typedef of `Rec`.

## D217 — a 0.7.0 line's `old` is a read, and `markup_history` gives its row as a later one's

**Proposed (amends, at line 932, "`old: null` means not captured").** 0.7.0's `old` is a read. On a store 0.7.0 marked
up with bookmark and comment calls, 22 lines, a comment line's `old` is the words of the slot the call named, null on
five where it was empty, and a bookmark line's the note of the bookmark of its type and category, null on six where
none stood or one stood with no note. `markup_history` said `old_captured: false` on those 11 lines, which none of them
bears out. 0.7.0's `rename` and `set_type` read the name and the data they replaced before writing, as its source shows.

- **`old_captured` is gone.** A 0.7.0 row in `markup_history` reads as a later one does, with `v: 1`; the tool's
  description and `prior_markup`'s note say what a format 1 bookmark or comment row does not name.
- **What this entry decided of the replay is gone at 0.8.0's cut (D219).** It placed a 0.7.0 bookmark or comment
  line in a category or slot the line never named. A replay now names each 0.7.0 line by a row and applies none.
- **What holds it:** `MarkupJournalTests` and `MarkupSummaryTests`, for a 0.7.0 row with no `old_captured`.

## D218 — an address is the program's own print of it

**Proposed (amends an address kept in the caller's spelling, as `MarkupJournal` had it).** D216's sweep, widened
with addresses spelled with their space's name (`ram:20a0`) and with `0x`, uppercase digits and leading zeros, broke a
property on 803 of its 9,743 rows at e174d19, at its fixed seed and 3 benches, in 10 hours 52 minutes. Of the 803, 568
came of a line keeping its caller's spelling, so `0x20e0` and `ram:000020e0` were two places: a later line in one
spelling never replaced an earlier one in the other (`B rBc`), one mark called twice was planned twice dry and found
done wet (`I4 rI4`), and a type's range missed one at another spelling (`rI4 N0`). The rest came of correction lines,
which 0.8.0's cut names and never applies (D219).

- **An address is the program's own print of it.** `replay_markup` asks the program for its print of each distinct
  address once, between reading the journal and folding it, and folds each line at `AddressForm`'s form of that print.
  An address the program refuses, and a format 1 line's symbol name, keep their text. `comment`, `bookmark`,
  `set_type` and `rename` journal that print, so a line of this version holds one spelling. The proto and the wire
  revision are unchanged.
- Rejected: meeting spellings by their text, dropping a space's name. On a program with several spaces, or with an
  overlay, the same offset in two spaces is two places, and only the program says which space a bare offset reads in.
- **What the run showed.** The 803 rows that broke a property at e174d19, run alone at the fixed seed and 3 benches,
  579 at 4b66aef and the 224 left at 6469449, whose code differs only in its comments and tool descriptions, broke none.
  The whole sweep at 06cde5a, its 9,621 sequences and the 122 taken beside a refused call, at the fixed seed and 3
  benches, broke none: 9,741 rows ran in 16 hours on a machine other work loaded, two of them ending in an error of a
  bench and judging nothing, and two never ended once no Java process was left on the machine. Those four, run as a list
  at 06cde5a, broke none. None of its 958 P0 checks failed.
- **What holds it:** `ReplaySpellingIntegrationTests`, for one address in two spellings, comments and a type, on the
  program that carries the journal and on a rebuilt one; `AddressSpaceEdgeTests`, for one address in two spellings on a
  program that prints every address with its space, and the same offset in another space; `ReplaySweepIntegrationTests`,
  for the named rows and the sweep (D216).

## D219 — a replay applies only lines in this version's own form, and names every other line

**Proposed (the owner's cut of 2026-12-10; changes D109 whole, and D84's and D86's rules for a format 1 comment;
amends D214, D216, D217 and D218 in place).** Four pieces of A2 taught the replay to place lines it could
only guess at: 0.7.0's bookmarks and comments, which name no category or slot, and the release candidates' `set_type`
lines, which give no length. Each fix met a neighbor, and a correction line, which no tool writes, had to be read to
settle what a guess could not. 0.7.0 had no `replay_markup`, so a release that names those lines takes nothing a 0.7.0
user had; the markup lives in the program, and `transfer_markup` moves it between programs.

- **A line in this version's own form replays; any other is named and never applied.** `replay_markup` folds only a
  line of `v: 2` whose kind a tool of this version writes and, on an edit a call made, every field this version writes
  on each edit of its kind: `slot` on a comment, `type` and `category` on a bookmark, `length` on a `set_type`. Each
  other line is a row of outcome `other_form` with its kind, its address, its `line`, which is its offset in
  `markup_history` read unfiltered, and a reason: `format_1` for a line with no `v`, `other_format` for another `v`,
  `other_kind` for a kind no tool of this version writes, a correction among them, and `missing_field`, its detail
  naming the field. The report counts them by kind under `other_form`, a dry run as a wet one, and nothing is written
  for them. `prior_markup`'s note counts the edits among them, and its `before_last_import` leaves them out, as a
  replay never applies them.
- **What changes against D109:** a correction line settles nothing. It is a line of a kind no tool writes, so a replay
  names it by an `other_form` row with reason `other_kind`, with or without `text`, and moves no comment. `using.md`
  no longer gives a line to append.
- **What changes against D84 and D86:** a format 1 comment is never placed, so no row says `slot_recovered`,
  `slot_assumed` or `slot_ambiguous`, and nothing is written in a slot a line never named.
- **An address's spelling is no form.** Every `v: 2` line's address is read as the program prints it (D218), the
  release candidates' lines in their caller's spelling among them.
- **No migration.** A journal is never rewritten (D84): a line in another form stays as written, and `markup_history`
  reads it.
- **The release candidates' lines, from their writers read side by side.** rc.1 (7cca90c) and rc.2 (9d99ba9) have the
  same `MarkupJournal.cs`, byte for byte. Their `rename`, `comment` and `bookmark` lines have this version's shape, and
  so does their `define_function` line, to which this version adds `instruction_set_bit` only where it is true; they
  write no `define_struct`. Their `set_type` lines, rc.2's `clear_data` lines among them, give no `length`, and are
  named `missing_field`.
- Rejected: keeping the placement of lines in another form. It took four pieces and a sweep of eleven hours, and it
  still guessed where a line named nothing.
- Rejected: a migration of older journals to this version's form. It would write lines no call made, and the program
  already holds the markup.
- **What holds it:** `MarkupFoldTests`, for the reason each line in another form is named; `ReplayIntegrationTests`,
  for a 0.7.0 journal named line by line on the program that carries it and on a rebuilt one, 0.7.0's lines then this
  version's, the release candidates' lines, and a correction with or without its text; `MarkupSummaryTests`, for the
  count in `prior_markup`'s note.

## D220 — `define_pointed_functions` lists the rows a reply's size holds, as the walks do

**Accepted (changes one line of D210).** D210 lists at most 256 rows. A failed row carries `define_function`'s refusal
text, as long as it is, and a table of 4,096 pointers into defined data, made by hand at landing, gave 256 rows in 41,549
characters, past the 40,000 the rows of a reply may take under D131's ceiling.

- **The rows end where their size does too.** `pointers` lists the first rows in table order, up to 256 or as many as
  `SizeCut.RowsChars` holds, whichever is fewer, as `flow_gaps` and `find_undefined_code` cut theirs; `pointers_total` is
  every pointer whenever it lists fewer. The three counts stay of every slot.
- **No page.** The call writes, so it is not made again for the rest: what it made, `list_functions` lists, and the
  journal holds a line for each function made.
- **What holds it:** `PointedFunctionsReplyTests`, on 4,096 rows written as the engine wrote them: red with the rows cut
  by count alone, at 41,473 characters.

## D221 — an import's entry no longer counts the addresses at its head

**Accepted (supersedes D170's bullet on the count at a defaulted entry and D175 whole; the rest of D170 stands).** The count read
eight words at a defaulted entry through `ReadBytes` and said, in its note, that the image opens with a table of
addresses. That is a reading of raw bytes that GhidraSharp made itself, with no decoder of Ghidra's behind it: an
identification heuristic over raw bytes, which is no part of a bridge to Ghidra. It was never published: 0.7.0 had no
such field, so it leaves before publication, with no line in the changelog of its own.

- **The count leaves `entry`, with its note.** `entry.decoded` stays and still says only whether an instruction of
  the language decodes at the entry, and `open_program`'s description still says that true is no proof of code, since a
  dense encoding decodes a table of addresses too.
- **`decode_sample` stays.** It counts what Ghidra's decoder makes of places spread over the image, under the program's
  language, and says so as a lead.
- **What a caller does instead:** read the head with `read_bytes` or `data_at`, or decode it with `decode`, and judge it.
- **What holds it:** `Sh2ImageTests` still reads `decoded` true and false on the image that opens with a table, and no
  sample on an import that decoded; `ToolsListTests` measures the description without the sentence.

## D222 — a format GhidraSharp writes for a client to parse is contract from its first published version

**Accepted.** Only the wire had a rule: a change to what the proto sends raises the wire revision, and a client refuses a
server that speaks an older one (B52). A client that parses a file GhidraSharp wrote has no revision to ask, and no rule
said when such a file may change.

- **What it covers:** every format GhidraSharp writes for a client to read by machine. The TSV files and their headers:
  `CodeFingerprint.TsvHeader`, which `function_fingerprints` writes too, and the files `BatchExtractor` writes,
  `index.tsv` under `IndexHeader`, the listing and strings files under `ListingHeader` and `StringsHeader`, the symbols,
  the anchors and the failures. The masked text a fingerprint hashes. The files the MCP server writes to a program's
  export folder. The markup journal's line format, which `markup_history` and `replay_markup` read.
- **From its first published version.** A format binds from the first release that ships it. 0.7.0 shipped the batch's
  symbols and anchors files and the journal's lines of format 1, which carry no `v`; a format first written in 0.8.0,
  the fingerprint's TSV among them, may still change until 0.8.0 is published, and binds from then.
- **A published format changes only with a version:** a line under What you have to change in the release that changes
  it, and, where the format carries a version of its own, as the journal's `v` does, that version raised. A change with
  neither, a column renamed, moved or dropped, or a masked text that hashes otherwise, is a defect, and is fixed as one.
- **Not contract:** the words of a tool's description or note, which are written for a reader, not a parser, and Ghidra's
  own printing of an operand, which is Ghidra's: a client that parses it couples to Ghidra.
- Rejected: holding the wire alone. The files outlive the process that wrote them, and their reader is often another
  program than the one that wrote them.

## D223 — published surface leaves only as a defect, and unpublished surface that fails the bridge's test leaves before publication

**Accepted.** The tests gate what is added, and nothing said when anything may leave. GhidraSharp is a bridge: a surface
earns its place by giving a caller what Ghidra loads, decodes and analyzes, or by changing the program through Ghidra.

- **Published surface** is anything a release has shipped: for this release, everything 0.7.0 had, its tools, their
  options and the spellings it took them in, its RPCs, and the client's methods and records. It leaves or changes only
  as a defect does, with its line in the changelog under What you have to change or Fixed. So 0.7.0's spellings of an
  option keep binding on the tools that had them.
- **Unpublished surface**, added since the last release, is held to the bridge's test before the release that would
  publish it. A reading of raw bytes that is GhidraSharp's own, or a judgment over them that Ghidra does not make
  (D224), fails it, and leaves before publication. Its lines leave the release's section of the changelog, with no line
  that it was removed: a user of the last release never had it.
- **Applied first:** B64, a defect fixed in published surface; B65 and D221, unpublished surface that leaves.
- Rejected: removing published surface whenever a better shape appears. A caller's code and prompts are written against
  what was published, and a release that drops a spelling breaks them with no defect to show for it.

## D224 — GhidraSharp reports what Ghidra decodes under named languages, and adds no identification heuristic over raw bytes

**Accepted.** A caller who does not know what an image is asks the bridge to say. Two kinds of answer looked alike: a
count of what Ghidra's decoder makes of the bytes under a language, and a judgment GhidraSharp made from the bytes
themselves, as the count of addresses at an entry's head that D221 takes out.

- **What GhidraSharp reports:** what Ghidra decodes under a language the program or the caller names, as counts and
  samples worded as leads, with what they cannot show: `decode_sample`, `undecodable` and its variants, and
  `instruction_census`. Each says how far it reaches.
- **What it does not add:** a heuristic of its own over raw bytes that says what they are, a format, a table, a
  language or a processor. That answer carries GhidraSharp's own confidence beside Ghidra's, a caller cannot tell the two
  apart, and each new kind of image would need another rule.
- **Applied first:** D221.

## D225 — a lock file the system will not share reads as held, and one the user may not write tells nothing

**Accepted (amends D197's bullet "Three answers, three wordings", on what is not told; the rest of D197 stands).** D197
put "where the file cannot be opened" under not told. The look reads the two ways the system refuses an open apart, and
D197's words did not.

- **Held: an open or a lock the system refuses as in use.** A handle that shares the file with no other, and a byte-range
  lock another handle holds, are each how the system says a process has the file, and .NET gives both as an
  `IOException`. So the look reads an `IOException` at the open or at the lock as held. A fault of the disk at that
  moment reads as held too: the wording is of the moment the copy was taken, and the next snapshot looks again.
- **Not told: an open the user may not make, and a system with no byte-range lock.** A file the user may not open to
  write, as one marked read-only, comes back as `UnauthorizedAccessException`, which says nothing of a holder, and so
  does macOS, where .NET takes no byte-range lock.
- **Not held** stays as D197 has it: no lock file, one gone since the look, or one nobody locks.
- **What holds it:** `ProjectHolderTests` reads, on Windows, a lock file another handle opened sharing nothing as held
  and as no holder once that handle is closed, and a read-only one as not told; `HeldProjectTests` kills the JVM that
  holds a project with an unsaved rename, finds Ghidra's lock file left behind, and reads that a snapshot then says no
  process held the project and the edit is gone.

## D226 — a keep whose folder cannot be listed says why it kept nothing, and the import goes on

**Accepted (amends D198's bullet "A folder the sweep cannot list holds no keep back"; the rest of D198 stands).** D198's
sweep gives up on a folder it cannot list, as it says, but the look for a kept binary that follows it lists the same
folder, and it stood outside the keep's catch: the keep threw, and so did the import or the open that asked for it, after
its program was in hand.

- **The sweep and the look are inside the keep's catch.** A folder the keep cannot list is a reason it kept nothing,
  which an import's reply gives as its warning that the store could not keep a copy of the binary, and the open goes on.
  A later keep sweeps again, and keeps once the folder can be listed.
- **The look after a failed keep throws nothing either:** a folder it cannot list holds nothing it can name as kept, so
  the keep says why it kept nothing.
- **What holds it:** `PersistStoreKeptTests` keeps, on Windows, into a folder its owner may write and not list, beside a
  part two hours old, and reads a reason; then lifts the rule, and reads the next keep sweep the part and keep the binary.

## D227 — a kept binary's copy carries the time it was written, not its source's

**Accepted (adds to D198's bullet "Every keep sweeps first", whose age it makes true; D168's copy through a temporary
file stands).** D198 ages a `.copying.` part by its write time, and takes a part more than an hour old for one a killed
server left. `File.Copy` gives the copy its source's write time, so the copy of a source last written more than an hour
before was such a part from its first byte, to another server's keep of the same sha: that keep could delete it before
this one renamed it into place, and this one's rename then failed.

- **The keep writes the copy itself,** from a stream of the source into a file it creates, so a part's write time is when
  it was written, and a part under way is never an hour old. The binary kept carries the time it was kept.
- **Rejected: aging a part by the process id in its name.** A process id is read on one machine only, where two can share
  a store, and it comes back to another process once its own has ended.
- **What holds it:** `PersistStoreKeptTests` keeps a binary whose source was last written two days before, and reads the
  kept file's write time as the time of the keep.

## D228 — a place a caller names is `address` on every tool, a range `start` and `end`, and a function's name is read one way

**Accepted (changes D132's range spelling, which was never published; D223 keeps 0.7.0's spellings binding).** Each tool
had chosen its own name for the place a call acts on: `nameOrAddress` on `decompile`, `function` and `call_arguments`,
`addressOrCurrentName` on `rename`, `address` elsewhere, and `xrefs` bounded a range by `address` and `end` where
`list_comments` and `clear_data` take `start` and `end`. A caller who had learned one tool guessed the next one's name
wrong, and a name that lists what its value may be reads as two options.

- **The parameter rule.** A place a caller names is `address`. A range is `start` and `end`, end included. A second place
  in one call is named by its role: `otherAddress` in `compare_bytes`, `baseAddress` and `entryPoint` in `open_program`, a
  `memoryPlan` entry's `fileOffset`, `target` in `call_graph`, `functions` in `field_access`. No name says what the value may
  be: that is the description's to say.
- **A function's name is read one way.** Where a tool acts on a function, `address` takes the function's name too, read by
  `CodeTools.ResolveFunctionAsync` for `decompile`, `function`, `call_arguments`, `call_graph`, `function_fingerprint` and
  each of `field_access`' `functions`: a value that starts with 0x is an address, even where a function has that text for a
  name; any other is looked up as a name first, then read as an address where it could be one; a name several functions
  have is refused with their entries (B14).
  `call_graph` and `function_fingerprint` read an address only before, so a bare hex value there is tried as a name first
  now. Their `asEntry`, and `decompile`'s, take an address: a name is held by a function already.
- **`rename` keeps its stricter reading.** It renames a label or a global as well as a function, and it writes, so a value
  without 0x that names one symbol and is the address of another is refused, as are a name several symbols have and a value
  that is neither. Only its option's name changes.
- **`listing` stays address-only.** It reads from a place, and a function's name read as an address came back as the
  server's `bad address`, which says neither that a name is not taken there nor where one is. Its refusal says both.
- **`xrefs`' range is `start` and `end`,** as on `list_comments` and `clear_data`, in place of `address` and `end`.
  `address` with either end is refused, and so is one end alone: each reads as a question that was not asked.
- **0.7.0's spellings keep binding, unlisted.** By D223, `nameOrAddress` on `decompile` and `function` and
  `addressOrCurrentName` on `rename` still bind: the call filter takes each as `address` before it looks for unknown names
  (D38), and `tools/list` lists `address` alone. Both in one call are refused rather than one winning. `call_arguments`'
  `nameOrAddress` was never published, and leaves with no line.
- Rejected: listing the older names in the schema too. A client then sees two options for one place, and one that validates
  a call cannot tell that they exclude each other.
- Rejected: keeping `address` with `end` for `xrefs`' range. One tool would read `address` as a range's start where every
  other reads it as the one place.
- **What holds it:** `ToolsListTests` reads every text option of every tool, and holds that one whose description's first
  clause names a place is `address`, `start` or `end` unless it is one of the four role names it lists, and that no other
  name says `address` or joins words by `Or`, red on 0.7.0's names; that 0.7.0's spellings bind on their three tools and are
  not listed, and are refused given with `address`. `CodeToolsTests` refuses a name two functions have from `call_graph` and
  `function_fingerprint` with both entries; `GraphToolsTests` reads `0x0000dead` as the address where a function has that
  name, and `dead` as the function named so; `ListingRepliesTests` reads `listing`'s refusal of a function's name, with and
  without a count; `NavigationToolsTests` refuses `address` with an end, one end alone, and neither.

## D229 — an unknown option's refusal names the option nearest it, in one shape at every depth

**Accepted (adds to D38, whose refusal lists every name the tool takes, and stands).** Six calls in the field each guessed an
option's name: `nameContains` for `list_functions`' `nameFilter`, `start` for `listing`'s `address`, `value` for
`find_values`' `min` and `max`, `address` for the names `rename` and `decompile` had then, and `nameOrAddress` for
`call_graph`'s `address`. D38 refused each with every option the tool takes, and left the caller to pick one from the list.

- **The refusal names the nearest:** `'listing' has no option 'start' (nearest: 'address'); it takes programId, address, ...`,
  and inside an entry `'open_program' has no option 'file_offset' in memoryPlan[0] (nearest: 'fileOffset'); it takes ...
  there`. Several unknown names in one call each carry their own, joined by `or`. Where none is near, none is named, and
  the list stands alone.
- **The nearest is found by the first of four ways that finds any,** in `ToolOptions.Nearest`: the same letters in another
  case or with `_` or `-`; a word of the name shared with an option, or one the start of the other (`nameContains` and
  `nameFilter`, `details` and `detail`); a word for what the parameter rule names one way on every tool (D228), so a place
  (`location`, `at`, `name`) is `address`, or `start` where the tool takes a range instead, a range's ends (`from`, `to`)
  are `start` and `end`, or `address` for the first where the tool takes one place, and a value a search bounds is `min` and
  `max`; last, an option at most a third of the name's letters away, or one for a short name.
- **One shape, measured.** The six guesses and a `memoryPlan` entry's `file_offset` were sent to a server built before this
  change, whose call filter is the one the field's build had, and to one built after: each came back as a tool result with
  `isError` true and one text block, worded alike at the top level and in an entry, and only an unknown tool came back as a
  JSON-RPC error, -32602. So the field counter's split of the six, three and three, did not come from two shapes of the
  server's reply; what it read apart was not measured here. 0.7.0, which had no such filter, answered four of the six with
  an `ArgumentException` for a required option it never got, dropped `nameContains` and went on as if no filter was given,
  and had no `find_values`.
- **Two of the six bind now:** `rename` and `decompile` take `address` (D228).
- Rejected: binding a guess to its nearest. A guess bound silently answers a question the caller may not have asked, which
  is what D38 refuses.
- **What holds it:** `ToolOptionsTests` finds the nearest by each way, and none for a name near no option; `ToolsListTests`
  sends the six guesses to a real server process, and holds that the two now taken bind and each other is refused in the one
  shape naming its nearest, and an entry's `file_offset` in the same shape.

## D230 — the test suite keeps what it puts in the temp folder in one home of its own, removed when it ends

**Accepted.** The tests took their folders in the machine's temp folder, each through `Directory.CreateTempSubdirectory`
with a `ghs_` prefix, in 182 places in 79 files, and what a test did not remove stayed. Run alone in a temp folder of its own,
`PersistStoreKeptTests` left twelve `ghs_store_kept_` folders there, and `HeldProjectTests` nine `ghs_held_` folders,
Ghidra's `ghidra` folder and the JVM's `hsperfdata_` folder.

- **Which code makes `ghs_` folders:** the tests above; `run_script`, whose MCP server writes inline text into a
  `ghs_script_` folder and whose server copies a Java script into one to compile it alone (B37), each removing it after
  the run as far as it can, so a server killed in the middle of a script leaves its copy; and the bench's
  `GhidraSharp.HeldProjectView` (`ghs_held_view_`) and `verify.py` (`ghs_<target>_`).
- **One home per run:** `SuiteTemp`, an assembly fixture, makes a `ghs_suite_` folder in the machine's temp folder before
  the first test and points `TMP`, `TEMP` and `TMPDIR` at it. A test takes a temporary folder the usual way, and it lands in
  the home; so does what the code under test and every process it starts, the servers and the MCP server, put in their
  temp folder, because they inherit the variables. Its dispose puts the variables back and removes the home, clearing a
  read-only file and trying again for up to 30 seconds while a stopped server's files are still held.
- **A build keeps the machine's temp folder:** what `CommandLine` runs, `dotnet` and `git`, gets the variables back,
  because the compiler server and the build nodes a build leaves running outlive the suite and would hold files in its
  home. The replay sweep's TSV, read after the run, goes to the machine's temp folder when none is named (D216).
- Rejected: a helper at each of the 182 places. A test written the usual way would still have escaped it, and nothing the
  code under test or a server makes would have gone through it.
- Rejected: making the home as the test assembly loads. A run that runs no test, `-?` among them, made a home and never
  built the fixture that removes it.
- Folders earlier runs left in the temp folder are not removed by it. Measured on Windows only.
- **What holds it:** `SuiteTempTests` holds that a folder a test makes is in the home and that the temp variable names the home, that
  the home goes with a read-only file in it, and that the suite run as a process of its own in a temp folder of its own, on
  `PersistStoreKeptTests` and one `HeldProjectTests` test, which starts two servers, leaves that folder empty; with the
  removal reverted it named the run's home and, in it, Ghidra's folder, the JVM's, the held project's and twelve store
  folders.

## D231 — a build the test suite runs takes its temp home too, and leaves no server running

**Accepted (changes D230, whose bullet gave what `CommandLine` runs the machine's temp folder).** Given the machine's
temp folder, the `dotnet` runs of `DatedChangelogHeadingTests`, `MappedSourcePathsTests`, `PublishedCopyTests`,
`ServerPackageTests` and `ToolPackageTests`, each class run alone in a temp folder of its own, left between 7 and 36 entries
there, `NuGetScratch` and the SDK's workload logs among them.

- **What `CommandLine` runs, `dotnet` and `git`, takes the home as the rest do,** with the compiler server, MSBuild's node
  reuse and its server turned off, `UseSharedCompilation=false`, `MSBUILDDISABLENODEREUSE=1` and
  `DOTNET_CLI_USE_MSBUILD_SERVER=0` in its environment: a server a build leaves running outlives the suite, and would hold
  files in the home past its end.
- D230's other bullets stand, the replay sweep's TSV in the machine's temp folder among them.
- **What holds it:** the five classes, run alone again in temp folders of their own, left nothing there.

## D232 — the replay sweep records every take, and serves its rows from kept JVMs behind a switch, cold staying the judge

**Accepted.** A row of the replay sweep (D216) started two JVMs and imported twice, about 98% of its 12 seconds, so a whole
run took about eleven hours on 3 benches. A faster sweep counts as the sweep only where it gives the cold sweep's record for
every row, not its verdicts alone, so the sweep first records every take, and then runs kept behind
`GHIDRASHARP_REPLAY_SWEEP_SERVERS`, cold by default. Cold stays the default and the judge until the maintainer's word on kept
as the sweep of record, which waits on a release check's comparison of a cold and a kept whole run.

- **Every take's record.** Each take appends a line to `<tsv>.rows.tsv` as it ends, judged with no partner: its role (`row`,
  the population's own take, one a sequence a run; `twin`; `canary`; `retake`; `history`), the servers it ran on (`cold` or
  `kept`), and its raw fields, every stored member of the outcome, its five replay reports with every row and the
  baseline each reply gives, and its journal's lines. A row whose partner has ended adds a `p0` record, the verdict of the
  two own records. The digest on the row line covers the judged fields after named rules, each naming the fields it may
  touch: work-folder paths, ports and process ids in the error's words, and the instants a replay row, a baseline and an
  import line carry; the record keeps the raw text, so a rule added later derives every digest again. The order, the
  tier, the times, the role, the servers, the error's words and the JVMs the take ran on stay outside the digest, and only
  a `row` take schedules partners and enters the verdicts, the TSV, `model.tsv` and the `p0` records.
  `GHIDRASHARP_REPLAY_SWEEP_UNFINISHED`, naming a stopped run's TSV, writes the list that finishes it, a twin's record
  finishing no row.
- **The noise floor.** Two cold runs of a fixed list at one commit, every named row, every regression line, each letter
  alone and 200 sequences drawn from seed 288317948's random tiers, 975 sequences with their partners, gave byte-equal
  records cut to the judged fields, so no ruling of cold nondeterminism stands: `ReplaySweepRulings.txt`, where one would
  excuse its row and field alone, holds its header only. A cold run of that list with this entry's checks gave the same
  bytes again.
- **Kept JVMs.** Each bench keeps two real JVMs, started as any server is, one for the live laps and one for the rebuild
  laps, so a row's rebuilt program is never in the process that took it live. Each row keeps its own work folder, image,
  store, journal, session manager, real import and real rebuild. A half reaches its JVM through a stand-in its session
  manager starts as it would start java, a launcher with an argfile that names no classpath, which says the server listens
  on its JVM's port once: a second start of it is refused, and so is the session manager's heal onto a new JVM. A JVM
  that ends takes its stand-ins with it, so a call meets a launcher that has exited as a cold call meets java that has,
  and a stand-in that exits outside the harness's dispose takes its JVM with it. A kept JVM's heap ceiling is 2048 MB
  rather than 8192, so that its pair's memory curve, not the ceiling, sets when the pair is recycled.
- **The checks, in both modes where they apply.** At each half's end, and where a half failed before it, the session saw
  no JVM death and no resume, its server is the one the half opened on and, kept, listens on its JVM's port, and it lives
  and answers Ping; else the row is an error row whose error names that, the failure the half met inside it. A call the
  transport did not answer, a `GhidraException` with the transport's `RpcException` inside, is never a refused call or an
  address keyed to itself. Between rows, and at the live-to-rebuild boundary before the store entry goes, each kept JVM
  lives, answers Ping and closes its program, a close it was asked for waited for at most 300 s, since an engine takes its
  calls one at a time; a JVM that fails it is recycled before the next row. A take with no engine answer for 300 s is an
  error row, its JVMs killed. A cold row is never retaken, as before.
- **Recycles, canaries, twins and order.** A pair is recycled every 150 rows, when its two JVMs pass a bench's share of
  24 GiB less a cold JVM's peak, and after an error row, which is taken again cold, both takes recorded. A fresh pair takes
  `R8 T0 I8` then `T0`, and a planned recycle takes `T0` first, each compared with the same sequence taken cold at the
  run's start. Cold twins, on JVMs of their own, of every named row, regression row and letter alone, and of 3% of the
  other rows drawn by the order seed, are compared with their rows inline. A twin or canary that differs fails the run.
  `GHIDRASHARP_REPLAY_SWEEP_ORDER_SEED` orders the takes once they are scheduled, in either mode, and the log names it.
- **What a kept bench's servers write, judged against cold.** The launch jar, named by what it holds, is the one cold
  starts of this server write, in the launch folder they share; a stand-in's start writes none. A stand-in, its argfile
  and the marks of its starts are in its pair's own folder. A row's work folder, store, project and journal are its own;
  its two JVMs write its store one after the other, as cold ones do, the boundary's close keeping them apart. The JVMs'
  temp files and logs, and Ghidra's user folder, are where every cold JVM writes them, a JVM's own under its process id; each
  JVM has its own port and pipes, and a half that reaches another JVM's port is an error row. Three benches' pairs and
  their cold twins, started at once on one empty launch folder, left the one jar there and nothing else.
- **The differential, measured on the fixed list,** at 3 benches and seed 288317948. A cold run of it with this entry's
  checks gave the records of the cold runs before them, and a kept run at order seed 20261209 gave those records again,
  all 975 rows byte-equal cut to the judged fields, with no error row; its 685 twins and 24 canaries matched inline, and
  9 pairs started, 6 recycled at 150 rows. A kept row took 1.3 s against 10.2 s cold, and the kept run 46 minutes against
  55, its cold twins at 10 s each about 83% of its machine time. A kept pair's private bytes rose from about 1.65 to 1.9 GB
  over its 150 rows, at most 2.1 GB against the 7 GB that would recycle it, a kept JVM's peak was 1.2 GB and a cold JVM's
  913 MB, and every JVM the run held summed at most 7.4 GB against 24: the curve is flat, so 150 rows is set by the span
  a pair's canaries cover, not by memory. On the named rows and the letters alone, kept against cold: a rebuild that reused the
  live program, and one whose store entry was not deleted, each changed every row's record, the rebuilt replays' baseline
  among it, and no verdict; the rebuild on the live JVM changed none; and a leak of the previous row's first type or
  comment into the next program after its import, on either JVM, failed 72 and 71 of 72 inline twins and changed 75 rows, the row
  taken alone agreed with cold, and its pair's history replayed on a fresh pair gave its kept record again. Product
  mutants, one for each of P0 to P3, P4 and P5, P6 and the model's misread, and a revert of both halves of the program's print an edit
  line and a replay take an address in (P7), each turned named, regression or e174d19's red rows red cold, and kept gave
  the same records for every row, served at indexes 3 to 6 of pairs recycled every 4 rows.
- **The comparison a release check runs.** It runs the cold and the kept whole sweeps at one commit and sample seed and
  compares their records: `GHIDRASHARP_REPLAY_SWEEP_COMPARE` names the cold run's record file and the kept run's, the path
  separator between them. Each run holds exactly one `row` record for each sequence of the other, a sequence one run
  lacks laid to the row whose refused calls or error differ, and every differing row is listed with its fields.
  `GHIDRASHARP_REPLAY_SWEEP_RETAKE` takes a differing row again: its pair's history, every take the pair served since it
  started, replayed in order on a fresh pair, and the row alone three times cold and three times kept. The comparison then
  rules it field by field. A field stable cold that differs in any kept take, the history replay included, blocks kept;
  a field that flips between cold takes, as where the retakes match kept and not cold, is cold noise for that field
  alone; a row that differed once kept and agrees with cold in every retake is unreproduced, and one whose difference
  touches Marked, the broken list, misread or P0 goes to the maintainer. More than 5 unreproduced rows block. On the
  kept run's records, a row's record dropped by hand broke the set check, one changed by hand was listed with the field it
  changed, and that row taken again was ruled unreproduced, its retakes and history agreeing with cold.
- Rejected: the rebuild on the live JVM. With nothing leaking it gave the same records on the named rows and the letters
  alone, and the two JVMs keep a leak in the live JVM out of the rebuilt program.
- Rejected: kept as the default now. Only the fixed list was compared; the whole runs are a release check's.
- **What holds it:** `ReplaySweepIntegrationTests`' record tests, which start no JVM, and its guards' tests, which run with
  `GHIDRASHARP_REPLAY_SWEEP` as the sweep does, each seen red on the revert of what it guards: the stand-in's one start, a
  JVM and its stand-in ending together both ways, a launcher that outlives its JVM and heals the session, one that lingers,
  a half routed to another JVM's port, a call the transport did not answer, a JVM killed between rows, a close that
  overruns at the boundary, the recycles, the canaries, the order seed, a stalled take, a twin on JVMs of its own, and
  three benches' servers at once on one launch folder; the cold ones of these in cold mode too.

## D233 — `call_arguments` reads one call by its address, and says where each argument is passed and what says so

**Accepted (amends D228's parameter rule, so that a call instruction asked in place of a function is `callSite`; the rest
of D228 stands. Adds to D137; the wire is B66 in the bridge log).** Two field rows came to one gap in `call_arguments`. A
call through a register or memory that no analysis resolved is no recorded call of any function, so nothing could ask what
it passes; and an argument did not say where the call passes it, so which pushed value or register was which took the
stack offsets worked out by hand.

- **`callSite` reads one call instruction alone.** `address` names the function whose recorded calls are read, by its
  name or any address in its body, so an address there cannot also mean the call at it: the call instruction is a place
  of another kind, and goes by its role, as a second place does under D228. `ToolsListTests` lists it beside the role
  names. Given with `address`, or with `offset`, it is refused, and so are an instruction that is no call and an address
  no instruction starts at. The reply holds that one site, and names the function the decompiled call goes to, or none
  for a call through a computed address.
- **`storage`, and `storage_source` for what gives it.** No reader of Ghidra 12.2 gets the decompiler's own placement of
  one call's arguments (B66), so a place comes from one of two sources, and the reply names which:
  - `recorded`: the parameter the program records for the called function at that position, its storage as `function`
    `full` writes a parameter's, `ECX:4 (auto)` for the `this` that `__thiscall` adds. The decompiler passes a call to
    such a function by that signature (D137).
  - `convention`: where the program records no parameter there, the place the calling convention gives an argument at
    that position and of the decompiler's type for it: the called function's convention, or the program's default where
    it names none or the call goes through a computed address, named on the site as `convention`. That is the
    convention's rule, given as such and not as a place the decompiler read: it guessed such a call's arguments, and a
    call can pass a value elsewhere.
- **`frame_offset`.** An argument whose value is the stack pointer the caller had at its entry plus a constant gives that
  constant, the offset in the caller's frame of what it points to; the pointer stays no `constant` (D137).
- Rejected: the called function's decompiled prototype as a source. It takes a decompile of the callee for each page and
  can disagree with what a call passes, and recording it in the program is the write D137 rejects.
- Rejected: naming a register an argument where neither the record nor the convention passes one, as a register the
  caller sets before the call; grouping the caller's stack writes into a push order; and recognizing a class among the
  arguments' types. Each would be a judgment of GhidraSharp's own over the instructions (D224).
- **What holds it:** `CallArgumentsIntegrationTests`, on an x86 image written in the test: the recorded stack parameters
  at each call to a `__cdecl` function and a pointer to a local at `-0x4`; a recorded `__thiscall` passing `this` in
  `ECX:4 (auto)` and a number at `Stack[0x4]:4`; a function with no recorded signature, its argument at `Stack[0x4]:4` by
  `__stdcall`, the program's default; `CALL EAX` read by its address, by the default too; `EDX`, which each of the last
  three callers sets before its call, named by no argument; and an instruction that is no call and an address inside one,
  refused. `CallArgumentsToolsTests` holds the reply's fields and the refusals of `callSite` beside `address` or
  `offset` and of neither, and `ToolsListTests` the option rule with `callSite` in it.

## D234 — what a store writes is read by joining `field_access` and `function`'s `calls` at the store's instruction

**Accepted (adds to D133, whose finding of a class's table from a constructor it answers by a read, with nothing built).**
A field row asked for the slot a virtual call goes through, which takes the table a constructor stores at `this+0`.
`field_access`' write row names the store's instruction and has no field for the value.

- **Measured before any change, on two images written by hand,** each a constructor that stores a table's address at
  `this+0`, beside one that stores a number at no address of the image: x86, an immediate stored by `MOV dword ptr
  [ECX],imm32`; and SH-2, a value loaded from a literal pool by `mov.l @(disp,pc),r1` and stored by `mov.l r1,@r4`,
  imported once with its code read-only under a memory plan and once as loaded. Each store is one write row of
  `field_access`, at its instruction, base `ECX` or `r4`, offset 0, size 4; and `function` with `detail` `calls` lists the
  table's address at the same instruction, in `data`, a row from the store to `00402000` on x86 and to `00002100` on SH-2
  both ways, as analysis made a reference from the stored value. The number is in `constants` at the x86 store. On SH-2
  the store has neither, and the `data` row from the load before it names the pool, its `value` the number.
- **So the join answers the row.** `stored_constant` on a write row, the value the decompiler folded into the store, was
  to be built only where the join failed on SH-2. A number loaded by another instruction is the one case the store's
  instruction does not give, and the load's row gives it, one instruction back.
- **No row calls a store a table** (D224): the join gives a value stored, and what it is stays the reader's to say.
- **No tool of its own** (D133): the slot is then `data_at` with `asType` `pointer` at the table plus the offset.
- **What holds it:** `StoredValueJoinTests` on both images, the x86 stores moved off their functions' entries, red with
  `function`'s `calls` naming the entry for each row's instruction.

## D235 — a listing row gives each stack place it refers to, with its own offset and the variable holding it

**Accepted (amends D107, whose field of names becomes a field of places; the rest of D107 stands. The wire is B67 in the
bridge log).** A field row asked for the frame offset beside each name a listing row gives, to tell which of two buffers
a `LEA` passes. A name says which variable and not where in it: a read into the middle of a buffer the analyst typed
named the buffer alone. And a reference whose variable was taken out of the frame was dropped with no word.

- **Measured before any change**, on an x86 image written by hand: a frame of `0x470` bytes, `LEA ECX,[EBP-0x4c]` and
  `LEA EDX,[EBP-0x46c]` each passed to a call, a read of `[EBP-0x40]` and a write of `[EBP-0x8]`. Analysis records a stack
  reference on each `LEA` operand, at `-0x50` and `-0x470`, and makes a local of one byte at each, `Stack[-0x50]:1` and
  `Stack[-0x470]:1`, which the decompiler names as `function` does. Typed by a script as two byte arrays of `0x40` and
  `0x400` at those places, the read of `[EBP-0x40]` refers to `-0x44`, inside the first. Removing the local of `[EBP-0x8]`
  leaves its reference at `-0xc`, which no variable holds; `listing` gave that row nothing.
- **An object for each place, not a name:** `frame_offset`, the stack reference's own offset as analysis recorded it
  (`StackReference.getStackOffset()`), counted from the stack pointer at the function's entry as a variable's storage is;
  and the `name` and `storage` of the frame variable whose bytes hold it, as `function` `full` writes a local's or a
  parameter's. `storage` ties a row to a local with no reliance on names; `frame_offset` says where in it. Not computed
  from the text's register and displacement (D107): the frame setup is the analysis's to know.
- **The reference's offset, not the variable's start,** since the start is in `storage` already, and a read into the
  middle of a buffer is the case a reader cannot work out from it.
- **A reference no variable holds is kept,** with `frame_offset` alone: it is something analysis recorded on the row, and
  leaving it out read as a row that touches no stack.
- **One entry for each stack reference,** in operand order, as analysis recorded them.
- **The listing text stays as it was** (D107, D222): what `function_fingerprint` hashes carries no name or offset of the
  frame. The field keeps its name, `stack_variables`, and its reshaping breaks no release: 0.7.0 had none.
- **What holds it:** `ListingRepliesTests` on two x86 images: the earlier one's row at `0040110d`, `-0x8` with the local
  `function` gives at `Stack[-0x8]:4`; and the image above, each `LEA` at the start of a local `function` gives with the
  same storage, the read at `-0x44` in `first` at `Stack[-0x50]:64` once the buffers are typed, and the write at `-0xc`
  with no variable. Red with the variable's start for the offset, with a reference no variable holds dropped, and with a
  name alone for each place. `MappingContractTests` and `GhidraSharpServiceImplTest` hold the mapping, an empty name
  and storage on the wire reading as null in the client.

## D236 — a refused close counts the unsaved work and names the copies, and a forced close says what it discarded

**Accepted (adds to D46 and D139; the reply stays the string 0.7.0 published).** A field row: one agent's `close_program`
with `force` on a program several agents shared reset the others' work, and nothing said so. The refusal before it read
`has unsaved changes; save_program first`, with no count and no other way, and the forced close answered `closed`. Agents
on one server share a program's one session and its unsaved work (D3, D139), so a forced close discards it for every one
of them.

- **The refusal counts, and names the way apart.** It says how many edits and script runs the program holds with no save
  after them, that every caller of the program shares them, that `save_program` keeps them, and that `open_program` with
  `separateCopy` opens a read-only copy of the program as last saved and with `asImported` one as its import left it. It
  names no way to discard the work (D46).
- **A forced close says what it discarded,** in the string it answers: `closed, discarding 2 edits and 1 script run with
  no save after them, for every caller of this program`. It starts with `closed` as before; a close that discarded
  nothing answers `closed` alone, and one whose JVM had died answers as D44 has it.
- **The description says so:** a forced close discards for every caller, and its reply says what.
- The counts are the session's own, the ones `list_programs`' `unsaved_changes` and a JVM's death go by (D44): an edit is
  a tool call that changed the program in its JVM, and a script run one that may have.
- Rejected: an object for the reply. `close_program`'s string reply is published, and published surface changes only as a
  defect (D223); the words are the fix.
- Rejected: counting in the reply a write the forced close ended on its way. Its own caller hears that the close ended it.
- **What holds it:** `StandInEngineTests` on the stand-in engine (D142): two edits and a script run, the refusal's counts and
  its two options with no `force` in it, and the forced close's words; red on the code before this with the refusal's old
  words, and with the reply alone reverted with `closed`. `JournalCancellationTests` and `ClientDepartureTests` take the
  forced close of a writable program a script ran on in those words.

## D237 — the integration tests refuse a server build that is not of the sources the tree holds

**Accepted (adds to D165, whose check of a dist at pack time stands).** A field row: an integration run went red on a
server built before its last source change, and nothing said so. The tests start the source build through
`server/build/ghidrasharp-java.args`, and checked only that the file was there, so an edit under `server/src` with no
rebuild ran the tests on the classes from before it.

- **`writeServerArgs` writes a record beside the argfile,** `ghidrasharp-sources.sha256`: a line for each file the build is
  made from, its SHA-256 and its path from the repository root, sorted by path, as `sha256sum` writes them. The files are
  every one under `server/src/main` and `proto`, and `server/build.gradle`: what the classes and the argfile come from.
  `server/src/test` builds nothing the tests start, and `server/src/dist` only the dist. The task is never up to date, so the
  record is of the sources its `classes` has just compiled.
- **A test that asks for the argfile recomputes the record,** through `RepoLayout.ArgFile`, which every fixture that starts
  the source build reads, and fails naming the files that differ and `cd server && ./gradlew writeServerArgs installDist`.
  A build with no record, one from before this, is refused the same way.
- **By content, not by time or commit.** A checkout writes every file it touches anew, so a file newer than the build says
  nothing; and a commit stamp misses an edit not committed. The file's bytes say both.
- **A failure in every mode, not a skip.** The build is there, not missing, and a run on it tests other code than the
  tree's; a skip would read as green. A tree with no argfile skips as before.
- **No test runs Gradle** (D231): the tests read the record a build wrote, on a copy of the sources, so none rewrites
  `server/build` or the dist `ToolPackageTests` and `PublishedCopyTests` read.
- **The row's other half is closed by `5d1ba96`:** `installDist` installs over its own last install, and refuses a
  non-empty folder with no `lib/`, as `server/CLAUDE.md` says under the dist; Gradle's `installDist` takes no folder of its
  own on its command line.
- Rejected: file times against the build's (a fresh build after a checkout read as stale), and the commit the jar names,
  which a pack checks (D165) and which misses a change not committed.
- **What holds it:** `ServerBuildTests`, on a copy of the sources and of the record Gradle wrote, every file written anew:
  the copy as the build left it is not refused, an edited file is and is named, the content put back is not, and a file
  added or taken away is named; red with the comparison taken out and with a check of file times in its place. A file
  under `server/src/main` edited with no rebuild failed each test of `StartupIdentityTests` with the refusal, strict and
  not; checked out again, and rebuilt with the edit, it passed.

## D238 — what a memory plan placed is read back through `memory_map` after the import, with no field of its own

**Accepted (D128 and D171 stand).** A field row: an import took a RAM window of 512 KB where 640 were meant, and the plan
could not be corrected after the import. The plan at import, its refusals and a corrected import beside the first are
built (D128, D171); what was left was whether the import should say what it placed against the file.

- **What the import placed is read back already.** `memory_map` gives each block its start, end, size, permissions,
  `initialized` and `file_backed`, so a window stated at the wrong size is a block of that size there, and `verify_image`
  reads every byte of the file back where the import put it and says how many it mapped.
- **A raw import leaves no byte of the file outside a block,** so a count of such bytes would be 0 on every raw import. A
  range over the image splits the loader's one block of the file and leaves the bytes around it in blocks of their own; a
  range with no `fileOffset` adds a window with no bytes, and one with a `fileOffset` maps those bytes of the file again.
- **No new field.** `using.md` says, beside `memoryPlan`, to read `memory_map` after the import; a plan found wrong is a new
  import with the corrected plan (D128), and a second image takes a plan by `placementFrom` (D171).
- Rejected: saying what size a block should have, from the image or the language. What a window is, is the caller's to
  state (D224).
- Rejected: editing blocks after the import (D128).
- **What holds it:** `ImportPlanIntegrationTests`. A range on the image takes its permissions there, the rest of the image
  stays in a block of its own, the two hold the whole file, and `verify_image` reads it back `matched` with every byte
  mapped: red with the split made to drop the image's last 16 bytes, which the test's earlier asserts let through. A range
  with no file offset is a window with no bytes, and one with an offset reads the file's bytes there; a range that fits
  nothing refuses the import and leaves room for the corrected one.

## D239 — `call_arguments` by `callSite` notes no guess and names no function where no call was read

**Accepted (adds to D233, and to B66 in the bridge log, what a reply by `callSite` says where its site has an error).**
Asked at a direct call in code no function holds, the reply said the call went through a computed address or to an
address where no function starts, and that the decompiler had guessed its arguments. Neither was so: nothing was
decompiled, and the call goes to a function.

- **`signature_note` speaks of a decompiled call only.** Where the site's `error` says no call was read, as no function
  holds it, the caller did not decompile or its code has no call there, the reply gives no `signature_note`: the error
  says why there are no arguments.
- **`function_entry` stays the decompiled call's** (B66), so it is empty there too, and the proto's and the client's words
  for it name that case.
- Rejected: naming the instruction's own target there. The field would have a second source beside the decompiled call
  the arguments come from, and the way on is the one the error names, `define_function`.
- **What holds it:** `CallArgumentsIntegrationTests`. A direct call in code no function holds gives its site's error,
  and no `entry`, `function` or `signature_note`: red with the note chosen without the site's error. The refusal of an
  instruction that is no call is asked after a direct call, after a call through a register and after another
  instruction too, and names the instruction asked about: red at each with the engine stepping back from it through the
  instructions that fall into it, toward a call.

## D240 — a session manager ends once, whoever disposes it, and a call after its end is refused naming it

**Accepted.** `SessionManager.DisposeAsync` disposed its gate and its stop at its end. A second dispose, after the first or
beside it, then threw `ObjectDisposedException` naming `System.Threading.SemaphoreSlim`, and so did every entry point that
waited for the gate after the end, but `LanguagesAsync`, which read the stop's token with no look at the manager's state
and threw that the token's source was disposed. `CloseAsync` did not look at the state either, and with the gate kept it
would have answered that no such program was open.

- **The first dispose makes the end, and every dispose returns it.** The end is made under a lock of its own and started off
  it, since the stop's cancel runs whatever waits on it; a later or concurrent dispose gets the same task.
- **The gate and the stop are kept.** Neither holds a handle here, and a call still queued on the gate takes it after the end
  and is refused, where a disposed gate failed it in the gate's own words.
- **Every entry point looks under the gate** and throws `ObjectDisposedException` naming the manager: the opens, the copies,
  a lease, a close, `OpenSessions` and with it `PlacementOf`, `ExplainDeath`, and `LanguagesAsync`, which makes its fetch
  under the gate too, so that an end that has begun waits for every fetch made before it.
- **Two error rows of a sweep closed by this, with no code of their own.** A whole replay sweep (D216) at `e7a0b65` gave 4
  error rows among 4019, and two of them, `C0 PB` and `C0 C8`, ended in that `SemaphoreSlim` exception; taken alone both
  passed. The bench's rebuild at that commit disposed the session manager, deleted the store entry and then made the next
  manager, and the bench's own end disposed the current one: a delete that threw left the old manager current, so the end
  disposed it a second time, and that exception took the place of the delete's. What the delete met is not known from these
  rows. The bench ends each manager once since `e206e95`, and with this entry a second dispose ends as the first.
- **What holds it:** `SessionManagerDisposalTests`, with no JVM: a manager disposed twice, and by eight callers at once,
  each dispose returning; and ten entry points after the end each refused naming the manager. Red on the code before this
  with the `SemaphoreSlim` and token exceptions above, and with `CloseAsync`'s look alone taken out, its refusal that no
  program was open. `ExplainDeath` takes the exception of a JVM that died, which no test makes without one, and shares the
  look the others are held to.

## D241 — a call that leaves out what a tool or an entry needs is refused in the shape an unknown option is

**Accepted (extends D229, whose refusal of an unknown option stands).** Measured on the server before this change: `listing`
with `programId` alone answered `An error occurred invoking 'listing': ArgumentException: The arguments dictionary is missing a
value for the required parameter 'address'. (Parameter 'arguments')`, the SDK's binder's words, naming neither what the tool
takes nor the shape every other refusal of an option has; `listing` with no arguments named `programId` the same way, as the
call filter skipped a call that gave none. Inside an entry nothing refused a field left out: under the options the tools
bind with, a `memoryPlan` range with no `start` binds with a null start, a `define_struct` field with no `offset` at 0, and a
`context` entry with no `value` as 0, and each such call went on to fail, where it failed, on something else.

- **The same filter, the same shape.** After older spellings (D223) and unknown names, the filter refuses what the schema
  lists as `required` and the call left out or gave as `null`, which binds no value either: `'listing' needs option
  'address'; it takes programId, address, count, offset, limit`, `'listing' needs options 'programId' and 'address'; ...` for
  a call with none, and inside an entry `'open_program' needs option 'start' in memoryPlan[0]; it takes name, start, size,
  permissions, fileOffset, volatile there`. An unknown name is refused first, as it is the likelier mistake: `start` sent to
  `listing` is refused naming `address`.
- **It runs on a call with no arguments,** which the filter used to pass unread.
- **An option by its exact name, an entry's field in any case,** as each binds (D229's reason): `Start` in a plan entry is
  given.
- **The schema says it already.** `tools/list` lists each entry's fields with no default as `required`, `name`, `start`,
  `size` and `permissions` of a plan range, `register` and `value` of a context entry, and `offset` and `type` of a struct
  field, as it lists a tool's options with none; the refusal reads that list, so a new entry needs nothing.
- Not taken: the serializer's own check of a record's constructor parameters on the tools' options. The filter refuses before
  anything binds, in the shape every refusal of an option has, and needs no second check behind it.
- The refusal's words are no format (D222); the entries are unpublished, and 0.7.0 answered a missing option in the SDK's words.
- **What holds it:** `ToolsListTests` over a real server process: every tool's every required option left out, and every tool
  that needs one called with no arguments, each refused in these words, naming what it takes; a required option given as null; and
  every entry the schema shows, the four above, each required field left out of the second entry of its list, refused naming
  `[1]`, a field given as null refused, and one in another case given. Red on the code before this with the SDK's words for
  the options and the program's own refusals for the entries; the rest of `ToolsListTests` stays green.

## D242 — `find_bytes` and `find_values` end a page where its size does, as the walks do

**Accepted (follows D131 and D220; the known issue the changelog carried for both tools leaves it).** Both cut a page by
`limit` alone, at most 1000 matches, and a row carries a function's name as long as it is. A fake server answering 1000
matches with a name of 56 characters gave replies of 173,221 to 296,221 characters, with and without `runs`, where a host
shows 50,000 whole.

- **The rows end where their size does,** by `SizeCut`, as `find_undefined_code`, `flow_gaps` and
  `define_pointed_functions` cut theirs: the first rows, the first whatever its size. A row is one start, overlapping
  starts each a row, or one run, so no two rows share an address, and `next_start` is the first row left off, which the
  server's walk finds again from there: a run from its first start.
- **Beside the rest of the reply.** `searched` lists every block walked and skipped, which grows with the program's blocks,
  so the rows take what the rest leaves under the ceiling, up to `SizeCut.RowsChars`. With 400 blocks listed the rows cut at
  `RowsChars` alone gave 65,321 and 65,138 characters.
- **`searched` stays as walked.** It counts what the server read up to its own stop, which on a cut page lies past
  `next_start`; the descriptions say so, as `find_undefined_code` says of `stopped_at`. No field names why a page ended:
  `next_start` is where the next one starts either way.
- Unpublished: neither tool was in 0.7.0.
- **What holds it:** `SearchToolsTests` over a fake server: 1000 matches, each tool with and without `runs`, a reply within
  50,000 characters whose last row is the one before `next_start`, and `searched` as the server sent it; 1000 matches beside
  400 blocks, within it too; and 20 matches, all kept with the server's `next_start`. Red on the code before this with the
  sizes above, and with the rows' room not taken from the rest's, the two of 400 blocks.

## D243 — `placementFrom` takes the context of the import it names, as it takes the language, the base and the plan

**Accepted (amends D171, whose list of what is taken predates `context`; D177 and D212 stand).** D212 gave an import
`context` and said it belongs with the language and the base, which D171 takes; the description of `placementFrom` said
context is not taken. Measured on the code before this: a PowerPC VLE image imported with `vle` 1 everywhere, and another
image of the same code opened with `placementFrom` naming it, came back with no `context`; and an ELF imported with `TMode`
stated and nothing else could give it to no image, refused as an import that stated nothing to take.

- **Context is taken where the call states none,** as the others are: what the call states wins, and an empty list takes
  none, as an empty plan does. `placement_taken` names `context` when it was taken.
- **A context range taken is checked against the image taking it,** as one stated is (D212) and as a plan's range is (D171):
  one that holds none of the image's memory refuses the import, and nothing of that image is imported.
- **An import that stated a context alone gives it.** The refusal of one that stated nothing names the four: `whose import
  stated no languageId, baseAddress, memoryPlan or context`.
- **The identity is unchanged** (D123): a context taken is the import the same context stated by hand names. As for any
  field, a call that states none opens an image's first import whatever context that has, so an empty list given to an
  image whose first import took a context opens that import.
- Unpublished: `placementFrom` and `context` are new in this release.
- **What holds it:** `ContextRegisterIntegrationTests` on the VLE image: another image placed from its import takes `vle`,
  names `languageId`, `baseAddress` and `context` as taken, imports three instructions and decodes them as VLE, and a third
  image given an empty list takes none and imports one; a range taken that holds none of an image placed at `0x1000`
  refuses and leaves one entry in the store; and an ELF's `TMode` alone is taken. `ImportPlanIntegrationTests` reads the four
  in the refusal. Red on the code before this: no context on the second image, no refusal at `0x1000`, the ELF's import
  refused as giving nothing, and the refusal's three.

## D244 — a kept bench's JVMs, and a test's, write their temp files and crash reports each in a folder of its own

**Accepted (amends in D232 the bullet "What a kept bench's servers write, judged against cold", and in D230 the bullet that
the servers a test starts put their temp files in the suite's home; B69 in [`../bridge/decisions.md`](../bridge/decisions.md)
gives each started JVM its folder).**

- **What a kept bench's servers write.** The launch jar stays as D232 has it. Each JVM a start runs, kept or cold, writes a
  crash report in a folder of its own in the launch folder, which goes with its dispose and stays with a report, and on
  Windows its temp files there too, Ghidra's cache files among them, so that none is in another JVM's temp folder, where a
  Ghidra load deletes them. Ghidra's user folder is still where every JVM writes it. Three benches' pairs and their cold
  twins, started at once on one empty launch folder, left there while the pairs ran the one jar and a folder for each of
  the six kept JVMs, the cold twins' gone with theirs, and the jar alone once the pairs were disposed.
- **The suite's home.** On Windows a server a test starts with a launch jar takes its folder in the launch folder as its
  temp folder, so its temp files are not in the suite's home: the launch folder is the user's own where the test names
  none, and a folder left there goes with its server's dispose, or at a start a week later. A host that is killed disposes
  none of its JVMs, and the tests end their raw MCP server by killing it: run on the user's launch folder, `JvmDeathTests`
  left five JVM folders there. So that server is given a launch folder in its test's own folder, which goes with the
  suite's home, and the same run left none; the MCP servers the SDK's transport starts, which end on their own, left none
  either way.
- **What holds it:** the speedup's G8 test, `Kept_pairs_and_their_twins_started_at_once_add_no_path_that_two_servers_write`,
  red with the folders kept past their JVMs, where the cold twins' folders were still there; and B69's tests.

## D245 — a stopped replay sweep resumes in place as the run it was, and writes the whole run's verdicts

**Accepted (supersedes D216's bullet "A stopped sweep can be finished from its log", and in D232's bullet "Every take's
record" its last sentence, on `GHIDRASHARP_REPLAY_SWEEP_UNFINISHED`).** A stopped sweep was finished by a second run of the
list that variable wrote, and the two runs did not make one. Measured with no JVM, through the sweep's synthetic take, on
the code before this: four rows, the first refusing its last call so that its P0 awaits a partner, the run cut after that
row; the list held that row again beside the rows not reached, so the stopped run's records joined to the list run's held
two row records of it, a set break against the run that was not cut. The stopped part never wrote its TSV or `.model.tsv`,
which a run writes at its end, and a new run given the stopped TSV emptied its record file at its start.

- **`GHIDRASHARP_REPLAY_SWEEP_RESUME`, naming a stopped run's TSV, resumes that run in place.** The run it resumes is the
  one it is: the log's first line names the commit, the seed, the list by its sequences, the servers and the order seed,
  and a resume that differs in any is refused naming it, as is one whose tiers schedule another population. A seed left
  unset is the stopped run's.
- **What it reads.** A torn last line of the log or of the record file, which a stop in the middle of a write leaves, is
  taken off its file. Each record seeds what its take gave: a row's outcome, a twin, a canary's cold reference, and each
  row whose P0 awaits its partner, judged when that partner ends. A row whose partner ended before the stop and that has
  no P0 record gets it, and the twins and canaries already taken count in the run's verdict.
- **What it takes.** Each row with no row record, the partners the log or the rows' refused calls schedule among them, and
  each twin with no record of its own; a twin's or a canary's record finishes no row. The log goes on after a `resumed`
  line and the record file after its last record, so one record file holds one row record for each sequence, and the
  comparison of a resumed whole run with another run is D232's, unchanged.
- **The whole run's TSV and `.model.tsv`** are written at the resumed run's end, from every row, those recorded before the
  stop among them.
- **A fresh run refuses a TSV whose record file holds a run's records,** naming the resume, so the same command run again
  after a stop does not empty them.
- **A finding closed by evidence.** A field row said a stopped sweep could not be finished from its log: its rows' verdicts
  left out P0 by the partner and the layout model's reading, partners ran only at the end, and the log named no commit.
  Each was closed before this: the first line names the commit (D216), partners run ahead of the rest, each row line
  carries its whole verdict with the partner its P0 awaits and a `P0` line follows, and D232 added the list. What was left
  is what this entry closes: the list run's second record of a row, and the TSV a stopped run never wrote.
- Rejected: a better list. A second run of any list writes its own log and records and judges its own rows alone, so its
  records and the stopped run's never make one run's.
- **What holds it:** `ReplaySweepIntegrationTests`' record tests, which start no JVM. A run stopped as it takes the partner
  of a row whose P0 awaits it, with a torn line at its record file's end, then resumed, cold and kept, holds the records of
  the run never stopped, compared under D232's rules with no set break and the one P0 record, and writes that run's TSV and
  `.model.tsv` byte for byte; kept, a twin taken before the stop finishes no row and the canaries' references are not taken
  again. A resume with another seed, commit, list, servers or order seed, or another population, is refused naming it, as
  is a fresh run on that TSV, and the records stay as they were. Red on the revert of each: rows taken again (two row
  records of the stopped row), the waits not seeded (no P0 record), the torn line kept (the next record glued to it), and
  each refusal taken out. With real JVMs, a cold list run of the 25 named rows stopped after 9 rows by ending its test
  host, then resumed, took the 16 rows left and 3 partners, and its records agreed with an uncut run's: 28 rows in both,
  none differing, no set break, and 4 P0 records each their own records' verdict.

## D246 — a check a variable opts into by naming its input says in its skip what the variable names

**Accepted (adds to D216 and D232, whose checks run only when asked).** `Prerequisite.OptIn` skipped a check its variable did
not turn on with the words `runs only with <variable>=1`, which is right for a switch, as `GHIDRASHARP_REPLAY_SWEEP` is, and
wrong for a variable that names the check's input: `GHIDRASHARP_REPLAY_SWEEP_COMPARE` names two record files and
`GHIDRASHARP_REPLAY_SWEEP_RETAKE` a run's TSV and a row, and set to 1 either fails on a file that is not there.

- **An overload names what the variable names,** and the two checks take it: `The comparison of two runs' records runs only
  with GHIDRASHARP_REPLAY_SWEEP_COMPARE naming the cold run's record file and the kept run's, the path separator between
  them`. Each check's refusal of a value of the wrong shape says the same words.
- **The skip stays a skip in a strict run,** as every opt-in's does, and inside the helper `PrerequisiteTests` holds every
  skip to.
- `GHIDRASHARP_REPLAY_SWEEP_RESUME` (D245) gates no check of its own: the whole sweep reads it, and that test opts in by
  `GHIDRASHARP_REPLAY_SWEEP`.
- **What holds it:** `PrerequisiteTests` runs both checks with their variable unset and reads each skip naming what its
  variable names, with no `=1` in it: red with the overload's words put back to the old ones, and with the retake's check
  calling the old overload.

## D247 — the replay sweep's rebuild holds itself to importing, so a harness step it skips fails every take

**Accepted (adds to D232's bullet "What holds it", whose harness mutants reached the cold twins as well as the kept rows).**
A rebuild is one step of the bench that both modes share: a cold row, a kept row and its cold twin each end their live
half, delete the store entry and open the image again. A mutant of that step changes them alike, so the inline twins agree
with the rows they stand beside, and the row records differ only against another run's. Measured on the bench before this,
with the store entry's delete skipped: a kept list run of the 25 named rows passed, its 28 rows breaking nothing, its 25
twins and 6 canaries each equal to the take beside it.

- **The rebuild's invariant is its own.** The entry is gone before the open, and the open's reply says it imported;
  else the rebuild throws, naming which, and the take is an error row. An open of the live program, or of an entry left in
  place, would replay on what live left.
- **So a harness mutant of the rebuild fails every take.** The same list run with the delete skipped, and with the
  rebuild reusing the live program, its sessions not ended and no new ones made, each gave 25 error rows of 25 cold, each
  naming the entry still there; kept, every take erred, the canaries' cold references, the fresh pairs' canaries and the
  twins taken meanwhile, and the run stopped as three fresh pairs in a row failed before their first row. Unmutated, the
  kept list run passed, 25 twins and 6 canaries equal.
- **The bench's own guard on a second dispose goes.** It ended each session manager once because a second dispose threw;
  since D240 every dispose returns the manager's one end, and the bench disposes it as any caller does. The guard's test,
  a cold stall's kill and the bench's end, stays, and now holds D240 through the bench: red with D240's single end
  reverted, on `ObjectDisposedException`.
- **What holds it:** the mutant runs above, as D232's harness mutants are held; `ReplaySweepIntegrationTests`' test of a
  cold stall's single end, which starts no JVM.

## D248 — the tests that start the installed dist refuse one that is not of the sources the tree holds

**Accepted (amends D237, whose check guarded the argfile's build alone; D165's check of a dist at pack time stands).**
D237's record is of the classes `writeServerArgs` compiled, and the tests that start the source build check it. Two classes
start the dist `installDist` lays instead, `ServerLaunchPathTests` and, through the tool it packs, `ToolPackageTests`, and
neither checked anything but that the dist was there: after a source edit and `writeServerArgs` alone, or an edit not
committed, which the pack's check by commit does not see, they ran the dist of before it with nothing said.

- **`installDist` writes the same record beside the dist,** `build/install/ghidrasharp-sources.sha256`, outside the folder
  the packages take, so none carries it. It is never up to date either: an edit that compiles to the same classes leaves
  the jar, and the installed files, as they were.
- **A test that asks for the dist recomputes its record,** through `RepoLayout.Dist`, as `RepoLayout.ArgFile` does for the
  source build, and fails, strict or not, naming which build: `the dist in server/build/install was built from other
  sources than the tree holds`, or that `server/build/install` holds no record. One command makes both builds again and
  both refusals name it, `cd server && ./gradlew writeServerArgs installDist`.
- Rejected: saying in `CLAUDE.md` which build the check guards. A rule a reader keeps by attention leaves the defect D237
  fixed in the other build.
- **What holds it:** `ServerBuildTests`, each case on a copy of the sources and of one build's record alone: an edited file,
  an added and a deleted one named for each build, and a missing record named for its build. Red with the dist's check
  reading the argfile's record, which the copy for the dist lacks. A server source edited with no rebuild: the four tests
  of `ServerLaunchPathTests` passed on the stale dist with the dist taken unchecked, and each failed with the dist's
  refusal naming the file with it checked; the source put back, they passed.

## D249 — `placementFrom` takes a context only under the language of the import it names

**Accepted (amends D243's bullet "Context is taken where the call states none"; the rest of D243 stands).** A context is
values for the fields of one language's context register, and D243 took the named import's wherever the call stated none,
whatever language the call stated. Measured on the code before this, on a PowerPC VLE image imported under
`PowerPC:BE:64:VLE-32addr` with `vle` 1 and another image opened with `placementFrom` naming that import: stating
`PowerPC:BE:64:VLEALT-32addr`, whose register has a `vle` field too, the open took `vle` 1 under that language; stating
`x86:LE:32:default`, it was refused naming the context entry `vle`, which the call never stated, with no word of
`placementFrom`.

- **Context is taken under the language that import was made in:** where the call states no `languageId`, and so takes that
  import's or leaves both to their containers, or states the one that import was made in, stated or its container's. Under
  another one stated, no context is taken, and `placement_taken` does not name it.
- Rejected: naming `placementFrom` in the refusal alone. Under a language whose register has a field of the same name
  nothing is refused, and the import sets that field with only `placement_taken` to say so.
- Left as it is: two containers whose loaders choose different languages, neither stated. The language a container comes to
  is known only after its import, so its context is taken as D243 has it, and a register without the field refuses the
  import naming the entry.
- Unpublished: `placementFrom` and `context` are new in this release.
- **What holds it:** `ContextRegisterIntegrationTests` on the VLE image: an open naming that import and stating
  `PowerPC:BE:64:VLEALT-32addr` takes no context, names `baseAddress` alone as taken and imports one instruction; one
  stating `PowerPC:BE:64:VLE-32addr` again takes `vle` 1, names `baseAddress` and `context`, and imports three. Red with the
  language's condition taken out, on the first open's `vle` 1.

## D250 — the replay sweep's rebuild refuses an open that imported nothing, as a mutant of its own shows

**Accepted (adds to D247's bullet "What holds it", whose two mutants each stopped at the rebuild's first check).** D247's
rebuild checks that the store entry is gone before its open and that the open's reply says it imported. Both its mutants
left the entry in place, so no run had seen the second check fail.

- **A third mutant reaches it:** the rebuild deletes the entry and opens the image, then opens it again and keeps the second
  reply, which answers from the program already open and says no import. A cold list run of four named rows gave 4 error
  rows of 4, each `The rebuild's open of the image imported nothing`. Kept, every take erred, the canaries' cold references,
  the fresh pairs' canaries and the twins taken meanwhile, 13 records each naming it, and the run stopped as three fresh
  pairs in a row failed before their first row.
- **What holds it:** the mutant runs above, as D247's are held.

## D251 — a JVM's death told after it happened names the crash report the JVM left, by its full path

**Accepted (adds to D44's bullets on the next call and on an open and a close, and to B69's "The report is named" in
[`../bridge/decisions.md`](../bridge/decisions.md), which named the report under a call and at a start alone).** A JVM that
crashes between calls writes its report in its own folder as one that crashes under a call does (B69, B70), and the next
call, the close and `list_programs` said nothing of it: `JvmDeath` held the exit code and the last output, whose words name
the report by a path relative to where java ran, and `GhidraServer.CrashReport`, which the death under a call read, was
internal. Measured on the code before this: a writable program with one edit, an `hs_err_pid1.log` put in its JVM's folder
and the JVM killed; the next call's refusal and the close's reply named no report, and `open_program`'s `jvm_death` and
`list_programs`' `last_jvm_death` had no field for one.

- **`GhidraServer.CrashReport` is public,** beside `ExitCode`, `LastOutput` and `KilledFor`: the report in the JVM's own
  folder by its full path, or null. It stays readable after the dispose, which keeps a folder that holds one.
- **`JvmDeath` carries it,** read where the death is noticed, as the counts are. The next call's refusal and the close's reply
  add `Its crash report is kept at <path>.`, the words of the death under a call and of a start that fails;
  `open_program`'s `jvm_death` and `list_programs`' `last_jvm_death` carry `crash_report`. `close_program` answers in words
  and has no field.
- **The journal's `jvm_death` line is as it was.** It is a format in the field (D222), and a path to a file a start removes
  once it is a week old is no record.
- **What holds it:** `HonestLossTests`, with that planted report, for the next call, an open and a close, and
  `list_programs` after the first two; and its positive control, a real crash between calls: a script's thread throws, after
  the script has answered, an exception `-XX:AbortVMOnException` names, and the next call names the JVM's
  `hs_err_pid<pid>.log` in its folder, which `GhidraServer.CrashReport` gives after the session's dispose of the dead server.
  `JvmFolderTests` reads `CrashReport` after a dispose. Red on the code before this: the three refusals and replies with no
  report, and `crash_report` absent.

## D252 — the block lists of `find_bytes`, `find_values` and an empty `find_strings` take what the rows leave under the ceiling

**Accepted (amends D242's bullets "Beside the rest of the reply" and "`searched` stays as walked"; D102 stands).** D242 cut the
rows to what the rest of the reply left under the ceiling, and the rest listed every block the server walked and skipped, as
many as the program has, about 60 characters each: some 800 blocks filled the ceiling alone, and past that the rows' room
was negative and the first row was kept anyway. An empty `find_strings` lists in `blocks_without_strings` every loaded
block that holds no string, the same way. Measured on the code before this, over a fake server: 1,000 matches beside 2,000
walked and 2,000 not loaded blocks gave 264,330 to 264,453 characters, each tool, with and without `runs`, and an empty
`find_strings` beside 2,000 blocks 126,792, where a host shows 50,000 whole.

- **The rows keep their room,** `SizeCut.RowsChars`, the first row whatever its size, as many as beside one block.
- **The lists take what the rows leave under the ceiling,** in order: `skipped_uninitialized`, `skipped_not_loaded`,
  `skipped_mapped`, then `blocks`. A search that finds nothing says nothing of a block it skipped, so the skipped lists are
  what an absence rests on, and the walked list is the first cut. Each keeps its first entries in the server's order,
  which is address order; once one is cut, each later one keeps none. A list cut short has `<list>_total` beside it, how
  many it holds, as `pointers_total` is beside `define_pointed_functions`' rows (D220).
- **`bytes` and the counts stay as walked:** `bytes` counts every block walked, listed or not, and `searched_strings` every
  string read.
- **A reply that fits is unchanged,** with no total in it.
- **`blocks_without_strings` is cut by the same helper,** `SizeCut.ListsFitting`, beside the rest of `find_strings`' reply,
  with `blocks_without_strings_total`.
- Unpublished: neither `find_bytes` nor `find_values` was in 0.7.0, and its `find_strings` had no `absence`.
- **What holds it:** `SearchToolsTests` over a fake server: 1,000 matches beside 2,000 walked and 2,000 not loaded blocks, each
  tool with and without `runs`, a reply within 50,000 characters with as many rows as beside one block, `bytes` as sent,
  `skipped_not_loaded` its first blocks in order with its total, and `blocks` empty with its total; an empty `find_strings`
  beside 2,000 blocks within it, its first blocks with the total; and controls of 20 blocks that keep every block and say no
  total. Red on the code before this with the sizes above; the controls passed there.

## D253 — the suite's starts that name no launch folder run in its home, and so does Ghidra's cache

**Accepted (amends D244's bullet "The suite's home"; D230 stands).** D230 points the temp variables at the suite's home,
and the launch folder is no temp folder (B55, B69): a start that named none took the user's own, `ghidrasharp-launch`
under the local application data, so a run of the suite wrote jars and its JVMs' folders there, and each start ran B69's
removal of what had aged there, beside the user's own servers. An MCP server a test starts as a process, with no
`--launch-dir`, makes sure of its jar there in its launch check at its start. On Windows, Ghidra keeps its cache of
unpacked archives in `LOCALAPPDATA`, which it reads from the environment, and every JVM there used the user's. Measured on
the code before this: a run of seven classes wrote a jar of the tree's source build in the user's launch folder; a run of
81 classes, with the launch folder already the suite's, left the user's launch folder as it was and rewrote the
`cache.map` of the user's Ghidra cache at its end; and the three tests below failed, on the start's default being the
user's folder, on a spawned server's launch check naming it, and on `LOCALAPPDATA` being the user's.

- **`LaunchJar.DefaultFolder` gives an override first,** the internal `LaunchJar.DefaultFolderOverride`, which the suite's
  temp fixture sets to `launch` in its home before any test and clears at its end, so a start that names no folder keeps
  its jar and runs its JVMs there, and the folder goes with the home. `LaunchJar.UserFolder` is the user's own, which the
  test of the default names, and the default where nothing set the override.
- **An MCP server a test starts as a process is given `--launch-dir`** with that folder, through
  `SuiteTemp.McpServerArguments`: the override does not reach another process. A test that names a folder of its own keeps
  it, as `RawMcpServer`'s in its test's folder (D244) and the published copy's do.
- **The fixture points `LOCALAPPDATA` at the home too,** beside the temp variables, so a JVM a test starts keeps Ghidra's
  cache there. .NET reads the user's folder on Windows through the shell, not the variable, which is why the launch folder
  takes the override.
- Rejected: an environment variable the client reads, a public name for a test's need; and a launch folder named at each
  start, which a test written the usual way leaves out, as D230 found of the temp folder.
- No release carries it: the override is internal, and nothing but the suite sets it.
- **What holds it:** `SuiteTempTests`: a start with a fake java that names no folder runs java in a JVM's folder in the
  suite's launch folder, its jar there, after reading the default as that folder; an MCP server a test starts names the
  suite's folder, from `--launch-dir`, in its launch check; and a JVM opening an image leaves Ghidra's cache in the home,
  after reading `LOCALAPPDATA` as the home. Each red on the revert of its part, with the failures above. A run of 13
  classes that start servers naming no launch folder, spawn MCP servers or start fake javas, 177 tests, left the user's
  `ghidrasharp-launch` and Ghidra cache as they were, and nothing else of the run under the local application data.

## D254 — the maintainer guide says how one run takes the touched classes, and what its build leaves running

**Accepted (adds to D231, whose settings hold the builds the suite runs).** Two habits of a run of the touched classes were
known only to whoever had found them: that one `dotnet test` takes the classes as several `--filter-class` options, and that
the script around it turns off what a build leaves running.

- **Several `--filter-class` options are an OR** in xunit.v3's runner on Microsoft.Testing.Platform, as its help says, so
  the classes a change touches run as one command and one process. A run with seven options ran each of the seven
  classes, 253 tests, the count of each class in its report.
- **A script that builds and runs the tests sets `MSBUILDDISABLENODEREUSE=1` and `DOTNET_CLI_USE_MSBUILD_SERVER=0`, and
  builds with `-p:UseSharedCompilation=false`,** the three `CommandLine` sets for the builds the suite runs (D231). After
  such a build no MSBuild node and no compiler server was running.
- Rejected: a `Directory.Build.rsp` at the root with the switches, which would reach every build of the tree, a
  contributor's own among them, for a need of a script's.
- **What holds it:** the two sentences in `CLAUDE.md`, each true by the run above.

## D255 — a test takes its server from one helper and its session manager from one factory

**Accepted (adds to D230 and D253, whose folders a start takes wherever a test builds it).** Seventeen classes besides
`ToolBench` read `JAVA_HOME`, `GHIDRA_INSTALL_DIR` and the argfile themselves, with nine wordings of the skip, and 38
statements in 22 files made a session manager by hand, one of them because `ToolBench.OpenAsync` took a language and a base
and no memory plan. A change to how a test's servers start, as a kept bench's lease, had as many places to reach.

- **`TestEngine` holds each server a test starts:** `Real`, the source build on real Ghidra; `Stub`, that build for the stub
  engine; `Dist`, the installed dist; `ReleasedOlder`, 0.7.0's server; and beside them `Ghidra`, `Java` and `McpServer`, for
  a test that brings a server build of its own, runs java with no server, or starts the MCP server as a process. Each checks
  what it needs by one `Prerequisite.Require` and says it in one message. `RealOrNull` serves a fixture that builds before
  its tests ask, and its tests skip with `Real`'s message.
- **`ToolBench.NewSessions` builds every test's session manager,** on an engine, a store and a journal, the resolver the
  temp folder's unless one is named; an overload puts the store and the journal in a work folder. It is the one place a run
  can route the servers sessions start.
- **`ToolBench.OpenAsync` takes a `PersistStore.ImportSpec`,** a memory plan among what it names, and `StoredValueJoinTests`
  opens through it. `ToolBench.RealEngine` goes: its callers take `TestEngine.Real`.
- Left as each was: what a test checks beyond the server, Ghidra's own binaries for `McpSessionTests` and a `javac` for the
  JVM target, each its own `Prerequisite.Require`.
- **What holds it:** the 81 classes whose files change or that call what changed, run as one command under the strict flag
  before this and with it: 967 tests and 968, every test of the first with the same outcome in the second, 0 failed, and
  44 skipped in both, each a row of the replay sweep, which runs only when asked (D216). The one more is D253's cache test,
  which landed between the two runs and passed.

## D256 — the suite runs a serial core alone and every other class in parallel, three of them holding servers at once

**Accepted (adds to D230 and D255, whose folders and factory each parallel test takes as its own).** Every class that started
a server shared one collection with parallelization off, `Ghidra servers`, so the suite ran 65 classes one test at a time after
the rest, though most of them only open an image they wrote, in a work folder, store and journal of their own, and read what
the tools answer.

- **The serial core is one collection,** `SerialCore.Name`, with parallelization off, which xUnit runs alone once every other
  collection has ended. It holds the classes that change what the whole process sees (its environment, its folder), kill
  processes, hold locks or time what they start, or launch packages: 21 of the 65, by a reading of each against those marks,
  the replay sweep among them, and the three unit classes that set `GHIDRASHARP_SERVER_DIR` or the strict variable, whose two
  collections it replaces.
- **Every other class runs in parallel,** as xUnit runs a class that names no collection, and one that starts servers takes
  `IEngineGated`: each of its tests holds a slot of `EngineGate.Engines` while it runs, three slots, for a machine of 32
  threads and 64 GB. A class holds one slot however many servers it starts, and a class fixture that keeps a server between
  its class's tests holds its class's slot as long as it lives, so no holder waits on another and the gate cannot deadlock.
  45 classes take it: the other 44 of the 65, and `DataImportReferencesTests`, which had started its server beside everything.
- **Two checks stop a class written the usual way.** `TestEngine` refuses a server to a test outside the core whose class
  holds no slot, naming the class, before it checks a prerequisite; `SerialCoreTests` reads the test sources and refuses a
  change of the environment, of the process's folder or of the default launch folder in a class outside the core, but in the
  suite's own fixture and in a core class's fixture.
- `--parallel none` runs the whole suite one test at a time, the serial run below.
- Rejected: an assembly-wide thread cap, `MaxParallelThreads`, which bounds collections, the unit tests' among them, and
  not servers; a gate taken at each server's start, which deadlocks once three tests that each hold one wait for a second;
  fixed lanes of collections, which one slow class unbalances; and xUnit's before and after hook for the gate, which is
  synchronous, so every class waiting there would block a pool thread.
- **What holds it:** `SerialCoreTests`: a gate of three keeps a fourth class waiting until a class that entered twice has
  left twice, red with the second entry made to wait; the refusal, red with it removed; and the scan, which finds
  `ServerPoolTests`' changes and none outside the core, red with `StartupIdentityTests` moved out of the core, naming its
  three. The whole suite at the commit that made the split, strict: one test at a time, 1,979 tests, 1,935 passed and 44
  skipped, each a row of the replay sweep, which runs only when asked (D216), in 69 min 52 s, the machine at 0 to 4% CPU
  before it; split, the same 1,979 with the same outcome each, in 37 min 40 s, the machine at 0 to 6% before it. Its
  parallel part took 23 min 10 s, where six of seven samples found three JVMs and 8 to 68% CPU, and the core the last
  14 min 32 s. The 276 tests of the core's 24 classes overlapped no other test, by the start and finish times of the
  xUnit report.

## D257 — every session manager the tests make comes from `ToolBench.NewSessions`, as a test of the compiled tests holds

**Accepted (amends D255's bullet "`ToolBench.NewSessions` builds every test's session manager", which was not so when it
was written).** Eleven methods still made a session manager themselves: `PlacedBench`'s, whose benches serve
`ContextRegisterIntegrationTests`, `PointedFunctionsIntegrationTests`, `StructBench`'s classes and the replay sweep;
`JournalBench.Sessions`, which `CachedProjectTests`, `ClearDataTests` and the five journal classes take; the benches of
`AsImportedTests`, `ImportPlanIntegrationTests`, `KilledSaveTests`, `ProgramIdentityTests`, `ReplayIntegrationTests` and
`SecondImportTests`; and `OlderServerStartTests`', `ByteRangesTests`' and `SessionManagerDisposalTests`'. A change routed
through the factory, as a kept bench's lease or a launch folder, reached none of their servers, and the maintainer guide's
sentence that the factory is the one place a run routes them was false.

- **Each takes it from the factory,** with the open count, the resolver, the environment and the client it had: the factory
  needed nothing new.
- **`SessionFactoryTests` reads the compiled tests** and refuses each method but `ToolBench.NewSessions` that constructs a
  `SessionManager`, naming it. It reads the IL, not the source, because a target-typed `new(...)`, the form ten of the eleven
  wrote, names no type there, and a lambda and an async method construct in the IL as any method does. It finds the
  factory's own construction too, or fails, so a reader that saw nothing cannot pass.
- An MCP server a test starts as a process makes its own session manager in that process, which no factory of the tests
  reaches; D253 hands it the suite's launch folder by its arguments.
- **What holds it:** `SessionFactoryTests`, red on the code before this naming the eleven, and red with `PlacedBench`'s own
  construction put back, naming it alone. The 23 classes that build through those methods or read the test sources, run
  as one command under the strict flag before this and after it, gave the same outcome to each of their 310 tests, 44 of
  them skipped both times, each a row of the replay sweep, which runs only when asked (D216).

## D258 — the `launch` check asks the launch folder for a JVM's folder as a start does, and says where java then runs

**Accepted (amends D195's bullet "The `launch` check, on every system", which asks the client as a start does: the client
cannot be asked this).** A launch folder that holds the jar need not be writable (B55), and in one that takes no new
folder a start makes the JVM none and runs java there (B70). The check said java runs in a folder of each JVM's own there,
or, under a launch folder of 238 characters or more, that the JVM's folder takes its crash report, and a reader who acted
on it looked for the report or a dump in a `jvm-` folder that was not there. Seen at the landing gate of the second tails:
with a rule denying the user new folders in the launch folder, `server_info` still answered `ok` in those words.

- **The check makes a JVM's folder in the launch folder and a file in it, as a start does, and removes them,** under a name
  a start gives, so that one it cannot remove goes with those a start removes a week on. Where either is refused, `ok` says
  that java runs in the launch folder itself with no folder of its own, writes its crash report, its replay file, a dump
  and a file a script names relatively there, takes the temp folder of the MCP server's environment, and that a
  `--launch-dir` this user can make a folder in, and of at most 237 characters where that one is longer, runs each JVM in a
  folder of its own.
- Rejected: a member of the client that says whether a start would make the folder. The MCP server sees the client's
  public surface only, and the fix adds no public name; the test below holds the check to a start instead.
- **What holds it:** `ServerDiagnosticsTests` with the access rule `ServerLaunchTests` uses, which compares the check with
  a start of a java that records where it runs, under a launch folder just below its root and one of 238 characters, and
  without the rule as a control; and the launch folder holds only the jar after each. Red on the code before this in both
  rows with the rule, on the check's words, after the start had run java in the launch folder.

## D259 — the suite's home holds the two folders of Ghidra's cache that JVMs starting at once race to make

**Accepted (amends D253's bullet "The fixture points `LOCALAPPDATA` at the home too"; D230 stands).** Since D253 a run of the
suite starts with no Ghidra cache, as `LOCALAPPDATA` names its fresh home. A JVM builds Ghidra's file cache on its first
import (`FileSystemService.java:155-173` in Ghidra 12.2's `Base`), and the cache's constructor makes its folder and the
`new` folder in it by a check and then a make (`FileCache.java:87-89`):

```java
if ((!cacheDir.exists() && !cacheDir.mkdirs()) || (!newDir.exists() && !newDir.mkdirs())) {
    throw new IOException("Unable to initialize cache dir " + cacheDir);
}
```

`File.mkdirs` answers false for a folder that exists, so a JVM whose check finds no folder and whose make finds the one
another JVM made in between throws, and its project's creation fails with `RuntimeException: Failed to init global cache
<home>\ghidra\fscache2`, the error inside it naming the same folder. rc.3's release check at fd544d56 met it in its cold
whole sweep: the first row, as six benches made their first projects at once on the empty home, was an error row in
those words. Ghidra makes the `ghidra` folder above the two, and its `packed-db-cache` beside them, so that a folder
another process made passes.

- **Shown before the fix.** On Ghidra's own class: six threads that meet at a barrier and each construct the cache on one
  fresh folder threw in the first round, five of the six, and in 199 of 200 rounds; twelve threw in 200 of 200. With the
  two folders made first, none threw in 200 rounds of six or of twelve. Through the suite, without the folders, 91
  rounds on fresh homes in 12 minutes, 54 of six first creations at once and 37 of twelve, all passed: between whole
  JVMs the race is rare, which is why the guard below reads the folders rather than waiting for it to happen.
- **The suite's fixture makes `ghidra\fscache2\new` in the home** as it makes the home, before any test runs, by
  `SuiteTemp.PrepareGhidraCache`, which a test calls on a home of its own. Ghidra reads the two folders, made empty, as an
  empty cache: it makes neither, finds no entry, and stamps its maintenance there as in folders of its own. Ghidra takes
  its cache folder from its `application.cachedir` property first, then from `XDG_CACHE_HOME`, and only then from the
  platform: `LOCALAPPDATA` on Windows, which names the home, and `/var/tmp` elsewhere, outside the home, where nothing is
  made (`ApplicationUtilities.java:199-224` in Ghidra 12.2's `Utility`). With either of the first two set the cache is
  not in the home, and the guards below fail on its cache map missing there, naming the home.
- **Why a kept run never met it:** before any bench starts it takes its canaries' cold references one at a time, and the
  first of those JVMs made the folders alone. A kept run resumed with its references recorded takes none first, and could
  have met it.
- Rejected: a retry of a creation that fails so, which leaves the race standing; a first start alone before the others,
  which costs every run a start and has to stand at every place servers start at once; and the cache folder named to
  each JVM by Ghidra's `application.cachedir` property, which moves a duty into `TestEngine` and gives the cache another
  shape than a machine where Ghidra has run holds.
- The tests change alone: servers that a user starts at once on a machine where Ghidra never ran can meet the same
  error, which a second try passes.
- **What holds it:** `SuiteTempTests`. On a fresh home of its own given the two folders, after one JVM creates a project
  there with analysis, the folders directly under the home's `ghidra` and under `fscache2` are those two and
  `packed-db-cache`, any other failing the test by name, so that a folder a newer Ghidra makes there is read before it
  can race; and `packed-db-cache\cache.map` stands, which only a JVM that kept its cache in that home writes, as six
  homes listed whole showed. Red with `new` renamed in the list, naming the `new` Ghidra made; with `fscache2` renamed,
  naming that; and with the JVM's `LOCALAPPDATA` pointed at another folder, on the missing cache map. The fixture keeps
  the folders it made at its start, and a test holds that record against the list and each folder's standing in the
  suite's home: red with the fixture's call taken out, alone and with a JVM opened first, which made the folders itself.
  Six first creations at once on a home given the folders pass, a smoke that fails without them only by chance. D253's
  cache test ends on the suite's cache map in place of its `ghidra` folder, which the fixture now makes: red with its JVM
  pointed away from the home, where the old end passed.

## D260 — the replay sweep serves its rows from kept JVMs unless its switch says cold

**Accepted (amends D232's sentences "then runs kept behind `GHIDRASHARP_REPLAY_SWEEP_SERVERS`, cold by default. Cold stays
the default and the judge until the maintainer's word on kept as the sweep of record, which waits on a release check's
comparison of a cold and a kept whole run" and its "Rejected: kept as the default now"; the record's `servers` field,
`GHIDRASHARP_REPLAY_SWEEP_COMPARE` and `GHIDRASHARP_REPLAY_SWEEP_RETAKE` stand as they are).** The maintainer's word,
2026-12-19, after rc.3's release check compared a cold and a kept whole sweep at fd544d56 and one sample seed on six
benches: 5,432 rows in each, one differing, which was taken again three times cold and three times kept, all six clean,
and ruled cold noise, D259's race; the cold run took 3 h 03 min and the kept one 1 h 04 min.

- **`GHIDRASHARP_REPLAY_SWEEP_SERVERS` unset or empty serves kept,** as `kept` does; `cold` serves cold, and any other
  value fails the whole sweep before a JVM starts, naming the variable and both values, as before. The reading is a
  member that takes the variable's value and starts nothing, called at the whole sweep's entry alone: the named rows and
  the guards pick their servers in code, and none reads the variable.
- **A stopped run resumes only at the commit it ran at** (D245 refuses another), where the switch reads as it did then,
  so no run crosses the change.
- **The cold whole sweep and the comparison are called for again** by a change to the kept host or its stand-in, to the
  record or its digest rules, or by a new Ghidra version. A release check names the switch on each sweep it runs, kept and
  cold, so that none rests on the default, and runs it with no other sweep variable than those it sets.
- **A landing that touches the switch checks it by a list run** of the 25 named rows in each mode, through
  `GHIDRASHARP_REPLAY_SWEEP_LIST`: a file of the sequences `ReplaySweepIntegrationTests.Named` holds, one a line, as it
  spells them (`StructBench.Sequences`' ten names, then fifteen sequences of letters), and the run adds each row's partner
  itself. The whole sweep stays a release candidate's (D216).
- **What holds it:** a record test of `ReplaySweepIntegrationTests`, which starts no JVM: unset and empty serve kept,
  `cold` cold and `kept` kept, and other spellings are refused naming the variable and both values. Red on the old
  default, where unset served cold, and with the refusal taken out. A list run of the 25 named rows with the variable
  unset logged `servers kept`, and its records hold 28 rows kept, the 25 and 3 partners, and 4 P0 records, beside 25
  cold twins, 12 kept canaries and the canaries' 2 cold references; with `cold` it logged `servers cold`, and its records
  hold the same 28 rows cold and 4 P0 records. Neither broke a property.

## D261 — a replay takes a name Ghidra computes for what it is, and a refused pin of a name is a row

**Accepted (amends D86's paragraph "A default name can hold the address's space", whose rule knew no name but `FUN_` and
the line's own address, and D84's bullet "A rename to the name a symbol already has now sets its source to
`USER_DEFINED`", for a name of source `DEFAULT`).** `define_function` journals the name that stands after the call,
whatever the caller gave. Of a stub that only jumps away Ghidra makes a thunk, and a thunk nobody named has no name of its
own: Ghidra computes one from its target at each read and stores none, `thunk_FUN_` and the target's address while the
target has no name either, and the target's name once it has one, with source `DEFAULT` both times
(`FunctionSymbol.doGetName` in Ghidra 12.2's `SoftwareModeling`). The fold took such a name for one the caller gave. A wet
replay found it standing, wrote it again to make it the caller's, and Ghidra refused that: "Can't change between DEFAULT
and non-default symbol". That write stood in no `try`, so the pass ended there and nothing after the line was replayed, on
a program that had lost nothing as on one whose JVM was killed with edits behind that line, while the dry run called the
line `existing`. A field report.

- **A default function name behind `thunk_` is no stated name, whatever address it holds.** Nothing is then wanted of the
  line but its function: one that stands is `existing`, and a missing one is made with no name. The address in the name is
  the target's, which the line does not give, so it is not compared with the line's as D86 compares that of a `FUN_` name;
  the form is asked for whole instead, `FUN_`, the address's space where Ghidra prints one, and hex digits, four at least,
  as Ghidra prints no address in fewer. `thunk_main` and `thunk_FUN_add` stay names somebody gave.
- **A name of source `DEFAULT` that equals the journal's is `existing` and is not written.** That is a stub of a function
  that has a name, or of an import, whose name the line holds: the program computes it, and there is nothing to pin.
- **A stub nobody named is `existing` for its `define_function` line, whatever name the line holds.** The line holds the
  name the stub read then, and the stub reads the one its target has now. `define_function` keeps no caller's name on a
  stub: Ghidra's `CreateFunctionCmd` looks for a thunk first and makes it without the name given with the call, which is in
  neither the reply nor the journal. So the name in such a line is one Ghidra computed, or the name of a label that stood
  on the stub before the call, which becomes the thunk's own and which the line holds. Where the line is a
  `define_function`, the standing name's source is `DEFAULT` and the function forwards to a target, nothing is written.
  Without it the pass gave the stub its target's old name as the caller's own, counted that `applied` with no row, and the
  stub no longer followed its target. A `rename` line on a stub is written as before: there the caller did name it.
- **Elsewhere the write that pins a name stays, and a refusal of it is a `failed` row** of reason `rejected_name` with the
  server's words in `detail`, after which the pass goes on, as at the other write of a name. A server that died still ends
  the pass.
- **What `define_function` journals stays as it was.** The journals in use hold such lines, so the fold needs the rule
  whatever a later build writes.
- **Rejected: a `DEFAULT` source alone as `existing` on a `define_function` line.** A function a line gave a name, which
  analysis finds again as `FUN_` on a rebuilt project, has that source too, and gets its name back.
- **Rejected: asking the journal for the target's earlier names,** and writing the line's name where it is none of them. Two
  stubs were still given the older name, counted `applied` with no row. One jumps to another stub nobody named: once the
  function behind both was renamed, the `rename` line is at that function's address and not at the second stub's. The
  other's target was renamed by a script, which no line records, and kept that name under `keep_program`.
- **Known limit: a name of the stub's own is not written where a stub nobody named stands.** Two lines hold one. A line
  whose function was no thunk when it was made holds the caller's name, and a line made on a stub that had a label holds
  the label's. On a rebuilt project a label is back only where a `rename` line gave it. One a script put there is in no
  line, so the stub reads its target's name, the line counts `existing` from the second pass on, and no row says that the
  line's name is not there. Before this rule the second pass wrote that name. Seen in the review of this change.
- **What holds it:** `HonestLossTests` kills the JVM behind a saved stub and four edits, one a rename of its target: a wet
  replay brings the four back, and after a save each replay, dry and wet and under both `onConflict` values, finds every
  line `existing`, while the stub reads its target's name with source `DEFAULT`. `ReplayIntegrationTests` replays such a
  journal twice into a rebuilt store, with the target renamed and not. Both were red before this. With the rule on `thunk_`
  and the look at the thunk both taken out the first is again, and the second where the target was renamed; either of the
  two alone keeps them green.
  - `ReplayIntegrationTests` holds the rest on stubs made after their target had a name. One beside a comment no save
    reached is red with the check of the source taken out, on one `failed` row of reason `rejected_name` with the comment
    back, and with the `try` out too on the refusal that ends the pass. No kept test holds the `try` alone: with it out
    and the rest in, every test here is green, as no journal is known that brings that write to a refusal, and the
    recorded runs with the source's check out as well are what showed it. One whose target was renamed since, reached
    straight and through another stub, and one whose target a script renamed, under both `onConflict` values, are red with
    the look at the thunk taken out. A function that is no stub gets the name its line gave back, red with any name of
    source `DEFAULT` taken for the program's own; and a `rename` line names a stub, red with that line taken so too.
  - `MarkupFoldTests` holds which thunk names are stated ones, red with the rule out and with it widened to any name behind
    `thunk_`.

## D262 — a copy's `prior_markup` counts what a save reached after the copy was taken

**Accepted (amends D167's bullet "A copy's `prior_markup` is worded against the program it was taken of", and D197's
"Not held" wording for edits made after the taking).** A copy's note counted the edits with no save after them as what the
copy does not hold. The journal is the project's, so once the holder saved, that count was zero, while the copy, taken
before the save, still lacked every one of them. An `open_program` with `snapshot: true` of a program whose snapshot is
open returns that same copy, so a reader who opened it again to see the holder's work read old markup under a note that no
longer said it was behind. A field report.

- **The copy is told by the time it was taken, `taken_at`.** An edit, a script run or a run of `analyze` is in the copy if
  the first `save` line after it, before any `writable_open`, is at that time or before it: a `save` line is written once
  the save is on disk, so a save whose line stands by then is in the copy.
- **A save under way as the copy was taken, and a `save` line with no readable time, count as not in the copy.** The copy
  can hold the first, where its files landed before the copy and its line after. The note may so call held work lacking,
  and never lacking work held.
- **One line of the note counts what was saved since, the three kinds together,** and says how a newer copy is had:
  `close_program` and another open for a snapshot, another open for a separate copy. It stands only where the count is
  above zero, and not on a copy as imported, whose note says that none of it is in the copy.
- **"No process held the project as the copy was taken, so they are gone" is said only of edits made by then.** One made
  after it is another process's that opened the project since, and takes the wording of a holder that could not be told.
- **Known limit: the two times are two clocks' where the holder runs on another machine,** as in D158.
- **Rejected: the journal's length at the taking in place of its time.** The copying starts again when a save falls into
  it, and a length read before the first try is then older than the copy.
- **Rejected: a snapshot that is open taken again at the next open.** The open would end the copy under whoever reads it,
  and its `program_id` would mean another program from one call to the next.
- **What holds it:** `HeldProjectTests` opens a snapshot over an edit its holder has not saved; the holder makes another,
  saves both and makes a third: the snapshot opened again, the same copy, counts two saved since and one never saved, and
  after `close_program` a newer one holds the two and says nothing of them. Red before this, where the note had no word of
  the two. `MarkupSummaryTests` holds the rest with no JVM, each red on its own revert: a save at the copy's very time is
  held, and one under way or with no readable time is not; script runs, analyses and what a replay wrote are counted, and
  what went with a JVM or stands above a new import is not; and an edit made after the taking is not called gone.

## D263 — over a volatile range the decompiled C can still leave out a read and shorten a mask

**Accepted (adds to D204, whose two shapes stand).** The texts on `volatile` said that nothing the code reads or writes in
such a range is lost from the C. D204 measured two shapes, a loop that waits on a register and a write from a function that
never returns, and the sentence went past them. A field report on SuperH code showed two where the C says less than the
code does.

- **A read whose value the code does not use can be absent from the C, with no warning.** On a peripheral a read alone can
  change the device, as where a status register has to be read before it is cleared, and there the C shows the clearing
  alone. Which reads go depends on how the code reaches the register. On a hand-written SH-2 image, one at an offset from
  the address the code loads is gone, by a displacement in the instruction as by an addition before it, and one straight at
  that address stays, as an assignment to a variable nothing uses.
- **A mask can be printed as its lowest bit.** `x & M`, with `M` loaded from memory and the result written to a volatile
  byte, was printed as `x & 1` for each odd `M` tried and as `0` for each even one. Ghidra's `DecompInterface` called with
  no server between prints the same. This one is known from that report alone: a routine of the same description on the
  hand-written image, a register byte read, masked with `0xf7` from the pool and written back, prints the mask whole. So the
  changelog's known issues name it, and the tool's own text does not.
- **The texts say what holds:** no value is assumed there, so a loop waiting on a register keeps its body and the code after
  it, an unused read can be absent, and the sequence of accesses is taken from `listing`. None says that writes stay, but
  for the shape D204's test holds.
- **Rejected: a warning in `decompile`'s reply where a function reads a volatile range.** It would stand on every function
  that touches a register, whether the C left anything out or not.
- **What holds it:** `ImportPlanIntegrationTests`, on a third routine of D204's image, which reads a register at an offset,
  uses the value nowhere and clears it: the listing has the read, and the C names the register once, in the write, and
  warns of nothing. Red with the routine's read put straight at the loaded address, where the C names it twice. The
  waiting loop's `return` is in the C with the range volatile and not in the control.

## D264 — the `launch` check fails a launch folder a start refuses, and makes no folder itself

**Accepted (supersedes D258).** D258's check made a JVM's folder in the launch folder itself, because the client answered for
the jar alone, and read `ok` over the two launches in which java ran in the launch folder. A start now refuses both, and
`GhidraServer.PrepareLaunchFolder` makes a JVM's folder and removes it ([B71](../bridge/decisions.md)): so the client's answer
covers the folder, by the public call there was, and what D258 rejected, a new member of the client, is not needed.

- **The check asks the client and nothing else.** It is `ok` in one sentence, that java runs in a folder of each JVM's own in
  the launch folder, or `failed` with the folder, what chose it and the client's words for what is wrong, and the remedy
  `--launch-dir`, which on Windows names the length a start takes. Both `ok` texts for java in the launch folder leave.
- **The tool decides by no limit of its own.** The remedy's 234 is in its words alone, as the MCP server sees the client's
  public surface only, and a test holds that number to the one a start's refusal gives.
- **What holds it:** `ServerDiagnosticsTests`, each row compared with a start. A launch folder of 234 characters is `ok` and
  the start runs java; one of 235 is `failed` in the words of the start's refusal, and the remedy names the length the
  refusal names. A launch folder that holds the jar and that an access rule keeps from taking a folder is `failed` as the
  start is refused, the same folder without the rule is `ok`, and each holds the jar alone after the check. Red, each for
  its cause: the remedy's number left at 258; a check that passes any folder of up to 258 characters; and a
  `PrepareLaunchFolder` that returns after the jar, where the check read `ok` over a start that was refused.

## D265 — the suite's home is given no folder of Ghidra's cache

**Accepted (supersedes D259's bullets "The suite's fixture makes `ghidra\fscache2\new` in the home" and "The tests change
alone", and in its "What holds it" the fixture's record of what it made and the homes given the folders).** The server makes
the two folders itself now ([B72](../bridge/decisions.md)), so the duty has one home, and the suite runs on what a user has:
a home where no Ghidra ran.

- **`SuiteTemp.PrepareGhidraCache` goes,** with the list of the folders, the record of what the fixture made and the test of
  that record. The fixture still points `LOCALAPPDATA` at the home (D253).
- **The tests of the cache's folders are a class of their own,** `GhidraCacheFoldersTests` in the serial core, each on a home
  given nothing. The one that reads the folders after a first import now takes what the server made from the home itself,
  between the start and the import, and holds no list of its own.
- **Six first creations at once stay a smoke.** Without the folders they fail by chance alone (D259), so that test cannot be
  seen red on demand, and its comment says so.
- The one server the suite starts that makes no such folders is release 0.7.0's, in the serial core, where no other start
  meets it.
- **What holds it:** `GhidraCacheFoldersTests`, as B72 has it, each test on a home given nothing, and `SuiteTempTests`,
  whose JVM keeps Ghidra's cache in the suite's home as before.

## D266 — `survey_program` counts the decoded instructions no function holds, by run, and says they are a lead

**Accepted (adds to D199 and D201, by D224's rule).** `survey_program` counted undefined bytes that decode as code
(D201), and nothing counted the code the listing holds in no function's body. `decompile_all`, `function_fingerprints` and
`list_functions` go by functions, so such code is in none of their replies, and none of them says that any was left out. The
count could be had only by taking the instructions of every fingerprint row from those `instruction_census` counts.

- **`instructions_outside_functions` is in every survey,** 0 included, and above 0 **`code_outside_functions`** stands beside
  it with `runs`, `samples` and `note`, as `misaligned` does beside its count (D199).
- **The count is of instructions, and the samples are the starts of the ten longest runs,** longest first, a tie by the lower
  address, each an address `listing` reads from. A run is instructions one after another that no function holds (B73), and
  `runs` says how many there are. Ten sampled instructions would be ten neighbors of one routine. Every other count of the
  survey samples its ten lowest, and so did this one at first: seven of the ten were padding on the library below, and all
  ten on an image of forty runs of one `nop` below a routine of 62 instructions, 61% of the count and in no sample.
- **It is a lead, and the note says so:** "A lead, not a verdict: each run is instructions the listing holds one after another
  in no function's body. A routine nothing calls at a known address looks like this, and so do data something decoded as code,
  padding between functions that was decoded, and code a function jumps to that its body leaves out. samples gives the starts
  of the longest runs, longest first. listing reads a run from its start, define_function there makes it a function, and until
  then decompile_all, function_fingerprints and list_functions leave it out." The count is of what Ghidra's listing holds, with
  no judgment of ours on which it is (D224).
- **The last two readings are what filled the count on a real library.** One of 16,108 functions for 64-bit x86 has 3,040 such
  instructions in 905 runs: 838 runs are one `INT3` each, 48 start where a function's own flow goes, with 1,508 instructions,
  and 19 are neither. The number is that of a census of the listing less the instructions of every fingerprint row. The note
  named the first two readings alone at first.
- **The import's reply does not carry the count,** though it makes the same walk: the survey is where a program is taken
  stock of.
- Rejected: ten sampled instructions with no runs, as above.
- Rejected for now: a kind of `flow_gaps` that lists every run. Nobody has asked for more than ten, and a kind can join later
  and breaks nothing.
- **What holds it:** `GraphToolsTests` holds the fields, the note and their absence at 0, red with the object given at 0.
  `FlowWalkImageTests` holds the note's last sentence on a run beside one function: `listing` reads it from its start,
  `list_functions`, `function_fingerprints` and `decompile_all` have the one function, and after `define_function` at the run
  each has both; red with the run made a function by the fixture. It holds the two readings the note gained as well: an `int3`
  decoded between two functions of an x86 image is a run, and so is what a jump through a register goes to, which analysis
  follows and decodes while the function keeps the body it had; both red with the look-up of the holder taken out. The counts
  themselves are B73's.

## D267 — an `anchors` reply with no row says what it looked in, and a call from code no function holds is a row

**Accepted (adds to D62, by D31's second rule; D59 stands).** An `anchors` reply with no row had `matched_targets` and the
targets' counts, and no word of what a reference is made of. Whether nothing calls the API, or its callers sit where no
reference is recorded, was the reader's to know, where `xrefs`, `find_strings`, `find_bytes` and `find_values` each say in
`absence` what they looked in. A field report: the reply does not say that undecoded code was left out.

- **`absence` with `scope`, in one of two texts,** as `find_strings` has two. Where no name matched, no reference was looked
  up, and the names are what was searched. Where names matched and nothing refers to them, the references the program records
  are, and the text says what makes none: bytes nothing has decoded, which `find_undefined_code` sweeps for code, and a call
  through a value analysis did not resolve, which `flow_gaps` lists as `unresolved_call_site`.
- **A call from code no function holds is a row,** with no `containing_function`, and the text says so: a reader who hears
  that references come from decoded code must not take that for code in functions (D59).
- **Only a reply that looked at every match says it,** the first with nothing more to come. On a later page, or with targets
  still to look at, the rows can be in another reply.
- **The description says what makes no reference,** for a reply with rows can lack callers for the same two reasons, and such
  a reply carries nothing more (D31).
- Rejected: the two counts themselves in every reply. They cost a sweep of the undefined bytes and a walk of the listing a
  call, for what `find_undefined_code` and `flow_gaps` answer when asked.
- Rejected: a count of the rows with no `containing_function`. Nobody has asked for one.
- **What holds it:** `GraphToolsTests` holds the two texts, red with no `absence` given, and none on a reply with a row, on
  either page of 250 targets with no reference, or past the end, red with the rows alone asked for. `FlowGapsIntegrationTests`
  has two calls to one function on Ghidra, in decoded code no function holds and in bytes nothing decoded: the first is the
  one row, with no `containing_function`, and `define_function` at the second makes two; red with the rows no function holds
  left out. There `find_undefined_code` lists the undecoded call's run, and a call through a register has no reference and is
  an `unresolved_call_site` of `flow_gaps`, as the text says.

## D268 — `find_values` names the shorter stored forms of one value beside its matches too, at one place in the reply

**Accepted (amends D207's bullet "The words on what is not found": where the forms stand, and when they are given).** A value
a load widens from a shorter word is searched at that word's size, and D207 named those forms in `absence`, so with no match
alone. A value the program stores whole in one place and as a shorter word in another answered with its one match and no
word of the other: one match read as every place the value is, and the code that loads the shorter word was missed. A field
report.

- **`shorter_forms` stands at the top of the reply,** with matches and without, for one value that has any. It moves out of
  `absence`, which keeps `scope` and `stored_form`: one fact at one place, on a tool no release has published.
- **The description says what the forms are beside matches:** this search did not read them, and a shorter word can match
  inside a match listed here, since the low bytes of a value stored whole are that word.
- **A range gets none.** One whose two ends share their upper bytes has a shorter range that a load widens to it, as one
  value has a shorter word; the field names a word to search with, and a caller of such a range shortens it as the
  description says a value is stored.
- **The forms come from the value alone,** with no call to the server. On a small constant they stand on most replies, three
  entries at most.
- Rejected: a second list beside the matches with the one in `absence` kept. One fact would have two places.
- Rejected: searching the forms too and counting them. That is two more walks of the memory a call, for an answer one call
  away.
- **What holds it:** `SearchToolsTests` holds the one list with a match and with none, and an `absence` of two fields, red
  with the forms given on an empty reply alone; and none for two ranges, one sharing its ends' upper bytes, and for a value
  nothing shorter widens to, red with a range taken as its lowest value. `Sh2ImageTests` has `ffff8000` stored whole and,
  apart from it, as the word a `mov.w` reads: the search for it gives one match and names `0x8000` at size 2, and that search
  finds the word and the low half of the match; red as the first.

## D269 — a text that holds half of a surrogate pair is refused naming its option, ahead of the SDK's reading of the call

**Accepted (extends D16 and D241, whose filters never saw such a call).** JSON's grammar takes `"\ud83d"`, half of a
surrogate pair with no other half, and JavaScript's and Python's serializers write one for a text cut in the middle of an
emoji. No string holds it as UTF-8, and .NET's JSON refuses to write it. The SDK reads a call's parameters by writing them out
and reading them back, ahead of every call filter, so such a call was answered with a JSON-RPC error, code -32603, "An error
occurred.", naming neither the tool nor the option: sent to the server before this change, the text of a comment, one entry
of a list, a field of a struct's entry and a script's argument each came back so. A field report, of a comment.

- **An incoming message filter, `LoneSurrogate`, stands ahead of that reading.** For a `tools/call` whose parameters cannot be
  written out it finds the first text at fault among the arguments, in the order the call gives them, leaves an empty text in
  place of each, so that the call can be read, and leaves the place among the message's items, which the SDK hands on to the
  call filters.
- **`HoldToSchema` refuses it, first of all it refuses,** so the answer is a tool result with `isError` true, as of every other
  refusal of an option (D229), and the tool never runs: `'comment' cannot read option 'text': character 1 of it is \ud83d,
  half of a surrogate pair with no other half`. The character is counted from 0 in UTF-16, as `find_bytes` counts it in its
  own refusal and a client's string is indexed. In a list the option is `'args[1]'`, and inside an entry `'name' in
  fields[1]`.
- **A name that holds the half cannot be told back:** `'comment' was given an option whose name holds half of a surrogate
  pair; it takes ...`, with the tool's options, and inside an entry `an option in fields[1] whose name ...` with the entry's
  fields, as the other refusals list them.
- **Only a call that cannot be written out is looked into.** A look into its arguments indexes their names, which throws where
  an option is given twice, and such a call binds the last value and is answered as it was.
- **It is of every tool and every text,** so a new tool needs nothing.
- **D103's sentence "A lone surrogate is refused for the same reason" was true of a direct call alone.** No call over the
  protocol reached that refusal of `find_bytes`. It stays, as the decoder's status has to be answered for.
- **Known limit: a half in an object that gives a name twice, or in anything that object holds.** Such an object cannot be
  looked into, so the half stays in it and the call is answered as before, with the bare error. That is an option given twice
  among the arguments, wherever under them the half stands, in an entry of another option too; and an entry that gives a field
  twice and holds a half itself, even where another half was found beside the entry. A name given twice in an entry that holds
  no half hinders nothing.
- **Known limit: a client whose serializer writes U+FFFD for the half, .NET's among them,** sends a text that says nothing of
  it, and the text is taken as sent.
- Rejected: an `McpException` thrown by the message filter itself. It is answered as a JSON-RPC error, another shape than every
  other refusal has.
- Rejected: the check in each tool. The call never reached one.
- **What holds it:** `LoneSurrogateTests` over a real server process and its stdio, since the SDK's own client writes U+FFFD:
  eight places and halves with the whole sentence, red with the message filter's registration out, where the JSON-RPC error
  comes back; every place where any tool's schema takes a text, read from `tools/list`, red with top-level options alone
  looked at; a name at fault, among the options and in an entry, with the next call answered, red with that object's
  exception let out; and a whole pair and an option given twice, each answered as before. The last is red only with every
  call looked into and the walk's own patience with a name given twice taken out too: with that patience a walk of every call
  changes no answer there, and the look at whether the call can be written out keeps it off the calls that need none.

## D270 — `transfer_markup` lists every matched function on request, after the rows of the markup, and its page ends where its size does

**Accepted (adds to D148 and D192, whose rows stand, and follows D242).** A pass matches the functions of two builds, and its
rows are of markup alone: a matched function with no name and no comment, or whose markup the target holds already, was a
number under `source_functions` and no row. So a reader who wanted to know where a function of the old build is in the new
one had no answer from the pass that knew it. A field report.

- **`includeMatched`, false when omitted, adds a row for each matched function that no other row of the pass is of:** kind
  `function`, outcome `matched`, `source`, `target` and `function`, with `matched_by` and `matched_through` where a second
  evidence made the match. Those whose markup the target holds are among them: listed alone, the ones without markup would
  still leave a function with no row either matched or not.
- **An option and not the default.** D147's measured pair of builds matched 1,116 functions. The rows a caller has to act on
  are tens, and the default list is theirs.
- **They come after every other row, in the source's order,** so the rows to act on stay on the first pages.
- **Outcome `matched` is no bucket of names and comments.** The six buckets count what they counted, these rows count under
  `source_functions`, and the note says so.
- **They are true of a pass that writes too.** A later page is a whole pass of its own, which finds what the first wrote as
  existing: a function it named is then a matched row, so the pages of one list are read with `dryRun` true.
- **A page of rows ends where its size does,** before `limit`, with `next_offset` the first row left off, as D242 ends a page
  of matches: the rows take `SizeCut.RowsChars`, 40,000 characters, which leaves under the ceiling more than the note and the
  counts take, some 6,000 on a pass that reached its end. It holds for every row of the tool, since a comment is as long as
  somebody wrote it. A page of 1000 rows of matches was 111,804 characters, where a host shows 50,000 whole.
- Rejected: only the pairs that carry no markup. One condition fewer, and the pairs whose markup the target holds stay
  untold.
- Rejected for now: the pairs as a file, one pass for the whole list. Its format would be contract from its first release
  (D222), and nobody has shown a need for it.
- No field says what the target holds at the pair, and so whether markup could go the other way: nobody asked.
- **What holds it:** `MarkupTransferTests`: of four functions, one with a name to carry, one with nothing, one whose name the
  target has and one unmatched, the second and the third have `matched` rows when asked, dry and wet, and every other row
  and count stays as without them, red with the rows taken from functions without markup alone; the rows come after a
  carried name and a function left behind, and one of two twins names its callee, red with a row added where its function is
  met; and 1000 pairs at `limit` 1000 come in pages within 50,000 characters, each starting at the row the last left off,
  with a page of 20 whole, red with the count's cut alone. `TransferIntegrationTests` has two real builds: the pair that
  carries nothing by both entries, one pair by callees and one by call sites, and none without the option, red with the option
  dropped on its way into the pass; and the function a wet pass wrote to is a matched row in the pass after it.

## D271 — `iat_slot` is the address of an import's slot, and `xrefs` on it gives what reads it

**Accepted (corrects D21's finding that the slot answers nothing "forever, for every import", and the half of D2 that calls
`resolved_address` the import's address in its library).** D21 fed `xrefs` the value the tool prints as `iat_slot`, got no
reference, and wrote into three texts that the slot answers none. That value was no slot: the server sends what Ghidra records
as the import's address, and for a PE that is not bound Ghidra's loader records there what the file holds in the slot, the
offset of the entry with the import's name. So a published field named for the slot held another number, and the texts beside it
told a caller not to try the one address that does answer.

- **`iat_slot` is the slot's address.** The server finds it from the reference the loader made (B74), so an import by ordinal
  has its slot as one by name does, and a store analyzed before this needs no new import.
- **`iat_slot` is absent where an import has no slot,** in place of 0.7.0's `""`: a value nobody observed is absent (D31). An
  ELF import has none here: its linkage table points at the placeholder the loader makes, not at the import.
- **Of several slots the lowest is given,** and the text says so. Every reference to the import is still reached through its
  `xref_address`.
- **`xrefs` on the slot gives the instructions that read it, and not the calls through a stub.** On a PE written for the tests
  these are the call through the slot, the jump through it, the load of an imported datum and the stub's own jump; the call to
  the stub is not among them. `xref_address` stays the way to the call sites, and the texts say so first.
- **No text names the type of those references.** Ghidra has two for them: `READ` for the call and the load, `INDIRECTION` for a
  jump. Fields of the file's header can refer to a slot too, as the one that names the table does to its first: those rows
  come from no function.
- **Rejected: a change of what `GhidraImport.ResolvedAddress` holds,** with no new field: a published member would change its
  meaning, and lose the library's own address, which a bound image has there.
- **Rejected: the slot found in the MCP layer** from the references to each import: a call per row of `imports`, which D21
  declined.
- **What holds it:** `PeImportsTests` on that PE: the slot of each of six imports, the one by ordinal among them, and what
  reads it; the lowest of three slots a script gave one import, the higher ones made first and two instructions below them
  referring to it by data references; and no `iat_slot` on an ELF's four imports. `McpSessionTests` on the decompiler
  Ghidra ships, a PE on Windows, where it once held that the slot answers nothing. `ToolsListTests` for the two texts. Red
  on the code before this, where the field held `00002090` for a slot at `00402004`, and on each edit of its own.

## D272 — a jump through an import's slot is a tail call, and counts among the calls

**Accepted (adds to D132, which put `tail_call` on the rows of `xrefs` and `anchors`, and to D183's groups).** A function
that ends in a jump through an import's slot hands control to the import and does not come back, as one that ends in a jump to a
function of the program does. The second read `tail_call` true and the first false on a PE: `tail_call` was asked of a reference
Ghidra types as a call, and it types a jump to a PE's import as a jump (B75). So a caller counting who calls an import by `is_call` and
`tail_call` missed every such function, and `function` with `detail` `calls` did not list the import at all.

- **`tail_call` is true of it, and `is_call` stays false,** as `type` and `is_call` are Ghidra's own. The text of `xrefs` says
  both cases and what is true of both, that control does not come back.
- **The second case is a PE's import, and the texts say so.** An ELF's stub jumps to the placeholder its loader made, and Ghidra
  types that as a call, `is_call` true, so it is the first case.
- **A stub that is one jump through the slot is a tail call too.** One rule, and the row says the truth. The call to the stub
  stays a plain call.
- **The grouped `xrefs` counts a reference among `calls` when it is a call or a tail call,** so `tail_calls` stays a part of
  `calls`, and such a jump leaves `jumps`.
- **`function` with `detail` `calls` lists what a tail call reaches,** and the import behind a stub so stands in the stub's own
  `calls`. An import only jumped to is no function, so such a row has no edge in `call_graph`, and `calls_into_no_function`,
  which counts calls to an address in memory, leaves it out; the reply's `scope` says so.
- **`call_graph` gains no edge.** Its edges are Ghidra's own list of what a function calls, which holds no such jump (B13 in the
  bridge log), and its texts say that a jump into another function is none.
- **What holds it:** `PeImportsTests`: the type and the three flags of every reference to an import called, jumped to and
  behind a stub, and of what reads two of the slots; the counts of five functions grouped; and the import and its site in
  `function`'s `calls`, with no edge, no count and the words of `scope` on it; and on an ELF each stub's jump, typed as a
  call, with `is_call` and `tail_call` true. Red with the external half of the server's rule taken out, and with `is_call`
  alone counted or listed.

## D273 — a name that is an import's is refused with its `xref_address`, and the texts say what `external_functions` leaves out

**Accepted (adds to D104, which says what is at an address no function holds, to D228, and to D33's two counts).** `imports`
hands out a name, and a tool that takes a function's name answered it with `no function found at name X`, as if the name were
nobody's: an import whose stub has its name was found through the stub, and the rest were not. `call_graph` and
`call_arguments` do take an import, by its `xref_address`, and the refusal did not say so. At the `xref_address` of an import
that is no function the refusal spoke of memory blocks and pointed at `memory_map`, which holds no import.

- **The refusal looks for the name among the imports, by exact name,** where a name was tried and no function has it. It costs
  one `ListImports`, on a refusal alone; where that call fails the first refusal stands. All six tools that take a function's
  name share the one place, so all six say it (D228).
- **An import that is a function is refused with the address `call_graph` and `call_arguments` take,** its library, and `anchors`
  as the way by name.
- **An import that is none is refused with `xrefs` and `anchors`,** as no call edge reaches it and `call_graph` would refuse
  its address too. The same words answer at that address, in place of those about a memory block.
- **Several imports of one name are each named** with library and address, 20 at most, as a path search names them (D58), and
  one that is no function is marked so. The refusal sends to `call_graph` and `call_arguments` only where one it names is a
  function, and to `xrefs` and `anchors` where one is none: the first two refuse every import that is no function, and where
  two libraries share a name or an ordinal and no code calls either import, both can be that.
- **Rejected: `call_graph` and `call_arguments` taking the name and going on,** as a path search's `target` does. It saves a
  call, and gives up D228's one way of reading a function's place, while the other four would have to refuse anyway.
- **`external_functions` counts the rows of `imports` whose `is_function` is true, and `total` there counts them all.** Neither
  count is wrong and neither text said so, and what `is_function` false means was said nowhere. On a PE written for the tests
  the rows without a function are the datum the code reads, the import nothing uses and the import the code only jumps to.
- **Rejected: a count of every import beside `external_functions`,** a field in two replies for what `imports` says at once.
- **An import called through its slot has its calls on record on an analyzed PE.** The notice of `call_arguments` and the guide
  said it has none, and the reply they stood beside gives the call and its caller there. The notice no longer speaks of an
  import, and the guide says that the call is on record.
- **What holds it:** `CodeToolsTests` on scripted servers: both wordings whole from each of the six tools, a name neither
  list has and a server that lists no imports keeping the first refusal, and several imports of one name, a function and
  none, none of them a function, and past the cut at 20. `PeImportsTests` on real Ghidra: the address a refusal gives is
  taken by `call_graph` and `call_arguments`, which give the function that calls through the slot; the three imports that
  are no function are refused by name and by address, and `xrefs` and `anchors` answer for each; and the two counts are 3
  and 6. `ToolsListTests` for the texts. Each red on an edit of its own.

## D274 — a callee where no instruction starts says what is there

**Accepted (adds to D108's `calls`, to D112, which names such a function only where a search ran out of edges, and to D200).**
Ghidra reads a pointer out of a table, takes the call through it as a call to what the pointer names, and makes a function there
of bytes nothing has defined yet, code or not. On a PE written for the tests a call through a pointer to a string does so, and
the string is defined data in the end, with the function on it. `function` listed that target among its `calls`, `call_graph`
had an edge to it, `unresolved_call_sites` said 0, and no field told it from a call to code. Where no function was made, an
empty walk advised `define_function` at it.

- **A field on the row, present only where no instruction starts, `data` or `undefined`,** the words `find_values` has for a
  code unit: `code_unit` on a row of `function`'s `calls` and of `call_graph`'s `path`, `to_code_unit` on an edge's row.
- **An import has none, nor the placeholder an ELF loader makes for one,** which is an import over again, nor an address with no
  memory, nor one inside an instruction.
- **It is asked through the description of the address,** a short call a target: in `function` for the first 100 places, which
  cost a call or two each already, and in `call_graph` for every callee of the page and every step of a `path` that is no
  import, once each. A place the server cannot describe loses this one field and not the reply.
- **Rejected: asking only of a callee no edge leads on from,** as one with a call out of it would have code. An edge says that
  something in the body calls, and not what stands at the entry: a function whose first instruction was cleared and typed as
  data while the rest of its body calls on has one, and so has a thunk by record on bytes nothing defines. `function` told
  both, and the edge's row said nothing.
- **`unresolved_call_sites` stays as it is.** Ghidra has a target on record, and the count is of calls with none.
- **The empty walk's notice says that a target that holds data makes no function,** as `define_function` refuses one there.
- **Rejected: what stands at each entry carried by `ListFunctions`.** It costs a wire field and a look at the listing for every
  function of the program, and does not serve `function`, whose target may start none.
- **Rejected: a count and a kind of `flow_gaps` for calls to no instruction.** It names call sites, and the question is what the
  callee is.
- **What holds it:** `CallGraphRepliesTests` and `FunctionRepliesTests` on an image with two computed calls a script
  resolved, one into a dword and one into undefined bytes, with a function at each and with none, beside four callees that
  are code; `CallGraphRepliesTests` on the two shapes an edge leads on from, in a walk and in a `path`; `PeImportsTests`
  on the call through the pointer to a string, as analysis makes it; `FunctionRepliesTests` on an ELF's stubs, whose
  placeholders have no `code_unit`; and `CodeToolsTests` on a server that can describe one callee of two. Each red with
  its lookup left out, the last with the failure let through.

## D275 — a call the engine refuses in a replay is a failed row, and the pass goes on

**Accepted (adds to D261, and supersedes its words "No kept test holds the `try` alone").** D261 turned a refused pin of a
name into a row. Three other writes of a pass stood in no `try`, the one that makes a function and the ones that set a
comment and a bookmark, and so did its reads of what stands at a place. A refusal of any of them left the pass: the tool
answered with the error, what the pass had written before it was in no report, and nothing after the line was replayed.

- **One `catch` stands around the dispatch of a line by its kind,** for every refusal but the server's death, which still
  ends the pass. The line is counted `failed`, reason `engine_refused`, with its `slot` and `wanted` and the server's
  words in `detail`, and the pass goes on. It covers the writes and the reads alike, and any call a later version adds
  there.
- **The inner `try` blocks stay,** as each gives a closer reason: `rejected_name`, `duplicate_name`, `unresolved_type`.
- **A refused write that makes a function counts as a write.** The server can answer such a call with a failure once the
  decoding is committed, as where no instruction stands at the address afterwards. The pass notes a write before the row,
  so that the program has unsaved changes and a close does not discard them unasked.
- **Rejected: a `try` at each of the three writes.** It leaves the reads out, and the next call somebody adds.
- **The cost:** on a server that refuses every call, a pass gives a `failed` row for each line, where it ended at the
  first.
- **What holds it:** `StandInEngineTests`, over an engine that is a fake, as no input is known that brings Ghidra to such
  a refusal once the address is described. For each refused call, the function's, the comment's, the bookmark's, the pin
  of a name and a read of comments, the line is one `failed` row with its reason and the server's words, the bookmark line
  behind it is `applied` and the pass is `completed`; a refused read says so in a dry run too. Red with the `catch` out
  for all but the pin, which is red with D261's `try` out alone, on `engine_refused` in place of `rejected_name`. After a
  refused `define_function` line and nothing else the program has unsaved changes and a close is refused, red with the
  note of the write out. That a server's death still ends the pass is held by no test.

## D276 — a replay takes the type steps in the order the program took them

**Accepted (amends D214's bullets "Each line a step" and "The store is judged before any write").** D214 replays the
`define_struct` and `set_type` lines in the journal's order, since each was taken live on what the lines before it left. A
line no save reached breaks that. The next session took its lines on a program without the lost one, and the program holds
what they laid. Replayed in the journal's order, the lost line and the lines after it met a program they were never taken
on. Seen on Ghidra, with the lost call in brackets and D216's letters:

- `R8 [R12] T0 I8`, a struct of eight bytes saved, its growth to twelve lost, then the struct laid at a place and an `int`
  right after it, and saved. The pass grew the struct first, the `int`'s clear then took the twelve bytes before it, and
  the saved struct data was gone. Every line was counted `applied`, dry and wet, and none `failed`.
- `R8 I4 [T0] I4`, an `int` saved, a struct laid over it and lost, the `int` laid again. The pass laid the struct over the
  saved `int` and took the last line for a repeat.
- `[IB] R8 T0 I8 R12 H` and `[IB] R8 T0 R12 I8`, a lost line before all the others, so that each of them replays. The
  first lost the struct data, and its dry run said `failed` for a line the wet pass applied; the second brought back
  struct data the session had taken off, and said `failed` in the wet pass alone.

What a replay does now:

- **The fold keeps two lists as it reads: the steps the program holds, and those it does not.** A `writable_open` moves
  each step with no save since to the second list, and an `import` moves all of them, each ahead of those that were there.
  A `save_attempt` with no `save` counts as held, since nobody knows. A `replay` line that says `completed` brings the
  second list back behind the first, unsaved until a save, but for the lines it names in `left`, which the program lacks when
  its pass ends, one it had held before among them: the lines the journal wrote after such a one stand without it, as a later
  session's do. At the end the second list follows the first, and that is the order the steps replay in. Where nothing was
  taken after the loss, as on a project rebuilt after its last session, no line moves.
- **The run of lines the program holds is looked for in the first list alone.** The journal says that it lacks the others. So on
  a project imported again every line is replayed, those too that come to nothing together, as data laid and cleared before the
  first type line, which counted `existing` where the bare program was taken to hold them. What stands at the end is the same.
- **A step of the second list is superseded where a line taken without it was laid on its bytes, or states its type again.**
  That line is the journal's last word there. The step is counted under `journal.superseded` and not replayed. A lost line of
  C source, some of whose types such a line states again, is stated with those kept as they stand. A line says nothing of
  another image base's: one address under two bases is two places, and a line of another base keeps its `other_base` row.
- **A superseded step still says what its word took, and that goes with it.** A lost line whose data it had taken, at its own
  place, at one its `old` names or in the bytes its `length` covers, is superseded too, and so on from that one. The program
  lacks that data as it lacks the line that took it, and once that line was no step nothing said why: the older one read as a
  line to lay, and a pass brought back what the journal had overwritten, which D186 and D214 do not let happen in a journal
  whose lines are no steps. Data the program holds is no lost line's, and stays. A line that only repeated another had taken
  nothing.
- **A step is left where data in its way is another line's word, whatever brought it to its turn.** The engine is asked at the
  step's turn, on the program as the steps ahead of it left it, what the step would take and what holds it back (B79). An item
  is in its way unless one of these holds:
  - it is at the step's own place, or the step's line names its place as taken;
  - no line of the journal explains it, which makes a conflict as at any step;
  - a line earlier than the step laid it, it starts before the end of the bytes the step's line says it took, and either it
    is no longer than its own line's `length`, or each type it is made of stands as the lines before the step stated it: so it
    stood, or was gone, when the step was taken;
  - a step behind this one says it takes it.
- **A step replayed in the journal's order meets what it met live, and the question changes nothing.** It is another matter
  where a type has another length by then: behind a type line the engine refuses, since a struct made later holds the type;
  behind one whose conflict keeps the program's layout; and for a line that waits for the one that makes its type. Such a step
  was laid at the length that stood, and took what the journal's later lines had typed beside it.
- **A step whose own value stands is `existing` where data is in its way.** Ghidra keeps its data at the length that leaves the
  other whole, and laid again it would only be the longer.
- **A step left writes nothing and is counted `existing`,** though the program lacks its value: what stands in its bytes is
  another line's word. It is asked again once the last step has had its turn, since a type line behind it can make that data
  shorter and another step can take it, and is laid in this pass where its bytes are bare; not where a later line was laid on
  them meanwhile, which is the last word there. A line that only repeats one the pass did not lay is left with it.
- **The `replay` line names in `left` each type line and `set_type` line the program lacks when the pass ends, whatever kept
  it back:** the rule above, a refusal, a conflict kept for the program, a place with no memory; a line whose data a step of
  the pass took with no word of it in its own line; and each line whose data the word of such a one had taken in its turn, as
  nothing that stays says why that is gone. The fold keeps them in the second list, behind what is taken from then on. Named
  only where the rule left them, the others counted as held, broke the run of held lines at every pass, and had each line
  behind them laid again. One it names whose data a later line's word had taken does not come back, whatever becomes of the
  later: it keeps its turn, gives way to a value no line explains, whose row is that of the line that speaks for the place,
  and is laid on trust alone, as told below, for a line behind it to take that data again.
- **The client keeps the journal's word and none of the engine's:** a line's place, its type's name, its `length` and what its
  `old` names. The lengths that data and types have, and what a type is made of, are answers of the engine at that moment. So is
  where a line's bytes end: `DescribeAddress` takes a length and answers `last_address`, in the call that already gives a line's
  address its print, as nothing can be added to an address where addresses count words (B16, B17). A read's `next_address` would
  not do, since memory with no bytes answers none.
- **A step laid because one behind it takes what is in its way is laid on trust.** Where the step behind then finds that done,
  as a clear whose data is gone, it is `existing`. Where it was left, refused, or a conflict kept for the program, the first
  is judged without it from there on, and the pass is rolled back and played again from its start. Each play so judges one
  more step alone, and the plays end. Of two steps that would each be left only because of the other, as in
  `I8 [R8] [T0] [X8] IB R12`, the first is laid.
- **Eight plays take a step on trust, and a ninth none,** so that no journal holds the program for long. In that play a step
  whose way a step behind would clear is left with a row of outcome `existing` and reason `order_unsettled`. Each pass starts its
  plays from nothing, so the note says that a replay of the same journal on the same program gives the same rows, and that one
  after either has changed can lay such a line.
- **A pass that ends as it began is rolled back, wet too.** Behind a line the engine refuses at every pass, and behind one
  whose conflict keeps the program's value, the lines were laid again each time and counted `applied`. Where the types and the
  places the pass touched stand at its end as before it, and no other line wrote, the lines it laid are `existing` and nothing
  is kept. Its other rows stand.
- **Rejected: the pass played in the client before the first write.** It needs the length of each type and what holds it, and
  took them from checks of the lines and from words of C source. Where that was wrong a pass took saved data and said nothing
  of it: at a struct that holds another by value, at a typedef with a body, at a comment between two words (D281).
- **Rejected: the dry run's half alone.** The two passes would agree on the first two sequences above, and both would lose
  the saved data.
- **Rejected: clearing what the later lines laid and replaying all in the journal's order.** It mends the order and not a
  repeat, and it has to refuse wherever a struct holds another by value.
- **Rejected: leaving a step wherever the store holds other data in its bytes before the first write.** A struct typed
  over field by field and lost came back with a line missing, counted `existing`, as the struct stood in the way of the
  second field until the first took it; and so did a project imported again with one line typed before the replay.
- **Known limits:**
  - A step left is counted `existing` as a line the program holds is, and no row tells the two apart.
  - A chain of more than eight lost lines, each laid on trust for the next, is not settled by any pass while the program and the
    journal stay as they are.
  - An earlier line's data made longer both before the lost line was written and after it counts as in its way, though that
    line had taken it: to know, the length its type had then would have to be worked out.
  - An import that no line of the journal records, as one another process made into the same store, is not read as one:
    the steps before it count as held by a program that lacks them.
  - A journal with no type line has no steps, and folds as D214 says.
- **What holds it:** `MarkupFoldTests` holds the order with no JVM: a lost line behind those taken without it, red with the move
  at `writable_open` out; the superseded ones, red with the drop out; the journal's own order where nothing was taken after the
  loss and where a completed replay brought the lines back, red with that return out; and a line a pass did not lay kept behind
  what was taken since, one a save had reached before the pass among them, red with `left` not read and with the held lines not
  asked of it.
  - `StructDefinitionIntegrationTests` takes the sequences above and others through the tools with a forced close as the loss.
    What a save held stands after the wet pass, and the dry pass says what the wet one does: red with the lost lines replayed
    where they were written, and with the question at the step's turn out. An `int` of a later session stays under a lost
    struct's bytes, red by the same edit.
  - What is in the way and what is not: lines lost together, and a project imported again with one line typed before the
    replay, come back whole in one pass, red with an earlier line's data always in the way, with the word of a step behind
    out, and with the length of an item in the way not asked. A type that holds the one made longer, by value, in a union, as
    an array, through a typedef, in C source, takes no later line's data, and a function pointer's parameter holds nothing:
    red with what an item is made of not asked, and with the first of those types alone asked.
  - Every step, whatever brought it to its turn: thirteen journals with a line no pass can land, a value or a layout no line
    explains, a pass that kept the program's value, and a line that waits for its type's own. Each took saved data that no line
    named. Red with a step asked only where a later line stands ahead of it, with a type kept back or refused taken to stand as
    stated, and with a line whose value stands laid again.
  - What a pass left is asked again: four journals whose data in the way goes in the same pass, red with the second asking out;
    and `left` names a line of each kind the pass did not lay, red with each kind's own naming out. A layout the replay laid is no
    foreign one to the next pass, red with a source checked alone and not around the types stated since.
  - What the journal overwrote stays gone: fifteen journals, three of them under both policies, whose program each later pass
    leaves as the first did, with nothing `applied`, dry as wet. In eleven of them a value that a later line's word had taken
    came back once that line was superseded, or named in `left`, and in one both of two lines kept back at one place had a
    row at every pass. Red with a superseded line taken out alone, with `left` naming a line whose data a step took unsaid
    and none whose data that one had taken, with such a one laid though no line behind it takes its data again, and with one
    set against a value no line explains. `MarkupFoldTests` holds which lines go with a superseded one, red by the first of
    these, and with a repeat read as having taken what it repeats.
  - The plays: a pass is played twice where the line behind a moved one is left or refused, and once where that line's word was
    done; red with the second play out, and with the clear whose data was gone taken for a line that laid nothing. A chain of
    eight lost structs, each laid on trust for the next, is settled by the eighth play and has no row, and one of nine has its
    rows at each pass until what holds the last one back is cleared: red with six plays, and with nine. A pass that ends as it
    began writes nothing, counts what it laid `existing` and leaves `unsaved_changes` false, red with the end not compared.
  - What a pass left the next asks for again: left behind a `short` typed there since, laid once its bytes are bare. Red with the
    `replay` line naming none, and with the fold not reading it. A line under another base keeps its row, red with the base out
    of the test of shared bytes. Of two structs one lost line states, the one stated again since stays as it is, red with both
    stated. A type line refused behind a layout that a line of the pass replaced names that layout (D277).
  - `AddressSpaceEdgeTests` loses a struct on an image whose addresses count words: it comes back beside an `int` typed past its
    end since, and is left for a `short` that its line never reached; red with its length added to its address.
  - `LostLineReplayTests` takes the eighty-four journals of `LostLineSequences.txt` on Ghidra and asks five things that need
    no model: dry says what wet does, row by row; a saved value stands after the wet pass, or a row names it; data typed
    since the loss stands, but where a lost line's own word is that it takes it; a lost line is back, or a later line or data
    its own word does not name is in its place, as the engine's preview tells; and a second dry pass finds nothing to apply.
    Fifty-six of them broke one on the replay before this decision, most by a loss with no row. One does with the lost lines
    replayed where they were written, as the question at each step's turn guards most of what the order does, eight with that
    question out too, and sixteen with a line left for data at its own place or that its own line names.
  - Beside the suite, 2,047 journals were taken live once, drawn at random, over types that hold types, or around the shapes that
    had broken an earlier build, and what Ghidra held was read before and after a dry pass and three wet ones. No saved value went
    without a row that names it, dry said what wet did, and no line was left whose bytes were bare. The second pass wrote again in
    three: in two a function is made where a lost clear had made room for it, which no type line decides, and in one the
    `define_struct` tool itself takes two statements of one source before it calls it unchanged.

## D277 — a replay's applied line that replaces a standing value has a row, dry as wet

**Accepted (amends D84's paragraph "Everything is compared before anything is written, by one rule" on what is said, not
on what is written).** By D84 a value the journal itself held earlier is written over with no conflict. Where the
journal's last word on a place is an edit no save reached, a pass so replaces a value a save did reach, and it counted the
line `applied` with no row, dry and wet: what a wet pass would replace could not be read before it. A field report.

- **An `applied` row of reason `value_replaced`,** with the members a conflict's row has: `kind`, `address`, `slot` on a
  comment, `current`, what stands, and `wanted`, what the journal lays, empty where the line clears a comment. The same
  row in a dry run, so the values are read before they go.
- **Given where a value stands that somebody or something chose:** a name whose source is not Ghidra's own `DEFAULT`, a
  comment's text, the note of a bookmark of that type and category, data of a type that says what its bytes hold, and a
  type's layout, told on the last line that states the type. Not given for a name Ghidra computes, for data that gives
  only a size, for code a clear takes again at every import (D187), for making a function, or for a superseded line, which
  is counted nowhere else. A `define_function` line that finds its function standing under another name replaces that
  name, and has a row.
- **What stood is what stood before the pass's first write, and it is replaced where it does not stand at the pass's end,**
  both read from the engine, in the pass that writes (D281). A pass lays data and takes it again on its way. So a `set_type`
  line's row waits until every type is laid: a value is told on the last line that took it, a pass that lays the same value
  again says nothing of it, and data laid again at the same type and another length is no loss.
- **Every value is named, however many.** The engine's words for what a type takes stop at eight and count the rest, so the
  row is made from the items themselves (B79).
- **No value goes untold beside a conflict.** Where the conflict's line is laid, its row names in `current` the journal's
  own values its bytes take beside the one no line explains, and a type line of several types each layout that goes. Where
  the program's value is kept, that line takes nothing, and a line behind it that does has a row of its own. A type line
  refused at its turn names in `current` the layout that a line of the pass ahead of it replaced.
- **Where a type line is kept back for the program, each type it states last stands as it was saved.** A line ahead of it that
  states one of them too is stated around it, or not at all: laid, it replaced a saved layout that the line kept back was to
  replace in its turn, and nothing said so.
- **A row of a type line names what that line decides.** A type it keeps as it stands, since a line taken without it states the
  type again, is no statement of it, and has no row there.
- **Rows of reason `value_replaced` come after all the others, and the note counts them,** so that the many of a rebuilt
  project push no row that asks for something off the first page, and a caller who reads only counts learns that there is
  something to read. No other row moves, an `applied` one of reason `no_symbol` among them, and a report that replaces no
  value is as it was.
- **Rejected: a row only for a value an earlier line of the journal wrote.** A name the importer or analysis gave, which a
  line of the journal holds as its `old`, would still go untold.
- **Known limit: two bookmarks at one address in two categories have two rows alike,** as a conflict's row names no
  category either.
- **What holds it:** `ReplayIntegrationTests` saves a value of each kind, loses a later one of each with a forced close,
  and reads five rows with exact values, dry as wet, and none for a comment on a bare place nor in a dry run after: red
  with the row dropped for any one of the kinds. It holds the note's sentence and the order of the rows, a conflict before
  the replaced name and the `no_symbol` row of an applied line where it was, red with either taken off and with the rows
  ordered by outcome; that a type over twelve saved values names each, as an applied line's row and as a conflict's, red with
  the items cut at eight; that a type which takes what the same pass laid replaces nothing; and that a clear on a rebuilt
  project names the `pointer` analysis typed there, where the test read no row before.
  - `StructDefinitionIntegrationTests` holds the steps: a value at the line's place and one elsewhere, a replaced layout,
    also where the line names a type the pass makes, and none for data the pass laid and took itself. Red with the row out
    of the step and out of the type line, and with what the pass laid counted as what stood. Its live sequences have no row
    on a rebuilt store, red by the same edit.
  - And the values beside a conflict: one the conflict's line takes, one the line behind it takes where the program's value
    is kept, one behind a line that an earlier version's pass did not lay and a later line repeats, and two layouts one type
    line states, one of them changed by no line. Red with the conflict's row made of the foreign value alone, or with the
    step's row out. With that line kept back, the other of its two types stands as it was saved, red with the line ahead of
    it laid; and a type a lost line keeps has no row of that line, on three journals where each pass wrote it again, red with
    every type of the engine's answer taken for the line's.

## D278 — over a volatile range a mask that also masks the status register is cut to its lowest bit in the C, and a test holds it

**Accepted (amends D263's bullet "A mask can be printed as its lowest bit", which knew the mask from a report alone; the
rest of D263 stands).** D263 left the mask out of the tool's text for want of a test: a register byte read, masked with a
value from the pool and written back prints the mask whole. What cuts it is the code around that access.

- **The routine, on a hand-written SH-2 image under Ghidra 12.1.2 and 12.2.** The condition bit is set by a test of a
  register. A loop reads a byte of the volatile range, by a displacement from a base the pool holds, and repeats on that
  bit. A 16-bit mask is loaded from the pool, which lies in a read-only range, ANDed into the byte read, and the result
  written back to the byte. The status register is copied out, ANDed with the register that holds the mask, and written
  back. A second loop with nothing in it repeats while the condition bit is clear. The status register is copied out again,
  and its low byte goes to the stack and back into the return register. The mask `0x55` is printed as `x & 1`, and `0x54` as
  `0` with the read gone from the C.
- **Eight controls print `x & 0x55`,** each the same routine with one thing changed: the same mask moved as an immediate; the
  status register masked by another register; no write to the status register; no first loop; no second loop; the second loop
  repeating while the condition bit is set; a long word through the stack in place of the byte; nothing through the stack. So
  the second loop's sense decides: the mask is cut where it repeats on a clear bit and whole where it repeats on a set one.
- **`listing` gives the address the mask is loaded from, not the mask.** The known issue said that `listing` shows the mask.
  The row of the load names the address in the pool and not what is there, which `read_bytes` at that address gives.
- **It is Ghidra's decompiler.** A script that makes a `DecompInterface` of its own, with Ghidra's default options, gets the
  same C at the store. The options have to be handed over: a `DecompInterface` given none does not read the pool's bytes as
  constants, so its C has neither the mask nor the register's address and says nothing of this.
- **The texts name the mask again:** the tool's text and `using.md` say that a mask loaded from memory can read as its lowest
  bit and where to read it, and the known issue also says where the cut was seen and under which Ghidra.
- **Not claimed:** that the range has to be volatile, that the code the report came from prints so for the same reason, or
  that a processor other than SuperH shows it.
- **What holds it:** `VolatileMaskTests`, on an image of its own: the routine, its twin with the even mask, the eight
  controls, and the script, whose C has the store the server's has. All of it was run under Ghidra 12.1.2 and 12.2, and the
  cut is asserted under each. Red with the first loop's branch taken out, where the C has `x & 0x55`; with another word in
  the pool, where `read_bytes` gives that; with the even mask made odd; with the routine's own word put back into a control;
  and with the script pointed at a control.
- **What turns it red, and what leaves then.** A later Ghidra that prints the mask whole does, and the failure says so: the
  test of the cut, the mask's part of the known issue, and its sentences in the tool's text and `using.md` then leave.

## D279 — `define_function` and `define_pointed_functions` tell every function they made, and each has a line

**Accepted (makes D210's bullet "Journaled as `define_function` lines", one for each function made, hold for a stub's target;
amends D182's opening, that a jump into code no function holds is followed into the body, for code Ghidra takes for a stub).** At
a stub that only jumps away Ghidra makes the stub a thunk and makes a function of what it jumps to as well, where none stands
there, and so on along a chain of stubs (B77 in [`docs/bridge/decisions.md`](../bridge/decisions.md)). The reply and the journal
named the stub alone: a table was seen to count one function less than it made, `import.seeded` of `open_program` was short by
the targets of its seeds, though it is there so that what analysis found can be read by taking it off, and a reader of the
journal had no line for the target. A field report.

- **`define_function` answers `also_made`,** a row of `entry` and `name` for each, nearest to the stub first, absent where
  there is none. Its text says that code which only jumps away can be the exception to D182's words, not that it is: whether
  such code is a stub is Ghidra's to say, and in runs no test keeps it made ordinary functions of some.
- **`define_pointed_functions` answers `also_made`** with the `stub` each came with, and `also_made_total` where the list is
  cut, by one size budget with the pointers' rows. `created` stays a count of pointers, since `created`, `existing` and
  `failed` are together every slot: what the call made is `created` and the whole of `also_made`. A slot that names a target
  the stub's slot already made is `existing`, as the second of two slots that name one address is.
- **`import.seeded` counts them, and `import.seeds.also_made` lists them,** a row of `address`, the seed's own, `entry` and
  `name` for each, a pointer's among them. That list is cut as the table's is, with `also_made_total` beside it: a table of a
  thousand stubs in a seed file made a reply longer than a host shows whole.
- **Each has a `define_function` line of its own,** right after the stub's: `old` null, `new` its name, `instruction_set_bit`
  where its code stands under that set, and `made_with_stub`, the stub's address. `markup_history` then shows it, and a
  replay makes it by its own line, in its own instruction set, where the stub's line has not brought it.
- **A replay counts the line of a function the same pass made with a stub `applied`,** wet as dry. On a rebuilt project a stub
  made before its target makes the target too, whose line a wet pass then found `existing` where the dry run had counted it
  `applied`. The pass keeps the entries its definitions made, `also_made` among them, and a line at one of them is `applied`
  where it would have been `existing`.
- **A name that stood at such a place is still a `conflict` with its row.** The function a stub's definition makes takes the
  name of a label standing there, and putting the line's name on it takes that one away, where the line's own definition
  leaves the label beside the function. Counted `applied`, the name was gone with no word of it, under `keep_program` too.
- **A name on a function the same pass makes has no `no_symbol` row in a dry run either.** The dry run counted the function's
  line without making it, found no symbol at the place for the `rename` line behind it, and said by a row that the name would
  become a label, where the wet pass finds the function and names it. The same record of the pass answers both.
- **Rejected: a list on the stub's own line.** It is the smaller change, and it gives up the rule D210 states, the target's
  row in `markup_history`, and its return where the stub's line does not bring it.
- **Known limit: a replay of a line written before the field makes a stub's target with no word of it.** The function comes
  back as it did.
- **Known limit: a stub that jumps through a constant and lies above its target comes back as an ordinary function, counted
  `applied`.** A replay makes the highest function first. Nothing is decoded then at the place the constant names, and Ghidra
  takes no such code for a stub; the target's own line makes the target after it. Seen on SH-2, with the code decoded by a
  script before the stub was defined, and held by no test. What would mend it, a line made with a stub before the stub's own, is
  the replay's order.
- **Known limit: where a label's name is in the way at a stub's target, a dry run counts `applied` what the wet pass answers
  with a `conflict` row.** The dry run makes no stub, so it finds a label there and no function whose name to compare. No test
  keeps the dry run's side.
- **What holds it:** `StubFunctionsTests`, on the image of B77. At the stub, at the stub of that stub and at a table that names
  the second, the reply names each function the program gained and the journal has a line for each, the stub in its
  `made_with_stub`: red with the server answering none, with its walk stopped after one link and with the table's lists
  dropped in the tool; a stub of a function that stood names none and has one line. `ImportPlanIntegrationTests` holds
  `import.seeded`, three for one seed, and the rows of `also_made`, red with the count of `created` rows alone;
  `PointedFunctionsReplyTests` the cut and its total, red with the list given whole, and `StandInEngineTests` that an import of
  a thousand stubs answers within what a host shows whole, red alike; `PointedFunctionsIntegrationTests` the bit on the target's
  own line, without which a rebuilt store has ARM code there, and the bit of the function and not of its stub, where the two
  differ; `MarkupJournalTests` that a line without a stub
  has no such field, red with the field on every line; and `NotAFunctionTests` that a line the journal refuses is told by its
  function's address.
  - For the replay, `StubFunctionsTests` defines the stub of the stub and rebuilds the store: a dry and a wet pass count its three
    lines `applied` and the pass after them `existing`, red with the entries a definition also made not kept, where the wet pass had
    one `applied` and two `existing`. So it is where the line between them or the target's holds a label's name, red with the
    look taken out where a line holds a name. A label of another name at the target is one `conflict` with its row, and the
    journal's line of what the replay displaced has it, red with the row left out. A line without the field replays as it did,
    red with the field asked of every line. `ReplayIntegrationTests` holds the name on a function the same pass makes, red with
    the dry run keeping no record.

## D280 — a name given for a stub is the stub's, by a rename in the same call

**Accepted (leaves D261 as it is).** `define_function` takes a name, and at a stub that only jumps away the name was lost: Ghidra
looks for a thunk before it makes a function, and makes the thunk without the name it was given (D261). The reply's `name` was
the one Ghidra computes, or that of a label which stood there, and nothing said that the caller's was gone. A field report.

- **Where a name was given and the function reads another once it is made, the tool renames it** at its entry, in the same turn
  of the write lock, and the reply's `name` is the caller's. The journal has the `define_function` line with the name that
  stood, the lines of what was made with the stub (D279), and then a `rename` line as `rename` writes one, whose `old` is the
  name that stood. A replay applies a `rename` line on a stub already, so neither the journal's form nor the replay changes, and
  a `define_function` line on a stub still never holds a caller's name.
- **Where the stub reads the given name already, as its target's, nothing is renamed:** there is no name of its own to pin, and
  Ghidra refuses the pin (D261).
- **A refused rename leaves the function made and journaled,** and `notice` says that the name was refused, in the engine's
  words, and what the function is called. Two labels at the stub bring Ghidra to a refusal: the stub takes the first one's
  name, and it cannot take the second one's while that label stands.
- **A stub of an import takes a name too,** and keeps it over a save.
- **An import's seed does the same in the server** (B76 in [`docs/bridge/decisions.md`](../bridge/decisions.md)), where no
  journal and no replay stand between.
- **Rejected: the rename in the server's `DefineFunction`.** A replay hands that call the name its line holds, and on a stub
  that is one Ghidra computed when the line was written: pinned, it would be the stub's own for good, the defect D261 closed. So
  a caller of the client library names a stub by `RenameSymbolAtAsync`, which `DefineFunctionAsync` says.
- **Rejected: a notice that the name was not kept.** It would send the caller to make the one call the tool can make itself, and
  to say why, it would have to name the stub's target, which no reply gives where that function stood before.
- **What it costs:** two lines for one call, and a stub that no longer follows its target's name, which is what a name of its
  own means.
- **Known limit: a given name that a label on the stub has already writes no `rename` line.** The stub takes the label's name, so
  nothing is renamed, and a replay passes over the name on a stub's `define_function` line (D261). On a rebuilt project where
  the label is not back, as one a script put there is not, the stub reads the name Ghidra computes.
- **What holds it:** `StubFunctionsTests` gives a stub a name and then renames its target: the stub keeps its own, and on a
  rebuilt store the first replay brings both names and the second finds every line `existing`, red with the rename out. A name
  the stub reads already is no refusal and has no `rename` line, red with the comparison out, where Ghidra's refusal is in the
  notice. A label on the stub gives way to the name, red with the rename made only over a name behind `thunk_`. Two stubs of
  imports, one import in its library and one in a namespace there, have their names after a save and a reopen, red with the
  rename out. The notice of a refused name is held on Ghidra, at a stub with two labels given the second one's name, and in
  `StandInEngineTests` on an engine that refuses any name, both red with the `catch` out.

## D281 — a replay's pass is played on the engine, and a dry run is the wet pass rolled back

**Accepted (amends D84 and D214, and D120's "dry or not", and ends a known limit of D279).** A dry run worked out what a wet pass would do
from the program as it stood before the pass, and wrote nothing. But a line lands on what the lines before it left. So a line naming a type
the replay had yet to make could not be asked about and was counted `applied` unchecked, a `define_function` could still be refused when
tried, and a `set_type` the wet pass applies could come back `failed`, as the program held a length the lines ahead of it would have ended.

- **One path.** `replay_markup` opens a pass on the program (B78) and compares and writes each line in it, dry as wet. A wet pass
  is kept at its end and a dry one rolled back. So a dry run's counts and rows are the wet pass's, for every kind of line, and
  none is counted unchecked. What differs is what a wet pass alone needs or does: a writable program, its lines in the journal,
  `dry_run` and the note's first words.
- **What a step meets is asked at its turn.** D84 compared everything before anything was written, and D214 judged the store
  before any write. That holds now for one question, how long a run of lines from the first the program holds. For each
  `set_type` step behind that run the engine is asked what the type would take on the program as the steps ahead of it left it.
- **So one value that no line explains is one conflict** where the journal's value is kept: on the first line that takes it, as
  the lines behind that one meet the journal's own. Asked before the first write, each line in whose way it stood had one. Where
  the program's value is kept it stands in the way of each, and each has its row, as before. A type's layout is still told from
  what stood before the first write, since the first line to state the type replaces it.
- **Edits are counted as unsaved when the pass is kept.** A dry run leaves `unsaved_changes` as it found it, and so does a pass
  that ends in an exception or whose server dies.
- **A pass that ends in an exception, or whose caller leaves, is rolled back,** and leaves no line. It left what it had written
  and a `replay` line with `completed` false (D84, D119).
- **Where the engine could not end the pass, the program counts as holding unsaved changes.** Its writes stand there, a dry
  run's too, so `unsaved_changes` is true and a close without force is refused; the replay fails with the engine's words, and
  leaves no line.
- **A wet pass that was rolled back since it ended as it began (D276) says that nothing was written.** Its note said that
  `save_program` keeps what it wrote.
- **A dry run takes the write turn,** since it writes: it waits behind an edit and a script as an edit does, and gives way to a
  forced close. Other calls on the program wait on the server meanwhile. On a project rebuilt it makes the functions the journal
  makes, so it takes as long as the wet pass, on a program opened read-only too.
- **Every call between the pass's begin and its end goes through the pass's client.** One through the session's client would wait
  for the pass that waits for it. The stand-in engine of the tests refuses a call of no pass while one is open, so that a miss
  fails where it is made.
- **Of D279's record of what a pass made, the functions made with a stub stay, and what a dry run counted as made goes.** The
  line of such a function finds it standing and is `applied`, in either pass. The other half told a dry run of a function it had
  not made, for the name behind it. A label's name in the way at a stub's target has the wet pass's `conflict` row in a dry run
  too, where that run counted the line `applied`.
- Rejected: the pass played in the client before the first write, by the sizes each type line states and the types each holds.
  The program is the one holder of its own layout, and a client's copy of it is wrong at some shape: a struct in a struct, a
  typedef with a body, a comment between two words of C source.
- Rejected: one call that takes the whole replay. The rules a step is judged by would move into the server or travel with each
  step, and the replay's reads and refusals are the calls the tools make (B78).
- **What holds it:** `StructDefinitionIntegrationTests` replays each of its live sequences, dry and wet, on a program that lacks an
  edit before them: every count and row is equal, where three of the ten differed, a dry run saying `failed` for a line the wet
  pass applied. `ReplayIntegrationTests` takes a line of each kind in a dry run on a program opened writable and on one opened
  read-only: it says what writing would do, and every read, `unsaved_changes` and Ghidra's own flag are as before; red with the
  dry pass kept. On the stand-in engine, `StandInEngineTests` reads how each pass ends: a dry one rolled back and a wet one kept,
  red with the two turned round; a pass whose call fails under it rolled back, with no line and nothing unsaved, red with the
  pass not disposed and with each write counted as it is made; every call of a replay with a line of each kind made in the pass,
  red with one read through the session's client; a pass the engine could not end, dry and wet, counted as unsaved changes, red
  with the failure let through alone; and a forced close ending a dry replay, which held it off for as long as it ran
  while it took no write turn. `StubFunctionsTests` holds D279's conflict at a stub's target in both passes, and its counts of a
  chain of stubs, red with the record of what a stub brought left empty.

## D282 — what a pass displaced is on record before the pass is kept, or the pass is rolled back

**Accepted (amends D119's "A refused line holding a displaced value stops the pass" and "A pass that wrote leaves its line, cut off
or not", and D120).** A replay wrote a value and then its line, so where the journal refused the line one displaced value was on
record in the reply alone, and the pass stopped there with what it had written so far in the program.

- **A wet pass collects the lines that hold what it displaced, and appends them together before it is kept,** in one write that a
  refusal takes whole.
- **Where the journal refuses them the pass is rolled back whole.** The program is as it was before the pass, so no value is gone
  and nothing has to be on record. The reply counts what the pass came to, `completed` is false, and `notice` says why and that
  nothing was written; a replay once the journal takes lines does it from the start. This is the one case of `completed` false.
- **The `replay` line comes after the pass is kept.** A server that dies while the pass ends leaves none, so no open reads that
  the journal's edits are back. Where the journal refuses that line alone the pass stands, and `notice` says what its absence
  costs, as in D119.
- **Lines that name what a pass displaced can stand without the pass,** where the server dies between the two, and where the write
  is cut short, as by a disk that fills half way through it: the lines before the cut stay, and the pass is rolled back. They tell
  of values still in the last save, as the line of any edit lost with its server does.
- **A `replay` line with `completed` false is read as it was,** from a journal written before this: an open says that a pass
  stopped part way. No pass writes one any more.
- **What holds it:** `ReplayIntegrationTests`, the four tests that held a pass stopped at the refused line: with the journal read
  only, and with one line of two refused, a name and a comment from elsewhere stand after the pass, a function has the code back
  that the pass carved out of it, a function's name is as it was, no line is in the journal, and an open still counts the edits;
  then a pass on a journal that takes lines leaves one for each value. Red with the pass kept in spite of the refusal.
  `StandInEngineTests` ends the server under the last line of a pass and under the pass's own end: no `replay` line in either,
  red with the death taken for a refusal, and with the line written though the end failed.

## D283 — a stub's line names what it jumps to, and a replay makes that function first

**Accepted (ends D279's known limit on a stub that jumps through a constant and lies above its target; amends D84's bullet
"`define_function` goes first and highest first" and D279's bullet "A name that stood at such a place is still a `conflict` with
its row", both for a line that has the field).** Ghidra takes code that jumps through a constant for a stub only where what the
constant names is decoded. A replay makes the highest function first, so a stub above its target went ahead of it, nothing was
decoded at the target, and the stub came back an ordinary function, counted `applied` with no row. It takes no script: a function
defined by its own call and a stub above it by the next are enough. Nothing in the journal tied the two lines. `made_with_stub`
is on the target's line alone, and only where the stub's own call made it, and the name on the stub's line is its target's once
that has one.

- **The `define_function` line of a stub has `stub_of`,** the entry of the function it jumps to, one link on, in the form of every
  address there. A function that is no stub has no such field, and neither has a stub of an import, whose function no address of
  the program holds and no line makes. `markup_history` gives it as it gives every field.
- **The tool asks the engine for it after the call,** in the same write turn, for each function the call made. It does not ask of a
  function that has Ghidra's own name for its very entry, as no stub is called so, which spares a table of ordinary functions a read
  each. Where the read is refused the line has no such field and is written all the same, since the function stands.
- **A replay makes the function a stub's line names just before the stub's,** and so on along a chain, each line once; a line met
  again ends the walk. A value that agrees with no line changes nothing.
- **Within the reach of a line so moved the journal's order decides.** A body is what Ghidra made of the functions that stood when
  its line was taken. A target that jumps on to a function between it and the stub ends there where that one stood; else it takes
  that one in, and the definition that carves it out again takes with it whatever of the target lies between its first and last
  byte. So each function between the two whose line stands above the target's is made before the target, highest first, and every
  other keeps its place, after the stub. The target alone made early lost such a block, with no row, in a session whose journal
  replayed right before.
- **A label's name in the way at a target such a line names is no `conflict`.** The target is made by its own line, which lays its
  name and leaves the label beside the function, as every other function's line does. Where the stub's line has no such field D279's
  bullet holds.
- **Every other journal replays in the order it did:** one with no stub, one of an earlier candidate, one written since D279.
- Rejected: an order by `made_with_stub`, which D279 named as the mend. It ties the lines one call wrote, and misses a target
  defined first, two stubs of one target, and a chain whose links were defined by calls of their own.
- Rejected: the journal's order for every function. It moves journals with no stub, and writes a line for each carving of the
  session again at every rebuild.
- Rejected: the target in the reply of the call. It is a field in three messages of the wire for a fact that is still there to be
  read after it.
- Rejected: the server decoding what the constant names. Code that is an ordinary function today would be a stub, and journals in
  use would come back otherwise than they do.
- **Known limit: a stub whose target no line makes comes back an ordinary function, counted `applied`,** as where a script or an
  analysis made the target, or where the target's own line fails, which has its row.
- **What holds it:** `StubFunctionsTests`, on an image whose stubs jump through a constant. A stub above its target, two of one
  target, a stub of a stub, a table of a stub and its target, and a stub its target jumps back to: on a rebuilt store each
  function's entry, name, body and target are as they were live, dry and wet alike, red with the functions given out by address
  alone, which a stub below its target and one that jumps by itself pass. A function between a target and its stub, in one range
  and in two with a block of the target's between them, defined ahead of the target and behind it: the three bodies are as they
  were, red with the target made just before the stub and nothing moved with it, and red by address alone. Defined ahead, with a
  stub that jumps by itself, the target lost its block before this too. The line of a stub names what it jumps to whether its own
  call made that, an earlier one or a table, and none does on a function that is no stub or on a stub of an import, red with the
  field taken from what the call made; and where a slot of a table brings a stub of a stub, each has it and the chain comes back,
  red with the slot's own function alone asked. A label's name at the target stays beside the function's, and on lines without the
  field is the conflict D279 has. `MarkupFoldTests` holds the order on fourteen journals, chains and lines that name each other
  among them, `MarkupJournalTests` that a line without a target has no field, and `StandInEngineTests` that a read the engine
  refuses costs the field alone.

## D284 — a name given for a stub has its line where a label had it already

**Accepted (ends D280's known limit on such a name, and narrows D261's known limit "a name of the stub's own is not written where
a stub nobody named stands" to a label's name nobody gave).** `define_function` compared the name given with the one the function
has after the call, and renamed where they differ. Where a label of that name stood on the stub they are equal, so no `rename`
line said that a caller gave it, and a replay passes over the name on a stub's `define_function` line. On a project built again
without the label the stub had the name Ghidra computes.

- **Where the function is a stub and the name it reads is its own, the call renames it all the same,** and its `rename` line has the
  name as both `old` and `new`, which is the line `rename` writes for a name that stands. The rename is sent, and not its line
  alone, so that the name is the caller's where a loader or analysis gave the label (D84).
- **Its own is a name the program stores:** the source of its symbol is not Ghidra's `DEFAULT`. A stub that reads the name as its
  target's has nothing of its own to pin and goes on following its target (D280, B76).
- **A function that is no stub has its one line,** which holds the name.
- Rejected: the name on the `define_function` line taken for a caller's. The same line holds names Ghidra computed (D261), and to
  tell the two apart takes a field more.
- **Known limit: a name given that the stub reads as its target's, where the target's was a script's.** Both are gone on a project
  built again. A `rename` line there would pin the stub to a name it followed live.
- **What holds it:** `StubFunctionsTests` puts a label on a stub, a caller's and one of analysis, and gives the stub its name: three
  lines, the last a `rename` of the name to itself, and the name the caller's in the program; a replay there finds each line
  `existing` and leaves nothing unsaved, and one on a store built again without the label brings the name back, red with the names
  compared alone, and with the line written and no rename sent. A function that is no stub has its one line, red with the look at
  the stub out, and a stub that reads the name from its target no `rename` line and no notice, red with the look at the name's
  source out.

## D285 — a function made before what it jumps to was decoded is made before it again

**Accepted (ends the half of D261's known limit where "a line whose function was no thunk when it was made holds the caller's
name").** The converse of D283. Code that jumps through a constant, defined before anything was decoded where the constant leads,
is an ordinary function with the name the caller gave. On a project built again its target, which lies higher, was made first, the
function came back a stub, and Ghidra makes a stub without the name it is given. Both lines were counted `applied`, the next pass
found both `existing`, and the name was gone. It takes no script and no label, and which of the two a caller meets first is chance.

- **At such a line's turn the replay can tell.** The line has no `stub_of`, the function just made is a stub, and its target's own
  line stands below it in the journal and was not made with it. So the function was made before its target.
- **The pass is rolled back and played again with that line just before its target's,** in the one loop of a pass's plays and inside
  its bound (D276), every such line of one play together. Of the functions between the two the journal's order decides, as D283 has
  it.
- **It holds for the journals of earlier candidates,** whose lines have the same form: a name they lost comes back.
- **A line whose name is one Ghidra computes for a stub says that its function was one,** and it stays one. So does a stub whose
  target has no line below it.
- Rejected: the order read from the journal alone. The line knows nothing of the target, and only the engine says where it jumps.
- **Known limit: an earlier candidate's line of a stub whose target had a name,** where the target's line was lost and written
  again below it, reads as a function made before its target.
- **Known limit: a target that something else than its own line decodes first.** A definition decodes what it calls, so where a
  caller of the target lies highest it is made first, and the function comes back a stub, the name given for it gone, with no row.
  So it does in a journal with no type line where data covered the target when the function was made and a later line cleared it,
  as that data is out of the journal (D287), and where a caller decodes a target that has no line of its own.
- **What holds it:** `StubFunctionsTests` defines a function with a name and without, then what it jumps to, by its own call and by
  that of a stub that brings it: on a rebuilt store the function, its name and its body are as they were live, dry and wet alike, in
  two plays, two such functions of one target in two plays too. Red before this, by the lost name; and red with the second play
  out, with one line taken a play, and with a target made by another stub's call passed over. A stub stays one, in one play, where
  its line has `stub_of`, where its target's line stands above it, where its name is one Ghidra computes for a stub, and where one
  call made both, red with each look out. `MarkupFoldTests` holds where such a line goes.

## D286 — a replayed clear takes no code that its call could not take, nor code a later line made

**Accepted (amends D187's bullets "The instruction a clear took is the journal's own past" and "Only that").** To clear data and
define a function in its room is what `define_function` tells a caller to do. A replay met the function's code at the clear's
place, read it as code the journal never recorded, and under `keep_journal` cleared the function's first instruction. It took no
loss: a pass over the very program the session had left did it, and so did a pass on a project only built again. The `conflict`
row said that code is cleared and not whose, and the next pass found every line `existing`, with the function cut for good. Where
the clear had taken code, to decode it again another way, the pass did the same with no row at all, since code at such a clear's
place read as its own past whoever had made it. So it did one step further on: a routine cleared with its code, and decoded again
by the definition of a function that calls it, lost its first instruction, seen on the program the session left, saved and not, on
one built again, and where the clear was saved and the caller lost. A function defined before the clear lost it alike, called or
jumped to by the one defined after. And what a later definition decoded cannot all be asked of the engine: a block of the routine
below its start, and what lies behind a place in it cleared once more, went from the program the session had left, the second at
the pass after the one that had kept it.

- **A clear whose call took no code takes none in a replay.** `clear_data` refuses an instruction unless `includeInstructions` is
  true, and its line says what its bytes held. Any code such a line meets stays, and the line is `existing`, with no write and no
  row, under either `onConflict`: the data it was there to take is not there.
- **A clear that the program holds is done.** The journal tells which lines the program holds: those a save reached, and those of
  the JVM that still has it open (D276). Code at the place of such a clear came since, of a later definition, an analysis or a
  script, and stays: the line is `existing`, with no write and no row, and where each line is a step it counts as done in the
  search for the run of lines the program holds (D214), and a type line that the clear took back lays nothing over such code. So a
  replay on the program that carries its journal takes no code from it, and a second pass none that the first had left.
- **The journal's account is not taken where the program may be another,** and the clear is asked about as one the program lacks:
  behind a `save_attempt` whose end no line tells, once the program was opened anew, as nobody knows whether that save landed, and
  no later save tells it: a pass makes such a line again, or finds it, and it is held for sure from the next save on; on a program
  that is not the session's own writable one, as a separate copy, one as imported or one opened to read; and for a line a pass did
  not lay, which the `replay` line names in `left`, in a journal with no type line as in one with (it amends D276, whose bullet
  names the lines of the second alone); and above a `replay` line with no `left`, as an earlier candidate wrote it, which does not
  say what its pass kept back: this version's always has one, empty where the pass left no line. An import no line records stays
  D276's limit.
- **A clear that took code, and that the program lacks, leaves the code of a function whose `define_function` line stands below
  its own.** The engine says which function holds the code, and the journal where that function's line stands. Code that analysis
  decoded again, and that of a function whose line stands above, it takes as it did (D187).
- **It leaves the code that such a function calls or jumps to.** A definition decodes what the function goes to directly, bytes no
  function holds and those cleared out of a function made before alike. Where the code at the clear's place is not a later line's
  function's own, the engine is asked for the references to that place, and a direct call or jump from a function whose line stands
  below the clear's says that the code was decoded since. A computed one does not count: its reference is analysis's, and a
  definition does not follow it.
- **Past that place it leaves what the definition decoded, and no more.** `clear_data` over a range writes a line for each
  instruction and each item of data, and the reference names the first alone. A definition decodes on until it meets code that
  stands, and what stood then the journal tells: all but the bytes that a clear above the function's line had opened, those of an
  instruction or of data a line had laid there. So the engine gives the code that flows on from the place, and the clears of the
  instructions that follow there one after another leave theirs, a delay slot going with its branch, up to the first that stood. A
  clear behind that one takes its code again, as it did. A routine's clears stand in any order, so each clear is asked who goes to
  its place ahead of the first answer.
- **For code that stands the lines' order alone counts,** whether the clear was lost before the function was made or not. A lost clear
  brought back cuts nothing that a function made since holds or goes to. Where a function is moved behind a clear for the data it
  takes, what counts is the program the function was made on (D287).
- **In a journal with no type line a clear's line stands for the earlier lines of its place.** A type laid over an instruction and
  cleared leaves the place bare, and read by the last line alone the code analysis decodes there again would stand with no word of
  it. Where an earlier line of the place says that it took code, the clear meets that code as the `conflict` it was, with its row,
  and takes it where the journal's value is kept, but for the code of a function that a later line made and the place such a
  function goes to. So it does where a line of the place, the clear's own among them, took the data of a type at another place
  whose line says that it took code: that line is superseded, and nothing else says so.
- Rejected: a clear that took data leaving only the code of a function a later line made. It would still take a routine that a
  later definition decoded and made no function of, which no line names.
- Rejected: what was decoded since asked of the engine alone, on the program that holds the clear too. It names the code a later
  line's function holds or goes to and what follows there, and each shape it misses is code gone from a program that had lost
  nothing.
- **Known limit: a clear that took code and that the program lacks still takes what was decoded since in another way:** a routine
  two calls deep that no function holds, one reached by a computed call or jump, and code that analysis or a script decoded again.
  It reads as analysis's own. So does code that the definition decoded along a branch past an instruction that stood: the engine's
  flow names the instructions and not the paths. So does a block of the routine that a branch reaches below the place the function
  goes to, and, with no type line in the journal, what lies behind a place of the routine that a later line cleared again or
  typed. And so does code behind data that no line of the journal laid, past that data's first byte.
- **Known limit: on a project built again, a journal with no type line does not tell all that a clear stands for.** Where a type
  at another place took the code a routine starts with and a type over that one was cleared further on, a function defined since
  that goes to the routine decodes it whole, and the clear takes its instruction out of it, with a `conflict` row, as the function
  goes to a place no clear names. And what the first line of a place took is forgotten once a type of another place took that
  line: a type laid there again and cleared leaves the code that stands there, `existing`, with no row, where live it was gone.
- **Known limit: a function made after a clear that goes to its place and had decoded nothing there.** So it was where the place
  lies in the body of a function made before the clear, and where the later one's own code stood already when it was defined. Its
  line does not say what its call decoded, so on a project built again the code that an earlier line's function or an analysis
  brings to the place is read as the later one's: it stands again where the clear had left the place bare, the clear's line
  `existing`, with no row.
- **What holds it:** `ReplayIntegrationTests` types data, clears it and defines a function there, and replays on the program the
  session left, on a project built again and where the clear was saved and the function lost, with the clear made by `clear_data`
  and by the type `undefined`, under each `onConflict`: the code is whole, the clear's line `existing`, no row and nothing unsaved
  that was not, red in every case with the look at whose code it is out. A routine a later definition calls stays, red with that
  look asked of every clear; so does one cleared with its code, by its first instruction, over its range and from its end to its
  start, with its start typed as data or not, on the same programs and where the clear was lost, a function made before or not,
  called or jumped to: red with the references not asked, with nobody asked where a function holds the code, with the lost clear
  passed over, and with the instructions behind the first left to go. It is cut as the clear left it where the caller's line
  stands above, where the call is computed, where nobody calls it, and behind an instruction that stood when the caller was made.
  An instruction taken out of a function whose line stands above is taken again, red with the order of the two lines not asked;
  code a type took that was cleared since is the clear's `conflict`, red with the last line's own word alone; and a function made
  under another base keeps no code, red with its base not asked. `PointedFunctionsIntegrationTests` clears code and decodes it
  again under the other instruction set, on the program that carries it, and in the same set on a project built again, each with a
  type line in the journal and without: red with the look asked only of a clear that took data, with it left out of a step's turn,
  and with it left out of the search for the lines the program holds. `SessionReplayTests` writes a session as its calls and
  compares the whole program, with a type line and without. Code that a definition, a script or an import brought to the place of
  a clear the program holds stays, a block of the routine below its start and what lies behind a place cleared once more among it,
  and a second pass writes nothing: red with the engine asked alone, with the search for the run asking it of such a clear, and
  with a type laid again that the clear had taken back. Four controls have the clear made again, or its `conflict` once more:
  above a save that did not land, a later save, a pass and a loss behind it or not, red with no line in doubt and with that later
  save counted; on a separate copy and on a program opened to read, red with any program's account taken; and a clear a pass kept
  back for the program, red with the line not named and, where the pass's line has no `left`, with that read as none left. Code
  that a type of another place took is a `conflict` of the clear, red with its own place's lines asked alone. `MarkupFoldTests`
  holds which lines of a place a clear's stands for, that of a type at another place among them, and by the lines that tell of
  saves, opens, imports and passes which the program holds for sure, red with a save that landed before an import counted for what
  a pass brought back.

## D287 — a function goes behind the type line above it that meets its bytes

**Accepted (amends D84's bullet "`define_function` goes first and highest first" and D214's words that the steps stand after
`define_function`).** A replay makes the functions first, as data laid since must not cut a body. Where data stood, was cleared and
a function was made in its room, that order is the wrong one. A save that held the data had the function refused for it, though the
clear behind the function took it, and only the next pass made the function. Data in the function's body refused nothing:
decoding stopped there, and the function came back short, `applied` with no row, and stayed short. And on a project built again,
in a journal where each line is a step, the type that was laid and cleared before the function took the code of the function
made ahead of it.

- **A function's line goes just behind the last `set_type` line above it whose place they meet at.** The rest go first, as before.
- **The engine shows such a meeting, and the pass is rolled back and played again** with the function there. It is shown where the
  engine refuses the function for data or code in its way, where it cuts the function short there, and where a type would take the
  code of a function this pass made whose line stands below the type's. It is shown one step further on too, by the references to
  the place: where a clear takes data that such a function calls or jumps to directly, which decoding passed over with no word, or
  data at which the flow from such a place stops; and where a type would take code that such a function goes to. All that one play
  shows is taken together, in the loop and inside the bound the pass has for its other plays (D276, D285); past it a line goes as
  it did, with its outcome, and its row where it has one.
- **What stands in a function's way is asked of the engine,** by a decode of the next instruction and of its delay slot and a
  preview of a type over the bytes of each, which write nothing. Data in a slot stops the decoding at the branch, where no data
  stands, and nothing is added to a printed address (B16, B17).
- **A line counts where it stands above the function's, under the same image base, names the place in the way and leaves there
  something else than what stands.** With no such line the function's keeps its outcome and its row, in the one play.
- **A line lost before the function was made does not count.** The function was made on a program without it, so a type of such a
  line that meets the function's code is the `conflict` it was. The fold reads from the `save`, `writable_open`, `import` and
  `replay` lines what the program lacked at each function's line, as it reads the order of the steps (D276). Counted, the type
  would cut the function short with no row, where the session had it whole.
- **What must follow a function so moved moves with it:** a stub goes behind the line its target waits for (D283), and a target
  behind the one a function made before it waits for (D285). Where a line is left, to be asked again once the last has had its
  turn (D276), its functions wait with it.
- **A journal where no function meets a type replays as it did,** in one play.
- Rejected: the refused lines asked again once the types are laid. It takes no second play, and leaves the function cut short, which
  nothing refused, and the type over the code.
- Rejected: the clears ahead of the functions, in the fold. It moves every journal with a clear, takes a clear out of its place
  among the steps, and is wrong for a function made above it.
- Rejected: the journal's order for functions and types alike, which moves journals where the two never meet.
- **Known limit: a place the fold drops while the store still has its data.** With no type line in the journal, the line of data
  that a later type took is superseded (D186). Where a save held that data and the type was lost, no line takes it, and a function
  defined there since is cut short at it with no row.
- **Known limit: in a journal with no type line a place's last line stands for those before it.** A function that data had cut
  short comes back whole where that data was cleared after the function was made, and one whose way a later line laid data in
  again comes back short. One that jumps by itself over data a later line cleared comes back a stub, the name given for it gone
  (D285).
- **Known limit: a function whose start another one goes to.** A caller that meets no type itself is made in front and decodes the
  function's start up to the data; behind the clear the function is made of that alone, cut short with no row, and with a type
  line on a project built again the type takes the code there, with its `conflict` row.
- **Known limit: more items in a function's way than the pass has plays.** Each item of data a range held costs a play, and past
  the bound the function stays cut short at the next, `applied`, with no row.
- **Known limit: a function that a stub's call brought.** Its body is not among those this pass made, so a type above its line
  meets its code as any other, with the `conflict` row, and takes it.
- **Known limit: a function whose line was lost comes back behind what was taken since the loss** (D276), as a lost line stands
  behind what the program holds. A type laid since in its body cuts it short with no row, whether the function goes behind a lost
  clear or the program holds that type.
- **Known limit: a second item of data in a routine whose instruction set a low bit names,** ARM's Thumb for one, where no code was
  decoded before. The flow from the routine's start is asked without the bit, which no reference tells, so it shows no data further on:
  the function goes behind the first clear alone, and the routine comes back up to the second item, with no row.
- **Known limit: what a function reaches past one direct call or jump,** or behind the first byte of the data in its way. A type
  laid over such code before stays a `conflict` with its row, and takes it where the journal's value is kept. Where a save holds
  data there that a clear took since, the routine is not decoded again, with no row: a call whose code does not decode is no stop
  of the function's own.
- **What holds it:** `ReplayIntegrationTests` saves data, clears it, defines a function there and loses the last two. With the
  data at the function's entry or reaching into it, cleared by `clear_data` and by the type `undefined`, the first pass makes the
  function whole in two plays and the next finds every line `existing`, red with the second play out; and so with the data in the
  body and in a delay slot, red with refused functions alone put behind, and the slot with the data looked for at the stop alone.
  Four controls stand in one play or keep their row: data no line above the function names, red with the place not asked; a type
  below the function's line, red with the lines' order not asked; a type lost before the function was made, red with that not
  asked; and functions and types that never meet, red with each function behind every type above it. A clear kept back for the
  program leaves the function `failed`. Data saved at the start of a routine the function calls, and with it a second item from a
  delay slot on, puts the function behind the clears in two plays and leaves the routine whole, red with the clear's data not
  looked at and with the first item alone. `StructDefinitionIntegrationTests` lays a type ahead of the function, cleared since and
  not, with a type line and without, on a project built again and after a loss: the code and the bodies are as they were live, red
  with the look at the code under a type out, and with one function taken a play. `PointedFunctionsIntegrationTests` makes a
  function again under the other instruction set over code a seed decodes at the import, red with that refusal passed over, and
  `StubFunctionsTests` a stub whose target waits for a clear, red with the stub left in front. `SessionReplayTests` has a function
  refused for data inside its first instruction, a target that waits with the function made before it, a type laid ahead of a
  function that goes to its place, and ten items in a function's way, at which the ninth play ends the pass: each red with that
  clause out, the last with the plays going on. `PointedFunctionsIntegrationTests` has one refused inside an instruction that a
  clear took, red with that refusal passed over. `MarkupFoldTests` holds what a function's line says of the types the program
  lacked.

## D288 — a function's line holds its body and the table that named it, and a pass names the functions it did not make

**Accepted (amends D210's bullet "Journaled as `define_function` lines", and what `left` names in D276's bullet on the `replay`
line and in D286's on where the journal's account is not taken).** What a line does not hold no later version can read from it. Three
things a replay has to know of a function stand on no line, and a journal written without them stays without them.

- **Each line that a `define_pointed_functions` call wrote has `pointer_table`,** an object of `address`, where the table starts as
  the program prints it, and `count`, the number of pointers the call was given. The call decodes what every slot leads to and only
  then makes the functions, the highest first, and its lines stand in the table's order. So the lines are of one call and in neither
  order: taken as calls of their own they decode one target after another, and a stub whose target a later slot leads to is made
  with nothing decoded there, an ordinary function. With the table on its lines the call can be made again as it was. The line of a
  function made with a slot's stub has it too.
- **Each `define_function` line has `body`,** the ranges the function had when the call ended, in the form of the reply's, each a
  `start` and an `end`. It is the one word a journal has on how far a function reached, so without it nothing can say that one came
  back shorter or longer. The reply holds it for the function asked for alone; for a table's, and for what a stub brings, the tool
  reads the program's functions once behind the call, in the same write turn. Where that read is refused the lines are written
  without it, as they are without `stub_of` (D283).
- **Past 64 ranges a line has no `body`.** A function made of hundreds of blocks has as many ranges, and the bound is each line's own.
- **A `replay` line names in `left` each `define_function` line whose function the pass did not make:** one the engine refused, one
  at no memory, one of another image base. A line whose function stands is not named, whatever became of its name.
- **No replay reads any of the three yet.** They are written now so that the journals of 0.8.0 have them.
- Rejected: a line of its own kind for a table's call. It is one more row in `markup_history` and one more kind in every count, for
  what a field on the lines says as well; D210 rejected it.
- Rejected: `body` on the line of the function asked for alone. A table's handler or a stub's target that comes back short would
  then have no word against it.
- Rejected: what a call decoded outside the function's body. It has no bound, and the wire does not say it.
- **Known limit: a line of an earlier candidate has none of the three,** and is replayed as a call of its own.
- **What holds it:** `MarkupJournalTests` writes a function's line with a table and two ranges, with 64 ranges and with 65: red with
  either field left out, and with no bound. `StubFunctionsTests` reads through `markup_history` the lines of functions defined by
  calls of their own, of a stub that brings its target, of a table and of a table whose slot brings a chain: each has the body its
  function had, and each of a table's the table, red with the body of the function asked for alone and with the table on the slots'
  own lines alone. `StandInEngineTests` has the engine refuse to list the functions behind a call that made two: the lines are
  written, the second without the field, red with the refusal let through. `SessionReplayTests` has a pass that makes one function,
  is refused another and leaves a third its own name: `left` is the second alone, red with none named and with the third named too.

## D291 — the MCP project's folders stand in one order, and a test reads it from the sources

**Accepted (amends D154's list of what `PersistStore` keeps, which `ImportSpec` leaves, and D155's words on a server too old to mask,
which for `transfer_markup` the call filter puts to the agent).** `architecture.md` said that `Tools/`, `Session/` and `Markup/` use
each other and that nothing holds their layering. The knot was `Session/` with `Markup/`: the manager writes the journal, and the
journal took from the sessions the records of an import, the library's store by the name of `PersistStore`, the form of a `program_id`
and the session a replay runs on. Beside it four helpers of `Tools/` were used from below, and two files at the top used a folder.

- **One order, from the highest:** `Program.cs`, `Tools/`, `Session/`, `Markup/`, `Payload/`, and the files at the top of the project,
  in no folder. A folder uses only what stands below it, however far below; the files at the top use no folder; `Program.cs` wires
  them all and uses any. A new folder gets its place before it gets a file.
- **The journal stands under the sessions.** The manager writes four kinds of the journal's lines, at an import, a quarantine, a
  writable open and a death of a JVM, and reads an import's placement back from it. The journal needs nothing of a session, only what
  an import stated and came to. A transfer already works on two clients and no session, and a replay takes six members of one, which
  `IReplayedProgram` names in `Markup/` and `ProgramSession` implements.
- **What every layer takes stands at the top,** as the options do: `ImportSpec`, `ContextEntry`, `MemoryPlanEntry` and `ImportOutcome`,
  what an import stated and came to; `ProgramIds`, the form of a `program_id`; and `ServerDiagnostics`, which tells of this machine and
  runs before a session exists.
- **A transfer calls the library's `CodeFingerprint` itself.** Its refusal of a server too old is then the library's exception, and the
  call filter gives the agent the text that the tools' wrapper gave.
- **The test reads the names in the sources, and not the assembly.** The build holds a file's namespace to its folder (IDE0130), so a
  type of another folder cannot be named without its folder. A file can use a type it does not name, one that a member gives out; in a
  strict order that member stands below, so its own file would name the folder above and be refused, and `Program.cs`, which names every
  folder, declares no type. In the assembly, signatures show no call in a method's body, where every use of `Tools/` from below stood,
  and a walk over the methods' code misses what the compiler folds away, a constant and a `nameof`.
- Rejected: the same order with `ImportLines` and `MarkupJournal` excepted, for the records of an import. The exception is two whole
  files, so a later use of the manager in the journal would pass, and what the test promises is whole only for a strict order.
- Rejected: `Markup/` over `Session/`. The manager would need an interface over seven of the journal's members, with the summary and the
  placement of an import between the two.
- **Known limits,** as no reading of names can promise them: a value held as `dynamic`, whose members the compiler does not look up, and a
  type found by its name at run time.
- **What holds it:** `LayeringTests` reads the whole text of each source of the project but `Program.cs` for the folders it names, and
  holds the folders on disk to the ones the order lists: red on the code before the moves, with a replay's program written
  `Session.ProgramSession`, with a folder the order lacks, and with a reading that finds nothing, as it has to find `Tools/` naming
  `Session/`, `Session/` naming `Markup/` and `Markup/` naming `Payload/`. It holds what that reading rests on: each file declares its
  folder's namespace, `Program.cs` declares no type, no `global using` and no other name for the project's namespace hides a folder, and
  the project file has no `<Using>` at all, red with each. Its pattern is tried on planted texts: a plain, a static, an aliased and a
  global `using`, one by `global::` and one on two lines; the folder before a type, by a part of the full name, by the whole and by
  `global::`, behind a range, with a line broken before a dot or behind it, and with `@` before any part; a `cref`; and a name behind a
  comment or behind a text that holds `//`. Each is red with its form out of the pattern. A member called `Session`, another namespace
  and a comment whose sentence ends with a folder's name are not seen. `StandInEngineTests` reads from the server's process what an
  agent is told by `transfer_markup` on a server too old to mask: red with the call filter's mapping of the library's exception out.
  `ImportSpecTests` holds that each option of the record that moved is a statement by itself (D123), red with each clause out in turn.

# The bridge — decisions

Append-only. Why the C# client, the wire contract and the Java server are shaped the way they are.
Status is `Accepted` once code confirms it. Newer decisions supersede, never edit, older ones.
The MCP server on top has its own record in [`../mcp/decisions.md`](../mcp/decisions.md).

## B1 — a markup transaction is never ended as aborted

**Accepted.** A program opened writable through `GhidraProject` carries an outer "Batch Processing"
transaction held open for the program's whole lifetime (`GhidraProject.initializeProgram`). Every
transaction the engine opens around an edit is therefore a **nested entry**, and
`DomainObjectDBTransaction.endEntry(id, false)` marks the **entire** transaction ABORTED. Nothing
resets that flag. When the outer entry finally ends — inside `GhidraProject.save()` — the manager
sees ABORTED, calls `invalidateWriteCache()` and rolls back to the last save, and `save` then
persists the wiped state and returns success.

So a single routine per-call failure — a data type applied over existing code, a duplicate name —
silently discarded every rename and comment made since the session opened, while reporting success at
every step. On the primary workload (hours of interactive markup) that is the worst failure this
codebase can have: invisible, total, and reported as fine.

Every mutation now goes through `mutate()`, which ends its transaction as committed unconditionally.
A failed multi-step edit keeps whatever it applied — for `applyDataType` that can mean cleared but
untyped — which is the accepted cost. Ghidra's own `GhidraScript` ends the same way.

The deeper fix is to stop opening writable programs through `GhidraProject` at all (use
`DomainFile.getDomainObject`, making engine transactions top-level). Not done: it changes open, save
and close together, and the flag alone makes nesting correct for this usage. Verified end to end —
the regression test fails on the old code with the plate comment reverted to Ghidra's import-time
text.

## B2 — the client is a .NET library, so cancellation is `OperationCanceledException`

**Accepted.** `GrpcChannelOptions.ThrowOperationCanceledOnCancellation` defaults to false, so a fired
token surfaced as `RpcException(StatusCode.Cancelled)`. Every `catch (OperationCanceledException)` a
caller writes — including `GhidraServerPool`'s own, written expecting it — silently failed to match,
and a user's cancellation was recorded as a server failure. It is set on the channel `Connect` builds;
`FromChannel` documents that a caller-supplied channel must set it too.

The interceptor still translates only the statuses whose raw form misleads (`Unavailable`,
`Unimplemented`, `ResourceExhausted`). Blanket translation was rejected: it flattens
`DeadlineExceeded`, `Internal` and the rest into one string-typed exception, throwing away the status
code — the only machine-readable thing a transport failure carries.

## B3 — no deadlines; a first analysis legitimately takes minutes

**Accepted.** No RPC carries a gRPC deadline, and that is deliberate: importing and analyzing an
uncached binary blocks for minutes, and any deadline short enough to catch a wedge is short enough to
kill real work. Cancellation is the caller's lever. What was added instead is death for the one state
that could not be recovered from — see B4 — and a server-side clamp on the client-supplied decompiler
timeout, so one pathological function cannot pin the engine lock for as long as it asks.

## B4 — a wedged JVM must die, because only death is healable

**Accepted.** `GhidraServerPool`'s only health signal is `Process.HasExited`. HotSpot does not exit on
`OutOfMemoryError` by default, so an OOM produced a process that was alive — never restarted — but
whose engine lock could be held forever: an overnight batch hung silently at hour one, or the slot
became a failure factory. `-XX:+ExitOnOutOfMemoryError` is now on by default
(`GhidraServerOptions.ExitOnOutOfMemory`), converting the unhealable wedge into the process death the
pool already handles by restarting the slot and retrying the item once.

## B5 — one batch per pool, and a broken environment says so

**Accepted.** Nothing stopped two overlapping `ForEachAsync` calls, and a server holds ONE program: the
second batch's open swapped the program under the first batch's item, whose artifacts were then written
from the wrong binary with no error anywhere. Overlap now throws.

A failed slot restart is also no longer treated as a failed item. Left alone, every subsequent item
failed instantly on the dead client and triggered another launch, so a broken environment (host RAM
gone, install unmounted) ground for hours at one startup timeout per item while blaming the inputs.
Three consecutive restart failures end the batch with a message that says the environment is the
problem. Three, not one: a single transient failure should not throw away twelve hours of work — the
counter resets on any success. (DeepSeek argued this against fail-fast, and it was right.)

"End the batch" has to mean *promptly*. The first implementation let the failure escape one worker
while the others kept pulling from the shared queue, so a 4-server run over 5000 binaries would carry
on for another eleven hours and only then throw — discarding a results array that by then was almost
complete. Strictly worse than the grind it replaced, because the work was done and then thrown away.
The workers now share a linked cancellation source, so the first environment failure stops the rest
near where it happened, and the thrown message says how many items had completed.

## B6 — a result that was cut short says so

**Accepted.** `FindStrings` capped its scan and returned success with no indication, so "exactly 40
matches" and "the first 40 of many" were the same answer — and a survey concluded a string was absent
from the binary. The reply carries `truncated`, and `FindStringsAsync` returns a `StringSearch`
(matches + the flag) rather than a bare list.

`ReadBytes` had the same shape: the server answers from at most 1 MiB, so a larger read came back
short and indistinguishable from "readable memory ended". The client now issues as many requests as
the caller asked bytes for and stitches them, so a short result means only what it says.

This is the same rule as the MCP layer's D13: a discipline that can be expressed as a return shape
should never be left to the caller to remember.

## B7 — one vocabulary per concept, across the whole surface

**Accepted.** `ListDataTypes` said `Structure`/`Union`/`Enum` while `GetDataType` said
`struct`/`union`/`enum` — same property name, same concept, two vocabularies, so filtering a list and
checking a layout with one literal never matched and produced an empty result rather than an error.
The server now derives both from `kindOf`.

Two more places where a value did not read as what it was:

- `ProgramInfo.ImageBase` was the only numeric address in a string-address API. The obvious use —
  feeding it back as an address — turned base `0x1000` into `"4096"`, which the hex-only parser read
  as `0x4096`: a plausible wrong answer. It is a hex string like every other address; arithmetic
  costs one `ulong.Parse`. (DeepSeek wanted both forms kept; rejected as two fields for one concept,
  and the parse is additive to add later if the friction shows up.)
- The proto claimed addresses could be "hex or decimal". They never could — every path parses hex.
  The comment was the lie, and it lived in the file both sides generate from.

## B8 — "not requested" and "empty" are different answers

**Accepted.** `GhidraFunction.Calls` and `FunctionDetail.Callers` were non-null and left empty when the
caller had not asked for them, so the natural leaf-function query `f.Calls.Count == 0` matched every
function on the default call — plausible LINQ, garbage answer, no signal. Both are nullable now: null
is "nobody asked", empty is "genuinely none". Making this nullable after 1.0 would be source-breaking,
so it was now or never.

## B9 — an argument in the wrong position must not compile

**Accepted.** `SetBookmarkAsync(address, type = "Note", category, comment)` put the payload last behind
three optional strings, so `SetBookmarkAsync("0x1000", "decryption table pointer")` created a bookmark
whose *type* was that text, with an empty comment — and Ghidra creates unknown bookmark types on
demand, so it succeeded silently.

Reordering alone was rejected: it silently remaps existing positional call sites on recompile, which
is the same class of failure being fixed. `type` became a `BookmarkType` enum at the same time, so
every old call is a **compile error** instead. It also removes an inconsistency — comments already
took a `CommentType`. Ghidra permits arbitrary bookmark type strings; the escape hatch for the long
tail is `RunScript`.

## B10 — the JVM's last words are kept, bounded, and reported

**Accepted.** The startup log accumulated every line of a JVM's output forever, with no reader after
startup — a steady leak per server, times N, for hours. It is a bounded tail now. The point is the
inverse of the leak: when a server dies mid-call, the transport says only "could not reach a
GhidraSharpServer" — advice to start one, for a server this library spawned and watched die — while
the actual cause sat in that buffer and was thrown away by the restart. The pool now attaches the
tail to the failure it reports.

## B11 — stream backpressure is a known gap, not an oversight

**Accepted.** `DecompileFunctions` calls `onNext` without consulting `ServerCallStreamObserver.isReady()`.
grpc-java never blocks `onNext`, so a consumer slower than the decompiler accumulates the remaining
output in server heap. The fix is not cheap: the engine produces under the single global monitor, and
parking the producer there would deadlock every other call on that server. Doing it properly means
moving production out from under the lock. Deferred deliberately — today's consumers drain into memory
on loopback — and recorded here so the next person does not rediscover it as a mystery OOM.

## B12 — a harness that cannot tell "they differ" from "one of them did not run"

**Accepted.** `bench/verify.py` reported every target as `DIFF: functions, symbols, decompile,
instructions, xrefs_to, bytes, function_detail, datatypes` — all eight capabilities, all six targets,
including `bytes`, which is raw memory. Nothing regresses like that. The bridge side had produced no
files at all, and the comparison read "no file" as "different file".

The cause was our own correctness fix. `OpenProgram(projectPath:)` used to fall back to the first
program in the project when the name did not match, and B-era work removed that fallback because a
caller keying on success was analyzing the wrong binary. `bench/GhidraSharp.Parity` opened the project
by the **project** name and had been living off that fallback — exactly the way the integration
fixture had, which was caught at the time. The bench was not.

Two things are fixed, and the second is the one worth generalizing:

- The extractor is told the program name rather than guessing it, and the pyghidra twin's approach —
  discover it from the project — is what it should have been doing all along.
- `verify.py` now checks the exit code of both extractors and reports `EXTRACTOR FAILED — not a
  comparison`. A tool whose output feeds a public correctness claim must not be able to express a
  failure as a finding. This is B6 and D13 again: the shape of the result has to make the two states
  distinguishable, because a reader will not.

Cost of the gap: the README's parity claim was unverified from the day the fallback was removed until
this run, and the report on disk described an older build. The release checklist now names re-running
the harness as a step, rather than trusting the file that is already there.

## B13 — a callee is an address, and a thunk says what it forwards to

**Accepted.** `FunctionInfo.calls` held names, and everything above it, `call_graph` first, had to key on them. A name does
not identify a function. On Ghidra's own Linux `decompile` 1,202 names are shared by 4,481 of 9,380 defined functions, and
on `decompile.exe` 16 by 44 of 6,395, measured on 2026-11-01 with Ghidra 12.2 by `analyzeHeadless` with a post-script
grouping `getFunctions(true)` by `getName()`. So `call_entries` runs beside `calls`, at the same index. `calls` keeps its
names and its meaning, which `bench/` compares against pyghidra.

The two facts behind the shape, from the same script:

- **An edge to a loader's placeholder has to name the import.** A PLT stub's one recorded callee is the placeholder D36
  leaves out of every list, whose address nothing hands out. `call_entries` gives the import's `EXTERNAL:` address, the one
  `ListImports` gives, so a walk can start there and arrive there.
- **A thunk's forward is not in `calls`.** All 121 thunks of the Linux binary have their target among their callees, and
  35 of the 36 of `decompile.exe` have no callee at all, because a `JMP` is not a call. Read as a leaf, each ends a walk that
  should go through it. `thunk_target_*` says it for every thunk, with `calls` left as Ghidra has it.

Parallel lists rather than a message per callee, because a new message would leave an older client reading an empty `calls`
and a newer one reading an empty list from an older server, and either reads as every function being a leaf. With parallel
lists an older server shows as a count that disagrees, and the client refuses it.

## B14 — a name several functions have is refused, with every entry

**Accepted.** `resolveFunction` answered a name with the first function in address order. B13 gives the size of that: 4,481
of the 9,380 functions of a C++ binary have a name another function has too, so a by-name read of one of them returned some
other function about as often as not, and said nothing. D26 fixed this for writes, and reads kept it.

The refusal is an error with data, not only a message: `ambiguous_entries` on the reply becomes
`AmbiguousFunctionNameException.Entries` in the client. A caller has to be able to act on it without parsing text, and the MCP
layer has to tell it from "no such function", because it falls back from a name that could be an address to that address. A
shared name `dead` read as address `0xdead` would be this bug again.

A thunk and its target count as two. A thunk holds 7 of the 16 shared names of `decompile.exe`. Answering with the target would
hide a real choice: they are different addresses with different callers, and the refusal costs one turn.

The loader's placeholder does not count when anything else has the name. A PLT stub and its placeholder have one name on every
import of every ELF, so counting it would refuse them all, for a row D36 already says is the import over again.

The message shows at most 20 candidates, because one error can otherwise fill a context window: on the Linux binary `clone` has
285 functions and `applyOp` 163. `Entries` has them all, and the message says a list shows the rest.

`RenameSymbolByNameAsync` still takes the first symbol of a name. It is not a function lookup and has its own step to take.

## B15 — a function's body is a list of runs, and its size is only their total

**Accepted.** `size` is `getBody().getNumAddresses()`, a count. Both places that answered "which function is this address in", the MCP
server's `FunctionIndex` and `BatchExtractor`, read it as an extent, `[entry, entry + size)`. That fits a contiguous body starting at its
entry and nothing else. On Ghidra's own Linux `decompile`, 4,045 of 9,380 functions have a split body, 20,900 runs in all, and 310 have a
run below the entry, measured on 2026-11-01 with Ghidra 12.2 by counting `GhidraFunction.Body` over one `ListFunctionsAsync`.

An address in a far run found no function, or found the one whose count happened to reach that far. `anchors` on `__cxa_throw` gives 736
calls and 2 data rows. Before, 658 of the calls had no `containing_function`, which the description said meant the import's table entry and
not a caller. After, 407 of those have their function and 12 others stopped naming the wrong one. All 738 rows agree with `function` at
their `call_site`, which is `getFunctionContaining`, and that is why the 251 left are not a defect: they are calls from code no function
covers. D59 has what that means for the tool's description.

So `FunctionInfo.body` carries the runs. Decisions inside it:

- **Always sent, rather than opt-in like `include_calls`.** The engine reads the body for `size` anyway, so it adds no pass. It adds bytes:
  about 460 KB to a reply of about 356 KB on that binary, a little over double, and on a loopback connection that showed no cost in time: 234
  to 287 ms through `list_functions` afterwards, against one sample of 436 before. An opt-in would need an argument on a method called
  `ListFunctionsAsync(false, ct)`, and a null `Body` for every caller who forgot it, for the same mistake to be available again.
- **A message per run, where B13 chose parallel lists.** B13's reason was an older server showing as a count that disagrees. Here it shows
  as no runs, and every function holds at least its entry, so `FunctionIndex.Of` refuses that rather than answering "in no function" for
  every address.
- **`FunctionIndex` moved into the client and is public**, because there were two copies of this lookup with one defect, and a library caller
  holding `Body` has the same question. Runs are kept per address space, since the old search picked its candidate by number across spaces
  and then gave up on a mismatch, so a function in another space could hide the right one. That part is from reading the code; nothing here
  has been measured on a Harvard target.

## B16 — where addresses count words, an address is a word and a byte in it

**Accepted (corrects B15's "nothing here has been measured on a Harvard target").** Ghidra prints an address in a space whose unit is wider
than a
byte as the word, then the byte in it after a dot if that is not the first: `code:0002.1`. So where a language's code counts 16-bit words, every
body ends in that form. `AddressText` had no such shape, `FunctionIndex.Of` dropped each run it could not read, and `Body.Count` above zero
meant its
refusal did not fire. On `avr8:LE:16:default` every function had no runs, and `anchors` named no caller, where before B15 it named them all.
Its
description said such a row is a call from code no function covers, which was false.

So the text reads as two parts, the number and the byte in the word, compared in that order. They stay apart because the text does not say
how many bytes make
a word, so nothing here could add them into one number. And a run the client cannot read is now refused, as a list with no bodies is,
because dropping it
gives the same false answer one run at a time.

Measured on 2026-11-01 with Ghidra 12.2, through `anchors` on a written fixture (`Anchors_names_the_caller_where_addresses_count_words`).
`.anchors.tsv` goes
through the same index and was not run on such a target, as `BatchExtractor` takes no language and it would need an ELF for that processor.

## B17 — the server says where a read goes on

**Accepted (changes how B6 stitches).** The client went on from the address the server echoed plus the bytes it got. Where addresses count
words that adds a
byte count to a word number. A read of 200 bytes from `code:0000`, with 128 bytes there, a gap, and a block at word 0x80, asked next at word
0x80 rather
than 0x40, found that block, spliced it on as if contiguous, and reported `end_of_memory` after the total, measured on 2026-11-01 with
Ghidra 12.2 on `avr8:LE:16:default`
(`A_read_where_addresses_count_words_ends_at_a_gap`). Nothing in the address text says how wide a word is, so no parsing could fix this.

So `ReadBytesReply.next_address` carries the address just past the data, worked out by the engine with `addNoWrap`, and the client goes on
from that. Decisions inside it:

- **`optional` in the proto, set on every success, so its absence means an older server.** The top of an address space also has nothing past
  it, and is ordinary
  for a target with its vectors there, so an empty string alone would not tell those apart. A read that has to go on and cannot is refused
  rather than cut short,
  which would read as memory ending. A read the first reply satisfied still works against an older server.
- **`ReadMemoryAsync` is new, returning `MemoryRead`, and `ReadBytesAsync` stays.** Its bytes are what most callers want, and the tools need
  the address.
- **`next_address` in `read_bytes` is on every read that came back whole**, not only at `length_ceiling`. A caller paging its own reads has
  the same trap below the
  ceiling, and it costs about 30 characters in a reply of thousands. `read_string` has it at its ceiling, the one place it says to read on
  from an address.
- **`AddressText.Advance` is gone**, and with it the check for a 64-bit wrap, which `addNoWrap` now does in the one place that knows the space
  (`A_read_reaching_the_top_of_the_address_space_keeps_its_bytes_and_goes_no_further`).

## B20 — ApplyDataType asks before it clears, and names everything the clear took

**Accepted (supersedes B1's "for `applyDataType` that can mean cleared but untyped" for every failure known).** Run
on 2026-11-01. `set_type` of `char[4096]` on a 0x400-byte block replied with an error, took the listing from 10
instructions to 0, and left the session reading as clean with no line in the journal. The loss stayed through any
later save, and went away if the session was evicted. `void` did the same to one instruction.

`createData` refuses a range past the memory and a type with no length only after the clear has run, and B1 means a
failed edit keeps what it did. So both are asked first, and the type is sized as `createData` sizes it: a string's
length is in the bytes it lands on, and sized from the type alone the clear took one byte, took an instruction with
it, and the create then failed on the next instruction. That one now succeeds and reports what it displaced. Nothing
known fails past those checks. What did would leave the whole range cleared, and B1 still says why that is accepted.

`replaced` read only data starting at the address, so an `int` straddling it or overrun by the type's length came back
empty, which reads as nothing there, beside a `displaced` of `data`. Its name was gone from then on. It now names all
the defined data the clear takes, with the address of any that did not start here, because a bare name would say it
sat here, and stops naming past eight, because a byte array laid over a table can take thousands.

## B21 — a client that started its server asks the process before it explains the silence

**Accepted (carries B10 past the pool).** B10 kept a JVM's last words and handed them to the pool, and left every other
caller with what it set out to fix: a server this library spawned and watched die, reported as advice to download one.
Measured on 2026-11-01 by a script halting the real JVM with exit code 173: the call in flight gets `Unavailable`, and
so does a call made after.

A client from `GhidraServer` now has `ServerCallWatch` next to its channel. On a status that could mean the server has gone
it asks the process, which takes a moment because a socket closes before a big heap has finished going, and throws
`GhidraServerDiedException` with the exit code and the last output. A process still running after that wait gets its own
message on `Unavailable`, and any other status stays what it was. `GhidraClient.Connect` knows of no process, so what it
says about an empty port does not change, nor should it.

`GhidraException` is no longer sealed for this. The death has to stay a `GhidraException` with an `RpcException` inside, because
that is the shape `BatchExtractor` already sends back to the pool as a transport failure, and a catch written against the
old type keeps working.

## B22 — a call that never returns is ended by ending its JVM, and only if asked

**Accepted.** A call can stop answering with the JVM alive: a native call that does not come back, a deadlock, a process
frozen from outside. `ExitOnOutOfMemory` (B4) does nothing for that one, and nor does anything else. A cancel stops only the
wait, and the JVM keeps its engine lock with every later call queued behind it. `HasExited` stays false, so the pool does not
restart the slot. `GhidraServerOptions.CallLimit` kills the server when one call goes unanswered that long, and the call throws
`GhidraServerDiedException` with `KilledFor` saying which. The default is no limit, because the kill costs whatever is unsaved
and only the caller knows what its calls are worth.

- **Whatever may rightly take hours has no limit, and stops the count for the rest.** A script, an import and the sweep. A
  read sent behind a running script waits on the engine lock, and a kill over that wait would cost the script. So nothing is
  counted while one runs, and a call behind one starts its count when that ends.
- **So do the calls before a program is open.** The first engine call in a JVM carries Ghidra's own start-up. Nothing can be
  lost yet, and a caller who cancels one frees it.
- **The count is ticks of a timer, not a clock read.** A clock can run on through a machine's sleep, as Windows' do, and a
  call in flight when a lid closed would wake to a kill. No tick fires in that sleep, and a host too busy to run this one is
  not evidence against the JVM.
- **It sits in the client.** It needs the transport's view of the call, and the method's name, so the kill can say which, and a
  pool's consumer has the same hang.

Not built: asking the JVM whether it is stuck. `Ping` does not take the engine lock, so it answers the same either way, and
telling a slow call from a stuck one needs a clock anyway.

## B23 — the limit counts how long the engine has answered nothing, not how long one call has waited

**Accepted (supersedes in B22: that `CallLimit` kills "when one call goes unanswered that long", and that a long call "stops the
count for the rest").** An attack on 2026-11-01 through the real server found three faults, one way wrong and two the other, all
from giving each call its own count.

- **A healthy JVM was killed for a queue.** A call's count ran from its send, so its wait behind other typed calls counted, though
  B22 excuses the same wait behind a script. Six decompiles of half a second under a limit of two seconds took the JVM and its
  unsaved work.
- **A cancel started the count again.** Under a host whose own timeout is shorter than the limit, no call ever reached it, and the
  JVM stayed frozen for good.
- **A script sent behind a stuck call stopped the count for good.** It could never finish, so the stuck call's count never moved.

So there is one count. It ticks while a call waits and the oldest one waiting is not one that may rightly take hours. Decisions
inside it:

- **Any reply restarts it, except Ping's.** Every other engine call takes one lock, and an engine error still comes back as a
  reply from inside that lock, so a reply says the engine got that far. A status that is not OK says nothing either way.
- **A cancel restarts nothing, and nothing is counted while nobody is asking.** The client cannot see the end of a call it gave up on,
  which may be the moment after, so counting it then would kill an idle JVM. A JVM stuck with nobody asking costs nobody anything
  until the next call, which picks up the count where it stood.
- **A long call stops the count only when it is the oldest waiting.** A call behind it is only waiting for it, and it behind
  anything else is doing the same.
- **A call given up on leaves the line, so a long call sent after one can stand first with the engine stuck.** Only its sender can
  rule that out, by sending an ordinary call first and seeing it answered. `run_script` does (D51), and a consumer with its own
  limit needs the same. The cost is one small call, and it is not built in here because only the sender knows what must not
  happen if that call never returns.

Not built: a fair engine lock. "Oldest waiting" is the order of sending, and `synchronized` promises no order, so a read sent in the
same moment as a script could lose the race and be counted behind it, and a script past the limit would then be killed. That takes
both the race and hours of script, and a fair lock means rewriting all of the engine's call sites. Nor has a retried call been made
cheap: one so slow that every attempt is given up on before its answer comes keeps the engine busy and answers nobody, and is
killed at the limit like a stuck one.

## B24 — a start ends with an answer from the child it spawned

**Accepted.** A port found free here and bound there could go to another process in between, and any TCP accept on it counted as
ready, so a caller could get a client talking to whatever held the port. The JVM now takes the port and names it on its stdout,
and the client reads that line from its own child. A bearer token would prove the same at the cost of the settled posture, that
the server is loopback and unauthenticated, for a single-user tool. The race was read from the code and never seen.

`StartAsync` then pings under `StartupTimeout`, which makes three things true that were not. A Ghidra that cannot load fails the
start and not the first real call. `GhidraServer.Info` says what is running, where the claim that the handshake makes skew loud
was untrue, since nothing but the sample called it. And an older server, which prints the 0 it was given, fails loudly. Ghidra's
load is now paid at the start, in parallel across a pool: the same cost, earlier. `Ping` joins the calls the call limit does not
count, because the first one carries that load and has the start's own deadline.

The engine's hardcoded install path is gone, since a path nobody has only moved the failure. A `LinkageError` is no `Exception`,
so a jar missing or from another version escaped every handler and gRPC said a bare `UNKNOWN`; an interceptor gives it its cause.

## B25 — canceling ends the wait, and a script may hear of it

**Accepted (supersedes in B3: "Cancellation is the caller's lever").** Only the whole-program sweep ever checked for a cancel. For
every other call a cancel ends the client's wait, the lease drops, and the JVM keeps its engine lock, so the next call is admitted
and hangs behind it. Killing on cancel is declined: the program's unsaved edits are worth more than the time.

A script's `monitor` is now backed by its call, which helps only a script that checks it, and nothing can stop one that does not.
On the MCP side D41 stands: a caller leaving `run_script` does not cancel the call, so what reaches the monitor there is a forced
close. `GhidraServer.CallGivenUp` names the latest call given up on until the engine next answers, and `list_programs` shows it. It
says the JVM may still be on that call, not that it is, since nothing can see the end of a call given up on. The way out of one
that never ends stays B22's limit, or a close.

## B26 — the count can run through a script, in one shape, and that is accepted

**Accepted (supersedes in B23's "Not built": that a read overtaken by a script takes "hours of script", and the flat "no limit" this let
D47 and the tool's description go on saying).** A read sent just before a script can lose the race for the engine lock. It is then the
oldest call waiting and is no script, so the count ticks through the script, and a script past the limit takes the JVM and the unsaved
work with it. The conditions are one read in flight as the script is sent, losing that race, and one script past the limit: at the default,
1800 seconds. Measured 2026-11-02 at scaled limits on a healthy JVM, with reader loops of 0.55 s decompiles: once in 46 script sends.

Not built: the engine saying so. `Ping` is off the lock, so a `script_running` field on its reply could tell a script holding the lock from
a
stuck read holding it, and a watch could ask before it kills. That is a wire field and a probe for a case nobody has met at the default, and
the cost of the case is said out loud where a caller reads about the limit.

## B27 — before a kill, a watch asks whether a script holds the engine

**Accepted (supersedes B26, which accepted this shape rather than curing it, and its "Not built").** A read that a script overtook kept
the count running through the script, and a script past the limit took the JVM and the unsaved work, with nothing wrong. So `PingReply`
gains `script_running`, set under the engine's lock and read off it, which says what B23 could not: whether the lock is held by a
script or by a call stuck holding it.

At the limit, with a `RunScript` in line behind the call that would be killed over, the watch pings, with five seconds' patience. A script
holding the engine restarts the count. Anything else kills as before: a false, which is also what a server older than the field says, or
no answer, as a frozen JVM gives. Measured through the real server before the fix: a read waiting behind a script for 8 seconds under a
limit of 3 was killed. Decisions inside it:

- **Only with a script in line.** B25 leaves the limit as the way out of a script that never ends once its caller has gone. Asking
  before every kill would switch that off, as such a script holds the engine for good.
- **A restart and not a pause.** The script's end is a reply, which restarts the count anyway, and a script that outlasts a second limit
  is asked about again.
- **A reply that arrives during the asking wins over a false.** The ask takes time the engine may spend finishing, and killing on a stale
  answer is the fault this exists to cure.

B23's fair lock stays unbuilt, and this removes its only cost.

## B28 — a failed item is a row with its reason

**Accepted.** A batch counted the functions the decompiler refused and dropped each one's address and reason, skipped a symbol whose
references the server refused and left no trace of it, and held a failed binary only in a summary that lives in memory. So a function
missing from a `.c` read the same as one that was never there. `<stem>.failures.tsv` and `BinaryExtractSummary.Failures` now hold a row
for each: kind, address, name, reason. A function past the server's instruction limit, on the real decompiler, is the test. Decisions
inside it:

- **The function list says what a sweep owed, and the stream does not.** A recycle failure ends the stream cleanly after one failure with
  no address, so counting what the stream said misses every function after it. The list and the sweep walk the same functions and print
  their addresses alike, so each listed function with no C gets a row, and that failure with no address is its reason.
  `DecompiledFailed` is now these rows, and `DecompiledOk + DecompiledFailed` is `FunctionCount` whenever the sweep ran.
- **Always written, with only its header when nothing failed.** Otherwise no file has two meanings, and a row from an earlier run of the
  same stem outlives the run that cured it. No file means the run did not finish that binary.
- **What an attempt recorded outlives its throwing.** The `.c` it wrote has those holes, and the binary's own row goes beside theirs.
  A retry starts the list over, because what it writes replaces what the attempt before it wrote.
- **A row that cannot be written costs only itself.** A binary's own row is written once the pool has finished, so a full disk throwing there
  would lose every other binary's summary. `Error` says it could not be written instead.
- **The summary holds a reason whole and the file holds it on one line.** A dead server's reason carries its last output, and a row is a line.
- **The `.c` carries no marker.** Two lists of what failed would drift, and this one can be read without parsing C.

Cancellation and an environment failure still end `RunAsync` by throwing (B5), with no summaries, and write no row for a binary already
failed. The exception says how far the run got, and those binaries have no file, so a rerun is what they need.

## B29 — `PreviewDataType` says what `ApplyDataType` would take, with nothing written

**Accepted.** A caller deciding whether a write costs anything had no way to ask. `replaced` and `displaced` come back only once the clear has
run, and a client cannot work the range out for itself: a string's length is in the bytes it lands on, and on a word-addressed space only the
server can add to an address (B16, B17). The replay's dry run looked for an instruction at the type's first byte, so `uint` two bytes before
a
function's entry predicted a clean write and the real run took the entry with it.

It runs the checks `ApplyDataType` runs before clearing and the same walk of what the clear takes, so the two cannot disagree. A type's own
refusal comes back as `ApplyDataType` would give it. `first_instruction` is the lowest instruction in the range, which is what a caller has
to name
when it warns about one.

## B30 — a call is bounded by how long the engine answers nothing, not by how long it takes

**Accepted (supersedes B3).** B3 holds in its first claim: no RPC carries a gRPC deadline, because an import or a first
analysis rightly takes minutes and any deadline short enough to catch a wedge kills real work. The rest of it no longer
describes the client:

- **A cancel ends the caller's wait, not the call** (B25). The JVM keeps its engine lock until the call ends, so canceling is
  no way to free a server.
- **Death is the answer to two states, not one.** `ExitOnOutOfMemory` still covers the JVM that cannot recover (B4). A call
  that never returns while its JVM lives is the second, and `GhidraServerOptions.CallLimit` ends it by ending the JVM (B22). The
  limit counts how long the engine has answered nothing while someone waits, not how long one call has taken (B23), and asks
  before a kill whether a script holds the engine (B27). It is off by default in the client; the MCP server sets it.
- **A start has a deadline.** `StartAsync` pings under `StartupTimeout`, so a Ghidra that cannot load fails the start (B24).

The server-side clamp on the decompiler timeout a caller supplies stands as B3 gave it.

## B31 — resources are read from the directory in program memory, not from the loader's markup

**Accepted.** Ghidra's PE loader marks the resources up: a label and a data type on each, a comment naming each string's
id, a structure over a version resource and its strings copied into the program's options. All of it is made from the
bytes and can be renamed or cleared since, and a string's id would come back by parsing comment text. `ListResources`
walks the directory itself, from the header's data directory entry, in the program's memory at the image base.

- **A string is given the id a program loads it by.** The directory files strings sixteen to a block, block `n` holding
  ids `(n - 1) * 16` to `n * 16 - 1`; the reply gives each string its own id, and the MCP tool asks for the block a string's
  id is in.
- **Damage is an answer.** A resource whose data runs past its block, leaves program memory, or stands where a directory is
  carries an error and keeps what was read before it. A directory reached a second time reads as empty, and a data entry
  that a second entry leads to is decoded once: the repeat gives its address and size and says it was decoded already.
- **One call has a budget.** Directories, names and data can overlap, and every row repeats its type's name, so an image of
  a megabyte can describe gigabytes of reading and of reply: before this bound, 2000 entries leading to one 1 MB string
  block, in an image of 1.06 MB, ran a 512 MB heap out, and a server JVM exits on that. What one call reads from the
  image and the characters it replies with count against 32 MB; past it the call fails and says to ask for one type, or
  one type and id. At three UTF-8 bytes a character the reply stays under the 256 MB message limit, and an image a
  linker wrote spends about what its directory, names and decoded resources take in the file. A failure, not a cut
  list: a list cut short by size alone would read as the whole of it.
- **When the headers were not loaded**, the `.rsrc` block's start is taken for the directory. A program that is not a PE
  image says its format, with no error.
- **The reader uses no Ghidra type**, so its unit tests run on images they write.

## B32 — `ListProjectPrograms` reads a project as a view, without its lock

**Accepted.** `OpenProgram(projectPath:)` needs a program's name, and no call said what a project holds, so every caller
carried the name: the integration fixture, `bench/GhidraSharp.Parity`, and the MCP layer in its `.program` marker. A list
taken under the project's lock would fail exactly when the question matters most, while another process has the project
open.

- **A view, as Ghidra opens another user's project.** The project data is opened read-only, which takes no lock, and
  closed before the reply; the project this JVM has open is read from its own root folder.
- **Every folder, by path.** Each program comes with its path in the project, its language id without the version Ghidra
  writes after it, and the SHA-256 of the file it was imported from, which is how the MCP layer finds its binary's program.
- **`OpenProgram` takes that path.** A name that starts with `/` is a path, since no program name holds one, and it is the
  only way to a program in a folder. A bare name is matched as before.

## B33 — a program is found by its hash under the project's lock, and the list reads under that lock too

**Accepted (supersedes B32 on the lock).** The MCP layer found the program of an entry whose name marker went with B32's
list, before its open took the lock, so a project another process held was read through Ghidra's lock-free view, and its
entry written to, before the open learned the project was held (D115). A caller that knows the binary and not the program's
name needed a way in that takes the lock first. And the view itself, measured beside a holder that saves, wrote into the
project and got in the way of the holder's own deletes.

- **`program_sha256` on `OpenProgram`.** With a project and no program path, the server opens the project, which takes its
  lock or fails with Ghidra's refusal, and only then reads its programs, in every folder, for the one that records this
  hash as the SHA-256 of the file it was imported from. Exactly one must: none or several fail, naming each program with
  the hash it records.
- **Rejected: the only program when none records the hash.** A program that records another hash was imported from
  another file, and a caller who asked by hash would be handed the wrong binary while every call after it succeeded.
- **`path_in_project` on the reply,** the path `ListProjectPrograms` gives and `OpenProgram` takes, since an open by hash
  is how a caller learns where the program sits. Empty for a binary opened without a project.
- **An open by hash with no path in its reply fails in the client.** A server older than the field skips it as unknown,
  sees a project and no program path, and opens the first program in the root folder, as every release before this one
  does; every server that reads the hash fills the path for a program in a project, so an empty one tells them apart.
- **The list takes the project's lock while its view reads,** the lock Ghidra's own open takes, and lets it go before the
  reply. A project another process holds is refused with the words Ghidra's open uses, `Unable to lock project`, and the
  user, host and time its lock file names. The project this JVM has open is still read from that open.
- **Why the view no longer reads beside a holder, measured.** On Windows 11, Ghidra 12.2 and JDK 25, one JVM held a project
  writable and saved while a second listed it through the view; four runs, 4500 saves and 78,744 lists in all. No save
  failed, and the saves took what as many saves with no lister took (first run: median 107.3 ms against 107.7, p95 114.6
  against 112.7). But in one run of 1000 saves, 9 left a third version on disk, an older one whose delete failed, and one
  list of 18,267 came back without the program or without its hash; the 4500 saves with no lister left no third version.
  The other three runs showed neither.
- **Why a save survives it, from Ghidra's source.** A save renames its pre-save file to the next `db.N.gbf` and then deletes
  the older versions, ignoring a delete that fails, so no save replaces a file a reader can hold, and a later save deletes
  a version left behind. A reader needs the file open only at the moment of the delete, not across a whole save.
- **The view writes, too:** a `versioned` folder in a project that has none, which Ghidra says a project that was shared
  and is no longer can lack. With that folder deleted by hand, a list of a held project changed the time written of the
  folder that holds it.
- **Rejected: keeping the view and refusing only a project with no `versioned` folder.** That removes the one write, but
  not the failed deletes or the short list, which any project can meet; nor, from Ghidra's source and not measured, the
  holder's own open failing to rename `~index.dat` when an earlier session left index journal entries and a list has that
  file open, or the view contacting the server of a shared project.
- **Rejected: listing a held project from a copy,** as the MCP layer's snapshot reads one (D99). It costs the project's size
  to answer a list, and the caller that needed the list of a held project most, the MCP layer, now opens by hash.
- **What the lock costs:** another process that opens the project while a list reads it is refused, as it would be by any
  holder, for as long as a list reads (a list through the view took about 12 ms in the first run).
  `ProjectProgramsTests` lists a held project 20 times and finds each list refused and none of the project's files
  changed, by name, size and time written.

## B34 — a server older than the client throws `GhidraServerTooOldException`

**Accepted (adds to B2 on what `Unimplemented` becomes, and to B33 on the open by hash).** The client finds a server older than itself in
six places: an RPC it lacks, an open by hash it answered without reading the hash (B33), callees named without their entries,
a function with no body, a read that does not say where it goes on, and a read as a type answered with what the program holds
(D106 in [`../mcp/decisions.md`](../mcp/decisions.md)). Each threw a plain `GhidraException` whose words said
to update the server, so a caller that adds its own advice to a failure could not tell this one from the program or the
project being wrong. The MCP layer's open of a cached entry did that: it said every open fails until the entry's folder
leaves the store, and to move it out. Moved out, the folder costs a re-import, and the older server fails that open the
same way.

- **One type for all six,** derived from `GhidraException`, so a catch of that still takes it. Its constructors are the
  client's own, as `GhidraServerDiedException`'s are: only the client knows what it read.
- **The MCP layer lays a cached open's failure on the folder only when it is neither this nor a dead server.**
  `SessionManager.CouldBeTheCachedProject` says which, and `CachedOpenRefusalTests` holds it with the exception the client
  throws against a fake server that skips the hash.
- **The port check at start (B24) stays an `InvalidOperationException`.** `GhidraServer.StartAsync` fails there before any call,
  as every other start failure does, and "most likely older" is a guess the port alone cannot settle.
- **Rejected: matching "older than this client" in the MCP layer's catch.** The words are the client's, in another
  assembly, and a reworded message would bring the folder advice back without a test noticing.

## B36 — the wire says what a language does not decode

**Accepted (adds an RPC and fields, and changes no meaning an older peer reads).** The wire behind D126, D127 and D128:

- **`FlowGapsReply` gains `undecodable_flow_targets`, `undecodable_flow_samples` and `decoded_by_variants`,** the last a
  `VariantDecodes` per other language, `{language_id, flow_targets}`.
- **`ListLanguagesRequest` gains `compare_variants`, and `LanguageDescriptor` gains `not_decoded`,** a `VariantGap` per other
  variant, `{language_id, encodings, mnemonics}`. The comparison is asked for, not given: it decodes 65,536 encodings under
  each language it names, and a list of every language would pay that for each. `ListLanguagesAsync(nameContains, ct)` keeps
  its meaning and asks for none; `ListLanguagesAsync(nameContains, compareVariants, ct)` is the overload that asks.
- **An older server answers none found.** It skips `compare_variants` and leaves the new fields zero and empty, and the client
  cannot tell that from a server that looked. No check is added for it: a released server older than this client already
  fails the start (B24), so only a build from between releases answers that way.
- **`mnemonics` is the whole list, in order.** The client and the wire carry what the server found, most encodings first;
  the MCP layer is where the reply is cut to fit a reader (D126).
- **`DecodeInstructions`, a new RPC:** `{address, count, language_id}` in, `{language_id, instructions, stopped_at,
  stop_reason}` out, a `DecodedInstruction` per row, `{address, mnemonic, representation, raw_bytes, flow, in_listing}`.
  Its own message, not `Instruction`: that one's masked text, stack variables and constants come from the listing and the
  analysis behind it, which a decoded row has none of, and empty fields there would read as none found. The server takes the
  count limit, 256, so that the engine's lock is held for a bounded read.
- **`DecompileRequest.as_entry` and `DecompileReply.no_function`,** with their own client call,
  `DecompileFromAddressAsync`, beside `DecompileAtAsync`: a caller that passes an address and expects a function keeps
  getting a refusal where none is. `as_entry` with a name and no address fails, since a name that matches no function has
  no address to start from. An older server skips `as_entry` and refuses as before, so the old answer is a refusal and not
  wrong C.
- **`CreateProjectRequest.pointer_tables`, a `PointerTable` per table, `{address, count}`, and `SeedOutcome.target`.** A
  `pointer` row keeps `address` for where the pointer is, as a stated seed's is where the caller put it, and `target` for
  the code it leads to. The server holds the count limit, 4096; the client refuses only a count below one, as a negative
  one would wrap in the unsigned field. An older server skips the tables and reports no row for them, so a caller counting
  its `pointer` rows sees that none were read.

## B37 — a Java script is compiled alone, leaves no bundle behind, and a failure carries what it printed and where

**Accepted.** `RunScript` registered the script's folder as a source bundle, and Ghidra builds a source bundle's whole folder at
once. So every file beside the script was compiled with it, and every diagnostic of the folder came back as the script's own.
A file beside it declaring a class of the same name refused it as a duplicate, whichever of the two Ghidra met second. A file
that does not compile did not refuse it, measured before the change: Ghidra drops the files that fail and builds again. And
each run's bundle stayed: its classes under `osgi/compiled-bundles/<hash of the folder's path>` in Ghidra's user settings,
which nothing deletes, came to 9,060 folders and 26 MB on one machine.

- **A `.java` script is copied into a new temporary folder of its own,** and that folder is the bundle. A script in another
  language runs where it is, as before.
- **Only the compile sees the copy.** Before the script runs, its source file is set back to the file the caller named, so a
  `.properties` file beside it still answers its `ask` calls on the headless server, and `getSourceFile()` still names where it
  lives. A compile error names that file too, not the copy, which is gone by the time anyone reads it.
- **The cost: the rest of the folder is no longer part of the compile.** A script that used a class from another `.java` file
  beside it, which the folder's bundle used to supply, is refused with `cannot find symbol`. Such a class goes into the
  script's own file, as a nested class or a second top-level one. A `META-INF/MANIFEST.MF` in the folder no longer applies.
  The `@importpackage` tag in the script's own header is still read, since it is in the copy too.
- **After the run, whatever its end, the bundle goes.** `GhidraSourceBundle.clean()` deactivates it, the server deletes its
  compiled folder, `compiled-bundles/<hash of the copy's folder>`, the bundle host forgets it, and the temporary folder is
  deleted. The server deletes the compiled folder itself because `clean()` does not, after a build with errors: it only forgets
  those errors. So every script that did not compile left a folder. Cleanup is best effort, since what stays behind costs disk
  and never a wrong answer.
- **A failure once the script has started carries what it printed and where it threw.** `stdout` and `stderr` are filled on a
  failure too, and `stack` (field 6 of `RunScriptReply`) holds the script's frames, which D130 describes. The client's
  `GhidraScriptFailedException` has `Stdout`, `Stderr` and `ScriptStack`. Fields are added and none removed: an older client
  skips `stack`, and an older server leaves it empty.
- **Rejected: keeping the folder and removing the bundle after the run.** The neighbor that refused the script would still be
  compiled with it.
- **Rejected: compiling the copy with the original folder as javac's `-sourcepath`,** which would find a helper class without
  compiling the rest of the folder. `GhidraSourceBundle` builds its javac options in a private method, so the only way in is
  a bundle class of our own.
- `ScriptRunTests` runs a script beside a file that declares its class, and one that does not compile beside a file that does
  not either. It finds no compiled folder left by a run that ran or by one that did not compile, and a script's `.properties`
  answer and `getSourceFile()` in its own folder. `GhidraSharpServiceImplTest` finds the reply carries what a failure printed
  and its frames.

## B38 — references, data items and values over an address range, paged by address, and the tail call a reference hides

**Accepted.** Every read of references and data took one address: a caller mapping a region, every reference into a
table or every pointer a table holds, paid a round trip per address, and no RPC found a number in memory except as one
`FindBytes` pattern per value, in byte order the caller worked out.

- **`ListReferences(start, end, direction)`.** `to` walks the reference manager's destination iterator over the range
  and gives each target's references, in target order; `from` walks its source iterator and gives each source's, in
  source order. It reads what the manager holds at those addresses and nothing more: the references `GetReferencesTo`
  adds for an import, its stubs' and its local symbol's (D39, D80 in the MCP log), sit at addresses the range does not
  name.
- **A page holds at most `limit` references, and can end inside one address's.** `next_start` is the address of the
  first reference left out, and `next_skip` how many of that address's references came before it, which the next call
  passes as `skip`. `skip` is a place in the order the reference manager gives one address's references, which holds
  while the program does not change, as any row offset does.
- **Rejected: ending a page only between addresses,** so that the address alone is the cursor. A function's entry holds
  every call to the function, so a page that starts there would hold all of them whatever `limit` asked.
- **`ListDataItems(start, end, data_type)`.** Without a type, the data the program defines from `start` to `end`, less
  an item that starts below `start`, which the listing's iterator also yields. With one, `ReadDataAs` at each address in
  turn, stepping by the length it read, writing nothing; an item that would run past `end` is not read. A reading
  refused past the first item ends the page there, with `next_start` at that address, so a call from there returns the
  refusal; refused at the first, the call fails.
- **`FindValues(min_value, max_value, value_size, alignment, start, end)`.** It walks what `FindBytes` walks and reports
  coverage the same way (D69, D73 in the MCP log). A value is `value_size` bytes, 1, 2, 4 or 8, at an address that is a
  multiple of `alignment`, the size when 0, read unsigned in the program's byte order and compared unsigned; it may end
  past `end` but not past the end of the memory walked there. Each match names its block, the function holding it, and the code
  unit holding it, an instruction, defined data or undefined bytes, with where that unit starts. A size it does not
  take, a negative alignment, a `min_value` above `max_value` or a `max_value` wider than the size is refused.
- **Rejected: a range of values as `FindBytes` masks.** A range is one pattern only where it falls on nibbles: 0x2000 to
  0x2fff at 4 bytes big-endian is `00 00 2? ??`, but 0x2050 to 0x20ff is eleven patterns, each in the byte order the
  caller has to know.
- **Unary with a continuation, not a stream,** as the reads before them, since a stream here would have no backpressure
  either (B11). A page holds at most 10,000 rows, and by default 1000, or 100 matches as `FindBytes` gives; the MCP
  layer asks for at most 1000.
- **`Reference.tail_call`, measured.** On an SH-2 image under Ghidra 12.2, `bra` to a function's entry and `jmp @r1`
  through a literal pool get the flow override `CALL_RETURN`, and their references are typed `UNCONDITIONAL_CALL` and
  `COMPUTED_CALL`, as `bsr`'s is. The instruction's own flow type turns into `CALL_TERMINATOR` and
  `COMPUTED_CALL_TERMINATOR`; only the prototype's, read with the instruction's context, keeps `UNCONDITIONAL_JUMP` and
  `COMPUTED_JUMP`, against `UNCONDITIONAL_CALL` for `bsr`. So `tail_call` is true for a reference typed as a call whose
  instruction's prototype flows as a jump, on every reply that carries a `Reference`.
- **Rejected: typing such a reference as a jump.** It would rewrite what Ghidra recorded, and a reader that follows calls
  would lose the edge to the function the jump reaches.

`ReferencesImageTests` builds the SH-2 image in the test and holds each of these on Ghidra; `GhidraSharpServiceImplTest`
holds the mapping of each field.

## B39 — `CallArguments` decompiles each caller on the server, a page at a time, and `DecompileReply` carries `inputs`

**Accepted.** The values a call passes and what a function reads at entry are in the decompiler's data flow, its high p-code,
which no reply carried: the host would have parsed them out of C text. Decisions inside it:

- **A new RPC, where D136's tools were composed in the host from replies that exist:** the data flow stays in the JVM, and
  only what is read from it crosses.
- **Unary and paged, with a time budget per page.** The engine lock is held for the call, and a whole program's call sites in
  one call would hold it for as long as every caller takes to decompile. A page stops starting decompiles after two minutes
  and returns what it has, at least one site; `total` counts every site over all pages, so the caller goes on from the offset
  past the last site returned. The silence bound of B30 stays the backstop for one decompile that does not end.
- **Each caller is decompiled once a page,** the last one kept: sites come in address order, so one caller's calls arrive
  together, and a body split across runs is decompiled again. Each decompile counts towards the recycle of the native
  process, as a sweep's does, and a recycle that fails ends the page before the next caller.
- **`constant` is a proto3 `optional`,** so its presence says the value is one, and a zero is still a constant.
- **`inputs` is a field of `DecompileReply`,** filled wherever a decompile succeeds, so `DecompileFunctions` carries it too: the
  high function is in hand there, and the inputs cost a pass over its operations. A server older than the field leaves it
  empty, as it does on a failure.

## B40 — `Analyze` runs auto-analysis again on the open program, and changes no setting past the call

**Accepted.** The bridge analyzed a program only in its import, so a client that decoded code afterwards had no call that
followed it but a script. The MCP tool built on this is D138 in [`../mcp/decisions.md`](../mcp/decisions.md).

- **`Analyze(analyzer_options, start, end)`** runs Ghidra's analysis manager over the whole program, or over start..end with
  both ends given, as `GhidraProject.analyze` does: options initialized, the set marked as changed, analysis started and waited
  for. It runs in a transaction that ends committed, as every write does, so what it made is in memory until a save. The
  engine runs it on any open program; refusing a read-only one is the caller's rule (D138), as for every other write.
- **Queued work is dropped first.** The manager outlives the import and queues work for each change after it, so a run would
  otherwise also do what earlier calls happened to queue, outside the range and with analyzers the call switched off.
- **`analyzer_options` holds for the call alone.** It is checked as an import's is, and each option set is put back after the
  run, to its old value or, where the program had none, its default. A later run by anyone sees what the program had.
- **The reply counts functions and instructions before and after, and the milliseconds the run took.** Failures come back in
  `error`, as for every RPC: no program, half a range, an address that does not parse, a start past the end, a range no
  memory block holds, an unknown analyzer.
- **No call limit while it runs.** It is in `ServerCallWatch`'s set with `CreateProject`, since a run can take as long as an
  import's analysis (B23). A cancel ends the caller's wait and not the run, as for any call (B25, B30).

## B41 — `FindBytes` keeps the matches at an alignment, and each match carries the bytes it matched

**Accepted.** A caller after a 32-bit word in code that keeps its words aligned got the matches that start inside a word
too, and read the value of a wildcard with one `ReadBytes` per match.

- **`alignment` on the request:** a match starts only at an address whose byte offset in its address space is a multiple of
  it; 0 or 1 is any address. By the address and not by the offset in the block, because a program's words are aligned in the
  address space it runs in, and a block can start off a word boundary. `Sh2ImageTests` opens an image two bytes past a word
  and, at an alignment of 4, keeps the match at `0x1004` and drops the one four bytes into the block.
- **Checked before the limit,** so a page the limit cut names as `next_start` the next match it keeps, and paging with the
  same alignment reads no match it drops.
- **Rejected: keeping the aligned matches in the client.** A page the server filled with matches the client then drops comes
  back short or empty while `next_start` says there is more.
- **`bytes` on every match:** what memory holds where the pattern matched, one byte per pattern byte, read across the seam
  when a match runs across two adjacent blocks.
- **A page ends before its matches hold more than 16 MiB of bytes,** with `next_start` at the match it left. It holds one
  match at least, which is no longer than the pattern the request carried under the same 256 MiB message limit. Without the
  budget, a long pattern that matches at many places, as one of zeros does in a zero fill, times the cap of 10,000 matches
  could pass the message limit, or the heap first.
- **A match without its bytes is refused in the client.** A server older than the field sends none and skips `alignment` as
  unknown, so its matches would read as aligned ones that hold nothing. With no match, the alignment changed nothing.

## B42 — a seventh place finds an older server, and corrections to B28, B36, B37, B38, B40 and B41

**Accepted.** Each point names the entry it adds to or corrects.

- **`FindBytes` is the seventh place that throws `GhidraServerTooOldException` (adds to B34's six).** A match that comes
  without its bytes is from a server older than B41, which also skipped `alignment`. It threw a plain `GhidraException`, the
  case B34 was written to end.
- **An `alignment` of 0 is the natural alignment of what is searched for (rewords B41's "0 or 1 is any address").** For
  `FindBytes` that is 1, and for `FindValues` the size of the value, so the wire is unchanged. The client's `FindBytesAsync`
  now defaults to 0 and refuses a negative alignment only (D145 in [`../mcp/decisions.md`](../mcp/decisions.md)).
- **A match the alignment drops costs about 0.2 s per MiB at worst, and is not capped (adds to B41).** `09 00` over an image
  of `00 09` matches at every odd address, all of which an alignment of 2 drops: 16 MiB took 3.1 to 3.4 s, against 4 to 10 ms
  for the first hundred matches at an alignment of 1. That is the cost of any search that walks its range and finds nothing.
- **What B37 costs is decided (adds to B37).** A script compiled alone does not see the classes of the other files in its
  folder, and that stays: the change log lists it under what a caller has to change. The script still finds
  `<name>.properties` beside its source, since its source file stays the one the caller named.
- **A script whose extension is not `.java` in lower case is not copied (adds to B37).** Ghidra fails to load the class of a
  `.JAVA` file with the copy and without it, so the comparison stays as it was.
- **B38's "eleven patterns" counts patterns of whole hex digits.** A mask taken bit by bit covers 0x2050 to 0x20ff in three.
  The reason for a search by value stands: the caller should not build the patterns.
- **B40's reason for dropping queued work is reworded.** "The manager outlives the import" is wrong for a program opened from
  a saved project, whose import ran in another JVM. A program's analysis manager, once made, lives as long as the program is
  open, and decoding queues work in it: `DefineFunction` and the seeds of an import do. The drop stands.
- **B40 is Accepted.** `AnalyzeIntegrationTests` and the service test ran in the full suite of the second wave.
- **A pointer slot that holds 0 fails as `null_pointer` (adds to B28's reasons).** Zero is what an unused slot of a table
  holds, and it was decoded as a pointer to address 0.
- **A jump overridden to a plain call is no tail call (narrows B38).** Its reference is typed a call and its prototype is a
  jump, as a tail call's are, but the override says control comes back.
- **`DecodeInstructions` labels a row with the address the instruction is at (adds to B36).** Under a language that keeps its
  instruction set in an address's low bit, an odd address decodes the instruction at the even one below it. The rows carried
  the odd address, and the address the reply stopped at counted on from it.
- **`stopped_at` is the address that decodes on, so it keeps the bit (adds to B36).** A walk asked for at an odd address
  stops at an odd one, one above the even address the next instruction would occupy. The even address there was tried
  and rejected: passed back, it reads on in the program's own instruction set, which on Thumb code under a language that
  starts in ARM decodes other instructions or none, and nothing in the reply says the set changed. One field cannot be
  both the place and the address to continue from, and a caller that wants the place clears the bit, while a caller that
  continues cannot know to set it.
- **A named language reads the low bit as the program's own does (adds to B36).** The own-language path goes through
  Ghidra's `PseudoDisassembler`, which turns an odd address into the even one below it with the language's
  `LowBitCodeMode` context bit set, where the language has that bit, and leaves an even address the context it had. The
  path for a language named in the call parsed the bytes at the odd offset as given: Thumb code at an odd address came back
  `undecodable` under the very variants that start in Thumb, and under one that starts in ARM the bit said nothing. It now
  does what `PseudoDisassembler` does, on the default context of that language, so an odd `stopped_at` passed back with a
  `language_id` reads on. Measured on ARM Thumb under a variant that starts in ARM and one that starts in Thumb; MIPS, the
  other language Ghidra 12.2 ships with that bit, takes the same path and was not run.
- **Under the program's own language an instruction in a delay slot is decoded as one (adds to B36).** Ghidra 12.2's
  `PseudoDisassembler.disassemble(address, context, isInDelaySlot)` never reads its flag, so the slot after a branch came
  back unmarked, `nop` where the listing holds `_nop`, and `in_listing` said `other_instruction` at every delay slot a walk
  passed. The own-language path now parses a slot itself, with the context that call would have set, as the path for a
  named language already did. Measured on SH-2, MIPS in both byte orders and SPARC; PA-RISC's listing prints no mark on the
  instruction after `BV`, and its rows agreed before and after. The slot's context is the half no SH-2 or MIPS32 row
  checks, and MIPS16 and microMIPS pin it: from an odd address the slot is odd too and names the even one below it, and from
  an even one the program's context gives the set.
- **A slot whose branch the walk did not read takes the mark from the listing (adds to B36).** A walk started in a slot
  has read no branch, and nothing in the bytes says a slot is one, yet a count can end a walk on its branch and hand the
  slot back as `stopped_at`, which then read unmarked and `other_instruction` where the listing holds that very
  instruction. At each instruction no branch the walk read puts in a slot, the program's own language asks the listing
  whether the instruction at the address, the even one for an odd address under a low-bit code mode, is in a slot, and
  parses it as one if so. Another language does not ask: the listing's slots come from the program's language, whose
  flow need not be that one's. A `language_id` that names the program's own language takes the program's path, and
  asks. So such a slot still reads unmarked under a `language_id` of another language, or where the listing holds no
  instruction there. As first written the listing was asked only before the walk's first instruction outside a slot, and
  a walk started inside an instruction could fall into step at a slot and read it unmarked: microMIPS from `0x1002`,
  inside an `addiu`, reaches the `move16` in the slot of `jr16 ra` and read it `move16`, `other_instruction`, where the
  listing holds `_move16`. `Sh2ImageTests` holds that walk.

## B43 — `ListComments` gives every commented address of a program or a range, a page at a time

**Accepted.** `GetComments` answers for one address, so a caller after every comment of a program asked once per code unit, and
[D148](../mcp/decisions.md) needs the comments of two whole programs.

- **`ListComments(start, end, limit)`** walks `Listing.getCommentAddressIterator` over memory and gives each address that holds
  a comment with its comments of all five types, in address order. A type with no comment there is empty, as on `GetComments`.
- **An empty bound is the lowest or the highest address in memory,** so no bounds is the whole program. The range is clipped
  one memory range at a time: a range of an address set stays in one address space, and a bound orders against it as the set
  itself orders, so the bounds may lie in two spaces. A start past the end is refused.
- **A page holds at most `limit` addresses,** 1,000 when omitted and 10,000 at most, and `next_start` is the first commented
  address it did not hold, as on the other reads over a range (B38). A page ends between two addresses and never inside one,
  so there is no `next_skip`.
- **`ListAllCommentsAsync` in the client reads every page.** A page that names its own start as the next is refused, since
  asking again would not end.
- **Comments on addresses outside memory are not listed.** The iterator is given the memory's address set, which is where
  code units are.
- **What holds it:** `TransferIntegrationTests` reads a real program's comments whole, in pages of two, within a range, and
  with the bounds the wrong way round, refused; `MappingContractTests` maps a page with where the next starts and reads
  every page to the end; `MarkupTransferTests` has a server whose page names its own start as the next, refused after the
  second ask; `GhidraSharpServiceImplTest` carries the range to the engine. A comment outside memory has no test.

## B44 — `FieldAccess` decompiles a page of functions and returns the memory each reaches through a computed address

**Accepted.** The measurement that chose the decompiler's p-code over symbolic propagation, and what a row means, are in
[D150 and D151](../mcp/decisions.md).

- **Unary and paged by function.** `addresses` names the functions, by an entry or any address in one; empty is every
  function the program defines. `offset` and `limit` page over them in entry order, `limit` 1000 at most, and `total` is how
  many there are. A stream was not taken: a caller pages to stop at the first match, and a page is bounded as below.
- **A page ends at three more places,** after one function at least: `max_rows` accesses reached, 5000 where unset; the 120
  seconds `CallArguments` gives a page; or the decompiler process gone. `stopped_by` names which, as `rows`, `time` or
  `decompiler`, and `functions_read` is where the next page starts from. `timeout_seconds` bounds one function's decompile.
- **`field_offset` is optional in the proto sense.** Zero is the first field of a structure, so an unset offset and a zero
  one differ on the wire. `GhidraSharpServiceImplTest` holds the service to passing none for unset and zero for zero.
- **`field_size` of zero is one byte,** and a row is kept where its bytes overlap the field's.
- **A row's `offset` and `size` are its instruction's own,** read from the instruction's raw p-code
  ([D157](../mcp/decisions.md)), and its `address` is that instruction, the one in a branch's delay slot where the access
  sits there. `merged_with` names the other instructions the decompiler reads or writes with it as one
  value, and `wider_than_instruction` says the row keeps the decompiler's wider offset and size. Both are empty from a
  server older than the fields, whose rows are the decompiler's.
- **A row with no base whose address started as a constant other than null has that address in its `offset`,** plus the
  field's, as a search gives it: on a 32-bit target `0xffff8000` plus `0x10` is `0xffff8010`, where the start read as signed
  made it `-0x7ff0`. From a null start the offset is the field's, counted from the null, and keeps its sign: a read four
  bytes before it is `-0x4`, not `0xfffffffc`.
- **The filter runs in the server,** so a page that reads 500 functions returns the rows asked for and not every access in
  them.
- **A function that does not decompile is a row of `failures`,** not a failed call. A base that is a fixed address fails the
  call, with the RPC that has those reads and writes.
- **`GetFieldAccessesAsync`** returns `FieldAccesses`: the rows with `Kind` as an enum, and `Base` and `Variable` null where
  the server sent none. A `kind` the client does not know is refused, not read as one of the three.

## B45 — the decompile stream waits for its reader, and the sweep takes the engine's lock a function at a time

**Accepted.** Supersedes B11, which recorded the gap and why closing it was not cheap. `DecompileFunctions` called `onNext`
for every function as fast as the decompiler produced it, under the engine's lock for the whole sweep. grpc-java never blocks
`onNext`, so what a reader had not taken sat in the server's heap, and a wait for the reader, had there been one, would have
stopped every other call on that server.

- **The lock is taken for one function, and released before the result is handed over.** `GhidraLibraryEngine.decompileMany`
  calls its sink holding no lock, and the sink may block. The engine interface says so, because the handler relies on it.
- **The handler waits in the sink until the transport is ready,** `ServerCallStreamObserver.isReady()`, or the client has
  left. One result waits in hand; the rest of the program is not decompiled until the reader takes more.
- **It polls `isReady()`, from 1 ms doubling to 50 ms, and sets no `onReadyHandler`.** grpc-java runs a call's listener
  callbacks one after another, and a server-streaming handler runs inside one of them, so a ready callback cannot arrive
  while the handler is still producing. `isReady()` reads the transport's state directly and does change under a blocked
  handler, as `isCancelled()`, which the sweep already polled, does. The poll costs nothing that shows: the producer waits
  only when the reader is the slower side, and then the reader sets the pace.
- **Rejected: a producer thread and an `onReadyHandler`.** It returns the handler and wakes the producer exactly, at the price
  of a thread per sweep and of an exception in the sweep that no longer reaches gRPC by itself: a missed `onError` there is
  a client that waits forever. Nothing measured asks for the exact wake.
- **A sweep walks the entries the program had when it began,** and not a live iterator, since a call between two functions
  can define or remove one. A function removed meanwhile gets a failure at its entry that says so; one defined meanwhile is
  not in the sweep. A function renamed or retyped meanwhile is decompiled as it is when the sweep reaches it.
- **A sweep whose program was closed under it ends with a failure that names no function,** as one whose decompiler could
  not be recycled does, and the stream still completes. The check is the program's identity, so the same binary opened again
  ends the sweep too.
- **Other calls are answered between two functions, and are not starved.** Java's monitor is not fair, and the sweep takes
  it again at once. Measured on a sweep of 301 functions read at full speed: each of 24 `ListFunctions` calls made beside it
  was answered within one function of the sweep, in 7 to 31 ms.
- **What holds it:** `DecompileStreamBackpressureTest` paces a client over the in-process transport, which is ready for
  exactly as many messages as the client asked for, and sees the engine hand over no more than the one sent and the one
  waiting. `DecompileStreamPacingTests` reads one reply from a real engine and stands still for twice the sweep's own
  length: a rename of the last function is answered meanwhile and shows in that function's C, and a close ends the stream
  with the failure above. With the lock held across the sink both calls time out; with no wait the rename comes too late.
  There too, a function removed ahead of a standing sweep has its failure at the entry `ListFunctions` gave, and a rename
  made beside the MCP server's `decompile_all` shows in the C it writes.
- **An interrupted handler ends the sweep with a failure that names no function.** The wait for the reader cannot go on
  in an interrupted thread, so the sweep stops, and it used to stop as a client's leaving does, with nothing sent: the
  stream then completed, and a reader saw a clean end with functions missing. Nothing shipped interrupts a handler: the
  server runs on grpc's shared executor, whose release never interrupts. The failure is sent without waiting for the
  reader, one message more in the heap, and `DecompileStreamBackpressureTest` interrupts a handler between two
  functions, inside the wait, and inside the wait for the last row, which no check of the sweep's follows, so there the
  sink alone says the row was not handed over.
- **Narrows B38 in one remark.** Its reads stay unary and paged. That a stream "would have no backpressure either" is no
  longer among the reasons.

## B46 — the batch keeps its analyses in the store the MCP server keeps, and the store's format is the library's

**Accepted.** `BatchExtractor` analyzed every binary on every run and kept nothing, so a second pass over a corpus, for one
more file or a changed option, paid for every analysis again.

- **Measured first, on Ghidra 12.2 and a public binary, Ghidra's own `decompile.exe`: 2,600,960 bytes, 6,395 functions.**
  Starting a server and answering one ping took 2.4 s. Import, analysis and save to a project took 55.8 s from a cold
  start; import and analysis with no save took 55.8 s as well, so saving costs nothing that shows. Opening the saved
  project took 4.3 s and 3.9 s from a cold start, which is 1.5 to 1.9 s past the server's own start, against about 53 s
  of analysis. A cache pays from the second run on, and costs the first one nothing.
- **And end to end, on that binary and Ghidra's `sleigh.exe`, 809,984 bytes and 2,260 functions, with two servers:** a
  run writing the symbols, functions, listing and strings of both, 660,523 instructions in all, took 91.5 s, and the same
  run again took 24.0 s and wrote the same bytes to all three new files of each.
- **`BatchExtractorOptions.CacheDirectory` names the folder, and `null`, the default, keeps nothing.** A run that keeps
  nothing leaves no project behind for anyone to clear, which is what a caller who runs once wants.
- **The folder is the MCP server's store, and there is one reader and one writer of its format: `AnalysisStore`,** in the
  client library. The layout, the markers, the import lock, the repair after a killed import and the listing moved there
  from the MCP server's `PersistStore`, which now derives from it ([D154](../mcp/decisions.md)). A second format for
  the batch would have been a second copy of the repair code, and a corpus analyzed twice by a user of both.
- **So each reads what the other left.** A batch pointed at the MCP server's store opens the programs saved there, with
  their markup: its files then show the names and types an analyst saved. The MCP server opens by hash, or by path, what a
  batch imported, and `list_store` lists it, as imported by `GhidraSharp BatchExtractor`.
- **The batch imports only a binary's first import,** the one a path with nothing stated opens: it states no language, base
  or entry, and reads no import after the first. A headerless image the MCP server imported with a placement is opened as
  it was placed there.
- **An import is made under the store's import lock,** so two runs, or a run and the MCP server, given one new binary make
  one project, and the second opens it. The lock is held for the import only: while the entry is healed and its project
  opened or made, and let go before a held project's binary is analyzed again, which writes nothing into the store.
  Held across that analysis, it kept every other open of the binary that takes it, the MCP server's among them, waiting
  the length of it.
- **A project another process holds is left alone.** Ghidra opens a project in one process at a time. The batch analyzes
  such a binary again, keeps nothing, and says so in `BinaryExtractSummary.CacheNote`: its files are still owed, the bytes
  are in hand, and failing the binary would make a corpus run depend on what an analyst has open.
- **The batch writes no line in the MCP server's journal,** which lives apart from the store, under the server's
  `--journal-dir`, and which a batch given a store cannot find. The server reads an import or a set-aside project the
  batch made from the store itself ([D158](../mcp/decisions.md)).
- **A damaged project is moved aside, never deleted,** by the same `Heal` the MCP server runs, and `CacheNote` says where:
  it may hold saved markup. An import that fails is removed, so half a project does not read as a cached one.
- **The batch opens a cached project read-only and saves nothing into it.**
- **Not done: skipping a binary whose files a former run wrote.** The cache makes the analysis cheap, and the files are
  written again. Whether a file is whole and of these options is a second question, with no caller yet.
- **What holds it:** `BatchListingRowsTests` scripts a server and sees one import then one open, the re-analysis beside a
  held project, nothing left by a failed import, the lock taken for an import and free while a held project's binary is
  analyzed again, and a damaged project moved aside with its database and named in `CacheNote`.
  `BatchExtractorIntegrationTests` runs a real engine twice and compares
  the files of the two runs, then opens what the batch saved through the MCP server's `SessionManager` by hash alone.

## B47 — a batch names a binary's files by the hash of its bytes, and `index.tsv` says which path that is

**Accepted.** Supersedes the naming of 0.7.0, the input's file name with a suffix where two inputs shared one.

- **The stem is the SHA-256 of the binary's bytes, lowercase hex.** A name with a suffix depended on what else was in the
  run, so the same binary had different files in two runs, and nothing joined a file to the store entry or the MCP program
  id of the same bytes. The hash is the key of all three.
- **`index.tsv` has a row for each input path:** `sha256`, `path` (absolute), `size`, `language`, `analysis` (`analyzed` or
  `cached`) and `outcome` (`ok`, or `failed:` and the reason). Rows are in input order, after the rows a former run left
  for paths this run was not given, so a folder filled over several runs still names every path. A path given again, in
  the same run or a later one, has one row, the later, and so does a path that an index merged from two folders lists
  twice. The row is the path's and not the file's: one file reached by two paths, through a junction, a link or a
  second drive letter, has a row for each, and after an edit run under one the other keeps its old hash and size. Rows
  keyed by the file's identity on its volume would join them, and no caller has asked for that.
- **The same bytes under two paths are one binary:** analyzed once, written once, with a row of the index for each path.
  `PoolProgress.Total` therefore counts distinct binaries, and not paths.
- **A path that cannot be read has a row, an empty `sha256`, and no file of its own,** since there is no stem to name a
  failures file by. Its reason is in `outcome` and in its summary.
- **There is no second way to name the files.** An option for names by path would be a second layout for every reader
  to handle, and the index gives the path to whoever wants it.
- **The index is written once, when the run ends,** and by a run that throws as well (B50). The binaries' own files say
  what was finished, as before (B28).
- **What holds it:** `ServerPoolTests`, on the stub engine: a row for each path with the unreadable one among them, one
  failures file for two paths with the same bytes, a former run's rows kept, one row for a path given twice in one run,
  and one for a path a former index has twice. `BatchExtractorIntegrationTests` sees one analysis and two rows on a real
  engine.

## B48 — `functions.tsv` and `listing.tsv`: every function's fingerprint and the instructions under it

**Accepted.** A reader that compares code across binaries had to open each program through the MCP server, one at a time,
to get what `function_fingerprints` writes. The batch writes it for a corpus.

- **`<stem>.functions.tsv` is the file `function_fingerprints` writes with `toFile`, column for column:** `entry`, `name`,
  `size`, `instruction_count`, `code_hash`, `masked_operands`, `callee_count`, `named_callees`. Both call
  `CodeFingerprint` in the client library ([D155](../mcp/decisions.md)), so a hash from either is the same hash.
- **`<stem>.listing.tsv` has a row for each instruction of each function:** `function` (its entry), `address`, `bytes`,
  `mnemonic`, `operands`, `masked`, `operand_kinds` and `operand_texts`. `masked` is the line `code_hash` hashes: a
  function's hash is `v2:` and the first 16 hex digits of the SHA-256 of its `masked` rows joined by a line feed. A
  reader checks the hash, or builds another from the unmasked columns, with no server.
- **`Instruction.operands` is new on the wire, a `ListingOperand` for each operand:** its `text`; `is_address` (it
  prints an address), `pc_relative` (it names the program counter beside a number) and `flow_target` (analysis recorded
  a jump or a call from it); `separator_before`, what Ghidra prints before it; and `masked_text`, the operand as
  `masked_representation` prints it. A reader masking by its own rule needs to know why an operand would be masked,
  and the masked text alone says only that it was.
- **`operand_kinds` has a word for each operand, and its mask words follow the library's mask:** `plain`, or
  `address`, `pc_relative` and `target` joined by `+`. An operand is `address` or `pc_relative` exactly where `masked`
  changes its text, `pc_relative` where its `pc_relative` flag is, and `address` where its `is_address` flag is or its
  `pc_relative` flag is not, so one the server flags both ways has both. The words name the operands `code_hash`
  masked, and not how much of each: the mask keeps part of some, `qword ptr [ADDR]` on x86 and `@(ADDR,pc)` on SH-2,
  so a reader masking each named operand whole gets the same operands and a coarser hash. A probe found it giving
  `JMP 0x00403419` and `JMP dword ptr [0x0040b034]` one hash, which `code_hash` keeps apart; only the `masked` column
  gives `code_hash` back. The flags alone are not that: the library masks a bracketed number of five or more
  hex digits after the engine, and x86-64 prints a RIP-relative address as one, `LEA RCX,[0x400187]`, with no piece
  Ghidra calls an address. On the flags that operand was `plain` while `masked` read `LEA RCX,[ADDR]`.
- **Which operand a bracketed number falls on is found from where each operand prints, not from its own text.** Ghidra
  can print a bracket outside the operands' texts: AVR32's `RCALL` prints `PC[` and `]` around its displacement, the
  `[` as the displacement's `separator_before`. From `separator_before` and `masked_text` the client rebuilds both texts
  of the instruction and marks each operand a match overlaps. On Ghidra 12.2 that does not decide a real `RCALL`, whose
  displacement the engine masks itself, and no program run here has had a bracketed number the engine left whose
  operand's own text would miss it: the placement guards a case only `BatchListingRowsTests` scripts.
- **`target` is data and no mask.** It says analysis recorded a flow reference from the operand, which a reader
  building a call graph from the listing wants. A register a computed call was resolved through has one, `jsr @r1` on
  SH-2 or `CALL RAX` after a constant load on x86-64, and its text is not masked; a computed jump analysis did not
  resolve has none.
- **`operand_texts` is each operand's text, a JSON array of strings in the order of the words.** Ghidra splits operands
  by its own grammar and not at the commas of the text: A32 prints `stmdb sp!,{r4,lr}` with one operand, and an x86
  memory operand holds spaces. No character is free of operand texts, so a separator the guide named could not carry
  the split, and a JSON array is one any reader's parser undoes. The array is empty, as are the words, for an
  instruction with no operands.
- **No RPC was added.** `GetInstructions` already returned a function's instructions with their masked text, and one
  call for each function serves both files.
- **Both are off by default.** They cost a call for each function, and the listing is the largest file of a binary.
- **A function whose instructions the server refuses has a row in `functions.tsv` with no hash, no rows in the listing,
  and a row of kind `listing` in `<stem>.failures.tsv`.** It is a kind of its own, since `DecompiledFailed` counts the
  `function` rows.
- **A server too old to mask fails the binary,** as it would fail every function of it.
- **So does a listing from a server that sends no operands:** a program whose instructions print operands and describe
  none is an older server's, and each row of its listing would read as an instruction with no operand. The fingerprints
  need only the masked text, so `functions.tsv` alone is still written against that server.
- **And a listing from a server whose operands do not make the instruction's text:** one that sends operands with no
  `separator_before` and `masked_text` is older than the words, which could not be placed. Neither table is written.
- **What holds it:** `BatchListingRowsTests` for the rows, the words against the mask with a bracket between operands
  and on an operand flagged both ways, the texts with commas and quotes in them, and the refusals;
  `BatchExtractorIntegrationTests` recomputes every function's hash from the listing of real x86-64 and A32 programs
  and reads the words of a RIP-relative `LEA`, a call through a register, an A32 literal load and `adr`, and three
  calls to imports.

## B49 — `strings.tsv`, and a found string says its charset and its length in memory

**Accepted.** The strings of a binary are how a reader finds where to look, and the batch wrote none.

- **`<stem>.strings.tsv` has a row for each defined string, in address order:** `address`, `charset`, `length`, `text`
  and `xrefs`, the addresses that refer to it, separated by spaces. Off by default.
- **`FoundStringInfo` gains `charset` and `length`,** Ghidra's name for the charset and the bytes the string takes in
  memory, terminator included. Without them a reader cannot tell a UTF-16 string from its ASCII reading, or where the
  next datum starts.
- **It is `FindStrings` with no query and no limit of its own.** The limit is the server's cap on one reply, and a file
  cut at a limit would read as a whole one.
- **A row is one line whatever the text holds:** a backslash is `\\`, a tab `\t`, a line feed `\n`, a carriage return
  `\r`, any other control character `\xNN`, and U+2028 and U+2029 are `\u2028` and `\u2029`, which some readers take
  for line breaks. The escapes are undone left to right.
- **The text is Ghidra's value of the string, and the file is valid UTF-8.** Ghidra reads an unpaired UTF-16
  surrogate as U+FFFD, so none reaches the file. A high one takes the unit after it along: on Ghidra 12.2 the UTF-16
  string `A`, U+D800, `B` reads `A` and U+FFFD, and `length` still says its 8 bytes.
- **Only what analysis defined as a string is there.** Bytes that read as text and were not defined are not searched
  for: that is a different question, with a different error.
- **A server older than the two fields fails the binary when strings are asked for,** since every row would have an
  empty charset and a length of 0. Length 0 is the sign: Ghidra gives every defined datum a byte at least, and a
  string's charset falls back to `US-ASCII`, so the current server sends neither for a real string. The strings are
  read before `functions.tsv` and `listing.tsv` are written, and none of the three is. A server that lacked only these
  two fields would write the other two without `Strings`, as `BatchListingRowsTests` scripts, but none was built: the
  operands of B48 came in the same change, so a real server older than the fields fails the listing too, and writes
  `functions.tsv` alone when `Listing` is off as well.
- **What holds it:** `BatchListingRowsTests` for the escapes and the refusal, `BatchExtractorIntegrationTests` for the
  strings of a real program, and the Java and C# mapping tests for the two fields. The surrogates were read once, by
  a probe, and no test holds Ghidra to them; the file stays UTF-8 regardless, as its writer replaces what it cannot
  encode.

## B50 — a batch hashes a binary again after its import, and corrections to B46, B47 and B48

**Accepted.** Each was found by a probe on Ghidra 12.2 after B46 to B49 were written, and none of them raised an error.

- **A binary is hashed again once its import returns, and one whose hash moved fails.** A run hashes every input before
  any server opens one, and a server reads a file when its turn comes, which in a corpus is hours later. A file written
  in between was analyzed as its new bytes, while its files, its row of the index and its cache entry carried the hash
  of the old ones. The cache then held another binary's analysis under that hash for good: a later run over the old
  bytes got two functions at the other binary's addresses as a cache hit, where an uncached run of the same bytes gave
  seven. Now the reason names both hashes, nothing is written for the binary but its failures row, and the project just
  made is removed before the markers that would make it count. A binary analyzed again beside a held project is hashed
  again after that analysis, for the same reason: its stem would name other bytes than were analyzed.
- **The file is hashed, and the program's own record of its source is not read.** The open reply does not carry that
  record, and reading it means listing the project. Equal hashes before and after the import say the server read these
  bytes, short of a file changed and changed back within one import, which nothing here guards.
- **A project opened from the cache is not checked.** No server read the file, and the entry is keyed by the hash the
  files are named by.
- **Corrects B46: a relative `CacheDirectory` is the folder of that name in the current directory.** Ghidra makes a
  project only at an absolute path, so a relative one failed every binary with `Absolute path required`, and the
  guide's example was one. `RunAsync` makes it absolute when the run starts, and `outDir` with it, once: the batch makes
  an `AnalysisStore` for each binary, which took the directory current then, so a host that changed its current
  directory during a run had its later binaries' projects and files put elsewhere.
- **Corrects B47: a run that throws writes the index too,** with the rows of the paths whose binaries it finished and
  of the paths it could not read; a former run's rows for other paths stay as they do in a run that ends. The files are
  named by hash and the summaries go with the throw, so a first run that was canceled left a folder of hashes that
  nothing joined to a path. A binary the run was on, or one that failed before the throw, has no row from it.
- **And a cancel that comes once every binary is done does not stop the run.** The writes after the pool took the run's
  token, and a `Progress<T>` posts its callback, so one that canceled as the last binary ended left no index in all 40
  rounds of a probe: there was nothing left to stop but the index. And the pool's workers checked the token once more
  after their last item, so a reporter that does not post, and canceled on the last report, threw away every summary:
  10 rounds of 10 in a probe. `GhidraServerPool.ForEachAsync` now checks it before each item only, as its queue is
  filled before the workers start, and a cancel once the last item has started reaches only the bodies still running.
- **A `null` among the paths throws `ArgumentException` before any binary is read.** It reached the index writer only
  once every binary was done, and its `NullReferenceException` took their summaries with it.
- **Corrects B47: two spellings of a path that differ in case alone are one file where its folder folds case,** as NTFS
  and APFS do by default, and two files where it does not, as ext4 does and a folder Windows marked case-sensitive does.
  It is a property of each folder, so the index asks the folders for the names they store, and only for paths that
  meet another spelling so. One file given as `a.so` and as `A.SO` had two rows, and after the file was edited and run
  under one spelling, the other row kept a hash and a size the file no longer had. On Windows the root is put in upper
  case, as no folder lists the drive or the share it is on.
- **Corrects B48: an operand is `pc_relative` where it names the program counter beside a number,** which is what the
  mask takes. The flag was set by the register alone, so the return `pop {pc}` was `pc_relative` while its masked text
  was its own: a reader masking by kind hashed every such return apart from the `masked` column.
- **Not done: removing a stem's files that the options of this run do not ask for.** A run with fewer options leaves
  the former run's files beside its own, and with a store an analyst saves into, the two can be of different states of
  the program. Deleting them would also delete what a caller filling a folder in several passes asked for, and nothing
  in a file says which run wrote it. The guide says to give one folder one set of options.
- **What holds it:** `BatchListingRowsTests` scripts a server that writes the file as it imports it, with and without
  a cache, and as it analyzes it beside a held project, and one given a relative folder. `BatchExtractorIntegrationTests`
  writes a file while a real engine is on another and runs its old bytes again, cancels a run after its first binary, and
  lists a Thumb function that returns through `pop {pc}`. `ServerPoolTests` gives one file under two spellings and
  under either case of its drive letter, two files differing in case alone in a folder marked case-sensitive, a null
  path, relative folders under a host that changes its current directory mid-run, twenty runs canceled as their last
  binary ends, and one canceled by its last report.

## B51 — one run at a time writes into an output folder, and a second is refused

**Accepted.** Two runs into one folder at once each read `index.tsv`, added their rows and wrote it back, and both wrote
it through `index.tsv.partial`. A probe ran two such runs at once 30 times on the stub engine: in 10 rounds rows were
lost, and 8 runs threw `IOException` on the other's `index.tsv.partial`.

- **A run holds `.batch.lock` in the folder open, shared with nobody, from its start to its end.** A second run into the
  folder throws `IOException` before it reads a binary, and the message names the folder and says to give each of two
  runs at once a folder of its own.
- **Refused, not waited for.** A corpus run takes hours, and a run waiting on it would wait all of them for a folder
  that another folder would serve at once. A pool refuses a second batch the same way (B5). Two runs at once are often
  two sets of options too, and a stem both wrote would have files from each, which B50 already tells a caller not to
  do.
- **The file stays after the run.** The operating system lets go of it when its process ends, killed or not, so there is
  nothing to clear. Deleted as a run ended, it could be deleted from under a run that had just opened it, and a third
  run would make a new one and run beside that one.
- **What holds it:** `ServerPoolTests` holds one run in its progress callback, sees a second refused with the folder in
  its message, then runs the second alone and finds both rows. `BatchExtractorIntegrationTests` lists every file a run
  over a real engine leaves in its folder, `.batch.lock` among them.

## B52 — a client asks which wire a server speaks before its first call, and refuses an older one

**Accepted (narrows B24, B34 and B36).** B24 said an older server fails loudly, and B36 added no check for its new fields
because a released server older than the client "already fails the start". Measured with the published 0.7.0 server under
this client: that holds for a start with no port given, where 0.7.0 names the 0 it was handed. A start with a port and
`GhidraClient.Connect` both took that server, `Ping` answered and so did `ListLanguages`, and `FromChannel` builds the
same client. Such a server reads a `CreateProjectRequest` without the four fields it does not know, `memory_plan`,
`code_seeds`, `function_seeds` and `pointer_tables`, so an import plan is dropped whole and the import is reported as done.

- **`PingReply.wire_revision`, a whole number that goes up by one whenever the proto changes what is sent.** The service
  sets it, so the stub engine carries it as the real one does. A version string cannot be the key: a server run from
  source or from an argfile reports an empty one, and a fix release changes the version and not the wire.
- **The server keeps the number in a resource, `wire-revision`,** which lies loose in a class directory and at the root of
  the jar alike, and the service reads it once as its class loads: a build that lost the file fails its start, where a
  constant beside the file would go on answering a number the file no longer holds.
- **The client holds its own number, `GhidraClient.WireRevision`, and asks before its first call other than `Ping`.** The
  gate is the interceptor nearest the transport. The first call starts one `Ping` that every call made meanwhile waits on,
  each with its own token; it runs under its own limit of two minutes and no caller's token, so the caller that leaves
  does not end it for the rest. No setting raises the limit: a caller's own `PingAsync` waits as long as its token
  allows, and any `Ping` answered is the gate's answer, which is how a caller waits out a server that loads Ghidra for
  longer. A lower number, or none, which is what every server before this field reads as, throws
  `GhidraServerTooOldException` and nothing is sent; a higher one is taken, since a newer server reads all this client
  sends. Only "it speaks this wire" is kept: a `Ping` that failed is asked again by the next call, and a call or a sweep
  that ends `Unavailable` has the next one ask again, because what answers at that address next need not be the server
  that passed. `Ping` itself always goes through, so a caller can read `ServerVersion` from the server it is about to be
  refused by, and so the call watch can ask its question.
- **A start asks as it ends,** so `GhidraServer.StartAsync` with a port refuses a 0.7.0 server itself. The port check
  stays an `InvalidOperationException`, as B34 decided: a server that names port 0 fails there before any `Ping`.
- **The MCP server says which server it started and what chose it** on either refusal: `--server-dir`, `--argfile`,
  `GHIDRASHARP_SERVER_DIR` or the folder beside the dll. An older server named by a flag or the variable wins over the
  one beside the dll without a word, and the refusal alone cannot say which to change. The port check's
  `InvalidOperationException` is also what a JVM that exited before listening throws, and B34 rejected telling the two
  apart by their words, so after either the line names the server and says only that `server_wire` fails it if it is
  older; after a wire refusal it calls the server older outright. `server_info` gains `server_wire`, which reads the
  resource with no JVM from the jars of a server folder or the classpath entries of an argfile, and fails where none
  holds it or the number is lower. A cached program's folder is left as it was (B34).
- **B34's per-reply checks and the `UNIMPLEMENTED` translation stay,** for a server built between releases whose proto
  changed and whose number was not raised.
- **A test pins the pair,** the number and a hash of what the generated descriptor sends: every message's fields by
  number, type, label and oneof, every enum value and every rpc. A field or rpc added, removed, renumbered or retyped
  turns it red until the number is raised in both places; a comment or a renamed field changes nothing sent and nothing
  there. The add-rpc skill has the step.
- **No switch skips the gate.** A caller who must reach an older server uses that server's client.
- **What holds it:** `WireRevisionTests` on fakes, which stand on one base that answers the current number so that
  `VersionSkewTests` still reach B34's own checks; `OlderServerStartTests` and `ServerDiagnosticsTests` for the MCP
  server's words; `ReleasedOlderServerTests` on the server 0.7.0 shipped, through `Connect`, a start with a port, a
  default start and the MCP server's open; and the Java service test, which reads the resource and the reply together.

## B53 — a start measures java's command line, and refuses one Windows would not carry

**Accepted.** A launch from a server folder is `java -cp <every jar by its whole path> <main class>`, and on Windows two
things about that line failed a start in words that named neither. The MCP tool's own server made both likely: it sits
under the user's profile, in the tools store or the NuGet packages folder, and `server_info` called every check `ok`.

- **java reads its command line through the ANSI code page.** A classpath entry holding a character the code page
  lacks reaches java as another path, and it exits with `Could not find or load main class`: a profile named outside
  the machine's code page is enough. Measured on a machine of code page 1251 with the stub engine, on a dist copied
  under a folder named in Latin-1 and CJK letters: exit code 1 and that message.
- **Windows takes a command line of 32,767 characters, the terminator among them.** Measured with Ghidra 12.2 through
  `GhidraServer.MeasureCommandLine`: the classpath has 198 entries, 22 jars of the server and 176 of Ghidra, and the
  line is `11,273 + 22·S + 176·G` characters, S the length of the server folder's path and G of the Ghidra install's;
  the constant is the jars' names and their paths under those two roots, the JVM's default options and java's own
  67-character path. With a 38-character Ghidra path that is 19,853 from a checkout's dist (S = 86), 21,459 from a
  tool installed under a 55-character tool path (S = 159) and 20,711 through `dotnet tool execute` (S = 125). Each
  character of the Ghidra path is spent 176 times: under the installed tool a 102-character path makes 32,723 and
  starts, and a 103-character one fails in `CreateProcess` with error 206, `The filename or extension is too long`.
- **A start asks first.** `GhidraServer.MeasureCommandLine(options)` returns the line's length, the limit, the code
  page and the first path on the line that code page cannot write, with no process started. `StartAsync` asks the
  same once it has found java, and throws an `InvalidOperationException` that names the path, or the two numbers,
  and says what to move. The length is counted as `System.Diagnostics.Process` pastes an argument list. The paths
  read are the classpath's entries and the path of an `@argfile`; what an argfile holds is not read. Off Windows
  there is no limit and no code page to ask, and a machine whose code page is UTF-8 (65001) writes every path.
- **`server_info` gains `command_line` on Windows:** `ok` with the two numbers, `failed` with the path or the length,
  `unknown` where there is no launch to measure. Its remedy says which of the two roots to move, and for the tool's
  own server how: `dotnet tool install --tool-path <folder>`, `NUGET_PACKAGES` for `dotnet tool execute`, or a copy
  of the server folder named by `--server-dir`. An open that fails on the line says the same.
- **Not built: a classpath java can always read.** Measured in that same folder: the launch listens when the
  classpath is relative, `lib\*` or each jar as `lib\<name>`, and java's working directory is the server folder. A
  relative entry holds no character of the folder's path, and the wildcard is one entry where there were 22. But the
  server resolves a path a client sends against its working directory, a program's or a project folder's, so moving
  that directory changes what a relative path means to every caller of the library. An argfile lifts the length
  alone: java reads an argfile through the same code page. A launch on a relative classpath, with every path a
  client sends made absolute first, changes the launch for every caller, and is an entry of its own.
- **What holds it:** `ServerCommandLineTests` for the count, the limit's last character, three code pages, an argfile
  and a start refused before java runs; `ServerDiagnosticsTests` for the check and its remedy; `ToolPackageTests`
  for `ok` on the tool installed from its package.

## B54 — `Heal` drops the file of a save that never finished, and a marker appears whole or not at all

**Accepted (adds to D114 and D154 of the MCP server's log, whose store this is; the measurement is D172 there).** A
process that uses the store was killed, with its JVM, at chosen moments of a save and of an import, and the store was
opened again. Two of the places a kill damaged are the store's own.

- **A save killed while the JVM wrote its file left a project no open could read.** Ghidra writes a database file,
  `db.<n>.gbf`, with its header last, and opens the highest `<n>` in the folder. The killed save's file had its full
  length and zeros where the header goes, so every later open failed with Ghidra's `Unrecognized file format`, with
  the save before it whole in the same folder.
- **`AnalysisStore.Heal` drops that file.** In each database folder of the project it reads the first eight bytes of
  the two highest versions, and deletes the highest when it has no header and the one before it has. The project then
  opens as the save before left it. `Heal` returns nothing for it: no project was set aside.
- **Only with no live owner.** A save under way looks the same until its last write, and `Heal` leaves a project
  whose lock is held before it looks at anything.
- **Deleted, not set aside.** Ghidra takes no file without the header, so nothing reads what the file holds, and a
  caller that keeps a record of its edits, as the MCP server's journal does, puts them back from that.
- **Not built: a project whose only database file has no header.** No save leaves that, since a save writes beside
  the file it read, and nothing whole is there to fall back on. Its open fails with Ghidra's error as before.
- **A marker is written beside itself and renamed.** `.program` and `.import` were written in place, and a kill
  between the file's creation and its text left a marker with nothing in it. `SaveProgramName` and
  `SaveImportRecord` write `<marker>.new` and move it over the marker, so a marker is there whole or not at all.
- **The record before the name.** Either marker says an import finished. `BatchExtractor` writes `.import` and then
  `.program`: a kill between the two leaves an entry with its record, whose name the next open reads back from the
  project, where the other order left a name with no record of the import behind it.
- **A `.program` file with nothing in it says nothing.** It names no program, and it is what a kill left before
  this entry. `IsImportFinished` and `ReadProgramName` read it as no marker, so `Heal` sets such a project aside as an
  import that never finished, unless its `.import` is there.
- **Not measured: a power loss.** A killed process keeps what the system had taken from it, and nothing here asks
  the disk to have it.
- **What holds it:** `PersistStoreHealTests` for the file dropped and the save before it kept, for the four shapes
  that are left alone (the newest finished, nothing finished behind it, two unfinished, two finished), for a save
  under way in a live owner, and for the empty name; `KilledSaveTests` for a real project opened, and saved again,
  after such a file.

## B55 — a start carries its classpath in a jar's manifest, off java's command line

**Accepted (supersedes in B53: its "Not built", that "what an argfile holds is not read", and the remedy that says
"which of the two roots to move").** B53 left a start refusing two launches it could measure and not make: a server
or a Ghidra under a folder the machine's ANSI code page cannot write, and a classpath longer than the line Windows
takes. Both came from one thing, every jar named by its whole path on java's command line, and a start no longer
puts them there.

- **Measured first,** on a machine of code page 1251 with JDK 25, under a folder named in Latin-1 and CJK letters
  and a space. `-cp` with a path through that folder: `Could not find or load main class`. A jar that holds only a
  manifest, named on the line relative to java's working directory, whose `Class-Path` is that path as an absolute
  `file:` URL with every byte of its UTF-8 percent-encoded: the class loads, from a working directory named in
  ASCII and from one named in CJK. A relative entry encoded the same way loads too, and is not needed. The same jar
  named by its whole path fails as `-cp` does, and an entry written as a plain path with no scheme loads nothing. A
  manifest of 401 entries and 60,000 characters loads: the 32,767 characters are the line's, not the classpath's.
  An argument or a `-D` value holding such a letter reaches java with `?` in its place, and an environment variable
  arrives whole. An `@argfile` is read through the code page as the line is: one written in UTF-8 fails even on a
  Cyrillic path, which code page 1251 writes, and loads when written in 1251. A JDK reached through a folder named
  in CJK exits with `Error: could not find java.dll`, and through one named in Cyrillic it runs.
- **The launch** is `java <JVM options> -cp <name>.jar <main class>` on every system, run from the folder the jar is
  in. The jar holds a manifest and nothing else, and its `Class-Path` is the server's jars and Ghidra's in the order
  the line had them. Its name is the first 16 hex digits of the SHA-256 of its manifest, so one classpath is one
  file: a start writes it under another name and renames it, and removes none. A file it finds under that name it
  reads first, and takes when it holds this manifest: one cut short, or one that names other jars, is written
  again.
- **The folder is the user's own:** `ghidrasharp-launch` under the user's local application data on every system,
  or the one `GhidraServerOptions.LaunchDirectory` names. A temp folder is whatever `TMP` names, on Windows too, a
  machine-wide one on some machines, and a jar another user wrote there under this name would be this user's
  classpath: so no temp folder is used, and a user with no local application data is refused and told to name a
  folder. 0.7 wrote nothing at a start, so a folder that cannot be written is a failure this launch brought: the
  start throws `IOException` naming the folder, what chose it and the option that moves it. Measured, Windows
  starts java in a folder of 258 characters and in one of 259 fails with error 267, in words that end on the
  java's path: a longer folder is refused the same way before java runs. A jar found whole is read and not
  written, so a folder that holds it need not be writable. `GhidraServer.PrepareLaunchFolder` answers what a start
  would, with no process started.
- **Ghidra reads `java.class.path`,** for the classes it searches and for the classpath a script is compiled
  against, and under this launch the property names one jar. Measured with Ghidra 12.2 and the property left so,
  which is what the server of 0.7.0 does under this launch: its log says
  `AssertException: Unable to locate extension points!`, and its `Ping` never answers. So the server's `main`
  writes the jar's `Class-Path` back into the property as file paths before anything of Ghidra runs
  (`LaunchClassPath`). A classpath that is not one jar with a `Class-Path` is left as it is: a server run by hand,
  by its launcher or by `java @argfile`, starts as it did.
- **The server says it took the classpath, and a start waits for that.** A `main` that wrote the property prints
  `[GhidraSharpServer] classpath from <name>.jar: <n> entries` before the line that says it listens, and a start
  that gave java a jar and reads the second line without the first throws `GhidraServerTooOldException`, with no
  call made. A server from before this launch is older than this client's wire too (B52) and was refused already,
  by its `Ping`: under this launch that `Ping` is the one that never answers, and the start would have run out
  its `StartupTimeout` and named no cause. A start with no port still fails such a server on the port it names,
  as B24 has it, since that check comes first.
- **An argfile is read by the client,** since java reads one through the code page. A start reads
  `GhidraServerOptions.ArgFile` as UTF-8, or through the ANSI code page where its bytes are not UTF-8, which is how
  java read such a file; parts it into arguments as the java launcher does; takes the classpath out into the
  jar, `-cp`, `-classpath` or `--class-path`, the last one given, a `folder/*` entry as the jars of that folder and
  a relative entry against the client's working directory; and hands java the rest on the line in its order. An
  argfile that names no classpath is handed to java as `@file`, as before, with java run where the client runs.
  Gradle writes both argfiles in UTF-8, the one of `writeServerArgs` and the one of a publish. A publish hands
  Gradle its folder in the variable `GHIDRASHARP_PUBLISH_DIR`: on Gradle's command line, which its java reads
  through the code page, a folder named in Latin-1 and CJK letters arrived as `t??l ??` and the publish failed.
- **The parting is the launcher's own, step for step,** and not its documentation's, since a file has to mean here
  what it meant to java. Measured with JDK 25 on a main class that prints its arguments: a line's end closes an
  open quote; a `#` outside quotes starts a comment wherever it stands and takes the unquoted text before it on
  its line along, so `-Dname=a#b` is no argument at all; an empty quoted argument is one in the middle of the
  file and none at its end. One thing differs by where the arguments now are: java opens no `@file` named inside
  a file, and on its command line opens one that stands before the main class, so an argument there that starts
  with `@` is handed over as `@@`, which java reads as the `@` itself.
- **Java's working directory is the launch folder,** no longer the client's, so the client of a started server
  sends each file a request names by its full path, taken against its own working directory when the call is
  made: a binary to import, a project, the folder a project is created in, a script. A program named inside a
  project is a name and is sent as given. A client from `Connect` or `FromChannel` sends every path as given, for a
  server someone else started to read where it runs. `GHIDRA_INSTALL_DIR` reaches java as a full path. What still
  moves with the working directory is what java itself resolves: a file a JVM option names relatively, the
  `hs_err_pid` log of a crashed JVM, and a relative path a script reads or writes are now in the launch folder.
  That takes in a path among a script's arguments: they are the script's own text, sent as given by every
  client, and which of them names a file only the script knows.
- **What a start still refuses,** by B53's measure and in words that now say this: a java under a path the code
  page cannot write, which java finds its own runtime through; an argument left on the line that the code page
  cannot write, which is a JVM option, from `JvmArgs` or an argfile, or an argfile that names no classpath; and a
  line over the limit, which only JVM options can now fill. `ServerCommandLine.UnwritableText` is the java's path
  or that argument whole: an option need not name a file, so the refusal says first to change the option, and to
  move a file where a file's name is what the code page cannot write. `server_info`'s `command_line` check reads
  the same ([D195](../mcp/decisions.md)).
- **What a start refuses that java would run,** since each leaves a server that listens and cannot work, and says
  so in words that name no cause. A classpath entry that holds the character that parts a classpath, `;` on
  Windows and `:` elsewhere: the server writes the entries back into `java.class.path` as one text parted there,
  Ghidra finds no extension point, and the start ran out its whole `StartupTimeout`, where the jars on the line
  had failed in milliseconds. A Ghidra install under a path that holds `!`, which Ghidra's own launchers refuse
  (`support/launch.bat`, `support/launch.sh`): the server starts and finds no language. On Windows, a Ghidra
  install whose path is longer than 204 characters: the decompiler is 55 characters below it, Windows runs a
  program by a path of 259 characters and none by one of 260, whatever the machine's long-path setting, and Ghidra
  says the decompiler is not found at the first import. All three were measured, and each now throws
  `InvalidOperationException` before java runs, naming the path and where to move it. `server_info`'s `launch`
  check says the same and reads the launch folder too, and its `decompiler` check fails a decompiler Windows
  cannot run ([D195](../mcp/decisions.md)). The classpath a launch carries is `GhidraServer.LocateClassPath`,
  which is how that tool reads an argfile as a start does.
- **Left as they are:** the launchers the server package carries and `java @argfile` run by hand, which name the
  jars on the line and so still fail from a folder the code page cannot write and past the line's length: a
  server under such a folder is started through `GhidraServer`. And the wire, where no message changed.
- **Measured after,** on the same machine with Ghidra 12.2. The server folder and the Ghidra install each reached
  through a junction under the Latin-1 and CJK folder, named by `ServerDirectory` and by an argfile written in
  UTF-8, with java run in a launch folder under that folder too: the server starts, imports a hand-built image
  into a project under that folder, decompiles it, compiles and runs a script from there, and opens the project
  again. Ghidra through a root of 150 characters, where the jars by their whole paths are longer than the line
  Windows takes: the same. The MCP tool installed from its package under such a folder, its Ghidra through one:
  it opens and decompiles. A copy of the tool published into such a folder: its server starts from the argfile
  the publish left there.
- **What holds it:** `LaunchJarTests` for the URL, the manifest's lines and the file; `ArgFileTests` for the
  launcher's parting, each text with what java made of it, and the classpath taken out; `ServerCommandLineTests`
  and `ServerDiagnosticsTests` for what is still refused and what no longer is; `ServerLaunchTests` for the
  launch folder, its default, its limit and its refusal, and for the three paths Ghidra cannot work from, each at
  its boundary; `PublishedCopyTests` for a publish into a folder no code page writes; `RequestPathContractTests`
  for the paths each kind of client sends; `LaunchClassPathTest` in the server for the property and the line;
  `ServerLaunchPathTests` for the three measures above on the real engine and a start whose every path is
  relative; `ReleasedOlderServerTests` for the server of 0.7.0 refused by name; `ToolPackageTests` for the
  installed tool.

## B56 — the flow walk's new counts, and three walks the server makes behind their own RPCs

**Accepted (adds fields and three RPCs under wire revision 2, and changes no meaning an older peer reads).** The wire behind
D199 to D202 of `docs/mcp/decisions.md`. Each of these was a script over the listing before; each is now a walk the server
makes under the engine's lock. The three new walks are bounded by a range and a limit and say where they stopped; the flow
walk reads what it read before, and what it gained is bounded where it is not that read.

- **`FlowGapsRequest` gains `language_ids`,** the languages to decode the undecodable places under beside the processor's
  other variants. `GetFlowGapsAsync(addresses, ct)` keeps its meaning and names none; the overload with `languageIds` asks.
  An id no language has fails the call, in words.
- **`FlowGapsReply` gains `undecodable_fill_targets`, `decoded_under_context`,** a `ContextDecodes` per setting,
  `{field, value, flow_targets}`, **`context_tried_targets`, `flows_into_instructions`, `misaligned_instructions` with
  `instruction_alignment`, and `calls_into_no_function`,** each count with a `..._samples` list of its lowest ten addresses,
  and `unresolved_computed_jump_samples` and `unresolved_call_site_samples` for the two counts that had none.
  `decoded_by_variants` keeps its shape and now leaves fill out and holds a row for each language named, 0 included.
  `context_tried_targets` is how many places the context settings were tried at, the lowest 1024 at most, and 0 where the
  language has no context register: the rows of `decoded_under_context` count among those.
- **`ListFlowGapSites`:** `{kinds, start, end, limit}` in, `{sites, next_start}` out, a `FlowGapSite` per row,
  `{kind, address, function_entry, function_name, target, target_function_entry, target_function_name}`, the last two the
  function whose body holds the target of a call to where no function starts, and empty where none does. A kind is a string
  the server names, so that a kind added later is a row an older client can still print, and an unknown one in a request is
  refused with the list.
- **`FindUndefinedCode`:** `{start, end, min_instructions, limit, count_all}` in,
  `{runs, next_start, total, complete, stopped_at}` out, an `UndefinedCodeRun` per row,
  `{address, length, instructions, ends_with}`. Without `count_all` the sweep stops at the first run past a full page, or at
  its budget before it meets one, and `next_start` is where it stopped, which need not start a run.
- **`GetInstructionCensus`:** `{start, end, language_id, walk, value_bits, limit}` in; out, the language and walk it read
  under, the counts, `mnemonics` and `variant_only` as `CensusMnemonic` rows, `{mnemonic, count, samples}`, and
  `value_ranges` as `CensusValueRange` rows, `{start, end, loads, samples}`, each sample a `CensusLoad`,
  `{address, read_address, value, size}`. `walk` is a string, `listing` or `bytes`, for the same reason a kind is.
- **A range is `start` and `end`, the end included, and empty means the program's lowest and highest.** A zero `limit`,
  `min_instructions` or `value_bits` means the server's default, 100 rows, 3 instructions and 16 bits, so that the default is
  held in one place; the server refuses a limit past 1000, a floor past 4096 and bits past 64, and the client sends 0 for a
  number below one.
- **Where a walk stopped is on the wire, never inferred.** `next_start` is empty at the end of the range, and the client
  gives null for it. `FindUndefinedCode` has `complete` beside it, because its `next_start` also pages rows of a sweep that
  did reach the end, and `stopped_at`, because a sweep that counts on past a run off its page stops far from where the next page
  starts: `total` counts the runs from `start` up to `stopped_at`, which is empty when the sweep reached the end. The census
  has only its budget to stop it, and the site list only its page.
- **The limits are the server's.** A page is at most 1000 rows, a sweep or a census reads two million instructions in one
  call, and the context settings of `GetFlowGaps` are tried at 1024 places at most, so that the engine's lock is held for a
  bounded read; the measured cost is in D199, D201 and D202. The rest of `GetFlowGaps` walks the instructions of what
  it was asked about, the functions named or the whole program, with no page, as it did before.
- **An older server.** The three RPCs and the new fields ride wire revision 2, which the client asks for before its first
  call (B52), so a server without them is refused at the start and not asked. A build from between commits of revision 2
  answers a new RPC with gRPC's unimplemented status and leaves a new field zero.
- **The stub engine answers each new RPC as not implemented,** in words, as it answers `GetFlowGaps`.
- **What holds it:** `MappingContractTests` sends each request's every field and maps each reply's every field, with a value
  of its own in each; `ErrorContractTests` holds a failed reply of each RPC to a `GhidraException`; the Java
  `GhidraSharpServiceImplTest` holds the service to the same fields; `WireRevisionTests` pins revision 2 to the proto's hash.

## B57 — a raw image's base moves the image, and the processor's blocks and labels stay

**Accepted.** `CreateProject` placed a raw image by calling Ghidra's `setImageBase` after the load, and that moves every
address of the default space. The raw loader has by then made what the language's definition places: memory blocks such
as a microcontroller's peripheral registers, and the labels in them. So under `tricore:LE:32:tc29x` at base
`0x80000000` the block the processor has at `f0000000` sat at `70000000`, labels and all, a memory plan range at the
true peripheral address was refused as overlapping something else, and nothing in the reply said so.

- **Taken out before the move, made again after it.** For a raw import with a base, the engine removes the blocks and
  labels the definition placed, moves the base, and makes them again by the loader's own rules
  (`AbstractProgramLoader.createDefaultMemoryBlocks` and `applyProcessorLabels`, under the options a load with none
  stated runs with). That is what the loader would have made around an image already at its base. A block the image
  lies over is not made, as the loader skips one, and the import's warnings name it.
- **Rejected: moving the processor's blocks back.** Two blocks can each sit where the other belongs after the move,
  which the measured case has, and a block cannot pass through a wrapped range on its way.
- **Rejected: the raw loader's own base option with the image base left at 0.** It places the blocks right, and the
  program then reports base 0. The base in every reply, in the store's record and in a script's
  `currentProgram.getImageBase()` is the stated one, and stays so.
- **The processor's entry points stay with its labels.** The definition's entry points (ARM's vectors, Reset at `4` on
  Cortex-M) are made again at the processor's addresses with their labels, as Ghidra's own raw load at that base makes
  them, under a language that places no blocks too. Where the image has no bytes there, analysis does not start from
  them: a Cortex-M image at `0x08000000` is no longer analyzed from its vector slots. Rejected: entry points that follow
  the image, as the old move left them. Their labels stayed at the processor's addresses, so the program named one place
  and started at another, and the rule would differ from Ghidra's own for the same placement. A caller whose image starts
  with its vectors says so, with `entry_point`, a `code` seed, or a `pointers` seed over the table.
- **A container's import is unchanged.** A loader that read a container placed everything in one layout, and a
  stated base moves that layout as one.
- **An older import is reported, not repaired.** `OpenProgramReply.displaced_blocks` lists each block of the
  definition that sits exactly one image base from where the definition places it, on a raw program whose base is not
  0. The definition says where a block goes only by making it, so the engine makes the blocks in a program nothing
  keeps and reads their starts. The client gives it as `ProgramInfo.DisplacedBlocks` and leaves the choice to the
  caller; the MCP server refuses such a program (D205). `displaced_entry_points` does the same for the
  definition's entry points, as `ProgramInfo.DisplacedEntryPoints`: one that sits a base away where none sits at the
  definition's address, which only the old move leaves, since an import now makes each at the definition's address.
- **What holds it:** `ImportPlanIntegrationTests` compares the processor's blocks of an import at base 0 with one at
  `0x80000000`, block by block, and the label of a timer register, and reads Cortex-M's entry points of an import at
  `0x08000000`, and the refusal of one whose base moved them.

## B58 — `GetFlowBody` follows a function's body from an address without making the function

**Accepted.** What a function at an address would hold was known only after `DefineFunction` wrote it. A client that
wants the instructions of code no function holds, to hash or to read, had `DecodeInstructions`, which goes in address
order and so runs through a literal pool and past a return.

- **The rule is the one Ghidra's `CreateFunctionCmd` uses for a body:** flow is followed through jumps and
  fall-through, not through calls or indirections, not into another function's entry, and what another function
  already holds is taken out. So the reply is the body `DefineFunction` there would make.
- **The listing where it has instructions, the disassembler elsewhere.** An instruction the listing holds is read with
  its recorded references. Where it holds none, the engine decodes with `Disassembler.pseudoDisassembleBlock`, which
  is the disassembler's own decoding into memory and writes nothing, under the context the program has at that
  address, carried along the flow as a write would carry it. `decoded_instructions` counts those. An odd address under
  a language that keeps its instruction set in the low bit is taken as `DecodeInstructions` takes it.
- **What it does not do: Ghidra's thunk test.** `CreateFunctionCmd` makes a thunk of code that only jumps away, by a
  test that reads listing instructions and their effects. It is not mirrored, and such code is followed through its
  jump. The MCP decision (D209) states the difference to its caller.
- **Bounded, and it says so.** `max_instructions` is 16384 when 0 and at most 65536; a body that reaches it comes back
  with `truncated`, and `CodeFingerprint.Of` refuses it.
- **A function that holds the address is named, not walked:** `held_by` is its entry and the rest is empty, since its
  body is already in `GetFunction` and `GetInstructions`.
- **`calls` and `call_entries` by `ListFunctions`' rule:** each function the body's call instructions reach, a thunk
  resolved to what it stands for in `call_entries`, so `CodeFingerprint` counts and names callees the same way for
  both.
- **Rejected: a field on `GetInstructions`.** A fingerprint also needs the size, the callees and where the flow
  stopped, and none of them is a row of the listing.
- **Rejected: decoding into the program inside a transaction and rolling it back.** It would run the real commands,
  thunk test included, but it writes: a program opened read-only would be changed for the length of the call, and
  what listens to the program would see code appear and vanish.
- **What holds it:** `Sh2ImageTests` compares the reply's fingerprint with the defined function's on a hand-built
  image, with part of the code already in the listing and with none of it; the Java service test and
  `DecodeContractTests` hold the mapping of every field.

## B59 — `DefinePointedFunctions` reads a pointer table by the import's rule, and `DefineFunction` takes the low bit

**Accepted.** `PointerTables` read a table only inside an import's placement, and `DefineFunction` took an address as
written: under ARM an odd one was refused as unaligned, so a client could not make a Thumb function where no Thumb code
stood yet.

- **`DefinePointedFunctions(address, count)` runs the import's three steps in the import's order** on the open program:
  the pointers are read and the instruction-set bit goes into the context at each target, the targets are decoded, and
  the functions are made highest first so that none is cut out of another. The reply's rows are `SeedOutcome`s in the
  order the pointers stand, and `changed` says whether anything was written. `count` is 1 to 4096, the import's bound.
- **Code that stands is not decoded again.** Ghidra refuses a context change over an instruction, so a pointer whose bit
  names the other set than the code at its target was decoded under makes the function of that code, as at an import.
- **`DefineFunction` takes an odd address under a language with `LowBitCodeMode`:** the entry is the even address, the
  bit is written to the context there before decoding, and `other_instruction_set` refuses the call where an instruction
  already stands under the other set. Under any other language an odd address is judged as before.
- **`instruction_set_bit` says how the code stands, not how the address was spelled.** It is read from the context of
  the instruction at the entry after the function is made, on `DefineFunctionReply` and on a pointer's `SeedOutcome`.
  So an even address over Thumb code that already stood reports it too, and a caller that records the bit can make the
  same function again on a program where that code does not stand yet.
- **What holds it:** `PointedFunctionsIntegrationTests` and the service test
  `definePointedFunctions_passes_its_request_and_maps_a_row_per_pointer`.

## B60 — `DefineStruct` builds every type before it writes one, and a replace is asked for

**Accepted.** The bridge read data types and applied them by name; none could be made without a script.

- **One call, two forms.** `name` with `fields` and `size` builds an unpacked `StructureDataType`: each field stands at
  its offset, overlaps and a field past `size` are refused, since Ghidra's `replaceAtOffset` takes them silently, and
  the gaps stay undefined. `c_source` goes to Ghidra's `CParser` in a stand-alone type manager that has the program's
  data organization and the program's types to look names up in, so nothing reaches the program while the source may
  still fail. What the source only names is the program's own and is not a row. The parser, given types to look names
  up in, never looks up a tag there: `struct A` with no body becomes an empty struct of its own, and `enum A` an empty
  enum. Every empty struct, union or enum the parse leaves is such a placeholder, and where the program has a type of
  that name and kind, `replaceDataType` puts it in the placeholder's place before anything is compared. Where it has
  none, a declared type holding the placeholder by value, through typedefs and arrays too, is `unsized_type`.
- **Compared by `isEquivalent` with what stands at the same path.** `created`, `unchanged`, `replaced` or `differs` for
  each type. A `differs` with `replace` unset refuses the whole call and writes nothing; with `replace`, the type is
  resolved with Ghidra's replace handler, which keeps the standing type and gives it the stated layout, so data of that
  type follows. `stood` gives the layout another one had, in words, because after a replace nothing else holds it.
- **A replace names the holders it reaches, and computes no layout.** Ghidra lays a holder out again by itself when a
  type it holds changes: an unpacked structure keeps a grown component cut to the room it had, logging a warning, or
  grows when the component is its last; a packed one moves what follows. So before a replace writes, the structs and
  unions that hold a replaced type by value, through typedefs and arrays and not through a pointer, are found with
  `getParents`. One is reached where the type's length changes, or its alignment and the holder is packed: an
  unpacked composite's alignment is 1 or its stated minimum, whatever its components (`CompositeAlignmentHelper`), and
  an array of no elements has no length to change. A holder reached and not among the call's own types is
  `holder_not_stated`, naming the holder and field, and what holds those holders in turn. Replaced: copies of the
  holders given the stated types in a stand-alone manager and read for a component shorter than its type, which read a
  zero-length component as cut and missed a structure grown past its stated size.
- **A refusal is a reply,** as on `DefineFunction`: `refusal` and `reason`, with `success` true. Stating both forms fails
  the call.
- **`check_only`** runs all of it but the write. A caller that must decide between a replace and leaving a type alone
  asks first.
- **`keep_standing`** names types of a `c_source` that keep the layout they stand with: before the comparison each is
  given that layout in the stand-alone manager, and the types declared around it are laid out again. It is for stating
  an old source again once one of its types was replaced: the source's own text for that type is then out of date, and
  compared as written it would call the types around it changed.
- **A struct's name is refused** where no type spelling could name it afterwards: with a space, a `/`, a `*` or a
  bracket in it, beyond what Ghidra itself refuses.
- **What holds it:** `StructDefinitionIntegrationTests`, the service test
  `defineStruct_passes_the_definition_and_maps_the_refusal_and_a_row_per_type`, and `RefusalCodesTests` for the lists
  of codes.

## B61 — `CreateProject` and `DecodeInstructions` take context register values

**Accepted.** The wire had no way to say a context register value, and an instruction set that only a context bit
names, PowerPC VLE for one, decoded as the plain set under every language (D212 in `docs/mcp/decisions.md`).

- **One message, `ContextValue`,** on both requests: `register`, `value`, and `start` and `end`, both empty for
  everywhere the program has memory. The value is `uint64` and is read as unsigned, so a field wider than 64 bits
  takes only the values that fit in them. The widest field of Ghidra 12.2's languages is 32 bits (Hexagon's
  `packetBits`), so every value a field takes fits, and how the MCP server reads one past them is D212's.
- **Checked against the language before any is used.** The register must be a field of the context register under its
  own name, and not the context register itself, which would set every field at once. A value
  past the field's width, a range stated by one bound, an end before its start, and two entries for one field that
  overlap are refused with the entry named. An unknown name lists the fields.
- **At an import the values are set with `ProgramContext.setValue`,** inside the placement transaction, after the
  memory plan and before the entry is decoded. One stated everywhere is set over each range of the program's memory, and
  the ranged ones after it. A ranged entry with no memory in its range is refused as a wrong fact. A container's import
  takes them as a raw one does: the loader has decoded nothing yet.
- **At a decode they stand over the context for that call.** Under another language they are set on the context that
  language starts with. Under the program's own they are set as future values at the instruction's address, the way the
  low bit of a code address is, and the instruction is parsed there: `PseudoDisassembler.disassemble` hands its context
  on as a seed, and a value the program records at the address wins over a seed, so a stated 0 over a recorded 1 was
  lost through it.
- **A refusal fails the call,** as a memory plan entry the import cannot take does: `success` false and the reason in
  `error`. A decode is not a write, and has no half-done state to report apart.
- **What holds it:** `ContextRegisterIntegrationTests`, the service tests
  `createProject_passes_the_plan_to_the_engine_and_the_report_back` and
  `decodeInstructions_passes_its_request_and_maps_each_row_and_the_stop`, and
  `WireRevisionTests` for the pinned proto.

## B62 — `DefineStruct` completes an empty type it made for a tag, and a `differs` names what differs

**Accepted.** B60 compared every type the call states with what stands, so the empty type it made for a tag the
program lacked, C's incomplete type, took `replace` to receive its own definition (D213 in `docs/mcp/decisions.md`).

- **The empty type says what it is.** Where a tag of `c_source` names no type the program has and the parse's empty
  type is kept, as C's incomplete type, its description is set to say so before it is written. Ghidra keeps a
  description with the type, so a later call, another client and a rebuilt store's replay of the same line read it the
  same way, and a reader of the program in Ghidra sees it. An empty type that came any other way has no such
  description.
- **`completed` beside `created`, `unchanged`, `replaced` and `differs`.** A standing struct, union or enum with no
  component or constant and that description, and a stated type of the same name and kind, is `completed`: it is
  resolved with the replace handler, which keeps the standing type and gives it the stated layout, and the description
  is cleared. Under `replace` it is `completed` too, as the row says what stood: nothing.
- **A completion is held to the holder rule of a replace.** An empty struct or union is held as a component of no
  length, so a completion changes the length of each holder; one the call does not state is `holder_not_stated`, the
  reason saying the type is completed from no length.
- **Data of it is found by walking the program's defined data,** through typedefs and arrays, only where a type would
  be completed without `replace`. Data found refuses the call as `differs`, naming at most eight of them and saying
  when there were more; the walk ends there.
- **The reason of a `differs` compares the two layouts.** For each type that differs it names the kind, or the sizes,
  then packing or alignment where the standing type has components, then the first component, constant or named type
  that is not the same, as it stands and as stated. `stood` keeps the whole layout.
- **What holds it:** `StructDefinitionIntegrationTests`, and `RefusalCodesTests` for the lists of codes.

## B63 — `ApplyDataType` and `PreviewDataType` say when no type has the name asked for

**Accepted.** Both refused with words alone, and a caller told a type the program lacks from a refusal of a type it has
only by reading them. `replay_markup` has to tell the two apart: a type a script made is missing from a program rebuilt
without that script, which the journal cannot help, while the engine's refusal of a type it found, data held short
(D215) or bytes past the memory, is the program's answer to that line (D214 in `docs/mcp/decisions.md`).

- **An error with data, as `ambiguous_entries` is (B14).** Both replies carry `unknown_type`, set with the refusal
  where no type has the name or spelling asked for. The client throws `UnknownDataTypeException`, a `GhidraException`
  carrying `DataType` as it was asked for, and every other refusal as the `GhidraException` it was.
- **The wire revision stays 2.** Revision 2 was raised once for this release's proto changes and has not been
  published, so no client or server that speaks it lacks the field.
- **What holds it:** `GhidraSharpServiceImplTest` for the field on both replies, `MappingContractTests` for the
  exception and its `DataType`, and `EngineIntegrationTests`, `StructDefinitionIntegrationTests` and
  `ReplayIntegrationTests` on a real engine.

## B64 — the default anchor set names the common data paths, and no device family's API

**Accepted (a defect fix in published surface).** `AnchorOptions.DefaultApis` named file I/O, WinCrypt, the registry
and sockets, and one more fragment: the prefix of one device family's own API. That family is no data path a Windows
binary has in common; it is one kind of program's interest. A fragment is matched inside every import and symbol name,
so the entry put that family's calls in every batch's `.anchors.tsv`, and any other name holding the prefix with them.

- **The fragment leaves the default set.** The other fragments stay as 0.7.0 had them. A caller that wants a family's
  own API among its anchors names its prefix in `AnchorOptions.Apis`, beside `DefaultApis` or in place of it.
- **A defect, not a removal of surface.** The set is published, so it changes only as a defect does, with its line in
  the changelog. It names no device family any more, so neither does the line.
- Rejected: keeping the fragment as a convenience. A default is what every caller gets unasked, and one family's
  calls in every batch's anchors are noise to all the others.
- **What holds it:** `BatchAnchorRowsTests`, which holds the default set fragment by fragment under its four families,
  and is red with the fragment back.

## B65 — the resource directory's RPC leaves before publication, and B31 with it

**Accepted (supersedes B31).** The RPC B31 describes walked a PE image's resource directory itself, from the header's data
directory entry, and decoded its string tables and version resources with a reader of its own, using no type of
Ghidra's. That is a parser of a file format beside Ghidra's loaders, not a bridge to what Ghidra decodes, and it was
the one such parser in the project. It was never published: 0.7.0 had neither the RPC nor the MCP `resources` tool, so
both leave before publication, with no line in the changelog of their own.

- **What leaves, whole:** the RPC and its messages, the client's method for it and its records, the server's
  reader, its handler and the engine's method and records, the stub's and the fakes' answers, the `resources` tool,
  and their tests and documents.
- **The wire revision stays 2.** Revision 2 was raised once for this release's proto changes and has not been
  published, so no client or server that speaks it is left with the RPC; `WireRevisionTests` pins the pair again to
  the proto without it.
- **What a caller does instead:** the program model already holds what Ghidra's PE loader marks up, a label and a type
  on each resource and a comment naming each string's id, which `list_data`, `data_at` and `list_comments` read; and
  `find_bytes` with `text` and `encoding` `utf-16le` finds a string in the raw bytes. `find_strings`' description and
  its two scope notes say that, where they named `resources`.
- **What holds it:** `ToolsListTests`, for the list of tools and its count in the documents; `SearchToolsTests`, for
  the scope notes; `WireRevisionTests`, for the pair.

## B66 — `CallArguments` reads one call instruction, and each argument carries where it is passed

**Accepted (adds to B39).** The MCP tool built on this is D233 in [`../mcp/decisions.md`](../mcp/decisions.md).

- **`call_site` on the request** names the one call instruction to read, with `address` empty, or the call is refused.
  The engine checks that an instruction starts there and that its flow is a call, decompiles the function holding it,
  and reads the decompiled call there, one through a computed address included. `total` is 1, and `function_entry` names
  the function a decompiled direct call goes to, empty for one through a computed address or to an address where no
  function starts.
- **Ghidra gives no placement per call.** `HighFunction.decode` (12.2) reads the function's own prototype and skips the
  per-call ones, and a call's inputs are the values it passes, not where. So `storage` is the recorded parameter's,
  `Function.getParameters()` where the called function's signature source is not `DEFAULT`, or the place
  `PrototypeModel.getStorageLocations` gives at the decompiler's types, with no auto parameter added, since the
  decompiler passes one as an input like any other. `storage_source` says which, and the site's `convention` names the
  model.
- **The called function is the decompiled call's,** a direct call's target; a call through a computed address has none,
  as the decompiler had none for it, and takes the program's default model.
- **`frame_offset` is a proto3 `optional`,** as `constant` is, so 0 is a place like any other.
- **The wire revision stays 2.** Revision 2 has not been published, so no client or server that speaks it lacks the
  fields; `WireRevisionTests` pins the pair again to the proto with them.
- **What holds it:** `GhidraSharpServiceImplTest`'s two `callArguments` tests, and `CallArgumentsIntegrationTests` on a
  real engine.

## B67 — `Instruction.stack_variables` carries a message for each stack place, not a name

**Accepted (the wire side of D235 in [`../mcp/decisions.md`](../mcp/decisions.md); the field came with D107 there,
with no entry here).**

- **`ListingStackVariable`**, beside `ListingOperand` on `Instruction`: `frame_offset`, a `sint64` as
  `CallArgument.frame_offset` is, but set on every place, so 0 is a place like any other; and `name` and `storage`, both
  empty where no variable of the frame holds the place. The client reads an empty one as null.
- **The engine reads it where it read the names:** each `StackReference` on the row's operands, its
  `getStackOffset()`, and `StackFrame.getVariableContaining` at that offset for the variable, whose storage text is
  `String.valueOf(getVariableStorage())`, as `GetFunction` writes a local's. Outside a function there is none to read:
  in Ghidra 12.2's source, `addStackReference` refuses an address no function holds, and removing a function or
  cutting its body deletes the stack references from what leaves it.
- **Field 7 keeps its number and changes its type.** No release has published it (0.7.0 had no `stack_variables`), so
  no released client or server reads the string form.
- **The wire revision stays 2.** Revision 2 has not been published; `WireRevisionTests` pins the pair again to the proto
  with the message.
- **What holds it:** `GhidraSharpServiceImplTest.getInstructions_gives_each_stack_place_a_row_refers_to_with_the_variable_holding_it`,
  red with `storage` left unmapped, and `ListingRepliesTests` on a real engine.

## B68 — a start reads the launch jar beside another process's handle, and waits out one that lets nobody read

**Accepted (adds to B55, whose start reads the jar first and writes it only where the file holds something else).** The
read shared the file with readers alone, so a handle with write or delete access to it, another start's rename onto the same
name or a scanner's look, failed the read as a missing file would. The start then wrote the jar under a name of its own and
moved it over the held file, Windows refused the move with `Access to the path is denied`, and the start refused to run
java, naming that. Three replay sweep benches starting their servers at once on a classpath no start had written yet met it
once. Measured on the code before this: a whole jar held open by a handle with write access for 300 ms, sharing it with
readers or with nobody, made a second start's write of the same jar throw `UnauthorizedAccessException` from the move.

- **The jar is read beside any handle that lets it be,** sharing it with readers, writers and a delete, so java's handle and
  a writer's or a rename's leave it readable, and a whole jar is taken as before.
- **A file another handle keeps from the read is busy, not missing:** a sharing or lock violation, or a denied access, which
  is what Windows answers for a file being deleted. The start reads it again every 25 ms, and writes and moves a jar where a
  read finds none or another one, a move refused the same way counting as busy too, until 5 seconds have passed; then it
  throws the last failure, and the start is refused as for a folder it cannot write. A file the user may not read is refused
  so, after that wait.
- **What holds it:** `LaunchJarTests`: a jar held for 300 ms by a handle with write access, sharing it with readers and
  with nobody, each taken by a second start with the file unchanged and no draft left; and one held with nothing shared
  past a wait of 400 ms, refused after the wait, naming the file. Red on the code before this: the first two with
  `UnauthorizedAccessException` from the move, the third refused 8 ms after it began.

## B69 — each JVM a start runs has a folder of its own in the launch folder, its temp folder and its crash reports' place

**Accepted (amends in B55 the bullet on java's working directory, whose `hs_err_pid` log of a crashed JVM is now in that
JVM's own folder; D244 in [`../mcp/decisions.md`](../mcp/decisions.md) follows it in the test suite and the sweep).** Two
things every JVM of the user shared went wrong. The temp folder a JVM inherited is where Ghidra keeps the cache file of
each database it has open, `ghidra<number>.cache`, and Ghidra's load deletes every such file it finds there, whichever JVM
made it, one no
handle holds open on Windows, such as one a JVM has made and not yet opened; a replay sweep's row once failed at its import,
denied the cache file it had made there, by that or by a scanner, which the row does not tell. And since B55 java runs in
the launch folder, where a JVM that crashes writes `hs_err_pid<pid>.log`, and a crash of its compiler `replay_pid<pid>.log`,
which nothing read or removed: one user's launch folder held 103 jars, three crash reports and a replay file. Measured on
the code before this: a start's launch named no place for either file; a JVM that crashed at its start wrote its report at
the top of the launch folder; and a `ghidra1.cache` put in the temp folder Ghidra reported to one server,
`Application.getUserTempDirectory()`, was deleted by a second server's load, both servers having inherited the one temp
folder.

- **A folder for each JVM,** `jvm-` and 16 hex digits drawn at random, made in the launch folder by the start, and handed to
  java as `TMP` and `TEMP` in its environment, which carries any path whole (B55). On Windows java takes its temp folder
  from `TMP`, and Ghidra its own in that one; measured with JDK 25, a `TMP` of 259 characters arrives whole, one
  of 260 a character short, and a longer one falls back to the user's profile, so a folder whose path is longer than 259 is
  not handed over and the JVM keeps the temp folder it inherits. Measured on Windows alone.
- **The crash files go there by a path relative to the launch folder,** `-XX:ErrorFile=jvm-<hex>/hs_err_pid%p.log` and
  `-XX:ReplayDataFile=jvm-<hex>/replay_pid%p.log`, so nothing absolute reaches the command line; before `JvmArgs` and an
  argfile's own options, so that one naming another place wins, as java takes the last of two `-XX:ErrorFile` options,
  measured. Java still runs in the launch folder, so a file another option names relatively is where B55 put it.
- **The start holds the folder while its JVM may run:** a file in it, `host.lock`, opened with nothing shared until the
  server is disposed, which another start's open finds held.
- **A dispose waits for the JVM to exit, then removes its folder.** `Dispose` and `DisposeAsync` kill the JVM and now wait for
  it, up to 5 seconds, as a JVM's exit lags its kill, where they went on at once. A folder that holds a crash report is kept
  for its reader, with the replay file a compiler's crash writes beside it; a start that fails ends its folder the same
  way.
- **The report is named:** `GhidraServerDiedException.CrashReport` gives it by its full path, and the exception's message and
  a start's failure on a JVM that exited before listening say `Its crash report is kept at <path>.`
- **A start removes what aged.** It touches the jar it found, which a start before this left at the time it was written, and
  removes the jars, the drafts of a start that ended in the middle of a write, and the JVM folders last written more than
  seven days before, as the MCP server's exports age (D196), but a folder a process holds. Every other name stays, the crash
  reports a build before this left at the top of the launch folder among them.
- **A launch whose argfile names no classpath** runs java where this process runs, as before, and gets no folder.
- Rejected: `-Djava.io.tmpdir` or `-Dapplication.tempdir` naming the folder. Either is an absolute path on java's command
  line, which B55 keeps off it, where the environment carries the path whole.
- **What holds it:** `JvmArgsTests` for the two options, relative and before the caller's; `ServerLaunchTests` for `TMP` and
  `TEMP` given a folder in the launch folder that the start removes after a java that exited, and for the aged jars, drafts
  and folders a start removes, its own jar touched and kept, and a held folder, a loose crash report and a folder of the
  user's left; `LaunchJarTests` for the touch; `JvmFolderTests` on real JVMs: a running JVM's performance data in its own
  folder, gone after its dispose; a `ghidra1.cache` in one server's Ghidra temp folder left by a second server's load; and a
  JVM crashed at its start and one crashed under a call, each a fatal error at an exception `-XX:AbortVMOnException` names,
  each report in the JVM's own folder, named by the start's failure and by the exception, and kept. Red on the code before
  this, each for its cause: the plan without the options; the report at the top of the launch folder and none in the JVM's;
  `TMP` the inherited one, no performance data in the folder, the planted cache file deleted; the folder still there after
  the dispose and the start; the aged jar left, and the start's own jar removed where it was not touched; no report named;
  and with a folder that holds a report removed, no report left.

## B70 — each JVM runs in its own folder, which keeps what the JVM writes there, and the line names the jar from there

**Accepted (amends B55's launch, which ran java in the launch folder and named the jar bare, and its bullet on java's
working directory; and in B69 the two crash-file options, now given only where java runs in the launch folder, the temp
folder, now `tmp` in the JVM's folder, and the dispose, which kept a folder only for a crash report or a replay file).**
B69 moved the two files HotSpot has options for, and java still ran in the launch folder every JVM shares, where whatever
else a JVM writes where it runs went and stayed, read and removed by nothing: on Windows the minidump of a crash,
`hs_err_pid<pid>.mdmp`, which no option moves and HotSpot's source writes by default on a Server edition and on any edition
given `-XX:+CreateCoredumpOnCrash`; the files HotSpot's documentation puts in the working directory by default, a heap dump
on an `OutOfMemoryError` among them; and a file a JVM option or a script names relatively. Measured on the code before this:
a java that records how it was started saw the launch folder as its working directory, and a JVM crashed at its start with
`-XX:+CreateCoredumpOnCrash` wrote its dump at the top of the launch folder.

- **Java runs in the JVM's own folder,** `jvm-<hex>` in the launch folder, and the line names the jar `..\<name>.jar`
  (`../` elsewhere), relative and plain ASCII, as B55 has it. The server needs no change: `LaunchClassPath` reads the jar
  against java's working directory, and the manifest's entries are full `file:` URLs. A crash report and a compiler's replay
  file go there by HotSpot's own default, so the line names no place for them.
- **The start makes the folder before it settles the line.** Where java runs is planned from the launch folder's path, and
  the start measures that line (B53) before it writes anything; making the folder can only take it to a shorter line.
- **Two launches keep B69's shape.** Where the JVM's folder would pass the 258 characters Windows starts a process in, under a
  launch folder of 238 characters or more, java runs in the launch folder, and the line names the JVM's folder for the crash
  report and the replay file by B69's two options, relative to the launch folder and before the caller's options; the
  folder is made all the same. Where the launch folder takes no new folder, as one that holds the jar and cannot be written
  (B55), java runs there with no folder of its own, the temp folder it inherits and neither option, as no folder is there
  to name.
- **The temp folder is `tmp` in the JVM's folder,** handed to java as `TMP` and `TEMP` where its path has at most 259
  characters on Windows (B69's measure), under a launch folder of at most 234; so what the JVM keeps as temp files is
  apart from what it was told to write.
- **A dispose removes the temp folder once the JVM has exited, then the JVM's folder if nothing else is in it.** What the
  JVM wrote where it runs, a crash report, a dump, a file an option or a script named relatively, stays with the folder for
  its reader, and a start removes the folder once it is a week old, as B69 has it. B69's dispose, with java running here,
  removed such a file with the folder: measured, a `gc.log` an option named relatively went with it. A JVM that has not
  gone keeps its whole folder, as before.
- Rejected: keeping java in the launch folder and naming a place for each file. The minidump takes no option, and a file a
  caller or a script names relatively is the caller's to place.
- **What holds it:** `ServerLaunchTests` with a java that records its working directory, its arguments and its `TMP`: the
  JVM's folder and `..\<name>.jar`, no crash-file option, and `tmp` in that folder, which the start removes after a java
  that exited; under a launch folder of 240 characters, the launch folder and the two options naming the JVM's folder; under
  a launch folder that holds the jar and that an access rule keeps from taking a folder, the launch folder, no option, the
  inherited `TMP` and nothing made. `JvmArgsTests` for both lines as planned. `JvmFolderTests` on real JVMs: a JVM crashed
  at its start with `-XX:+CreateCoredumpOnCrash` leaves its `.mdmp` beside its report in its own folder; a stub server given
  `-Xlog:gc:file=gc.log` leaves `gc.log` alone in its folder after the dispose; and two real servers, one loading Ghidra
  after the other has imported and run a script, leave nothing of either folder after their dispose. Red on the code before
  this, each for its cause: the launch folder as the working directory and the bare jar; the options on the line where no
  folder was made; `TMP` the JVM's folder itself; the dump at the top of the launch folder; the JVM's folder, where `gc.log` was looked for,
  gone with the dispose; and the performance data and Ghidra's temp folder not in `tmp`.

## B71 — a start refuses a launch folder that cannot give a JVM a folder and a temp folder of its own

**Accepted (supersedes B70's bullet "Two launches keep B69's shape" and its rule that `tmp` is handed to java only where its
path has at most 259 characters, and B55's clause that a folder which holds the jar "need not be writable"; the limit of 258
characters B55 and B70 give a launch folder falls with them).** B69 gave each JVM a temp folder of its own because Ghidra's
load deletes every cache file it finds in its temp folder, whichever JVM made it. Under some launch folders a start still
left the JVM the temp folder of the process that started it, and said nothing. On Windows, by the length of the launch
folder's path: up to 234 characters java ran in the JVM's folder with `tmp` in it as its temp folder; from 235 to 237 the
JVM's folder was made and `tmp` was not, as its path would pass the 259 characters java reads of `TMP`; from 238 to 258 java
ran in the launch folder; and from 259 the start refused. A launch folder that held the jar and took no new folder ran java
there with no folder of its own, at any length. The `launch` check of `server_info` read `ok` over every one of these but the
refusal, and named the temp folder in the last alone.

- **One rule in place of the four thresholds.** On Windows a start takes a launch folder of at most 234 characters, and on
  every system one in which a new folder can be made. It refuses any other before java runs, by the `IOException` of B55,
  which names the folder, what chose it, what is wrong with it and the option that names another.
- **234 is 259 less 25:** the longest `TMP` java reads whole (B69), less what a JVM's temp folder adds to the launch folder's
  path, a separator, `jvm-` and 16 hex digits, a separator and `tmp`. Measured on real Ghidra 12.2 under a launch folder of
  that length: a server loads, imports and analyzes an image, compiles and runs a script from a copy whose path is past 260
  characters, reports the JVM's `tmp` as the parent of its temp folder, and leaves the launch folder with the jar alone. With
  JDK 25 a `TMP` of 260 still names its folder and comes back without the separator `java.io.tmpdir` ends in at every shorter
  length, and one of 261 falls back to the user's profile: 259 is the longest that keeps the property's form.
- **The line always names the jar from the JVM's folder,** so what a start measures (B53) is the one line there is, and B69's
  two crash-file options leave: a crash report and a replay file go to the JVM's folder by HotSpot's own default (B70).
- **A check and a start agree by construction.** `GhidraServer.PrepareLaunchFolder` takes the steps a start takes: the length
  first, with nothing written; then the jar; then a JVM's folder with its temp folder and the file that holds it. A start
  keeps that folder for its JVM, and the public call removes it. The step that fails is the `Problem` of the one and the
  refusal of the other, in the same words.
- **What it gives up:** launch folders of 235 to 258 characters, and one that holds the jar and cannot be written. No release
  took either, as 0.7.0 has no launch folder. A full disk, or a scanner that denies a new folder, now refuses a start that
  ran java without one.
- **Two things stay outside the rule.** A launch from an argfile that names no classpath runs java where the client runs, as
  B55 has it, and keeps the temp folder of the process that started it. And off Windows java does not read `TMP`: each JVM
  runs in its own folder there too, and shares the system's temp folder with every other at any length.
- Rejected: a temp folder of its own at every length and on every system, by `-Djava.io.tmpdir=tmp`, relative to where java
  runs, so that nothing absolute is on the line. By their sources Ghidra refuses a temp folder that is not absolute, and the
  JDK keeps the value it started with: the server would have to rewrite the property before Ghidra loads, and one JVM would
  hold two temp folders' names.
- **What holds it:** `ServerLaunchTests` with a java that records its launch: under 234 characters it runs in the JVM's
  folder with that folder's `tmp`, 259 characters, as `TMP`, and under 235 the start is refused with the folder, the numbers
  and the option, and makes nothing; a launch folder that holds the jar and that an access rule keeps from taking a folder
  is refused, java does not run, and the jar is left alone. A launch folder named with a separator at its end is the same
  folder: of 234 characters it runs java, and of 235 it is refused with that length. And where the JVM's folder is made and
  its lock file or its `tmp` is refused, the start is refused before java runs, and the jar is alone there after a check of
  the folder and after the start. `JvmFolderTests` on real Ghidra under the longest launch folder a start takes.
  `JvmArgsTests` for the one line. Red, each for its cause: the limit raised by one; the start going on where the folder was
  not made; the ending separator counted, where the folder of 234 was refused; the half-made folder not removed, where a
  check left it beside the jar; and the two lines that set `TMP` and `TEMP` out, where Ghidra's temp folder was the suite's.
  And what a start removes from the launch folder (B69) is held in literal days, six kept and eight removed, red with the
  week at one day and at thirty; a held folder's files, not its name alone, are looked for after a start, red with the
  folder read as not held, where the name still stood.

## B72 — the server makes the two folders of Ghidra's file cache as Ghidra loads

**Accepted.** A JVM builds Ghidra's file cache on its first import, and the cache makes its folder, `fscache2` in Ghidra's
user cache folder, and `new` in it by a check and then a make. A JVM whose check finds no folder and whose make finds the
one another JVM made in between fails that import, `CreateProject failed: RuntimeException: Failed to init global cache`;
[D259](../mcp/decisions.md) has Ghidra's lines and the measures. So servers started at once on a machine where Ghidra has
never run all started, and one of them could fail its first project; a second try passed. `GhidraServerPool` starts its
servers so. D259 gave the two folders to the test suite's home and left the product as it was.

- **The server makes both right after Ghidra's application is initialized,** which is inside the `Ping` a start waits for and
  so before any import: by `Files.createDirectories`, which takes a folder another process made as made. Ghidra's own check
  then finds both, and no JVM makes either by the racing call.
- **In the folder Ghidra answers,** `Application.getUserCacheDirectory()`. Ghidra has chosen and made it by then, by its
  `application.cachedir` property, `XDG_CACHE_HOME` or the platform's own place, so the server holds no rule for any system,
  and the client has none to copy.
- **What makes them is a class of its own,** `FileCacheFolders`, which takes a folder and names nothing of Ghidra, so the
  Gradle tests, which run no Ghidra code, reach it.
- **Best effort.** Where the folders cannot be made the start goes on, and an import says so in Ghidra's words, as before.
- **Two names of Ghidra's are copied.** Should a newer Ghidra rename them, ours are two empty folders and the race is back: a
  test reads the folders of a home after a first import and names the one Ghidra made.
- **It is not claimed that every such start succeeds.** Off Windows each start of Ghidra takes the owner's rights off its
  cache folder and puts them back (`FileUtilities.setOwnerOnlyPermissions` in Ghidra 12.2's `Utility`), and in between a
  folder another JVM makes there can be refused. That is read in its sources and was not seen.
- Rejected: a retry, Ghidra's file system service asked for at the start until it answers. It copies no name, but it starts
  the cache's cleaning and its timer at every start, cannot tell a lost race from a cache that cannot be written, and leaves
  no test that turns red on demand.
- **What holds it:** `FileCacheFoldersTest` in the server, six threads that meet at a barrier and make the folders on a
  fresh folder, 200 rounds, none refused: red with the body replaced by a check and then a make, where 995 of the 1,200
  makes threw. `GhidraCacheFoldersTests` on real Ghidra: after a start alone, on a home no JVM has used, both folders stand
  in the one folder Ghidra made there, with the home named by `LOCALAPPDATA` and by `XDG_CACHE_HOME`; red in both rows with
  the call taken out, and in the second alone with the platform's folder written into the server. And a first import on such
  a home makes no folder of the cache beside those of the start but `packed-db-cache`, which Ghidra makes race-safely: red
  with `new` renamed in the server, naming the `new` that Ghidra made.

## B73 — `GetFlowGaps` counts the instructions outside every function, for the whole program alone

**Accepted (adds three fields to B56's `FlowGapsReply` under wire revision 2, and changes no meaning an older peer reads).**
The wire behind D266 of `docs/mcp/decisions.md`. A count over the whole program already walks every instruction the listing
holds, and asked which function holds one only where it is a call, for `unattributed_call_refs`.

- **`instructions_outside_functions`** is how many instructions lie in no function's body, **`runs_outside_functions`** how
  many runs they make, and **`runs_outside_functions_samples`** the starts of the ten longest runs, by their instructions, the
  longest first and of two as long the one at the lower address.
- **A run is such instructions one after another.** An instruction opens one unless the instruction before it in the listing
  was counted too and ended where this one starts. So a function between two of them parts a run, and so do data and bytes
  the listing holds as nothing.
- **Over functions a request names, the count is not made, and the client answers null.** The instructions it reads there are
  in functions, so a 0 would say of the program what nobody counted (B8). The server leaves the three fields unset, and the
  client goes by whether it named any address.
- **The function holding an instruction is looked up once a range of its body, not once an instruction.** Functions' bodies do
  not overlap, so every instruction that starts in the range of the last one found has the same holder. Asked at every
  instruction, the first survey of a system library of 16,108 functions on a JVM just started took about a quarter longer
  than before the count; asked once a range, the times before and after lay among each other, on a machine doing other work.
- Rejected: a walk of the instructions outside the union of every body. It asks for no function's holder, and builds a set of
  every body in every survey for a second walk beside one that is made.
- Rejected: a kind of `ListFlowGapSites` with a row a run. The need is a count; a kind can join later and breaks no caller.
- **What holds it:** `FlowWalkImageTests` on an image of twelve such runs of two to seven instructions, 45 in all, two of the
  runs parted by a function alone, one of the two between the ranges of its body, and two by a word of defined data alone: the
  samples are the starts of the ten longest, longest first, two runs of six by their addresses and two of the four runs of two
  left out, and the count is that of a census of the listing less the two functions' instructions. Red with the ten lowest
  sampled, with a run never closed, with a run opened at every instruction, and with the whole span of a body taken for its
  range.
  `FlowGapsIntegrationTests` counts four instructions in one run, and none once `define_function` made it a function, nor
  any on an image whose functions hold every instruction; both red with the look-up of the holder taken out.
  `MappingContractTests` holds null over named functions, red with the client giving what came, the Java
  `GhidraSharpServiceImplTest` the three fields, and `WireRevisionTests` the pair pinned to the proto again.

## B74 — `ImportInfo` carries the address of the import's slot, and `resolved_address` says what it holds

**Accepted.** `resolved_address` was documented as the import's address in its library. For a PE that is not bound it is what
the file holds in the import's slot, the offset of the entry with its name, or its ordinal with the high bit set, since Ghidra's
loader reads the slot as a pointer and records that as the import's address. The slot's own address was on no reply (D271 in the
MCP log).

- **`ImportInfo.slot_address`, field 8, and `GhidraImport.SlotAddress`,** null where the import has none. It goes inside wire
  revision 2, which no release has published.
- **The slot is read from the program's references at each call.** A loader that fills a slot leaves a reference of type `DATA`
  from it to the import. So a slot is the source of such a reference that is in memory and holds no instruction; of several, the
  lowest address is given. Nothing is stored.
- **`resolved_address` and `ResolvedAddress` keep their value,** and their comments say what it is: what Ghidra records as the
  import's address in its library, which for a PE that is not bound is what the file holds in the slot.
- **Every caller of `ListImports` pays for the walk over the references to each import,** `open_program` and a batch among them.
  What it costs grows with the references to the imports, a call among them each, and not with how many imports there are: a few
  that are called from everywhere cost more than many that are called once.
- **The walk asks for the code unit at a data reference's source first,** which Ghidra has in its cache, and searches for an
  instruction that contains the address only where no unit starts there, as that search costs the most.
- **What holds it:** `PeImportsTests` (D271 in the MCP log), with an instruction's start and an address inside an instruction
  among the sources that are no slot; `GhidraSharpServiceImplTest` for the two addresses told apart on the wire, and
  `MappingContractTests` for the client. Red with the field not set in the service, not mapped in the client, and with the
  check for an instruction out, whole or for an address inside one.

## B75 — `tail_call` is true of a jump to an import, whose reference Ghidra types as a jump

**Accepted (amends B38, where `tail_call` is true only of a reference typed as a call).** Ghidra gives a jump to a function's
entry a flow override, and the override gives its reference the type of a call. It does so for a target in memory, and for the
`EXTERNAL` block an ELF loader makes. A PE's import is in neither: its address is in Ghidra's external space, no override is
set, and `JMP dword ptr [slot]` keeps a reference of type `COMPUTED_JUMP` to the import.

- **`tail_call` is true of a reference typed as a call, or of one typed as a jump whose target is an external address,** where
  the instruction's prototype flows as a jump (B38) and its override is not `CALL` (B42), as before.
- **The reference's type, `is_call` and `is_jump` stay as Ghidra recorded them:** `COMPUTED_JUMP`, false and true.
- **Rejected: a jump to any function's entry told as a tail call.** One inside a program that keeps the type of a jump is one
  Ghidra gave no override, a thunk's own among them, and whether it leaves for good is Ghidra's to say.
- **What holds it:** `PeImportsTests` (D272 in the MCP log), on a PE and on an ELF. `ReferencesImageTests` and `Sh2ImageTests`
  hold what B38 and B42 decided, unchanged.

## B76 — a seed names a stub, and one that already reads the name ends no import

**Accepted (amends D86's paragraph "A named function seed on a function analysis also found kept analysis's name" in
[`docs/mcp/decisions.md`](../mcp/decisions.md), for a function whose name Ghidra computes).** Of a stub that only jumps away
Ghidra makes a thunk, and a thunk nobody named has no name stored: it reads as its target does, with source `DEFAULT` (D261
there). A seed that names a function already standing set the name, and then its source to `USER_DEFINED`, because setting the
name a function has leaves its source alone. On a stub that reads the stated name the first of the two changes nothing, and
Ghidra refuses the second with an `IllegalArgumentException`, "Can't change between DEFAULT and non-default symbol". That write
stood outside the `try` of the first, and the exception is not one its `catch` names, so it left the import: the program was
lost after its whole analysis, and again at each open while the seed file stood. A seed that itself made the stub reached no
such write and lost its name without a word, as Ghidra looks for a thunk before it makes a function and makes the thunk
without the name it was given.

- **The source is set only where the name that stands is stored,** that is, where its source is no longer `DEFAULT` once the
  name was set. A stub that reads the stated name is an `existing` row under that name: nothing is left unnamed, so nothing is
  told, as D261 has it for a replay.
- **Both writes stand in one `try`, whose `catch` takes `IllegalArgumentException` too.** A refusal is then a row of reason
  `name_refused` with Ghidra's words, and the import goes on. Two symbols at one address bring Ghidra to a refusal, where the
  stated name is the second one's. No seed is known that brings it to the exception the `catch` takes since this.
- **A seed that makes a stub gives it the stated name** right after the stub is made, so that one line of a seed file means one
  thing whoever made the function: a stub analysis found took the name before this.
- **A name refused there hides nothing that was made.** The row is `created`, under the name the function has and with its
  `also_made`, and it has the refusal beside them: the reason `name_refused`, and in `detail` the sentence `define_function`
  answers with (D280 there). `open_program` lists it in `seeds.failed` with the failed ones. A `failed` row alone said that the
  seed made nothing, where the import had gained the stub and its target.
- **Rejected: another name first and then the stated one,** which would store the stated name on a stub that reads it. The stub
  would then keep that name when its target is renamed, and D261 found nothing there to pin.
- **What holds it:** `ImportPlanIntegrationTests`, on an SH-2 image whose stub jumps to a function a seed names. A second seed
  that gives the stub that name leaves the import standing, with an `existing` row and the source `DEFAULT`: red before this,
  the import failing in the words above. One that gives it another is a `named` row, and the name is the stub's: red with every
  function of source `DEFAULT` passed over. A seed that makes the stub gives it the stated name, red with that step out, where
  the stub reads `thunk_FUN_` and its target's address. On an ELF whose stub has two names, a seed with the second one's is
  a `created` row, counted in `seeded` with its target as the import gained them, and its refusal is told: red before this,
  with `seeded` 0. No kept test holds the wider `catch`: a recorded run with the check of the source taken out and the
  `catch` in had the import standing and one `failed` row of reason `name_refused`.

## B77 — the server names each function a definition made beside the one asked for

**Accepted (extends B59).** `DefineFunction`, each row of `DefinePointedFunctions` and each function seed of an import
answered for the function at the address asked for and no other. Where Ghidra takes code that only jumps away for a stub, it
makes a thunk of it, and with no function at what it jumps to it makes one there first, by the command it makes any function
with, which looks for a thunk again: so a chain of stubs becomes functions link by link, up to one that stands or one that is
no stub (`CreateThunkFunctionCmd.getReferencedFunction` in Ghidra 12.2's `Base`). The reply named the first of them.

- **`also_made` names the others,** nearest to the stub first: a `MadeFunction` each, with `entry`, `name` and
  `instruction_set_bit`, on `DefineFunctionReply` and on `SeedOutcome`, so that a call on one address, a table and an
  import's seeds say it alike. It is empty where the definition made one function.
- **The program's count of functions either side of the command bounds the walk** along the new thunk's chain. A link is made
  only where the one before it was, so what the command made is the chain's first links, and every link past them stood
  before the call.
- **An external function and a loader's placeholder for one are left out,** as every count of functions leaves them out (D36
  in [`docs/mcp/decisions.md`](../mcp/decisions.md)). A stub of an import can make its import an external function.
- **Each has its own instruction-set bit,** read as B59 reads the stub's, since a caller that records the entry alone makes
  code of the other set there on a program where that code does not stand yet.
- **The wire's revision stays 2,** which no release has published.
- **Rejected: a listener on the program's events around the command,** which would name a function whatever made it. It would
  also see a target made before a `not_a_function`, which no input reaches (D113 there), and it would have to flush the
  program's event queue at every row of a table.
- **What holds it:** `StubFunctionsTests`, on an SH-2 image with a stub, a stub of that stub and what they jump to: the call at
  the second names the two others in the chain's order, red with the walk stopped after one link; a stub of a function that
  stood names none, red with the bound by the count taken out; and a stub that jumps out of memory, for which Ghidra makes an
  external function, names none, red with the check for one taken out. `PointedFunctionsIntegrationTests` has a Thumb stub
  whose target comes back Thumb on a rebuilt store by the bit alone, as ARM code without it, and a stub in each set of code
  in the other, whose lines have each function's own bit: red with the stub's on its target's line. The service tests and
  `MappingContractTests` hold the mapping on both replies, red with a mapper's line out. No test holds the check for a loader's
  placeholder: on the ELF image of the tests, a stub whose import's placeholder and external function had been taken out was no
  thunk to Ghidra.

## B78 — a pass holds a client's writes in one transaction, and keeps them or rolls them back whole

**Accepted (amends B1, narrows B58).** Each write was committed as its call ended, so a client that wanted to see what a row
of edits comes to had to make them, and could not take them back. A replay of a markup journal is such a client: each of its
steps lands on what the steps before it left, and what its dry run says was worked out from the program as it stood before
the first of them.

- **`BeginPass` opens a pass, `EndPass` ends it with its writes kept or rolled back.** Every write between the two belongs to
  the pass. Rolled back, the program is as it was: its content, what it says of unsaved changes, and what the next call reads
  of its types, data, names, comments, bookmarks and functions.
- **By `GhidraProject`'s own two calls.** A writable program stands in one transaction for its whole life (B1), and Ghidra has
  no savepoint inside one: an entry nested in it and ended as aborted loses every edit no save reached. So a pass begins with
  `GhidraProject.checkPoint`, which ends that transaction as committed and opens the next, and ends with `checkPoint` again or
  with `GhidraProject.rollback`, which ends it as aborted and opens the next. An edit made before the pass and not saved is in
  the committed one and stays. This is the one exception to B1's "never ended as aborted": it ends the outermost entry, never
  a nested one. `mutate()` is as it was, inside a pass and out of one.
- **A program with no such transaction gets one of the pass's own:** one opened read-only, and one imported with no project.
- **A pass does not begin on a program that holds a transaction it cannot end.** A script can start one and never end it. Beside
  it the project's is one entry of two: a check point commits nothing, and a roll back aborts an entry of a transaction that
  goes on, so a pass said that it was rolled back and its writes stood. The engine counts the entries once a program is open,
  one for a writable program and none for another, and `BeginPass` is refused, with words, where there are more. Such a program
  cannot be saved either.
- **A pass lives as long as a stream.** `BeginPass` answers once, with the pass's id, and stays open. A stream that ends with no
  `EndPass`, the client gone or its call canceled, rolls the pass back. So no pass outlives its client, and there is no limit
  of time to choose.
- **Rejected: two plain calls.** A client that died between them would leave the pass open until a later open, import, close or
  begin found it, and until then every other caller would wait on nobody or read the played program.
- **Rejected: one call that takes the pass's steps.** The engine's lock alone would hold others off and no pass could be left
  open. But a step that is decided by what the steps before it left would have to carry its conditions in the request, and a
  client could read nothing between two steps.
- **Other callers wait while a pass is open.** Their reads would answer from a program that may be rolled back, and their edits
  would be rolled back with it while they were told that these had landed. A pass's calls carry its id in the metadata key
  `ghidrasharp-pass`. A call without it waits until the pass ends, and a begin waits until the calls ahead of it are through and
  goes before those that come after it. `Ping` never waits. A decompile sweep, which lets the engine's lock go between two
  functions (B45), takes its turn for one function at a time too.
- **A call canceled before its turn does not run.** Its caller has left, and a close run for it once the pass was kept would take
  the pass's unsaved writes with it. So the server asks whether a call is canceled once its turn has come, a begin and a sweep
  among them, and gives the turn on. A call that is inside already is not taken back, and one that waits at the engine's lock
  behind a call of no pass still runs, as in 0.7.0.
- **A pass's call that arrives after its end is refused,** and an end waits for those already on their way, so no write sent in a
  pass lands outside it. It is told that the pass has ended, whatever call it is: a save sent after a keep was told to keep the
  pass, or roll it back, first.
- **Refused inside a pass, with words:** a save, which would commit it; an open, an import and a close, which let its program go;
  a script, which ends transactions of its own; an analysis, whose manager queues work outside the program; and a second begin,
  which would wait for the first for ever. From another caller each waits its turn.
- **A pass held open is no call that waits.** The call limit ends a server that answers nothing while someone waits on it (B23).
  Once its id has come nobody waits on the stream, so a pass whose holder is thinking counts for nothing, and a caller held
  behind it counts as one behind any other call does.
- **Narrows B58,** which rejected decoding into the program inside a transaction rolled back, as a program opened read-only
  would be changed for the length of the call and its listeners would see code come and go. The turn answers the first: nobody
  else reads the program meanwhile. Of the second, analysis alone listens, by a queue of its own: the events are let out before
  the roll back, while what they name still stands, and functions made and rolled back left an analysis afterwards as it was
  without them. `GetFlowBody` stays as B58 has it: it writes nothing, and needs no turn.
- **Known limit: a started server disposed while a pass of its client is open waits its ten seconds,** and is then killed. The
  close it sends is a call of no pass, so it waits for the pass that nobody ends. Dispose the pass first.
- **What holds it:** `PassIntegrationTests`, through the client on real Ghidra. A pass with a write of each kind rolled back
  reads as the program did before it, at once, after a save and after a new open, a comment made before it and not saved
  among what is read, and Ghidra's own flag says of changes what it said; a pass kept is the program, and a save holds it;
  the same on a program opened read-only and on one imported with no project; a client that goes takes its pass with it, and
  the call behind it is answered; another caller's read waits, and its sweep between two functions, while the pass's own go
  on; and each refused call is refused, and the pass goes on. Red with the pass made an entry nested in the outer
  transaction and ended as aborted, which takes back nothing a read sees, as the outer one goes on; with a keep for the roll
  back, and a roll back for the keep; with the pass's own transaction left out; with the stream's cancel unheard; with the
  turn out of the interceptor, and out of the sweep; and with a save, and with a script, let into a pass. A script leaves a
  transaction open, and no pass begins on that program, writable or not: red with the entries not counted, where the pass's
  comment stood after it was rolled back. A save, a begin and a read through the client of a pass that has ended are each
  told that it has, red with the refused calls refused by their name first. `PassTurnTest` holds the order of the turns with
  no Ghidra, `GhidraSharpServiceImplTest` the stream, its cancel and what an end carries, `MappingContractTests` and
  `ErrorContractTests` what the client sends and throws, and `CallLimitContractTests` a pass held open past the limit and a
  stuck call inside one. `CanceledBehindAPassTest`, over the server's own transport, cancels a close, a rename, a sweep and a
  begin that wait behind a pass: none reaches the engine, red with the question out, and the next pass begins, red with the turn
  not given on. A close nobody canceled reaches it once, after the pass.

## B79 — a preview gives each item it would take, and the data that holds a type back

**Accepted (adds to B29 and to D215's refusal).** `PreviewDataType` said what a type would take in the words a reply and a
journal line hold: the first eight items by name and place, then a count. And where data cut short holds a type back, it said
which only inside the sentence that refuses it. A caller that decides by what a type takes could not see the ninth item, nor
how long an item is, nor whether a type defined since had made it longer.

- **`taken` has a row for each item, however many,** in the order they stand: its address, its type's name as the words give it,
  its length as it stands, and `made_of`.
- **`made_of` is the paths of the structs, unions, enums and typedefs the item is made of by value:** its own type, and what that
  reaches through typedefs, arrays and members. What a pointer points to is not in it, a function pointer's parameters among
  them. The engine reads it off its own types: asked of C source, a comment, a typedef with a body or a parameter answers wrong.
- **`held_short` is the data that holds a refused type back,** the same four things of it, on the one refusal D215 describes. The
  client throws it as `DataHeldShortException`, a `GhidraException` whose `Held` is that data, as it throws
  `UnknownDataTypeException` for a type nobody has (B63).
- **The words stay as they were,** since journal lines hold them and a replay compares them.
- **Each type is walked once in a call,** so a table of a thousand records costs one walk.
- **What holds it:** `StructDefinitionIntegrationTests`, on twelve items under one type and on an item of a struct that holds
  another by value: as a member, in an array, through a typedef of an array, and behind a comment; of a union, a typedef with a
  body and a struct with an enum; and of one with a pointer to it and one with a function's parameter of it, which do not hold it;
  and on data held short. Red with the rows cut at eight, with no member walked, with a pointer and a parameter followed, and with
  the refusal's data left out. `GhidraSharpServiceImplTest` and `MappingContractTests` hold the mapping.

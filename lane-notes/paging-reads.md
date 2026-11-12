# Lane notes: paging, reads and small defects

What this branch adds to the 0.8.0 entry of `CHANGELOG.md`, and the decisions it leaves for a number. Nothing here is
breaking: no call, field or type was removed or renamed.

## CHANGELOG lines for 0.8.0

### What you have to change

#### The client

- **`.anchors.tsv` names an import's row by the name `ListImportsAsync` gives it**, namespaces and all, so a C++ import's rows
  read `std::ostream::put` where they read `put`. A fragment is matched against that name too, so `ostream::put` finds the
  import, and an address two names lead to is one anchor, under the import's name.

### What is new

#### The MCP server

- `call_graph` with `direction` `path` has `functions_not_disassembled`: the start, or the functions the search reached with
  no call out of them, that have no code decoded. It is there only with `stopped_by: "not_disassembled"`.

### Fixed

- `anchors` cut a target that did not fit after the rows of the targets before it, and sent the caller to `xrefs` for the rest,
  with its calling functions unnamed. That target now starts the next reply, whole; only one that alone runs past the 1,000-row
  cap is cut.
- `anchors` did not say that a row found under the targets of two replies comes in both, so a sum over replies counts it twice.
  The description says so.
- `open_program` with a base named with its space, such as `ram:1000`, refused the store a bare `1000` had imported. Ghidra
  keeps an image base in the default space only, so the two ask for the same program. An entry point still compares with its
  space.
- `call_graph` refusing a target name several imports share listed each import twice: as itself and as the loader's placeholder.
- A `call_graph` search that met a function with no code decoded read it as a function that calls nothing, and could answer
  `not_reached`. It answers `goal_status: "unknown"` with `stopped_by: "not_disassembled"`.

The two `anchors` lines are about the paging D62 brought, which the entry's line on `matched_targets` and `next_target_offset`
calls new in 0.8.0; the sweep may fold them into that line instead.

### Lines already in the 0.8.0 entry to amend

These behaviors are new in 0.8.0, which is not published, so they are corrections to the entry's own lines and not `Fixed`.

- The `DefineFunctionAsync` line says a refusal "leaves the program as it was". It should read: a refusal comes back as a code
  and, except after `not_a_function`, leaves the program as it was; after `not_a_function` the code decoding made stays, with no
  journal line. The proto's `DefineFunction` comment, the `define_function` description and `DefineFunctionOutcome` say so.
- The line on `set_type` taking the place of an instruction gains a case: over data and an instruction it says
  `type applied (was short, and an instruction)`, as the journal line does, where it named the data alone.

## Decisions to number

Three drafts, in the form of `docs/mcp/decisions.md`. The code refers to each as "decision pending: <title>".

### Dxx — `anchors` keeps a target that does not fit for the next reply

**Accepted (amends D62, on the row cap's cut).** D62 let the row cap cut whichever target was being listed when it filled, so a
target with 600 references after one with 600 gave 400 rows, and the way on to the other 200 was `xrefs`, whose rows do not name
the calling function. Now a target that does not fit after the rows already in the reply is not started: `next_target_offset`
points at it, and the next reply begins with it whole. Only a target that alone runs past the cap is cut, and its way on is
still `xrefs`, as D62 says.

- **A reply can hold fewer than 1,000 rows** with more to come. The notice names the target held back and the `targetOffset`
  that starts with it, so a short reply does not read as the end.
- **A row can come again.** `references_listed_earlier` holds within one reply. A reference found under a target in one reply and
  under another in a later reply is in both. The description says so, so a caller summing rows over replies knows the sum counts it
  twice.
- **D62's 4,861 rows are a sum over replies**, with any row found under targets of two replies counted twice. They were not
  measured again for this.

### Dxx — a search that meets a function with no code at its entry is unknown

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

### Dxx — `not_a_function` keeps the code it decoded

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

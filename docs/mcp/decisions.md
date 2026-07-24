# MCP server — decisions

Append-only. Why the `Const24.GhidraSharp.Mcp` server is shaped the way it is. Status is
`Accepted` once code confirms it. Newer decisions supersede, never edit, older ones.

## D1 — run_script is gated off by default and invisible when off, not human-gated per call

**Accepted.** The escape hatch executes arbitrary Ghidra scripts — arbitrary code with the
user's privileges. Measured artefact→agent prompt injection succeeds against exactly the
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
JVM has died transparently reopens from the persist store (cached → seconds). The agent's labour
is not discarded behind its back.

## D6 — the markup journal lives outside the regenerable project cache

**Accepted.** The `.gpr` store is a regenerable cache keyed by content sha. The agent's
renames/comments/types — irreplaceable human-equivalent labour — must not live only there, or a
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

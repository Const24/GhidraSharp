# The MCP server — architecture

How the agent-facing server is built. Present tense; this file is edited in place and its history is
in git. *Why* any of it is shaped this way is in [`decisions.md`](decisions.md); the client and Java
server it sits on have their own pair in [`../bridge/`](../bridge/).

## What it is

A stdio MCP server. An agent gets ~30 tools over one binary at a time, keeps a `program_id` across
the whole conversation, and never sees a JVM, a project directory or a port.

    agent  ──stdio(MCP)──▶  GhidraSharp.Mcp
                              ├── Tools/         the agent-facing verbs
                              ├── SessionManager one program_id ↔ one server JVM
                              ├── PersistStore   content-addressed .gpr cache
                              └── MarkupJournal  append-only record of every edit
                                    │
                                    └── GhidraServer + GhidraClient (the bridge)

stdout carries the protocol framing, so **every** log line goes to stderr. A stray `Console.Write`
corrupts the session — that is why logging is configured before anything else in `Program.cs`.

## Sessions

Ghidra holds one program per JVM (see `../bridge/architecture.md`), so the manager's job is mapping a
durable handle onto a scarce process.

- `open_program` resolves its argument to a content sha — a path is hashed, a 64-hex string is taken
  as a sha and nothing else, because that value lands in filesystem paths and a model can be steered
  into passing a path fragment by the very binary it is reading.
- The first open of an uncached binary imports and analyses it, which takes minutes and blocks. That
  work happens **outside** the manager's gate, so it never blocks a read on another program; only the
  registration at the end retakes the gate.
- `MaxOpen` bounds resident JVMs (~1.1 GB each). Over that, the least-recently-used session is
  **suspended**, not closed: its `program_id` stays valid and the next call through it pays a few
  seconds to bring the JVM back. A `program_id` an agent wrote down hours ago still works (D14).
- A dirty session is never evicted, because its markup is not yet on disk (D5).
- Calls hold a lease on their session for the duration; a session is only safe to evict, reopen or
  dispose at zero leases, since the client call runs outside the lock (D12).

## Two stores, and only one of them is disposable

**The persist store** (`--store-dir`) is a content-addressed cache of analysed `.gpr` projects, keyed
by the binary's sha. It is regenerable by definition: delete it and the next open re-imports. Beside
each project sit two markers — `.program` for the domain-file name, `.import` for how a headerless
image was placed (language, base, entry point). `Heal` runs under the import lock before the cache is
trusted, clearing a lock whose owner is gone and discarding a half-written entry a killed import left
behind, so one crash cannot make a binary permanently unopenable.

**The markup journal** (`--journal-dir`) is append-only JSONL, one file per program sha, in its own
root — physically separate, so wiping the cache cannot lose it (D6). Every mutation appends an entry
with the tool, the address, the new value and the value it replaced. The agent can read it
(`markup_history`) and cannot write or rewrite it; reverting is a human CLI operation, so a hijacked
agent cannot erase its own tracks. A torn line is surfaced as a damaged-line entry rather than
silently dropped or made fatal — this is the store that cannot be regenerated.

Mutations journal **after** a successful write, deliberately: an entry for an edit that never happened
actively lies, while a missing entry merely omits (D22). `run_script` is the one exception and
journals before, because there the record is forensic and a failed run is exactly what must be kept.

## The tools

Composed where composition saves the agent a turn, not mapped 1:1 onto the client (D7). Every read
tool is declared `ReadOnly`; the four markup tools and `close_program` are `Destructive`; `run_script`
is additionally `OpenWorld`.

| Group | Tools |
|---|---|
| Program | `open_program`, `close_program`, `save_program`, `list_programs`, `list_languages`, `memory_map`, `server_info` |
| Navigate | `list_functions`, `list_symbols`, `imports`, `exports`, `xrefs`, `find_strings`, `read_bytes`, `read_string`, `data_at`, `data_type`, `instruction_detail` |
| Read code | `decompile`, `function`, `listing` |
| Reason over structure | `call_graph`, `anchors`, `function_fingerprint`, `survey_program` |
| Mark up | `rename`, `comment`, `bookmark`, `set_type`, `markup_history` |
| Gated | `run_script` |

Output shape is the discipline (D13). Anything a caller would otherwise have to *remember* is
expressed in the return value instead: a truncated list says so, a paginated one carries its window,
"nobody asked" is distinguishable from "genuinely none", and a mutation says what it replaced.

`run_script` is off by default and **not advertised** in `tools/list` when off — a gated capability
should be invisible, not merely refused (D1). Enabling it prints a one-time banner to stderr: a
binary's own content can steer an agent into executing code.

## Failures

The SDK reports anything that is not an `McpException` as "An error occurred invoking 'X'" with the
cause dropped, which turned "that address is not inside a function" into a dead end the agent had to
spend a turn guessing at. A call-tool filter translates every other exception into an `McpException`
so Ghidra's own diagnosis reaches the agent (D16). This is a local single-user tool; the diagnosis is
the useful part.

Where an error is worth more than a stack trace, the tool spends words: an import that fails on a
headerless binary names `list_languages` and the shape of the id it needs, rather than passing on
`LoadException: No load spec found` (D19).

## Configuration

Flags only, parsed in `McpOptions` — no config file, no environment-variable layer. `--data-dir` sets
the root and everything else defaults under it; `--store-dir`, `--journal-dir`, `--source-dir`,
`--max-open`, `--server-dir` / `--argfile` / `--ghidra`, `--dangerously-allow-scripts` override
individually.

The Java server is located by the bridge's resolution chain. `dotnet publish` of this project lays one
in `ghidrasharp-server/` beside the dll, and the argfile written there names only those copies and the
Ghidra install, so a published copy shares nothing with the source tree it came from (D29). The chain finds
that folder with no flag, but it reads `GHIDRASHARP_SERVER_DIR` first, so a host that must run the copy's own
server names it with `--server-dir` (D30).

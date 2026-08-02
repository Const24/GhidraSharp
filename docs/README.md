# Documentation

Two subjects, three kinds of page each.

**[`bridge/`](bridge/)** — the C# client, the wire contract, the Java server.

- [`using.md`](bridge/using.md) — running a server yourself, and working a corpus with a pool
- [`architecture.md`](bridge/architecture.md) — how the three layers fit together
- [`decisions.md`](bridge/decisions.md) — why, append-only

**[`mcp/`](mcp/)** — the MCP server an LLM agent drives.

- [`using.md`](mcp/using.md) — install, configure, headerless binaries, the tools
- [`architecture.md`](mcp/architecture.md) — sessions, the two stores, failure handling
- [`decisions.md`](mcp/decisions.md) — why, append-only

## Which file a thing belongs in

`using.md` answers *how do I*. `architecture.md` answers *how is it built* — present tense, edited in
place, its history in git. `decisions.md` answers *why is it like that* — append-only, a decision
superseded by a later one rather than edited, `Proposed` until code confirms it.

Three pages sit outside this folder because that is where people look for them. The
[README](../README.md) is what the project is, how to start, and **the one list of what is bridged** —
a second copy here would drift from it. The [changelog](../CHANGELOG.md) is what changed per release;
it states and links, and never argues, because the argument is here.

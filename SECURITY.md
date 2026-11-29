# Security

## What this tool is, before anything else

`GhidraSharpServer` is **unauthenticated** and exposes `RunScript` — arbitrary GhidraScript, which is
arbitrary code with the privileges of whoever started it — plus file and memory access. It binds to
**loopback only**, and that is load-bearing rather than a default to relax. It is a local tool driven
by a client on the same host. Do not expose its port, do not put it behind a reverse proxy, and do not
run it on a machine where the loopback interface is shared with anyone you would not hand a shell.

## The MCP server and untrusted binaries

`Const24.GhidraSharp.Mcp` drives this from an LLM agent. A binary under analysis is **input the agent
reads**, and its own content — a decompiled string, a symbol name, a comment — can be written to steer
the agent. Where that ends is `run_script`.

So `run_script` is off by default and is not advertised in `tools/list` when off: a gated capability
should be invisible, not merely refused. Turning it on with `--dangerously-allow-scripts` is a
decision about the binaries you are analyzing, not about convenience. Every invocation on a writable
program is journaled with its source and how it ended. One on a program opened read-only or on a
snapshot is not, as nothing it changes there can reach the project the journal is of: the call itself
is the record, in the host's transcript.

## The one parser of its own

Ghidra's loaders and decoders parse a binary; this project parses one structure in it itself.
`ListResources` (the MCP `resources` tool) finds a PE image's resource directory from its headers and reads the directory, its
string tables and its version resources out of the image's bytes itself, not through Ghidra's PE types.
One call may spend 32 MiB, counting the bytes it reads from the image and the characters it replies with
together; past that it fails with an error that says so. A malformed or hostile image that crashes that
reader, hangs it, or takes a call past that budget without the error is a vulnerability in this project.
Report it privately, as below.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: "Report a vulnerability" on the repository's Security tab,
or [the new-advisory form](https://github.com/Const24/GhidraSharp/security/advisories/new) directly. That
channel is private until an advisory is published; please use it rather than a public issue for anything
exploitable.

Include what you ran, what you expected, and what happened; do not hold a report back for lack of a
reproduction. A report about an engine call (the PE resource reader above, an import, `run_script`) is
reproduced by the call and the image it ran on, or a way to make that image, against a server with Ghidra.
For one about the transport or the wire, a reproduction against the stub engine is the most useful form:
the stub answers `Ping`, acknowledges `CloseProgram`, having nothing to close, and reports every other call
as not implemented. It needs no Ghidra install, but the launchers refuse to start without
`GHIDRA_INSTALL_DIR`, so start it with `java` (21 or later) from the server's folder, the one holding the
launchers and `lib/`:

```sh
GHIDRASHARP_ENGINE=stub java -cp "lib/*" io.github.const24.ghidrasharp.server.GhidraSharpServer
```

On Windows, set the variable first, `$env:GHIDRASHARP_ENGINE = "stub"` in PowerShell or
`set GHIDRASHARP_ENGINE=stub` in cmd.exe, and run the rest of the line. It prints
`[GhidraSharpServer] listening on 127.0.0.1:50080 (engine=stub)`, and
`GhidraClient.Connect("http://127.0.0.1:50080")` reaches it; if that port is taken, set `GHIDRASHARP_PORT`
to another one the same way.

There is no bounty and no guaranteed response window — this is a small project maintained by one
person. Reports are read.

## Supported versions

The newest release. The client and the server share one wire contract and are published together. A
client refuses a server that speaks an older wire than its own before any call but a ping; a server
newer than its client is taken, and no mix of versions is supported.

## What is not a vulnerability here

- **Reaching the server from another host.** It binds to loopback; exposing it is a deployment choice
  the documentation warns against in three places.
- **`run_script` executing code.** That is the feature. The security property is the gate around it,
  not the absence of the capability.
- **Ghidra's own behavior** on a malformed or hostile input. Report those to
  [Ghidra](https://github.com/NationalSecurityAgency/ghidra/security); this project passes the bytes
  through to Ghidra's loaders and decoders. Its one parser of its own, the PE resource reader, is
  [above](#the-one-parser-of-its-own), with where to report it.

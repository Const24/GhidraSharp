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

## Reporting a vulnerability

Open a [security advisory](https://github.com/Const24/GhidraSharp/security/advisories/new) on the
repository. That channel is private until an advisory is published; please use it rather than a public
issue for anything exploitable.

Include what you ran, what you expected, and what happened. A reproduction against the stub engine
(`GHIDRASHARP_ENGINE=stub`, no Ghidra install needed) is the most useful form, but do not hold a
report back for lack of one.

There is no bounty and no guaranteed response window — this is a small project maintained by one
person. Reports are read.

## Supported versions

The newest release. The client and the server share one wire contract and are published together;
running mismatched versions is unsupported and fails loudly by design.

## What is not a vulnerability here

- **Reaching the server from another host.** It binds to loopback; exposing it is a deployment choice
  the documentation warns against in three places.
- **`run_script` executing code.** That is the feature. The security property is the gate around it,
  not the absence of the capability.
- **Ghidra's own behavior** on a malformed or hostile input. Report those to
  [Ghidra](https://github.com/NationalSecurityAgency/ghidra/security); this project passes the bytes
  through and adds no parser of its own.

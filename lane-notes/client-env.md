# Lane notes: client environment and the JVM

Lines for the 0.8.0 section of `CHANGELOG.md`, and decision drafts without numbers, for whoever merges the lanes.

## CHANGELOG lines

### What is new

- **`GhidraServer.LocateJava` says which java a start runs**, why that one (`JavaSource`: `JavaExe`, `JAVA_HOME`, the
  first on `PATH`, or none), and its version and architecture, read from the runtime's `release` file and the
  executable's header without running it. The launch runs what it finds.
- **`--java <file>`** names the java each program's JVM runs, for a client that hands the MCP server no `JAVA_HOME`.
- **`server_info`'s `jdk` check reads the java a start would run, wherever it was found**, and names it with what chose
  it, its version and its architecture. A 32-bit java fails it; one whose files say no version stays `unknown`.
- **`docs/mcp/using.md` says what to give a client that passes on only part of the environment**: `JAVA_HOME` and
  `GHIDRA_INSTALL_DIR` in the entry's `env`, or `--java` and `--ghidra`, and a timeout for a call in minutes.

### Fixed

- A start that failed for want of a usable java said only `exited with code 1 before listening` and the JVM's last
  lines, and `server_info` called a java found on `PATH` `unknown` and advised setting `JAVA_HOME`, which the machine
  had and the client had not passed on. A start that exits before listening, runs out of time, or cannot start the java
  now names the java it ran and what chose it, and the MCP server adds which of `JAVA_HOME` and `GHIDRA_INSTALL_DIR`
  neither a flag nor its environment gives.

## Decision drafts

### server_info reads the java a start would run, wherever it was found

**Proposed (amends D54, whose "nothing runs a process" stands).** D54 read the JDK only through `JAVA_HOME`, so a java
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

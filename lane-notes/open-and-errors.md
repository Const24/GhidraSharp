# Lane notes: open-and-errors

Lines for CHANGELOG.md, section 0.8.0, and decision drafts for docs/mcp/decisions.md. Neither file is touched by this lane;
whoever merges it moves these lines in and numbers the decisions.

## CHANGELOG 0.8.0

### What you have to change

#### The MCP server

- **`open_program` of a program a script is running on leaves `functions` and `external_functions` out.** It used to wait for
  the script to end before answering, since counting needs the engine the script holds. It answers at once now, with
  `not_counted` saying why; a reader taking `functions` as always there reads it as optional. The next open after the script
  ends counts again. (decision pending: an open under a running script leaves the counts out)

### What is new

#### The client and the server

- **`GhidraServer.ProcessId`** is the server JVM's process id: the process that holds the lock on whatever project it has open.

#### The MCP server

- **An open refused because another process holds the project says who holds it.** Each open writes `.holder` beside the
  project, naming the GhidraSharp server and the JVM that opened it, with their start times. A refusal names that server and JVM,
  how long ago it opened the project, read-only or writable, whether both still run, and what Ghidra's lock file says; a JVM
  whose server has exited is named as the process to end. (decision pending: an open refused for a held project names its holder)
- **`open_program` takes `snapshot`,** which opens a read-only copy of a project another process holds: what that process last
  saved, without waiting for it. The reply's `snapshot` says when the copy was taken and of which project, `list_programs`
  marks it, `close_program` deletes it, and `run_script` on it writes no journal line. An open without `snapshot` is refused
  while the copy is open. A program this server had suspended, or whose JVM died, is opened again if it can be, and if another
  process took the project meanwhile the copy takes its place under the same `program_id`, with `jvm_death` saying what a
  dead JVM took with it. (decision pending: a held project is read through a copy, not through Ghidra's lock-free view of it)

### Fixed

- Any other `Error` a script throws, a `StackOverflowError` among them, reached the client as a bare `UNKNOWN` with
  "Application error processing RPC". It is that script's failure, with the error's name in its text, and the engine answers
  the next call. An `OutOfMemoryError` still ends the JVM.
- `open_program` on a folder, and on a path where no file is, both said "neither an existing file nor a 64-character sha256".
  A folder is called a folder, and a missing file names the full path that was looked for.
- A second caller joining an import already running for the same binary with another placement (`languageId`,
  `baseAddress`, `entryPoint`, `memoryPlan`, `analyzerOptions` or `seedFile`) was handed the first caller's program with no
  word of it. It is refused, as a cached open naming another placement is.
- `open_program` of a program already open waited behind any script running on it, for as long as the script ran. It answers
  without the counts (see What you have to change).
- An open that reached for the import lock as another opener let go of it could fail with `UnauthorizedAccessException` on
  Windows, where a lock file being deleted refuses every open as access denied until its last handle closes. It waits that out,
  five seconds at most for each release it races, however long it waited behind holders in between, after which a store
  this process cannot write still fails the open.

## Decision drafts

### An open refused for a held project names its holder

**Proposed.** Ghidra's refusal was "LockException: Unable to lock project!", and its lock file names a user, a host and a time,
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

### A held project is read through a copy, not through Ghidra's lock-free view of it

**Proposed.** A project another process holds could be read only once that process let go.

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

### An open under a running script leaves the counts out

**Proposed (adds to D33).** `open_program` asks the program for its counts, since a script may have defined functions since
the import (D33). A script holds the engine until it ends, so that open waited for the script.

- **Left out, with `not_counted` saying why,** rather than the last count known: a count from before the script would read as
  today's, which is what D33 stopped.
- **Not a wait with a timeout:** whatever the bound, the answer is the same as without one, later.

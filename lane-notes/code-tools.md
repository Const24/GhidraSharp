# Lane notes: code tools

Lines for the 0.8.0 section of `CHANGELOG.md`, and decision drafts without numbers, for whoever merges the lanes.

## CHANGELOG lines

### What is new

- `function` with `detail` `summary` gives `size`, how many addresses the body holds, as `list_functions` does.
- `DescribeAddress` says what the listing holds at the address: `CodeUnit` is `instruction`, `data` or `undefined`, and
  `CodeUnitStart` says where that unit starts when the address is inside it. Both are null from an older server.
- `ReadListingAsync` reads what `GetInstructionsAsync` does and adds `SkippedBytes`: in a read in address order, how
  many bytes lie between the address and the first instruction. Null from an older server and in a read of a function.
- `listing` from an address no instruction starts at gives `first_row_at` and `skipped_bytes`, and its notice says what
  is at the address: undefined bytes nothing disassembled, defined data, the inside of an instruction, or no memory.

### Fixed

- `function`, `decompile`, `function_fingerprint` and `call_graph` at an address no function holds said only
  `GetFunction failed: no function found`. They now refuse with what is there: an instruction no function covers, or the
  one the address is inside, defined data, undefined bytes, or no memory, and point at `define_function` where code is.
- `listing` from an address no instruction starts at listed from the next one without a word, so rows hundreds of bytes
  on, past undefined bytes nothing disassembled, read as code at the address asked for.

## Decision drafts

### An address no function holds is refused with what is there

**Proposed (extends D60).** `function` at an address in code no function covers answered `GetFunction failed: no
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

### A listing that starts past its address says how far

**Proposed.** `listing` outside any function reads in address order from the next instruction at or after the address,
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

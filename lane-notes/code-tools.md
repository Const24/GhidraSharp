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
- `ReadDataAsAsync` and `data_at` `asType` read the bytes at an address as a type, value and pointer target included,
  with nothing written. `DataAtRequest.data_type` carries the type; the item's `Defined` is false, and `data_at`'s
  notice says what the program holds on every byte the type covers: a data item that starts below the address or
  further in, or code. A type whose bytes run past memory or into uninitialized memory is refused. A server older than
  the field answers with the program's item, and `ReadDataAsAsync` refuses that answer rather than pass it off as the
  reading.
- `GhidraInstruction.StackVariables` and `listing`'s `stack_variables` name the stack variables a row's operands refer
  to, as `function` names its locals and parameters, where the text gives `[EBP + -0x4]` and the frame `Stack[-0x8]:4`.
  Empty, and left out of a `listing` row, where a row refers to none; empty from an older server.
- `function` takes `detail` `calls`: what the code calls, the data it refers to, with names, types and values, so a
  string reads as its text, and the constants in its operands, without decompiling. The first 100 places are named.
- `GhidraInstruction.Constants` gives the constants in a row's operands as its text prints them: a scalar with no
  register beside it and no reference made from its operand. Empty from an older server.

### What you have to change

- Nothing, if you read `DataItem.Defined` as its documentation says. Code that took `Defined` true with `DataType`
  `undefined` to mean undefined bytes gets `Defined` false there now; a check on the type name still works.

### Fixed

- `function`, `decompile`, `function_fingerprint` and `call_graph` at an address no function holds said only
  `GetFunction failed: no function found`. They now refuse with what is there: an instruction no function covers, or the
  one the address is inside, defined data, undefined bytes, or no memory, and point at `define_function` where code is.
- `listing` from an address no instruction starts at listed from the next one without a word, so rows hundreds of bytes
  on, past undefined bytes nothing disassembled, read as code at the address asked for.
- `GetDataAt` and `data_at` on undefined bytes said `Defined` true for the one-byte item of type `undefined` Ghidra
  answers with, which reads as data someone defined. `Defined` is now false there, and `data_at` points at `asType`.
- `data_at` at an address no item starts at said only that no data item starts there, even where `function` had sent
  the caller to it. It now says what is there: the inside of a data item, with where it starts, or an instruction.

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

### data_at reads bytes as a type without defining it

**Proposed.** `data_at` on undefined bytes gave one byte of type `undefined`, so the value of a dword there took
`read_bytes` and arithmetic by hand, or `set_type`, which writes to the program and is markup the caller did not mean.
Decisions inside it:

- **A field on `GetDataAt`, not a new RPC.** The reply is the same item; only where its type comes from differs. A new
  RPC would repeat `DataReply` for one string.
- **The engine reads through a buffer over memory**, sized and refused as `ApplyDataType` sizes and refuses (unknown
  type, no length of its own, past the memory there), so a reading and a later `set_type` agree on length. Bytes that
  are not all initialized are refused too: Ghidra's value for them is `??`, which reads as bytes that are there.
- **`defined` is false for a reading**, whatever the program holds there, because the item is not in the program. The
  host says what the program holds on the bytes in the notice, so a dword read over a float does not pass for the
  program's dword. It asks `PreviewDataType`, which walks every byte the type would cover from the unit straddling its
  start, and not a second `GetDataAt`, which answers only for an item that starts at the address: a read inside an
  item, one that runs into an item from below, and one over code all came back as "no data item" that way.
- **A client call of its own, `ReadDataAsAsync`**, which refuses an answer from a server older than the field: that
  server ignores the type and answers with the program's item, and every such answer is either defined or has no type,
  which a reading never is.
- **`GetDataAt` on undefined bytes says `defined` false**, as its contract always said. The engine passed `true` for
  every item the listing returned, and the listing returns an item of type `undefined` for bytes nothing defines.
  `MarkupReplay` already treated an `undefined` type as nothing there, so it reads the same.

### A listing row names the stack variables it refers to

**Proposed.** `function` gives a local as `local_8` in `Stack[-0x8]:4`, and `listing` gives the instruction that reads
it as `MOV EAX,dword ptr [EBP + -0x4]`. The two offsets count from different places, the frame pointer and the stack
pointer at entry, so tying a row to a local took the frame setup worked out by hand. Decisions inside it:

- **A field of names, not the text redrawn.** Ghidra's own listing draws `[EBP + local_8]`, but the text is what
  `function_fingerprint` hashes and compares across programs, whose variables are named apart, so names in it would
  make the same code hash unequal.
- **Names from the stack references analysis recorded**, looked up in the frame of the function holding the row, so
  the name is the one `function` gives, parameters included. Where analysis recorded none, the field is empty: it says
  what analysis tied, and not that the row does not touch the stack.
- **Left out of a `listing` row that refers to none**, as most rows do, so a long page does not carry an empty field on
  every row. The row is a record for that, `ListingRow`, and the rest of its fields are as they were.
- **Not the frame offset on each local** instead. The offset is in the storage text already, and turning it into the
  register-relative offset the text shows needs the frame setup, which analysis knows only through these references.

### function detail calls lists what a function calls, reads and compares against

**Proposed.** Finding what a function does took `decompile`, whose text is long and costs the decompiler, or `xrefs`
`function`, whose rows give addresses alone: no name for a call target, no text for a string, and no constants at all.
`function` with `detail` `calls` gives the three without the decompile. Decisions inside it:

- **Composed in the host from calls that exist**, `GetFunctionReferences`, `GetSymbolsAt` and `GetDataAt`, and not a
  new RPC: each answers one of the questions already, and a new RPC would repeat their replies.
- **Grouped by place**, with every `from` that refers to it, in the order the body first refers to it, so a callee
  called ten times is one row.
- **A stack reference is left out of `data`**: it is a local, which `function` `full` and `listing`'s
  `stack_variables` name already, and its place is a frame offset, not an address another tool reads.
- **The first 100 places are named**, two calls each, and the rest are listed unnamed with a notice, so a function
  that calls hundreds of places neither pays for all of them nor loses names without a word.
- **Constants come from the engine, on each instruction**, `Instruction.constants`, because only it knows what an
  operand's pieces are: a scalar with a register beside it is a displacement, `[EBP + -0x4]` or `@(0x10,pc)`, and one
  whose operand analysis made a reference from is an address, already in `calls` or `data`. Every other scalar counts,
  a stack adjustment such as `ADD ESP,0x8` included: telling an adjustment from a value takes the frame, and a reader
  sees what it is from the row. The text is as the listing prints it, so a constant can be searched for there.
- **An imported function is refused**, as `decompile` refuses it: its entry is not in memory, so there is no body to
  walk, and the engine's own failure there does not say why.

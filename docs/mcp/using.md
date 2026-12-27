# Driving Ghidra from an agent

`Const24.GhidraSharp.Mcp` is a stdio MCP server. An agent gets the reverse-engineering surface as
tools it calls directly: open a program, find a string, walk its xrefs to the containing function,
decompile, chase the call chain, read the referenced bytes, and write findings back as renames and
comments.

Several programs stay open at once for cross-binary work, and analyzed programs are cached by content
hash, so only the first open of a binary pays for analysis.

## Install and configure

```sh
dotnet tool install -g Const24.GhidraSharp.Mcp   # needs .NET 10
```

```jsonc
{
  "mcpServers": {
    "ghidra": {
      "command": "ghidrasharp-mcp",
      "args": ["--ghidra", "C:\\path\\to\\ghidra_12.2_PUBLIC"]
    }
  }
}
```

The tool carries its own Java server, in `ghidrasharp-server/` beside its dll, and a start finds it there with
no flag: `dotnet tool install`, `update` and `execute` each bring both halves, of one version. An entry kept
from 0.7.x names a server of that version, which this one refuses at its start: take `--server-dir` and
`--argfile` out of its `args`, and `GHIDRASHARP_SERVER_DIR` out of its environment. The host also needs a
Ghidra install (`--ghidra`, or `GHIDRA_INSTALL_DIR`)
and the 64-bit JDK your Ghidra requires (25 for 12.2 and later, 21 or later for 12.1.x), found through
`JAVA_HOME`, else as the first java on `PATH`. An MCP client may hand the server neither variable: see
[a client that passes on only part of your environment](#a-client-that-passes-on-only-part-of-your-environment).

A host entry can also run the tool with no install, through `dotnet tool execute Const24.GhidraSharp.Mcp@<version>` or
`dnx`: the SDK unpacks the package into the NuGet packages folder at a version's first start. First starts of one
version at the same time race in that unpacking, and the ones that lose exit at once, with "being used by another
process" or "Settings file 'DotnetToolSettings.xml' was not found in the package": of 4 started together on a fresh
folder, 2 died in one run and 3 in the next, and none did on a folder unpacked beforehand. So where a host starts
several sessions together, unpack a new version once first, as `dotnet tool execute Const24.GhidraSharp.Mcp@<version>
-- --help` does, and start the sessions after it. A start that lost the race left the folder whole, and comes up when
it is started again.

| flag                          |                                                                                                      |
| ----------------------------- | ---------------------------------------------------------------------------------------------------- |
| `--server-dir`                | another server than the one beside the dll: a `ghidrasharp-server/` folder, which then wins over it  |
| `--argfile`                   | in place of `--server-dir`, for a source build or a copy you published                               |
| `--ghidra`                    | the Ghidra install, if `GHIDRA_INSTALL_DIR` is not set                                               |
| `--java`                      | the java executable each program's JVM runs, in place of `JAVA_HOME`'s or the first on `PATH`        |
| `--launch-dir`                | where each JVM gets a folder to run in, in place of `ghidrasharp-launch` in local application data   |
| `--data-dir`                  | root for everything below; each can be set individually                                              |
| `--store-dir`                 | the cache of analyzed projects                                                                       |
| `--journal-dir`               | the markup journal. **Not** regenerable — keep it                                                    |
| `--export-dir`                | where `decompile_all`, `function_fingerprints` and `read_bytes` `toFile` write, a folder per program |
| `--source-dir`                | a content-addressed tree of source binaries, so `open_program(sha)` can find one                     |
| `--max-open`                  | how many programs hold a JVM at once (default 4)                                                     |
| `--call-limit-seconds`        | how long a program's JVM may answer nothing to a call before it is killed, default 1800, 0 for never |
| `--jvm-max-heap-mb`           | the ceiling of each program's JVM heap, default 8192                                                 |
| `--startup-timeout-seconds`   | how long a JVM may take to listen and load Ghidra, default 120                                       |
| `--dangerously-allow-scripts` | see below                                                                                            |

- `--store-dir`: the next open re-imports what is gone from it, but what was saved in a project is only there.
- `--journal-dir`: one `<sha>.jsonl` per program, `<sha>-<tag>.jsonl` for an import after the first, and script sources under `scripts/`.
- `--export-dir`: `exports` under `--data-dir`, which is `ghidrasharp-mcp` in the user's local application data. On Windows
  that is the folder the system keeps for the user, so a host that replaces `LOCALAPPDATA` in the server's environment does
  not move it, and the exports land in the user's own `AppData\Local`; a host that replaces `USERPROFILE` moves it to
  `AppData\Local` under that folder. Name `--data-dir` or `--export-dir` to put them where the host wants them.
- `--source-dir`: needed only for a sha whose binary the store does not keep: one it never imported, or one imported before
  it kept binaries and not opened by path since. The store keeps the binary of every import it makes, under `binaries/`, so
  another placement of a sha it holds opens by the sha alone ([D168](decisions.md)).
- `--call-limit-seconds`: the time runs while a call waits on the JVM. A kill costs what is unsaved. A script being waited
  on is not counted, wherever it stands in line ([B27](../bridge/decisions.md)).
- `--jvm-max-heap-mb`: on a small machine lower it toward RAM / `--max-open`, leaving room for each JVM's native
  decompiler.

At start the server prints to stderr which Ghidra server it will run, what made that one win, what it passed
over, and any check that fails. `server_info` says the same and more, with no JVM: each check is `ok`, `failed`
or `unknown`, and `unknown` means it could not be read, not that anything is wrong. It also names the tool's
`version` and its `source_revision`, the commit it was built from, which tells two builds of one version
apart; a build made outside a git checkout has none, and a tree with changes not committed reports the commit
it started from. `list_store` lists every
placement of every binary in the cache, open or not: what each was imported as, and when and by which client.
Its `as_imported` says whether `open_program` with `asImported` has the program as its import left it, and its
`binary_kept` whether the store holds the binary, which a new placement of that sha is imported from.

`--max-open` is a memory knob, not a limit on how many programs you can work with, except that
`transfer_markup` holds two programs resident for its whole pass and needs 2 or more. Past it the
least-recently-used program is suspended: its JVM goes, its `program_id` stays valid, and the next
call through that id brings it back from the cache in seconds. Raise it if you interleave many
binaries and have the RAM — each JVM is around 1 GB.

## A client that passes on only part of your environment

An MCP client may start a stdio server with a short list of variables rather than your whole environment. A
client built on the reference TypeScript SDK does: on Windows `PATH`, `TEMP`, `APPDATA`, `USERPROFILE` and
fourteen more of the system's own, elsewhere `HOME`, `LOGNAME`, `PATH`, `SHELL`, `TERM` and `USER`, and on top of
them what the server's entry names in `env`. `JAVA_HOME` and `GHIDRA_INSTALL_DIR` are on neither list.

Without `JAVA_HOME` the server runs the first java on `PATH`, which can be a runtime another program put there:
a 32-bit Java 8 refuses the 8192 MB heap ceiling and exits before the server listens. Without
`GHIDRA_INSTALL_DIR` or `--ghidra`, Ghidra does not load. Give the server both in its entry, as variables:

```jsonc
{
  "mcpServers": {
    "ghidra": {
      "command": "ghidrasharp-mcp",
      "env": {
        "JAVA_HOME": "C:\\path\\to\\jdk-25",
        "GHIDRA_INSTALL_DIR": "C:\\path\\to\\ghidra_12.2_PUBLIC"
      }
    }
  }
}
```

or as flags, `"--java", "C:\\path\\to\\jdk-25\\bin\\java.exe", "--ghidra", "C:\\path\\to\\ghidra_12.2_PUBLIC"` in
`args`. `server_info` names the java a start would run, what chose it, and its version and architecture, read
from its files without running it, and fails a 32-bit one. A start that fails says which java it ran and which of
the two variables neither a flag nor the server's environment gives. A server older than this tool is refused at
its start, and the refusal names the server's folder or argfile and what chose it; `server_info`'s `server_wire`
check says the same with no start, from the `wire-revision` file in the server's jar or class folders. In an
installed tool the server beside the dll is never that one: an older server is one a flag or
`GHIDRASHARP_SERVER_DIR` names. A start that finds no server at all names the folder beside the dll it looked in:
an update or an uninstall of the tool, or a cleaned packages folder, can take that folder from under a server that is
running, and the cure is the tool's, to install the version again or restart the server so that the host starts the
one installed now (D185).

On Windows java reads its command line through the machine's ANSI code page. The jars of the server and of Ghidra
are not on that line, so a tool installed under a user profile whose name that code page cannot write starts, and
so does one pointed at a Ghidra install under a path of up to 204 characters. Past that Windows cannot run
Ghidra's decompiler, and the `decompiler` and `launch` checks of `server_info` fail with the length. What is on
the line is java's own path, which java finds its runtime through: a JDK under a folder that code page cannot
write does not start, the `command_line` check fails with its path, and the remedy is a JDK under a folder named
in plain ASCII, with `--java` or `JAVA_HOME` pointed at it. A start refuses the same before it runs java
([B53, B55](../bridge/decisions.md)).

Two names no start takes, on any system: a server or a Ghidra under a folder whose name holds the character that
parts a classpath, `;` on Windows and `:` elsewhere, and a Ghidra under a path that holds `!`. The `launch` check
fails with the path, and so does an open.

A start keeps the small jar that carries the classpath in a folder of its own, `ghidrasharp-launch` under the user's
local application data, and runs each JVM in a folder of its own there, `jvm-` and 16 hex digits, with, on Windows,
its temp folder, `tmp`, in it. A start takes a launch folder in which a new folder can be made, on Windows one whose
path has at most 234 characters, past which java would not read the path of `tmp` whole. It refuses any other, and
the `launch` check of `server_info` fails, each saying why. `--launch-dir` names another, for a user whose own
cannot be written or lies too deep. On other systems a JVM's temp folder is the system's, which every JVM shares.
When the JVM is stopped `tmp` goes, and the JVM's folder too unless the JVM wrote something else there: a crash's
`hs_err_pid` log and any dump it wrote, or a file a script wrote by a relative path. A script resolves a relative
path where its JVM runs, to read or to write, one among the `args` of `run_script` included: hand a script full
paths. A start removes the folders and jars there no start used for a week.

**Give a call minutes, not seconds.** The first `open_program` of a binary imports and analyzes it, which takes
minutes on a large one, and bringing back a suspended program starts a JVM. A client's own timeout for a call is
often a minute or less: raise it for this server, in whatever setting and unit the client has for it. A call
that came with a progress token gets a report every ten seconds ([D83](decisions.md)), and whether that restarts
the client's count is up to the client. A timeout on the client's side does not say whether the open stopped,
and calling `open_program` again is safe: it joins an open still running, or starts it again.

## Running a copy you built

From a checkout, `dotnet publish src/GhidraSharp.Mcp -c Release -o <folder>` gives a folder that runs on
its own: the Java server sits in `ghidrasharp-server/` beside the dll.

```jsonc
{
  "mcpServers": {
    "ghidra": {
      "command": "dotnet",
      "args": [
        "<folder>/Const24.GhidraSharp.Mcp.dll",
        "--server-dir", "<folder>/ghidrasharp-server",
        "--ghidra", "<ghidra install>"
      ]
    }
  }
}
```

The publish builds the Java server, so it needs `GHIDRA_INSTALL_DIR` and `JAVA_HOME`. Nothing in the
checkout is used after that, so rebuilding it does not change the server under a running session.

Leave `--server-dir` out and the server beside the dll is still found, unless the host's environment sets
`GHIDRASHARP_SERVER_DIR`. That variable wins over the folder beside the dll, so the copy runs the server it
names, and the line at start says which won and what it passed over.

Publish each build to a new folder: a session running from the old one holds its jars open, and the
publish replaces `ghidrasharp-server/` whole. `--argfile <folder>/ghidrasharp-server/ghidrasharp-java.args`
in place of `--server-dir` works too, and is the least forgiving launch, because the argfile is frozen at
publish time:

- **Its paths are absolute**, so a moved folder fails with `Could not find or load main class`.
- **Its Ghidra jars are the ones `GHIDRA_INSTALL_DIR` named then**, so a new Ghidra needs a new publish.

`--server-dir` builds the classpath at launch, which frees it from the Ghidra jars. A moved folder needs the
flag moved with it, as the dll's path does. Either way the classpath reaches java in a jar's manifest and not
on its command line, and the tool reads the argfile itself, as UTF-8, so a copy published into a folder named in
any script starts ([B55](../bridge/decisions.md)).

## Opening a binary with no header

A raw image, a decrypted payload, a memory dump: Ghidra has no container to read the processor from, so
you describe the image.

```text
open_program(program: "<path>", languageId: "SuperH:BE:32:SH-2", baseAddress: "0xABCD0000")
```

`list_languages` gives the exact spelling of an id — they are precise (`SuperH:BE:32:SH-2`, not
`sh2`). The base matters as much as the processor: at the loader's default of 0 the image's own
pointers and jump tables resolve to nothing and analysis finds almost no code. Disassembly starts at
the base unless `entryPoint` says otherwise, and a raw block is marked executable. Blocks, labels and entry points the processor's
definition places, such as a microcontroller's peripheral registers or ARM's vectors, stay at the processor's addresses whatever
the base; a block the image lies over is not made, and `import.warnings` says so. A vector table the image holds is read where
`seedFile` names it, a `code` row for each slot of a table of branches such as classic ARM's and a `pointers` row for a table
of addresses, or `define_pointed_functions` reads a table of addresses after the import.

The language variant matters too. Under a language that lacks an instruction the image uses, decoding stops at the first one, and the
code behind it is never reached. `list_languages` with a `filter` says, for each language it matches, what each other language
of its processor decodes that it does not: `not_decoded` gives how many of 65,536 encodings tried, and the mnemonics they decode
to that it has none of. `SuperH:BE:32:SH-2` lacks the FPU instructions `SuperH:BE:32:SH-2A` has, so `fmov.s` and `fadd` lead its
row. The first call with a filter decodes those encodings under every language involved, about half a second for each SuperH
language and seconds for ARM's.

Four more things only you can know, all part of the import's identity, so one that differs opens another import:

- **`memoryPlan`** lays the image out in ranges, each `{name, start, size, permissions, fileOffset, volatile}`. A raw import's one block
  is otherwise
  writable, and the decompiler will not read a literal pool or a jump table in bytes that could change. Mark code `rx` and it will.
  Read-only is your
  claim: bytes that differ between builds of the same code, marked read-only, become constants in the decompiled text. Leave those `rw`.
  A range with no `fileOffset` is a window with no bytes, and that is how peripheral registers, and RAM the file does not hold, get a
  block: `memory_map` then names the range, and a word of the image that holds an address in it is read as a pointer, with a reference
  from it. With no block there, only an instruction whose operand names the address refers to it, and a table of such addresses stays
  plain bytes.
  - **Peripheral registers take `volatile: true`,** on a window over them (`{name: "io", start: "0xffffe000", size: "0x200",
    permissions: "rw", volatile: true}`). A register changes without the program writing it, and the decompiler assumes memory does
    not: two reads of one address become one value, so a loop that waits for a register to change comes out as
    `do { } while( true )` under "Do nothing block with infinite loop", with the code after it removed as unreachable. Marked
    volatile, no value is assumed there, so that loop keeps its body and the code after it. The C can still leave out a read
    whose value the code does not use, with no warning, and can print a mask the code loads from memory as its lowest bit, `x & 1`
    or `0`: take the sequence of accesses from `listing`, and the mask from the address `listing` shows it loaded from, with
    `read_bytes` (D263, D278).
  - **Marking code `rx` is what exposes a second loss, and `volatile` cures that one too.** Once the pool that holds a register's
    address is a constant, a write to that register from a function that never returns is dropped, since nothing reads it back: a
    routine that feeds a register forever decompiles to an empty loop. With the register's range volatile the write is kept.
  - `memory_map` says `volatile` on each block.
  - **Read `memory_map` after the import.** It gives each block the plan made with its size, its permissions and whether
    it holds bytes of the file (`file_backed`), so a range stated at the wrong size shows there before anything is built
    on it, and `verify_image` says whether every byte of the file reads back where the import put it. On a raw image no
    byte of the file is left outside a block: a range over the image cuts the loader's block, and the bytes around it keep
    blocks of their own. A plan found wrong is a new import, below (D238).
- **`analyzerOptions`** turns analyzers on and off by name. An unknown name is refused, and the reply's `import.analyzers` says what each
  came to.
- **`seedFile`** names a list of `address<TAB>function[<TAB>name]` and `address<TAB>code` lines, `#` for a comment. Function seeds go after
  analysis
  and code seeds before it, because function seeds before it lost real instructions when measured. Without the parameter, `<sha>.seeds.tsv`
  (`<sha>-<tag>.seeds.tsv` for an import after the first) beside the
  journal is read when an import happens. `import.seeds` counts them apart from what analysis found and lists under `failed`
  what failed, where a `name_refused` row whose `detail` says that the function was made is of one that `created` counts.
  `import.seeded` is how many functions they made, those Ghidra made of what a seed's stub jumps to among them, which
  `import.seeds.also_made` lists, with `also_made_total` when it lists fewer than there are. A name stated for a function is
  the name it gets, a stub's too: one a seed makes, or one analysis also found, which is counted as `named`, and
  `replaced_names` lists any name it took the place of that something had chosen. Reopening
  a wiped store with nothing stated reads a named file again from the path on the journal's import line. If it is gone or changed the open
  is refused until
  you put it back or state the placement. A default file that changed opens, and `import.warnings` says so.
- **`address<TAB>pointers<TAB>count`** in a seed file reads that many code pointers from the address, such as a vector table,
  and makes each a function, decoded before analysis and made after it; analysis alone finds no code that only such a table
  names. A pointer with bit 0 set is Thumb code on ARM and is decoded as Thumb even under a language that starts in ARM.
  `import.seeds.pointer` counts them, and a failed row gives the `target` the pointer led to. A slot that holds 0, as an
  unused one does, is a failed row with `reason` `null_pointer` and is not decoded as a pointer to address 0.
  - **No table is read unless a row states it.** The import follows no register that holds a table's address, so a
    table the code installs at run time, an application's vector table set from the reset code among them, needs a row of
    its own. Its address is usually learned from the open program, and a seed file is part of the import's identity:
    stating the table there is another import. `define_pointed_functions` reads the same table on the program that is
    open, by the same rule, and journals each function it makes.
- **`context`** gives fields of the language's context register a value before anything is decoded, each entry
  `{register, value, start, end}`, `end` included, or `{register, value}` for everywhere the program has memory. The context
  register decides how bytes decode, and some instruction sets are a bit of it that no language variant starts with set:
  a PowerPC VLE image under `PowerPC:BE:64:VLE-32addr` imports as plain PowerPC and finds almost no code, until
  `context: [{register: "vle", value: 1}]` says it is VLE.
  - **Try it with `decode` first.** `decode` takes the same `context` and writes nothing, so a bit is checked against the
    bytes before an import is made with it. A stated value stands over what the program records, for that call.
  - **Where a language variant says it, name the variant.** ARM's Thumb is `ARM:LE:32:Cortex`, and a pointer's low bit says
    it for a table; `survey_program`'s `decoded_by_variants` names variants to try. State `context` where none does.
  - **A register is a field of the context register in the language's own spelling,** `vle` and not `VLE`. Any other name,
    a register that is no part of the context among them, refuses the import, and the refusal lists the fields the language
    has. A value past the field's width refuses it too, and that refusal names the width; so do a range with no memory in it
    and two entries for one register that overlap. An entry for a range stands over one for everywhere.
  - **It works on a container too:** an ELF the loader left in one set imports in the other with the bit stated.
  - `open_program`, `list_programs` and `list_store` give the `context` an import was made with, and a wiped store is
    imported again under the one on the journal's import line.
- **A plan found wrong after import is a new import with the corrected plan.** Open the binary again stating the corrected
  `memoryPlan`, and it opens as another import beside the first (D123). Editing blocks by script and analyzing again keeps
  what the first analysis decoded under the old permissions, so the program differs from the one the plan builds (D128).
- **`placementFrom` states a plan once.** Give it the `program_id` of another import, open or in `list_store`, and this open takes
  that import's `languageId`, `baseAddress`, `memoryPlan` and `context` wherever it states none of its own: for a second image of
  the same hardware, whose windows, permissions and instruction set are the same. What the call states wins, field by field, and
  `memoryPlan: []` or `context: []` takes none. A context is of its language's register, so an open that states a `languageId`
  other than the one that import was made in takes none: under that language the entry would set whatever field bears its name,
  or refuse the import naming an entry the call never stated (D249). `entryPoint`, `analyzerOptions` and `seedFile` belong to
  each image and are never taken. The import is the one the same values stated by hand name, so either spelling opens it
  again, and a plan's range or a context range that does not fit this image refuses the import as a stated one does. An import
  that stated none of the four, as a container's may, has nothing to give (D171, D243). The reply's `placement_taken` names the
  parameters taken, and a base taken from an import of another image gets a note: a base belongs to each image, and a wrong one
  shows only as an import that finds almost nothing, so state `baseAddress` where this image runs elsewhere (D177).

A later open of a store that was wiped, stating none of this, takes the placement from the journal's last import line and says
`placement_from_journal`. What you state wins. Only a line's `placement` is read, whatever its `actor`: the `processor` and `base` beside it
say where the loader put the program, which for a container is nothing to state, so a line without one, such as one written before the
journal kept it, states nothing. To give such a binary its placement back, append a line like
`{"v":2,"ts":"2026-01-02T03:04:05Z","kind":"import","actor":"you","placement":{"language":"SuperH:BE:32:SH-2","base":"0x1000"}}`.

`function` and `call_graph` answer `unattributed_call_refs`, calls into them from code in no function, `unresolved_call_sites`, their
calls with no known target, and `calls_into_no_function`, their calls to a known address where no function starts, with the lowest
call sites in `calls_into_no_function_samples`. Such a call is on record and is no edge until `define_function` makes its target a
function, so read the three before believing an empty walk or an empty callers list. They count what is known to be missing, and
zero does not mean complete. Nor does a call with a target on record always reach code: a callee with `code_unit`, or `to_code_unit`
on an edge's row, holds `data` or `undefined` bytes and no instruction, as a target Ghidra read out of a table can (D274).
`survey_program` answers `calls_into_no_function` for the whole program and `unresolved_computed_jumps`: each jump may hide code
behind it, and on a raw image a writable block is the first suspect. Each count comes with its lowest ten addresses, in
`calls_into_no_function_samples` and `unresolved_computed_jump_samples`, and `flow_gaps` lists the instructions behind six of the
counts, by kind and over a range, each with the function holding it as `function` and `function_entry`; `unattributed_call_refs` has
no kind there. A call to an address where no function starts can still land in a function, in its middle: the row then names it as
`target_function`, with its entry as `target_function_entry`, and `define_function` at the target splits it. A page of `flow_gaps`
ends between two instructions where its size would pass what a host shows whole, and `next_start` is the first instruction left out.

The import and `survey_program` answer `undecodable_flow_targets`: places a decoded instruction's flow goes on to, a fall-through or a
jump or call target, in initialized memory, holding no instruction and no defined data, whose bytes the program's language does not
decode. Above zero, `undecodable` gives the lowest ten in `samples` and says what decodes them. `constant_fill` counts the places whose 16 bytes
are one value repeated: fill decodes under a wider language as readily as code does, so those are credited to nothing.
`decoded_under_context` counts the places the program's own language decodes once one field of its context register holds another
value, as `TMode=1` does for Thumb code imported as ARM: when one setting decodes most of them, the context the import decoded
under is likely wrong, and no other language is needed. That is a lead too, since data decodes under another mode, a dense one such
as Thumb most of all. The settings are tried at the lowest 1024 places that are not fill, and where there are more,
`context_tried_targets` says at how many: the counts are among those. `decoded_by_variants` counts the places each other language
of the processor decodes, and each language you name in `survey_program`'s `languageIds`, of any processor, which has its row
even at 0. A language there that decodes most of them is the first suspect for a wrong variant; bytes that are data decode under
some language too, so a count is a lead and not a verdict. An instruction set that a context bit names decodes under no variant
as it comes, so an empty `decoded_by_variants` does not clear the language: `decode` with a `context` asks.

`survey_program` answers two more counts of code that was read wrong. `flows_into_instructions` counts the places a flow lands
inside an instruction, the lowest ten in `flows_into_instruction_samples`: one of the two readings is wrong.
`misaligned_instructions` counts the instructions that start off the alignment the program's instructions keep, measured from the
instructions and not taken from the language, so an instruction at an odd address counts on a processor whose every instruction is
two bytes even where the language declares an alignment of 1. Above zero, `misaligned` gives that `alignment`, the greatest power of
two up to 16 that divides the length of every instruction, and the lowest ten instructions off it in `samples`.

`undefined_code_runs` on `survey_program` counts the other direction, code no flow reached: runs of bytes in initialized executable
blocks that hold no instruction and no defined data, and decode from their start for at least three instructions to a return, a
jump or a call that does not return. `find_undefined_code` lists them a page at a time, over a range and with the floor you give in
`minInstructions`, each with its `address`, its `length` in bytes, its `instructions` and `ends_with`, what ends it: `return`,
`jump`, `computed_jump`, or `call` for a call that does not return. It is a lead: a routine reached only through a table looks
like this, and so does data on a processor whose every word is an instruction, so raise the floor there. Fill is never a run. A
program with no instruction at all is read at the width its language's instructions decode to, two bytes on SuperH and four on
ARM, and not at the alignment the language declares.

A full page ends the sweep at the first run past it, which is `next_start`; a sweep that reads as much as one call reads before
it meets one stops there, and `next_start` is that place, which need not start a run. `total`, the runs from `start` to the end
of the range, comes only with `complete` true, when the sweep reached that end. A page also ends where its size would pass what
a host shows whole. `countAll` sweeps on past the page to count the runs, two million instructions at most in one call, which
takes seconds: `complete` false then comes with `stopped_at`, where the sweep stopped, and `total` counts the runs from `start`
up to there. `stopped_at` lies at or past `next_start`, past it when the sweep met a run past the page, so take the next page from
`next_start` and go on counting from `stopped_at`. `survey_program` counts this way once in every call, and its `undefined_code`
says `complete` false and `stopped_at` when the count is of a part of the program, a count of 0 included.

`instructions_outside_functions` on `survey_program` counts code that is decoded already and in no function's body. Above zero,
`code_outside_functions` says in `runs` how many runs those instructions make, one after another with nothing between them, gives in
`samples` where the ten longest start, and says in its `note` what they can be: "A lead, not a verdict: each run is instructions the
listing holds one after another in no function's body. A routine nothing calls at a known address looks like this, and so do data
something decoded as code, padding between functions that was decoded, and code a function jumps to that its body leaves out. samples
gives the starts of the longest runs, longest first. listing reads a run from its start, define_function there makes it a function,
and until then decompile_all, function_fingerprints and list_functions leave it out." So on a program with many such instructions what
those three give is not all of its code (D266).

A raw image's import says two more things where its numbers read two ways. `entry.decoded` says only whether an instruction of the
language decodes at the entry: false on a defaulted entry means data at the base or another language's code, and true is no proof
of code, since a dense encoding decodes a table of addresses too. An
import that decoded no instruction at all adds `decode_sample`, and `survey_program` gives the same for a program with no function:
up to 16 places spread over the image's bytes, `places` of them, since a small image has fewer distinct ones, `uniform_fill` of
them one byte value repeated and not tried, and `starting_a_run`, those that start eight instructions in a row under the program's
language, with the `first`. Runs elsewhere point at the entry, none at
the language and `list_languages`, and all fill at neither; a base is never the cause, since bytes decode the same at any base.
Each is a lead: data decodes too, and code can sit between the places.

`decode` reads what the bytes at an address are without writing: instructions in address order, under the program's language or the
`languageId` you name, each row saying in `in_listing` whether the listing holds it. `text` reads as the listing writes it, so an
instruction in the delay slot of a branch the walk passed starts with an underscore. A slot whose branch the walk did not read, as
one it started in or one it fell into step at from inside an instruction, takes the mark from the listing under the program's
language, and reads unmarked under a `languageId` of another language or where the listing holds no instruction there. That
matters because `stopped_at` is the slot when `count` ended the walk on its branch. To read on, pass `stopped_at` back: after a
walk started at an odd address on ARM, which is Thumb, it is odd too, while the rows carry the even addresses the instructions
occupy, under a `languageId` as under the program's own language. Decode a sample under the variant
`decoded_by_variants` names to see the instruction the import lacked. `decompile` with `asEntry` decompiles code no function holds
from its address, writing nothing, so it works on a program opened read-only; `define_function` makes the function when you want it
kept.

The reply says what the import did — `functions`, and whether analysis is what found them. On a wrong
base the import still succeeds; `functions_before_analysis` equal to `functions_after_analysis` is how
you see that the analyzer added nothing.

`functions` means the functions this program defines, in every reply: it is `function_count` in
`survey_program` and `total` in an unfiltered `list_functions`. The imports that are functions are counted apart, as
`external_functions` and `external_function_count`: the rows of `imports` with `is_function` true. It is false for imported
data and for an import Ghidra made no function of, as one no code uses, so `total` there can be more (D273). A stub with
code that jumps to one, such as a PLT entry, is a function of this program. An `open_program` of a program a script is
running on leaves `functions` and `external_functions` out, and `not_counted` says why: counting needs the engine, which
the script holds until it ends.

All three placement values are fixed by the import. They are recorded against the cached project and
reported by `list_programs`. A later open naming a different one, or another `memoryPlan`,
`analyzerOptions`, `seedFile` or `context`, opens another import beside the first: a program of its own, with its
own `program_id` (the first import's, a dash and the `import_tag`), markup and journal. Stating the same
placement again reopens it, and stating nothing opens the first import. A language, base or entry the import
left to the container or the loader counts as what it came to, the value `list_store` gives, so stating that
back reopens the program rather than importing a copy.

## The tools

- **program**: `open_program` `close_program` `save_program` `list_programs` `list_languages` `memory_map` `list_store`
  `verify_image` `server_info`
- **navigate**: `list_functions` `list_symbols` `imports` `exports` `xrefs` `find_strings` `find_bytes`
  `find_values` `read_bytes` `compare_bytes` `read_string` `data_at` `list_data` `data_type` `instruction_detail`
  `list_comments` `list_bookmarks`
- **read code**: `decompile` `decompile_all` `function` `listing` `decode`
- **structure**: `survey_program` `call_graph` `flow_gaps` `find_undefined_code` `instruction_census` `call_arguments`
  `field_access` `anchors` `function_fingerprint` `function_fingerprints`
- **mark up**: `rename` `comment` `bookmark` `set_type` `clear_data` `define_struct` `define_function`
  `define_pointed_functions` `analyze` `markup_history` `replay_markup` `transfer_markup`
- **gated**: `run_script`

A tool calls the one place it reads or writes `address`, and a range `start` and `end`, end included; a second place in the same call goes
by its role, as `otherAddress` in `compare_bytes` or `target` in `call_graph` (D228). Where a tool acts on a function, as `decompile`,
`function`, `call_arguments`, `call_graph` and `function_fingerprint` do, `address` takes the function's name too: a value that starts with
`0x` is an address, and any other is looked up as a name first, then read as an address, so `dead` is the function named `dead` where there
is one, and `0xdead` is always the address. A name several functions have is refused with their entries, and one that no function has and
an import does with its library and its `xref_address`, which `call_graph` and `call_arguments` take where the import is a function; for
one that is none, the refusal names `xrefs` and `anchors` (D273). `rename` takes a symbol's address or its current name in `address`, and
refuses a value without `0x` that names both. `listing` reads from an address alone: a name that does not read as hex is refused, and one
that does is read as an address. An option under a name the tool does not have is refused, and the refusal names the option nearest to it
where one is near (D229). A call that leaves out an option the tool needs, or gives it as `null`, is refused in the same shape, naming what
it left out, and so is an entry of `memoryPlan`, `context` or `fields` that leaves out a field its schema lists as required (D241).
A text that holds half of a surrogate pair, as one cut in the middle of an emoji does, is refused
naming the option, the character of the text, counted from 0, and the half: `'comment' cannot read option 'text': character 1 of it is
\ud83d, half of a surrogate pair with no other half` (D269); a call that also gives a name twice may be answered with the bare error
still.

A few are worth knowing about before you need them:

- **`survey_program`** — one-call triage. Call it first instead of chaining `list_functions` and
  `imports`.
- **`instruction_census`** — what the instructions of a range are, counted on the server, where a script over the listing was
  the only way. `mnemonics` counts them by mnemonic, an instruction in a delay slot under the name it has outside one, with
  `mnemonics_total` how many mnemonics there are; `instructions` and `instruction_bytes` count them whole. `loads` counts the
  reads from an address the instruction itself fixes, as a load relative to the program counter is: `total` of them,
  `without_value` the ones that read where the program has no bytes or read more than 8, and `value_ranges`, by the range the
  loaded value lies in, `valueBits` wide, each with its `start`, `end`, `loads` and sample loads, a sample's `address` the
  instruction, `read_address` where it reads and `value` what it reads there, with `value_ranges_total` how many ranges there
  are: a literal pool's addresses show as a few ranges. With a
  `languageId` that is not the program's, `variant_only` gives the instructions that language reads where the program's reads
  none, by mnemonic with the lowest addresses. `walked` says what was counted: `listing`, the instructions the listing holds,
  with those off the alignment counted apart, or `bytes`, every initialized executable byte the listing does not hold as data,
  where data in code reads as instructions too, so the counts are a lead; a walk of bytes counts apart `undecodable_bytes`, at
  places that read as nothing, `fill_bytes`, fill passed over, and `data_bytes`, what the listing holds as data and the walk
  does not read. Under another language the bytes are read at the
  alignment that language's own instructions keep, which `alignment` gives. `next_start` says one call read as much as it reads:
  pass it as `start` and add the counts. `limit` bounds each of the three lists, at 100 rows at most, and `left_out_for_size`
  says how many of those rows the size of the reply kept out, the ones that count least: a narrower range, a lower `limit` or a
  higher `valueBits` brings a list whole.
- **`anchors`** — takes an API name and returns its call sites *with the calling function named*. An
  import's call sites are what `xrefs` on its `xref_address` gives; on its `iat_slot`, the address of the pointer the program
  reaches it through where it has one, `xrefs` gives the instructions that read it, and not the calls through a stub (D271).
  `targets` accounts for each name
  it looked at, and says where to go for what one reply could not hold. A row with no function can still be a call, from
  code no function covers. A row found under targets of two replies comes in both, so a sum over replies counts it twice.
  Bytes nothing has decoded make no reference and so no row, and neither does a call through a value analysis did not
  resolve: `find_undefined_code` sweeps the first for code, and `flow_gaps` lists the second as `unresolved_call_site`. A
  reply that looked at every match and has no row says what it looked in, in the `scope` of its `absence` (D267).
- **`call_graph`** — rows of edges, by entry address, because names are shared. `stopped_by` says why a walk ended,
  and a row with `edges_past_depth` says the walk went no further there. `path` gives `goal_status`: `unknown` is not "no",
  and when a search that ran out of edges reached a function other than an import with no call out of it and no code at its
  entry, or started at one, `functions_not_disassembled` names it. A search the depth stopped does not look, so it names
  none it passed. Neither an empty reply nor `not_reached` rules out an indirect call analysis did not resolve. A `target`
  named as a stub of an import means the import, and given by address it means that function.
- **`function_fingerprint`** — `code_hash` compares the instruction text of the whole body with what moves with the code
  masked, so the same code at another address hashes equal. Equal means that text matches, and not that a masked operand
  points at the same thing. The shape it returns alongside (instruction and callee counts, named callees) is for finding
  the same function in another release, where a recompile changes the text anyway. `instruction_bytes_hash` is the
  stricter one: the bytes of the same instructions with nothing masked, so equal means the same bytes, and two callers of
  one function that sit at different distances from it differ here and match in `code_hash`. Bytes of the body that are no
  instruction, a literal pool among them, are in neither. With `asEntry`, an address no function holds is fingerprinted as
  if a function started there, on a read-only program too: nothing is written, the reply says `no_function`,
  `decoded_instructions` counts the instructions decoded for it where the listing held none, and `decoding_stopped` lists
  where the flow went on and decoding could not. The values are the ones `define_function` there
  and this tool then give, except for code that only jumps away and that Ghidra takes for a stub: `define_function` makes of
  it a thunk, the stub alone, and `asEntry` follows the jump.
- **`read_bytes` and `compare_bytes`** — a reply holds at most 8192 bytes, and a range larger than that never needs to
  pass through one. `read_bytes` gives the `sha256` of the bytes it returns and, asked for more than a reply holds,
  `range_sha256`, the hash of the whole range asked for, with `range_length`, the bytes that hash covers, fewer where
  memory ends first: a range of any length compares by its hash with nothing written. `compare_bytes` compares two
  ranges of one length, at two places of one program or in two programs, and answers `equal`, the SHA-256 of each side,
  `differing_bytes` and the first 64 runs that differ, each with its address on both sides: two builds of an image
  compare in one call. Two programs each hold a program slot while it reads, so that takes `--max-open` 2 or more. A
  range ends at its block's end; the compare then stops with `stopped_by` `end_of_memory`, `ended_in` says whose range
  ended, `first`, `other` or `both`, and `equal` is left out unless a difference was already found. A range that starts
  where no bytes are is refused, and the refusal names which. `read_bytes` with `toFile` writes the raw bytes, as many
  as asked for, to `bytes_<address>_<length>-<UTC time>.bin` in the program's export folder and replies with the path,
  the hash and the time as `written_at` instead of a dump, for a tool outside this server; the length in the name is
  decimal, and a colon in an address is written `_`. Each call writes a file of its own, so a range read again is
  another file and the one another tool holds open never changes under it, and the file ages out with the other
  exports below (D180, D196).
- **`read_string`** — decoded, so text is never transcribed from a hexdump by eye. Its `encoding` names are
  `find_bytes`'s: `ascii`, `utf-8`, `utf-16le` and `utf-16be`, a UTF name with or without its hyphen, with `utf-16` or
  `utf16` alone read as `utf-16le`. The reply names the encoding the same way, so it can go to `find_bytes` as it is.
- **`xrefs`** — each row names in `from_function` the function its `from` sits in, so no call per row is needed to
  find it. A row without one comes from outside every function, as a pointer in data does. Ghidra types a jump that
  does not come back as a call, so a tail call by `bra` or `jmp @r1` reads `UNCONDITIONAL_CALL` or `COMPUTED_CALL`, the
  types of a call, and one to a PE's import through its slot reads `COMPUTED_JUMP`, `is_call` false; `tail_call` true marks
  both as a call made by a jump (D272), and `anchors` rows carry it too. Instead of `address`,
  `start` and `end` bound a range, end included, and `to` or `from` gives every reference into it or made from it, the
  reference graph of a region in one call. That reply holds at most `limit` rows and goes on from `next_start` and
  `next_offset`, passed as `start` and `offset`: a page can end inside one address's references, as on a function's entry
  with many callers. A row names the function that holds its `to` as well, in `to_function` and `to_function_entry`. With
  a range and `byFunction` the range comes as one row per function that holds a `from`: its `references`, counted apart as `calls`, with
  `tail_calls` among them, `jumps`, `data` and `other`, and its first 5 `sites`; `outside_functions` is the same row
  for the sources no function holds, such as pointers in data. A call reads at most 50,000 references: past that the
  reply says `partial`, counts every address before `next_start` whole, and a call from `next_start` counts the rest
  (D183).
- **`list_data`** — the data items of a range, each row as `data_at` gives it. Without `asType` it lists what the
  program defines; with one it reads the bytes one item after another as that type, writing nothing. A pointer's row
  names in `pointer_target_function` the function whose body holds the target, as `data_at` does, so a table of method
  pointers read as `pointer` names the method in every slot, and one slot is `data_at` at the table plus its offset.
- **`find_values`** — the integers of a size in a value range, read from the bytes `find_bytes` walks whatever the
  listing holds on them: one constant, or with `max` every pointer into a region, in a literal pool, in data, or in code
  no analysis decoded. `code_unit` says whether an instruction, defined data or undefined bytes hold each match. A match
  starts at a multiple of `alignment`. 0, the default in `find_values` and `find_bytes` alike, is the natural alignment of
  what is searched for: the size of a value, and any address for bytes.
  - **A literal pool is in no function.** `in_function` is about the body, and a body is the function's instructions: a
    pool lies between or after them, so a pool word is `in_function` false. A match that data or an undefined byte holds
    names what refers to it instead: `xref_from` the addresses, up to 32, and `xref_functions` each function they sit
    in, as `find_strings` gives them, with `xrefs_total` when there are more. Both are empty until `analyze` has made
    the references, which decoding alone does not on every processor.
  - **A value is found as the bytes store it.** One the code sign-extends from a shorter word is stored at that size:
    `ffff8000` loaded by a 16-bit move is `0x8000` with `size` 2. For one value the reply names those forms in
    `shorter_forms`, each the `min` and `size` to search with, beside its matches as without any: a value stored whole in one
    place can be a shorter word in another, which this search did not read. A search for the shorter word can also match inside
    a match of the first, whose low bytes are that word (D268). An empty reply's `absence` says how a value is stored in
    `stored_form`. One the code computes from a base and a displacement is in no bytes.
- **`runs`**, on `find_bytes` and `find_values` — starts that overlap are each a match, so a fill of one byte matches a
  pattern of that byte at every address and `limit` counts each. With `runs` true, matches that follow one another, each
  one `alignment` after the last, are one row: `address` the first, `run_count` how many, `run_last` the last, the
  rest the first's. `limit` then counts runs, so an erased region or a table of pointers is one row however long.
  A page of either ends where its size would pass what a host shows whole, before `limit`: `next_start` is then the first
  match or run left off, and `searched` says what the walk read, past it. Its block lists keep what fits beside the rows,
  the skipped ones first, with `<list>_total` beside a list cut short.
- **`find_strings`** — each string names in `xref_functions` the functions that reference it, once each, and counts the
  references from outside every function. It searches only what Ghidra defined as a string. When it finds nothing,
  `absence` says how many defined strings it read and which loaded blocks hold none, the first of them where a reply
  would not hold them all, with `blocks_without_strings_total`. A block that holds some can
  still hold text no string was defined for: a PE's resources hold strings its loader defined and text it did not,
  and a format's own tables are outside the search where Ghidra defined no string over them. `find_bytes` with `text`
  and `encoding`, `utf-16le` for a Windows resource, finds text whether it was defined or not, in the loaded blocks it
  walks; `ignoreCase` matches ASCII letters in either case, as `find_strings` always does.
  `find_bytes` skips a block that is not loaded, so there only a defined string is found.
- **`data_at`** — undefined bytes come back as one byte of type `undefined` with `defined` false. `asType` reads the
  bytes as a type, a value and a pointer target included, with nothing written: `defined` stays false and the notice
  says what the program holds on every byte the type covers, a data item that starts below the address or further in,
  or code. A type whose bytes run past memory, or into memory with no bytes, is refused. At an address no item starts
  at, the notice says what is there instead: the inside of a data item, with where it starts, or an instruction.
- **`function` with `detail` `calls`** — what the code calls, the data it refers to and the constants in its operands,
  without decompiling. Each call and data place comes once, with every `from` that refers to it, and the first 100 are
  named; an import a jump through its slot reaches is among the calls (D272). A data place the program defines gives its
  `data_type` and `value`, so a string reads as its text. A constant
  is a scalar operand as the text prints it, `0x2a`, with no register beside it and no reference made from its operand:
  `[EBP + -0x4]` is a local, which `listing` names in `stack_variables`, and a scalar analysis made a reference from is
  an address, listed in `data` or `calls`. Like `xrefs`, it holds only references analysis recorded, and
  `unresolved_call_sites` counts the calls it could not resolve. An imported function has no code in the program, so
  it is refused, as `decompile` refuses it.
- **`decompile_all` and `function_fingerprints` with `toFile`** — write a whole program's C, or a row per function, to a file
  in the server's export folder and reply with its path: a folder per program, and a file of its own for each call, named
  by kind and by the UTC time it was written, `fingerprints-20260102T030405006Z.tsv`, which the reply gives as `written_at`.
  No call replaces a file, so a reader with an earlier export open keeps it and costs the next call nothing. A write by
  these two or by `read_bytes` with `toFile` deletes the exports of every program there older than seven days and says how
  many under `older_exports_removed`: copy what you want kept. It deletes only the names these three tools write, in the
  folders a program_id names, so a folder or a file of your own there stays (D174, D196).
  The caller names no path, so a program's own content cannot steer a write anywhere else (D136, D169). `decompile_all`
  lists the functions the C lacks, with the reason, in a `.failures.tsv` beside it under the same time.
- **`call_arguments`** — the arguments of each recorded call to a function, as the decompiler passes them, so they follow the
  signature the program records for it: where it records no parameters, the decompiler guesses at each call and can pass fewer
  than the function reads, and `signature_note` says so (D137). A constant folds from constants alone, so a pointer to a local
  never is one: `frame_offset` says where in the caller's frame it points, from the stack pointer the caller had at its entry,
  `-0x4` for a pointer made four bytes below it. An import is given by its `xref_address`: on an analyzed PE a call through its
  slot is on record there, as one through its stub is (D273). `callSite` in place of `address` reads one call instruction,
  as `flow_gaps` lists a call no analysis resolved, `CALL EAX` and `CALL dword ptr [EAX+4]` among them. Each argument's
  `storage` is where the call passes it, and `storage_source` what says so: `recorded`, the parameter the program records,
  `ECX:4 (auto)` for the `this` of a `__thiscall`; or `convention`, where the program records none, the place the site's
  `convention` gives an argument at that position and of that type, which on a raw x86 image, whose compiler spec is
  `windows`, is `__stdcall`'s `Stack[0x4]:4` for the first. That is the convention's rule, not a place the decompiler
  read, and a register the caller sets that the convention does not pass is no argument (D233).
- **`field_access`** — which instructions read and write a field. Each row is one access through an address the code
  computes, as a `base` and an `offset` from it: a register or stack location as the function has it at entry, what memory
  holds at another base (`*(ECX+0x4)`), or a call's result. Give `fieldOffset`, `base` or both and it reads every function
  the program defines, a page at a time, decompiling each (D150, D151). A pointer that moves in a loop has no `base`, so a
  search by base leaves it out: read that function with no base to see it under `variable`. Nor has a pointer that started
  null and a call sets through its address, nor what memory holds past it: such a row is flagged, and its offset is the
  field's, counted from the null. A
  base matches by its text, and `ECX` in two functions is one object only if their callers pass one. A row is at the
  instruction that makes the access, the one in a branch's delay slot where it sits there, and `offset` and `size` are the
  bytes that instruction itself reads or writes, not the decompiler's: the two halves of a 64-bit field read by two
  instructions are two rows, each with `merged_with` naming the other, and a row marked `wider_than_instruction` keeps the
  decompiler's wider bytes, so it can be in a search for a neighboring field (D157). A pointer the function stored in
  memory itself is under what it stored, not under `*(0x...)`. Memory at a fixed address is not here, nor a table at one
  under an index: `xrefs` has it where the program has memory at the address, and nothing has it where the program has
  none. Two things near that are rows: a local array under an index, on the stack pointer, and on a 64-bit target a table
  under a 32-bit index, with no base and the table's address as its `offset`.
- **What a store writes, as a constructor's table at `this+0`** — a `write` row of `field_access` names the store's
  instruction and not the value. `function` with `detail` `calls` on the same function gives it at that address: in
  `data`, the row whose `from` holds the store's address has the value as its `to`, where analysis made a reference from
  the store to an address the program has, as to a table, whether the store carries it, as x86's `MOV dword ptr
  [ECX],imm32`, or an SH-2 literal pool load before it does; in `constants`, the number a store carries that is no such
  address. A number loaded by another instruction, as a value an SH-2 store took from a literal pool that is no address, is
  at neither: it is read at the `data` row from the load, the instruction before the store, whose `to` is the pool and
  whose `value` is the number. `data_at` with `asType` `pointer` at the table plus an offset then reads a slot (D133, D234).
- **`decompile`, and what its C leaves out** — the decompiler drops a write to a register that nothing it follows reads
  afterwards, and a processor's status or control register is the usual one. Code that raises the interrupt mask, does its
  work and puts the mask back decompiles to the work alone, with nothing marking the place, and the saved mask can read as a
  return value, so a critical section cannot be read from the C. The reply does not flag such instructions: measured on
  compiled code, the instructions the C keeps no operation for are mostly compares folded into a branch (D203). They are in
  the listing all the same: `instruction_census` counts the mnemonic over a range, `listing` prints each in its function,
  `instruction_detail` shows the write in `pcode`, and `find_bytes` with a pattern, `??` for a byte that varies and `?` for
  a nibble, finds the instructions of one encoding, as `4? 0E` with `alignment` 2 finds SuperH's `ldc rN,sr`, data that
  looks like them included: `in_function` tells the two apart.
- **`function`, `decompile`, `function_fingerprint` and `call_graph`** — an address no function holds is refused with what is
  there: an instruction no function covers, or the one it is inside, defined data, undefined bytes, or no memory at all.
  `define_function` makes a function where code is, on a program opened writable; `decompile`'s refusal names its own
  `asEntry` first, which reads that code with nothing written.
- **`decompile`, and the base of a table** — the base the C prints is the constant the code holds, which can be the
  table less a folded offset: a reader that indexes from 1 names an address one element before the table, and still
  does once the table is typed. A high address with no data defined prints as a negative constant, `param_1 + -0x7f00`
  for a table at `ffff8100`, which reads as an offset and is the base; `set_type` on the table turns a reader that
  indexes it plainly into the array's name, with a field where the type is a structure.
- **`listing`** — `stopped_by` says why it ended. `default_window` means no function holds the address, so it read 64
  instructions and a `count` reads further. Read from an address no instruction starts at, it lists from the next one, and
  `first_row_at` and `skipped_bytes` say how far on that is; the notice says what is at the address: undefined bytes
  nothing disassembled, data, the inside of an instruction, or no memory. A row whose operands analysis tied to the
  stack gives each place there in `stack_variables`: `frame_offset`, where the reference points from the stack pointer
  at the function's entry, and the `name` and `storage` of the local or parameter `function` gives that holds it. The
  text gives `[EBP + -0x4]` where the frame says `Stack[-0x8]:4`, and `storage` is what ties the row to that local. The
  offset is the reference's own, so in the middle of a buffer it is not the buffer's start: `[EBP + -0x40]` into a 64-byte buffer
  at `Stack[-0x50]` is `-0x44`. A reference no variable of the frame holds, as one whose variable was taken out, keeps
  its `frame_offset`, with no `name` or `storage` (D107, D235).
- **`define_function`** — makes a function where analysis did not, re-analyzing nothing. Where its flow runs into a word
  that does not decode, defined data or memory that does not exist, the function ends short of that place, and
  `decoding_stopped` gives each one with Ghidra's reason; empty means the flow ended in code. The Error bookmark decoding
  left there stays in the program. So does the code decoded before a `not_a_function` refusal: it counts as an unsaved change,
  and no journal line holds it, so `replay_markup` does not put it back (D119). A jump is followed where a call is not:
  a jump into code no function holds takes that code into the body, so a routine the new function ends by jumping to, a
  tail call, is absorbed. `body` then has more than one range, and `notice` names where each further range starts. The journal's
  line holds `body` too, up to 64 ranges of it (D288).
  `define_function` at such a start takes the routine out again, with `carved_from` naming the function that held it;
  defining the target first keeps it out, and `analyze` splits it off too (D182).
  - **Code that only jumps away can be a stub.** Where Ghidra takes it for one, it makes a thunk of it, the stub alone, and a
    function of what it jumps to as well where none stands there, and so on along a chain of stubs. `also_made` gives the
    `entry` and `name` of each, nearest to the stub first, and each has a journal line of its own, with the stub's address in
    `made_with_stub` (D279). A stub's own line names in `stub_of` the function it jumps to, which a replay makes first (D283). With
    no name given, a stub reads its target's, behind `thunk_` while that has none. One given is the stub's own, but for a stub that
    reads that name from its target: the same call renames it, so its `define_function` line is followed by a `rename` line, and a
    rename of the target leaves it as it is (D280, D284).
  - **An odd address on ARM is Thumb.** Under a language that keeps its instruction set in an address's low bit, `0x8001`
    makes the function at `0x8000` decoded as Thumb, `entry` is the even address, and the journal line carries
    `instruction_set_bit` so that `replay_markup` decodes it the same way. Code is not decoded twice: where ARM code
    already stands at `0x8000` the call is refused with `other_instruction_set`.
- **`define_pointed_functions`** — reads `count` code pointers at an address, a vector or handler table, and makes a
  function where each leads: what a `pointers` row of the seed file does at an import, for a table found once the program
  is open. `pointers` has a row for each slot in table order, `{pointer, target, outcome, name, reason}`, the first of
  them up to 256 or as many as the reply's size holds, with `pointers_total` when it lists fewer than there are; `created`,
  `existing` and `failed` count every slot. A stub's target made with it is no slot's: `also_made` lists it, `{entry, name,
  stub}`, with `also_made_total` when it lists fewer than there are, so what the call made is `created` and those (D279). A
  slot that holds 0
  is `null_pointer`, one outside initialized memory `no_bytes`, and a pointer whose low bit is set leads to Thumb code on
  ARM. Each function made is a `define_function` line in the journal, with the table in `pointer_table` (D288), so `replay_markup`
  puts it back without reading the table again. Call `analyze` afterwards for what the new functions call.
- **`define_struct`** — makes a struct in the program's data types, which `set_type` then names: `set_type` takes a type by
  name and refuses a struct written out in its place, so a table of records could be typed only field by field. State the
  struct by `name` and `fields`, each `{offset, type, name}` with the type spelled as `set_type` spells one, or by
  `cSource`, C declarations read by Ghidra's C parser against the program's own types. Fields stand where stated and the
  bytes between them stay undefined; C source is laid out and padded as the program's compiler would, and makes every
  struct, union, enum and typedef it declares, or none of them. A tag with no body, `struct Rec6` or `enum Mode` as a
  field's type, names the program's type of that name and kind as it stands, and is not declared. One the program lacks
  is refused as `unsized_type` where a field holds it by value, or a typedef names it as an enum or an array of it, and
  made empty, as C's incomplete type, where only a pointer, or a typedef of the struct or union itself, does.
  - **A later definition of that tag completes it** without `replace`, as C completes a forward declaration: `struct Node
    { struct Leaf *leaf; };` makes `Leaf` empty, and `struct Leaf { int a; };` after it is `completed`. Completing gives
    the type a length, as a replace does, so a struct or union holding it by value takes `holder_not_stated` below, and
    data already of it, through a typedef or an array too, is refused as `differs`, naming that data, unless `replace:
    true` lays it out again. One reached only through pointers completes. An empty type made any other way, by an import
    or a script, or one with fields or constants, still takes `replace`.
  - **A name that stands** with the same layout is `unchanged`, and nothing is written or journaled. With another layout
    the call is refused as `differs`, its `reason` naming what differs, the sizes, the first field or the first of an
    enum's constants, and `stood` gives the layout that stands; `replace: true` gives the type the stated
    layout, and data already of that type follows it. Data that cannot grow, the bytes after it being taken, keeps its old
    length, as `data_at` shows, and a `set_type` over those bytes is refused, naming that data, with nothing changed:
    clearing them would let it take its new length over the place. `set_type` the data again to give it that length, or
    give it a type no longer than it stands first.
  - **A struct or union that holds the type** by value is stated with it. A replace that changes the type's length, or
    its alignment where a packed struct or union holds it, is refused as `holder_not_stated` unless the same `cSource` states
    every such holder too, and the refusal names each holder and field, and the holders of those in turn. Ghidra would
    otherwise lay the holder out again by itself, cutting a field or growing past a stated size, and no line of the
    journal would state that layout. So state the type and its holders together:
    `struct Inner { int x; int z; }; struct Outer { struct Inner inner; int y; };` with `replace: true`. A replace that
    keeps the type's length and alignment goes on, as does one of a type held only through a pointer.
  - **A refusal is an answer:** `defined` is false, and `refusal` is `unknown_type`, `fields_overlap`, `past_size`,
    `name_refused`, `parse_failed` or another code the tool's description lists, with `reason` in words.
  - **The journal line holds the definition,** so `replay_markup` states it again where the journal wrote it among the
    `set_type` lines: a rebuilt store gets each type back as the call made it, before the data that names it, and a
    `set_type` of `Rec6[16]` then lands as it did.
- **`analyze`** — runs auto-analysis again, as the import ran it, so that what code `define_function` or a script decoded
  calls is made functions. `start` and `end` bound what it looks at again; `analyzerOptions` switches analyzers for that run
  alone. The reply counts functions and instructions before and after. What it made is an unsaved change, and the journal
  line it writes is not replayed: after `replay_markup` put code back, call `analyze` (D138).
- **`clear_data`** — takes a type off bytes: the defined data at or around `address` goes back to undefined bytes, whole,
  an array or a structure from inside it too. With `start` and `end`, in place of `address`, it clears every item that
  starts from `start` through `end` and the one that holds `start`, and an item that starts in the range goes whole,
  past `end` too. It clears data only: an instruction there refuses the call with nothing cleared, unless
  `includeInstructions` is true. `set_type` with the type `undefined` clears one item the same way and does not refuse
  an instruction, which then leaves its function's listing. A call clears at most 1000 items and 1000 instructions,
  and a range that holds more is refused with where to split it. Each item or instruction cleared is a `set_type` line
  to `undefined` in the journal, at its start, so `replay_markup` clears it again on a program imported anew, the
  instruction analysis decoded there again too, with no conflict (D181, D187, D188). The code of a function defined
  since in the room it made stays (D286).
- **`clear_data` on a processor with delay slots** — Ghidra clears a branch and the instruction in its delay slot
  together. The slot goes with its branch where the call named the branch alone, or a range that ends on it:
  `instructions_cleared` counts it and `delay_slots_cleared` names it. A clear that would start in a slot would take
  the branch before it, which the call did not name, so it is refused: start at the branch.
- **`list_comments` and `list_bookmarks`** — what the program holds now, read back. `list_comments` gives the commented
  addresses of the whole program, of `start` through `end`, or the one `address`, each with the text of every slot it
  has and the function that holds it; `decompile`'s C, and `function`'s decompilation with it, carries the pre
  comments and the one plate comment at a function's entry, and no other reply carries any, so the eol comment
  `comment` writes by default reads back here. `list_bookmarks` gives the bookmarks at
  one address, of every type: the note `bookmark` wrote, and the Error bookmark Ghidra left where `define_function`'s
  `decoding_stopped` points, or on the instruction that flowed there where that place is outside memory. It lists no range, so
  the address comes from another reply. Both read what is in the program whoever wrote it; `markup_history` has the
  edits made through this server (D184).
- **`listing` and `instruction_detail` on a processor with delay slots** — an instruction in the slot after a branch prints
  with a leading underscore, `_mov.l` for `mov.l`, so a count by mnemonic strips it. The branch's own `pcode` holds the slot's
  operations too, so a count over both counts the slot twice. A nop's `pcode` can be a `COPY` of a register onto itself, as
  `(register, 0x0, 4)`, `r0`, is on SuperH: it changes nothing.

## Your markup is kept outside the cache

Every rename, comment, type and bookmark is appended to a journal in its own directory, separate from
the regenerable project cache, with the value it replaced. So is each script run and how it ended for its
caller, each run of `analyze`, each import with where the image was placed, each writable JVM taking the project from disk, and each save,
which speaks for the edits since that last line. Together they separate edits that reached the project from edits
that did not, and from those whose save was cut off with no word of how it ended. `markup_history` reads it, and `includeScriptSource` adds
a script's text. No tool rewrites it;
reverting is a human operation on the file.

`markup_history` pages the journal oldest first, and `newestFirst` pages it from the last line back, which is where a caller
resuming work starts. `kinds` keeps the lines of those kinds, `since` and `until` those written between two UTC instants, both
included and given as a line's `ts` prints one, and `fromProgram` those `transfer_markup` wrote from one source, named by its
`program_id` or by the `from_program` such a line gives. A date alone is its whole day, from its first instant as `since` and
through its last as `until`, so one date as both keeps that day. `total` then counts the lines kept, and `unfiltered_total` the
journal. A filtered page is not the journal: the `import`, `writable_open`, `save_attempt` and `save` lines around an edit are
what say whether it reached the project, and any filter can leave them out, one by kind or source always and a bound in time
where they lie outside it, so read the journal unfiltered, or those kinds too over a span wide enough to hold them, before
calling an edit saved or lost (D179, D189).

An edit or a save that landed when the journal could not take its line, on a read-only or full volume or with another process
holding the file shut, still answers as done, and the reply says what the missing line costs. A save whose first line cannot be
written is not sent at all, and its error begins `Nothing was saved`, because the journal has to know a save may have landed before one can
(D49).
A replay answers with its report, and `notice` says what the journal lacks. The lines holding the values it displaced go down
together before the pass is kept: where the journal refuses them the pass is rolled back, nothing is written, and a replay once
the journal takes lines does it from the start (D282).

`replay_markup` puts the journal back into a project rebuilt without it. It defaults to a dry run, which reports what writing would do:
`applied`, `existing`, `conflict`, `failed`, `unmapped`, `refused` and `other_form`, each counted by kind, with a row only for what was not
clean and for an applied line that replaces a value standing there; the rows of those lines come after all the others. Run it before
deleting a store as well: on a program that already carries its journal, everything but the lines in another form
should come back `existing`, and anything else is what the store holds that the journal does not. With `dryRun` false it writes,
and `save_program` keeps that. A second replay writes nothing, and its `note` says so. The reply's `completed` is false where
the journal refused the lines of what the pass displaced and the pass was rolled back: the counts then say what it came to, and
nothing is written. After such a pass, the next `open_program` still counts `before_last_import`.

What a replay promises: on a project rebuilt from the same binary, a journal of edits made through these tools, scripts aside,
comes back as they left it, each place typed at the type and length they left and each type with the members they left, each
bookmark and comment with its words where they left it, with no `failed` and no `conflict` row, and a second replay applies
nothing. It replays only lines in this version's own form, the form its tools write; a line in another form is named by an
`other_form` row and never applied (below).
An address is the one the program reads: lines at `0x1000`, `1000`, `0x00001000` and `ram:1000`, where the program reads the four
as one address, are lines at one place, of every kind, and the same offset in two address spaces is two places.
The replay asks the program for its own print of each address before it writes, and an edit's line holds that print.
A dry run is the wet pass, rolled back at its end: the same lines are written to the program in the same order, so its counts and
its rows are the wet pass's, and then the program is as it was, `unsaved_changes` in `list_programs` with it (D281). So it takes the
program's write turn, waiting behind an edit or a script, other calls on the program wait until it ends, and on a rebuilt project,
where it makes the functions the journal makes, it takes as long as the wet pass. A program opened read-only takes one too.
Each page of rows is a whole pass, so read the pages of one list with `dryRun` true: after a pass that wrote, the page at its
`next_offset` finds what it wrote existing, which has no row. What such a pass replaced past its first page is read in
`markup_history`: a conflict's value on a line of actor `replay`, and a `value_replaced` one among the old and new values of the
journal's own lines at the place.

- **`conflict`** means the place holds another value than the journal's line wants there, on a journal these tools wrote, one it never
  recorded. `onConflict` says whose stands: `keep_journal`, the default, or `keep_program`. A `set_type` reads its type's whole range:
  reason `instruction_in_range` clears code if the journal's value is kept, and `detail` says from where, and `data_in_range` does the same
  to the defined data named in `current`. Data another `set_type` line of the journal placed is no conflict, and the later of the two lines
  stands. Data that gives only a size, `undefined4` and the like, claims nothing about its bytes and is no conflict, nor is code that a
  clear's line took where it starts at the line's place, since analysis decodes it again at every import (D187). Code that a clear meets is
  no conflict either, and stays, the line `existing`, where the program holds the clear, as the journal tells of its saves, and the code
  came since; where no call at its place took it; where a function made by a later line holds it; or where such a function calls it or jumps
  to it directly (D286).
- **`define_struct` and `set_type` lines,** in a journal with a `define_struct` line, replay as a journal of their own, each line a
  step in the order the program took them, which is the order they were written in but for a line no save reached: the next session
  took its lines without that one, so it comes after them, and what a save holds of them stays. Where one of them was laid on the
  lost line's bytes, or states its type again, that is the journal's last word there and the lost line is counted under
  `journal.superseded`, with each lost line whose data it had taken itself. A `set_type` line that would take data another line laid
  or made longer, which its own line does not name and which no line of the pass takes by its own word, is left: it is counted
  `existing` although the program lacks its value, since the data standing in its bytes is another line's word. Once that data is
  gone, in this pass or since, the line is laid, but one whose own data a later line had taken only where that one takes it again.
  The `replay` line in `markup_history` names in `left` the `define_struct` and `set_type` lines the program lacks when the pass
  ends: those it left, those refused or kept back for a conflict, one whose data a line of the pass took without naming it, and
  those whose data that one had taken before. None of them counts as held from then on (D276). A type line every type of which a
  later line states again is counted under `journal.superseded`, and still makes a type the program lacks for the lines after it. A
  `set_type` line before every line that states its type waits for the first of them. The replay first finds the longest run of the
  lines the program held, from the first, whose outcome it holds still: each type as the run's last line for it states it, a line of
  C source laid out around a type a later line of the run states again, and each place as the run left it. Those lines are
  `existing`, so on a program that carries its journal every line is, and the rest replay in order. A type line among them is
  `applied`, `conflict` where a type it states stands with a layout no line of the journal states, with that layout in `current`, or
  `failed` with the tool's refusal code, with a layout in `current` where a line of the pass ahead of it replaced one. A `set_type`
  line that laid its place's own type again and took nothing else changed nothing, and is `existing`. In a journal with no
  `define_struct` line a place's last `set_type` line stands for it, and a line whose place a later line's data took is superseded,
  read from that line's `old` and `length`: the place stays empty, as it was live. There too the `replay` line names in `left` the
  lines the pass did not lay, refused or kept back for a conflict; an empty `left` says that it left none. In either journal it
  names the `define_function` lines whose function the pass did not make (D288).
- **`failed`** on a `set_type` row has reason `unresolved_type` where no type has the name the line gives, as a type a script
  made is missing from a project rebuilt without that script, and `engine_refused` where the engine refused a type it has, its
  words in `detail`: data held short of its type's length that the line's clear would let grow into the place, for one.
  A line of any other kind has reason `engine_refused` too where the engine refused a call the line needed, a read of what
  stands at the place among them, with the engine's words in `detail`; the pass goes on to the line after it (D275).
- **`refused`** counts script runs, which are never run again, so whatever a script did is not replayed. A row names the calls its text mentions.
  That is a hint, and an empty list does not make a script read-only.
- **`value_replaced`** on an `applied` row means the line writes over a value the program holds and the journal has on record,
  as where the journal's last word is an edit no save reached and a save holds the one before it. `current` is what stands,
  `wanted` what the journal lays, empty where it clears a comment, and a comment's row has its `slot`. A dry run gives the same
  rows, so read what a replay will replace there, before it is written. A name replaces one that Ghidra did not compute, a
  comment or a bookmark one with words, a `set_type` data of a type that says what its bytes hold, each item it takes named in
  `current`, and a `define_struct` line a layout, told on the last line that states the type; the values of `define_struct` and
  `set_type` lines are those that stood before the pass and do not stand after it. Where such a line is a `conflict` and the
  journal's value is kept, the values of the journal's own that it takes stand in its row's `current`, beside the one no line
  explains (D277).
- **`order_unsettled`** on an `existing` row means a lost line was left because whether it can be laid turns on a line behind it,
  which a pass asks eight times and no more. A replay of the same journal on the same program gives the same rows. Clear or retype
  what `current` names, or the last of the data that holds the lines behind it back, and the next replay can lay such a line (D276).
- **`no_symbol`** on a row means a name became a label because nothing stood there to rename. With `function_missing` a function stood there
  once, and a label does not bring it back: define the function, or seed the next import with it.
- **`other_base`** means the edit was written under an import at another image base. Nothing is written for it.
- **`other_form`** counts the lines in a form this version does not write, which a replay names and never applies, dry or
  wet, on the program that carries the journal or on a rebuilt one. Its reason says which: `format_1`, a line with no `v`,
  as 0.7.0 wrote every line; `other_format`, a line of another `v`; `other_kind`, a line of a kind no tool of this version
  writes, one appended by hand among them; and `missing_field`, an edit without a field this version writes on every edit
  of its kind, `slot` on a comment, `type` and `category` on a bookmark and `length` on a `set_type`, with `detail` naming
  the field. Each row gives the line's kind, its address and `line`, its offset in `markup_history` read unfiltered. Such a
  line stays in the journal as written. The markup it made is in the program it was made on, and `transfer_markup` carries
  names and comments from there to another build.

`transfer_markup` carries function names and comments from one open program to another build of it, where addresses moved and
`replay_markup` has nothing to go by. It fingerprints both programs, makes every match before it carries anything, and writes
only on a match. A match by text is a `code_hash` one function holds on each side, with the same `callee_count`, over at least
`minInstructions` instructions, 5 when omitted (D147). Functions that share a hash, and the one function of a shorter text on
each side, are matched only on a second evidence, which is counted apart under `source_functions` and named on their rows as
`matched_by`, with `matched_through` saying where in the source it is:

- **`callees`**, counted as `matched_by_callees`: every function one calls, or forwards to as a thunk, is matched, the other
  calls exactly those matches, and no other function of that text on either side calls the same. It goes round after round,
  so a stub of a stub follows its callee (D192).
- **`call_sites`**, counted as `matched_by_call_sites`: a matched caller calls one from the instruction its match calls the
  other from. Every call of a matched caller is its word on the function it calls, a function of another text too, and a pair
  needs every word on either of its two to name the other. The two call as many functions, and what they call, where the
  pass matched it by text or by callees, is the same in the target. A caller with a call that disagrees with such a match
  has no word. It tells apart twins that call nothing (D193).

The tool defaults to a dry run, like a replay, and counts each name and comment by kind:

- **`applied`** has a row for each name and comment, with its address on both sides: read them before relying on a name, since
  equal code is strong evidence and not proof, and a second evidence rests on other matches. A comment goes from the nth
  instruction of a function to the nth of its match, its text with the addresses it cites placed in the target, as below.
- **`not_carried`** has a row for each source function with a real name or a comment that was not matched. `reason` is
  `ambiguous` when more than one function has the hash on either side and nothing told this one apart, `unmatched` when none
  has it in the target, which is what a function whose code changed looks like, or when every function that has it there is
  matched to another and none is left for this one, `shape_differs`, `too_short` or
  `no_code_hash`. `source_candidates` and `target_candidates` name the entries still unpaired where there are any, to settle
  by hand with `rename` and `comment`. A row of kind `comment` with reason `cites_unplaced_label` is a comment whose text names
  a default label the pass has no place for in the target. A row of kind
  `rename` with reason `name_taken` is a matched function whose name another function of the target holds when the pass
  ends, at `name_held_by`: it is written under neither `onConflict`, and its comments still go. A name that `keep_source`
  took off its holder in the same pass is free and is carried (D156). A journal that refuses a line stops the pass at that
  write, with `completed` false. A stop among the functions counts nothing after it, so the match counts under
  `source_functions` add up to less than its `total` where a function came after it; a stop among the names written at
  the end of the pass leaves every function counted. A name still waiting for the end has reason `pass_stopped` where it
  is free at the stop, or held only by functions that writes the pass did not make could have renamed, and a second pass
  settles it once the journal takes lines. Held by one function no such write could rename, as under `keep_target`,
  where a holder keeps its name, it is `name_taken` with `name_held_by` (D149, D156).
- **`conflict`** means the target holds another real name, or another comment in that slot. `onConflict` says whose stands:
  `keep_target`, the default, or `keep_source` (D148). A comment an earlier pass wrote, in which this one places more
  addresses, is no conflict, as below.
- **`unmapped`** is a comment at an address no instruction of its function starts at.

With `includeMatched` each matched function no other row is of has a row too, one with nothing to carry or with all of it in the
target already: kind `function`, outcome `matched`, `source`, `target` and `function`, with `matched_by` and `matched_through` where a
second evidence made the match. These rows come after all the others, in the source's order, and count under `source_functions`
and under none of the outcomes above. A page of rows ends at `limit`, or before it where its size would pass what a host shows
whole, and `next_offset` is the first row left off. Each page is a whole pass over both programs, so read the pages of one list
with `dryRun` true: what a pass wrote is a matched row in the next, and the offsets move (D270).

A comment says where things are by the source's addresses, so the pass reads each comment it carries for them (D194). An
address is a value inside the source's memory, a label's as much as a number's, written one of three ways:

- **A default label:** `FUN_`, `LAB_`, `DAT_`, `SUB_`, `UNK_`, `EXT_` or `OFF_` and the address as the program prints it, with
  exactly as many digits, after `thunk_` or not. A label with no address space names the space the program prints bare, and
  an overlay's label carries its space, `FUN_bank1__00002000`. With fewer or more digits it is a name somebody gave, `DAT_2`
  or `SUB_add`, and is left alone.
- **A number:** `0x` and digits with a C suffix or none (`0x2004UL`), digits and `h` (`2004h`), `$` and four digits or more, or
  as many digits as an address is printed with, each after an address space or not. The last form is read as hex whatever
  its digits are: a decimal number of that length, a year in a program of four-digit addresses or a compact date in one of
  eight, is taken for an address where its value lies in memory. A word of hex letters with no decimal digit, `dead` or
  `face`, is not.
- **An address inside a longer name:** as many digits as an address is printed with, against a letter or an underscore, as in
  a typed data label `PTR_FUN_00002000_00009000`, a decompiler's `uRam0000a000`, or a label in another case, `fun_00002000`.

The pass holds a place in the target for the entry of a matched function and for an instruction of one:

- **A default label with a place is written as the target's.** `sibling of FUN_00002060` lands as `sibling of FUN_00002068`.
- **A number may be a constant,** so it is flagged and written as the source has it. `translateNumbers` rewrites the numbers
  the pass holds a place for, as it does the labels.
- **An address inside a name is flagged and never rewritten,** with `translateNumbers` or without, and it holds no comment
  back: a name is not the pass's to change.
- **The row says what was done.** `cited_addresses` lists each one with its `source`, its `target` where the pass holds one,
  `written` where it was rewritten, and `reason` where it was not: `number`, `in_a_name`, `in_unmatched_function`,
  `not_an_instruction`, `outside_functions`, `in_several_spaces`, or `comment_not_carried` for an address the pass holds a
  place for in a comment it left behind. `source_value` is the source's text where the pass writes another.
  `cited_addresses` at the top of the reply counts what the rows of all pages list: the comments that cite and the addresses
  `translated` and `flagged`. A comment found `existing` has no row and is not counted; a conflict the target keeps shows the
  text `keep_source` would write, and its addresses are counted as that row lists them.
- **A comment whose label has no place is not written,** under either `onConflict`, since the same label is another place in
  the target or none. Its `not_carried` row has reason `cites_unplaced_label`, the text and what it cites: place it by hand
  with `comment`. Once the slot holds that text with an address where each such label stood, the pass finds it `existing`;
  until then the row comes back on every pass.
- **A second pass finds the text it wrote as `existing`.** A comment in the target that is the same text with fewer of its
  addresses placed, the source's as it stands among them, is written over as `applied`, with `target_holds`, only where the
  target's journal says a transfer wrote it and nothing has changed it since. The same text put there by hand, or one the
  journal has no line for, is a `conflict` like any other comment and stays under `keep_target`. That is how to keep a
  comment the pass would rewrite: write the text you want with `comment`, and a pass under `keep_target` leaves it.

Labels, data, types, bookmarks and comments outside functions are not carried; `comments_outside_functions` counts those
comments. Both programs hold a program slot for the whole pass, so the tool needs `--max-open` 2 or more and says so under 1.
Two programs in any two languages are compared, which is what a build imported under the wrong variant or under another of
Ghidra's names for its processor needs: `source` and `target` carry their `language`, and where Ghidra calls the two
languages two processors the note says so, since functions match only where both print the same instructions the same way.
Each write is a `rename` or `comment` line in the target's journal with `from_program` and `from_address`, holding the text
written, so a replay puts it back after a rebuild (D149). On a pair of builds of
1,642 and 1,767 functions, 1,116 hashes were held by one function on each side, 16 of them by a pair shorter than the default
floor and 4 by a pair that calls a different number of functions; 222 functions shared a hash with another and 283 had none in
the other build. How many of the 222 a second evidence pairs was not measured there.

`open_program` tells you when a program has markup on record from an earlier session, so resuming one does not
depend on remembering to ask. It also says how many of those edits have no save after them, how many went with a JVM
before any save reached them, and when this project was imported after them, so that none of that markup is in it.
That holds for an import this server did not make and the journal has no line for, as a batch run makes into the same
store, an entry you moved out, or a store you wiped: `prior_markup.unrecorded_import` says when and by whom, and
`replay_markup` puts the markup back (D158).

A program's JVM can die: out of memory, a crash, a kill from outside. What it held since the last save is gone. The next call
through its id reopens the program from that save and fails once, saying how much went and why, and where the JVM's crash report
is kept if it wrote one; repeat it if it still makes sense. `open_program` and `close_program` say the same in their reply, and
`list_programs` keeps it under `last_jvm_death`, the report's path as `crash_report`. With nothing unsaved, the program just
comes back. A call that never returns ends the same way: once the JVM has answered nothing for `--call-limit-seconds`, however
many callers gave up and retried in that time, the server kills it and says which call was waiting. A queue of short calls does
not add up to that, because each answer starts the count again. If a save was on its way when the JVM went, it may have landed,
so the counts come as `edits_unknown` and `scripts_unknown` instead, and the edits are the thing to read.

A project with part of its structure missing, as a killed import leaves one, is not deleted if it holds a program. It
moves to `quarantine/` in the store, the next open re-imports, and `prior_markup` names the folder and why on every open until you take the
folder away, a folder a batch run set aside among them. An open that cannot
re-import, because the binary is not to hand or it has no header, names it in its error instead. Getting anything
back out of it is a job for Ghidra itself. A project whose structure is whole but whose database Ghidra cannot read is
not moved: every open fails with Ghidra's own error, such as `Unrecognized file format`, followed by the entry's folder, until
you move that folder out of the store as below. To re-import a binary with a different processor or base, move its entry out of
the store yourself: the entry's folder may hold saved markup, so the server leaves that decision to you. An import that has
not finished is different: cancel it and open again with the right values, and it leaves nothing to move or to report.
An entry that lost only the file naming its program is whole: `list_store` shows it with no program name, and the next
open finds the program in its project by the binary's SHA-256 and writes the file again. While another server holds the
project, that open is refused as below and writes nothing into the entry.

A server killed while it saved can leave one database Ghidra cannot read that the next open mends by itself. Ghidra writes
the header of a database file last, so the killed save's file has none, and the save before it is whole beside it. The
open drops the unfinished file, and the program opens as the save before left it. The killed save's edits are in the
journal: `prior_markup.save_unknown` counts them, a dry `replay_markup` says which of them the project lacks, and a run of
it puts those back. A server killed while it imported leaves either an import that never finished, which the next open
sets aside and makes again, or a finished one.

## A program another server holds

Ghidra lets one process at a time hold a project. Two servers on one store, such as two agents' on one machine, cannot
both open one binary: the second open is refused, and says which server process opened the project and through which JVM,
how long ago, whether both still run, and what Ghidra's lock file says. A JVM still running after its server has exited
holds the project until it is ended, which is what a server killed hard leaves behind off Windows.

To read it without waiting, open it with `snapshot: true`: a read-only copy of the project as its holder last saved it,
under the same `program_id`. The reply's `snapshot` says when the copy was taken and of which project. What the holder
has not saved is not in it, nothing done on it reaches the project or the journal, and `close_program` deletes it. An
open without `snapshot` is refused while the copy is open, so that nobody takes the copy for the project; close it and
open again once the holder has let go. Opened again with `snapshot: true`, it is the same copy, and `prior_markup.note`
counts what the holder has saved since it was taken; for a newer copy, `close_program` it and open it with `snapshot: true`
again (D262). The copy needs the program in the store already, and a program this server has open is returned as it is.
One this server had suspended, or whose JVM died, is opened again if it can be; if another process took the project
meanwhile, the copy takes its place under the same `program_id`, and the reply's `jvm_death` says what a JVM that died
took with it.

The same copy can be had beside a program this server has open: `separateCopy: true` opens what the project last saved,
read-only and on a JVM of its own, under the program's `program_id` with `_copy` and a number after it. The session the
server has open keeps its unsaved work, a script's decoding for one, and other agents keep using it, so this is how to see
the program as saved without `close_program` with `force`. Close the copy when done; each call takes another (D139).
A `close_program` refused for unsaved work says how many edits and script runs no save has reached and names this way and
the next, and a forced close discards them for every caller and says how many (D236).

A copy as saved holds what every save wrote: once one agent saves a script's decoding, no agent can see what the analysis
alone had found. `asImported: true` opens that instead: a read-only copy of the program as its import left it, under a
`_copy` id as above, with none of the edits, script runs or analyses saved since. The store keeps it by copying the
project aside before the program's first save, so the store holds such a program twice, and until that save the project
itself is the program as imported. `list_store` says which under `as_imported`. An entry imported before the store kept
such copies has none, saved or not, and neither has one an older server saved since: its first save in a session says so,
and the refusal names the way round, a second import of the binary under an `import_tag` of its own, which a changed
`analyzerOptions` gives, and that it needs the binary's path when the store keeps no binary of it. On a copy,
`prior_markup` counts what the program it was taken of holds, and its `note` says how much of that the copy has
([D167](decisions.md)).

## run_script is off by default and not even listed

It executes arbitrary GhidraScript — arbitrary code with your privileges — and a hostile binary's own
content, a decompiled string or a symbol name, can steer an agent into invoking it. Enable it with
`--dangerously-allow-scripts` only for binaries you trust. Every invocation on a writable program is journaled with its source
and how it ended for its caller. A caller leaving does not stop a script: `caller_left` means it may have run on, and
until it ends other writes to that program wait behind it. `close_program` with force ends one that never does. On a program
opened read-only a script runs as on any other, but nothing it changes is saved, and its reply says `writable` false with a
`notice` saying so. A script that throws once it has started may have changed the program too, and its error carries the same notice.
There, and on a snapshot, nothing is journaled: what a script changes cannot reach the project, and the host's transcript of
the call is its record. What it changed does show in later reads of that open program, until it is closed.

A `program_id` and its writability belong to every caller of one server. Agents on one server share its one session of a
program, so an `open_program` with `writable: true` by any of them makes the id writable for all who hold it, whatever their
own opens answered. That open says so under `made_writable`, every later open and `list_programs` repeat when it happened, and
a script any holder runs from then on is journaled and can be saved. An open without `writable` returns a program already open
writable as it is, with `writable` true; `close_program` and an open are the way back to read-only. A throwaway script belongs
on a `separateCopy`, or carries `expectReadOnly: true`, which refuses the run on a writable program before anything is stored
or run. A script that did not compile never started: its attempt stays in the journal, and the program is as clean as it was
(D166).

A script that throws is told where: its frames from the throw down to its own deepest one, a run of one frame folded to a
count, and an inline snippet's own line numbers. Its error carries what it printed before it threw, as a reply carries what
it printed in all. Output over 30,000 characters, the two streams together, goes whole to a file under the system temp
folder, in `ghidrasharp-mcp/script-output`: `stdout_file` and `stdout_chars`, and the `stderr_` pair, say where and how long,
`stdout` holds the head, and a failure names the file in its text. A file older than seven days is deleted when the next one
is written. A Java script is compiled alone, from a copy in a folder of its own, so a file beside it neither refuses it by
declaring the same class nor adds its compile errors to the script's. Nor does a class in another file beside it reach the
script, so keep a helper class in the script's own file. The script still runs as the file you named: a `.properties` file
beside it answers its `ask` calls, and `getSourceFile()` is that file.

## When a call gets no answer

A host timing out, a dropped connection or a restarted server leaves a call with no reply, and that says nothing about
whether it happened. So look before you repeat it:

- **A read** can simply be repeated.
- **`rename`, `comment`, `bookmark`, `set_type`.** Read the address back, and check `markup_history`. Once sent, an edit goes
  on without its caller and its line follows, so a line means it landed. No line means it did not, unless the server itself
  went in that moment, which is why the address is the thing to read.
- **`save_program`** can be repeated. A `save` line says the edits above it, back to the last `writable_open`, reached the project.
  A `save_attempt` with no `save` after it says one was sent and nobody knows how it ended, so read the edits back.
- **`run_script`: do not repeat it blind.** The journal holds its source and how it ended for its caller, not what it changed.
  A `run_script` line with no `script_result` after it has an unknown outcome, and `caller_left` means it may still be running.
  Look at what it would have changed first.

If the server itself restarted, a `program_id` you kept still means that program: it comes from the binary's content, and for
an import after the first from the placement its caller stated too (D52, D123). The server refuses it until you open the
program again, which gives the same id back. Open it by path or sha, and for an import after the first state the placement it
was opened with, since stating nothing opens the first import. A separate copy's `_copy` number counts again from one, so a
kept copy id can name another copy of the same binary, never another program. Then read the open's `prior_markup`, which says
how many edits have no save after them and how many went with a JVM. If it is only the program's JVM that went, the next call
through its id tells you what went.

---

How the server is built: [`architecture.md`](architecture.md). Why it is built that way:
[`decisions.md`](decisions.md).

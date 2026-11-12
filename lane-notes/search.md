# Lane notes: searching strings and bytes, and the function at a reference

Lines for the 0.8.0 section of `CHANGELOG.md`, and decision drafts without numbers, for whoever merges the lanes.

## CHANGELOG lines

### What you have to change

#### The client

- Add to the line **A server embedding `GhidraEngine`**: `FindStringsResult` has two more components, `searchedStrings`
  and `blocksWithoutStrings`.

No line for the MCP server: an MCP client that passed `pattern` to `find_bytes` sees no change. `NavigationTools.FindBytes`
now takes `text`, `encoding` and `ignoreCase` before `start`, `end` and `limit`, so a C# caller passing a start address by
position would pass it as text; the package is a tool, not a library, and the one such caller in the repository,
`Sh2ImageTests`, names its arguments.

### What is new

#### The client and the server

- **`FindStringsAsync` says what it read.** `StringSearch.SearchedStrings` counts the defined strings the search went
  through, matching or not, and `BlocksWithoutStrings` names the blocks `FindBytesAsync` walks (initialized, loaded,
  unmapped) that hold none; it is empty when the search was cut short, because the search stopped before reading every
  block. A block left out can still hold text no string was defined for. They are fields 5 and 6 of `FindStringsReply`.

#### The MCP server

- **`find_bytes` finds text.** `text`, given instead of `pattern`, is searched as the bytes `encoding` writes for it:
  `ascii` when omitted, `utf-8`, `utf-16le` or `utf-16be`, with no terminator and no byte order mark. `ignoreCase` matches
  its ASCII letters in either case and every other character exactly. It finds the text whether or not Ghidra defined
  it as a string, in the loaded blocks `find_bytes` walks. `ascii` refuses a character outside it, and `encoding` or
  `ignoreCase` beside a hex `pattern` is refused.
- **An empty `find_strings` says what it searched.** Its `absence` carries `searched_strings` and
  `blocks_without_strings`, the loaded blocks holding no defined string. Its scope says that only defined strings were
  read, that text no string was defined for can sit in any block, a listed one or not, and that `find_bytes` with `text`
  reads the raw bytes of the loaded blocks. With no defined string in the program, the scope says the search is no
  evidence either way.
- **A reference names the function it sits in.** An `xrefs` row carries `from_function` and `from_function_entry`, and a
  row without them comes from outside every function. A `find_strings` row lists in `xref_functions` each function that
  references the string, once, with its entry, and counts in `xrefs_outside_functions` the references from outside every
  function.

### Fixed

- A `find_bytes` match outside every function came back with no `function` and no `function_entry`, since the transport
  leaves out a null, so it read like a match whose function was left out. Each match now says `in_function`.

## Decision drafts

### xrefs and find_strings name the function a reference sits in from one function list per reply

**Proposed (as `anchors` names a reference's function, D62).** The next question about a reference's `from` is nearly
always which function it is in, and the reply gave only the address, so a reader asked once per row. The MCP server now
resolves each `from` against the bodies of one `ListFunctionsAsync` per reply, through `FunctionIndex`, as `anchors` does.

- **What it costs, measured.** On Ghidra 12.2's own Linux `decompile` executable (3,505,696 bytes, 9,380 functions after
  analysis), on 2026-11-12, a throwaway integration test opened the file with `ToolBench.OpenAsync`, called
  `ListFunctionsAsync` three times, then on the same address timed `GetReferencesToAsync` alone against the `xrefs` tool,
  three times each. `ListFunctionsAsync` took 152 to 216 ms and building the index 19 ms. `xrefs` on the import with the
  most references, 10,219, took 150 to 193 ms against 8 to 12 ms for the references alone; on a function entry with 6
  references, 113 to 158 ms against 1 ms. The list is the added cost, about 0.15 s per reply at this size, and it grows
  with the number of functions.
- **Paid only where a row will show it.** An `xrefs` reply with no row on its page, and a `find_strings` page with no
  reference, list no functions.
- **Not chosen yet: the server fills the function in.** `getFunctionContaining` in the JVM for each reference would
  need no list, but it adds two fields to `Reference`, which every reference RPC returns, and changes the engine and the
  client. It is the way to go if a program with many more functions makes the list too slow.
- **`from_function`, not `containing_function`.** An empty `xrefs` reply already uses `containing_function` for the
  address asked about (D60, D64), and with `to` a row's function is the referrer's, not the target's.
- **`find_strings` lists the functions beside `xref_from`, not in it.** The address list reads as it did, and a string
  read twice in one function names that function once. `xrefs_outside_functions` is left out at zero, so a row with
  none reads as before.
- **D62's way on now names the function.** D62 left a cut `anchors` target to `xrefs`, "whose rows do not name the
  calling function"; they do now, and the `anchors` description says only that `xrefs` takes one address per call.

### find_strings says how many defined strings it read and which blocks hold none

**Proposed (adds to D61).** An empty `find_strings` was read as "the text is not in the program" where the text sat in
bytes Ghidra never made a string of. The search reads only defined strings, so its absence now says how many it read,
which loaded blocks hold none, and that `find_bytes` with `text` reads the bytes.

- **The list is no map of undefined text.** A block with one defined string is left out, and undefined text sits beside
  defined strings as readily as in a block with none. On Ghidra 12.2's sample
  `docs/GhidraClass/ExerciseFiles/WinhelloCPP/WinHelloCPP.exe`, driven through the MCP tools on 2026-11-12, the PE
  loader defined 16 strings in `.rsrc` (`find_strings` with no substring, addresses 0x411000 to 0x41cfff), and
  `find_bytes` with `text` "Hello" in `utf-16le` matched at 0041ccc0 in `.rsrc`, where no string is defined; the miss
  listed `Headers` and `.text`, not `.rsrc`. So the scope names no kind of text as unsearched by where it sits, and says
  that a block left out can hold such text too.
- **Only the blocks `find_bytes` walks.** The list points the caller at `find_bytes`, which skips a block that is not
  loaded, a mapped one and an uninitialized one, so the list leaves those out. On the sample
  `docs/GhidraClass/ExerciseFiles/Advanced/animals` (ELF), before this, the miss listed `.symtab` and
  `_elfSectionHeaders`, which are not loaded; `find_strings` "GCC:" found `.comment::00000000`, and `find_bytes` with
  `text` "GCC:" found nothing, naming `.comment` under `skipped_not_loaded`. After it the miss lists 24 loaded blocks and
  neither of those two. `find_strings` still reads the defined strings of a block that is not loaded.
- **Zero strings read is no answer.** With no defined string the scope says the search is no evidence either way,
  rather than the usual "does not prove the text is absent".
- **The blocks only when the search read them all.** A search cut short stopped before the later blocks, so naming
  those as holding no string would be wrong; it names none.
- **On the client too.** `StringSearch` carries both, so a caller of the library sees what the tool sees.

### find_bytes finds text, written in an encoding the caller names

**Proposed (adds to D69).** Finding text outside the defined strings meant writing its hex by hand, and UTF-16 by hand
is where a byte goes missing. `find_bytes` takes `text` and `encoding` instead of `pattern`.

- **No terminator and no byte order mark.** A string stored with a length prefix has no terminator, and a terminated
  one still matches without it.
- **`ascii` by default, refusing what it cannot write**, rather than writing a replacement byte the caller did not ask
  for. `utf-8` is there for text outside ASCII. A lone surrogate is refused for the same reason.
- **`ignoreCase` masks one bit of an ASCII letter only.** Bit 0x20 tells a letter's two cases apart and matches exactly
  those two; on any other byte it would also match a different character, such as `@` and a backquote.
- **A mix is refused, not ignored.** `pattern` and `text` together, or `encoding` or `ignoreCase` beside a hex
  `pattern`, read as if they changed the bytes searched.

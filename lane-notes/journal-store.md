# Lane notes: journal and store

What this lane leaves for the merge into CHANGELOG.md and docs/mcp/decisions.md, which it did not edit. Nothing here is
breaking: the journal format only grows, and every line already on disk reads as before.

## CHANGELOG, section 0.8.0

### What you have to change

Nothing.

### What is new

Under `#### The MCP server`:

- **A `correction` line names the slot a format 1 comment held,** which its own line did not record. Appended to the journal by
  whoever read the slot off a store that still showed it, `{"kind":"correction","of":"comment","address":…,"slot":…}` from any
  `actor`, it makes `replay_markup` put the comment in that slot as stated, where it used to guess `Eol` or, with a later comment
  there, refuse it as `slot_ambiguous`. `slot` is a comment type's name in any case. The server writes no such line. (decision
  below: a correction line names the slot a format 1 comment held)
- **A journal older than the `placement` field gets it back by an appended line.** Only an import line's `placement` is read
  when a wiped store is opened, from any `actor`; `docs/mcp/using.md` shows the line to append.

If the merge prefers it, the first item can sit under `#### What reads the markup journal or markup_history` instead, since a
reader may now meet a line of kind `correction`.

### Fixed

- An edit or a save that landed answered as a failure when the journal refused its line, on a read-only or full volume or with
  another process holding the file shut, which invited making it again. It answers as done and says what the missing line costs;
  `define_function` says it in a new `notice` field. (D22's reasoning: a missing edit line only omits.)
- A save that waited for its turn while its JVM died wrote `save_attempt` first, so the edits that went with the JVM counted as
  `save_unknown` instead of `lost`. A save on a JVM already gone writes no line and fails as any call on a dead JVM does.
  (addition to D49 below)
- A save whose `save_attempt` line the journal refused failed with the bare I/O error, which read as a save that failed on its
  way and may have half landed. It says nothing was saved, why, and to make the journal writable and save again. (addition to
  D49 below)
- A project moved to `quarantine/` whose other files could not follow left no `quarantine` line, so later opens did not name the
  folder that may hold its saved markup. The line is written before the error.
- An open of a cached project whose structure is whole and whose database Ghidra cannot read failed with Ghidra's words alone,
  such as `Unrecognized file format`, on every open. The error names the store entry's folder and says to move it out.
- Lines a session of an earlier version still wrote under the old `<aa>/` layout were all read before the flat file's, so the fold
  and the counts took them out of order. They are read among the flat file's by `ts`.
- A format 1 line whose `address` held a symbol name, such as `Loop_Start`, read back lowercased, as if it were an address. Only
  an address is put in the one spelling.

## Decision drafts

### D?? — a correction line names the slot a format 1 comment held

**Proposed (supersedes in D84: "Otherwise it goes on `Eol`", for a comment a correction names).** A format 1 comment recorded no
slot. D84 has a replay find its text in a slot (`slot_recovered`) or put it on `Eol` with `assumed`, and a later comment at the
address that does not say it replaced the text leaves it `slot_ambiguous`. Both fail a journal whose store was rebuilt after the
slot was read off it: the text is no longer anywhere to recover, and what was learned has no place to go, because no line is
rewritten.

- **A line of kind `correction`, `of: comment`, with `address` and `slot`, settles it.** The fold moves the format 1 comment
  standing at that address to the named slot, contest cleared, and a replay treats it as stated there. A correction where no
  format 1 comment stands is a record and does nothing.
- **`slot` is read as the `comment` tool reads `commentType`:** a name, in any case, kept in the server's spelling. A replay
  parses the slot ignoring case, so a second spelling kept as written would be a second edit of the same slot, and by
  default its older text would be written over the newer. A `slot` that is no name, `"1"` included, which `Enum.Parse` would
  take, is a record and settles nothing; the comment replays as a format 1 one.
- **Read from any `actor`, written by none of the server's tools.** Whoever learned the slot appends the line; the server has no
  way to learn it that a `comment` call stating the text in its slot does not already give.
- **A comment already in that slot keeps whichever of the two lines is later,** with the other's text as its past, so finding
  that text is not a conflict. Only a time both lines state puts the format 1 line after the other; in any doubt the slot's own
  line wins.

Rejected: reading the slot only from a live store (`slot_recovered`) and keeping such lines as notes. Then a journal can carry
what it learned and still replay a guess.

### Addition to D49 (one bullet, not a new entry)

- **The line costs the save when the journal refuses it.** On a read-only or full journal volume, or with another process holding
  the file shut, `save_program` sends nothing and saves nothing, since the journal must know a save may have landed before one
  can. Its error begins "Nothing was saved" and says why. **A save that waited for its turn while its JVM died writes no line**, because that JVM cannot save,
  and the line would make what went with it read as unknown instead of lost.

## Left outside this lane

- Journals kept outside this repository: a raw image whose only import line has no `placement` needs an appended
  `{"kind":"import","actor":…,"placement":{…}}` line before its store is wiped; existing `correction` lines need nothing more,
  since the fold now reads them. That data is not in this repository, and this lane does not touch it.
- `AppendReplayEditAsync` and `AppendReplayAsync` run after a replay's writes and can throw the same way an edit's line could, so
  a replay that wrote can still answer as failed when the journal refuses its line.

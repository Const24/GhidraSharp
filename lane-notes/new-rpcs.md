# Lane notes: PE resources and a project's programs

What this lane leaves for the release owner to place: lines for the 0.8.0 section of `CHANGELOG.md`, and drafts of
decision records, unnumbered. The code and the docs name each draft as "decision pending: <its title>"; numbering one
means replacing that phrase with the number.

## CHANGELOG 0.8.0

### What you have to change

#### The MCP server

- **`PersistStore.StoreEntry.ProgramName` is `string?`, and `list_store` can give a null program name.** An entry whose
  `.program` marker went is listed with no name instead of being left out, and the next open reads the name from its
  project. The change is in nullability alone, so compiled code keeps running; code that reads the record gets a nullable
  warning where it takes the name as given. (decision pending: an import counts as finished by either marker, and the
  program's name comes from its project)

### What is new

#### The client and the server

- **`ListResourcesAsync(type, id)`** reads a PE image's resource directory from program memory, not from the loader's
  markup. Each string of a string table comes with the id a program loads it by and its address; a version resource gives
  its fixed part, its string tables and its translations; any other resource gives where its data is and its size. A
  resource that cannot be read in full says why in `Error` and keeps what was read before it. A program that is not a PE
  image is an answer, not an error: `IsPortableExecutable` is false and `ExecutableFormat` names what it is. What one
  call reads of the image and the characters it replies with count against 32 MB together; past that it fails and says
  to ask for one type, or one type and id. (decision pending: resources are read from the directory in program memory, not from
  the loader's markup)
- **`ListProjectProgramsAsync(projectPath)`** lists every program in a project, in every folder, with its path, language and
  the SHA-256 of the file it was imported from. It reads the project as a view, without its lock, so a project another
  process holds open is listed too. (decision pending: ListProjectPrograms reads a project as a view, without its lock)
- **`OpenProgramAsync` takes a path in the project**, one that starts with `/`, as `ListProjectProgramsAsync` gives it, and so
  opens a program in a folder, which no bare name reached. A path that holds no program fails and says to ask
  `ListProjectPrograms`.

#### The MCP server

- **`resources`** lists a PE image's resources: a row per string of a string table, found by the id a program loads it
  by, and a version resource's fields. An empty reply carries `absence`, which says whether the program is a PE image.

### Fixed

- An MCP store entry that lost its `.program` marker was taken for an unfinished import: it went to `quarantine/`, and
  the next open re-imported and left the project's saved markup in that folder. With its `.import` record there the entry
  is whole, and the next open reads the program's name from the project and writes the marker again.

## Decision drafts

### For `docs/mcp/decisions.md`

```markdown
## D?? — an import counts as finished by either marker, and the program's name comes from its project

**Accepted (narrows D43, and rekeys D19's check).** The `.program` marker held the one fact the store kept nowhere else:
what the program inside the project is called. Losing it made a whole project read as an unfinished import, which D43
could not tell from one, so `Heal` moved it to `quarantine/`, the next open re-imported, and the markup saved in the
project stayed behind in that folder. `ListProjectPrograms` now answers the name from the project itself, and the refusal
of a changed placement (D19) is keyed on the import having finished rather than on the name.

- **Either marker says the import finished.** The import writes `.program` and then `.import`. An entry from before
  `.import` existed has the name alone, and one whose name went has the record. With neither, the import did not finish,
  and `Heal` treats it as before.
- **The name comes from the project.** With the marker gone, the next open lists the project's programs and takes the one
  whose recorded SHA-256 is the entry's, or the only one there is. A program in a folder is opened by its path. The name is
  written back as the marker. Where neither rule picks one program, the open fails and says how many the project holds.
- **`.program` is still written.** A server before this one reads only that marker and would take an entry without it for
  an unfinished import, and a store outlives the server that wrote it.
- **`StoreEntry.ProgramName` is nullable**, and `list_store` gives null for such an entry: the store says what it holds
  without starting a JVM to ask the project.
```

### For `docs/bridge/decisions.md`

```markdown
## B?? — resources are read from the directory in program memory, not from the loader's markup

**Accepted.** Ghidra's PE loader marks the resources up: a label and a data type on each, a comment naming each string's
id, a structure over a version resource and its strings copied into the program's options. All of it is made from the
bytes and can be renamed or cleared since, and a string's id would come back by parsing comment text. `ListResources`
walks the directory itself, from the header's data directory entry, in the program's memory at the image base.

- **A string is given the id a program loads it by.** The directory files strings sixteen to a block, block `n` holding
  ids `(n - 1) * 16` to `n * 16 - 1`; the reply gives each string its own id, and the MCP tool asks for the block a string's
  id is in.
- **Damage is an answer.** A resource whose data runs past its block, leaves program memory, or stands where a directory is
  carries an error and keeps what was read before it. A directory reached a second time reads as empty, and a data entry
  that a second entry leads to is decoded once: the repeat gives its address and size and says it was decoded already.
- **One call has a budget.** Directories, names and data can overlap, and every row repeats its type's name, so an image of
  a megabyte can describe gigabytes of reading and of reply: before this bound, 2000 entries leading to one 1 MB string
  block, in an image of 1.06 MB, ran a 512 MB heap out, and a server JVM exits on that. What one call reads from the
  image and the characters it replies with count against 32 MB; past it the call fails and says to ask for one type, or
  one type and id. At three UTF-8 bytes a character the reply stays under the 256 MB message limit, and an image a
  linker wrote spends about what its directory, names and decoded resources take in the file. A failure, not a cut
  list: a list cut short by size alone would read as the whole of it.
- **When the headers were not loaded**, the `.rsrc` block's start is taken for the directory. A program that is not a PE
  image says its format, with no error.
- **The reader uses no Ghidra type**, so its unit tests run on images they write.
```

```markdown
## B?? — ListProjectPrograms reads a project as a view, without its lock

**Accepted.** `OpenProgram(projectPath:)` needs a program's name, and no call said what a project holds, so every caller
carried the name: the integration fixture, `bench/GhidraSharp.Parity`, and the MCP layer in its `.program` marker. A list
taken under the project's lock would fail exactly when the question matters most, while another process has the project
open.

- **A view, as Ghidra opens another user's project.** The project data is opened read-only, which takes no lock, and
  closed before the reply; the project this JVM has open is read from its own root folder.
- **Every folder, by path.** Each program comes with its path in the project, its language id without the version Ghidra
  writes after it, and the SHA-256 of the file it was imported from, which is how the MCP layer finds its binary's program.
- **`OpenProgram` takes that path.** A name that starts with `/` is a path, since no program name holds one, and it is the
  only way to a program in a folder. A bare name is matched as before.
```

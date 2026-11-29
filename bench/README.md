# Acceptance & benchmarks

> Unit, contract and integration tests live in [`../tests/`](../tests/) and
> `../server/src/test` (run with `dotnet test` / `gradlew test`). This folder is
> the **acceptance** layer: cross-tool parity against pyghidra.

Proof that GhidraSharp gives the same output as pyghidra, which anyone can reproduce **on their own
machine in one command, with no private data**.

## One command

```sh
python bench/verify.py
```

It builds the bridge, generates its own test targets, runs the full parity harness against pyghidra
on each, and writes [`REPORT.md`](REPORT.md) with the date, the commit and the Ghidra version it ran
on. The exit code is non-zero on any real mismatch.

Flags: `--quick` (JVM only, fast), `--no-risc` (skip the clang targets), `--skip-build`.

## What you need

| Component                                                       | Needed for                                                    |
| --------------------------------------------------------------- | ------------------------------------------------------------- |
| **.NET SDK**                                                    | required — it also runs the bridge itself                     |
| **Ghidra 12.1+** (`GHIDRA_INSTALL_DIR`)                         | required — it also runs the bridge itself                     |
| the JDK in `JAVA_HOME`: **25 for Ghidra 12.2+, 21+ for 12.1.x** | required — it also runs the bridge itself                     |
| **Python + `pip install pyghidra`**                             | the vs-pyghidra baseline                                      |
| **clang / LLVM**                                                | optional — adds the ARM64 / ARM32 / RISC-V64 / x86-32 targets |

`verify.py` checks these and tells you exactly what's missing.

## No private data needed

The harness builds its own targets from tools you already have, so anyone can reproduce the
comparison:

- **JVM** — a tiny `.java` compiled with the JDK's `javac`
- **x86-64** — Ghidra's own bundled decompiler binary for your OS
- **clang targets** — [`multiarch_sample.c`](multiarch_sample.c) compiled with
  `clang -c -target <triple>` into relocatable ELF objects (no sysroot, no
  downloads); Ghidra detects the language from the ELF header

## Why this is a strong test (the oracle)

GhidraSharp and pyghidra drive the **same Ghidra** with the **same calls**, so
for any operation the bridge's output *must* equal pyghidra's, byte for byte —
anything else is a bridge bug. Each target is built into a Ghidra project, then
the same canonical dump (`functions`, `symbols`, `decompile`, `instructions`,
`xrefs_to`, `bytes`, `function_detail`, `datatypes`) is extracted via the bridge
and via pyghidra and compared by SHA-256.

The one caveat is the **decompiler**: on a small fraction of functions Ghidra's own decompiler is
nondeterministic, so running pyghidra twice on the same program disagrees with itself there. When
`decompile` differs, `verify.py` runs pyghidra a second time and judges each function alone: a function
is excused only when pyghidra's two runs differ at it and the bridge's text equals one of them, with the
same functions in all three dumps. The report names every excused address. A difference at any other
function is a mismatch, whatever pyghidra does elsewhere.

Two runs are the limit of the rule: a function that differs rarely can agree in both and pass as stable,
and a bridge difference there is reported as a mismatch, so run again before reading one as a bridge bug.
The rule is [`decompile_excuse.py`](decompile_excuse.py), which checks itself on made-up dumps each time
`verify.py` starts.

## Pieces (used by `verify.py`, or runnable by hand)

- [`GhidraSharp.Parity`](GhidraSharp.Parity/) — extract canonical dumps via the **bridge**
- [`pyghidra_extract.py`](pyghidra_extract.py) — the same dumps via **pyghidra**
- [`compare.py`](compare.py) — diff one target's two dumps, which `verify.py` leaves in `out/<target>`, and write
  each side's timings to a `REPORT.md` beside them. Only the
  single-call operations (functions, symbols, the batched decompile) compare speed like for like: the
  per-function loops make one call per function, to prove parity rather than to be called that way

## The held-project probe

[`GhidraSharp.HeldProjectView`](GhidraSharp.HeldProjectView/) is the measurement behind B33 in
[`../docs/bridge/decisions.md`](../docs/bridge/decisions.md) and D116 in [`../docs/mcp/decisions.md`](../docs/mcp/decisions.md):
one server holds a project of the x86 image the tests use, writable, and saves in a loop while a second lists the project's
programs. It asserts nothing and prints what it saw. From the repository root, after `cd server && ./gradlew writeServerArgs`:

```sh
dotnet run --project bench/GhidraSharp.HeldProjectView -- --saves 1000 --idle-lists 200 --out held-view.txt
```

`--saves` is how many saves each phase makes (200 by default), `--idle-lists` how many lists the first phase makes (100),
and `--out` writes the lines to a file as well, as they come. `GHIDRASHARP_ARGFILE` names the holder's server, as for
`GhidraSharp.Parity`. The output reads in phases:

- **A:** the holder idle and the viewer listing, so any entry the diff names was written by a list.
- **C:** the holder saving with no lister, the control for B. Two database files after a save is the holder's steady state.
- **B:** the holder saving while the viewer lists without a pause. A `third version` line is an old version whose delete
  failed, and a `short list` line a list without the program or its hash.
- **After close:** what a fresh open reads, which is what the holder saved last.

Against this repository's server every list of the held project is refused, as B33 decided, so A and B count each list as a
failure and no entry changes but the holder's own. B33's figures came from a viewer that read through Ghidra's view, which takes
no lock, as the server did before the commit that made the list take the lock. That server names no wire, which this client
refuses (B52), so build the commit before it whole outside this tree, add this program to it, and run the program there (D161):

```sh
lock=$(git log -1 --format=%h --grep="ListProjectPrograms reads under the project's lock")
view=$(mktemp -d)
git archive "$lock^" | tar -x -C "$view" && git archive HEAD bench/GhidraSharp.HeldProjectView | tar -x -C "$view"
(cd "$view/server" && ./gradlew writeServerArgs)
(cd "$view" && dotnet run --project bench/GhidraSharp.HeldProjectView -- --saves 1000)
```

These lines need the repository's full history: in a shallow clone `git log` does not find the commit, `lock` stays empty and
`git archive` fails. That commit builds with `GHIDRA_INSTALL_DIR` and `JAVA_HOME` set, as this one does, and its client, holder
and viewer are all its own. The run ends with exit code 0 after its four phases, whatever it saw.

What B33 saw is rare: one run of four, at 1000 saves, showed a third version and a short list, and the other three neither.

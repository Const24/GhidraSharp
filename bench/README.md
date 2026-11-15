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

| Component                                                                                                                           | Needed for                                                    |
| ----------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------- |
| **.NET SDK**, **Ghidra 12.1+** (`GHIDRA_INSTALL_DIR`), and the JDK it needs in `JAVA_HOME`: **25 for Ghidra 12.2+, 21+ for 12.1.x** | required — these also run the bridge itself                   |
| **Python + `pip install pyghidra`**                                                                                                 | the vs-pyghidra baseline                                      |
| **clang / LLVM**                                                                                                                    | optional — adds the ARM64 / ARM32 / RISC-V64 / x86-32 targets |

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
nondeterministic, so running pyghidra twice on the same program disagrees with itself there.
`verify.py` detects this and reports it as a Ghidra property, not a bridge difference.

## Pieces (used by `verify.py`, or runnable by hand)

- [`GhidraSharp.Parity`](GhidraSharp.Parity/) — extract canonical dumps via the **bridge**
- [`pyghidra_extract.py`](pyghidra_extract.py) — the same dumps via **pyghidra**
- [`compare.py`](compare.py) — diff one target's two dumps, and print each side's timings. Only the
  single-call operations (functions, symbols, the batched decompile) compare speed like for like: the
  per-function loops make one call per function, to prove parity rather than to be called that way

"""Face-to-face baseline for GhidraSharp.

Extracts a canonical dump of every operation the bridge exposes, computed
in-process via pyghidra with the SAME Ghidra calls the server's engine uses, in
the SAME canonical format as bench/GhidraSharp.Parity. The two dumps must be
byte-for-byte identical (same engine => same output); differences are bridge bugs.

    python bench/pyghidra_extract.py <project.gpr|dir> <out-dir>

Env: GHIDRA_INSTALL_DIR, JAVA_HOME.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path


def resolve_project(arg: str) -> tuple[str, str]:
    p = Path(arg)
    if p.suffix in (".gpr", ".rep"):
        return str(p.parent), p.stem
    if p.is_dir():
        gpr = next(p.glob("*.gpr"), None)
        if gpr is None:
            raise SystemExit(f"no .gpr project under {p}")
        return str(gpr.parent), gpr.stem
    raise SystemExit(f"not a .gpr/.rep or directory: {p}")


def b(x) -> str:
    return "true" if x else "false"


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("usage: pyghidra_extract.py <project.gpr|dir> <out-dir>", file=sys.stderr)
        return 2

    project_dir, project_name = resolve_project(argv[0])
    out = Path(argv[1])
    out.mkdir(parents=True, exist_ok=True)

    # Current (non-deprecated) pyghidra API: start() -> open_project() ->
    # program_context(). The deprecated open_program()/run_script() are avoided.
    import pyghidra
    pyghidra.start(verbose=False)
    from ghidra.app.decompiler import DecompInterface
    from ghidra.util.task import TaskMonitor

    for lock in Path(project_dir, project_name + ".rep").glob("*.lock*"):
        try:
            lock.unlink()
        except OSError:
            pass

    project = pyghidra.open_project(project_dir, project_name)
    timings: dict[str, dict] = {}

    def timed(name, fn):
        t0 = time.perf_counter()
        count = fn()
        ms = round((time.perf_counter() - t0) * 1000)
        timings[name] = {"ms": ms, "count": count}
        print(f"[py] {name}: {count} in {ms} ms")

    try:
        prog_path = next((df.getPathname() for df in project.getProjectData().getRootFolder().getFiles()
                          if df.getContentType() == "Program"), None)
        if prog_path is None:
            print("no Program in project", file=sys.stderr)
            return 3

        with pyghidra.program_context(project, prog_path) as program:
            return extract(program, out, timings, timed, DecompInterface, TaskMonitor)
    finally:
        project.close()


def extract(program, out, timings, timed, DecompInterface, TaskMonitor) -> int:
        fm = program.getFunctionManager()
        listing = program.getListing()
        memory = program.getMemory()
        refmgr = program.getReferenceManager()
        symtab = program.getSymbolTable()
        mon = TaskMonitor.DUMMY

        # An ELF loader's placeholder for an import is not a function of this program (D36).
        def is_import_placeholder(f):
            if not f.isThunk() or not f.getThunkedFunction(True).isExternal():
                return False
            block = program.getMemory().getBlock(f.getEntryPoint())
            return block is not None and not block.isInitialized()

        # Functions sorted by entry address string (matches the C# side).
        funcs = sorted(
            (f for f in fm.getFunctions(True) if not is_import_placeholder(f)),
            key=lambda f: f.getEntryPoint().toString())
        print(f"[parity/py] {program.getName()} ({program.getLanguageID()}) functions={len(funcs)}")

        def functions():
            lines = []
            for f in funcs:
                calls = ";".join(sorted(c.getName() for c in f.getCalledFunctions(mon)))
                lines.append(f"{f.getEntryPoint().toString()}\t{f.getName()}\t{f.getBody().getNumAddresses()}"
                             f"\t{f.getParameterCount()}\t{b(f.isThunk())}\t{calls}\n")
            (out / "functions.txt").write_text("".join(lines), encoding="utf-8", newline="")
            return len(funcs)

        def symbols():
            rows = []
            for s in symtab.getAllSymbols(False):
                rows.append((s.getAddress().toString(), s.getName(), str(s.getSymbolType()),
                             str(s.getSource()), b(s.isPrimary()), b(s.isGlobal())))
            rows.sort(key=lambda r: (r[0], r[1], r[2]))
            (out / "symbols.txt").write_text("".join("\t".join(r) + "\n" for r in rows),
                                             encoding="utf-8", newline="")
            return len(rows)

        def decompile():
            dec = DecompInterface()
            # The bridge configures its DecompInterface (two memory ceilings it needs to survive a
            # corpus), and a bare DecompInterface here is therefore NOT the same call. Left
            # unmatched, the same function came back as `g_table + i*4` from the bridge and
            # `DAT_00010078 + 0x1005c + i*4` here — a configuration difference read as a bridge bug.
            from ghidra.app.decompiler import DecompileOptions
            options = DecompileOptions()
            options.setMaxPayloadMBytes(50)
            options.setMaxInstructions(50_000)
            dec.setOptions(options)
            dec.openProgram(program)
            parts = []
            for f in funcs:
                res = dec.decompileFunction(f, 60, mon)
                if res and res.decompileCompleted():
                    parts.append((f.getEntryPoint().toString(), res.getDecompiledFunction().getC()))
            dec.dispose()
            parts.sort(key=lambda p: p[0])
            (out / "decompile.txt").write_text("".join(f">>> {a}\n{c}" for a, c in parts),
                                               encoding="utf-8", newline="")
            return len(parts)

        def instructions():
            lines = []
            n = 0
            for f in funcs:
                # Over the function's BODY, not the address range it spans. A body can be
                # non-contiguous, and walking entry..maxAddress swept up the alignment NOPs lying
                # between its fragments — 311 of them on one x86-64 target — which belong to no
                # function. The bridge asks for the body; asking for the range is a different
                # question, and comparing two different questions is not a parity test.
                for ins in listing.getInstructions(f.getBody(), True):
                    lines.append(f"{ins.getAddress().toString()}\t{ins.getMnemonicString()}\t{ins.toString()}\n")
                    n += 1
            (out / "instructions.txt").write_text("".join(lines), encoding="utf-8", newline="")
            return n

        def xrefs_to():
            lines = []
            n = 0
            for f in funcs:
                rows = []
                for r in refmgr.getReferencesTo(f.getEntryPoint()):
                    rows.append((r.getToAddress().toString(), r.getFromAddress().toString(),
                                 r.getReferenceType().getName()))
                rows.sort(key=lambda r: (r[1], r[2]))
                for r in rows:
                    lines.append("\t".join(r) + "\n")
                    n += 1
            (out / "xrefs_to.txt").write_text("".join(lines), encoding="utf-8", newline="")
            return n

        def read_bytes():
            lines = []
            for f in funcs:
                addr = f.getEntryPoint()
                data = bytearray()
                for i in range(16):
                    try:
                        data.append(memory.getByte(addr.add(i)) & 0xFF)
                    except Exception:
                        break
                lines.append(f"{addr.toString()}\t{data.hex().upper()}\n")
            (out / "bytes.txt").write_text("".join(lines), encoding="utf-8", newline="")
            return len(funcs)

        from ghidra.program.model.data import (Structure, Enum, TypeDef, Union, Pointer, Array,
                                                BuiltInDataType)

        def dt_kind(dt):
            if isinstance(dt, Structure):
                return "Structure"
            if isinstance(dt, Enum):
                return "Enum"
            if isinstance(dt, TypeDef):
                return "TypeDef"
            if isinstance(dt, Union):
                return "Union"
            if isinstance(dt, Pointer):
                return "Pointer"
            if isinstance(dt, Array):
                return "Array"
            if isinstance(dt, BuiltInDataType):
                return "BuiltIn"
            return "Other"

        def datatypes():
            rows = []
            it = program.getDataTypeManager().getAllDataTypes()
            while it.hasNext():
                dt = it.next()
                rows.append((dt.getPathName(), dt.getName(), dt.getDisplayName(), dt_kind(dt), str(dt.getLength())))
            rows.sort(key=lambda r: (r[0], r[1], r[3]))
            (out / "datatypes.txt").write_text("".join("\t".join(r) + "\n" for r in rows),
                                               encoding="utf-8", newline="")
            return len(rows)

        def dtname(v):
            dt = v.getDataType()
            return dt.getDisplayName() if dt is not None else ""

        def function_detail():
            lines = []
            for f in funcs:
                params = ";".join(f"{p.getName()}|{dtname(p)}|{p.getVariableStorage()}" for p in f.getParameters())
                locals_ = ";".join(f"{v.getName()}|{dtname(v)}|{v.getVariableStorage()}" for v in f.getLocalVariables())
                callers = ";".join(sorted(c.getName() for c in f.getCallingFunctions(mon)))
                rt = f.getReturnType().getDisplayName() if f.getReturnType() is not None else ""
                lines.append("\t".join([
                    f.getEntryPoint().toString(), f.getPrototypeString(True, False), rt,
                    f.getCallingConventionName() or "", b(f.hasNoReturn()), b(f.hasVarArgs()),
                    b(f.isInline()), params, locals_, callers]) + "\n")
            (out / "function_detail.txt").write_text("".join(lines), encoding="utf-8", newline="")
            return len(funcs)

        timed("functions", functions)
        timed("symbols", symbols)
        timed("decompile", decompile)
        timed("instructions", instructions)
        timed("xrefs_to", xrefs_to)
        timed("bytes", read_bytes)
        timed("function_detail", function_detail)
        timed("datatypes", datatypes)

        (out / "timings.json").write_text(json.dumps(timings, indent=2), encoding="utf-8")
        print(f"[parity/py] done -> {out}")
        return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

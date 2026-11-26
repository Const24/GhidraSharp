"""One-click verification for GhidraSharp.

Builds the bridge, generates its own test targets (no private data, no downloads),
and runs the full parity harness against pyghidra across every target it can make,
then writes bench/REPORT.md.

    python bench/verify.py            # JVM + host x86-64 (+ RISC zoo if clang is present)
    python bench/verify.py --no-risc  # skip the clang RISC zoo
    python bench/verify.py --quick    # JVM only (fast smoke)

Prerequisites (the script checks and tells you what's missing):
  required : .NET SDK (dotnet), Ghidra 12.1+ (GHIDRA_INSTALL_DIR), and in JAVA_HOME the JDK it needs:
             25 for Ghidra 12.2 and later, 21 or later for 12.1.x
  baseline : Python + `pip install pyghidra`   (for the vs-pyghidra comparison)
  optional : clang / LLVM                       (adds ARM64/ARM32/RISCV64/x86-32)

Targets are self-contained:
  - JVM     : a tiny .java compiled with the JDK's javac
  - x86-64  : Ghidra's own bundled decompiler binary for this host OS
  - RISC zoo: bench/multiarch_sample.c compiled with `clang -c -target <triple>`
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import importlib.metadata
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import decompile_excuse
from report_markdown import code, document, paragraph, table

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "bench" / "out"
ARTIFACTS = ["functions", "symbols", "decompile", "instructions",
             "xrefs_to", "bytes", "function_detail", "datatypes"]
EXE = ".exe" if os.name == "nt" else ""
# How many addresses a mismatch names; an excused address is always named.
SHOWN = 20


def fail(msg: str) -> "NoReturn":
    print(f"ERROR: {msg}", file=sys.stderr)
    sys.exit(1)


def run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True, **kw)


def tool_in_java_home(name: str) -> str | None:
    jh = os.environ.get("JAVA_HOME")
    if not jh:
        return None
    p = Path(jh) / "bin" / (name + EXE)
    return str(p) if p.is_file() else None


def find_clang() -> str | None:
    c = shutil.which("clang")
    if c:
        return c
    scoop = Path.home() / "scoop" / "apps" / "llvm" / "current" / "bin" / ("clang" + EXE)
    return str(scoop) if scoop.is_file() else None


def host_os_dir() -> str:
    s = platform.system()
    if s == "Windows":
        return "win_x86_64"
    if s == "Linux":
        return "linux_x86_64"
    if s == "Darwin":
        return "mac_arm_64" if platform.machine().lower() in ("arm64", "aarch64") else "mac_x86_64"
    return "win_x86_64"


def check_prereqs() -> tuple[str, str, str]:
    ghidra = os.environ.get("GHIDRA_INSTALL_DIR")
    java_home = os.environ.get("JAVA_HOME")
    if not ghidra or not Path(ghidra).is_dir():
        fail("set GHIDRA_INSTALL_DIR to your Ghidra installation")
    if not java_home or not Path(java_home).is_dir():
        fail("set JAVA_HOME to the JDK your Ghidra needs: 25 for 12.2 and later, 21 or later for 12.1.x")
    if not shutil.which("dotnet"):
        fail("dotnet (.NET SDK) not found on PATH")
    if not tool_in_java_home("javac"):
        fail("javac not found under JAVA_HOME (need a JDK, not a JRE)")
    try:
        import pyghidra  # noqa: F401
    except ImportError:
        fail("pyghidra not importable -- `pip install pyghidra` (needed for the baseline)")
    return ghidra, java_home, tool_in_java_home("javac")


def build() -> None:
    print("[build] dotnet build (Release) ...")
    r = run(["dotnet", "build", "GhidraSharp.slnx", "-c", "Release", "-v", "quiet"])
    if r.returncode != 0:
        fail("dotnet build failed:\n" + r.stdout + r.stderr)
    print("[build] gradle writeServerArgs ...")
    gradlew = str(ROOT / "server" / ("gradlew.bat" if os.name == "nt" else "gradlew"))
    r = subprocess.run([gradlew, "writeServerArgs", "-q", "--console=plain"],
                       cwd=ROOT / "server", text=True, capture_output=True)
    if r.returncode != 0:
        fail("gradle writeServerArgs failed:\n" + r.stdout + r.stderr)


def gen_targets(ghidra: str, javac: str, with_risc: bool, quick: bool) -> dict[str, Path]:
    work = Path(tempfile.mkdtemp(prefix="ghidrasharp_verify_"))
    targets: dict[str, Path] = {}

    # JVM: tiny .java -> .class
    java_src = work / "Hello.java"
    java_src.write_text(
        "public class Hello {\n"
        "  static int add(int a, int b) { return a + b; }\n"
        "  static long fib(int n){ long x=0,y=1; for(int i=0;i<n;i++){ long t=x+y; x=y; y=t; } return x; }\n"
        "  public static void main(String[] a){ System.out.println(add(2,3)+fib(10)); }\n"
        "}\n", encoding="utf-8")
    if subprocess.run([javac, "-d", str(work), str(java_src)]).returncode == 0:
        targets["jvm"] = work / "Hello.class"

    if quick:
        return targets

    # x86-64: Ghidra's own bundled decompiler binary for this host
    host_bin = Path(ghidra) / "Ghidra" / "Features" / "Decompiler" / "os" / host_os_dir() / ("sleigh" + EXE)
    if host_bin.is_file():
        targets["x86-64"] = host_bin

    # RISC zoo: clang -c -target <triple> on our sample .c
    if with_risc:
        clang = find_clang()
        if clang:
            triples = {
                "aarch64": "aarch64-unknown-linux-gnu",
                "arm": "armv7-unknown-linux-gnueabi",
                "riscv64": "riscv64-unknown-linux-gnu",
                "x86-32": "i386-unknown-linux-gnu",
            }
            src = ROOT / "bench" / "multiarch_sample.c"
            for label, triple in triples.items():
                obj = work / f"{label}.o"
                rc = subprocess.run([clang, "-c", "-O1", "-target", triple, str(src), "-o", str(obj)],
                                    capture_output=True).returncode
                if rc == 0 and obj.is_file():
                    targets[label] = obj
        else:
            print("[targets] clang not found -- skipping the RISC zoo (use --no-risc to silence)")
    return targets


def sha(p: Path) -> str | None:
    return hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else None


# Both return the extractor's stderr on failure, and "" on success. A side that did not run is NOT
# a difference between the two sides: for a while this harness discarded the exit code, so a broken
# extractor was reported as "DIFF: everything" and read as a bridge regression.
def extract_cs(gpr: str, outdir: Path, program: str) -> str:
    r = run(["dotnet", "run", "--project", "bench/GhidraSharp.Parity", "-c", "Release", "--no-build",
             "--", gpr, str(outdir), program])
    return "" if r.returncode == 0 else (r.stderr or r.stdout or "").strip()[-400:]


def extract_py(gpr: str, outdir: Path) -> str:
    r = subprocess.run([sys.executable, str(ROOT / "bench" / "pyghidra_extract.py"), gpr, str(outdir)],
                       cwd=ROOT, capture_output=True, text=True, env=os.environ)
    return "" if r.returncode == 0 else (r.stderr or r.stdout or "").strip()[-400:]


def verify_target(label: str, binary: Path) -> dict:
    proj = Path(tempfile.mkdtemp(prefix=f"ghs_{label}_"))
    # 1) build a project from the binary
    run(["dotnet", "run", "--project", "src/GhidraSharp.Sample", "-c", "Release", "--no-build", "--",
         "--spawn", "--create-project", str(binary), "--proj-loc", str(proj), "--proj-name", "P"])
    gpr = str(proj / "P.gpr")
    if not (proj / "P.gpr").exists():
        return {"label": label, "status": "create-failed"}

    out = OUT / label
    if out.exists():
        shutil.rmtree(out, ignore_errors=True)
    # Ghidra names the program after the file it imported; the pyghidra twin discovers it from the
    # project instead. Both must land on the same program or the comparison means nothing — which
    # holds here because each project is built from exactly one binary.
    cs_err = extract_cs(gpr, out / "cs", binary.name)
    py_err = extract_py(gpr, out / "py")
    if cs_err or py_err:
        shutil.rmtree(proj, ignore_errors=True)
        side = "bridge" if cs_err else "pyghidra"
        return {"label": label, "status": "extract-failed", "diffs": [],
                "note": f"the {side} extractor failed", "output": cs_err or py_err}

    diffs = []
    for a in ARTIFACTS:
        hc, hp = sha(out / "cs" / f"{a}.txt"), sha(out / "py" / f"{a}.txt")
        if hc is None or hc != hp:
            diffs.append(a)

    note, excused = "", []
    if diffs == ["decompile"]:
        # Ghidra's decompiler does not always repeat itself, and a second baseline run shows where. Two runs
        # are the limit: a function that flaps rarely agrees in both and reads as stable.
        if extract_py(gpr, out / "py2"):
            note = "the second baseline run failed, so no function is excused"
        else:
            excused, note = excuse_decompile(out)
            if excused:
                diffs = []

    shutil.rmtree(proj, ignore_errors=True)
    return {"label": label, "status": "ok" if not diffs else "mismatch", "diffs": diffs, "note": note, "excused": excused}


def excuse_decompile(out: Path) -> tuple[list[str], str]:
    """The addresses excused in a target whose decompile dumps differ, none unless every difference is excused, and a note."""
    dumps = [out / side / "decompile.txt" for side in ("cs", "py", "py2")]
    if not all(d.exists() for d in dumps):
        return [], "a side wrote no decompile dump, so no function is excused"
    # Bytes, not text mode: a newline translated on one side would be a difference the files do not have.
    verdict = decompile_excuse.judge(*(d.read_bytes().decode("utf-8") for d in dumps))
    if verdict.passes and verdict.excused:
        return verdict.excused, f"decompile excused at {len(verdict.excused)}, which Ghidra does not repeat: {', '.join(verdict.excused)}"

    def named(at: list[str]) -> str:
        return ", ".join(at[:SHOWN]) + (f" and {len(at) - SHOWN} more" if len(at) > SHOWN else "")

    parts = [f"{what} {named(at)}" for what, at in (
        ("differs with no excuse at", verdict.unexplained),
        ("would be excused, were every function once in every dump, at", verdict.withheld),
        ("has functions that are not once in every dump:", verdict.uneven)) if at]
    return [], "decompile " + ("; ".join(parts) or "differs outside any function")


def ghidra_version(ghidra: str) -> str:
    props = Path(ghidra) / "Ghidra" / "application.properties"
    for line in props.read_text(encoding="utf-8").splitlines():
        if line.startswith("application.version="):
            return line.split("=", 1)[1].strip()
    return "unknown"


def commit() -> str:
    head = run(["git", "rev-parse", "--short=12", "HEAD"])
    if head.returncode != 0:
        return "unknown"
    # A report from uncommitted code does not describe the commit it names; documents do not count.
    dirty = run(["git", "status", "--porcelain", "--untracked-files=no", "--", "src", "server", "proto", "bench", ":!bench/*.md"]).stdout.strip()
    return head.stdout.strip() + (" with uncommitted changes" if dirty else "")


def write_report(results: list[dict], ghidra: str) -> bool:
    all_ok = all(r["status"] == "ok" for r in results)
    excused = [r for r in results if r.get("excused")]
    verdict = ("see mismatches below" if not all_ok
               else "OK — identical to pyghidra but for the excused functions named below" if excused
               else "OK — identical to pyghidra everywhere")
    rows = []
    for r in results:
        if r["status"] == "ok":
            res = f"7/8 identical, decompile excused at {len(r['excused'])} \\*" if r.get("excused") else "8/8 identical"
        elif r["status"] == "create-failed":
            res = "could not create project"
        elif r["status"] == "extract-failed":
            res = f"EXTRACTOR FAILED — not a comparison: {r['note']}, what it printed is below"
        else:
            res = f"DIFF: {', '.join(r['diffs'])}" + (f" ({r['note']})" if r.get("note") else "")
        rows.append([r["label"], res])
    blocks = [["# Verification report"],
              paragraph("Generated by `bench/verify.py` from self-generated targets (no private data). Each target is built "
                        "into a Ghidra project, then the same canonical dump is extracted via the **bridge** and via "
                        "**pyghidra**, and compared byte-for-byte."),
              paragraph(f"Run on {datetime.datetime.now(datetime.timezone.utc):%Y-%m-%d}, commit `{commit()}`, "
                        f"Ghidra {ghidra_version(ghidra)}, pyghidra {importlib.metadata.version('pyghidra')}, "
                        f"{platform.system()} {platform.machine()}."),
              [f"**Verdict:** {verdict}"],
              table(["Target", "Result"], rows)]
    if excused:
        blocks.append(paragraph("\\* Ghidra's decompiler does not always repeat itself. A function is excused only when two "
                                "pyghidra runs differ at it and the bridge's text equals one of them, with the same functions "
                                "in all three dumps. Two runs can miss a function that differs rarely."))
        for r in excused:
            blocks.append(paragraph(f"Excused in {r['label']}: {', '.join(f'`{a}`' for a in r['excused'])}."))
    # An extractor's output is a stack trace or a log, which a table cell or prose would misread.
    for r in results:
        if r.get("output"):
            blocks.append([f"What the extractor printed for {r['label']}, at most its last 400 characters:"])
            blocks.append(code(r["output"]))
    (ROOT / "bench" / "REPORT.md").write_text(document(blocks), encoding="utf-8", newline="\n")
    return all_ok


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-risc", action="store_true", help="skip the clang RISC zoo")
    ap.add_argument("--quick", action="store_true", help="JVM only (fast smoke)")
    ap.add_argument("--skip-build", action="store_true")
    args = ap.parse_args(argv)

    wrong = decompile_excuse.self_check()
    if wrong:
        fail("the decompile excuse rule fails its self-check:\n" + "\n".join(wrong))
    ghidra, _java, javac = check_prereqs()
    if not args.skip_build:
        build()

    targets = gen_targets(ghidra, javac, with_risc=not args.no_risc, quick=args.quick)
    if not targets:
        fail("no test targets could be generated")
    print(f"[targets] {', '.join(targets)}")

    results = []
    for label, binary in targets.items():
        print(f"[verify] {label} ...")
        r = verify_target(label, binary)
        results.append(r)
        tag = "OK" if r["status"] == "ok" else r["status"].upper()
        print(f"[verify] {label}: {tag}" + (f" ({r['note']})" if r.get("note") else ""))
        if r.get("output"):
            print(r["output"])

    ok = write_report(results, ghidra)
    print(f"\n{'ALL OK' if ok else 'MISMATCHES'} -> bench/REPORT.md")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

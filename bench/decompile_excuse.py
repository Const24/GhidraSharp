"""The one excuse the parity bench makes: a function whose decompiled text Ghidra itself does not repeat.

    python bench/decompile_excuse.py   # the self-check; verify.py runs it at every start
"""
from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field

HEADER = re.compile(r"^>>> (.*)\n", re.MULTILINE)


@dataclass
class Verdict:
    """What three decompile dumps say about the functions where the bridge's text is not the first pyghidra run's."""
    excused: list[str] = field(default_factory=list)
    unexplained: list[str] = field(default_factory=list)
    # Entry points that are not in all three dumps, or are twice in one: nothing is excused while this is not empty.
    uneven: list[str] = field(default_factory=list)
    # Flaps the bridge matches, not excused only because of the uneven entry points: the report says so by name.
    withheld: list[str] = field(default_factory=list)

    @property
    def passes(self) -> bool:
        return not self.unexplained and not self.uneven


def functions(dump: str) -> tuple[dict[str, str], list[str]]:
    """A decompile dump as text by entry point, and the entry points it holds more than once."""
    parts = HEADER.split(dump)
    texts: dict[str, str] = {"": parts[0]} if parts[0] else {}
    twice = []
    for address, text in zip(parts[1::2], parts[2::2]):
        if address in texts:
            twice.append(address)
        texts[address] = text
    return texts, twice


def judge(bridge: str, first: str, second: str) -> Verdict:
    """Excuses function F only when the two pyghidra runs differ at F and the bridge's text equals one of them.

    A function that flaps says nothing about its neighbors: excusing the whole file because pyghidra disagreed
    with itself somewhere let a bridge difference at one function pass behind a flap at another.
    """
    (b, b2), (p, p2), (q, q2) = functions(bridge), functions(first), functions(second)
    shared = b.keys() & p.keys() & q.keys()
    uneven = sorted({*b2, *p2, *q2} | (b.keys() | p.keys() | q.keys()) - shared)
    verdict = Verdict(uneven=uneven)
    for address in sorted(shared):
        if b[address] == p[address]:
            continue
        flaps = p[address] != q[address]
        if not flaps or b[address] != q[address]:
            verdict.unexplained.append(address)
        elif uneven:
            verdict.withheld.append(address)
        else:
            verdict.excused.append(address)
    return verdict


def self_check() -> list[str]:
    """The rule on made-up dumps; each line returned is a case it got wrong."""
    def dump(**texts: str) -> str:
        return "".join(f">>> {address}\n{text}\n" for address, text in sorted(texts.items()))

    wrong = []
    # The bridge differs at A while pyghidra flaps at B: the flap at B must not cover A.
    v = judge(dump(A="bridge", B="x", C="same"), dump(A="py", B="x", C="same"), dump(A="py", B="y", C="same"))
    if v.passes or v.unexplained != ["A"] or v.excused:
        wrong.append(f"a bridge difference at A passed behind a pyghidra flap at B: {v}")
    # A differs between the two pyghidra runs and the bridge equals the second: excused, and by name.
    v = judge(dump(A="y", C="same"), dump(A="x", C="same"), dump(A="y", C="same"))
    if not v.passes or v.excused != ["A"]:
        wrong.append(f"a flap at A where the bridge equals one run was not excused by name: {v}")
    # A flaps, and the bridge equals neither run.
    v = judge(dump(A="z"), dump(A="x"), dump(A="y"))
    if v.passes or v.unexplained != ["A"]:
        wrong.append(f"a bridge text that neither pyghidra run gave was excused: {v}")
    # A flaps and the bridge equals one run, but the bridge lacks C: unequal sets excuse nothing.
    v = judge(dump(A="y"), dump(A="x", C="same"), dump(A="y", C="same"))
    if v.passes or v.excused or v.uneven != ["C"]:
        wrong.append(f"a flap was excused over unequal function sets: {v}")
    # The same case: A is a flap the bridge matches, so it is not called a difference with no excuse.
    if v.withheld != ["A"] or v.unexplained:
        wrong.append(f"a flap the bridge matches, over unequal function sets, was not named as one: {v}")
    # A is twice in the bridge's dump, where only its last text is compared, and the first is not pyghidra's.
    v = judge(dump(A="z") + dump(A="y"), dump(A="x"), dump(A="y"))
    if v.passes or v.excused or v.uneven != ["A"]:
        wrong.append(f"a flap was excused at a function that is twice in one dump: {v}")
    return wrong


if __name__ == "__main__":
    failures = self_check()
    for failure in failures:
        print(f"SELF-CHECK FAILED: {failure}", file=sys.stderr)
    raise SystemExit(1 if failures else 0)

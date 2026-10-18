"""Probe TPC 7.01 unit link order (link-order step).

V1 established "reverse uses order" long ago; this matrix owns
the full rule: direct uses order, swapped order, transitive
uses, unreferenced units, and where implicit System lands in
each case. Units carry distinct code sizes so MZ segments are
identifiable without a MAP file.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/linkorder_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz
from test_dosbox import parse_map


def mkunit(name, nprocs, uses=""):
    head = "\n".join(
        f"procedure P{i};" for i in range(nprocs))
    impl = "\n".join(f"procedure P{i};\nbegin\nend;" for i in range(nprocs))
    # One global per unit with a distinct-size footprint so DGROUP
    # placement is attributable: UA a word, UB a string.
    glob = "W : Word;" if name == "UA" else "S : string[40];"
    return (f"unit {name};\ninterface\n{uses}\n{head}\nvar {glob}\n"
            f"implementation\n{impl}\nbegin\nend.\n")


def mkprog(name, uses, body="begin\nend."):
    return f"program {name};\nuses {uses};\n{body}\n"


UA = mkunit("UA", 4)          # small
UB = mkunit("UB", 12)         # big (identifiable by size)
UBDEP = mkunit("UB", 12, uses="uses UA;")

CASES = {
    # name: (sources, main-name, uses, expect-note)
    "direct_AB": ({"UA": UA, "UB": UB}, "UA, UB"),
    "direct_BA": ({"UA": UA, "UB": UB}, "UB, UA"),
    "transitive": ({"UA": UA, "UB": UBDEP}, "UA, UB"),
    "unreferenced": ({"UA": UA, "UB": UB}, "UA, UB"),
}

for case, (units, uses) in CASES.items():
    body = "begin\n"
    if case != "unreferenced":
        body += "  UA.P0;\n  UB.P0;\n  UA.W := 5;\n  UB.S := 'q';\n  WriteLn(UA.W, UB.S);\n"
    else:
        body += "  UA.P0;\n  UA.W := 5;\n  WriteLn(UA.W);\n"
    body += "end."
    prog = case.upper()[:8]
    sources = dict(units)
    sources[prog] = mkprog(prog, uses, body)
    out = dosbox.compile_all("7.01", sources, timeout=600,
                               objects={"DUMMY.OBJ": b"\x00"})
    exe = out.get(prog + ".EXE")
    if exe is None:
        log = out.get(prog + ".LOG", b"").decode("latin1", "replace")
        print(f"{case}: REJECTED",
              [ln.strip() for ln in log.splitlines() if "Error" in ln][:2])
        continue
    mz = parse_mz(exe)
    segs = sorted(mz.relocation_segment_ranges())
    print(f"{case} ({uses}): cs={mz.cs:#x}")
    for s, e in segs:
        tag = "main" if s == mz.cs else ("UA?" if (e - s) * 16 < 2000 else "UB?")
        print(f"   {s:#06x} .. {e:#06x}  ({(e - s) * 16:6d} bytes)  {tag}")
    mapkey = prog + ".MAP"
    if mapkey in out:
        link_map = parse_map(out[mapkey].decode("latin1"))
        print("   MAP link order:",
              [(f"{seg:#x}", name) for seg, name in link_map.segments.items()])
        code = set(link_map.segments)
        dpubs = sorted(
            (o, nm) for (s, o), nm in link_map.publics.items()
            if s not in code)
        print("   DGROUP:", [(f"{o:#x}", nm) for o, nm in dpubs])
print("LINKORDER-PROBE-OK")

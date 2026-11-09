"""Var-parameter signedness identity (TP 7.01).

Context: OTCHLAN's main passes the default-carved ShortInt
global G0C08 and Integer global G0C12 to P55CA's recovered
`var A1: Byte` (unsigned `xor ah, ah` read) and `var A2:
Word` (store-only) slots. The row declines on kind mismatch
- but only if TPC itself enforces exact type identity for
`var` parameters of equal width.
Question: does TPC reject a ShortInt actual for a `var
Byte` slot (and the three sibling crossings), while the
matching kinds compile?
Cases:
  S1 ShortInt actual to var Byte (expect mismatch)
  S2 Byte actual to var ShortInt (expect mismatch)
  S3 Integer actual to var Word (expect mismatch)
  S4 Word actual to var Integer (expect mismatch)
  S5 Byte actual to var Byte (control, expect ok)
  S6 Integer actual to var Integer (control, expect ok)
PASS: S1..S4 mismatch, S5/S6 compile.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/varsign_probe.py
"""
import sys
sys.path.insert(0, "tests")
from tpdecomp import dosbox

HDR = "program %s;\n"
Q = ("procedure Q(var X: %s);\nbegin\n  X := 0;\nend;\n")
MAIN = "begin\n  Q(G);\nend.\n"

CASES = {
    "S1": HDR % "S1" + "var G: ShortInt;\n" + Q % "Byte" + MAIN,
    "S2": HDR % "S2" + "var G: Byte;\n" + Q % "ShortInt" + MAIN,
    "S3": HDR % "S3" + "var G: Integer;\n" + Q % "Word" + MAIN,
    "S4": HDR % "S4" + "var G: Word;\n" + Q % "Integer" + MAIN,
    "S5": HDR % "S5" + "var G: Byte;\n" + Q % "Byte" + MAIN,
    "S6": HDR % "S6" + "var G: Integer;\n" + Q % "Integer" + MAIN,
}

EXPECTED = {"S1": "mismatch", "S2": "mismatch", "S3": "mismatch",
            "S4": "mismatch", "S5": "ok", "S6": "ok"}


if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CASES, timeout=240)
    good = True
    for name in CASES:
        got = "ok" if name + ".EXE" in out else "mismatch"
        ok = got == EXPECTED[name]
        print(name, got, "PASS" if ok else "FAIL")
        good = good and ok
    sys.exit(0 if good else 1)

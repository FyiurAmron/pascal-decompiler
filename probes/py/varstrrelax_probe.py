"""Var-string checking directive `{$V-}` (TP 7.01).

Context: OTCHLAN passes the string[100] global G0142 to
P5EBF's provably open `var` parameter (A3's own assign
closes at maxlen 0xFF), which VS1 proves TPC rejects
under default settings - yet the game exists and runs.
Question: does `{$V-}` accept a sized actual for an open
`var string` slot, and are the call bytes identical to
the open-actual shape (no extra check code)?
Cases:
  V1 {$V-} G80 to var s: string (expect ok)
  V2 {$V+} G80 to var s: string (expect mismatch)
  V3 {$V-} G80 to var s: string, callee assigns s
     (expect ok; call bytes vs V4)
  V4 {$V+} G open to var s: string (control shape)
PASS: V1/V3 compile, V2 mismatches, and V3's call bytes
equal V4's modulo addresses.
Run: TMPDIR=build/tmp PYTHONPATH=. python3 probes/py/varstrrelax_probe.py
"""
import sys
sys.path.insert(0, "tests")
from tpdecomp import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

HDR = "program %s;\n%s\n"
VARS = "var G80: string[80];\nvar G: string;\n"
Q = ("procedure Q(var s: string);\nbegin\n  s := 'x';\nend;\n")

CASES = {
    "V1": HDR % ("V1", "{$V-}") + VARS + Q
          + "begin\n  Q(G80);\nend.\n",
    "V2": HDR % ("V2", "{$V+}") + VARS + Q
          + "begin\n  Q(G80);\nend.\n",
    "V3": HDR % ("V3", "{$V-}") + VARS + Q
          + "begin\n  G80 := 'qv';\n  Q(G80);\nend.\n",
    "V4": HDR % ("V4", "{$V+}") + VARS + Q
          + "begin\n  G := 'qv';\n  Q(G);\nend.\n",
}

EXPECTED = {"V1": "ok", "V2": "mismatch", "V3": "ok", "V4": "ok"}


def call_bytes(exe):
    """Normalized setup+call raws for the one near call (to Q)."""
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    body = list(disassemble(seg, 0, set()))
    for n, ins in enumerate(body):
        if ins.mnemonic != "call" or ins.raw[:1] != b"\xe8":
            continue
        setup = body[max(0, n - 3):n + 1]
        norm = []
        for ins in setup:
            raw = ins.raw.hex()
            if ins.raw[:1] == b"\xbf":
                raw = "bfXXXX"
            elif ins.raw[:1] == b"\xe8":
                raw = "e8XXXX"
            norm.append(raw)
        return norm
    return None


if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CASES, timeout=240)
    good = True
    for name in CASES:
        got = "ok" if name + ".EXE" in out else "mismatch"
        ok = got == EXPECTED[name]
        print(name, got, "PASS" if ok else "FAIL")
        good = good and ok
    if good:
        w3 = call_bytes(out["V3.EXE"])
        w4 = call_bytes(out["V4.EXE"])
        print("V3:", w3)
        print("V4:", w4)
        same = w3 == w4 and w3 is not None
        print("call bytes identical modulo addresses:",
              "PASS" if same else "FAIL")
        good = same
    sys.exit(0 if good else 1)

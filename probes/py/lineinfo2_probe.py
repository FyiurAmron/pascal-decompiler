"""Probe TPC line-table overhead attribution (LINEINFO2).

Isolates frame/stack-check code attribution: single statement,
framed (local var), $S- (no stack check), call-bearing. Each
case dumps the line section beside its source lines.

Run: python3 probes/py/lineinfo2_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.tpu import parse_tpu

HDR = "unit ULI;\ninterface\nvar A, B, C: Integer;\nprocedure P;\nimplementation\n"
ONE = HDR + "procedure P;\nbegin\n  A := 1;\nend;\nbegin\nend.\n"
FRAMED = HDR + ("procedure P;\nvar L: Integer;\nbegin\n  L := 1;\n"
                "  A := L;\nend;\nbegin\nend.\n")
NOSTACK = "{$S-}\n" + HDR + ("procedure P;\nbegin\n  A := 1;\n  B := 2;\n"
                             "end;\nbegin\nend.\n")
CALL = HDR + ("procedure P;\nbegin\n  A := 1;\n  P;\nend;\nbegin\n"
              "  P;\nend.\n")


def dump(tag, src):
    print(f"===== {tag} ({len(src.splitlines())} src lines) =====")
    for n, line in enumerate(src.splitlines(), 1):
        print(f"  {n:>3}: {line}")
    out = dosbox.compile_all("7.01", {"ULI": src})
    assert "ULI.TPU" in out, out.get("ULI.LOG", b"")[:300]
    raw = out["ULI.TPU"]
    t = parse_tpu(raw)
    h = t.hdr
    sec = raw[h["line_count"]:h["sym_size"]]
    print(f"  count+table {len(sec)} bytes: {sec.hex(' ')}")
    for b in t.blocks:
        print(f"  code block {b.index}: {len(b.code)} bytes "
              f"{bytes(b.code).hex(' ')}")


if __name__ == "__main__":
    for tag, src in (("ONE", ONE), ("FRAMED", FRAMED),
                     ("NOSTACK", NOSTACK), ("CALL", CALL)):
        dump(tag, src)
    print("LINEINFO2-PROBE-OK")

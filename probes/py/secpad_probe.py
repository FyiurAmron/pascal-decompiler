"""Probe TPC var-section size rule for odd member totals (SECPAD).

SECPAD: a unit with ShortInt sections of 1/2/3/13/14 members plus a
mixed 3-byte section compiles under default, $A+ and $A-; the probe
reads each TPU var-block size back. Decides whether an explicit pad
cell is ever needed to reproduce a block size (PRZEDM block 11 holds
13 ShortInts in 14 bytes with no pad in the original source).

Run: python3 probes/py/secpad_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.tpu import parse_tpu

TEMPLATE = """unit USEC;
interface
%s
var S1: ShortInt;
var A, B: ShortInt;
var C, D, E: ShortInt;
var F: array[0..12] of ShortInt;
var G: array[0..13] of ShortInt;
var W: Integer;
var X: ShortInt;
implementation
end.
"""


def block_sizes(tpu_bytes):
    return [v.size for v in parse_tpu(tpu_bytes).var_blocks]


if __name__ == "__main__":
    for version in ("7.01", "7.0"):
        for tag, directive in (("default", ""), ("A+", "{$A+}"),
                               ("A-", "{$A-}")):
            src = TEMPLATE % directive
            out = dosbox.compile_all(version, {"USEC": src})
            assert "USEC.TPU" in out, (version, tag,
                                       out.get("USEC.LOG", b"")[:300])
            print(version, tag, block_sizes(out["USEC.TPU"]))
    print("SECPAD-PROBE-OK")

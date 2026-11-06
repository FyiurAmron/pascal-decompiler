"""Probe TPU var-block grouping (VSEC1-VSEC4).

VSEC1 (one var section, two declarations) vs VSEC2 (two var
sections, one declaration each) decides per-section vs
per-declaration packing; VSEC3 checks a 12-Integer block sizes 24;
VSEC4 mimics three PRZEDM blocks. Run under 7.01 and 7.0.

Run: python3 probes/py/varsec_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.tpu import parse_tpu

VSEC1 = """unit V1;
interface
var
  A, B: Integer;
  C, D: Integer;
implementation
end.
"""

VSEC2 = """unit V2;
interface
var A, B: Integer;
var C, D: Integer;
implementation
end.
"""

VSEC3 = """unit V3;
interface
var MMIECZ, MIECHO2, PRZED, MTARCZA, SERCE, DYPLOM, FAJKA, MAD, SIL, ZRE, MBUTELKA, PRA: Integer;
implementation
end.
"""

VSEC4 = """unit V4;
interface
var MMIECZ, MIECHO2: Integer;
var FORSA, PRZEPUSTKA: LongInt;
var DZIECKO, WARIAT: ShortInt;
implementation
end.
"""


def blocks(version, name, src):
    out = dosbox.compile_all(version, {name: src})
    assert name + ".TPU" in out, (version, out.get(name + ".LOG", b"")[:300])
    t = parse_tpu(out[name + ".TPU"])
    return [v.size for v in t.var_blocks]


if __name__ == "__main__":
    for version in ("7.01", "7.0"):
        b1 = blocks(version, "V1", VSEC1)
        b2 = blocks(version, "V2", VSEC2)
        b3 = blocks(version, "V3", VSEC3)
        b4 = blocks(version, "V4", VSEC4)
        print(version, "VSEC1:", b1, "VSEC2:", b2, "VSEC3:", b3, "VSEC4:", b4)
        assert b1 == [8], (version, b1)
        assert b2 == [4, 4], (version, b2)
        assert b3 == [24], (version, b3)
        assert b4 == [4, 8, 2], (version, b4)
    print("VSEC-PROBE-OK")

"""Probe which accesses compile alike for a Byte flag and a Boolean one.

Hypothesis: storing 0 or 1 and testing against 0 have the bytes of False,
True, `not B` and `B`, alone and in short-circuit conditions. Comparing with
1 and storing a comparison do not.

Cases: false, true, set, clear, one, and, or, until, while, store, cast.
TPC 7.01 and 7.0.

Run: python3 probes/py/boolean_flag_probe.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
import emu
from tpdecomp.tpu import parse_tpu

CASES = {
    "false": ("F := 0;", "F := False;"),
    "true": ("F := 1;", "F := True;"),
    "set": ("if F <> 0 then W := 1;", "if F then W := 1;"),
    "clear": ("if F = 0 then W := 1;", "if not F then W := 1;"),
    "one": ("if F = 1 then W := 1;", "if F then W := 1;"),
    "notone": ("if F <> 1 then W := 1;", "if not F then W := 1;"),
    "and": ("if (F <> 0) and (W = 3) then W := 1;", "if (F) and (W = 3) then W := 1;"),
    "andnot": ("if (W = 3) and (F = 0) then W := 1;", "if (W = 3) and (not F) then W := 1;"),
    "or": ("if (F <> 0) or (W = 3) then W := 1;", "if (F) or (W = 3) then W := 1;"),
    "ornot": ("if (W = 3) or (F = 0) then W := 1;", "if (W = 3) or (not F) then W := 1;"),
    "until": ("repeat Inc(W); until F <> 0;", "repeat Inc(W); until F;"),
    "untilnot": ("repeat Inc(W); until F = 0;", "repeat Inc(W); until not F;"),
    "while": ("while F <> 0 do Inc(W);", "while F do Inc(W);"),
    "store": ("Boolean(G) := F = 0;", "Boolean(G) := not F;"),
    "cast": ("W := F;", "W := Byte(F);"),
}


def unit(name, kind, body):
    return (f"unit {name};\ninterface\nprocedure P;\nimplementation\n"
            f"var F: {kind}; G: Byte; W: Word;\nprocedure P;\nbegin\n  {body}\nend;\nend.\n")


if __name__ == "__main__":
    for version in ("7.01", "7.0"):
        units = {}
        for n, (byte, flag) in enumerate(CASES.values()):
            units[f"B{n:02d}"] = unit(f"B{n:02d}", "Byte", byte)
            units[f"F{n:02d}"] = unit(f"F{n:02d}", "Boolean", flag)
        out = emu.compile_all(version, units)
        for n, case in enumerate(CASES):
            tpus = [out.get(f"{side}{n:02d}.TPU") for side in "BF"]
            code = [parse_tpu(tpu).blocks[0].code if tpu else None for tpu in tpus]
            print(f"{version} {case:9} {None not in code and code[0] == code[1]}")

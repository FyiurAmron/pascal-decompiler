"""Probe record field packing under default directives (R1/R2).

R1: record {B0: ShortInt; W1: Integer; B3: ShortInt; W4: Integer} with
distinct immediates - packed targets run X,X+1,X+3,X+4 while aligned
targets pad after the bytes. R2 adds a LongInt at a 2-mod-4 offset
(packed X+6 vs dword-aligned X+8).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/recpack_probe.py
"""
import re
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz

UNIT = """unit U1;
interface
var R: record
  B0: ShortInt;
  W1: Integer;
  B3: ShortInt;
  W4: Integer;
  L6: LongInt;
end;
implementation
begin
  R.B0 := $11;
  R.W1 := $2222;
  R.B3 := $33;
  R.W4 := $4444;
  R.L6 := $55555555;
end.
"""

PROG = """program R1;
uses U1;
begin
end.
"""


def byte_moves(image, imm):
    return [m.start() for m in
            re.finditer(b"\xc6\x06.." + imm.to_bytes(1, "little"), image)]


def word_moves(image, imm):
    return [m.start() for m in
            re.finditer(b"\xc7\x06.." + imm.to_bytes(2, "little"), image)]


if __name__ == "__main__":
    for version in ("7.01", "7.0"):
        out = dosbox.compile_all(version, {"U1": UNIT, "R1": PROG})
        if "R1.EXE" not in out:
            print(version, "COMPILE-FAIL:",
                  out.get("R1.LOG", b"").decode("latin1").splitlines()[:3])
            sys.exit(1)
        image = bytes(parse_mz(out["R1.EXE"]).image)
        b0 = byte_moves(image, 0x11)
        w1 = word_moves(image, 0x2222)
        b3 = byte_moves(image, 0x33)
        w4 = word_moves(image, 0x4444)
        assert len(b0) == len(w1) == len(b3) == len(w4) == 1, \
            (version, b0, w1, b3, w4)
        t = [int.from_bytes(image[m + 2:m + 4], "little")
             for m in (b0[0], w1[0], b3[0], w4[0])]
        print(version, "R1 targets:", [f"{x:04X}" for x in t])
        assert [x - t[0] for x in t] == [0, 1, 3, 4], (version, t)
        l6 = word_moves(image, 0x5555)
        print(version, "R2 long moves:", l6)
        assert len(l6) == 2, (version, l6)
        lt = sorted(int.from_bytes(image[m + 2:m + 4], "little") - t[0]
                    for m in l6)
        assert lt == [6, 8], (version, lt)
    print("R1-PROBE-OK")

"""Probe absolute-overlay declaration forms (A1a/A1b).

A1a (positive): `W0: Word absolute V;` aliases offset 0 - the byte move
into V[0] and the word move into W0 must share the target.
A1b (negative): indexed `W2: Word absolute V[2];` is rejected (Error 85),
so overlays cannot reach nonzero offsets; records cover that instead.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/absoverlay_probe.py
"""
import re
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz

UNIT_A1A = """unit U1;
interface
var V: array[0..17] of Byte;
implementation
var W0: Word absolute V;
begin
  V[0] := $77;
  W0 := $1111;
end.
"""

UNIT_A1B = """unit U1;
interface
var V: array[0..17] of Byte;
implementation
var W2: Word absolute V[2];
begin
  W2 := $2222;
end.
"""

PROG = """program A1;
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
        out = dosbox.compile_all(version, {"U1": UNIT_A1A, "A1": PROG})
        assert "A1.EXE" in out, \
            (version, out.get("A1.LOG", b"")[:200])
        image = bytes(parse_mz(out["A1.EXE"]).image)
        b0 = byte_moves(image, 0x77)
        w0 = word_moves(image, 0x1111)
        assert len(b0) == len(w0) == 1, (version, b0, w0)
        t0 = int.from_bytes(image[b0[0] + 2:b0[0] + 4], "little")
        t1 = int.from_bytes(image[w0[0] + 2:w0[0] + 4], "little")
        print(version, f"A1a targets {t0:04X} {t1:04X}")
        assert t0 == t1, (version, t0, t1)
        out = dosbox.compile_all(version, {"U1": UNIT_A1B, "A1": PROG})
        assert "A1.EXE" not in out, version
        log = out.get("U1.LOG", b"").decode("latin1")
        errs = [ln for ln in log.splitlines() if "Error" in ln]
        print(version, "A1b:", errs)
        assert "Error 85" in log, (version, log[:300])
    print("A1-PROBE-OK")

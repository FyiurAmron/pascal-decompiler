"""Probe 7.01 edge spellings: +/-2, long-plus-integer (cwd vs xor)."""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

ARTOP2 = """program ARTOP2;
var
  W, A: Word;
  I, J: Integer;
  L: LongInt;
begin
  W := A + 2;
  W := A - 2;
  L := L + I;
  L := L - J;
  L := L + A;
end.
"""
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"ARTOP2": ARTOP2})
    if "ARTOP2.EXE" not in out:
        print("FAILED", out.get("ARTOP2.LOG", b"").decode("latin1"))
        raise SystemExit(1)
    mz = parse_mz(out["ARTOP2.EXE"])
    lo, hi = main_segment(mz)
    started = False
    for i in disassemble(bytes(mz.image[lo:hi]), 0, set()):
        if not started:
            if i.raw.hex() == "31c0" or (i.mnemonic == "mov" and i.raw[:1] in (b"\xa3", b"\xc7")):
                started = True
            else:
                continue
        print("  %04X %-22s %s" % (i.addr, i.raw.hex(" "), i.text))

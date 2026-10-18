"""Probe 7.01 mixed-dest/src const forms (expression step 3).

ARTOP3 proved var-var mixing widens to 32-bit while const
operands never do. ARTOP4 closes the inc/dec gap: dest/src of
different kinds with a 1/2/200 constant.
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
ARTOP4 = """program ARTOP4;
var
  W1: Word;
  I1: Integer;
begin
  W1 := I1 + 1;
  W1 := I1 - 1;
  W1 := I1 + 2;
  I1 := W1 + 1;
  W1 := I1 + 200;
  I1 := W1 - 200;
end.
"""
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"ARTOP4": ARTOP4})
    if "ARTOP4.EXE" not in out:
        print("FAILED", out.get("ARTOP4.LOG", b"").decode("latin1"))
        raise SystemExit(1)
    mz = parse_mz(out["ARTOP4.EXE"])
    lo, hi = main_segment(mz)
    started = False
    for i in disassemble(bytes(mz.image[lo:hi]), 0, set()):
        if not started:
            if i.raw.hex() == "31c0" or (i.mnemonic == "mov" and i.raw[:1] in (b"\xa3", b"\xc7")):
                started = True
            else:
                continue
        print("  %04X %-22s %s" % (i.addr, i.raw.hex(" "), i.text))

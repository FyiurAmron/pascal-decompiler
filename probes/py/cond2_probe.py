"""Probe 7.01 condition edge spellings (control-flow step 2).

COND1 proved the polarity table and the je-over-jmp far
lowering. COND2 closes the encoding gaps the game needs:
imm8-vs-imm16 selection for 226/255/-30/-200 (`83` truncates,
`81` does not - which spellings reproduce the game's
`83 3e .. e2` bytes?), reg-mem relationals (`if I1 > I2`),
and reg-mem inequality.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/cond2_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

COND2 = """program COND2;
var
  W1, W2: Word;
  I1, I2: Integer;
begin
  if W1 = 226 then WriteLn('a');
  if W1 = 255 then WriteLn('b');
  if I1 = -30 then WriteLn('c');
  if I1 = -200 then WriteLn('d');
  if I1 > I2 then WriteLn('e');
  if W1 > W2 then WriteLn('f');
  if I1 < I2 then WriteLn('g');
  if W1 <> W2 then WriteLn('h');
  if I1 = -10 then WriteLn('i');
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"COND2": COND2})
    if "COND2.EXE" not in out:
        print("FAILED", out.get("COND2.LOG", b"").decode("latin1"))
        raise SystemExit(1)
    mz = parse_mz(out["COND2.EXE"])
    lo, hi = main_segment(mz)
    started = False
    for i in disassemble(bytes(mz.image[lo:hi]), 0, set()):
        if not started:
            if i.mnemonic in ("cmp", "mov") and not i.reloc:
                started = True
            else:
                continue
        print("  %04X %-22s %s" % (i.addr, i.raw.hex(" "), i.text))
        if i.addr > 0x120:
            break

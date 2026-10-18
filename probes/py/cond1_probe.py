"""Probe 7.01 if-condition lowering (control-flow step 1).

COND1 compiles equality and relational conditions over Word and
Integer operands, var-var and var-const, plus one far then-block
(200+ bytes) to see whether TPC skips it with a near conditional
(6 bytes) or the je-over-jmp pair (5 bytes) the game shows 36
times. Only lowerings byte-identical to game headers become
recognizers.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/cond1_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

PADS = "\n".join(f"  W1 := {100 + i};" for i in range(40))
COND1 = f"""program COND1;
var
  W1, W2: Word;
  I1, I2: Integer;
begin
  if W1 = 14 then WriteLn('a');
  if W1 <> 14 then WriteLn('b');
  if I1 = 14 then WriteLn('c');
  if W1 = W2 then WriteLn('d');
  if W1 > 14 then WriteLn('e');
  if W1 >= 14 then WriteLn('f');
  if W1 < 14 then WriteLn('g');
  if W1 <= 14 then WriteLn('h');
  if I1 > 14 then WriteLn('i');
  if I1 >= 14 then WriteLn('j');
  if I1 < 14 then WriteLn('k');
  if I1 <= 14 then WriteLn('l');
  if W1 = 14 then begin
{PADS}
  end;
end.
"""

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"COND1": COND1})
    if "COND1.EXE" not in out:
        print("FAILED", out.get("COND1.LOG", b"").decode("latin1"))
        raise SystemExit(1)
    mz = parse_mz(out["COND1.EXE"])
    lo, hi = main_segment(mz)
    started = False
    for i in disassemble(bytes(mz.image[lo:hi]), 0, set()):
        if not started:
            if i.mnemonic == "cmp" and not i.reloc:
                started = True
            else:
                continue
        print("  %04X %-22s %s" % (i.addr, i.raw.hex(" "), i.text))
        if i.addr > 0x260:
            break

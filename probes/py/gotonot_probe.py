"""Probe 7.01 negated-goto lowering in a far procedure (Crt step).

1BC4's tune loop is `call KeyPressed; or al,al; jne EXIT-fwd
(short, exactly over the jmp); jmp TOP-back` (near) - matched
by neither repeat (`je`-back) nor while-break (trampoline) nor
plain `if/goto` (`je`-over). TPC keys the over-jump off the
condition's falseness: for `if not KeyPressed then goto TOP`
false means pressed (al<>0), so the over-jump is `jne` - the
game bytes exactly. This compiles that form and proves it.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/gotonot_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

GOTONOT = """program GOTONOT;
uses Crt;
var
  W: Word;
procedure P;
label
  L1, L2;
begin
L1:
  W := W + 1;
  if not KeyPressed then goto L1;
L2:
  NoSound;
end;
begin
  P;
end.
"""

out = dosbox.compile_all("7.01", {"GOTONOT": GOTONOT}, timeout=600)
exe = out.get("GOTONOT.EXE")
if exe is None:
    log = out.get("GOTONOT.LOG", b"").decode("latin1", "replace")
    print("REJECTED", [line.strip() for line in log.splitlines()
                       if "Error" in line][:2] or log[-300:])
    raise SystemExit(1)
mz = parse_mz(exe)
lo, hi = main_segment(mz)
code = bytes(mz.image[lo:hi])
insns = disassemble(code, 0, set())
kinds = [ins.mnemonic for ins in insns]
# `call; or al, al; jne over (short); jmp back (near)`.
for at in range(len(insns) - 4):
    if kinds[at:at + 4] == ["lcall", "or", "jne", "jmp"]:
        over, back = insns[at + 2], insns[at + 3]
        assert over.branch_target == back.end, \
            f"jne does not land past the jmp: {over.text} vs {back.end:04X}"
        assert back.branch_target is not None \
            and back.branch_target < back.addr, "jmp must go back"
        assert len(over.raw) == 2 and over.raw[:1] == b"\x75", \
            f"over-jump not short jne: {over.raw.hex()}"
        # Back-jump width follows distance (short here, near E9
        # in the game at 0xD9 - past TPC's shortening range).
        assert back.raw[:1] in (b"\xe9", b"\xeb"), \
            f"back jump not a jmp: {back.raw.hex()}"
        print(f"over: {over.text} | back: {back.text}")
        print("GOTONOT green")
        break
else:
    print("no lcall/or/jne/jmp shape in probe")
    raise SystemExit(1)

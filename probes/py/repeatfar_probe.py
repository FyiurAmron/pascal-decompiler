"""Probe 7.01 far repeat-until-KeyPressed lowering (Crt step).

1BC4's tune loop plays ~220 bytes of scales until a keypress:
`call KeyPressed; or al,al; jne EXIT-fwd (short, exactly over
the jmp); jmp TOP-back` (near). TPC's short `repeat..until`
is `je`-back (probe REP1), but a body past the short-jump
range cannot close that way - the exit must jump forward over
a near back-jump. This compiles a >200-byte repeat body and
proves TPC emits exactly the game template.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/repeatfar_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

PADS = "\n".join(f"    W := W + {100 + i};" for i in range(30))
RPTFAR = f"""program RPTFAR;
uses Crt;
var
  W: Word;
procedure P; far;
begin
  repeat
{PADS}
  until KeyPressed;
  NoSound;
end;
begin
  P;
end.
"""

out = dosbox.compile_all("7.01", {"RPTFAR": RPTFAR}, timeout=600)
exe = out.get("RPTFAR.EXE")
if exe is None:
    log = out.get("RPTFAR.LOG", b"").decode("latin1", "replace")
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
            f"jne does not land past the jmp: {over.text}"
        assert back.branch_target is not None \
            and back.branch_target < back.addr, "jmp must go back"
        assert len(over.raw) == 2 and over.raw[:1] == b"\x75", \
            f"exit not short jne: {over.raw.hex()}"
        assert back.raw[:1] == b"\xe9", \
            f"back jump not near: {back.raw.hex()}"
        print(f"exit: {over.text} | back: {back.text}")
        print("RPTFAR green")
        break
else:
    print("no lcall/or/jne/jmp shape in probe")
    raise SystemExit(1)

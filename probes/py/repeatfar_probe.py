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
RPTFARNE = f"""program RPTFARNE;
uses Crt;
var
  W: Word;
procedure P; far;
begin
  repeat
{PADS}
  until not KeyPressed;
  NoSound;
end;
begin
  P;
end.
"""

out = dosbox.compile_all("7.01", {"RPTFAR": RPTFAR, "RPTFARNE": RPTFARNE},
                         timeout=600)
for _prog, _over in (("RPTFAR", "jne"), ("RPTFARNE", "je")):
    exe = out.get(_prog + ".EXE")
    if exe is None:
        log = out.get(_prog + ".LOG", b"").decode("latin1", "replace")
        print("REJECTED", [line.strip() for line in log.splitlines()
                           if "Error" in line][:2] or log[-300:])
        raise SystemExit(1)
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    code = bytes(mz.image[lo:hi])
    insns = disassemble(code, 0, set())
    kinds = [ins.mnemonic for ins in insns]
    # `call; or al, al; jcc over (short); jmp back (near)`.
    want = ["lcall", "or", _over, "jmp"]
    for at in range(len(insns) - 4):
        if kinds[at:at + 4] == want:
            over, back = insns[at + 2], insns[at + 3]
            assert over.branch_target == back.end, \
                f"{_over} does not land past the jmp: {over.text}"
            assert back.branch_target is not None \
                and back.branch_target < back.addr, "jmp must go back"
            assert len(over.raw) == 2, \
                f"exit not short: {over.raw.hex()}"
            assert back.raw[:1] == b"\xe9", \
                f"back jump not near: {back.raw.hex()}"
            from tpdecomp.disasm import repeat_bool_far_end
            got = repeat_bool_far_end(insns, at)
            assert got is not None and got[4] == _over, got
            print(f"exit: {over.text} | back: {back.text}")
            print(f"{_prog} green")
            break
    else:
        print(f"no lcall/or/{_over}/jmp shape in probe")
        raise SystemExit(1)

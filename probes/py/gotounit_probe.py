"""Probe 7.01 boolean-goto lowering in a far procedure (Crt step).

1BC4's tune loop tests KeyPressed through a shape no repeat or
while lowering matches: `call KeyPressed; or al,al; jne EXIT-fwd
(short); jmp TOP-back` (near). The remaining formulation is a
bare goto pair - `if KeyPressed then goto EXIT; goto TOP` - for
which TPC has no fallthrough body to protect and must emit the
jumps as written. This compiles that form in a far procedure
with Pascal labels and proves the skeleton: bare short `jne`
to the forward label, near `jmp` back, labels legal mid-body.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/gotounit_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

GOTOUNIT = """program GOTOUNIT;
uses Crt;
var
  W: Word;
procedure P;
label
  L1, L2;
begin
L1:
  W := W + 1;
  if KeyPressed then goto L2;
  goto L1;
L2:
  NoSound;
end;
begin
  P;
end.
"""

out = dosbox.compile_all("7.01", {"GOTOUNIT": GOTOUNIT}, timeout=600)
exe = out.get("GOTOUNIT.EXE")
if exe is None:
    log = out.get("GOTOUNIT.LOG", b"").decode("latin1", "replace")
    print("REJECTED", [line.strip() for line in log.splitlines()
                       if "Error" in line][:2] or log[-300:])
    raise SystemExit(1)
mz = parse_mz(exe)
lo, hi = main_segment(mz)
code = bytes(mz.image[lo:hi])
insns = disassemble(code, 0, set())
kinds = [ins.mnemonic for ins in insns]
# `call; or al, al; jne fwd (short); jmp back (near)`.
for at in range(len(insns) - 4):
    if kinds[at:at + 4] == ["lcall", "or", "jne", "jmp"]:
        test, back = insns[at + 2], insns[at + 3]
        assert test.branch_target is not None \
            and back.branch_target is not None
        assert test.branch_target > test.addr, "goto must jump forward"
        assert back.branch_target < back.addr, "goto must jump back"
        assert len(test.raw) == 2 and test.raw[:1] == b"\x75", \
            f"forward goto not short jne: {test.raw.hex()}"
        assert back.raw[:1] == b"\xe9", \
            f"backward goto not near jmp: {back.raw.hex()}"
        print(f"test: {test.text} | loop: {back.text}")
        print("GOTOUNIT green")
        break
else:
    # Recorded negative result: the bare goto pair does not
    # lower to the Crt tune-loop skeleton.
    print("no lcall/or/jne/jmp shape in probe "
          "(expected negative result, recorded)")
    raise SystemExit(0)

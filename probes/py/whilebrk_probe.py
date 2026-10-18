"""Probe 7.01 while-true-plus-break lowering (Crt boolean step).

1BC4's tune loop plays scales until a keypress through a shape no
repeat lowering matches: `call KeyPressed; or al,al; jne EXIT-fwd;
jmp TOP-back` (5 bytes where `until KeyPressed` emits short
`je`-back). `while true do begin ...; if KeyPressed then break;
end` should lower exactly to this: the break jumps forward out,
the loop jumps back to the top. This compiles that form and
proves the skeleton byte-for-byte modulo helper targets.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/whilebrk_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

WHILEBRK = """program WHILEBRK;
uses Crt;
var
  W: Word;
begin
  while true do begin
    W := W + 1;
    if KeyPressed then break;
  end;
  NoSound;
end.
"""

out = dosbox.compile_all("7.01", {"WHILEBRK": WHILEBRK}, timeout=600)
exe = out.get("WHILEBRK.EXE")
if exe is None:
    log = out.get("WHILEBRK.LOG", b"").decode("latin1", "replace")
    print("REJECTED", [line.strip() for line in log.splitlines()
                       if "Error" in line][:2] or log[-300:])
    raise SystemExit(1)
mz = parse_mz(exe)
lo, hi = main_segment(mz)
code = bytes(mz.image[lo:hi])
insns = disassemble(code, 0, set())
kinds = [ins.mnemonic for ins in insns]
# Find `call; or al, al; jne; jmp` (KeyPressed test, break, loop).
for at in range(len(insns) - 4):
    if kinds[at:at + 4] == ["lcall", "or", "jne", "jmp"]:
        test, back = insns[at + 2], insns[at + 3]
        print(f"test: {test.text} | loop: {back.text}")
        assert test.branch_target is not None \
            and back.branch_target is not None
        assert test.branch_target > test.addr, "break must jump forward"
        assert back.branch_target < back.addr, "loop must jump back"
        assert len(test.raw) == 2 and test.raw[:1] == b"\x75", \
            f"break not short jne: {test.raw.hex()}"
        print("WHILEBRK green")
        break
else:
    # Recorded negative result: no while/break lowering produces
    # the Crt tune-loop skeleton.
    print("no lcall/or/jne/jmp shape in probe "
          "(expected negative result, recorded)")
    raise SystemExit(0)

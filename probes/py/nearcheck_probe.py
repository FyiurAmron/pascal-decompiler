"""Probe 7.01 S+ near-procedure prologue codegen (plain-check step).

Pre-entry plain procedures (`procedure TPD_CODE_PREFIX_NN;`
without `far`) open with the framed StackCheck pair at ten
spans; like units they hand-emit it under the file-wide
`{$S-}`. If TPC with checking on generates the identical
prologue for a near procedure, the pair drops per procedure
with scoped directives - same mechanism as units (probe
STACKCHECK), verified here for the near form (the check call
shape may differ: near `E8` vs far `9A`).

Compiles two near procedures - default state vs `{$S-}` -
and proves the S+ prologue shape against the S- control.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/nearcheck_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

BODY = """procedure Q;
begin
  asm
    mov ax, %04Xh
  end;
  W := W + 1;
end;
"""

PROG = """program %s;
var W: Word;
%s
begin
  Q;
end.
"""
SPLUS = PROG % ("NQ", BODY % 0x1111)
SMINUS = PROG % ("NC", "{$S-}\n" + BODY % 0x2222 + "{$S+}\n")


def prologue(name, sources, marker):
    out = dosbox.compile_all("7.01", sources, timeout=600)
    exe = out.get(name + ".EXE")
    if exe is None:
        log = out.get(name + ".LOG", b"").decode("latin1", "replace")
        print("REJECTED", name, [line.strip() for line in log.splitlines()
                                 if "Error" in line][:2] or log[-300:])
        raise SystemExit(1)
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    code = bytes(mz.image[lo:hi])
    insns = list(disassemble(code, 0, set()))
    # Q's frame: the `push bp` preceding its marker body.
    mark = next(n for n, ins in enumerate(insns)
                if ins.raw[1:3] == marker.to_bytes(2, "little"))
    top = max(n for n in range(mark)
              if insns[n].text == "push bp")
    return insns[top:top + 4]


splus = prologue("NQ", {"NQ": SPLUS}, 0x1111)
sminus = prologue("NC", {"NC": SMINUS}, 0x2222)
print("S+ :", [(i.text, i.raw.hex(" ")) for i in splus])
print("S- :", [(i.text, i.raw.hex(" ")) for i in sminus])
assert [i.text for i in splus[:2]] == ["push bp", "mov bp, sp"]
assert splus[2].text == "xor ax, ax", splus[2].text
assert splus[3].mnemonic in ("call", "lcall"), splus[3].text
assert [i.text for i in sminus[:2]] == ["push bp", "mov bp, sp"]
assert sminus[2].text != "xor ax, ax", sminus[2].text
print("NEARCHECK-PROBE-OK")

"""Probe 7.01 numeric `if W = C then goto L` lowering (ladder rungs).

Unit 129D carries ~75 `cmp [mem],imm; je FWD` rungs whose body
falls through to the next rung. GOTOP proved string gotoifs
lower as jne-over-near-jmp, but its exit was far (E9). This
battery tests which Pascal source emits a bare short `je`
into a forward body: numeric goto with near/far exits, while,
case variants, and an or pair as control.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/je_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

PAD = "\n".join("  W := W + %d;" % (100 + i) for i in range(60))

CANDS = {
    # Numeric goto, near exit (body 3 stmts past the next test).
    "JENEAR": """program JENEAR;
var W: Word;
label L1;
begin
  W := 1;
  if W = 1 then goto L1;
  if W = 2 then W := W + 12;
L1:
  W := W + 12;
end.
""",
    # Numeric goto, far exit (60 padding stmts between).
    "JEFAR": """program JEFAR;
var W: Word;
label L1;
begin
  W := 1;
  if W = 1 then goto L1;
%s
L1:
  W := W + 12;
end.
""" % PAD,
    # Plain if control (expect jne-over).
    "JEPLAIN": """program JEPLAIN;
var W: Word;
begin
  W := 1;
  if W = 1 then W := W + 12;
  if W = 2 then W := W + 13;
end.
""",
    # Or pair sharing one body.
    "JEOR": """program JEOR;
var W: Word;
begin
  W := 1;
  if (W = 1) or (W = 2) then W := W + 12;
  W := W + 1;
end.
""",
    # Sparse case.
    "JECASE": """program JECASE;
var W: Word;
begin
  W := 1;
  case W of
    1: W := W + 12;
    3: W := W + 13;
  end;
  W := W + 1;
end.
""",
}

if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CANDS)
    for name, src in CANDS.items():
        print("=" * 20, name)
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1")
            print("COMPILE-FAIL", [l for l in log.splitlines()
                                   if "rror" in l][:2])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        for i in disassemble(bytes(mz.image[lo:hi]), 0, set()):
            if i.mnemonic in ("cmp", "je", "jne", "jmp"):
                print("  %04X %-12s %s" % (i.addr, i.raw.hex(" "), i.text))

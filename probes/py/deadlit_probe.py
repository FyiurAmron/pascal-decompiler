"""Probe 7.01: does a dead-branch literal still enter TPC's literal pool?

Context: a `begin` procedure gets TPC's own frame first, and TPC pools
only the string literals that statements name, before the procedure.
A const record the raw asm reaches by address (`mov di, <off>`) is not
named by any statement, so it cannot be hoisted and lands after the
frame, shifting the piece. Hypothesis: a literal in a branch TPC folds
away may still be pooled while generating no code, which would let the
decompiler hoist such a record at the right first-use position.
Cases (each `P` is one procedure; the literal is 'dead'):
  DLFALSE  if False then WriteLn('dead');
  DLCOND   if 1 = 2 then WriteLn('dead');
  DLASG    if False then S := 'dead';
  DLWHILE  while False do S := 'dead';
  DLCTRL   WriteLn('live');          (control: a live literal)
For each build prints whether the record bytes 04 'dead' (or 04 'live')
appear in the code segment, where relative to the procedure's frame
(`55 89 E5`), and the instructions of P.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/deadlit_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CASES = {
    "DLFLS": ("if False then WriteLn('dead');", b"\x04dead"),
    "DLCND": ("if 1 = 2 then WriteLn('dead');", b"\x04dead"),
    "DLASG": ("if False then S := 'dead';", b"\x04dead"),
    "DLWHL": ("while False do S := 'dead';", b"\x04dead"),
    "DLCTL": ("WriteLn('live');", b"\x04live"),
}

TEMPLATE = """program %s;
{$S-}
var S: string;
procedure P;
begin
  %s
  asm nop end;
end;
begin
  P;
end.
"""

if __name__ == "__main__":
    srcs = {n: TEMPLATE % (n, body) for n, (body, _) in CASES.items()}
    out = dosbox.compile_all("7.01", srcs)
    for name, (_, record) in CASES.items():
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1").strip().splitlines()
            print(name, "FAILED:", log[-3:])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        at = seg.find(record)
        frame = seg.find(b"\x55\x89\xe5")
        print("%s record %r at %s, first frame at %s -> %s" % (
            name, record[1:], at if at >= 0 else "ABSENT", frame,
            "pooled before the frame" if 0 <= at < frame else
            ("pooled after the frame" if at >= 0 else "not pooled")))
        for i in disassemble(seg, 0, set()):
            if i.addr < 0x30:
                print("    %04X %-22s %s" % (i.addr, i.raw.hex(" "), i.text))

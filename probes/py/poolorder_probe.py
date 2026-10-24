"""Probe 7.01: literal pool order, dedupe and entry for dead pool statements.

Context: a `begin` piece keeps a record run that raw asm reaches by
address; TPC pools only the literals its statements name, ahead of
the procedure's own frame. Hypothesis: dead statements at the head of
the body (`if False then <stmt with 'lit'>`) pool each record in
source order without generating code, later live uses of the same
literal reuse the pooled copy, and the procedure symbol sits at the
start of the pool (so a `call P + K` offset counts from the first
record). Cases (procedure `P`, a second procedure `Q` calls `P`):
  PODEAD   two dead statements 'aa','bb' then asm nop
  POLIVE   dead 'aa','bb' then live WriteLn('bb'), WriteLn('aa')
  POREV    dead 'bb','aa' then live WriteLn('aa'), WriteLn('bb')
  POWRITE  dead `Write('aa')` / `Write('bb')` with no file argument
           (checks the data base stays put: global W must stay at
           the same ds offset as in PODEAD)
Prints the record offsets, the frame offset, the address `Q` calls
and the address of global W, per case.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/poolorder_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CASES = {
    "PODEA": ("  if False then S := 'aa';\n  if False then S := 'bb';\n"
              "  asm nop end;"),
    "POLIV": ("  if False then S := 'aa';\n  if False then S := 'bb';\n"
              "  WriteLn('bb');\n  WriteLn('aa');"),
    "POREV": ("  if False then S := 'bb';\n  if False then S := 'aa';\n"
              "  WriteLn('aa');\n  WriteLn('bb');"),
    "POWRT": ("  if False then Write('aa');\n  if False then Write('bb');\n"
              "  asm nop end;"),
}

TEMPLATE = """program %s;
{$S-}
var W: Word; S: string;
procedure P;
begin
%s
end;
procedure Q;
begin
  W := 1;
  P;
end;
begin
  Q;
end.
"""

if __name__ == "__main__":
    srcs = {n: TEMPLATE % (n, b) for n, b in CASES.items()}
    out = dosbox.compile_all("7.01", srcs)
    for name in CASES:
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1").strip().splitlines()
            print(name, "FAILED:", log[-3:])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        recs = {k: seg.find(bytes([2]) + k) for k in (b"aa", b"bb")}
        frame = seg.find(b"\x55\x89\xe5")
        calls = sorted({i.branch_target for i in disassemble(seg, 0, set())
                        if i.mnemonic == "call" and i.branch_target is not None
                        and i.far_call is None})
        wstore = [i.text for i in disassemble(seg, 0, set())
                  if i.mnemonic == "mov" and "word ptr [0x5" in i.text][:1]
        print("%s records %s frame %s near-call targets %s W store %s count(aa)=%d count(bb)=%d" % (
            name, {k.decode(): v for k, v in recs.items()}, frame,
            [hex(c) for c in calls], wstore,
            seg.count(bytes([2]) + b"aa"), seg.count(bytes([2]) + b"bb")))

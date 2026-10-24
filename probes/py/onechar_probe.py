"""Probe 7.01: which statements put a ONE-character literal in the pool?

Context: a record run can hold a length-1 record (`01 3B`) that raw
asm reaches by address, between longer pooled records. A dead
`Write(';')` writes a Char and pools nothing, so pooling such a run
needs a statement form where the 1-char literal is a string constant.
Cases (global `S: string`, dead statements only, then `asm nop end;`):
  OCASG   if False then S := ';';
  OCCMP   if False then if S = ';' then S := S;
  OCARG   if False then Q(';');   (Q takes `const X: string`)
  OCWRS   if False then Write(S + ';');
  OCCHAR  if False then Write(';');            (control: a Char)
For each build prints whether `01 3B` appears in the code segment
ahead of the first frame, and the size of the pool before the frame.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/onechar_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment

CASES = {
    "OCASG": "if False then S := ';';",
    "OCCMP": "if False then if S = ';' then S := S;",
    "OCARG": "if False then Q(';');",
    "OCWRS": "if False then Write(S + ';');",
    "OCCHR": "if False then Write(';');",
}

TEMPLATE = """program %s;
{$S-}
var S: string;
procedure Q(const X: string);
begin
  asm nop end;
end;
procedure P;
begin
  %s
  asm nop end;
end;
begin
  P;
  Q('x');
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
        at = seg.find(b"\x01;")
        frames = [i for i in range(len(seg) - 2) if seg[i:i + 3] == b"\x55\x89\xe5"]
        # Q is declared first, so P's frame is the second one; the pool
        # of P sits between Q's tail and that frame.
        pframe = frames[1] if len(frames) > 1 else -1
        print("%s: 1-char record %s (P frame at %d, Q frame at %d)" % (
            name, "pooled at %d, ahead of P's frame" % at
            if 0 < at < pframe else "NOT pooled ahead of P's frame",
            pframe, frames[0] if frames else -1))

"""Probe 7.01: which dead statement pools the empty `''` record (`db 0`)?

Context: a record run ahead of a procedure can hold a length-0 record
that raw asm reaches by address. `S := ''` zeroes the length byte and
pools nothing (probes/py/emptystr_probe.py, E1), so the dead-statement
pooling needs another spelling where `''` is a string-constant operand.
Cases (global `S: string`, dead statements only, then `asm nop end;`),
each preceded by `if False then Write('ab');` so the empty record sits
between two known ones (`02 'ab'` before, the procedure frame after):
  DEASG  if False then S := '';                 (control: no literal)
  DECMP  if False then if S = '' then S := S;
  DEARG  if False then Q('');    (Q takes `const X: string`)
  DECAT  if False then S := S + '';
  DEWRT  if False then Write('');
For each build prints the bytes between Q's tail and P's frame.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/deadempty_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment

CASES = {
    "DEASG": "if False then S := '';",
    "DECMP": "if False then if S = '' then S := S;",
    "DEARG": "if False then Q('');",
    "DECAT": "if False then S := S + '';",
    "DEWRT": "if False then Write('');",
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
  if False then Write('ab');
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
            log = out.get(name + ".LOG", b"").decode("latin1").strip()
            print(name, "FAILED:", log.splitlines()[-3:])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        frames = [i for i in range(len(seg) - 2)
                  if seg[i:i + 3] == b"\x55\x89\xe5"]
        # Q is declared first: its tail ends with `5D C2 04 00`, and
        # P's pool runs from there up to P's frame.
        tail = seg.find(b"\x5d\xc2\x04\x00") + 4
        pool = seg[tail:frames[1]] if len(frames) > 1 else b""
        print("%s: pool ahead of P = %s -> %s" % (
            name, pool.hex(" "),
            "empty record pooled" if pool.endswith(b"\x02ab\x00")
            else "no empty record"))

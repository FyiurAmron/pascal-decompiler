"""Probe 7.01: how does `repeat ... until (S = 'a') or (S = 'b')` lower?

Context: OTCHLAN 2FD7..3016 reads `TOP: ReadLn(S) ; str_eq S,'m' ;
je EXIT ; str_eq S,'k' ; jne TOP ; EXIT:`. The render has no repeat
loops in the pre-entry and spells the exit as an empty `if`, which loses
the backward target (`jne` +0 instead of back to TOP). Hypothesis:
`repeat BODY until (S = 'm') or (S = 'k')` lowers to exactly that shape
(early disjuncts `je EXIT`, the last `jne TOP`).
Cases (global `S: string`, `G: Word`):
  SRP2  repeat G := 1; until (S = 'm') or (S = 'k');
  SRP3  repeat G := 1; until (S = 'a') or (S = 'b') or (S = 'c');
  SRP1  repeat G := 1; until S = 'm';                   (single)
For each build prints P's instructions.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/strrepeat_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CASES = {
    "SRP2": "repeat\n    G := 1;\n  until (S = 'm') or (S = 'k');",
    "SRP3": "repeat\n    G := 1;\n  until (S = 'a') or (S = 'b') or (S = 'c');",
    "SRP1": "repeat\n    G := 1;\n  until S = 'm';",
}

TEMPLATE = """program %s;
{$S-}
var S: string; G: Word;
procedure P;
begin
  %s
  G := 2;
end;
begin
  P;
end.
"""

if __name__ == "__main__":
    srcs = {n: TEMPLATE % (n, body) for n, body in CASES.items()}
    out = dosbox.compile_all("7.01", srcs)
    for name in CASES:
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1").strip()
            print(name, "FAILED:", log.splitlines()[-3:])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        frame = seg.find(b"\x55\x89\xe5")
        end = seg.find(b"\x5d\xc3", frame) + 2
        print(name)
        for i in disassemble(seg[frame:end], frame, set()):
            print("    %04X %-18s %s" % (i.addr, i.raw.hex(" "), i.text))

"""Probe 7.01: when does `if C then goto L` lower to one direct jcc?

Context: the chunk numeric-compare path renders a compare whose body
holds jumps as its goto twin, `if A rel' B then goto L;`, over the
original `cmp ; jcc L`. At OTCHLAN ADD4/BA4C the rebuild came out as
`jcc' +2 ; jmp short L` (2 bytes more). Which goto forms does TPC
lower to a single direct jcc, and does the if/else that the bytes
could also be read as (`if C then begin BODY end else ELSE`, whose
then-body ends in a jmp over the else part) give the direct form?
Cases (global `B: Byte`, `G: Word`; each in a procedure):
  TGFWD  if B <> 0 then goto L; G := 1; L: G := 2;    (forward)
  TGBCK  L: G := 1; if B <> 0 then goto L;            (backward)
  TGELS  if B = 0 then begin G := 1; end else G := 2;  (if/else)
For each build prints P's instructions.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/twingoto_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CASES = {
    "TGFWD": "label L;\nbegin\n  if B <> 0 then goto L;\n  G := 1;\n"
             "  L: G := 2;\nend;",
    "TGBCK": "label L;\nbegin\n  L: G := 1;\n  if B <> 0 then goto L;\n"
             "end;",
    "TGELS": "begin\n  if B = 0 then begin\n    G := 1;\n  end else G := 2;\n"
             "end;",
}

TEMPLATE = """program %s;
{$S-}
var B: Byte; G: Word;
procedure P;
%s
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

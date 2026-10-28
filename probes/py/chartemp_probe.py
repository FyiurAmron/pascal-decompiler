"""Char-assign temp placement in a P63F9-shaped frame (TP 7.01).

Context: OTCHLAN 0D57:P63F9 (`sub sp, 31Eh`, two `string[8]`
locals, two Word locals) materializes `Char(A0[1])` into a
frame temp the game places at bp-0x218h, a full 256 bytes
above the frame bottom - not where the single-level model
puts it. Hypothesis: TPC sizes the frame from the declared
locals plus two full 256-byte string temps (the char temp
and a later Copy temp), and the char temp sits at the top
of the lower level. This probe replicates the shape
(string[8] locals, a Word counter, `L := S[1]` then a Copy
chain) and reports the frame size and every temp depth, to
pin the level rule the frame books need.
Cases:
  CT1  P63F9 head shape: two string[8] locals, `L := S[1]`
  CT2  CT1 plus a second Copy chain (two temp levels live)
For each build prints the frame size and temp/lea depths.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/chartemp_probe.py
"""
import sys
sys.path.insert(0, "tests")
from tpdecomp import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CASES = {
    "CT1": "  L := S[1];",
    "CT2": ("  L := S[1];\n"
            "  M := Copy(S, 2, 3);"),
}

TEMPLATE = """program %s;
var G: string;
procedure P(S: string); far;
var L: string[8];
    M: string[8];
    W: Word;
begin
%s
end;
begin
  P('abcdefghij');
end.
"""

if __name__ == "__main__":
    srcs = {n: TEMPLATE % (n, body) for n, body in CASES.items()}
    out = dosbox.compile_all("7.01", srcs)
    good = True
    for name in CASES:
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1").strip()
            lines = log.splitlines()
            print(name, "FAILED:", lines[-3:] if lines else "?")
            good = False
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        frame = seg.find(b"\x55\x89\xe5")
        end = seg.find(b"\xca", frame) + 3
        print(name)
        for i in disassemble(seg[frame:end], frame, set()):
            print("    %04X %-18s %s" % (i.addr, i.raw.hex(" "), i.text))
    print("CHARTEMP-PROBE-OK" if good else "CHARASSIGN-PROBE-FAILED")

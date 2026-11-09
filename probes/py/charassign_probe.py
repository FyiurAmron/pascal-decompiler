"""Char-to-string assignment lowering (TP 7.01).

Context: OTCHLAN 0D57:P63F9 assigns a character to a
`string[8]` local (`lea T ; push ss ; push di ;
mov al, X ; push ax ; call str_of_char` then a bounded
copy of T into the destination with maxlen 8). Hypothesis:
this is `D := S[I]` (or `D := B` for a Byte), lowered as a
1-char-temp materialization plus a capacity-clamped bounded
copy - the char analogue of the Copy-chain definer.
Cases (S: value string param, G: string global, B: Byte global):
  CS1  `L := S[1];` into `L: string[8]` (literal index)
  CS2  `L := S[I];` into `L: string[8]` (variable index)
  CS3  `L := G[2];` into `L: string[8]` (global source)
  CS4  `L := Chr(B);` into `L: string[8]` (Byte source;
  a bare Byte does not convert to Char, probe error).
  CS5  `G8 := S[1];` into a global `string[8]`
  CS8  `L := S[J];` with a Byte frame-local index (game
  OTCHLAN 0D57:4799 writes `S[J]` through `mov al, [bp-J]`)
For each build prints the assignment lowering.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/charassign_probe.py
"""
import sys
sys.path.insert(0, "tests")
from tpdecomp import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CASES = {
    "CS1": "  L := S[1];",
    "CS2": "  L := S[I];",
    "CS3": "  L := G[2];",
    "CS4": "  L := Chr(B);",
    "CS5": "  G8 := S[1];",
    "CS6": "  L := S[I];",
    "CS7": "  L := G[I];",
    "CS8": "  J := 3;\n  L := S[J];",
}

TEMPLATE = """program %s;
var G: string; G8: string[8];
    B: Byte;
procedure P(S: string; I: Word); far;
var L: string[8];
begin
%s
end;
begin
  P('abcdefghij', 3);
end.
"""

TEMPLATE8 = """program %s;
var G: string; G8: string[8];
    B: Byte;
procedure P(S: string); far;
var L: string[8]; J: Byte;
begin
%s
end;
begin
  P('abcdefghij');
end.
"""

if __name__ == "__main__":
    srcs = {n: (TEMPLATE8 if n == "CS8" else TEMPLATE) % (n, body)
            for n, body in CASES.items()}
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
    print("CHARASSIGN-PROBE-OK" if good else "CHARASSIGN-PROBE-FAILED")

"""Probe 7.01: frame temp order of `S := S + F(x) + 'lit'`.

Context: OTCHLAN 0D57:12F0 (and 2749, 2AC9, 5670, 5A1A) holds
`G := G + P6912(L) + ';'` with the left copy at [bp-72Ch] and F's
result at [bp-82Ch] (left operand closer to bp). The rebuild renders the
statement and TPC places them the other way around. Question: which
spelling gives left-copy-first, and does the declared local layout
change the order? Cases (F: far function returning string):
  STA  G := G + F(1) + ';';           (global G)
  STB  G := G + F(L) + ';';           (L: Word local, declared last)
  STC  same as STB, plus a local string declared first
  STD  an earlier `G := F(1) + G;` statement, then STA's statement
  STE  an earlier `G := G + F(1);` statement, then STA's statement
  STF  G := Concat(G, F(1), ';');
  STG  G := G + (F(1) + ';');
  STH  an earlier `G := G + F(1) + F(2) + ';';`, then STA's statement
  STI  STA's statement, then a later `G := G + F(1) + F(2) + ';';`
Each case compiles under 7.0 and 7.01 (the game is a 7.0 build).
For each build prints P's `lea di, [bp-N]` operands in order.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/strtemp_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

HEAD = """program %s;
var G: string;
function F(X: Word): string; far;
begin
  F := 'x';
end;
"""

CASES = {
    "STA": "procedure P;\nbegin\n  G := G + F(1) + ';';\nend;",
    "STB": "procedure P;\nvar L: Word;\nbegin\n  L := 1;\n"
           "  G := G + F(L) + ';';\nend;",
    "STC": "procedure P;\nvar T: string; L: Word;\nbegin\n  L := 1;\n"
           "  T := '';\n  G := G + F(L) + ';';\nend;",
    "STD": "procedure P;\nbegin\n  G := F(1) + G;\n"
           "  G := G + F(1) + ';';\nend;",
    "STE": "procedure P;\nbegin\n  G := G + F(1);\n"
           "  G := G + F(1) + ';';\nend;",
    "STF": "procedure P;\nbegin\n  G := Concat(G, F(1), ';');\nend;",
    "STG": "procedure P;\nbegin\n  G := G + (F(1) + ';');\nend;",
    "STH": "procedure P;\nbegin\n  G := G + F(1) + F(2) + ';';\n"
           "  G := G + F(1) + ';';\nend;",
    "STI": "procedure P;\nbegin\n  G := G + F(1) + ';';\n"
           "  G := G + F(1) + F(2) + ';';\nend;",
}

if __name__ == "__main__":
    srcs = {n: (HEAD % n) + body + "\nbegin\n  P;\nend.\n"
            for n, body in CASES.items()}
    for version in ("7.0", "7.01"):
      out = dosbox.compile_all(version, srcs)
      for name in CASES:
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1").strip()
            print(version, name, "FAILED:", log.splitlines()[-3:])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        frames = [i for i in range(len(seg) - 2)
                  if seg[i:i + 3] == b"\x55\x89\xe5"]
        p = frames[1]
        end = seg.find(b"\x5d\xc3", p) + 2
        leas = [i.text.split("[", 1)[1].rstrip("]")
                for i in disassemble(seg[p:end], p, set())
                if i.mnemonic == "lea"]
        print(version, name, " ; ".join(leas))

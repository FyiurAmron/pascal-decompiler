"""Probe 7.01: can BASM keep the imm16 ALU form for a small constant?

Hypothesis: the original `81 C7 09 00` (add di, imm16 holding 9)
comes from Pascal-level address arithmetic, and the BASM text `add
di, 9` assembles to the shorter `83 C7 09`, shifting every later byte
by one. Cases try spellings that might force the word form:
  PLAIN   add di, 9
  HEX4    add di, 0009h
  WORDC   add di, word(9)       (typecast, probably rejected)
  CONSTW  add di, WC            (Pascal `const WC: Word = 9`)
  OFS     add di, offset G      (a data offset, imm16 by nature)
  DBFORM  db 81h, 0C7h, 09h, 00h (control, always exact)
Prints the bytes of each build's asm statement.
Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/imm16form_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

TEMPLATE = """program %s;
const WC = 9;
var G: Word;
begin
  asm
    %s
  end;
end.
"""

CASES = {
    "IMMPL": "add di, 9",
    "IMMHX": "add di, 0009h",
    "IMMWC": "add di, WC",
    "IMMOF": "add di, offset G",
    "IMMDB": "db 81h, 0C7h, 09h, 00h",
}

if __name__ == "__main__":
    srcs = {n: TEMPLATE % (n, t) for n, t in CASES.items()}
    out = dosbox.compile_all("7.01", srcs)
    for name, text in CASES.items():
        if name + ".EXE" not in out:
            print(name, "FAILED:", out.get(name + ".LOG", b"").decode("latin1").strip().splitlines()[-3:])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        ins = disassemble(bytes(mz.image[lo:hi]), 0, set())
        hit = [i for i in ins if i.raw[:2] in (b"\x81\xc7", b"\x83\xc7")]
        print("%-6s %-24s -> %s" % (name, text,
              " | ".join(i.raw.hex(" ") for i in hit) or "no add di"))

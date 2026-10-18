"""Probe 7.01 repeat-until numeric exit lowering (loop escapes).

Units carry bottom-tested continue chains (`cmp [D],C` plus a
backward `jle`/`je` per test) that no repeat recognizer takes:
repeat_cond_end covers only the far form with je/jne exits.
This battery compiles single and AND-combined exits to fix
each shape: word/integer relations and a two-test AND chain.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/repcond_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CANDS = {
    "RPEQ": """program RPEQ;
var W: Word;
begin
  W := 0;
  repeat
    W := W + 1;
  until W = 10;
end.
""",
    "RPLE": """program RPLE;
var I: Integer;
begin
  I := 0;
  repeat
    I := I + 1;
  until I <= 10;
end.
""",
    "RPWG": """program RPWG;
var W: Word;
begin
  W := 0;
  repeat
    W := W + 1;
  until W > 10;
end.
""",
    "RPAND": """program RPAND;
var A, B: Word;
begin
  A := 0; B := 0;
  repeat
    A := A + 1;
    B := B + 1;
  until (A > 10) and (B > 20);
end.
""",
}
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CANDS)
    for name in CANDS:
        print("=" * 20, name)
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1")
            print("COMPILE-FAIL", [l for l in log.splitlines()
                                   if "rror" in l][:2])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        for i in disassemble(bytes(mz.image[lo:hi]), 0, set()):
            if i.mnemonic in ("cmp", "je", "jne", "jle", "jbe", "ja",
                              "jg", "jge", "jb", "jmp"):
                print("  %04X %-12s %s" % (i.addr, i.raw.hex(" "), i.text))

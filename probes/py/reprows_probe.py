"""Probe 7.01 repeat-continue jump rows (loop escapes).

`repeat body until COND` with a near body tests inline as
`cmp` plus a backward jump meaning CONTINUE while not done
(RPEQ/RPLE/RPWG/RPAND: jne/jg/jbe). This battery fixes every
remaining row so the text mapping is probe-backed, not
inferred: je/jl/jge/jle for Integer, jb/jae/ja/jbe for Word.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/reprows_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

TMPL = """program %s;
var W: Word; I: Integer;
begin
  W := 0; I := 0;
  repeat
    W := W + 1;
    I := I + 1;
  until %s;
end.
"""
CANDS = {
    "RRNE": TMPL % ("RRNE", "W <> 10"),
    "RRGT": TMPL % ("RRGT", "I > 10"),
    "RRLT": TMPL % ("RRLT", "I < 10"),
    "RRGE": TMPL % ("RRGE", "I >= 10"),
    "RRBL": TMPL % ("RRBL", "W < 10"),
    "RRAB": TMPL % ("RRAB", "W >= 10"),
    "RRAE": TMPL % ("RRAE", "W <= 10"),
}
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CANDS)
    for name in CANDS:
        print("=" * 20, name, CANDS[name].split("until")[1].strip())
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1")
            print("COMPILE-FAIL", [l for l in log.splitlines()
                                   if "rror" in l][:2])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        for i in disassemble(bytes(mz.image[lo:hi]), 0, set()):
            if i.mnemonic in ("cmp", "je", "jne", "jb", "jae", "jbe",
                              "ja", "jl", "jge", "jle", "jg", "jmp"):
                print("  %04X %-12s %s" % (i.addr, i.raw.hex(" "), i.text))

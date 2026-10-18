"""Probe 7.01 if/else with a FAR then-block (falsification battery).

IEFAR compiles `if W = 0 then <~370-byte body> else <5-byte
single>` end to end: the else is past short range from the
test, so a plain skip cannot reach it. TPC must either use
taken-first threading (`cmp; je->BODY; jmp->ELSE`, i.e. the
far-then shape with a nonempty join) or a skip-over pair
(`cmp; jne-past; jmp->ELSE`, extra transfer, shifted
layout). The BOMBKI 0F5D outer guard (`cmp; je->0x13D2;
jmp->0x14E3`) matches taken-first exactly; skip-over-pair
would falsify an if/else reading outright.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/iefar_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

BIG = "\n".join(f"  W := W + {100 + i};" for i in range(40))

CANDS = {
    "IEFAR": """program IEFAR;
var W, G: Word;
begin
  if W = 0 then begin
%s
  end else begin
    G := 0;
  end;
  W := W + 1;
end.
""" % BIG,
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
        allins = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
        for n, i in enumerate(allins):
            if i.mnemonic == "cmp" and not i.reloc:
                for c in allins[n:n + 6]:
                    print("  %04X %-14s %s"
                          % (c.addr, c.raw.hex(" "), c.text))
                print("---")

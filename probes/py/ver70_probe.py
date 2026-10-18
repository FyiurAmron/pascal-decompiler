"""7.0 vs 7.01 for neg-const Word compares (129D 1610 battery).

YPLAIN70: `if Y <= -10 then <~360B body>` (Y Word) under 7.0 -
mem-direct 83 plus jbe (game) or ax-loaded (7.01 behavior)?
ORMIX70: the or(and) shape under 7.0 - long Y (7.01) or plain?
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

BIG = "\n".join("  W := W + %d;" % (100 + i) for i in range(40))
CANDS = {
    "YPLAIN70": "program YPLAIN70;\nvar W: Word;\nvar Y: Word;\nbegin\n  if Y <= -10 then begin\n%s\n  end;\n  W := 0;\nend.\n" % BIG,
    "ORMIX70": "program ORMIX70;\nvar W: Word;\nvar X: Integer;\nvar Y: Word;\nbegin\n  if (X < -1) or ((X <= -1) and (Y <= -10)) then begin\n%s\n  end;\n  W := 0;\nend.\n" % BIG,
}

def dump(tag, out, name):
    print("=" * 20, tag, name)
    if name + ".EXE" not in out:
        log = out.get(name + ".LOG", b"").decode("latin1")
        print("NOFILE", [l for l in log.splitlines() if l.strip()][:3])
        return
    mz = parse_mz(out[name + ".EXE"])
    lo, hi = main_segment(mz)
    allins = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
    cmps = [n for n, i in enumerate(allins)
            if i.mnemonic == "cmp" and not i.reloc]
    shown = 0
    for n in cmps:
        if shown >= 2:
            break
        for c in allins[n:n + 4]:
            print("  %04X %-14s %s" % (c.addr, c.raw.hex(" "), c.text))
        print("---")
        shown += 1

if __name__ == "__main__":
    for ver in ("7.0", "7.01"):
        try:
            out = dosbox.compile_all(ver, CANDS)
        except Exception as e:
            print("=" * 20, ver, "HARNESS-EXC %r" % e)
            continue
        for name in CANDS:
            dump(ver, out, name)

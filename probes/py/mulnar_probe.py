"""Narrowing-cast multiply codegen (BOMBKI 0x5843).

Game: `mov ax,000Ah ; mul [0070h] ; cwd ; push dx ;
push ax` for WriteLong - an unsigned mul followed by
a sign-extend, which plain `10 * G` never emits (probe
MULW). Battery: Integer()/SmallInt() narrowings of a
product - does the cast truncate-then-extend through
cwd, byte-exact?
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
SRC = ("\r\n".join([
    "program MULNAR;",
    "var F: Text;",
    "var G: Integer;",
    "begin",
    "  Assign(F, 'x');",
    "  Rewrite(F);",
    "  G := 7;",
    "  Write(F, Integer(10 * G));",
    "  Write(F, Integer(G * 10));",
    "end.",
]) + "\r\n")
if __name__ == "__main__":
    import sys as _sys
    ver = _sys.argv[1] if len(_sys.argv) > 1 else "7.01"
    out = dosbox.compile_all(ver, {"MULNAR": SRC}, timeout=240)
    print("keys:", sorted(out.keys()))
    if "MULNAR.EXE" not in out:
        log = out.get("MULNAR.LOG", b"").decode("latin1")
        print("COMPILE-FAIL",
              [l for l in log.splitlines() if "rror" in l][:2])
        raise SystemExit
    mz = parse_mz(out["MULNAR.EXE"])
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    ins = disassemble(seg, 0, set())
    for n, insn in enumerate(ins):
        if insn.mnemonic == "lcall":
            ctx = ins[max(0, n - 7):n + 1]
            txt = " | ".join(c.text for c in ctx)
            if "push dx" in txt and "push ax" in txt:
                print("  ----")
                for c in ctx:
                    print("  %04X %-14s %s" % (
                        c.addr, c.raw.hex(" "), c.text))

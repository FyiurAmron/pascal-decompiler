"""Cast-free mixed-kind long arithmetic (BOMBKI 0BE4 monster).

Correction: the monster needs no LongInt casts. TPC
widens mixed Word/Integer pairs to 32-bit (probe ARTOP3):
`I(Integer) - 250 + Random(50)(Word) - 5 * ShortInt(B)`
goes long via promotion (xor-zero the Word side, cwd
the Integer side), low-only store to the Integer dest.
Same for the body store: `I + Random(G * 2)` needs no
cast either. Battery, cast-free only:

  I := I - 250 + Random(50) - 5 * ShortInt(B);
  I := I + Random(G * 2);

Expect the exact monster bytes (set-bit stash forms,
sub-then-cwd, shift-add-then-cwd) and the long-store
shape respectively, byte-exact on 7.01.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
SRC = ("\r\n".join([
    "program MONFREE;",
    "var G, I: Integer;",
    "var B: Byte;",
    "begin",
    "  G := 70;",
    "  I := 1000;",
    "  B := 7;",
    "  Randomize;",
    "  I := I - 250 + Random(50) - 5 * ShortInt(B);",
    "  I := I + Random(G * 2);",
    "end.",
]) + "\r\n")
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"MONFREE": SRC}, timeout=240)
    print("keys:", sorted(out.keys()))
    if "MONFREE.EXE" not in out:
        log = out.get("MONFREE.LOG", b"").decode("latin1")
        print("COMPILE-FAIL",
              [l for l in log.splitlines() if "rror" in l][:2])
        raise SystemExit
    mz = parse_mz(out["MONFREE.EXE"])
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    ins = disassemble(seg, 0, set())
    for n, insn in enumerate(ins):
        if insn.mnemonic == "lcall":
            ctx = ins[max(0, n - 20):n + 12]
            txt = " | ".join(c.text for c in ctx)
            if "push dx" in txt and "push ax" in txt:
                print("  ----")
                for c in ctx:
                    print("  %04X %-14s %s" % (
                        c.addr, c.raw.hex(" "), c.text))
    print("== second statement (cast-free long store) ==")
    for n, insn in enumerate(ins):
        if insn.mnemonic == "lcall":
            ctx = ins[max(0, n - 4):n + 10]
            txt = " | ".join(c.text for c in ctx)
            if "shl ax, 1" in txt and "push dx" not in txt:
                print("  ----")
                for c in ctx:
                    print("  %04X %-14s %s" % (
                        c.addr, c.raw.hex(" "), c.text))

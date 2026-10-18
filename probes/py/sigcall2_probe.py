"""User-function call variants (66A7 machinery scope).

Game OTCHLAN shows, beyond `W := F(N) + C` and
`L := L - F(N)`: a byte-dest store (`B := F(10)`)
and a variable limit (`W := F(GV) + C`). Battery
(7.01): both forms with a far user function, to close
the family without deliberate gaps.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
SRC = ("\r\n".join([
    "program SIGCAL2;",
    "var W: Integer;",
    "var GV: Integer;",
    "var B: Byte;",
    "var L: LongInt;",
    "function FF(X: Word): Word; far;",
    "begin",
    "  FF := X div 2;",
    "end;",
    "begin",
    "  W := 5;",
    "  GV := 100;",
    "  B := 7;",
    "  L := 100000;",
    "  B := FF(10);",
    "  W := FF(GV) + 16;",
    "  L := L - FF(GV);",
    "end.",
]) + "\r\n")
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"SIGCAL2": SRC}, timeout=240)
    print("keys:", sorted(out.keys()))
    if "SIGCAL2.EXE" not in out:
        log = out.get("SIGCAL2.LOG", b"").decode("latin1")
        print("COMPILE-FAIL",
              [l for l in log.splitlines() if "rror" in l][:2])
        raise SystemExit
    mz = parse_mz(out["SIGCAL2.EXE"])
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    ins = disassemble(seg, 0, set())
    for n, insn in enumerate(ins):
        if insn.mnemonic in ("call", "lcall"):
            ctx = ins[max(0, n - 6):n + 10]
            print("  ----")
            for c in ctx:
                print("  %04X %-14s %s" % (
                    c.addr, c.raw.hex(" "), c.text))

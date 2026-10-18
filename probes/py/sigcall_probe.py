"""User-function calls in expressions (66A7 machinery shapes).

OTCHLAN 0D57:66A7 is `function (Word): Word` (structural
signature: retf 2, AX result). Two shapes await
call-site machinery:
  A: `L := L - FF(100)` (LongInt pair load, stashed call
     result, sub/sbb, pair store - OTCHLAN 30E2).
  P: `W := FF(2) + 16` (plain call result plus const,
     no stash - ten OTCHLAN main sites).
Battery (7.01): each with a far user function, plus the
same two with Random as control (helper transfer for
the identical shapes).
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
SRC = ("\r\n".join([
    "program SIGCALL;",
    "var W, V: Integer;",
    "var L, M: LongInt;",
    "function FF(X: Word): Word; far;",
    "begin",
    "  FF := X div 2;",
    "end;",
    "begin",
    "  W := 5;",
    "  V := 7;",
    "  L := 100000;",
    "  M := 200000;",
    "  W := FF(2) + 16;",
    "  W := Random(2) + 16;",
    "  L := L - FF(100);",
    "  M := M - Random(100);",
    "end.",
]) + "\r\n")
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"SIGCALL": SRC}, timeout=240)
    print("keys:", sorted(out.keys()))
    if "SIGCALL.EXE" not in out:
        log = out.get("SIGCALL.LOG", b"").decode("latin1")
        print("COMPILE-FAIL",
              [l for l in log.splitlines() if "rror" in l][:2])
        raise SystemExit
    mz = parse_mz(out["SIGCALL.EXE"])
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

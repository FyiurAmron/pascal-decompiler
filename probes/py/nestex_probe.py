"""Exact-replica nested-if goto (BOMBKI 0xECE9 compound).

Game 0xECE9: str_eq `jne +69 ; cmp [7C],-10 ;
jg +62` with no terminal jmp, outer body a Word add,
a WriteLn, dec/add stores (~25 insns). The NESTGOTO
probe folded a short-body twin on both toolchains;
this battery replicates the game body nearly
instruction for instruction (long body, cmp imm -10)
to test whether length/content flips the fold.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
SRC = ("\r\n".join([
    "program NESTEX;",
    "var S: string;",
    "var G, I, J, K: Integer;",
    "var F: Text;",
    "label LN;",
    "begin",
    "  Assign(F, 'x');",
    "  Rewrite(F);",
    "  S := 'POWROT';",
    "  G := 3;",
    "  if S = 'POWROT' then begin",
    "    if G > -10 then goto LN;",
    "    G := G + 10;",
    "    WriteLn(F, '0123456789ABCDEF');",
    "    I := I - 1;",
    "    J := J + 10;",
    "    K := K + 10;",
    "  end;",
    "LN:",
    "  WriteLn(F, 'done');",
    "end.",
]) + "\r\n")
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"NESTEX": SRC}, timeout=240)
    print("keys:", sorted(out.keys()))
    if "NESTEX.EXE" not in out:
        log = out.get("NESTEX.LOG", b"").decode("latin1")
        print("COMPILE-FAIL",
              [l for l in log.splitlines() if "rror" in l][:2])
        raise SystemExit
    mz = parse_mz(out["NESTEX.EXE"])
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    ins = disassemble(seg, 0, set())
    for n, insn in enumerate(ins):
        if insn.mnemonic in ("je", "jne", "jle", "jg", "jmp"):
            for c in ins[max(0, n - 10):n + 3]:
                print("  %04X %-14s %s" % (
                    c.addr, c.raw.hex(" "), c.text))
            print("  --")

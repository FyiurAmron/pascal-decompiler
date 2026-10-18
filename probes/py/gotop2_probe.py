"""Not-equal string goto lowering (BOMBKI demand 09D7 residue).

Game BOMBKI 0xF1D6: `je LOCAL ; jmp FAR` after str_eq
meaning `if S <> 'lit' then goto FAR` (mirror of the
GOTOP `=` shape, which is jne-over-jmp). Battery: near
and far `if S <> 'lit' then goto L` - which lowering
TPC picks per distance, byte-exact.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
PADS = ["X%03d" % i for i in range(40)]
SRC = ("\r\n".join(
    ["program GOTOP2;",
     "var S: string;",
     "label LNEAR, LFAR;",
     "begin",
     "  S := 'ABCDEF';",
     "  if S <> 'XYZ' then goto LNEAR;",
     "LNEAR:",
     "  S := 'QWERTY';",
     ] + ["  WriteLn('%s');" % p for p in PADS] + [
     "  if S <> 'WXYZ' then goto LFAR;",
     ] + ["  WriteLn('Q%s');" % p for p in PADS] + [
     "LFAR:",
     "  WriteLn(S);",
     "end.",
    ]) + "\r\n")
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"GOTOP2": SRC}, timeout=240)
    print("keys:", sorted(out.keys()))
    if "GOTOP2.EXE" not in out:
        log = out.get("GOTOP2.LOG", b"").decode("latin1")
        print("COMPILE-FAIL",
              [l for l in log.splitlines() if "rror" in l][:2])
        raise SystemExit
    mz = parse_mz(out["GOTOP2.EXE"])
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    ins = disassemble(seg, 0, set())
    for n, insn in enumerate(ins):
        if insn.mnemonic in ("je", "jne", "jmp"):
            for c in ins[max(0, n - 9):n + 3]:
                print("  %04X %-14s %s" % (
                    c.addr, c.raw.hex(" "), c.text))
            print("  --")

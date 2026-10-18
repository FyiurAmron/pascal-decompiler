"""ShortInt-cast Write value codegen (BOMBKI cbw family).

Game BOMBKI reads bytes inside the B024C Byte array but
widens signed (`mov al,[mem]; cbw; cwd`), spelled in
converted compares as `ShortInt(B024C[i])`. Battery:
`Write(F, ShortInt(BA[i]))` default and `:10` widths -
if TPC emits the game shape, the family converts with
the cast spelling; anything else keeps it raw.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
SRC = ("\r\n".join([
    "program CBWCAST;",
    "var F: Text;",
    "var BA: array[0..4] of Byte;",
    "begin",
    "  Assign(F, 'x');",
    "  Rewrite(F);",
    "  Write(F, ShortInt(BA[1]));",
    "  Write(F, ShortInt(BA[2]):10);",
    "end.",
]) + "\r\n")
if __name__ == "__main__":
    for ver in ("7.0", "7.01"):
        out = dosbox.compile_all(ver, {"CBWCAST": SRC}, timeout=240)
        print("=" * 20, ver)
        if "CBWCAST.EXE" not in out:
            log = out.get("CBWCAST.LOG", b"").decode("latin1")
            print("COMPILE-FAIL",
                  [l for l in log.splitlines() if "rror" in l][:2])
            continue
        mz = parse_mz(out["CBWCAST.EXE"])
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

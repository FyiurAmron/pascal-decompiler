"""Signed-byte arithmetic value codegen (BOMBKI 0789 residue).

Game carries `mov al,[25Ch] ; cbw ; add ax,0017h`
for a WriteLong value. Battery: ShortInt(array)
plus/minus const - does TPC widen through cbw then
add/sub imm16, byte-exact?
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
SRC = ("\r\n".join([
    "program BYTEAR;",
    "var F: Text;",
    "var BA: array[0..4] of Byte;",
    "begin",
    "  Assign(F, 'x');",
    "  Rewrite(F);",
    "  WriteLn(F, ShortInt(BA[1]) + 23);",
    "  WriteLn(F, ShortInt(BA[1]) - 7);",
    "end.",
]) + "\r\n")
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", {"BYTEAR": SRC}, timeout=240)
    print("keys:", sorted(out.keys()))
    if "BYTEAR.EXE" not in out:
        log = out.get("BYTEAR.LOG", b"").decode("latin1")
        print("COMPILE-FAIL",
              [l for l in log.splitlines() if "rror" in l][:2])
        raise SystemExit
    mz = parse_mz(out["BYTEAR.EXE"])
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

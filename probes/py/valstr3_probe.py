"""Value-string param copy offsets, two-param case.

Game 13ED:365B copies two open value-string params to
frame depths 0x102/0x202 (not 256-aligned), which
param_copy_sequence declines (`-depth % 0x100`). Battery:
a far procedure taking two open value-strings - the copy
prologue temp depths decide whether TPC ever emits
offset (non-aligned) temps. Aligned-only output
falsifies the relaxation; offset temps bank it.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "V3": ("program V3;\n"
           "type S100 = string[100];\n"
           "type S200 = string[200];\n"
           "procedure F(S1: S100; S2: S200); far;\n"
           "begin\n"
           "end;\n"
           "begin\n"
           "  F('aaa', 'b');\n"
           "end.\n"),
}
if __name__ == "__main__":
    out = dosbox.compile_all("7.0", CANDS)
    for name in CANDS:
        print("=" * 20, name)
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1")
            print("COMPILE-FAIL",
                  [l for l in log.splitlines() if "rror" in l][:2])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        for ins in disassemble(seg, 0, set()):
            print("  %04X %-14s %s" % (
                ins.addr, ins.raw.hex(" "), ins.text))

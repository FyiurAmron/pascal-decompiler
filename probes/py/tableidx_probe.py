"""Static table-indexing codegen (OTCHLAN 17C6:02C6 row family).

Game 02C6 indexes message tables via `mov al,I; xor ah,ah;
mov dx,K; mul dx; mov di,ax; add di,BASE` (K=0x1F/0x0F)
for Insert-assign destinations and computed stores.
Battery: array-of-string assign and element stores with a
byte index in a far procedure.
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "W1": "program W1;\nvar T: array[0..9] of string[30];\nvar I: Byte;\nprocedure F; far;\nbegin\n  T[I] := 'lit';\nend;\nbegin\n  I := 3;\n  F;\nend.\n",
    "W2": "program W2;\ntype BA = array[0..255] of Byte;\nvar T: array[0..3] of BA;\nvar I: Byte;\nprocedure F; far;\nbegin\n  T[I][9] := 0;\nend;\nbegin\n  I := 1;\n  F;\nend.\n",
}
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CANDS)
    for name in CANDS:
        print("=" * 20, name)
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1")
            print("COMPILE-FAIL", [l for l in log.splitlines() if "rror" in l][:2])
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        for ins in disassemble(seg, 0, set()):
            print("  %04X %-14s %s" % (ins.addr, ins.raw.hex(" "), ins.text))

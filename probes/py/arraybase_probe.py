"""Array base lowering: 0-based vs 1-based index codegen.

Game tables index with no adjustment (`mov al,I; xor;
mul; add di,BASE`) - is that 0-based, or 1-based with a
folded base? Battery: reads/writes through 0-based and
1-based byte arrays in a far procedure.
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "B0": "program B0;\nvar T: array[0..9] of Byte;\nvar I: Byte;\nprocedure F; far;\nbegin\n  T[I] := I;\nend;\nbegin\n  I := 3;\n  F;\nend.\n",
    "B1": "program B1;\nvar T: array[1..10] of Byte;\nvar I: Byte;\nprocedure F; far;\nbegin\n  T[I] := I;\nend;\nbegin\n  I := 3;\n  F;\nend.\n",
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

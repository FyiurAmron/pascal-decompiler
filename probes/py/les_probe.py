"""LES codegen battery (OTCHLAN 0D57:015F row family).

Game span 0D57:015F loads far pointers via `les di, [abs]`
(0x304C/50/54: consecutive pointer-sized globals) and
`les di, [di+disp]` after `shl di,1` scaling. Battery: which
Pascal spellings lower to absolute and indexed LES loads in
a far procedure?
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "L1": "program L1;\nvar P: Pointer;\nvar B: Byte;\nprocedure F; far;\nbegin\n  B := PByte(P)^;\nend;\nbegin\n  P := nil;\n  F;\nend.\n",
    "L2": "program L2;\nvar T: array[0..7] of Pointer;\nvar B: Byte;\nvar I: Byte;\nprocedure F; far;\nbegin\n  B := PByte(T[I])^;\nend;\nbegin\n  I := 3;\n  F;\nend.\n",
    "L3": "program L3;\nvar P: Pointer;\nprocedure F(V: Byte); far;\nbegin\n  V := PByte(P)^;\nend;\nvar B: Byte;\nbegin\n  P := nil;\n  F(B);\nend.\n",
    "L4": "program L4;\nvar T: array[0..3] of Pointer;\nprocedure G(Q: Pointer); far;\nbegin\nend;\nprocedure F; far;\nvar I: Byte;\nbegin\n  I := 2;\n  G(T[I]);\nend;\nbegin\n  F;\nend.\n",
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
            if ins.mnemonic in ("les", "lds", "shl"):
                print("  %04X %-14s %s" % (ins.addr, ins.raw.hex(" "), ins.text))

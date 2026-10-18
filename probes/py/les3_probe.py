"""LES round 3: record-field and byte-store spellings (0D57:015F).

M1/M2/M4 nail absolute/indexed LES. Game consumers: `les;
add di,9` as an assign destination (Insert-shaped, maxlen
0x1C/0x08 - i.e. `P^.S := 'lit'`) and `mov byte es:[di+9],0`.
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "N1": "program N1;\ntype Rec = record\n  X: Byte;\n  S: string[28];\nend;\ntype PR = ^Rec;\nvar P: PR;\nprocedure F; far;\nbegin\n  P^.S := 'literal-text-here';\nend;\nbegin\n  New(P);\n  F;\nend.\n",
    "N2": "program N2;\ntype BA = array[0..255] of Byte;\ntype PBA = ^BA;\nvar P: PBA;\nprocedure F; far;\nbegin\n  P^[9] := 0;\nend;\nbegin\n  F;\nend.\n",
    "N3": "program N3;\ntype Rec = record\n  X: Byte;\n  S: string[28];\nend;\ntype PR = ^Rec;\nvar T: array[0..3] of PR;\nvar I: Byte;\nprocedure F; far;\nbegin\n  T[I]^.S := 'lit';\nend;\nbegin\n  I := 1;\n  F;\nend.\n",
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
            if ins.mnemonic == "mov" and "es:" in ins.text:
                print("  %04X %-14s %s" % (ins.addr, ins.raw.hex(" "), ins.text))

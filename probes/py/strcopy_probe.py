"""StrCopy/Copy-fn/Append battery (OTCHLAN 0D57:0573 rows).

Game 05A7 calls the Copy core with two far arms (no
index/count); 05AD calls the Copy-fn core with one arm and
05BD appends one literal (accumulator threading). Battery:
StrCopy, Copy-function, and Append spellings in a far proc.
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "S1": "program S1;\nuses Strings;\nvar Buf: array[0..79] of Char;\nvar S: string;\nprocedure F; far;\nbegin\n  StrCopy(Buf, S);\nend;\nbegin\n  S := 'hi';\n  F;\nend.\n",
    "S2": "program S2;\nvar S1, S2: string;\nprocedure F; far;\nbegin\n  S2 := Copy(S1, 2, 3);\nend;\nbegin\n  S1 := 'hello';\n  F;\nend.\n",
    "S3": "program S3;\nvar S1, S2: string;\nprocedure F; far;\nbegin\n  Append(S1, S2);\n  Append(S1, 'lit');\nend;\nbegin\n  S1 := 'a';\n  S2 := 'b';\n  F;\nend.\n",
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

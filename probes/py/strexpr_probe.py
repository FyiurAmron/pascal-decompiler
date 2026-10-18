"""String-expression battery round 2 (OTCHLAN accumulator family).

Round 1 fixes: Strings.TPU ships nowhere (drop StrCopy),
program/variable name clash, Append is file-only (the
0xAE9/0x518 cores are internal concat-append entries).
Battery: Copy-fn, `+` chains, Delete, ReadLn(S).
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "Q2": "program Q2;\nvar S1, S2: string;\nprocedure F; far;\nbegin\n  S2 := Copy(S1, 2, 3);\nend;\nbegin\n  S1 := 'hello';\n  F;\nend.\n",
    "Q3": "program Q3;\nvar S1: string;\nprocedure F; far;\nbegin\n  S1 := S1 + 'xy';\nend;\nbegin\n  S1 := 'a';\n  F;\nend.\n",
    "Q5": "program Q5;\nvar S: string;\nprocedure F; far;\nbegin\n  ReadLn(S);\n  Delete(S, 1, 2);\nend;\nbegin\n  F;\nend.\n",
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

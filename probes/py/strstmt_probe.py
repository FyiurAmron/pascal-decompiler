"""String-statement spellings battery (OTCHLAN row family 3).

Game 0D57:0614 shows `lea-dst + maxlen + call str_insert`
with no literal arm (assign-from-result vs Insert ambiguity);
lea dsts pair with lea/lit/var/result sources. Battery:
`Insert`, var-to-var assign, result assign, `Copy`,
`Append`, `Delete`, and `ReadLn(S)` shapes in a far proc.
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "T1": "program T1;\nvar S: string;\nprocedure F; far;\nbegin\n  Insert('a', S, 2);\nend;\nbegin\n  S := 'hello';\n  F;\nend.\n",
    "T2": "program T2;\nvar S1, S2: string;\nprocedure F; far;\nbegin\n  S1 := S2;\nend;\nbegin\n  S2 := 'hello';\n  F;\nend.\n",
    "T3": "program T3;\nvar S: string;\nfunction G: string; far;\nbegin\n  G := 'abc';\nend;\nprocedure F; far;\nbegin\n  S := G;\nend;\nbegin\n  F;\nend.\n",
    "T4": "program T4;\nvar S1, S2: string;\nprocedure F; far;\nbegin\n  S2 := Copy(S1, 2, 3);\n  S1 := S1 + 'x';\nend;\nbegin\n  S1 := 'hello';\n  F;\nend.\n",
    "T5": "program T5;\nvar S: string;\nprocedure F; far;\nbegin\n  ReadLn(S);\n  Delete(S, 1, 2);\nend;\nbegin\n  F;\nend.\n",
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

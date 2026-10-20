"""Value-string param copy prologue (OTCHLAN 0D57:0573 family).

Game span 0573 opens with `lds si,[bp+off]` + `rep movsb`
copies of two far-pointer params into [bp-0x100]/[bp-0x200]
buffers; recover names the params value-strings. Battery:
does TPC generate this prologue for open-string value
params in a far procedure, and at which temp depths?

V3/V4 add scalar `var` slots: byte store-throughs in the
callee and frame-local Byte addresses (`lea` plus
`push ss`) at the call site, the shape behind 13ED:3466.
"""
import sys
sys.path.insert(0, ".")
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "V1": "program V1;\nprocedure F(S1: string; S2: string; var W: Word); far;\nbegin\n  W := Length(S1) + Length(S2);\nend;\nvar W: Word;\nbegin\n  W := 0;\n  F('aaa', 'b', W);\nend.\n",
    "V2": "program V2;\nprocedure F(S1: string); far;\nbegin\nend;\nbegin\n  F('aaa');\nend.\n",
    "V3": "program V3;\nprocedure F(S: string; var B1, B2: Byte); far;\nbegin\n  B1 := 1;\n  B2 := 2;\nend;\nvar S: string; B1, B2: Byte;\nbegin\n  S := 'x';\n  F(S, B1, B2);\nend.\n",
    "V4": "program V4;\nprocedure F(S: string; var B1, B2: Byte); far;\nbegin\n  B1 := 1;\n  B2 := 2;\nend;\nprocedure G; far;\nvar S: string; B1, B2: Byte;\nbegin\n  S := 'x';\n  F(S, B1, B2);\nend;\nbegin\n  G;\nend.\n",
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
            if ins.mnemonic in ("lds", "les", "lodsb", "stosb", "xchg",
                                "rep movsb", "cld") \
                    or "bp -" in ins.text or "bp +" in ins.text \
                    or "es:[" in ins.text \
                    or ins.mnemonic in ("sub", "retf"):
                print("  %04X %-14s %s" % (ins.addr, ins.raw.hex(" "), ins.text))

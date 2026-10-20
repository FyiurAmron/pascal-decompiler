"""Scalar frame-locals codegen (OTCHLAN row family 2a).

Game spans use word/byte locals ([bp-2] counters,
[bp-0x101] bytes) the frame model leaves anonymous.
Battery: declaration order/packing for mixed
byte/word/string locals in a far procedure, and access
bytes for counter compares.
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "F1": "program F1;\nprocedure F(I: Byte); far;\nvar W: Word;\nvar B: Byte;\nbegin\n  W := 0;\n  B := 0;\n  while W < 100 do begin\n    W := W + 1;\n    B := I;\n  end;\nend;\nbegin\n  F(3);\nend.\n",
    "F2": "program F2;\nprocedure F; far;\nvar S: string;\nvar W: Word;\nbegin\n  W := 0;\n  S := 'abc';\nend;\nbegin\n  F;\nend.\n",
    "F3": "program F3;\nprocedure F; far;\nvar B: Byte;\nvar S: string;\nbegin\n  B := 1;\n  S := '';\nend;\nbegin\n  F;\nend.\n",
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
            if "bp -" in ins.text or "bp+" in ins.text \
                    or ins.mnemonic in ("sub", "retf"):
                print("  %04X %-14s %s" % (ins.addr, ins.raw.hex(" "), ins.text))

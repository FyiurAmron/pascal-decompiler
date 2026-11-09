"""124E hypothesis: bounded LongInt-to-string (Str) core.

Game 0x17C6:1570 site 15D4 pushes (0, I, 0, dest-lea, 0xFF)
before lcalling 0x124E - shape of Str(value dx:ax, dest,
maxlen). If the probe's Str core fingerprints to the same
bytes (or the call shape matches), 124E gets a catalog
entry plus a row; otherwise the hypothesis dies.
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
from tpdecomp.helpers import shape_offsets
from tpdecomp.reconstruct import analyse
CANDS = {
    "S1": "program S1;\nvar S: string;\nvar L: LongInt;\n"
          "procedure F; far;\nbegin\n  Str(L, S);\nend;\n"
          "begin\n  L := 12345;\n  F;\nend.\n",
    "S2": "program S2;\nvar S: string[10];\nvar I: Integer;\n"
          "procedure F; far;\nbegin\n  Str(I, S);\nend;\n"
          "begin\n  I := 42;\n  F;\nend.\n",
    "S3": "program S3;\nvar S: string[10];\nvar B: Byte;\n"
          "procedure F; far;\nbegin\n  Str(B, S);\nend;\n"
          "begin\n  B := 7;\n  F;\nend.\n",
    "S4": "program S4;\nvar S: string[10];\nvar I: ShortInt;\n"
          "procedure F; far;\nbegin\n  Str(I, S);\nend;\n"
          "begin\n  I := -7;\n  F;\nend.\n",
    "S5": "program S5;\nvar S: string[10];\n"
          "procedure F; far;\nvar B: Byte;\n"
          "begin\n  B := 7;\n  Str(ShortInt(B), S);\nend;\n"
          "begin\n  F;\nend.\n",
}
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CANDS)
    for name in CANDS:
        print("=" * 20, name)
        if name + ".EXE" not in out:
            print("COMPILE-FAIL")
            continue
        blob = out[name + ".EXE"]
        mz = parse_mz(blob)
        _, _, system_seg, _, _ = analyse(blob)
        bounds = dict(mz.relocation_segment_ranges())
        helpers = shape_offsets(
            mz.image[system_seg * 16:bounds[system_seg] * 16])
        for off, shape in sorted(helpers.items()):
            print("  helper %04X -> %s pops=%s" % (
                off, shape.name, shape.pops))
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        for ins in disassemble(seg, 0, set()):
            print("  %04X %-16s %s" % (
                ins.addr, ins.raw.hex(" "), ins.text))

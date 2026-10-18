"""Fingerprint string-helper call targets in T1-T5 probes vs game OTCHLAN.

Prints (probe, helper-offset) -> fingerprint name plus the game
names for the 2EF6 Copy/Append/Insert sites, so rows key on
names that agree on both sides.
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.helpers import shape_offsets
from tpdecomp.disasm import disassemble
from tpdecomp.mz import main_segment
CANDS = {
    "T1": "program T1;\nvar S: string;\nprocedure F; far;\nbegin\n  Insert('a', S, 2);\nend;\nbegin\n  S := 'hello';\n  F;\nend.\n",
    "T4": "program T4;\nvar S1, S2: string;\nprocedure F; far;\nbegin\n  S2 := Copy(S1, 2, 3);\n  S1 := S1 + 'x';\nend;\nbegin\n  S1 := 'hello';\n  F;\nend.\n",
    "T5": "program T5;\nvar S: string;\nprocedure F; far;\nbegin\n  ReadLn(S);\n  Delete(S, 1, 2);\nend;\nbegin\n  F;\nend.\n",
}
if __name__ == "__main__":
    from tpdecomp.reconstruct import analyse as analyse_exe
    out = dosbox.compile_all("7.01", CANDS)
    for name in CANDS:
        print("=" * 20, name)
        if name + ".EXE" not in out:
            print("COMPILE-FAIL")
            continue
        blob = out[name + ".EXE"]
        mz = parse_mz(blob)
        try:
            _, _, system_seg, _, _ = analyse_exe(blob)
        except Exception as err:
            print("ANALYSE-FAIL", err)
            continue
        bounds = dict(mz.relocation_segment_ranges())
        helpers = shape_offsets(
            mz.image[system_seg * 16:bounds[system_seg] * 16])
        for off, shape in sorted(helpers.items()):
            if shape.name.startswith(("str_", "text_", "file_", "io_")):
                print("  helper %04X -> %s" % (off, shape.name))
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        for ins in disassemble(seg, 0, set()):
            if ins.mnemonic == "lcall" and ins.far_call is not None:
                seg2, off = ins.far_call
                shape = helpers.get(off)
                if shape is not None and shape.name.startswith(
                        ("str_", "text_", "file_", "io_")):
                    print("  call at %04X -> %s(%04X)" % (
                        ins.addr, shape.name, off))

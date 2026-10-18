"""Dump Str-core helper bytes (head 16 + retf) for fingerprinting."""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
from tpdecomp.reconstruct import analyse
CANDS = {
    "S1": "program S1;\nvar S: string;\nvar L: LongInt;\n"
          "procedure F; far;\nbegin\n  Str(L, S);\nend;\n"
          "begin\n  L := 12345;\n  F;\nend.\n",
}
if __name__ == "__main__":
    out = dosbox.compile_all("7.01", CANDS)
    print("keys:", sorted(out))
    if "S1.EXE" not in out:
        print("LOG:", out.get("S1.LOG", b"")[:500])
        raise SystemExit(1)
    blob = out["S1.EXE"]
    mz = parse_mz(blob)
    _, _, system_seg, _, _ = analyse(blob)
    bounds = dict(mz.relocation_segment_ranges())
    seg = bytes(mz.image[system_seg * 16:bounds[system_seg] * 16])
    lo, hi = main_segment(mz)
    main = bytes(mz.image[lo:hi])
    target = None
    for ins in disassemble(main, 0, set()):
        if ins.mnemonic == "lcall" and ins.far_call is not None:
            seg2, off = ins.far_call
            if off == 0x663:
                target = off
    print("target:", hex(target) if target else None)
    print("head16:", seg[target:target + 16].hex(" "))
    print("head32:", seg[target:target + 32].hex(" "))
    print("code:")
    for ins in disassemble(seg[target:target + 48], target, set())[:14]:
        print("  %04X %-16s %s" % (ins.addr, ins.raw.hex(" "),
                                   ins.text))

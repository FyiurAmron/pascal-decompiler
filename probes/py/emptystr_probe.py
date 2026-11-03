"""Empty-string literal codegen (OTCHLAN 0D57/13ED tiling battery).

Game sites 0D57:1F25 and 13ED:2AE7 are single `00` bytes directly
loaded as string addresses (mov di), i.e. suspected `''`
literals whose length-0 record the scanner rejects, blocking
run tiling over 43KB of ready spans. Battery: which spellings
pool a `db 0` literal in the code segment?

BOMBKI main-body row (vision_strclear.md):

  SC1  `S := '';`: must thread a lone `mov byte [S], 0`
       (C6 06 form), no literal record, no helper call.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/emptystr_probe.py
"""
import sys
sys.path.insert(0, "tests")
import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
CANDS = {
    "E1": "program E1;\nvar S: string;\nbegin\n  S := '';\n  WriteLn(S);\nend.\n",
    "E2": "program E2;\nbegin\n  WriteLn('');\nend.\n",
    "E3": "program E3;\nvar S: string;\nbegin\n  S := 'abc';\n  if S = '' then WriteLn('empty');\nend.\n",
    "E4": "program E4;\nvar S: string;\nbegin\n  S := '' + 'abc';\n  WriteLn(S);\nend.\n",
    "E5": "program E5;\nvar S: string;\nbegin\n  S := 'first';\n  S := '';\n  S := 'last';\n  WriteLn(S);\nend.\n",
}
CASES = {
    "SC1": "program SC1;\nvar S: string;\nbegin\n  S := 'SYF';\n"
           "  S := '';\nend.\n",
}


def body_of(exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    seg = bytes(mz.image[lo:hi])
    relocs = {l - lo for l in mz.reloc_linear() if lo <= l < hi}
    return disassemble(seg[mz.ip:], mz.ip, relocs)


def mnems(insns):
    return [(i.mnemonic, i.raw.hex()) for i in insns]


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
        # literal pool: lone 00 bytes and their neighbors
        for i in range(len(seg) - 3):
            if seg[i] == 0 and seg[i + 1] != 0:
                print("  %04X lone-00 next=%02X %r" % (i, seg[i + 1], seg[i + 1:i + 8]))
        insns = list(disassemble(seg, 0, set()))
        for n, ins in enumerate(insns):
            if ins.mnemonic == "mov" and ins.raw[:1] == b"\xbf":
                imm = int.from_bytes(ins.raw[1:3], "little")
                if 0 <= imm < len(seg) and seg[imm] == 0:
                    print("  mov-di-to-00: %04X -> %04X ctx=%s" % (
                        ins.addr, imm, seg[imm:imm + 6].hex(" ")))

    for version in ("7.01", "7.0"):
        out = dosbox.compile_all(version, CASES, timeout=300)
        for name in CASES:
            exe = out.get(name + ".EXE")
            assert exe is not None, (version, name,
                                     out.get(name + ".LOG", b"")[-500:])
        sc1 = body_of(out["SC1.EXE"])
        clears = [i for i in sc1 if i.raw[:2] == b"\xc6\x06"
                  and len(i.raw) == 5 and i.raw[4] == 0]
        assert len(clears) == 1, (version, mnems(sc1))
        print(f"{version} SC1: lone C6 06 {clears[0].raw.hex()}")
    print("emptystr: OK")

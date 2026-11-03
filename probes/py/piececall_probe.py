"""Probe Pascal `Callee;` codegen to an earlier procedure (7.01 and 7.0).

Main-procedure spans call sibling span starts with a bare
near call (`E8 rel16`, no setup pushes - 12 BOMBKI sites,
see docs/visions/vision_piececall.md). Cases:

  PC1  `Callee;` from a later procedure: must compile to
       the 3-byte `E8 rel16` form targeting the callee's
       first code byte (entry past its pooled literals).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/piececall_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble

CASES = {
    "PC1": "program PC1;\n{$S-}\n"
           "procedure Callee;\nbegin\n  WriteLn('x');\nend;\n"
           "procedure Caller;\nbegin\n  WriteLn('y');\n  Callee;\nend;\n"
           "begin\n  Caller;\nend.\n",
}

for version in ("7.01", "7.0"):
    out = dosbox.compile_all(version, CASES, timeout=300)
    for name in CASES:
        exe = out.get(name + ".EXE")
        assert exe is not None, (version, name,
                                 out.get(name + ".LOG", b"")[-500:])
        mz = parse_mz(exe)
        lo, hi = main_segment(mz)
        seg = bytes(mz.image[lo:hi])
        relocs = {l - lo for l in mz.reloc_linear() if lo <= l < hi}
        insns = disassemble(seg, 0, relocs)
        calls = [i for i in insns if i.mnemonic == "call"
                 and i.raw[:1] == b"\xe8" and len(i.raw) == 3]
        # Main -> Caller plus Caller -> Callee.
        assert len(calls) == 2, (version, name,
                                 [(i.addr, i.raw.hex()) for i in calls])
        # The intra-procedure call (below the main entry) is the
        # `Callee;` statement: 3-byte E8 to the callee entry.
        inner = [i for i in calls if i.addr < mz.ip]
        assert len(inner) == 1, (version, name, mz.ip,
                                 [(i.addr, i.raw.hex()) for i in calls])
        assert inner[0].branch_target is not None, (version, name)
        print(f"{version} {name}: Callee; -> e8 "
              f"(entry {inner[0].branch_target:#x})")
print("piececall: OK")

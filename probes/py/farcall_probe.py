"""Probe same-segment far-call spelling by call model (7.01 and 7.0).

DIGIWARR unit code calls a far sibling as `push cs; call
near` (4 bytes) where the renderer emits a Pascal call that
assembles to `lcall` (5 bytes). Cases: a unit with two
interface (far) procedures, the second calling the first
from Pascal, under {$F-} (UFN) and {$F+} (UFF); plus a
near private callee control (UFP).

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/farcall_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz
from tpdecomp.disasm import disassemble

BODY = ("interface\nprocedure PA; far;\nprocedure PB; far;\n"
        "implementation\nvar G: Word;\n"
        "procedure PA;\nbegin\n  G := G + 1;\nend;\n"
        "procedure PB;\nbegin\n  PA;\nend;\nend.\n")
SRC = {
    "UFN": "unit UFN;\n{$F-}{$S-}\n" + BODY,
    "UFF": "unit UFF;\n{$F+}{$S-}\n" + BODY,
    "UFP": "program UFP;\nuses UFN, UFF;\nbegin\n  UFN.PB; UFF.PB;\nend.\n",
}

for version in ("7.01", "7.0"):
    out = dosbox.compile_all(version, SRC, timeout=300)
    exe = out.get("UFP.EXE")
    assert exe is not None, out.get("UFP.LOG", b"")[-200:]
    mz = parse_mz(exe)
    print(version, "ranges:", [(hex(a), hex(b))
                                for a, b in mz.relocation_segment_ranges()])
    linked = mz.image.find(b"\x0e\xe8")
    print(version, "push cs;call sites:", end=" ")
    hits, pos = [], 0
    while True:
        pos = mz.image.find(b"\x0e\xe8", pos)
        if pos < 0:
            break
        hits.append(hex(pos))
        pos += 1
    print(hits)
    # dump each small unit segment fully
    for start, end in mz.relocation_segment_ranges():
        size = (end - start) * 16
        if size > 96:
            continue
        seg = bytes(mz.image[start*16:end*16])
        rel = {o for h, o in mz.relocs if h == start}
        insns = disassemble(seg[:max(0, len(seg.rstrip(b"\x00")))], 0, rel)
        print(f"  seg {start:04X}:", " | ".join(i.text for i in insns[:14]))
print("FARCALL-PROBE-OK")

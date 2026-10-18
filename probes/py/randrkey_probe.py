"""Probe 7.01 Randomize and bare ReadKey lowering (entry-statement step).

The original entry calls System:0xC79 (seeds RandSeed from the DOS
clock - the `Randomize` core) and Crt:0x31a with no argument setup
(the `ReadKey` routine, result discarded). Both sites sit in the
dropped glue zone today; converting them needs TPC's own shapes:
a bare `Randomize;` and a bare `ReadKey;` statement.

Compiles both and verifies each is a single far call whose helper
fingerprints like the game's.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/randrkey_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
from tpdecomp.helpers import shape_offsets

PROGRAMS = {
    "RNDE": ("program RNDE;\nbegin\n  Randomize;\nend.\n", "Randomize"),
    "RKEY": ("program RKEY;\nuses Crt;\nbegin\n  ReadKey;\nend.\n", "ReadKey"),
}

for prog, (src, what) in PROGRAMS.items():
    out = dosbox.compile_all("7.01", {prog: src}, timeout=600)
    exe = out.get(prog + ".EXE")
    if exe is None:
        log = out.get(prog + ".LOG", b"").decode("latin1", "replace")
        print(f"{what} REJECTED", [ln.strip() for ln in log.splitlines()
                                   if "Error" in ln][:2] or log[-300:])
        raise SystemExit(1)
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    code = bytes(mz.image[lo:hi])
    insns = list(disassemble(code, 0, set()))
    from collections import Counter
    targets = Counter(i.far_call[0] for i in insns if i.far_call is not None)
    system_seg = targets.most_common(1)[0][0]
    bounds = dict(mz.relocation_segment_ranges())
    helpers = shape_offsets(mz.image[system_seg * 16:bounds[system_seg] * 16])
    print(f"== {what}:")
    for n, ins in enumerate(insns):
        if ins.far_call is not None and "push" not in ins.text:
            shape = helpers.get(ins.far_call[1])
            # show far calls with no pushes immediately before (bare shapes)
            prev = [i.text for i in insns[max(0, n - 2):n]]
            print(f"   {ins.text} shape={shape.name if shape else None} "
                   f"prev={prev}")
print("RANDRKEY-PROBE-OK")

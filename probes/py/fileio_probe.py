"""Probe 7.01 Text-file Assign/Reset/Rewrite/Close lowering (file-I/O step).

Pre-entry carries Assign, Reset/Rewrite and Close call sites
against System file helpers (`file_assign`, `file_open`,
`file_close` fingerprints); converting them needs the exact
argument setup plus which `file_open` entry is Reset and
which is Rewrite (the catalog notes two entries five bytes
apart without pinning the direction).

Compiles a program driving all four on two Text files and
prints each site's instructions, the entries hit, and their
fingerprints against the helper catalog.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/fileio_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
from tpdecomp.helpers import shape_offsets

SRC = """program FIO;
var T, U: Text;
begin
  Assign(T, 'ALPHA');
  Rewrite(T);
  WriteLn(T, 'hi');
  Close(T);
  Assign(U, 'BETA');
  Reset(U);
  Close(U);
end.
"""

out = dosbox.compile_all("7.01", {"FIO": SRC}, timeout=600)
exe = out.get("FIO.EXE")
if exe is None:
    log = out.get("FIO.LOG", b"").decode("latin1", "replace")
    print("REJECTED", [line.strip() for line in log.splitlines()
                       if "Error" in line][:2] or log[-300:])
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
for n, ins in enumerate(insns):
    if ins.far_call is not None and ins.far_call[0] == system_seg:
        shape = helpers.get(ins.far_call[1])
        if shape is not None and shape.name.startswith(
                ("file_", "text_", "io_")):
            print(f"--- lcall {ins.far_call[1]:04X}h "
                  f"({shape.name}):")
            for k in range(max(0, n - 6), min(len(insns), n + 2)):
                print(f"    {insns[k].text}")
print("FILEIO-PROBE-OK")

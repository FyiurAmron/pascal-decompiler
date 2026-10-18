"""Probe 7.01 Random(N) + C lowering (random-add step).

129D holds ~90 `W := Random(N) + C` sites the recognizer
misses: the known shape handles only `+ 1` (`inc ax`, probe
R3) and deliberately skipped `+ 2` (two `inc`, probe R4). The
game's sites carry general constants (`add ax, 0x14` for
+20, also +10 and +30).

Compiles `W := Random(N) + 20` (and the +2 control) and
proves the add template is `05 imm16` after the helper call,
with the +2 form still the double `inc`.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/rndadd_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
from tpdecomp.helpers import shape_offsets

SRC = """program RNA;
var W, V: Word;
begin
  W := Random(38) + 20;
  V := Random(5) + 2;
  WriteLn(W, V);
end.
"""

out = dosbox.compile_all("7.01", {"RNA": SRC}, timeout=600)
exe = out.get("RNA.EXE")
if exe is None:
    log = out.get("RNA.LOG", b"").decode("latin1", "replace")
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
rnd = {off for off, shape in helpers.items()
       if shape.name == "random_limit"}
assert len(rnd) == 1
forms = []
for n in range(len(insns)):
    if insns[n].far_call is not None and insns[n].far_call[1] in rnd \
            and insns[n].far_call[0] == system_seg:
        tail = [i.raw.hex() for i in insns[n + 1:n + 4]]
        forms.append(tuple(tail))
        print(f"call @{insns[n].addr:#x}: {[i.text for i in insns[n-2:n+4]]}")
print("tails:", forms)
assert any(t[0] == "051400" for t in forms), "no add ax,20 form"
assert any(t[0] == "40" and t[1] == "40" for t in forms), "no double inc"
print("RNDADD-PROBE-OK")

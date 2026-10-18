"""Probe 7.01 Read(T, LongInt) lowering (long-read step).

Pre-entry holds one `Read(T, L)` site with a LongInt destination
(@0x7f89: file setup, 072Dh arm, `mov [L], ax` + `mov [L+2], dx`,
Write closer, IOResult - 27 bytes vs 23 for word). Converting it
needs TPC's own template: the same skeleton with the store pair.

Compiles `Read(T, L)` for a LongInt and verifies the shape
structurally against the linked System fingerprints.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/rdlong_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
from tpdecomp.helpers import shape_offsets

SRC = """program RDL;
var T: Text; L: LongInt;
begin
  Assign(T, 'PLIKI.TPU');
  Reset(T);
  Read(T, L);
  WriteLn(L);
  Close(T);
end.
"""

out = dosbox.compile_all("7.01", {"RDL": SRC}, timeout=600)
exe = out.get("RDL.EXE")
if exe is None:
    log = out.get("RDL.LOG", b"").decode("latin1", "replace")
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
by_name = {}
for off, shape in helpers.items():
    by_name.setdefault(shape.name, off)
print("helper offsets:", {k: hex(v) for k, v in by_name.items()})

found = 0
for n in range(len(insns) - 6):
    if insns[n].raw[:1] == b"\xbf" and insns[n + 1].raw == b"\x1e" \
            and insns[n + 2].raw == b"\x57":
        arm = insns[n + 3]
        if arm.far_call is None:
            continue
        shape = helpers.get(arm.far_call[1])
        if shape is None or shape.name != "text_read_int":
            continue
        low, high = insns[n + 4], insns[n + 5]
        if low.raw[:1] != b"\xa3" or len(low.raw) != 3:
            continue
        if high.mnemonic != "mov" or high.raw[:1] != b"\x89" \
                or len(high.raw) != 4:
            continue
        lo_off = int.from_bytes(low.raw[1:3], "little")
        hi_off = int.from_bytes(high.raw[2:4], "little")
        if hi_off != lo_off + 2:
            continue
        closer, check = insns[n + 6], insns[n + 7]
        cs = helpers.get(closer.far_call[1]) if closer.far_call else None
        ks = helpers.get(check.far_call[1]) if check.far_call else None
        print(f"LongInt Read site @{insns[n].addr:#x}:")
        for i in insns[n:n + 8]:
            print(f"   {i.raw.hex(' '):16s} {i.text}")
        assert cs is not None and cs.name == "text_write_close", \
            cs and cs.name
        assert ks is not None and ks.name == "io_check", ks and ks.name
        found += 1
assert found == 1, found
print("RDLONG-PROBE-OK")

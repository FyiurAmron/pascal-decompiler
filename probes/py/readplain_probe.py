"""Probe 7.01 Read(T, word) and LongInt div-assign lowering (read step).

Pre-entry holds 70 `Read(T, Gxxxx)` sites (disk file, word
destinations) plus one LongInt `L := L div M` assignment.
Converting them needs TPC's own templates: the plain Read
shape (no terminator - the docstring shape ends with the
Write closer and IOResult, never probe-verified for the
non-ReadLn form) and the div-assign order (divisor loaded and
sign-extended first, then the destination as dividend).

Compiles one program exercising both and verifies the shapes
structurally against the linked System fingerprints.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/readplain_probe.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

import dosbox
from tpdecomp.mz import parse_mz, main_segment
from tpdecomp.disasm import disassemble
from tpdecomp.helpers import shape_offsets

SRC = """program RDP;
var T: Text; W: Word; I: Integer; L: LongInt; M: Integer;
begin
  Assign(T, 'PLIKI.TPU');
  Reset(T);
  Read(T, W);
  Read(T, I);
  L := 10;
  M := 3;
  L := L div M;
  Close(T);
end.
"""

out = dosbox.compile_all("7.01", {"RDP": SRC}, timeout=600)
exe = out.get("RDP.EXE")
if exe is None:
    log = out.get("RDP.LOG", b"").decode("latin1", "replace")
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

# Read shape: file setup, arm lcall, word store, closer, io_check.
for n in range(len(insns) - 5):
    if insns[n].raw[:1] == b"\xbf" and insns[n + 1].raw == b"\x1e" \
            and insns[n + 2].raw == b"\x57":
        arm = insns[n + 3]
        if arm.far_call is None:
            continue
        shape = helpers.get(arm.far_call[1])
        if shape is None or shape.name != "text_read_int":
            continue
        store = insns[n + 4]
        closer, check = insns[n + 5], insns[n + 6]
        cs = helpers.get(closer.far_call[1]) if closer.far_call else None
        ks = helpers.get(check.far_call[1]) if check.far_call else None
        print(f"Read site @{insns[n].addr:#x}:")
        for i in insns[n:n + 7]:
            print(f"   {i.raw.hex(' '):16s} {i.text}")
        assert store.mnemonic == "mov" and store.raw[:1] in (b"\xa3", b"\x89"), \
            store.text
        assert cs is not None and cs.name == "text_write_close", \
            cs and cs.name
        assert ks is not None and ks.name == "io_check", ks and ks.name
        print("READ-PLAIN-OK")

# Div assign: sext(M) to cx:bx, load L to dx:ax, lcall long_div,
# store dx:ax back to L.
for n in range(len(insns) - 8):
    if insns[n].raw[:1] == b"\xa1" and insns[n + 1].raw == b"\x99" \
            and insns[n + 2].raw == b"\x8b\xc8" \
            and insns[n + 3].raw == b"\x8b\xda" \
            and insns[n + 4].raw[:1] == b"\xa1" \
            and insns[n + 5].raw[:1] == b"\x8b" \
            and insns[n + 6].far_call is not None:
        shape = helpers.get(insns[n + 6].far_call[1])
        if shape is None or shape.name != "long_div":
            continue
        print(f"div site @{insns[n].addr:#x}:")
        for i in insns[n:n + 10]:
            print(f"   {i.raw.hex(' '):16s} {i.text}")
        assert insns[n + 7].raw[:1] == b"\xa3"
        assert insns[n + 8].raw[:2] == b"\x89\x16"
        print("DIV-ASSIGN-OK")
print("READPLAIN-PROBE-OK")

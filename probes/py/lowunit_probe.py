"""Probe 7.01 low-table typed constants (DS-relative form).

TPC places typed constants at ds:0002h. TPC emits a
string-array read as I*stride + (F - lo*stride + 2) with no
dec, so each 1-based field sits at offset base + stride - 2
(see probes/py/lowtwin_probe.py, forced since lo=0 would put
K0000 at offset -2): the linked code still addresses base
0000h/002Eh/005Bh with no ES override. A packed variant
record overlays the differing string widths on one byte
image. The probe builds the unit from OTCHLAN's low bytes,
links it, and checks the data placement and the three base folds.

Run: TMPDIR=build/tmp PYTHONPATH=. python3 probes/py/lowunit_probe.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from tpdecomp.dosbox import compile_make
from tpdecomp.disasm import disassemble
from tpdecomp.mz import parse_mz
from tpdecomp.unit_reconstruct import low_data_unit_source

TABLES = {0x0000: (98, 2), 0x002E: (75, 2), 0x005B: (35, 3)}

data = (ROOT / "corpus" / "OTCHLAN.EXE").read_bytes()
original = parse_mz(data)
ds_base = max(original.reloc_targets()) * 16
raw = original.image[ds_base + 2:ds_base + 0xC4]
low = low_data_unit_source(raw, TABLES, "TPDLOW")
if low is None:
    print("FAILED: low_data_unit_source declined")
    raise SystemExit(1)

main = """program M;
uses TPDLOW;
var I: Word;
    C: Char;
begin
  I := 1;
  C := TPDLOW.Low.K0000[I][1];
  C := TPDLOW.Low.K002E[I][1];
  C := TPDLOW.Low.K005B[I][1];
end.
"""
out = compile_make("7.01", {"TPDLOW": low, "M": main}, "M",
                   objects={}, timeout=600)
if "M.EXE" not in out:
    log = out.get("M.LOG", b"").decode("latin1", "replace")
    print("REJECTED", log[-400:])
    raise SystemExit(1)

linked = parse_mz(out["M.EXE"])
pos = linked.image.find(raw)
if pos < 0 or pos % 16 != 2 or linked.image[pos - 2:pos] != b"\0\0":
    print("FAILED: low bytes not at ds:0002h", hex(pos))
    raise SystemExit(1)

text = []
for ins in disassemble(bytes(linked.image), 0, set()):
    text.append(ins.text)
    if ins.addr > 0x200:
        break
joined = "\n".join(text)
for want in ("[di + 1]", "[di + 0x2f]", "[di + 0x5c]"):
    if want not in joined:
        print("FAILED: missing base fold", want)
        raise SystemExit(1)

print("OK low unit at ds:0002h..00C4h; bases 0000h/002Eh/005Bh fold")

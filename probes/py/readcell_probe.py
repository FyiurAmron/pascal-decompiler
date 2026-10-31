"""Read into table cells (vision_readtablecell.md).

T1 is the vision as-written: `Read(F, T[I].B)` with a global
Text file, a 34-stride record array and a byte index. T2 uses
a word array at stride 2 (site 2). T3 parks a byte-function
result into the same cell (Pos variant, no Read). H1 links T1
so the helpers identify by fingerprint. A hit is the read
triple with the value parked across a mul index - the 13ED
game shape. The verdict byte is the park encoding ($8A game
vs $88 clean): $88 parks the sites as db-only with proof.

Run: TMPDIR=build/tmp PYTHONPATH=. python3 probes/py/readcell_probe.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.helpers import shape_offsets
from tpdecomp.mz import parse_mz
from tpdecomp.tpu import parse_tpu

REC = """unit %s;
interface
type Rec = record
  B: Byte;
  Pad: array[1..33] of Byte;
end;
var F: Text;
var T: array[1..40] of Rec;
procedure P(I: Byte);
implementation
procedure P(I: Byte);
begin
  %s
end;
end.
"""

T1 = REC % ("T1", "Read(F, T[I].B);")

T2 = """unit T2;
interface
var F: Text;
var W: array[1..40] of Word;
procedure P(I: Byte);
implementation
procedure P(I: Byte);
begin
  Read(F, W[I]);
end;
end.
"""

T3 = """unit T3;
interface
type Rec = record
  B: Byte;
  Pad: array[1..33] of Byte;
end;
var T: array[1..40] of Rec;
procedure P(I: Byte; S: string);
implementation
procedure P(I: Byte; S: string);
begin
  T[I].B := Pos('x', S);
end;
end.
"""

H1 = """program H1;
uses T1;
begin
  Assign(F, 'x');
  P(3);
end.
"""


def verdict(code):
    ins = list(disassemble(bytes(code), 0, set()))
    parks = []
    for n, i in enumerate(ins):
        if i.raw[:1] == b"\x8a" and len(i.raw) == 2 \
                and i.raw[1] == 0xC8:
            parks.append((n, "$8A"))
        elif i.raw[:1] == b"\x88" and len(i.raw) == 2 \
                and i.raw[1] == 0xC1:
            parks.append((n, "$88"))
    return ins, parks


def show(tag, code):
    ins, parks = verdict(code)
    print("%s: parks=%s" % (tag, parks))
    if parks:
        n = parks[0][0]
        for i in ins[max(0, n - 8):n + 10]:
            print("   %04x %-28s %s" % (i.addr, i.raw.hex(" "), i.text))
        print("   --")
    else:
        for i in ins:
            print("   %04x %-28s %s" % (i.addr, i.raw.hex(" "), i.text))
        print("   --")


def main():
    out = dosbox.compile_all("7.01", {"T1": T1, "T2": T2, "T3": T3,
                                      "H1": H1}, timeout=600)
    rc = 0
    for name in ("T1", "T2", "T3"):
        key = name + ".TPU"
        if key not in out:
            print(name, "COMPILE-FAILED")
            print(out.get(name + ".LOG", b"").decode("latin1", "replace"))
            rc = 1
            continue
        for b, block in enumerate(parse_tpu(out[key]).blocks):
            show("%s block%d len=%d" % (name, b, len(block.code)),
                 block.code)
    if "H1.EXE" not in out:
        print("H1 COMPILE-FAILED")
        print(out.get("H1.LOG", b"").decode("latin1", "replace"))
        return 1
    mz = parse_mz(out["H1.EXE"])
    bounds = dict(mz.relocation_segment_ranges())
    for seg, end in bounds.items():
        cand = shape_offsets(bytes(mz.image[seg * 16:end * 16]))
        if any(h.name == "text_read_int" for h in cand.values()):
            continue
        show("H1 linked seg %04X" % seg, mz.image[seg * 16:end * 16])
    return rc


if __name__ == "__main__":
    sys.exit(main())

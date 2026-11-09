"""Write of shl-indexed word-table elements as LongInt (vision_tablewrite.md).

T1 is `WriteLn(F, W[I])` with a global Text file, a word array
at stride 2 and a byte index; T2 drops the line break
(`Write(F, W[I])`); T3 adds an explicit width (`Write(F,
W[I]:5)`); T4 is the 13ED game shape, T1 over `array of
Integer` (signed widening). H1 links T1 so the helpers
identify by fingerprint. A hit is the value triple
(byte-counter load, `shl di, 1` index, folded word load
widened by cwd/xor) pushed as dx:ax ahead of the width and
the text_write_long call.

Run: TMPDIR=build/tmp PYTHONPATH=. python3 probes/py/tablewrite_probe.py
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

T1 = """unit T1;
interface
var F: Text;
var W: array[1..40] of Word;
procedure P(I: Byte);
implementation
procedure P(I: Byte);
begin
  WriteLn(F, W[I]);
end;
end.
"""

T2 = """unit T2;
interface
var F: Text;
var W: array[1..40] of Word;
procedure P(I: Byte);
implementation
procedure P(I: Byte);
begin
  Write(F, W[I]);
end;
end.
"""

T3 = """unit T3;
interface
var F: Text;
var W: array[1..40] of Word;
procedure P(I: Byte);
implementation
procedure P(I: Byte);
begin
  Write(F, W[I]:5);
end;
end.
"""

T4 = """unit T4;
interface
var F: Text;
var W: array[1..40] of Integer;
procedure P(I: Byte);
implementation
procedure P(I: Byte);
begin
  WriteLn(F, W[I]);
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


def show(tag, code):
    ins = list(disassemble(bytes(code), 0, set()))
    print("%s: %d insns" % (tag, len(ins)))
    for i in ins:
        print("   %04x %-28s %s" % (i.addr, i.raw.hex(" "), i.text))
    print("   --")
    return ins


def main():
    out = dosbox.compile_all("7.01", {"T1": T1, "T2": T2, "T3": T3,
                                      "T4": T4, "H1": H1}, timeout=600)
    rc = 0
    blocks = {}
    for name in ("T1", "T2", "T3", "T4"):
        key = name + ".TPU"
        if key not in out:
            print(name, "COMPILE-FAILED")
            print(out.get(name + ".LOG", b"").decode("latin1", "replace"))
            rc = 1
            continue
        for b, block in enumerate(parse_tpu(out[key]).blocks):
            blocks[name] = show("%s block%d len=%d" % (name, b,
                                                       len(block.code)),
                                block.code)
    # The value triple precedes the dx:ax pushes in every case:
    # shl index, folded word load, signed (cwd) or zero (xor)
    # widening per the element type.
    for name, widen in (("T1", b"\x31\xd2"), ("T2", b"\x31\xd2"),
                        ("T3", b"\x31\xd2"), ("T4", b"\x99")):
        ins = blocks.get(name, [])
        raws = [i.raw for i in ins]
        push_dx = next((n for n, r in enumerate(raws) if r == b"\x52"),
                       None)
        assert push_dx is not None, (name, "no push dx")
        assert raws[push_dx + 1] == b"\x50", (name, "no push ax")
        prologue = raws[max(0, push_dx - 6):push_dx]
        assert b"\xd1\xe7" in prologue, \
            (name, [r.hex() for r in prologue])
        assert widen in prologue, (name, "no widening")
    if "H1.EXE" not in out:
        print("H1 COMPILE-FAILED")
        print(out.get("H1.LOG", b"").decode("latin1", "replace"))
        return 1
    mz = parse_mz(out["H1.EXE"])
    bounds = dict(mz.relocation_segment_ranges())
    for seg, end in bounds.items():
        cand = shape_offsets(bytes(mz.image[seg * 16:end * 16]))
        names = sorted(h.name for h in cand.values())
        if "text_write_long" in names:
            print("H1 System helpers: %s" % ",".join(names))
    return rc


if __name__ == "__main__":
    sys.exit(main())

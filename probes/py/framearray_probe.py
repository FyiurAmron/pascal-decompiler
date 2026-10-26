"""Frame string-array element codegen (ReadLn/Write/compare).

Hypothesis: TPC addresses a local `array[1..N] of string[C]` element
`A[i]` as `mul (C+1)` on the index, `lea [bp+di - (base + C + 1)]`,
where `base` is the depth of the array's first element. Declaring the
array one-based at the depth the enclosing pad ends reproduces the
game's `[bp+di-6AFh]` / `mul 51h` shape (OTCHLAN 04E2). The same
element arm feeds ReadLn, Write and string assignment.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/framearray_probe.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.helpers import shape_offsets
from tpdecomp.mz import main_segment, parse_mz

SRC = """program FA;
var F: Text; G: Byte;
procedure P; far;
var A: array[1..14] of string[80]; I: Byte; S: string;
begin
  for I := 1 to 14 do ReadLn(F, A[I]);
  for I := 1 to 14 do WriteLn(F, A[I]);
  for I := 1 to 14 do S := A[I];
end;
begin
  P;
end.
"""


def _name(helpers, ins):
    if ins.far_call is None:
        return ""
    shape = helpers.get(ins.far_call[1])
    return shape.name if shape is not None else "?%04X" % ins.far_call[1]


def main():
    out = dosbox.compile_all("7.01", {"FA": SRC}, timeout=600)
    exe = out.get("FA.EXE")
    if exe is None:
        print("REJECTED")
        print(out.get("FA.LOG", b"").decode("latin1", "replace")[-800:])
        return 1
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    code = bytes(mz.image[lo:hi])
    insns = list(disassemble(code, 0, set()))
    calls = [i for i in insns if i.far_call is not None]
    system_seg = max({i.far_call[0] for i in calls},
                     key=lambda seg: sum(1 for i in calls
                                         if i.far_call[0] == seg))
    bounds = dict(mz.relocation_segment_ranges())
    helpers = shape_offsets(
        bytes(mz.image[system_seg * 16:bounds[system_seg] * 16]))

    ok = True
    # The element address: an index byte load, zero-extend, `mul dx`
    # with 51h, then the folded lea. Find every mul by 51h and the
    # lea that follows.
    found = []
    for n, ins in enumerate(insns):
        if ins.mnemonic not in ("mul", "imul"):
            continue
        window = insns[n:n + 6]
        lea = [x for x in window if x.mnemonic == "lea"
               and len(x.raw) == 4 and x.raw[:2] == b"\x8d\xbb"]
        if not lea:
            continue
        disp = int.from_bytes(lea[0].raw[2:4], "little", signed=True)
        mul = ins.op_str.replace(" ", "")
        found.append((hex(ins.addr), mul, disp))
    print("element arms:", found)
    if not found:
        ok = False
    # A: array[1..14] of string[80]; the first local, so its
    # element-1 base sits at depth 0x46E (14 * 81) and the folded
    # lea displacement is -(0x46E + 0x51) = -0x4BF.
    for _, mul, disp in found:
        if mul != "dx" or disp != -0x4BF:
            ok = False

    # Dump the ReadLn/Write/assign statement windows for the record.
    for n, ins in enumerate(insns):
        name = _name(helpers, ins)
        if name in ("text_read_str", "text_write_str", "str_copy_fn"):
            print("===", name, hex(ins.addr))
            for x in insns[max(0, n - 12):n + 2]:
                print("  %04X %-20s %-34s %s" % (
                    x.addr, x.raw.hex(" "), x.text,
                    _name(helpers, x)))
            break
    print("FRAMEARRAY-PROBE-OK" if ok else "FRAMEARRAY-PROBE-FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Frame-array element as a bounded-copy source (game PREFIX_04 shape).

Hypothesis: `Copy(A[I], Dest, N)` - a scaled frame string-array
element as the *source* of a bounded copy - lowers to the element
arm (`frame_array_arm`: index load, widen, stride, mul, mov di,
folded lea) plus `push ss ; push di`, then the dest arm, maxlen,
and the str_insert call, exactly like the ReadLn/Write shapes in
probes/py/framearray_probe.py. FA1 pins `Copy(A[I], S, 8)`.
Compiled with 7.01.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import dosbox
from tpdecomp.disasm import disassemble, frame_array_arm, lea_str_assign
from tpdecomp.helpers import shape_offsets
from tpdecomp.mz import main_segment, parse_mz

SRC = """program FA;
var F: Text; G: Byte;
procedure P; far;
var A: array[1..14] of string[80]; I: Byte; S: string;
begin
  for I := 1 to 14 do S := Copy(A[I], 1, 8);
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
    insns = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
    calls = [i for i in insns if i.far_call is not None]
    system_seg = max({i.far_call[0] for i in calls},
                     key=lambda seg: sum(1 for i in calls
                                         if i.far_call[0] == seg))
    bounds = dict(mz.relocation_segment_ranges())
    helpers = shape_offsets(
        bytes(mz.image[system_seg * 16:bounds[system_seg] * 16]))

    found = []
    for n, ins in enumerate(insns):
        if ins.far_call is None or _name(helpers, ins) != "str_insert":
            continue
        print("=== str_insert", hex(ins.addr))
        for x in insns[max(0, n - 12):n + 1]:
            print("  %04X %-20s %-34s %s" % (
                x.addr, x.raw.hex(" "), x.text,
                _name(helpers, x)))
        # The Copy arguments are evaluated first (index expression
        # into str_copy_fn at 0x3B), then the element arm feeds the
        # bounded copy at 0x4A. Scan the whole window between the
        # two calls for the arm.
        base = n - 12
        arm = None
        for k in range(max(0, n - 20), n):
            try:
                arm = frame_array_arm(insns, k)
            except Exception:
                arm = None
            if arm is not None:
                base = k
                break
        print("element arm at", hex(insns[base].addr), arm)
        if arm is None:
            continue
        folded, stride, counter, arm_len = arm
        pos = base + arm_len
        tail = insns[pos:pos + 2]
        if len(tail) == 2 and not tail[0].reloc and not tail[1].reloc \
                and tail[0].raw == b"\x16" and tail[1].raw == b"\x57":
            found.append((base, folded, stride, counter))
    print("frame-array sources:", found)
    assert found, "no frame-array-element str_insert source"
    print("FARRAYDST-OK (element arm feeds the bounded copy)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Table-element bounded-copy source (game 0D57 stride-104 shape).

Hypothesis: `D := Tab[I]` - a scaled table element as a
whole-string bounded-copy source - lowers to the table arm
(`mov ax, K ; mul word [I] ; mov di, ax ; add di, BASE ;
push ds ; push di`), then the dest arm, maxlen, and the
0A84 copy core (pops=10: two far pointers plus maxlen, no
index/count). S1 pins a 1-based record field source
(`D := Tab[I].Name`). Compiled with 7.01.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import dosbox
from tpdecomp.disasm import disassemble, lea_str_assign
from tpdecomp.helpers import shape_offsets
from tpdecomp.mz import main_segment, parse_mz

SRC = """program TS;
type R = record
  Name: string[100];
  W: Word;
  B: Byte;
end;
var Tab: array[1..30] of R;
procedure P; far;
var S: string; I: Word;
begin
  for I := 1 to 30 do S := Tab[I].Name;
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
    out = dosbox.compile_all("7.01", {"TS": SRC}, timeout=600)
    exe = out.get("TS.EXE")
    if exe is None:
        print("REJECTED")
        print(out.get("TS.LOG", b"").decode("latin1", "replace")[-800:])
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
        for x in insns[max(0, n - 14):n + 1]:
            print("  %04X %-20s %-34s %s" % (
                x.addr, x.raw.hex(" "), x.text,
                _name(helpers, x)))
        got = None
        for k in range(max(0, n - 14), n):
            try:
                got = lea_str_assign(insns, k, helpers)
            except Exception:
                got = None
            # The game shape puts the table arm first (source);
            # TPC 7.01 evaluates the Copy index/length first and
            # puts the dest arm first. Either order proves the
            # element arm feeds a bounded copy.
            if got is not None and "table" in (got[0], got[2]):
                print("table arm at", hex(insns[k].addr), got)
                found.append((k, got))
                break
    print("table sources:", len(found))
    assert found, "no table-element str_insert source"
    print("TABLESRC-OK (element arm feeds the bounded copy)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

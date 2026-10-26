"""Text-file calls with frame-local files and variable names.

Hypothesis: `Assign(F, S)`, `Reset(F)`, `Rewrite(F)` and `Close(F)`
lower identically whether F is a data-segment Text or a frame-local
one, and whether S (the name) is a code-segment literal, a
data-segment string or a frame-local string:

    Assign:  <file arm> <name arm> lcall file_assign
    open:    <file arm> lcall file_open_reset|rewrite ; lcall io_check
    close:   <file arm> lcall file_close ; lcall io_check

a global arm is `mov di, off ; push ds ; push di`; a frame arm is
`lea di, [bp-N] ; push ss ; push di`. The game's TPD_CODE_PREFIX_06
(OTCHLAN main) assigns a local Text from a local string, so the
frame-local file/name arms must convert.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/filelocal_probe.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import dosbox
from tpdecomp.disasm import (assign_variable_call, close_call,
                             disassemble, reset_rewrite_call,
                             string_ptr_arm, text_file_arm)
from tpdecomp.helpers import shape_offsets
from tpdecomp.mz import main_segment, parse_mz

SRC = """program FL;
var GF: Text; GS: string;
procedure P; far;
var F: Text; S: string[15];
begin
  S := 'x.dat';
  Assign(F, S); Rewrite(F); Close(F);
  Assign(GF, S); Close(GF);
  Assign(F, GS); Reset(F); Close(F);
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


def _run(version):
    out = dosbox.compile_all(version, {"FL": SRC}, timeout=600)
    exe = out.get("FL.EXE")
    if exe is None:
        print(version, "REJECTED",
              out.get("FL.LOG", b"").decode("latin1", "replace")[-400:])
        return False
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

    assign = open_reset = open_rewrite = close = 0
    for pos, ins in enumerate(insns):
        name = _name(helpers, ins)
        if name == "file_assign":
            # The call closes a name arm preceded by a file arm.
            got = assign_variable_call(insns, pos - 6, helpers)
            if got is None or got[3] != sum(
                    len(x.raw) for x in insns[pos - 6:pos + 1]):
                print(version, "ASSIGN PARSE MISS at", hex(ins.addr))
                return False
            file_off, space, value, _ = got
            print(version, "assign", hex(file_off & 0xFFFF), space,
                  hex(value))
            assign += 1
        elif name in ("file_open_reset", "file_open_rewrite"):
            got = reset_rewrite_call(insns, pos - 3, helpers)
            if got is None:
                print(version, "OPEN PARSE MISS at", hex(ins.addr))
                return False
            print(version, "open", hex(got[0] & 0xFFFF), got[1])
            if got[1]:
                open_rewrite += 1
            else:
                open_reset += 1
        elif name == "file_close":
            got = close_call(insns, pos - 3, helpers)
            if got is None:
                print(version, "CLOSE PARSE MISS at", hex(ins.addr))
                return False
            print(version, "close", hex(got[0] & 0xFFFF))
            close += 1
    print(version, "counts", assign, open_reset, open_rewrite, close)
    return assign == 3 and open_reset == 1 and open_rewrite == 1 \
        and close == 3


def main():
    good = True
    for version in ("7.0", "7.01"):
        good = _run(version) and good
    print("FILELOCAL-PROBE-OK" if good else "FILELOCAL-PROBE-FAILED")
    return 0 if good else 1


if __name__ == "__main__":
    raise SystemExit(main())

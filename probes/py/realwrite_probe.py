"""Real-value Write groups in TP 7.0/7.01.

The game writes `Trunc(G / 180.0)` (and similar fixed-point
divisions) between ordinary Write groups: the compiler converts the
integer source with int_to_real, loads the Real constant into
cx:si:di, calls real_div or real_mul, truncates to LongInt and pushes
the dx:ax pair into text_write_long. Hypothesis: this is the plain
`Trunc(<integer> / <real literal>)` expression TPC lowers for the
same group slots as a carved LongInt. A complex divisor evaluates
first and pushes (dx:bx:ax), the dividend follows into the
accumulator, and the divisor returns through pops into cx:si:di -
the same pushed-operand shape as outside writes.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/realwrite_probe.py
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
from tpdecomp.unit_reconstruct import _real_literal

SRC = """program RW;
var G: LongInt; I: Integer; W: Word; J: Integer;
begin
  WriteLn('a', Trunc(G / 180.0), 'b', I, 'c');
  WriteLn('a', Trunc(I * 0.1));
  WriteLn('a', Trunc(I / 2.0));
  WriteLn('a', Trunc(I / 1.5), 'b', W);
  WriteLn('a', Trunc(I / (J * 0.5)));
end.
"""


def _name(helpers, ins):
    if ins.far_call is None:
        return ""
    shape = helpers.get(ins.far_call[1])
    return shape.name if shape is not None else "?%04X" % ins.far_call[1]


def _const(helpers, window):
    """Decode the cx/si/di constant triple after int_to_real."""
    at = next(k for k, ins in enumerate(window)
              if _name(helpers, ins) == "int_to_real") + 1
    words = []
    for _ in range(3):
        if at >= len(window):
            return None
        ins = window[at]
        raw = ins.raw
        if raw[:1] in (b"\xb9", b"\xbe", b"\xbf"):
            words.append(int.from_bytes(raw[1:3], "little"))
            at += 1
        elif raw in (b"\x31\xf6", b"\x31\xff"):
            words.append(0)
            at += 1
        else:
            return None
    raw = bytes((words[0] & 0xFF, words[0] >> 8,
                 words[1] & 0xFF, words[1] >> 8,
                 words[2] & 0xFF, words[2] >> 8))
    return _real_literal(raw)


def _run(version):
    out = dosbox.compile_all(version, {"RW": SRC}, timeout=600)
    exe = out.get("RW.EXE")
    if exe is None:
        print(version, "REJECTED",
              out.get("RW.LOG", b"").decode("latin1", "replace")[-400:])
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

    found = []
    for n, ins in enumerate(insns):
        if _name(helpers, ins) != "int_to_real":
            continue
        window = insns[n:n + 22]
        ops = [_name(helpers, x) for x in window]
        if "real_trunc" not in ops or "text_write_long" not in ops:
            continue
        op = "real_div" if "real_div" in ops else "real_mul"
        at = ops.index(op)
        trunc = ops.index("real_trunc")
        write = ops.index("text_write_long")
        pushes = [window[k].raw for k in range(trunc + 1, write)]
        found.append((op, _const(helpers, window),
                      [p.hex() for p in pushes]))
    print(version, "real write groups", found)
    # The pushed fifth group counts twice (one window per
    # conversion); its dividend window decodes no constant.
    if sorted(op for op, _, _ in found) != ["real_div", "real_div",
                                             "real_div", "real_div",
                                             "real_div", "real_mul"]:
        return False
    if sorted(c for _, c, _ in found if c) != ["0.1", "0.5", "1.5",
                                               "180.0", "2.0"]:
        return False
    # real_trunc pushes dx, then ax; the width triple follows.
    for _, _, pushes in found:
        if pushes[:3] != ["52", "50", "31c0"] or pushes[3] != "50":
            return False
    # The pushed divisor spills dx:bx:ax and returns through
    # pops into cx:si:di ahead of the divide.
    raws = [ins.raw for ins in insns]
    push_at = next((k for k in range(len(raws) - 2)
                    if raws[k:k + 3] == [b"\x52", b"\x53",
                                        b"\x50"]), None)
    if push_at is None:
        return False
    pops = [ins.raw for ins in insns[push_at + 3:push_at + 12]]
    if [b"\x59", b"\x5e", b"\x5f"] not in [
            pops[k:k + 3] for k in range(len(pops) - 2)]:
        return False
    tail = [_name(helpers, ins)
            for ins in insns[push_at:push_at + 22]]
    if "real_div" not in tail or "real_trunc" not in tail \
            or "text_write_long" not in tail:
        return False
    return True


def main():
    good = True
    for version in ("7.0", "7.01"):
        good = _run(version) and good
    print("REALWRITE-PROBE-OK" if good else "REALWRITE-PROBE-FAILED")
    return 0 if good else 1


if __name__ == "__main__":
    raise SystemExit(main())

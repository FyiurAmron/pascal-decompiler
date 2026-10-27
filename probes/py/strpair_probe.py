"""Two-variable string compares (TP 7.0).

The renderer's `str_pair` row reads `if A = B` and `until A = B`
as two string address arms, the equality helper and a bare
`je`/`jne`. SP1 pins that lowering for value and sized string
variables and both polarities: TPC puts the `jne` on the true
branch (`=`), the `je` on the false one (`<>`), and both arms
are `mov di ; push ds ; push di` triples. Compiled with 7.01;
the helper is named by fingerprint, so the same shape is what
the game's System shows.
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

SOURCE = """program SP1;
var A: string; B: string; C: string[80]; H: Byte; I: Word;
begin
  A := 'x'; B := 'y'; C := 'z';
  if A = B then H := 1;
  if A <> B then H := 2;
  if A = C then H := 3;
  if C = A then H := 4;
  repeat
    I := I + 1;
  until A = B;
end.
"""


def dump_calls(exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    insns = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
    seg = max({i.far_call[0] for i in insns if i.far_call is not None})
    bounds = dict(mz.relocation_segment_ranges())
    helpers = shape_offsets(bytes(mz.image[seg * 16:bounds[seg] * 16]))
    calls = []
    for n, ins in enumerate(insns):
        if ins.mnemonic != "lcall" or ins.far_call is None:
            continue
        shape = helpers.get(ins.far_call[1])
        if shape is None:
            continue
        calls.append((shape.name, n, insns))
    return calls


def main():
    out = dosbox.compile_all("7.01", {"SP1": SOURCE}, timeout=600)
    if "SP1.EXE" not in out:
        print(out.get("SP1.LOG", b"").decode("latin1", "replace"))
        print("STRPAIR-PROBE-FAILED")
        return 1
    calls = dump_calls(out["SP1.EXE"])
    good = True
    wanted = ["jne", "je", "jne", "jne", "jne"]
    found = 0
    for name, n, insns in calls:
        if name != "str_eq":
            continue
        if found >= len(wanted):
            continue
        arms = [x.text for x in insns[n - 6:n]]
        jump = insns[n + 1].mnemonic
        if found < 4:
            ok = (arms[0].startswith("mov di, 0x")
                  and arms[1] == "push ds" and arms[2] == "push di"
                  and arms[3].startswith("mov di, 0x")
                  and arms[4] == "push ds" and arms[5] == "push di"
                  and jump == wanted[found])
            print("==", found, "first" if ok else "MISMATCH",
                  arms, jump)
            good = good and ok
        else:
            # The repeat exit keeps the same arm pair and spells the
            # true branch `jne`; its target lies behind the call.
            ok = (arms[0].startswith("mov di, 0x")
                  and arms[3].startswith("mov di, 0x")
                  and jump == "jne"
                  and insns[n + 1].branch_target is not None
                  and insns[n + 1].branch_target < insns[n].addr)
            print("==", found, "repeat" if ok else "MISMATCH",
                  arms, jump,
                  insns[n + 1].branch_target)
            good = good and ok
        found += 1
    if found != len(wanted):
        good = False
        print("missing compares:", found, "of", len(wanted))
    print("STRPAIR-PROBE-OK" if good else "STRPAIR-PROBE-FAILED")
    return 0 if good else 1


if __name__ == "__main__":
    raise SystemExit(main())

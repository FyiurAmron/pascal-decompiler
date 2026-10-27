"""String-expression arguments of a call (TP 7.0).

The main's pre-entry pieces pass string expressions straight to a
procedure: `Q(Copy(S, 5, 9), Copy(S, 1, 4))` and
`R(Concat(T, U))`. SA1 pins the lowering: each argument is
evaluated into its own string temp, and its far pointer is left on
the stack for the callee. TPC pushes arguments in declaration
order, so the first definer builds the first parameter and sits
at the shallowest temp level. The statement therefore shows a run
of chain definers, optionally followed by appends, then the call.
Compiled with 7.01.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.mz import main_segment, parse_mz

SOURCE = """program SA1;
var S: string; T: string; U: string;
procedure Q(A0: string; A1: string);
begin
end;
procedure R(A0: string);
begin
end;
begin
  S := 'abcdefghij'; T := 'x'; U := 'y';
  Q(Copy(S, 5, 9), Copy(S, 1, 4));
  R(Concat(T, U));
end.
"""


def main():
    out = dosbox.compile_all("7.01", {"SA1": SOURCE}, timeout=600)
    if "SA1.EXE" not in out:
        print(out.get("SA1.LOG", b"").decode("latin1", "replace"))
        print("STRARG-PROBE-FAILED")
        return 1
    path = ROOT / "build/tmp/SA1.EXE"
    path.write_bytes(out["SA1.EXE"])
    mz = parse_mz(out["SA1.EXE"])
    lo, hi = main_segment(mz)
    insns = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
    calls = [(n, ins) for n, ins in enumerate(insns)
             if ins.mnemonic == "call" and not ins.reloc
             and ins.branch_target is not None]
    good = True
    seen = []
    for n, ins in calls:
        window = [x.text for x in insns[max(0, n - 24):n + 1]]
        if not any(x.startswith("lea di, [bp - 0x") for x in window):
            continue
        seen.append(window)
        print("== call at", hex(ins.addr))
        for text in window:
            print("   ", text)
    # Q takes two Copy arguments: two copy definers back to back,
    # with the first parameter on the shallowest temp. R takes one
    # Concat argument.
    two = [w for w in seen if sum(x.startswith("lea di, [bp - 0x")
                                  for x in w) >= 2]
    if not two:
        good = False
        print("no two-argument call")
    else:
        w = two[0]
        leas = [x for x in w if x.startswith("lea di, [bp - 0x")]
        if not (any("0x100" in x for x in leas)
                and any("0x200" in x for x in leas)):
            good = False
            print("temp levels:", leas)
        else:
            print("Q args use two temp levels")
        # The first parameter rides the shallowest temp: the
        # first definer holds Copy(S, 5, 9), the second (deeper)
        # holds Copy(S, 1, 4).
        ids = [i for i, x in enumerate(w)
               if x.startswith("lea di, [bp - 0x")]
        shallow, deep = ids[0], ids[-1]
        if not ("0x100" in w[shallow] and "0x200" in w[deep]):
            good = False
            print("evaluation order:", w[shallow], w[deep])
        else:
            print("first parameter rides the shallowest temp")
    if len(seen) < 2:
        good = False
        print("missing concat call")
    print("STRARG-PROBE-OK" if good else "STRARG-PROBE-FAILED")
    return 0 if good else 1


if __name__ == "__main__":
    raise SystemExit(main())

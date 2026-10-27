"""Halt statement lowering (TP 7.0/7.01).

OTCHLAN ends several error paths with `xor ax, ax ; lcall
System+0116h` after a ReadKey. The offset is not catalogued; this
probe tests whether `Halt`, `Halt(0)` and `Halt(1)` produce that
shape. Each case is compiled with 7.01 and the main segment is
disassembled around every far call; the call offset and the
argument setup are printed.

Run: TMPDIR=build/tmp PYTHONPATH=.:tests python3 probes/py/halt_probe.py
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

CASES = {
    "H1": "  Halt;\n",
    "H2": "  Halt(0);\n",
    "H3": "  Halt(1);\n",
    "H4": "  Halt(5);\n",
}

TEMPLATE = """program %s;
begin
  WriteLn('x');
%s  WriteLn('y');
end.
"""


def main():
    srcs = {name: TEMPLATE % (name, body)
            for name, body in CASES.items()}
    out = dosbox.compile_all("7.01", srcs, timeout=600)
    good = True
    halt_setups = {}
    for name in CASES:
        if name + ".EXE" not in out:
            log = out.get(name + ".LOG", b"").decode("latin1", "replace")
            print(name, "FAILED:", [l for l in log.splitlines()
                                    if "rror" in l][:1])
            good = False
            continue
        mz = parse_mz(out[name + ".EXE"])
        lo, hi = main_segment(mz)
        insns = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
        bounds = dict(mz.relocation_segment_ranges())
        print("==", name)
        for i, ins in enumerate(insns):
            if ins.far_call is None:
                continue
            seg, off = ins.far_call
            shapes = shape_offsets(
                bytes(mz.image[seg * 16:bounds[seg] * 16]))
            found = shapes.get(off)
            label = found.name if found is not None else "?%04X" % off
            window = insns[max(0, i - 4):i + 1]
            setup = " | ".join(x.text for x in window[:-1])
            print("  %04X %s (setup: %s)" %
                  (ins.addr, label, setup))
            if label.startswith("?"):
                halt_setups[name] = (off, setup)
    if len(halt_setups) < 4:
        print("uncatalogued call missing in:", sorted(CASES - halt_setups))
        good = False
    else:
        targets = {off for off, _ in halt_setups.values()}
        if len(targets) != 1:
            print("Halt targets differ:", sorted(targets))
            good = False
        if "ax, ax" not in halt_setups["H1"][1] \
                or "ax, ax" not in halt_setups["H2"][1]:
            print("Halt/Halt(0) do not zero ax:", halt_setups["H1"],
                  halt_setups["H2"])
            good = False
        if "ax, 1" not in halt_setups["H3"][1] \
                or "ax, 5" not in halt_setups["H4"][1]:
            print("Halt(N) do not load N:", halt_setups["H3"],
                  halt_setups["H4"])
            good = False
        if good:
            print("HALT-PROBE-OK target %04X" % targets.pop())
            return 0
    print("HALT-PROBE-FAILED")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

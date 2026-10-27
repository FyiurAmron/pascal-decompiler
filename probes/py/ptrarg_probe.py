"""Pointer slot actuals lower like a value string far pointer.

The game's main calls TPD17C6.P2C8E as

    mov di, 142h ; push ds ; push di
    mov di, 1B0h ; push ds ; push di
    mov di, 142h ; push ds ; push di
    lea di, [bp - 0B5Ah] ; push ss ; push di
    lcall 17C6:2C8E

and the recovered callee says `A2: Pointer`, so the third actual
must be `@G0142`: a bare `G0142` is a string and does not type
against a Pointer slot.

PA: `P(G1, G2, @G1, W)` with `A2: Pointer`.
PB: `P(G1, G2, G1, W)` with `A2: string`.
PC: `P(G1, G2, @G1, W)` with `A2: string`.

PA and PB both push four far pointers (the `var A3: Word` actual is
`@W`), so the call bytes cannot distinguish the slot type; the
recovered declaration picks the spelling. PC must fail: `@G1` is
not a string. The probe pins the `@X` lowering on a `push ds`
address arm and the type rejection that forces the renderer's
Pointer branch.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import dosbox
from tpdecomp.disasm import disassemble
from tpdecomp.mz import main_segment, parse_mz


def source(name, sig, third):
    return (f"program {name};\n"
            "var G1, G2: string[100]; W: Word;\n"
            "procedure P(A0, A1: string; " + sig + "); far;\n"
            "begin\n"
            "  A3 := 0;\n"
            "end;\n"
            "begin\n"
            "  P(G1, G2, " + third + ", W);\n"
            "end.\n")


CANDS = {
    "PA": source("PA", "A2: Pointer; var A3: Word", "@G1"),
    "PB": source("PB", "A2: string; var A3: Word", "G1"),
    "PC": source("PC", "A2: string; var A3: Word", "@G1"),
}


def call_arm(exe):
    """Mnemonics/operand shapes of the four pushes before P."""
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    insns = list(disassemble(bytes(mz.image[lo:hi]), 0, set()))
    for n, ins in enumerate(insns):
        if ins.mnemonic == "push" and ins.raw == b"\x0e" \
                and n + 1 < len(insns) \
                and insns[n + 1].mnemonic == "call":
            window = insns[max(0, n - 12):n]
            return [(x.mnemonic,
                     x.text.split()[1].rstrip(",") if x.mnemonic == "mov"
                     else "")
                    for x in window]
    return None


def main():
    out = dosbox.compile_all("7.01", CANDS, timeout=600)
    for name in CANDS:
        if name + ".EXE" in out:
            print(name, "ok")
        else:
            log = out.get(name + ".LOG", b"").decode("latin1", "replace")
            print(name, next((line.strip() for line in log.splitlines()
                              if "Error" in line), "rejected"))
    arm_pa = call_arm(out["PA.EXE"]) if "PA.EXE" in out else None
    arm_pb = call_arm(out["PB.EXE"]) if "PB.EXE" in out else None
    expected = [("mov", "di"), ("push", ""), ("push", "")] * 4
    good = ("PA.EXE" in out and "PB.EXE" in out
            and "PC.EXE" not in out
            and arm_pa == expected and arm_pb == expected)
    print("PTRARG-PROBE-OK" if good else "PTRARG-PROBE-FAILED")
    return 0 if good else 1


if __name__ == "__main__":
    raise SystemExit(main())

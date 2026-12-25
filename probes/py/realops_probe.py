"""Real operators, functions and Write arms that the program decoder lifts.

Hypotheses (TP 7.0 and 7.01, default options):
- ADDSUB: `R := R + H` calls the wrapper 12h below `real_mul` and
  `R := R - H` the one 0Ch below it. The first wrapper calls the add
  core directly; the second enters four bytes earlier, at
  `xor di, 8000h`, which negates the second operand.
- FUNCS: Sin, Cos, Sqrt, ArcTan, Ln, Exp, Int, Frac take the operand in
  dx:bx:ax and return it there; Round and Trunc return dx:ax; Sqr
  copies the accumulator into cx:si:di before the multiply; Abs clears
  the sign bit inline.
- WRITE: Write(R[:w[:d]]) pushes the three words high first, then the
  width (17 without one) and the decimals (-1 without them), and calls
  one arm that pops ten bytes.
- NEG: `R := -R` tests the exponent and flips the sign bit of dh.
- FUNC: a Real function stores its result in the six bytes below bp and
  reloads them into dx:bx:ax before the epilogue.

Cases: RP (main block statements, one per line) and RF (a Real function
with a Real parameter, called with a literal).

Observed (2026-12-25): 7.0 and 7.01 emit the same main code for both
cases. All five hypotheses hold. The Python catalog names the wrapper 12h
below `real_mul` `real_sub` and the one 0Ch below `real_add`; the bytes
say the opposite. `Round` calls the wrapper 20h above `real_mul`
(`mov ch, 1`), `Trunc` the one 18h above (`mov ch, 0`).

Run: TMPDIR=$PWD/build/tmp TPDECOMP_EMU=dosbox python3 probes/py/realops_probe.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import emu
from tpdecomp.disasm import disassemble
from tpdecomp.mz import main_segment, parse_mz

RP = """program RP;
var R, H: Real; I: Integer; L: LongInt;
begin
  R := R + H;
  R := R - H;
  R := Sin(R);
  R := Cos(R);
  R := Sqrt(R);
  R := ArcTan(R);
  R := Ln(R);
  R := Exp(R);
  R := Int(R);
  R := Frac(R);
  R := Sqr(R);
  R := Abs(R);
  I := Round(R);
  L := Round(R);
  L := Trunc(R);
  WriteLn(R);
  WriteLn(R:4);
  WriteLn(R:4:1);
  R := -R;
end.
"""

RF = """program RF;
function F(X: Real): Real; begin F := X / 2 + 1 end;
begin if F(2) > 1.5 then Halt end.
"""

# RCHK: a local {$R+} around a Trunc or Round store compiles like the
# {$R+,Q+} build of `corpus/synthetic/large/A6.PAS`: the result goes to the
# range check with the bounds of the destination in di, then to the store.
RCHK = """program RCHK;
var R: Real; I: Integer; B: Byte; W: Word;
begin
  {$R+} I := Trunc(R); {$R-}
  {$R+} I := Round(R * 2); {$R-}
  {$R+} B := Trunc(R); {$R-}
  {$R+} W := Round(R); {$R-}
end.
"""


def system_code(mz, insns):
    calls = [insn for insn in insns if insn.far_call is not None]
    segment = max({insn.far_call[0] for insn in calls},
                  key=lambda seg: sum(insn.far_call[0] == seg for insn in calls))
    bounds = dict(mz.relocation_segment_ranges())
    return segment, bytes(mz.image[segment * 16:bounds[segment] * 16])


def show(version, name, exe):
    mz = parse_mz(exe)
    lo, hi = main_segment(mz)
    code = bytes(mz.image[lo:hi])
    insns = list(disassemble(code, 0, set()))
    segment, system = system_code(mz, insns)
    print(f"== {version} {name}")
    targets = {}
    for insn in insns:
        note = ""
        if insn.far_call is not None and insn.far_call[0] == segment:
            offset = insn.far_call[1]
            targets.setdefault(offset, system[offset:offset + 16].hex())
            note = f"  ; system {offset:04X}h"
        print(f"  {insn.addr:04X} {insn.raw.hex():14} {insn.text}{note}")
    for offset, window in sorted(targets.items()):
        print(f"  entry {offset:04X}h {window}")


def main():
    for version in ("7.0", "7.01"):
        outputs = emu.compile_all(version, {"RP": RP, "RF": RF, "RCHK": RCHK}, timeout=100)
        for name in ("RP", "RF", "RCHK"):
            exe = outputs.get(name + ".EXE")
            if exe is None:
                print(version, name, outputs.get(name + ".LOG", b"").decode("latin1")[-200:])
                continue
            show(version, name, exe)


if __name__ == "__main__":
    main()

"""How TPC 7.0 copies a value open array parameter.

Hypothesis: `P(A: array of T)` takes the address and High(A) (6 bytes).
The callee copies (High + 1) * SizeOf(T) bytes below its frame:
`mov ax, [bp + 4]; inc ax; <scale ax>; mov cx, ax; <stack check>;
sub sp, cx; mov di, sp; lds si, [bp + 6]; mov [bp + 6], di;
mov [bp + 8], es; rep movsb`, and restores SP before `pop bp`. The scale
depends on the element size only.

OB, OC, OI, OW, OL, OR, OS: elements Byte, Char, Integer, Word, LongInt,
Real, string[3]. ON: Integer elements under {$S-}. OX: an element read
`A[1]`. OV: a var open array, OK: a const one (no copy expected).
OH: a call that passes an array[1..3] of Integer, to see the pushed High.

Run: TMPDIR=$PWD/build/tmp TPDECOMP_EMU=dosbox python3 probes/py/openarr_probe.py
Prints the main code segment of each case.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import emu
from tpdecomp.mz import main_segment, parse_mz


def case(name, element, body="WriteLn(High(A))", mode="", head=""):
    return (f"{head}program {name}; procedure P({mode}A: array of {element}); begin {body} end;\n"
            f"var Y: array[1..3] of {element}; begin P(Y) end.\n")


CASES = {
    "OB": case("OB", "Byte"),
    "OC": case("OC", "Char"),
    "OI": case("OI", "Integer"),
    "OW": case("OW", "Word"),
    "OL": case("OL", "LongInt"),
    "OR": case("OR", "Real"),
    "OS": case("OS", "string[3]"),
    "ON": case("ON", "Integer", head="{$S-}"),
    "OX": case("OX", "Integer", body="WriteLn(A[1])"),
    "OV": case("OV", "Integer", mode="var "),
    "OK": case("OK", "Integer", mode="const "),
}


def main():
    outputs = emu.compile_all("7.0", CASES, timeout=100)
    for name in CASES:
        if name + ".EXE" not in outputs:
            print(name, outputs[name + ".LOG"].decode("latin1")[-160:].strip())
            continue
        if len(sys.argv) > 1:
            (Path(sys.argv[1]) / (name + ".EXE")).write_bytes(outputs[name + ".EXE"])
        mz = parse_mz(outputs[name + ".EXE"])
        lo, hi = main_segment(mz)
        print(name, "ip", mz.ip, bytes(mz.image[lo:hi]).hex(" "))


if __name__ == "__main__":
    main()

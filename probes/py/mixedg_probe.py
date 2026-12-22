"""Can TPC 7.0 and 7.01 switch $G around a parameterized BASM wrapper?

PM selects LEAVE for the wrapper and POP BP for main; MP reverses the
switches. PP and MM are the single-mode controls. Inspect both teardowns
in the linked program, or report the compiler diagnostic. XP and XM link
the LEAVE procedure from an OBJ instead and show where TPC places it.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import emu
from tpdecomp.mz import main_segment, parse_mz
from tpdecomp.omf import make_binary_object

WORD_ARG = bytes.fromhex("5589e58b4604c9c20200")


def main():
    cases = {}
    for pair in ("PM", "MP", "PP", "MM"):
        first, last = ("{$G+}" if letter == "P" else "{$G-}" for letter in pair)
        cases[pair] = (
            f"program Test;\n{first}{{$S-}}\n"
            "procedure ReadWord(W: Word); assembler;\nasm mov ax, W end;\n"
            f"{last if first != last else ''}\nbegin ReadWord(42) end.\n"
        )
    for version in ("7.0", "7.01"):
        outputs = emu.compile_all(version, cases, timeout=60)
        for pair in cases:
            if pair + ".EXE" not in outputs:
                print(version, pair, outputs[pair + ".LOG"].decode("latin1")[-300:])
                assert pair[0] != pair[1]
                continue
            mz = parse_mz(outputs[pair + ".EXE"])
            lo, hi = main_segment(mz)
            code = bytes(mz.image[lo:hi])
            print(version, pair, code[:mz.ip].hex(), code[mz.ip:].hex())
            expected = {"P": b"\xc9", "M": b"\x5d"}
            assert code[:mz.ip].endswith(expected[pair[0]] + b"\xc2\x02\0")
            assert expected[pair[1]] + b"\x31\xc0\x9a" in code[mz.ip:]
        externals = {
            f"X{letter}": (
                f"program Test;\n{{$G{sign}}}{{$S-}}\n"
                "procedure ReadWord(W: Word); external; {$L READWORD.OBJ}\n"
                "begin ReadWord(42) end.\n"
            ) for letter, sign in (("P", "+"), ("M", "-"))
        }
        outputs = emu.compile_all(version, externals, timeout=60, objects={
            "READWORD.OBJ": make_binary_object(WORD_ARG, "ReadWord")})
        for name in externals:
            mz = parse_mz(outputs[name + ".EXE"])
            lo, hi = main_segment(mz)
            code = bytes(mz.image[lo:hi])
            print(version, name, "entry", mz.ip, "external at", code.find(WORD_ARG))
            # The original has the procedure ahead of the entry point.
            assert mz.ip == 0 and code.find(WORD_ARG) > 0


if __name__ == "__main__":
    main()

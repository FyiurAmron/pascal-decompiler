"""Can TPC 7.0 and 7.01 switch $G around a parameterized BASM wrapper?

PM selects LEAVE for the wrapper and POP BP for main; MP reverses the
switches. PP and MM are the single-mode controls. Inspect both teardowns
in the linked program, or report the compiler diagnostic.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import emu
from tpdecomp.mz import main_segment, parse_mz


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


if __name__ == "__main__":
    main()

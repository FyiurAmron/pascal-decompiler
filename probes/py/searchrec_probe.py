"""Compare SizeOf(SearchRec) with the frame offsets of FindFirst arguments."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

import emu
from tpdecomp.mz import main_segment, parse_mz


def main():
    cases = {}
    for name, argument, call in [("LOCAL", "", "P"), ("VALUE", "(S: string)", "P('a')")]:
        path = "S" if argument else "'a'"
        cases[name] = f"""program T; uses Dos;
procedure P{argument}; var Q: SearchRec;
begin FindFirst({path}, 0, Q); WriteLn(SizeOf(Q)) end;
begin {call} end.
"""
    outputs = emu.compile_all("7.0", cases, timeout=100)
    for name in cases:
        image = parse_mz(outputs[name + ".EXE"])
        start, end = main_segment(image)
        code = bytes(image.image[start:end])[:image.ip]
        print(name, code.hex(" "))


if __name__ == "__main__":
    main()
